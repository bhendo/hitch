//! The AWS CLI, which makes every AWS call hitch needs (ADR-026).
//!
//! hitch runs the `aws` binary it found at launch, as a child process it
//! bounds and can kill:
//!
//! - **Environment.** Nothing is inherited but the proxy and certificate
//!   variables. The child gets the person's home directory, where the CLI
//!   keeps its sign-in, and a config file hitch generated from its own
//!   checked config, so nothing in `~/.aws/config` or the environment
//!   reaches it. `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS` keeps its calls on
//!   AWS's own endpoints (R8).
//! - **Time.** Each attempt has the CLI's own timeouts, and the whole run has
//!   a deadline, after which hitch kills it (ADR-011).
//! - **Output.** The CLI's error text is never shown as it is: it can quote
//!   a response, and a response can hold credentials (R4). hitch recognises
//!   the messages it knows, and reports any other by its exit status.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::config::values::{AccountId, InvalidValue, PermissionSetName, Region, SsoName};
use crate::creds::api::{Account, Aws, AwsError, CallerIdentity, RoleCredentials, SecretString};
use crate::paths::layout;
use crate::secret_store::{MAX_FILE_SIZE, SecretStore};
use crate::time::Timestamp;

/// The oldest AWS CLI hitch runs: the first with both
/// `aws configure export-credentials` (2.9.0) and
/// `AWS_IGNORE_CONFIGURED_ENDPOINT_URLS` (2.13.0), per its changelog.
pub const MINIMUM_VERSION: (u32, u32, u32) = (2, 13, 0);

/// The CLI's limits on each attempt of a call, in seconds, and how many
/// attempts it makes. hitch's own deadline bounds the whole run (ADR-011).
const CONNECT_TIMEOUT: &str = "3";
const READ_TIMEOUT: &str = "5";
const MAX_ATTEMPTS: &str = "3";

/// The `PATH` of a bounded run. The CLI needs none; a wrapper script around
/// it may.
const CHILD_PATH: &str = "/usr/bin:/bin";

/// Stands in for a config or credentials file that must hold nothing.
const NO_FILE: &str = "/dev/null";

/// The inherited variables a bounded run keeps: the standard proxy
/// variables, and the ones that add trusted certificates, which corporate
/// networks need (R8).
const PASSED_ON: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "all_proxy",
    "no_proxy",
    CA_BUNDLE,
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// The one `AWS_*` variable a sign-in keeps.
const CA_BUNDLE: &str = "AWS_CA_BUNDLE";

/// How often hitch checks whether a run has ended.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// How long hitch waits for a run's output once it has ended. Only
/// something the run started and left behind can keep it open.
const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// The most output hitch reads from a run.
const MAX_OUTPUT: u64 = MAX_FILE_SIZE;

/// The most of AWS's error message hitch shows.
const MAX_MESSAGE: usize = 300;

/// What the CLI says when only a new sign-in helps: there is no token
/// file, the token expired and couldn't be renewed, or the portal refused
/// it. Each as AWS CLI 2.44.5 worded it (2026-12-21).
const NEEDS_LOGIN: &[&str] = &[
    "Error loading SSO Token",
    "Error when retrieving token from sso",
    "The SSO session associated with this profile has expired or is otherwise invalid",
];

/// The portal's error code for an access token it refuses.
const REFUSED_TOKEN: &str = "UnauthorizedException";

/// How the CLI's network failures begin, and what hitch says instead: the
/// CLI's text names the URL, which for a proxy can hold a password. Each as
/// AWS CLI 2.44.5 worded it (2026-12-21).
const NETWORK_FAILURES: &[(&str, &str)] = &[
    (
        "Could not connect to the endpoint URL",
        "the AWS CLI could not connect to AWS",
    ),
    (
        "Failed to connect to proxy URL",
        "the AWS CLI could not connect to the proxy",
    ),
    (
        "Connect timeout on endpoint URL",
        "the AWS CLI timed out connecting to AWS",
    ),
    (
        "Read timeout on endpoint URL",
        "the AWS CLI timed out waiting for AWS to answer",
    ),
    (
        "SSL validation failed",
        "the AWS CLI could not verify AWS's certificate",
    ),
];

/// What the AWS CLI is run with.
pub struct Setup {
    /// The `aws` binary, as an absolute path.
    pub binary: PathBuf,
    /// The person's home directory, where the CLI keeps its sign-in.
    pub home: PathBuf,
    /// hitch's data root, for the short-lived file that hands the CLI an
    /// access token.
    pub data_root: PathBuf,
    /// The environment hitch was started with.
    pub env: Vec<(OsString, OsString)>,
    pub limit: Limit,
}

/// How long the AWS CLI may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// Every run must end by this instant: `hitch creds`, which Claude Code
    /// gives 60 seconds in all (ADR-011).
    Until(Instant),
    /// Each run may take this long: a person is at the terminal.
    Each(Duration),
}

/// The AWS CLI, run as [`Setup`] says.
pub struct AwsCli {
    setup: Setup,
    /// What the version check found, once it has run: a command may ask
    /// more than once, and each run of the CLI takes a moment.
    version: OnceLock<Result<(), AwsError>>,
}

/// `version` as the CLI writes it, such as `2.13.0`.
pub fn dotted((major, minor, patch): (u32, u32, u32)) -> String {
    format!("{major}.{minor}.{patch}")
}

/// The first `aws` in the directories of `path_var`, as an absolute path.
/// Relative directories are skipped: the path is used later, from another
/// working directory.
pub fn find(path_var: Option<&OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path_var?)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("aws"))
        .find(|path| path.is_file())
}

/// A run that ended.
struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// `aws configure export-credentials --format process` output. Unlike
/// hitch's own cache file, it may gain fields, and its time has an offset.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Exported {
    version: u8,
    access_key_id: SecretString,
    secret_access_key: SecretString,
    session_token: SecretString,
    expiration: String,
}

/// `aws sts get-caller-identity` output.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Identity {
    account: String,
    arn: String,
}

/// `aws sso list-accounts` output.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountList {
    account_list: Vec<AccountInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AccountInfo {
    account_id: String,
    account_name: Option<String>,
}

/// `aws sso list-account-roles` output.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleList {
    role_list: Vec<RoleInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleInfo {
    role_name: String,
}

/// The `--cli-input-json` file of a listing: the request's parameters.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListInput<'a> {
    access_token: &'a SecretString,
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<&'a AccountId>,
}

impl AwsCli {
    pub fn new(setup: Setup) -> Self {
        Self {
            setup,
            version: OnceLock::new(),
        }
    }

    /// Runs `aws --version` and checks its answer.
    fn version_is_recent_enough(&self) -> Result<(), AwsError> {
        let binary = &self.setup.binary;
        let output = self.run(&["--version".as_ref()], self.bounded_env(NO_FILE.as_ref()))?;
        let version = output
            .status
            .success()
            .then(|| parse_version(&output.stdout))
            .flatten()
            .ok_or_else(|| {
                AwsError::Failed(format!(
                    "{binary:?} didn't answer \"--version\" as the AWS CLI does"
                ))
            })?;
        if version < MINIMUM_VERSION {
            return Err(AwsError::Failed(format!(
                "the AWS CLI at {binary:?} is version {}; hitch needs {} or later",
                dotted(version),
                dotted(MINIMUM_VERSION)
            )));
        }
        Ok(())
    }
}

impl Aws for AwsCli {
    /// Checks that the binary runs and is the AWS CLI, at least
    /// [`MINIMUM_VERSION`]. It runs the CLI the first time only.
    fn check_version(&self) -> Result<(), AwsError> {
        self.version
            .get_or_init(|| self.version_is_recent_enough())
            .clone()
    }

    /// Credentials for `profile` of the CLI config file `config`
    /// (`aws configure export-credentials`). The CLI renews the SSO access
    /// token first if it needs to.
    fn export_credentials(
        &self,
        config: &Path,
        profile: &str,
    ) -> Result<RoleCredentials, AwsError> {
        let args = [
            "configure",
            "export-credentials",
            "--profile",
            profile,
            "--format",
            "process",
        ];
        // How to see an error hitch doesn't show. The command prints
        // credentials when it works, so its output is thrown away.
        let replay = format!(
            "AWS_CONFIG_FILE={config:?} {:?} {} >/dev/null",
            self.setup.binary,
            args.join(" ")
        );
        let stdout = self.bounded(&args, self.bounded_env(config), Some(&replay))?;
        serde_json::from_slice::<Exported>(&stdout)
            .ok()
            .filter(|exported| exported.version == 1)
            .and_then(|exported| {
                Some(RoleCredentials {
                    access_key_id: exported.access_key_id,
                    secret_access_key: exported.secret_access_key,
                    session_token: exported.session_token,
                    expiration: Timestamp::parse_rfc3339(&exported.expiration).ok()?,
                })
            })
            .ok_or_else(|| unreadable("credentials"))
    }

    /// `sts:GetCallerIdentity` in `region`, using `credentials`.
    fn get_caller_identity(
        &self,
        region: &Region,
        credentials: &RoleCredentials,
    ) -> Result<CallerIdentity, AwsError> {
        // In the environment, where only the person's own processes can see
        // them, never in the arguments (R4). No profile can stand in for
        // them: there is no config file.
        let mut env = self.bounded_env(NO_FILE.as_ref());
        env.extend(
            [
                ("AWS_ACCESS_KEY_ID", &credentials.access_key_id),
                ("AWS_SECRET_ACCESS_KEY", &credentials.secret_access_key),
                ("AWS_SESSION_TOKEN", &credentials.session_token),
            ]
            .map(|(name, secret)| (name.into(), secret.expose().into())),
        );
        let args = [
            "sts",
            "get-caller-identity",
            "--region",
            region.as_str(),
            "--output",
            "json",
        ];
        let stdout = self.bounded(&args, env, None)?;
        let identity: Identity =
            serde_json::from_slice(&stdout).map_err(|_| unreadable("an identity"))?;
        Ok(CallerIdentity {
            account: identity.account,
            arn: identity.arn,
        })
    }

    /// Signs in to SSO session `sso` of the CLI config file `config`
    /// (`aws sso login`), at the person's terminal and in their browser.
    fn sso_login(&self, config: &Path, sso: &SsoName) -> Result<(), AwsError> {
        // The person's environment, which the CLI needs to open a browser,
        // without the variables that choose a config, an identity or an
        // endpoint.
        let inherited =
            self.setup.env.iter().filter(|(name, _)| {
                name == CA_BUNDLE || !name.as_encoded_bytes().starts_with(b"AWS_")
            });
        let env: Vec<(OsString, OsString)> = inherited
            .cloned()
            .chain(self.own_settings(config))
            .collect();
        let args = ["sso", "login", "--sso-session", sso.as_str()].map(OsStr::new);
        let status = self
            .command(&args, env)
            // The CLI prints its instructions on stdout, which for hitch is
            // where a command's result goes.
            .stdout(io::stderr())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|error| self.could_not_run(&error))?;
        if status.success() {
            Ok(())
        } else {
            Err(AwsError::Failed(format!(
                "the AWS CLI's sign-in didn't finish ({})",
                describe(status)
            )))
        }
    }

    /// `sso:ListAccounts`: every account `access_token`'s user can reach.
    fn list_accounts(
        &self,
        region: &Region,
        access_token: &SecretString,
    ) -> Result<Vec<Account>, AwsError> {
        let stdout = self.list("list-accounts", region, access_token, None)?;
        let list: AccountList =
            serde_json::from_slice(&stdout).map_err(|_| unreadable("a list"))?;
        list.account_list
            .into_iter()
            .map(|info| {
                Ok(Account {
                    id: from_aws(AccountId::parse(&info.account_id))?,
                    name: info.account_name.unwrap_or_default(),
                })
            })
            .collect()
    }

    /// `sso:ListAccountRoles`: the user's permission sets in `account_id`.
    fn list_account_roles(
        &self,
        region: &Region,
        access_token: &SecretString,
        account_id: &AccountId,
    ) -> Result<Vec<PermissionSetName>, AwsError> {
        let stdout = self.list("list-account-roles", region, access_token, Some(account_id))?;
        let list: RoleList = serde_json::from_slice(&stdout).map_err(|_| unreadable("a list"))?;
        list.role_list
            .into_iter()
            .map(|info| from_aws(PermissionSetName::parse(&info.role_name)))
            .collect()
    }
}

impl AwsCli {
    /// Runs a portal listing, which reads every page, and returns its
    /// output. The access token goes to the CLI in a private file under
    /// hitch's data root, which is deleted afterwards: as an argument,
    /// other users could see it (R4).
    fn list(
        &self,
        command: &str,
        region: &Region,
        access_token: &SecretString,
        account_id: Option<&AccountId>,
    ) -> Result<Vec<u8>, AwsError> {
        let input = serde_json::to_vec(&ListInput {
            access_token,
            account_id,
        })
        .map_err(|_| AwsError::Failed("hitch couldn't write the request".into()))?;
        // One listing at a time per process, so the process ID names it.
        let file = layout::cli_input(std::process::id());
        let store = SecretStore::open(&self.setup.data_root).map_err(store_failed)?;
        store.write(&file, &input).map_err(store_failed)?;

        let mut input_arg = OsString::from("file://");
        input_arg.push(file.under(store.root()));
        let args: [&OsStr; 8] = [
            "sso".as_ref(),
            command.as_ref(),
            "--region".as_ref(),
            region.as_str().as_ref(),
            "--cli-input-json".as_ref(),
            &input_arg,
            "--output".as_ref(),
            "json".as_ref(),
        ];
        let result = self.bounded(&args, self.bounded_env(NO_FILE.as_ref()), None);
        let removed = store.remove(&file).map_err(store_failed);
        result.and_then(|stdout| removed.map(|()| stdout))
    }

    /// Runs the CLI with `args`, the per-attempt timeouts and `env`, and
    /// returns what it printed. `replay` is a command that shows the CLI's
    /// own message, for an error hitch doesn't recognise.
    fn bounded<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        env: Vec<(OsString, OsString)>,
        replay: Option<&str>,
    ) -> Result<Vec<u8>, AwsError> {
        let timeouts = [
            "--cli-connect-timeout",
            CONNECT_TIMEOUT,
            "--cli-read-timeout",
            READ_TIMEOUT,
        ];
        let args: Vec<&OsStr> = args
            .iter()
            .map(AsRef::as_ref)
            .chain(timeouts.iter().map(AsRef::as_ref))
            .collect();
        let output = self.run(&args, env)?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(failure(&output.stderr, output.status, replay))
        }
    }

    /// The settings every run gets, for the CLI config file `config`.
    fn own_settings(&self, config: &Path) -> [(OsString, OsString); 5] {
        [
            ("HOME", self.setup.home.as_os_str()),
            ("AWS_CONFIG_FILE", config.as_os_str()),
            // Without it, keys in `~/.aws/credentials` could stand in.
            ("AWS_SHARED_CREDENTIALS_FILE", NO_FILE.as_ref()),
            // Calls go to AWS's own endpoints, whatever the config file or
            // a wrapper script says (R8).
            ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true".as_ref()),
            // A laptop has no instance metadata to ask for credentials.
            ("AWS_EC2_METADATA_DISABLED", "true".as_ref()),
        ]
        .map(|(name, value)| (name.into(), value.to_owned()))
    }

    /// The whole environment of a bounded run, for the CLI config file
    /// `config`.
    fn bounded_env(&self, config: &Path) -> Vec<(OsString, OsString)> {
        let passed_on = self
            .setup
            .env
            .iter()
            .filter(|(name, _)| PASSED_ON.iter().any(|kept| name == kept));
        let bounds = [
            ("PATH", CHILD_PATH),
            ("AWS_MAX_ATTEMPTS", MAX_ATTEMPTS),
            ("AWS_RETRY_MODE", "standard"),
            // Never a pager or a prompt: nobody is there.
            ("AWS_PAGER", ""),
            ("AWS_CLI_AUTO_PROMPT", "off"),
        ]
        .map(|(name, value)| (name.into(), value.into()));
        passed_on
            .cloned()
            .chain(self.own_settings(config))
            .chain(bounds)
            .collect()
    }

    /// The CLI with `args` and exactly `env`, to run from `/` with nothing
    /// to read.
    fn command(&self, args: &[&OsStr], env: Vec<(OsString, OsString)>) -> Command {
        let mut command = Command::new(&self.setup.binary);
        command
            .args(args)
            .env_clear()
            .envs(env)
            // Not where hitch was started: a tool manager's shim would read
            // that directory's config, and a repo's may not be trusted.
            .current_dir("/")
            // Nobody answers a prompt, and setup may be reading its own
            // answers from stdin.
            .stdin(Stdio::null());
        command
    }

    /// Runs the CLI with `args` and exactly `env`, and waits for it until
    /// its time limit, then kills it.
    fn run(&self, args: &[&OsStr], env: Vec<(OsString, OsString)>) -> Result<Output, AwsError> {
        let deadline = match self.setup.limit {
            Limit::Until(deadline) => deadline,
            Limit::Each(limit) => Instant::now() + limit,
        };
        if Instant::now() >= deadline {
            return Err(took_too_long());
        }
        let mut child = self
            .command(args, env)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| self.could_not_run(&error))?;
        let (status, stdout, stderr) = match wait_until(&mut child, deadline) {
            Ok(Some(ended)) => ended,
            // Killed, then waited for, so it doesn't linger as a zombie.
            stopped => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match stopped {
                    Err(error) => self.could_not_run(&error),
                    _ => took_too_long(),
                });
            }
        };
        let received = |output: Receiver<Vec<u8>>| {
            let contents = output.recv_timeout(OUTPUT_GRACE).map_err(|_| {
                AwsError::Failed("something the AWS CLI started kept its output open".into())
            })?;
            if contents.len() as u64 > MAX_OUTPUT {
                return Err(AwsError::Failed(
                    "the AWS CLI printed more than hitch reads".into(),
                ));
            }
            Ok(contents)
        };
        Ok(Output {
            status,
            stdout: received(stdout)?,
            stderr: received(stderr)?,
        })
    }

    fn could_not_run(&self, error: &io::Error) -> AwsError {
        AwsError::Failed(format!(
            "could not run the AWS CLI at {:?}: {error}",
            self.setup.binary
        ))
    }
}

/// What a run printed, once it has ended.
type Ended = (ExitStatus, Receiver<Vec<u8>>, Receiver<Vec<u8>>);

/// Waits for `child` to end, reading what it prints meanwhile. `None` means
/// it was still running at `deadline`.
fn wait_until(child: &mut Child, deadline: Instant) -> io::Result<Option<Ended>> {
    let unreadable = || io::Error::other("its output couldn't be read");
    let stdout = read_all(child.stdout.take().ok_or_else(unreadable)?)?;
    let stderr = read_all(child.stderr.take().ok_or_else(unreadable)?)?;
    loop {
        match child.try_wait()? {
            Some(status) => return Ok(Some((status, stdout, stderr))),
            None if Instant::now() >= deadline => return Ok(None),
            None => thread::sleep(POLL_INTERVAL),
        }
    }
}

/// Reads `pipe` to its end on another thread, which sends what it read, up
/// to just over [`MAX_OUTPUT`]. It keeps reading past that, so a run that
/// prints more doesn't stall on a full pipe.
fn read_all(mut pipe: impl Read + Send + 'static) -> io::Result<Receiver<Vec<u8>>> {
    let (sender, receiver) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        let mut contents = Vec::new();
        let _ = pipe
            .by_ref()
            .take(MAX_OUTPUT + 1)
            .read_to_end(&mut contents);
        let _ = io::copy(&mut pipe, &mut io::sink());
        let _ = sender.send(contents);
    })?;
    Ok(receiver)
}

/// The version in `aws --version` output, such as
/// `aws-cli/2.44.5 Python/3.14.10 Darwin/27.2.0 exe/arm64`.
fn parse_version(stdout: &[u8]) -> Option<(u32, u32, u32)> {
    let text = std::str::from_utf8(stdout).ok()?;
    let version = text.strip_prefix("aws-cli/")?.split_whitespace().next()?;
    let mut numbers = version.split('.').map(|number| number.parse::<u32>().ok());
    let version = (numbers.next()??, numbers.next()??, numbers.next()??);
    numbers.next().is_none().then_some(version)
}

/// Why a run failed, from what it printed on stderr and how it ended.
///
/// Only messages hitch recognises are used, and of those only AWS's own
/// error code and message are shown. The rest of the CLI's text is never
/// shown: it can quote a response, and a response can hold credentials (R4).
fn failure(stderr: &[u8], status: ExitStatus, replay: Option<&str>) -> AwsError {
    let text = String::from_utf8_lossy(stderr);
    if let Some((code, message)) = service_error(&text) {
        return if code == REFUSED_TOKEN {
            AwsError::NeedsLogin
        } else {
            AwsError::Service {
                code: code.to_owned(),
                message,
            }
        };
    }
    if NEEDS_LOGIN.iter().any(|phrase| text.contains(phrase)) {
        return AwsError::NeedsLogin;
    }
    let network = NETWORK_FAILURES
        .iter()
        .find(|(phrase, _)| text.contains(phrase));
    if let Some((_, description)) = network {
        return AwsError::Failed((*description).to_owned());
    }
    let mut message = format!(
        "the AWS CLI failed with {}, and hitch doesn't show its message, which could hold a secret",
        describe(status)
    );
    if let Some(replay) = replay {
        let _ = write!(message, "; to see it, run: {replay}");
    }
    AwsError::Failed(message)
}

/// AWS's error code and message, from the CLI's report of a failed call:
/// `An error occurred (<code>) when calling the <operation> operation: <message>`,
/// with ` (reached max retries: <n>)` before the colon if it retried.
fn service_error(text: &str) -> Option<(&str, String)> {
    let (_, rest) = text.split_once("An error occurred (")?;
    let (code, rest) = rest.split_once(") when calling the ")?;
    let (_, rest) = rest.split_once(" operation")?;
    let rest = match rest.strip_prefix(" (reached max retries: ") {
        Some(retried) => retried.split_once(')')?.1,
        None => rest,
    };
    let message = rest.strip_prefix(": ")?.lines().next().unwrap_or_default();
    let is_code = !code.is_empty()
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    is_code.then(|| (code, message.chars().take(MAX_MESSAGE).collect()))
}

/// How a run ended, for a message.
fn describe(status: ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "a signal".to_owned(),
    }
}

fn took_too_long() -> AwsError {
    AwsError::Failed("the AWS CLI took too long, so hitch stopped it".into())
}

/// Output hitch couldn't parse. `what` never includes the output: it may
/// hold credentials.
fn unreadable(what: &str) -> AwsError {
    AwsError::Failed(format!("the AWS CLI printed {what} hitch couldn't read"))
}

/// A value from AWS, checked with hitch's own rules.
fn from_aws<T>(value: Result<T, InvalidValue>) -> Result<T, AwsError> {
    value.map_err(|error| AwsError::Failed(format!("AWS sent an {error}")))
}

/// A failure to hand the CLI its input file.
fn store_failed(error: impl std::fmt::Display) -> AwsError {
    AwsError::Failed(format!(
        "hitch couldn't hand the AWS CLI its input: {error}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::fs;

    use crate::creds::fake::{HOUR, at, credentials};
    use crate::test_support::{TestDir, mode, relative_from_anywhere, sso};

    /// The stand-in `aws`, which records how it was run and answers from
    /// files in its home directory.
    const FAKE_AWS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake-aws");

    /// What `aws configure export-credentials --format process` printed for
    /// a permission set (AWS CLI 2.44.5), with other values.
    const EXPORTED: &str = r#"{
  "Version": 1,
  "AccessKeyId": "ASIAfetched",
  "SecretAccessKey": "key-fetched",
  "SessionToken": "token-fetched",
  "Expiration": "2026-12-11T19:00:00+00:00"
}
"#;

    /// A home directory for the stand-in `aws`.
    struct Fake {
        dir: TestDir,
    }

    impl Fake {
        fn new() -> Self {
            let dir = TestDir::new();
            fs::create_dir(dir.path("fake-aws")).unwrap();
            Self { dir }
        }

        /// The CLI as a person at a terminal runs it, started with an
        /// environment that holds what hitch must and must not pass on.
        fn cli(&self) -> AwsCli {
            self.cli_with(Limit::Each(Duration::from_secs(20)))
        }

        fn cli_with(&self, limit: Limit) -> AwsCli {
            let env = [
                ("HOME", "/somewhere/else"),
                ("PATH", "/opt/tools/bin:/usr/bin:/bin"),
                ("TERM", "xterm"),
                ("HTTPS_PROXY", "http://proxy.example:8080"),
                ("no_proxy", "localhost"),
                ("AWS_CA_BUNDLE", "/etc/ca.pem"),
                ("AWS_PROFILE", "project"),
                ("AWS_ENDPOINT_URL", "http://127.0.0.1:1"),
                ("AWS_ENDPOINT_URL_SSO", "http://127.0.0.1:1"),
                ("AWS_ACCESS_KEY_ID", "AKIAINHERITED"),
                ("AWS_CONFIG_FILE", "/somewhere/else/config"),
                ("AWS_MAX_ATTEMPTS", "10"),
                ("PYTHONPATH", "/somewhere/else"),
            ];
            AwsCli::new(Setup {
                binary: FAKE_AWS.into(),
                home: self.dir.root().to_path_buf(),
                data_root: self.dir.path("hitch"),
                env: env
                    .into_iter()
                    .map(|(name, value)| (name.into(), value.into()))
                    .collect(),
                limit,
            })
        }

        /// Scripts what run `n` prints and returns.
        fn script(&self, n: usize, stdout: &str, stderr: &str, exit: u8) {
            let file = |kind: &str| self.dir.path(&format!("fake-aws/{kind}.{n}"));
            fs::write(file("stdout"), stdout).unwrap();
            fs::write(file("stderr"), stderr).unwrap();
            fs::write(file("exit"), exit.to_string()).unwrap();
        }

        /// Scripts run `n` to fail as the AWS CLI does, with `message`.
        fn fail(&self, n: usize, message: &str, exit: u8) {
            self.script(n, "", &format!("\naws: [ERROR]: {message}\n"), exit);
        }

        fn recorded(&self, kind: &str, n: usize) -> String {
            let path = self.dir.path(&format!("fake-aws/{kind}.{n}"));
            fs::read_to_string(&path).unwrap_or_else(|_| panic!("no {path:?}"))
        }

        /// Run `n`'s arguments.
        fn args(&self, n: usize) -> Vec<String> {
            self.recorded("args", n)
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// Run `n`'s environment.
        fn env(&self, n: usize) -> Vec<String> {
            self.recorded("env", n).lines().map(str::to_owned).collect()
        }

        /// How many times the stand-in has run.
        fn runs(&self) -> usize {
            fs::read_to_string(self.dir.path("fake-aws/count"))
                .map_or(0, |count| count.trim().parse().unwrap())
        }

        fn home(&self) -> String {
            self.dir.root().display().to_string()
        }
    }

    /// The environment every bounded run gets, for a home directory at
    /// `home` and a CLI config file at `config`, sorted by name.
    fn strict_env(home: &str, config: &str) -> Vec<String> {
        vec![
            "AWS_CA_BUNDLE=/etc/ca.pem".to_owned(),
            "AWS_CLI_AUTO_PROMPT=off".to_owned(),
            format!("AWS_CONFIG_FILE={config}"),
            "AWS_EC2_METADATA_DISABLED=true".to_owned(),
            "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true".to_owned(),
            "AWS_MAX_ATTEMPTS=3".to_owned(),
            "AWS_PAGER=".to_owned(),
            "AWS_RETRY_MODE=standard".to_owned(),
            "AWS_SHARED_CREDENTIALS_FILE=/dev/null".to_owned(),
            format!("HOME={home}"),
            "HTTPS_PROXY=http://proxy.example:8080".to_owned(),
            "PATH=/usr/bin:/bin".to_owned(),
            "no_proxy=localhost".to_owned(),
        ]
    }

    /// hitch's own description of a failure.
    fn failed(error: AwsError) -> String {
        match error {
            AwsError::Failed(message) => message,
            error => panic!("expected hitch's own description, not {error:?}"),
        }
    }

    fn service(code: &str, message: &str) -> AwsError {
        AwsError::Service {
            code: code.into(),
            message: message.into(),
        }
    }

    // --- getting credentials ---

    #[test]
    fn exporting_credentials_runs_the_cli_with_only_hitchs_environment() {
        let fake = Fake::new();
        fake.script(1, EXPORTED, "", 0);
        let config = fake.dir.path("generated config");
        fs::write(&config, "[profile permission-set]\n").unwrap();

        assert_eq!(
            fake.cli().export_credentials(&config, "permission-set"),
            Ok(credentials("fetched", at(HOUR)))
        );
        assert_eq!(
            fake.args(1),
            [
                "configure",
                "export-credentials",
                "--profile",
                "permission-set",
                "--format",
                "process",
                "--cli-connect-timeout",
                "3",
                "--cli-read-timeout",
                "5",
            ]
        );
        // Nothing inherited but the proxy and certificate variables: not the
        // endpoint, profile, keys or config file hitch was started with, and
        // not the person's retry setting, which would stretch a hung call
        // past Claude Code's limit.
        assert_eq!(
            fake.env(1),
            strict_env(&fake.home(), config.to_str().unwrap())
        );
        // Not the directory hitch was started in, where a tool manager's
        // shim would read the repo's own config.
        assert_eq!(fake.recorded("cwd", 1), "/\n");
        assert_eq!(fake.recorded("config", 1), "[profile permission-set]\n");
    }

    #[test]
    fn exported_credentials_may_carry_fields_hitch_doesnt_use() {
        let fake = Fake::new();
        let with_account = EXPORTED.replace(
            "\"Version\": 1,",
            "\"Version\": 1,\n  \"AccountId\": \"111122223333\",",
        );
        fake.script(1, &with_account, "", 0);
        assert_eq!(
            fake.cli().export_credentials(Path::new("/c"), "p"),
            Ok(credentials("fetched", at(HOUR)))
        );
    }

    #[test]
    fn exported_credentials_hitch_cant_read_are_refused_without_quoting_them() {
        let cases = [
            String::new(),
            "not json secret-value".to_owned(),
            "{}".to_owned(),
            EXPORTED.replace("\"Version\": 1", "\"Version\": 2"),
            EXPORTED.replace("  \"SessionToken\": \"token-fetched\",\n", ""),
            // Long-term keys have no expiry; hitch only hands out temporary ones.
            EXPORTED.replace(",\n  \"Expiration\": \"2026-12-11T19:00:00+00:00\"", ""),
            EXPORTED.replace("2026-12-11T19:00:00+00:00", "soon secret-value"),
            EXPORTED.replace("\"ASIAfetched\"", "42"),
        ];
        for (index, output) in cases.iter().enumerate() {
            let fake = Fake::new();
            fake.script(1, output, "", 0);
            let message = failed(
                fake.cli()
                    .export_credentials(Path::new("/c"), "p")
                    .unwrap_err(),
            );
            assert_eq!(
                message, "the AWS CLI printed credentials hitch couldn't read",
                "case {index}"
            );
        }
    }

    #[test]
    fn a_missing_or_unusable_sign_in_needs_a_login() {
        // Each as AWS CLI 2.44.5 reported it: no token file; an expired
        // token that couldn't be renewed; a token the portal refused.
        for message in [
            "Error loading SSO Token: Token for work does not exist",
            "Error when retrieving token from sso: Token has expired and refresh failed",
            "The SSO session associated with this profile has expired or is otherwise invalid. \
             To refresh this SSO session run aws sso login with the corresponding profile.",
        ] {
            let fake = Fake::new();
            fake.fail(1, message, 255);
            assert_eq!(
                fake.cli().export_credentials(Path::new("/c"), "p"),
                Err(AwsError::NeedsLogin),
                "{message}"
            );
        }
    }

    #[test]
    fn an_error_from_aws_is_reported_by_its_code_and_message() {
        let fake = Fake::new();
        fake.fail(
            1,
            "An error occurred (ForbiddenException) when calling the GetRoleCredentials \
             operation: No access",
            254,
        );
        fake.fail(
            2,
            "An error occurred (TooManyRequestsException) when calling the \
             GetRoleCredentials operation (reached max retries: 2): Rate exceeded",
            254,
        );
        let cli = fake.cli();
        let error = || cli.export_credentials(Path::new("/c"), "p").unwrap_err();
        assert_eq!(error(), service("ForbiddenException", "No access"));
        assert_eq!(
            error(),
            service("TooManyRequestsException", "Rate exceeded")
        );
    }

    #[test]
    fn the_version_is_checked_by_running_the_cli_once() {
        // Setup checks it, and the launch that follows checks it again.
        let fake = Fake::new();
        fake.script(
            1,
            "aws-cli/2.12.0 Python/3.11.4 Darwin/22.5.0 exe/x86_64\n",
            "",
            0,
        );
        fake.script(
            2,
            "aws-cli/2.44.5 Python/3.14.10 Darwin/27.2.0 exe/arm64\n",
            "",
            0,
        );
        let cli = fake.cli();
        let first = cli.check_version();
        assert!(first.is_err());
        assert_eq!(cli.check_version(), first);
        assert_eq!(fake.runs(), 1);
    }

    #[test]
    fn a_long_message_from_aws_is_cut_short() {
        let fake = Fake::new();
        let long = "x".repeat(MAX_MESSAGE + 50);
        fake.fail(
            1,
            &format!(
                "An error occurred (Bad) when calling the GetRoleCredentials operation: {long}"
            ),
            254,
        );
        let error = fake.cli().export_credentials(Path::new("/c"), "p");
        assert_eq!(error, Err(service("Bad", &"x".repeat(MAX_MESSAGE))));
    }

    #[test]
    fn more_output_than_hitch_reads_is_an_error() {
        let fake = Fake::new();
        let size = usize::try_from(MAX_OUTPUT).unwrap() + 1;
        fake.script(1, &"x".repeat(size), "", 0);
        let error = fake.cli().export_credentials(Path::new("/c"), "p");
        assert_eq!(
            failed(error.unwrap_err()),
            "the AWS CLI printed more than hitch reads"
        );
    }

    #[test]
    fn a_refused_role_is_not_a_reason_to_log_in() {
        // A login wouldn't help, and at launch it would open a browser.
        let fake = Fake::new();
        fake.fail(
            1,
            "An error occurred (AccessDenied) when calling the AssumeRole operation: \
             User is not authorized to perform: sts:AssumeRole",
            254,
        );
        assert_matches!(
            fake.cli().export_credentials(Path::new("/c"), "p"),
            Err(AwsError::Service { .. })
        );
    }

    #[test]
    fn network_failures_are_described_without_the_clis_text() {
        // Each as AWS CLI 2.44.5 reported it. The text can hold a proxy's
        // password, so hitch says what happened in its own words.
        let cases = [
            (
                "Could not connect to the endpoint URL: \"https://portal.sso.us-east-1.amazonaws.com/federation/credentials\"",
                "the AWS CLI could not connect to AWS",
            ),
            (
                "Failed to connect to proxy URL: \"http://user:secret-value@proxy.example:8080\"",
                "the AWS CLI could not connect to the proxy",
            ),
            (
                "Connect timeout on endpoint URL: \"https://sts.us-west-2.amazonaws.com/\"",
                "the AWS CLI timed out connecting to AWS",
            ),
            (
                "Read timeout on endpoint URL: \"https://sts.us-west-2.amazonaws.com/\"",
                "the AWS CLI timed out waiting for AWS to answer",
            ),
            (
                "SSL validation failed for https://sts.us-west-2.amazonaws.com/ [SSL: CERTIFICATE_VERIFY_FAILED]",
                "the AWS CLI could not verify AWS's certificate",
            ),
        ];
        for (message, expected) in cases {
            let fake = Fake::new();
            fake.fail(1, message, 255);
            let error = fake
                .cli()
                .export_credentials(Path::new("/c"), "p")
                .unwrap_err();
            assert_eq!(failed(error), expected);
        }
    }

    #[test]
    fn an_error_hitch_doesnt_recognise_is_reported_by_exit_status_alone() {
        // The CLI's text can quote a response, and a response can hold
        // credentials (R4).
        let fake = Fake::new();
        fake.script(
            1,
            "",
            "\naws: [ERROR]: Unable to parse response, invalid JSON received:\n\
             b'{\"secretAccessKey\": \"secret-value\"'\n",
            255,
        );
        let config = fake.dir.path("config");
        let message = failed(
            fake.cli()
                .export_credentials(&config, "chained")
                .unwrap_err(),
        );
        assert!(!message.contains("secret-value"), "{message}");
        assert!(
            message.starts_with("the AWS CLI failed with exit status 255"),
            "{message}"
        );
        // It says how to see the CLI's own message.
        assert!(
            message.contains(&format!(
                "AWS_CONFIG_FILE={config:?} {FAKE_AWS:?} configure export-credentials \
                 --profile chained"
            )),
            "{message}"
        );
    }

    #[test]
    fn a_cli_that_isnt_there_is_an_error_naming_it() {
        let fake = Fake::new();
        let mut cli = fake.cli();
        cli.setup.binary = fake.dir.path("no/aws");
        let message = failed(cli.export_credentials(Path::new("/c"), "p").unwrap_err());
        assert!(
            message.starts_with("could not run the AWS CLI at ") && message.contains("no/aws"),
            "{message}"
        );
    }

    // --- time limits ---

    #[test]
    fn a_run_that_outlasts_its_limit_is_killed() {
        let fake = Fake::new();
        fs::write(fake.dir.path("fake-aws/hang"), "").unwrap();
        let started = Instant::now();
        let cli = fake.cli_with(Limit::Each(Duration::from_millis(300)));
        let message = failed(cli.export_credentials(Path::new("/c"), "p").unwrap_err());
        assert_eq!(message, "the AWS CLI took too long, so hitch stopped it");
        let took = started.elapsed();
        assert!(
            (Duration::from_millis(300)..Duration::from_secs(10)).contains(&took),
            "{took:?}"
        );
    }

    #[test]
    fn every_run_shares_one_deadline_when_hitch_has_one() {
        let fake = Fake::new();
        fake.script(1, EXPORTED, "", 0);
        let cli = fake.cli_with(Limit::Until(Instant::now() + Duration::from_secs(20)));
        assert!(cli.export_credentials(Path::new("/c"), "p").is_ok());

        // Once the deadline has passed, nothing runs at all.
        let cli = fake.cli_with(Limit::Until(Instant::now()));
        let message = failed(cli.export_credentials(Path::new("/c"), "p").unwrap_err());
        assert_eq!(message, "the AWS CLI took too long, so hitch stopped it");
        assert_eq!(fake.runs(), 1);
    }

    // --- the identity check ---

    #[test]
    fn the_identity_call_signs_with_exactly_the_given_credentials() {
        let fake = Fake::new();
        // As AWS CLI 2.44.5 printed it.
        fake.script(
            1,
            r#"{
    "UserId": "AROAFAKE:first.last",
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_0123456789abcdef/first.last"
}
"#,
            "",
            0,
        );
        let region = Region::parse("us-west-2").unwrap();
        let identity = fake
            .cli()
            .get_caller_identity(&region, &credentials("fetched", at(HOUR)))
            .unwrap();

        assert_eq!(identity.account, "111122223333");
        assert_eq!(
            identity.arn,
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_0123456789abcdef/first.last"
        );
        assert_eq!(
            fake.args(1),
            [
                "sts",
                "get-caller-identity",
                "--region",
                "us-west-2",
                "--output",
                "json",
                "--cli-connect-timeout",
                "3",
                "--cli-read-timeout",
                "5",
            ]
        );
        // The credentials go in the environment, never the arguments (R4),
        // and no config file's profile can stand in for them.
        let mut expected = strict_env(&fake.home(), "/dev/null");
        expected.extend([
            "AWS_ACCESS_KEY_ID=ASIAfetched".to_owned(),
            "AWS_SECRET_ACCESS_KEY=key-fetched".to_owned(),
            "AWS_SESSION_TOKEN=token-fetched".to_owned(),
        ]);
        expected.sort();
        assert_eq!(fake.env(1), expected);
    }

    #[test]
    fn an_identity_hitch_cant_read_is_an_error() {
        for output in ["", "{}", r#"{"Account": "111122223333"}"#, "[1]"] {
            let fake = Fake::new();
            fake.script(1, output, "", 0);
            let region = Region::parse("us-west-2").unwrap();
            let error = fake
                .cli()
                .get_caller_identity(&region, &credentials("fetched", at(HOUR)))
                .unwrap_err();
            assert_eq!(
                failed(error),
                "the AWS CLI printed an identity hitch couldn't read",
                "{output}"
            );
        }
    }

    // --- signing in ---

    #[test]
    fn signing_in_runs_the_clis_login_for_the_session() {
        let fake = Fake::new();
        let config = fake.dir.path("config");
        fs::write(&config, "[sso-session work]\n").unwrap();
        assert_eq!(fake.cli().sso_login(&config, &sso("work")), Ok(()));

        assert_eq!(fake.args(1), ["sso", "login", "--sso-session", "work"]);
        assert_eq!(fake.recorded("cwd", 1), "/\n");
        // The person's environment, so the CLI can open their browser, but
        // with nothing that chooses another config, identity or endpoint.
        assert_eq!(
            fake.env(1),
            [
                "AWS_CA_BUNDLE=/etc/ca.pem".to_owned(),
                format!("AWS_CONFIG_FILE={}", config.display()),
                "AWS_EC2_METADATA_DISABLED=true".to_owned(),
                "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS=true".to_owned(),
                "AWS_SHARED_CREDENTIALS_FILE=/dev/null".to_owned(),
                format!("HOME={}", fake.home()),
                "HTTPS_PROXY=http://proxy.example:8080".to_owned(),
                "PATH=/opt/tools/bin:/usr/bin:/bin".to_owned(),
                "PYTHONPATH=/somewhere/else".to_owned(),
                "TERM=xterm".to_owned(),
                "no_proxy=localhost".to_owned(),
            ]
        );
    }

    #[test]
    fn a_sign_in_has_no_time_limit() {
        // A person may take a while in the browser.
        let fake = Fake::new();
        let cli = fake.cli_with(Limit::Until(Instant::now()));
        assert_eq!(cli.sso_login(Path::new("/c"), &sso("work")), Ok(()));
    }

    #[test]
    fn a_sign_in_that_fails_is_reported_by_exit_status() {
        let fake = Fake::new();
        fake.script(1, "", "", 255);
        let error = fake
            .cli()
            .sso_login(Path::new("/c"), &sso("work"))
            .unwrap_err();
        assert_eq!(
            failed(error),
            "the AWS CLI's sign-in didn't finish (exit status 255)"
        );
    }

    // --- listing, for setup ---

    #[test]
    fn listing_accounts_hands_the_token_over_in_a_private_file() {
        let fake = Fake::new();
        // As AWS CLI 2.44.5 printed it.
        fake.script(
            1,
            r#"{
    "accountList": [
        {"accountId": "111122223333", "accountName": "Apollo", "emailAddress": "aws@example.com"},
        {"accountId": "444455556666"}
    ]
}
"#,
            "",
            0,
        );
        let region = Region::parse("us-east-1").unwrap();
        let accounts = fake
            .cli()
            .list_accounts(&region, &SecretString::new("access-1"))
            .unwrap();

        let ids: Vec<(&str, &str)> = accounts
            .iter()
            .map(|account| (account.id.as_str(), account.name.as_str()))
            .collect();
        assert_eq!(ids, [("111122223333", "Apollo"), ("444455556666", "")]);

        let args = fake.args(1);
        let input = args[5].strip_prefix("file://").unwrap().to_owned();
        assert_eq!(
            args,
            [
                "sso",
                "list-accounts",
                "--region",
                "us-east-1",
                "--cli-input-json",
                &format!("file://{input}"),
                "--output",
                "json",
                "--cli-connect-timeout",
                "3",
                "--cli-read-timeout",
                "5",
            ]
        );
        // The token is never an argument (R4). Its file is hitch's own,
        // private (R3), and gone once the CLI has read it.
        assert_eq!(fake.recorded("input", 1), r#"{"accessToken":"access-1"}"#);
        assert!(input.starts_with(&format!("{}/hitch/tmp/", fake.home())));
        assert!(!Path::new(&input).exists());
        assert_eq!(mode(&fake.dir.path("hitch/tmp")), 0o700);
        assert_eq!(fake.env(1), strict_env(&fake.home(), "/dev/null"));
    }

    #[test]
    fn the_tokens_file_is_deleted_when_the_listing_fails() {
        let fake = Fake::new();
        fake.fail(1, "something new", 255);
        let region = Region::parse("us-east-1").unwrap();
        assert!(
            fake.cli()
                .list_accounts(&region, &SecretString::new("access-1"))
                .is_err()
        );
        let left: Vec<_> = fs::read_dir(fake.dir.path("hitch/tmp")).unwrap().collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn listing_permission_sets_names_the_account() {
        let fake = Fake::new();
        // As AWS CLI 2.44.5 printed it.
        fake.script(
            1,
            r#"{"roleList": [{"roleName": "ApolloAgent", "accountId": "111122223333"}, {"roleName": "Other", "accountId": "111122223333"}]}"#,
            "",
            0,
        );
        let region = Region::parse("us-east-1").unwrap();
        let account = AccountId::parse("111122223333").unwrap();
        let roles = fake
            .cli()
            .list_account_roles(&region, &SecretString::new("access-1"), &account)
            .unwrap();

        let names: Vec<&str> = roles.iter().map(PermissionSetName::as_str).collect();
        assert_eq!(names, ["ApolloAgent", "Other"]);
        assert_eq!(
            fake.args(1)[..4],
            ["sso", "list-account-roles", "--region", "us-east-1"]
        );
        assert_eq!(
            fake.recorded("input", 1),
            r#"{"accessToken":"access-1","accountId":"111122223333"}"#
        );
    }

    #[test]
    fn a_token_the_portal_refuses_needs_a_login() {
        // As AWS CLI 2.44.5 reported it.
        let fake = Fake::new();
        fake.fail(
            1,
            "An error occurred (UnauthorizedException) when calling the ListAccounts \
             operation: Session token not found or invalid",
            254,
        );
        let region = Region::parse("us-east-1").unwrap();
        assert_eq!(
            fake.cli()
                .list_accounts(&region, &SecretString::new("access-1")),
            Err(AwsError::NeedsLogin)
        );
    }

    #[test]
    fn listed_values_must_pass_hitchs_own_rules() {
        // They go into the config file and onto the terminal.
        let region = Region::parse("us-east-1").unwrap();
        let token = SecretString::new("access-1");
        let fake = Fake::new();
        fake.script(1, r#"{"accountList": [{"accountId": "12345"}]}"#, "", 0);
        fake.script(2, r#"{"roleList": [{"roleName": "bad name"}]}"#, "", 0);
        fake.script(3, r#"{"accounts": []}"#, "", 0);

        let cli = fake.cli();
        let message = failed(cli.list_accounts(&region, &token).unwrap_err());
        assert!(
            message.starts_with("AWS sent an invalid account ID"),
            "{message}"
        );
        let account = AccountId::parse("111122223333").unwrap();
        let message = failed(
            cli.list_account_roles(&region, &token, &account)
                .unwrap_err(),
        );
        assert!(
            message.starts_with("AWS sent an invalid role name"),
            "{message}"
        );
        let message = failed(cli.list_accounts(&region, &token).unwrap_err());
        assert_eq!(message, "the AWS CLI printed a list hitch couldn't read");
    }

    // --- finding and checking the CLI ---

    #[test]
    fn the_cli_is_the_first_aws_on_path() {
        let dir = TestDir::new();
        for bin in ["first", "second"] {
            fs::create_dir(dir.path(bin)).unwrap();
        }
        fs::write(dir.path("second/aws"), "").unwrap();
        let path_var = |dirs: &[&str]| {
            let dirs: Vec<String> = dirs
                .iter()
                .map(|bin| dir.path(bin).display().to_string())
                .collect();
            OsString::from(dirs.join(":"))
        };

        assert_eq!(
            find(Some(&path_var(&["missing", "first", "second"]))),
            Some(dir.path("second/aws"))
        );
        fs::write(dir.path("first/aws"), "").unwrap();
        assert_eq!(
            find(Some(&path_var(&["first", "second"]))),
            Some(dir.path("first/aws"))
        );
        // A directory called `aws` isn't it.
        fs::remove_file(dir.path("first/aws")).unwrap();
        fs::create_dir(dir.path("first/aws")).unwrap();
        assert_eq!(
            find(Some(&path_var(&["first", "second"]))),
            Some(dir.path("second/aws"))
        );
        assert_eq!(find(Some(&path_var(&["missing"]))), None);
        assert_eq!(find(None), None);
    }

    #[test]
    fn relative_path_directories_are_never_searched() {
        // The path is used later, from `/`.
        let dir = TestDir::new();
        fs::write(dir.path("aws"), "").unwrap();
        let relative = relative_from_anywhere(dir.root());
        assert!(Path::new(&relative).join("aws").is_file());
        assert_eq!(find(Some(OsStr::new(&relative))), None);
    }

    #[test]
    fn a_recent_cli_passes_the_version_check() {
        for version in [
            "aws-cli/2.44.5 Python/3.14.10 Darwin/27.2.0 exe/arm64\n",
            "aws-cli/2.13.0 Python/3.11.4 Linux/6.1.0 exe/x86_64.ubuntu.22\n",
            "aws-cli/3.0.1\n",
        ] {
            let fake = Fake::new();
            fake.script(1, version, "", 0);
            assert_eq!(fake.cli().check_version(), Ok(()), "{version}");
            assert_eq!(fake.args(1), ["--version"]);
            assert_eq!(fake.env(1), strict_env(&fake.home(), "/dev/null"));
        }
    }

    #[test]
    fn an_old_cli_is_refused_with_its_version() {
        // 2.12 lacks the setting that keeps calls on AWS's endpoints (R8),
        // and version 1 lacks `export-credentials`.
        for (version, shown) in [
            (
                "aws-cli/2.12.7 Python/3.11.4 Darwin/22.5.0 exe/x86_64\n",
                "2.12.7",
            ),
            (
                "aws-cli/1.44.0 Python/3.12.1 Linux/6.1.0 botocore/1.42.0\n",
                "1.44.0",
            ),
        ] {
            let fake = Fake::new();
            fake.script(1, version, "", 0);
            let message = failed(fake.cli().check_version().unwrap_err());
            assert_eq!(
                message,
                format!(
                    "the AWS CLI at {FAKE_AWS:?} is version {shown}; \
                     hitch needs 2.13.0 or later"
                )
            );
        }
    }

    #[test]
    fn something_that_isnt_the_aws_cli_is_refused() {
        for (output, exit) in [
            ("", 0),
            ("mise ERROR Config files are not trusted\n", 1),
            ("aws-cli/two Python/3\n", 0),
            ("aws-cli/2.44 Python/3\n", 0),
            ("git version 2.50.0\n", 0),
        ] {
            let fake = Fake::new();
            fake.script(1, output, "", exit);
            let message = failed(fake.cli().check_version().unwrap_err());
            assert_eq!(
                message,
                format!("{FAKE_AWS:?} didn't answer \"--version\" as the AWS CLI does"),
                "{output:?}"
            );
        }
    }
}
