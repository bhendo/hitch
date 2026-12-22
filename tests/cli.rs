//! End-to-end tests of the hitch binary.
//!
//! Each test runs the built binary with a cleared environment and a fresh
//! home directory under the system temp directory, so nothing touches the
//! real home directory, `~/.aws` or the keychain (R9). hitch reaches AWS
//! only by running the AWS CLI, and the only `aws` these tests can run is
//! the stand-in `tests/fake-aws`, which prints what a test scripted and
//! records how it was run. The credential logic itself is tested against a
//! fake in `cli.rs` and `creds.rs`.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const CONFIG: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.dev]
"#;

/// Cached credentials that are fresh until 2099.
const FRESH_CREDENTIALS: &str = r#"{"Version":1,"AccessKeyId":"access-1","SecretAccessKey":"fake-secret-key","SessionToken":"token-1","Expiration":"2099-01-01T00:00:00Z"}"#;

/// The same credentials as `aws configure export-credentials --format
/// process` prints them: its time has an offset.
const EXPORTED_CREDENTIALS: &str = r#"{
  "Version": 1,
  "AccessKeyId": "access-1",
  "SecretAccessKey": "fake-secret-key",
  "SessionToken": "token-1",
  "Expiration": "2099-01-01T00:00:00+00:00"
}
"#;

/// What `aws --version` printed for AWS CLI 2.44.5.
const VERSION: &str = "aws-cli/2.44.5 Python/3.14.10 Darwin/27.2.0 exe/arm64\n";

/// What `aws sts get-caller-identity` prints for `apollo`'s role.
const APOLLO_IDENTITY: &str = r#"{
    "UserId": "AROAEXAMPLE:jane@example.com",
    "Account": "111122223333",
    "Arn": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_0123456789abcdef/jane@example.com"
}
"#;

/// The AWS CLI's token file for `work`, valid until 2099, as the CLI writes
/// it. Its name is the SHA-1 of the session's name.
const TOKEN_FILE: &str = ".aws/sso/cache/e274eeff768c6396088ec6eb091f4bf4d47ab1e0.json";
const TOKEN: &str = r#"{"startUrl": "https://example.awsapps.com/start", "region": "us-east-1", "accessToken": "fake-access-token", "expiresAt": "2099-01-01T00:00:00Z", "clientId": "fake-client-id", "clientSecret": "fake-client-secret", "registrationExpiresAt": "2099-01-01T00:00:00Z", "refreshToken": "fake-refresh-token"}"#;

/// What hitch kept for `work` before it shared the AWS CLI's sign-in.
const OLD_TOKENS: &str = r#"{"start_url":"https://example.awsapps.com/start"}"#;

/// A Claude Code stand-in that reports its process ID, arguments and
/// environment, one per line. It uses absolute paths, because `PATH` holds
/// only the sandbox's `bin`.
const FAKE_CLAUDE: &str = r#"#!/bin/sh
echo "pid=$$"
for arg in "$@"; do echo "arg=$arg"; done
/usr/bin/env | while IFS= read -r line; do echo "env=$line"; done
"#;

/// The closed port the proxy variables point at: a backstop, should
/// anything reach for the network.
const NO_NETWORK: &str = "http://127.0.0.1:9";

/// A fresh directory holding a home directory and a `bin` directory, removed
/// on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "hitch-cli-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        fs::create_dir(path.join("home")).unwrap();
        fs::create_dir(path.join("bin")).unwrap();
        Self(path)
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    fn home(&self) -> PathBuf {
        self.path("home")
    }

    /// The default config file, under the home directory.
    fn config_file(&self) -> PathBuf {
        self.home().join(".config/hitch/config.toml")
    }

    /// The default data root, under the home directory.
    fn data_root(&self) -> PathBuf {
        self.home().join(".local/share/hitch")
    }

    fn write_config(&self, text: &str) {
        write_config_at(&self.config_file(), text);
    }

    fn install_fake_claude(&self) {
        let path = self.path("bin/claude");
        fs::write(&path, FAKE_CLAUDE).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The stand-in AWS CLI's path on the sandbox's `PATH`.
    fn aws(&self) -> PathBuf {
        self.path("bin/aws")
    }

    /// Puts the stand-in AWS CLI on the sandbox's `PATH`.
    fn install_fake_aws(&self) {
        let fake = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake-aws");
        fs::copy(fake, self.aws()).unwrap();
        fs::set_permissions(self.aws(), fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Scripts the stand-in AWS CLI's runs, in order: what each prints on
    /// stdout and stderr, and its exit status.
    fn script_aws(&self, runs: &[(&str, &str, i32)]) {
        let dir = self.home().join("fake-aws");
        fs::create_dir_all(&dir).unwrap();
        for (index, (stdout, stderr, exit)) in runs.iter().enumerate() {
            let n = index + 1;
            fs::write(dir.join(format!("stdout.{n}")), stdout).unwrap();
            fs::write(dir.join(format!("stderr.{n}")), stderr).unwrap();
            fs::write(dir.join(format!("exit.{n}")), exit.to_string()).unwrap();
        }
    }

    /// How many times the stand-in AWS CLI was run.
    fn aws_runs(&self) -> usize {
        let count = fs::read_to_string(self.home().join("fake-aws/count"));
        count.map_or(0, |count| count.trim().parse().unwrap())
    }

    /// What the stand-in AWS CLI recorded as `what` of its run `n`.
    fn aws_run(&self, n: usize, what: &str) -> String {
        let file = self.home().join(format!("fake-aws/{what}.{n}"));
        fs::read_to_string(&file).unwrap_or_else(|error| panic!("{file:?}: {error}"))
    }

    /// The arguments of the stand-in AWS CLI's run `n`.
    fn aws_args(&self, n: usize) -> Vec<String> {
        self.aws_run(n, "args").lines().map(str::to_owned).collect()
    }

    /// The environment of the stand-in AWS CLI's run `n`.
    fn aws_env(&self, n: usize) -> BTreeMap<String, String> {
        self.aws_run(n, "env")
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    /// hitch, run with a home directory, the proxy backstop, and a `PATH`
    /// of only the sandbox's `bin`, so no real harness can be started.
    fn hitch(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hitch"));
        command
            .args(args)
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", self.path("bin"))
            .env("HTTPS_PROXY", NO_NETWORK)
            .env("https_proxy", NO_NETWORK)
            .env("ALL_PROXY", NO_NETWORK)
            .stdin(Stdio::null());
        command
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_config_at(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// Writes `contents` to `relative` under `root` the way hitch's store does:
/// owner-only directories and file.
fn write_private(root: &Path, relative: &str, contents: &str) {
    let path = root.join(relative);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    file.write_all(contents.as_bytes()).unwrap();
}

fn run(command: &mut Command) -> Output {
    command.output().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// What the fake Claude Code reported.
struct Report {
    pid: u32,
    args: Vec<String>,
    env: BTreeMap<String, String>,
}

impl Report {
    fn parse(output: &str) -> Self {
        let mut pid = None;
        let mut args = Vec::new();
        let mut env = BTreeMap::new();
        for line in output.lines() {
            if let Some(value) = line.strip_prefix("pid=") {
                pid = Some(value.parse().unwrap());
            } else if let Some(value) = line.strip_prefix("arg=") {
                args.push(value.to_owned());
            } else if let Some(value) = line.strip_prefix("env=") {
                let (name, value) = value.split_once('=').unwrap();
                env.insert(name.to_owned(), value.to_owned());
            }
        }
        Self {
            pid: pid.unwrap(),
            args,
            env,
        }
    }
}

#[test]
fn a_dev_launch_replaces_hitch_with_the_harness() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();

    let child = sandbox
        .hitch(&["dev", "claude", "--resume", "a  b"])
        .env("AWS_PROFILE", "mine")
        .env("CLAUDE_CONFIG_DIR", "/elsewhere")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = child.id();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{}", stderr(&output));

    let report = Report::parse(&stdout(&output));
    // The same process: hitch replaced itself rather than starting a child.
    assert_eq!(report.pid, pid);
    assert_eq!(report.args, ["--resume", "a  b"]);
    let claude_dir = sandbox.data_root().join("contexts/dev/claude");
    assert_eq!(
        report.env.get("CLAUDE_CONFIG_DIR").map(String::as_str),
        claude_dir.to_str()
    );
    assert_eq!(report.env.get("HITCH_CONTEXT").unwrap(), "dev");
    // A dev context leaves the shell's AWS variables alone.
    assert_eq!(report.env.get("AWS_PROFILE").unwrap(), "mine");
    let mode = fs::symlink_metadata(&claude_dir)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn a_context_that_ignores_repo_settings_starts_claude_with_only_user_settings() {
    let sandbox = Sandbox::new();
    sandbox.write_config("[contexts.dev]\nignore_repo_settings = true\n");
    sandbox.install_fake_claude();

    let output = run(&mut sandbox.hitch(&["dev", "claude", "--resume", "x"]));
    assert!(output.status.success(), "{}", stderr(&output));
    let report = Report::parse(&stdout(&output));
    assert_eq!(report.args, ["--setting-sources", "user", "--resume", "x"]);

    // Its own `--setting-sources` would replace hitch's.
    let output = run(&mut sandbox.hitch(&["dev", "claude", "--setting-sources=project"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    assert_eq!(
        stderr(&output),
        "hitch: context \"dev\" sets ignore_repo_settings, so hitch passes --setting-sources \
         to claude itself; remove it from the command line\n"
    );
}

#[test]
fn a_new_context_starts_from_the_linked_baseline_and_its_settings_are_checked() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();
    // The baseline lives in a dotfiles repository and is linked into place.
    let dotfiles = sandbox.path("dotfiles/claude");
    fs::create_dir_all(&dotfiles).unwrap();
    fs::write(dotfiles.join("settings.json"), r#"{"theme": "dark"}"#).unwrap();
    std::os::unix::fs::symlink(&dotfiles, sandbox.home().join(".config/hitch/claude")).unwrap();

    let output = run(&mut sandbox.hitch(&["dev", "claude"]));
    assert!(output.status.success(), "{}", stderr(&output));
    let settings = sandbox
        .data_root()
        .join("contexts/dev/claude/settings.json");
    assert!(fs::symlink_metadata(&settings).unwrap().is_file());
    assert_eq!(
        fs::read_to_string(&settings).unwrap(),
        r#"{"theme": "dark"}"#
    );

    // Claude Code later switches the context to Bedrock by hand; the next
    // launch refuses, and the baseline is untouched.
    fs::write(&settings, r#"{"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}"#).unwrap();
    let output = run(&mut sandbox.hitch(&["dev", "claude"]));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("overrides what hitch sets up (env.CLAUDE_CODE_USE_BEDROCK)"),
        "{}",
        stderr(&output)
    );
    assert_eq!(stdout(&output), "");
    assert_eq!(
        fs::read_to_string(dotfiles.join("settings.json")).unwrap(),
        r#"{"theme": "dark"}"#
    );
}

#[test]
fn a_harness_that_cant_be_started_is_reported() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    // No fake `claude` on PATH.

    let output = run(&mut sandbox.hitch(&["dev", "claude"]));
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).starts_with("hitch: could not start \"claude\": "),
        "{}",
        stderr(&output)
    );
}

/// The arguments of `hitch creds apollo` with these locations, the sandbox's
/// AWS CLI and its home directory.
fn creds_args(sandbox: &Sandbox, config_file: &Path, data_root: &Path) -> Vec<String> {
    let text = |path: &Path| path.to_str().unwrap().to_owned();
    vec![
        "creds".into(),
        "apollo".into(),
        "--config-file".into(),
        text(config_file),
        "--data-dir".into(),
        text(data_root),
        "--aws-cli".into(),
        text(&sandbox.aws()),
        "--home".into(),
        text(&sandbox.home()),
    ]
}

/// `hitch creds apollo` with the default locations.
fn default_creds_args(sandbox: &Sandbox) -> Vec<String> {
    creds_args(sandbox, &sandbox.config_file(), &sandbox.data_root())
}

/// A config file and data root away from the default locations, with
/// spaces in their paths, holding fresh cached credentials for `apollo`.
/// Returns the arguments of the matching `hitch creds` command.
fn creds_setup(sandbox: &Sandbox) -> Vec<String> {
    let config_file = sandbox.path("my config/config.toml");
    let data_root = sandbox.path("my data/hitch");
    write_config_at(&config_file, CONFIG);
    write_private(
        &data_root,
        "contexts/apollo/aws/creds/default.json",
        FRESH_CREDENTIALS,
    );
    creds_args(sandbox, &config_file, &data_root)
}

fn strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

#[test]
fn hitch_creds_prints_cached_credentials_from_the_locations_it_is_given() {
    let sandbox = Sandbox::new();
    sandbox.install_fake_aws();
    let args = creds_setup(&sandbox);
    // Nothing is at the default locations, so the output can only come from
    // the ones on the command line.
    let output = run(&mut sandbox.hitch(&strs(&args)));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), format!("{FRESH_CREDENTIALS}\n"));
    assert_eq!(stderr(&output), "");
    // Fresh credentials need no AWS CLI.
    assert_eq!(sandbox.aws_runs(), 0);
}

#[test]
fn hitch_creds_gets_new_credentials_from_the_aws_cli_and_caches_them() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_aws();
    sandbox.script_aws(&[(EXPORTED_CREDENTIALS, "", 0)]);

    // The harness's environment, which a repo's settings can add to.
    let output = run(sandbox
        .hitch(&strs(&default_creds_args(&sandbox)))
        .env("AWS_ENDPOINT_URL", "http://127.0.0.1:9")
        .env("AWS_PROFILE", "project")
        .env("AWS_CONFIG_FILE", "/elsewhere/config")
        .env("AWS_MAX_ATTEMPTS", "50")
        .env("PYTHONPATH", "/elsewhere"));
    assert!(output.status.success(), "{}", stderr(&output));
    // hitch's own format, whatever the CLI's looked like.
    assert_eq!(stdout(&output), format!("{FRESH_CREDENTIALS}\n"));
    assert_eq!(stderr(&output), "");
    let cache = sandbox
        .data_root()
        .join("contexts/apollo/aws/creds/default.json");
    assert_eq!(fs::read_to_string(cache).unwrap(), FRESH_CREDENTIALS);

    assert_eq!(sandbox.aws_runs(), 1);
    assert_eq!(
        sandbox.aws_args(1),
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
    // The CLI gets hitch's settings and the proxy variables, and nothing
    // else of the environment.
    let env = sandbox.aws_env(1);
    let cli_config = sandbox.data_root().join("contexts/apollo/aws/cli-config");
    let home = sandbox.home();
    let expected = [
        ("AWS_CONFIG_FILE", cli_config.to_str().unwrap()),
        ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
        ("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true"),
        ("AWS_EC2_METADATA_DISABLED", "true"),
        ("AWS_MAX_ATTEMPTS", "3"),
        ("AWS_RETRY_MODE", "standard"),
        ("AWS_PAGER", ""),
        ("AWS_CLI_AUTO_PROMPT", "off"),
        ("HOME", home.to_str().unwrap()),
        ("PATH", "/usr/bin:/bin"),
        ("HTTPS_PROXY", NO_NETWORK),
        ("https_proxy", NO_NETWORK),
        ("ALL_PROXY", NO_NETWORK),
    ];
    for (name, value) in expected {
        assert_eq!(env.get(name).map(String::as_str), Some(value), "{name}");
    }
    let unexpected: Vec<&String> = env
        .keys()
        .filter(|name| !expected.iter().any(|(expected, _)| name == expected))
        .collect();
    assert!(unexpected.is_empty(), "{unexpected:?}");
    // Not where the harness runs: a tool manager's shim reads that
    // directory's config.
    assert_eq!(sandbox.aws_run(1, "cwd"), "/\n");
    // The CLI's config is hitch's own, written from its config file.
    assert_eq!(
        sandbox.aws_run(1, "config"),
        "# Generated by hitch for its own AWS CLI calls. Rewritten whenever it is used; do not edit.\n\
         [sso-session work]\n\
         sso_start_url = https://example.awsapps.com/start\n\
         sso_region = us-east-1\n\
         sso_registration_scopes = sso:account:access\n\
         \n\
         [profile permission-set]\n\
         sso_session = work\n\
         sso_account_id = 111122223333\n\
         sso_role_name = ApolloAgent\n\
         region = us-west-2\n"
    );
}

#[test]
fn hitch_creds_without_a_usable_sign_in_says_to_log_in_and_never_signs_in() {
    // What AWS CLI 2.44.5 printed with no token file, and with an expired
    // token it couldn't renew.
    for message in [
        "Error loading SSO Token: Token for work does not exist",
        "Error when retrieving token from sso: Token has expired and refresh failed",
    ] {
        let sandbox = Sandbox::new();
        sandbox.write_config(CONFIG);
        sandbox.install_fake_aws();
        sandbox.script_aws(&[("", &format!("\naws: [ERROR]: {message}\n"), 255)]);

        let output = run(&mut sandbox.hitch(&strs(&default_creds_args(&sandbox))));
        assert_eq!(output.status.code(), Some(1), "{message}");
        assert_eq!(stdout(&output), "", "{message}");
        assert_eq!(
            stderr(&output),
            "hitch: SSO session \"work\" has no usable sign-in; run: hitch login work\n",
            "{message}"
        );
        // One run, and it wasn't a sign-in: nobody is there.
        assert_eq!(sandbox.aws_runs(), 1, "{message}");
        assert_eq!(sandbox.aws_args(1)[0], "configure", "{message}");
    }
}

#[test]
fn hitch_creds_never_shows_text_from_the_aws_cli_that_it_doesnt_recognise() {
    // The CLI can quote a response, and a response can hold credentials.
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_aws();
    sandbox.script_aws(&[("", "\naws: [ERROR]: 'fake-secret-key'\n", 255)]);

    let output = run(&mut sandbox.hitch(&strs(&default_creds_args(&sandbox))));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout(&output), "");
    let message = stderr(&output);
    assert!(!message.contains("fake-secret-key"), "{message}");
    assert!(message.contains("exit status 255"), "{message}");
}

/// The words of the `credential_process` line in the AWS config at `path`.
fn credential_process(path: &Path) -> String {
    let config = fs::read_to_string(path).unwrap();
    let line = config
        .lines()
        .find_map(|line| line.strip_prefix("credential_process = "));
    line.unwrap_or_else(|| panic!("no credential_process in {config}"))
        .to_owned()
}

#[test]
fn a_bedrock_launch_checks_the_role_and_starts_the_harness_with_its_credential_process() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();
    sandbox.install_fake_aws();
    sandbox.script_aws(&[
        (VERSION, "", 0),
        (EXPORTED_CREDENTIALS, "", 0),
        (APOLLO_IDENTITY, "", 0),
    ]);

    let output = run(sandbox
        .hitch(&["apollo", "claude"])
        .env("AWS_PROFILE", "mine"));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "hitch: context \"apollo\" is running as \"arn:aws:sts::111122223333:assumed-role/\
         AWSReservedSSO_ApolloAgent_0123456789abcdef/jane@example.com\"\n"
    );
    assert_eq!(sandbox.aws_args(1), ["--version"]);
    assert_eq!(
        sandbox.aws_args(2)[..2],
        ["configure", "export-credentials"]
    );
    assert_eq!(sandbox.aws_args(3)[..2], ["sts", "get-caller-identity"]);
    // The credentials reach `sts get-caller-identity` in its environment,
    // never its arguments, which other users can see (R4).
    assert_eq!(
        sandbox.aws_env(3)["AWS_SECRET_ACCESS_KEY"],
        "fake-secret-key"
    );
    assert!(!sandbox.aws_run(3, "args").contains("fake-secret-key"));
    assert_eq!(sandbox.aws_env(3)["AWS_CONFIG_FILE"], "/dev/null");

    let report = Report::parse(&stdout(&output));
    assert_eq!(report.env["CLAUDE_CODE_USE_BEDROCK"], "1");
    assert_eq!(report.env.get("AWS_PROFILE"), None);
    let aws_config = PathBuf::from(&report.env["AWS_CONFIG_FILE"]);
    assert_eq!(
        aws_config,
        sandbox.data_root().join("contexts/apollo/aws/config")
    );

    // Claude Code's AWS SDK runs the line through a shell, in the harness's
    // environment and directory. It prints the credentials the launch
    // cached, without the AWS CLI: hitch finds everything by the line's own
    // paths.
    let line = credential_process(&aws_config);
    let lookup = Command::new("/bin/sh")
        .args(["-c", &line])
        .env_clear()
        .env("HOME", "/nonexistent")
        .env("PATH", "/nonexistent")
        .env("AWS_ENDPOINT_URL", NO_NETWORK)
        .current_dir(sandbox.path("bin"))
        .output()
        .unwrap();
    assert!(lookup.status.success(), "{}", stderr(&lookup));
    assert_eq!(stdout(&lookup), format!("{FRESH_CREDENTIALS}\n"));
    assert_eq!(sandbox.aws_runs(), 3);
}

#[test]
fn a_bedrock_launch_needs_an_aws_cli_that_is_recent_enough() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();

    // None on PATH.
    let output = run(&mut sandbox.hitch(&["apollo", "claude"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        "hitch: there is no \"aws\" on PATH; contexts with an AWS identity need AWS CLI \
         2.13.0 or later\n"
    );

    // One from before the settings hitch relies on.
    sandbox.install_fake_aws();
    sandbox.script_aws(&[(
        "aws-cli/2.12.7 Python/3.11.4 Darwin/22.5.0 exe/x86_64\n",
        "",
        0,
    )]);
    let output = run(&mut sandbox.hitch(&["apollo", "claude"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        stderr(&output),
        format!(
            "hitch: the AWS CLI at {:?} is version 2.12.7; hitch needs 2.13.0 or later\n",
            sandbox.aws()
        )
    );
    assert_eq!(stdout(&output), "");
    assert_eq!(sandbox.aws_runs(), 1);
}

#[test]
fn login_signs_in_with_the_aws_cli_at_the_terminal() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_aws();
    sandbox.script_aws(&[(VERSION, "", 0), ("Open this URL to sign in\n", "", 0)]);

    // A sign-in keeps the person's `PATH`, which the stand-in needs for its
    // own tools.
    let path = format!("{}:/usr/bin:/bin", sandbox.path("bin").display());
    let output = run(sandbox
        .hitch(&["login"])
        .env("PATH", &path)
        .env("BROWSER", "my-browser")
        .env("AWS_PROFILE", "project")
        .env("AWS_ENDPOINT_URL", NO_NETWORK));
    assert!(output.status.success(), "{}", stderr(&output));
    // The CLI's instructions go to stderr with hitch's own: stdout is for
    // a command's result.
    assert_eq!(stdout(&output), "");
    assert_eq!(
        stderr(&output),
        "hitch: signing in to SSO session \"work\" with the AWS CLI\n\
         Open this URL to sign in\n\
         hitch: signed in to SSO session \"work\"\n"
    );
    assert_eq!(
        sandbox.aws_args(2),
        ["sso", "login", "--sso-session", "work"]
    );
    // The person's environment, which the CLI needs to open a browser,
    // without what could choose another identity or endpoint.
    let env = sandbox.aws_env(2);
    assert_eq!(env["BROWSER"], "my-browser");
    assert_eq!(env["PATH"], path);
    assert_eq!(env.get("AWS_PROFILE"), None);
    assert_eq!(env.get("AWS_ENDPOINT_URL"), None);
    assert_eq!(env["AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"], "true");
    // Its config has the session alone, and is gone afterwards.
    assert_eq!(
        sandbox.aws_run(2, "config"),
        "# Generated by hitch for its own AWS CLI calls. Rewritten whenever it is used; do not edit.\n\
         [sso-session work]\n\
         sso_start_url = https://example.awsapps.com/start\n\
         sso_region = us-east-1\n\
         sso_registration_scopes = sso:account:access\n"
    );
    assert!(!sandbox.data_root().join("sso/work.config").exists());
}

#[test]
fn logout_deletes_cached_credentials_and_leaves_the_aws_clis_sign_in() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    let data = sandbox.data_root();
    write_private(&sandbox.home(), TOKEN_FILE, TOKEN);
    write_private(&data, "sso/work.json", OLD_TOKENS);
    write_private(&data, "sso/work.lock", "");
    write_private(
        &data,
        "contexts/apollo/aws/creds/default.json",
        FRESH_CREDENTIALS,
    );
    write_private(&data, "contexts/apollo/aws/creds/default.lock", "");

    // With one SSO session configured, its name is optional. No AWS CLI is
    // on PATH: logout only deletes hitch's own files.
    let output = run(&mut sandbox.hitch(&["logout"]));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stderr(&output),
        "hitch: deleted the cached credentials of the contexts that use SSO session \"work\"\n\
         hitch: the AWS CLI is still signed in to it; \"aws sso logout\" ends every sign-in \
         it holds\n"
    );
    assert!(!data.join("contexts/apollo/aws/creds/default.json").exists());
    assert!(!data.join("sso/work.json").exists());
    assert!(data.join("sso/work.lock").exists());
    assert!(data.join("contexts/apollo/aws/creds/default.lock").exists());
    // Everything else that uses the CLI's sign-in still has it.
    assert_eq!(
        fs::read_to_string(sandbox.home().join(TOKEN_FILE)).unwrap(),
        TOKEN
    );
}

#[test]
fn status_shows_the_aws_clis_sign_in_and_the_contexts() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    let output = run(&mut sandbox.hitch(&["status"]));
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "SSO session work: not signed in; run: hitch login work\n\
         context apollo: permission set ApolloAgent in account 111122223333, region us-west-2, \
         SSO session work; no cached credentials\n\
         context dev: no AWS identity; the harness uses its own login\n"
    );

    write_private(&sandbox.home(), TOKEN_FILE, TOKEN);
    let output = run(&mut sandbox.hitch(&["status"]));
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).starts_with(
            "SSO session work: signed in; access token valid until 2099-01-01T00:00:00Z\n"
        ),
        "{}",
        stdout(&output)
    );
    // Reading it changed nothing.
    assert_eq!(
        fs::read_to_string(sandbox.home().join(TOKEN_FILE)).unwrap(),
        TOKEN
    );
}

#[test]
fn usage_errors_exit_with_status_2() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    for args in [
        &[][..],
        &["dev"],
        &["dev", "bash"],
        &["--unknown"],
        &["creds", "apollo"],
        &["context", "delete"],
    ] {
        let output = run(&mut sandbox.hitch(args));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert_eq!(stdout(&output), "", "{args:?}");
        assert!(stderr(&output).starts_with("hitch: "), "{args:?}");
    }
}

#[test]
fn errors_escape_the_arguments_they_quote() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    for args in [&["\u{1b}[31m", "claude"][..], &["dev", "\u{1b}[31m"]] {
        let output = run(&mut sandbox.hitch(args));
        assert!(!output.status.success());
        assert!(!stderr(&output).contains('\u{1b}'), "{:?}", stderr(&output));
    }
}

#[test]
fn version_and_help_go_to_stdout() {
    let sandbox = Sandbox::new();
    let output = run(&mut sandbox.hitch(&["--version"]));
    assert!(output.status.success());
    assert_eq!(
        stdout(&output),
        format!("hitch {}\n", env!("CARGO_PKG_VERSION"))
    );

    let output = run(&mut sandbox.hitch(&["help"]));
    assert!(output.status.success());
    assert!(stdout(&output).starts_with("Usage:"), "{}", stdout(&output));
}

/// Runs `command` with `answers` on its stdin. A command that exits without
/// reading them breaks the pipe, at once or mid-write depending on which is
/// quicker, and that is not a failure here.
fn run_with_answers(command: &mut Command, answers: &str) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let written = child.stdin.take().unwrap().write_all(answers.as_bytes());
    if let Err(error) = written {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe, "{error}");
    }
    child.wait_with_output().unwrap()
}

#[test]
fn answers_a_command_never_reads_are_not_an_error() {
    let sandbox = Sandbox::new();
    // More than a pipe holds, so hitch always exits before the write ends.
    let answers = "y\n".repeat(1 << 19);
    let output = run_with_answers(&mut sandbox.hitch(&["version"]), &answers);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn context_add_reads_its_answers_from_stdin_then_the_context_starts() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();

    // The harness's own login, without AWS.
    let output = run_with_answers(&mut sandbox.hitch(&["context", "add", "scratch"]), "2\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read_to_string(sandbox.config_file()).unwrap(),
        format!("{CONFIG}\n[contexts.scratch]\n")
    );

    let output = run(&mut sandbox.hitch(&["scratch", "claude"]));
    assert!(output.status.success(), "{}", stderr(&output));
    let report = Report::parse(&stdout(&output));
    assert_eq!(report.env["HITCH_CONTEXT"], "scratch");
}

#[test]
fn context_add_for_bedrock_signs_in_with_the_aws_cli_and_checks_the_role() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_aws();
    // The CLI's version, its sign-in, then the role's credentials and
    // identity. The stand-in's sign-in leaves no token file, so hitch
    // can't list accounts and asks for the account and permission set.
    sandbox.script_aws(&[
        (VERSION, "", 0),
        ("Open this URL to sign in\n", "", 0),
        (EXPORTED_CREDENTIALS, "", 0),
        (APOLLO_IDENTITY, "", 0),
    ]);
    let path = format!("{}:/usr/bin:/bin", sandbox.path("bin").display());
    let mut child = sandbox
        .hitch(&["context", "add", "insight"])
        .env("PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();

    // Bedrock, with SSO session work. The rest is written once the sign-in
    // has started, so it is in the pipe while the CLI runs: the CLI must not
    // read it.
    stdin.write_all(b"1\n1\n").unwrap();
    let signing_in = sandbox.home().join("fake-aws/args.2");
    let started = std::time::Instant::now();
    while !signing_in.exists() {
        assert!(
            started.elapsed().as_secs() < 30,
            "the sign-in never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // The account, the permission set, no extra role, the default region.
    stdin.write_all(b"111122223333\nApolloAgent\n\n\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(sandbox.aws_run(2, "stdin"), "");
    assert_eq!(
        sandbox.aws_args(2),
        ["sso", "login", "--sso-session", "work"]
    );
    let config = fs::read_to_string(sandbox.config_file()).unwrap();
    assert_eq!(
        config,
        format!(
            "{CONFIG}\n[contexts.insight.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
             role_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"
        )
    );
    let said = stderr(&output);
    assert!(said.contains("type it instead"), "{said}");
    assert!(said.ends_with("AWSReservedSSO_ApolloAgent_0123456789abcdef/jane@example.com\"\n"));
    assert_eq!(stdout(&output), "");
    // Nothing is left for a context that hadn't reached the config file.
    assert!(!sandbox.data_root().join("contexts").exists());
    assert!(!sandbox.data_root().join("sso/work.config").exists());
}

#[test]
fn context_delete_reads_its_answer_from_stdin() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    let data = sandbox.data_root();
    write_private(&sandbox.home(), TOKEN_FILE, TOKEN);
    write_private(
        &data,
        "contexts/apollo/aws/creds/default.json",
        FRESH_CREDENTIALS,
    );
    write_private(&data, "contexts/apollo/aws/creds/default.lock", "");
    write_private(&data, "contexts/apollo/claude/CLAUDE.md", "project notes");

    // With nothing on stdin, nothing is deleted.
    let output = run(&mut sandbox.hitch(&["context", "delete", "apollo"]));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(fs::read_to_string(sandbox.config_file()).unwrap(), CONFIG);
    assert!(data.join("contexts/apollo/claude/CLAUDE.md").exists());

    let output = run_with_answers(&mut sandbox.hitch(&["context", "delete", "apollo"]), "y\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let config = fs::read_to_string(sandbox.config_file()).unwrap();
    assert!(!config.contains("apollo"), "{config}");
    assert!(config.contains("[contexts.dev]"), "{config}");
    assert!(!data.join("contexts/apollo").exists());
    assert!(sandbox.home().join(TOKEN_FILE).exists());
}

#[test]
fn a_launch_asks_nothing_when_stdin_isnt_a_terminal() {
    let sandbox = Sandbox::new();
    sandbox.write_config(CONFIG);
    sandbox.install_fake_claude();

    let output = run_with_answers(&mut sandbox.hitch(&["scratch", "claude"]), "y\n2\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr(&output).contains("hitch context add scratch"),
        "{}",
        stderr(&output)
    );
    assert_eq!(fs::read_to_string(sandbox.config_file()).unwrap(), CONFIG);
}

#[test]
fn a_missing_config_file_is_reported_with_its_path() {
    let sandbox = Sandbox::new();
    let output = run(&mut sandbox.hitch(&["dev", "claude"]));
    assert_eq!(output.status.code(), Some(1));
    let expected = format!("{:?}", sandbox.config_file());
    assert!(stderr(&output).contains(&expected), "{}", stderr(&output));
}
