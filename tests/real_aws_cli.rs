//! Checks against the real AWS CLI, which makes every AWS call hitch needs
//! (ADR-026).
//!
//! Not part of the gate: run them with `make test-real-aws-cli`, with `aws`
//! on `PATH`, after an AWS CLI update or a change to how hitch runs it. They
//! need no AWS account and never reach the network: the CLI either fails
//! before its first request, or is sent to a proxy on a closed local port.
//! Each uses a fresh home directory, never the real one.
//!
//! They check what the stand-in `tests/fake-aws` can't: that the real CLI
//! accepts the config file and environment hitch gives it, finds the shared
//! sign-in under the home directory, and still words its failures the way
//! hitch recognises.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const CONFIG: &str = r#"
[sso.Work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.apollo.aws]
sso = "Work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"
"#;

/// The closed port the proxy variable points at.
const NO_NETWORK: &str = "http://127.0.0.1:9";

/// The AWS CLI's token file for `Work`: the SHA-1 of the session's name as
/// written. A name with a capital is one hitch must take: the CLI's own
/// session names have them.
const TOKEN_FILE: &str = ".aws/sso/cache/00040bab8a787438c2c0cf5248ac025642115fad.json";

/// A sign-in to `Work` whose access token expires at `expires_at`, with
/// nothing to renew it by.
fn token(expires_at: &str) -> String {
    format!(
        r#"{{"startUrl": "https://example.awsapps.com/start", "region": "us-east-1", "accessToken": "fake-access-token", "expiresAt": "{expires_at}"}}"#
    )
}

/// A fresh home directory with hitch's config file, removed on drop.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "hitch-real-aws-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        let config = path.join("home/.config/hitch");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.toml"), CONFIG).unwrap();
        Self(path)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    /// Signs the AWS CLI in to `Work`, as far as its files go.
    fn sign_in(&self, expires_at: &str) {
        let file = self.home().join(TOKEN_FILE);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, token(expires_at)).unwrap();
    }

    /// hitch, with the sandbox's home directory and a `PATH` that holds
    /// the real AWS CLI's directory and nothing else.
    fn hitch(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hitch"));
        command
            .args(args)
            .env_clear()
            .env("HOME", self.home())
            .env("PATH", real_aws().parent().unwrap())
            .env("HTTPS_PROXY", NO_NETWORK)
            .stdin(Stdio::null());
        command
    }

    /// `hitch creds apollo`, as the generated AWS config runs it.
    fn creds(&self) -> Output {
        let home = self.home();
        let text = |path: PathBuf| path.to_str().unwrap().to_owned();
        let args = [
            "creds".to_owned(),
            "apollo".to_owned(),
            "--config-file".to_owned(),
            text(home.join(".config/hitch/config.toml")),
            "--data-dir".to_owned(),
            text(home.join(".local/share/hitch")),
            "--aws-cli".to_owned(),
            text(real_aws()),
            "--home".to_owned(),
            text(home),
        ];
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.hitch(&args).output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The AWS CLI on the `PATH` these tests were started with.
fn real_aws() -> PathBuf {
    let path = std::env::var_os("PATH");
    let aws = hitch::aws_cli::find(path.as_deref());
    aws.unwrap_or_else(|| panic!("these tests need the AWS CLI: there is no \"aws\" on PATH"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Asserts that `output` is a failure with exactly `message`, and nothing on
/// stdout.
#[track_caller]
fn assert_fails_with(output: &Output, message: &str) {
    assert_eq!(stderr(output), format!("hitch: {message}\n"));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}

const NOT_SIGNED_IN: &str = "SSO session \"Work\" has no usable sign-in; run: hitch login Work";

#[test]
#[ignore = "needs the AWS CLI; run with: make test-real-aws-cli"]
fn the_real_cli_accepts_hitchs_config_and_reports_a_missing_sign_in_as_hitch_expects() {
    // A config file or profile the CLI didn't accept would be another
    // error, which hitch reports by exit status.
    let sandbox = Sandbox::new();
    assert_fails_with(&sandbox.creds(), NOT_SIGNED_IN);
}

#[test]
#[ignore = "needs the AWS CLI; run with: make test-real-aws-cli"]
fn the_real_cli_reports_an_expired_sign_in_as_hitch_expects() {
    let sandbox = Sandbox::new();
    sandbox.sign_in("2020-01-01T00:00:00Z");
    assert_fails_with(&sandbox.creds(), NOT_SIGNED_IN);
}

#[test]
#[ignore = "needs the AWS CLI; run with: make test-real-aws-cli"]
fn the_real_cli_finds_the_shared_sign_in_and_calls_aws_through_the_proxy() {
    // The token is under the home directory hitch names, not beside the
    // config file hitch generates. Having found it, the CLI makes its call,
    // through the proxy hitch passed on, which isn't there.
    let sandbox = Sandbox::new();
    sandbox.sign_in("2099-01-01T00:00:00Z");
    assert_fails_with(
        &sandbox.creds(),
        "could not get the permission set's credentials: the AWS CLI could not connect to \
         the proxy",
    );
    // The token is the CLI's: hitch's own data holds none.
    let data = sandbox.home().join(".local/share/hitch");
    assert!(!contains(&data, "fake-access-token"));
}

#[test]
#[ignore = "needs the AWS CLI; run with: make test-real-aws-cli"]
fn a_launch_accepts_the_real_clis_version() {
    // An AWS CLI too old, or one hitch couldn't run or read the version
    // of, fails before the lookup this one fails at. Nothing signs in: the
    // CLI has a sign-in, and a connection failure isn't a reason to.
    let sandbox = Sandbox::new();
    sandbox.sign_in("2099-01-01T00:00:00Z");
    let output = sandbox.hitch(&["apollo", "claude"]).output().unwrap();
    assert_fails_with(
        &output,
        "could not get the permission set's credentials: the AWS CLI could not connect to \
         the proxy",
    );
}

/// Whether any file under `dir` contains `needle`.
fn contains(dir: &Path, needle: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let path = entry.path();
        if path.is_dir() {
            contains(&path, needle)
        } else {
            fs::read(&path).is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(needle))
        }
    })
}
