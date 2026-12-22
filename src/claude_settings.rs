//! The check of a context's Claude Code settings (R10, ADR-022).
//!
//! A settings file's `env` block replaces variables in Claude Code's
//! environment, and some top-level keys supply credentials. Either can undo
//! the environment hitch builds, so a launch refuses a file that has them.

use std::fmt;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::config::escape_for_terminal;
use crate::config::values::managed_env_name;
use crate::env::managed_in_every_context;
use crate::secret_store::{MAX_FILE_SIZE, read_capped};

/// The settings file in a Claude Code config directory.
pub const SETTINGS_FILE: &str = "settings.json";

/// Which rules apply: a Bedrock context's, or a dev context's narrower ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rules {
    Bedrock,
    Dev,
}

/// What is wrong with a settings file's text. Never holds a value from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// It isn't JSON; the position of the first error.
    Unparseable { line: usize, column: usize },
    /// Its top level isn't an object.
    NotAnObject,
    /// Its `env` isn't an object.
    EnvNotAnObject,
    /// Keys that override what hitch sets up, as `env.NAME` or a top-level
    /// key name, unescaped.
    Overrides(Vec<String>),
}

/// Top-level keys a Bedrock context's settings may not have: they supply
/// credentials or request headers, or choose a login method or gateway. From
/// Claude Code's settings reference, read on 2026-12-15.
const BEDROCK_REFUSED_KEYS: &[&str] = &[
    "apiKeyHelper",
    "awsAuthRefresh",
    "awsCredentialExport",
    "customHeadersHelper",
    "forceLoginGatewayUrl",
    "forceLoginMethod",
    "gcpAuthRefresh",
];

/// Why a settings file was refused. Never holds a value from the file.
#[derive(Debug)]
pub enum SettingsError {
    /// The file couldn't be read.
    Read { path: PathBuf, source: io::Error },
    /// It isn't a regular file.
    NotAFile { path: PathBuf },
    /// It is larger than any settings file hitch reads.
    TooLarge { path: PathBuf },
    /// Its text breaks the rules.
    Invalid { path: PathBuf, problem: Problem },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Paths are shown with `{:?}`, which escapes control characters, and
        // key names, which come from the file, are escaped too.
        match self {
            Self::Read { path, source } => write!(f, "could not read {path:?}: {source}"),
            Self::NotAFile { path } => {
                write!(f, "refusing to use {path:?}: it is not a regular file")
            }
            Self::TooLarge { path } => write!(
                f,
                "refusing to read {path:?}: it is larger than {MAX_FILE_SIZE} bytes"
            ),
            Self::Invalid { path, problem } => {
                f.write_str("refusing to start the harness: ")?;
                match problem {
                    Problem::Unparseable { line, column } => write!(
                        f,
                        "{path:?} isn't valid JSON (line {line}, column {column}), \
                         so hitch can't check it"
                    ),
                    Problem::NotAnObject => write!(
                        f,
                        "{path:?} doesn't hold a JSON object, so hitch can't check it"
                    ),
                    Problem::EnvNotAnObject => write!(
                        f,
                        "the env in {path:?} isn't a JSON object, so hitch can't check it"
                    ),
                    Problem::Overrides(keys) => write!(
                        f,
                        "{path:?} overrides what hitch sets up ({}); remove them from the file",
                        escape_for_terminal(&keys.join(", "))
                    ),
                }
            }
        }
    }
}

impl std::error::Error for SettingsError {}

impl SettingsError {
    /// The same error, naming `path` as the file: for a copy checked in
    /// place of its original.
    pub fn naming(self, path: PathBuf) -> Self {
        match self {
            Self::Read { source, .. } => Self::Read { path, source },
            Self::NotAFile { .. } => Self::NotAFile { path },
            Self::TooLarge { .. } => Self::TooLarge { path },
            Self::Invalid { problem, .. } => Self::Invalid { path, problem },
        }
    }
}

/// Checks the settings file at `path` against `rules`. A missing file
/// passes.
pub fn check_file(path: &Path, rules: Rules) -> Result<(), SettingsError> {
    match read(path)? {
        None => Ok(()),
        Some(text) => check(&text, rules).map_err(|problem| SettingsError::Invalid {
            path: path.to_path_buf(),
            problem,
        }),
    }
}

/// The file at `path`, or `None` if there is none. A symlink is followed,
/// as Claude Code follows it. Permissions aren't checked: Claude Code
/// creates the file `0644`, inside an owner-only directory.
fn read(path: &Path) -> Result<Option<Vec<u8>>, SettingsError> {
    let failed = |source| SettingsError::Read {
        path: path.to_path_buf(),
        source,
    };
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(failed(error)),
    };
    if !metadata.is_file() {
        return Err(SettingsError::NotAFile {
            path: path.to_path_buf(),
        });
    }
    match File::open(path)
        .and_then(|file| read_capped(file, metadata.len()))
        .map_err(failed)?
    {
        Some(text) => Ok(Some(text)),
        None => Err(SettingsError::TooLarge {
            path: path.to_path_buf(),
        }),
    }
}

/// Checks the text of a settings file against `rules`.
fn check(text: &[u8], rules: Rules) -> Result<(), Problem> {
    // Claude Code's docs say settings files are strict JSON. Repeated keys
    // keep the last value, as they do in JavaScript's `JSON.parse`.
    let settings: Value = serde_json::from_slice(text).map_err(|error| Problem::Unparseable {
        line: error.line(),
        column: error.column(),
    })?;
    let Value::Object(settings) = settings else {
        return Err(Problem::NotAnObject);
    };
    let refused_name = |name: &str| match rules {
        Rules::Bedrock => managed_env_name(name).is_some(),
        Rules::Dev => managed_in_every_context(name),
    };
    let mut overrides = Vec::new();
    match settings.get("env") {
        None => {}
        Some(Value::Object(env)) => overrides.extend(
            env.keys()
                .filter(|name| refused_name(name))
                .map(|name| format!("env.{name}")),
        ),
        Some(_) => return Err(Problem::EnvNotAnObject),
    }
    if rules == Rules::Bedrock {
        overrides.extend(
            settings
                .keys()
                .filter(|key| BEDROCK_REFUSED_KEYS.contains(&key.as_str()))
                .cloned(),
        );
    }
    if overrides.is_empty() {
        Ok(())
    } else {
        Err(Problem::Overrides(overrides))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    use crate::test_support::{TestDir, chmod};

    /// The shape of a person's everyday settings: preferences, a status line,
    /// hooks, and `CLAUDE_CODE_*` variables that hitch leaves alone.
    const PERSONAL: &str = r#"{
  "env": {
    "CLAUDE_CODE_DISABLE_ADAPTIVE_THINKING": "1",
    "CLAUDE_CODE_AUTO_COMPACT_WINDOW": "600000",
    "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1"
  },
  "permissions": { "defaultMode": "auto" },
  "model": "fable",
  "hooks": {
    "Stop": [{ "hooks": [{ "type": "command", "command": "~/bin/notify.sh fresh" }] }]
  },
  "statusLine": { "type": "command", "command": "bash ~/dotfiles/statusline.sh" },
  "theme": "dark-ansi"
}"#;

    /// The shape of settings that set up Bedrock by hand, as hitch does.
    const BEDROCK_BY_HAND: &str = r#"{
  "env": {
    "CLAUDE_CODE_USE_BEDROCK": "1",
    "ENABLE_PROMPT_CACHING_1H": "1",
    "AWS_REGION": "us-east-2",
    "ANTHROPIC_DEFAULT_OPUS_MODEL": "us.anthropic.claude-opus-4-8[1m]"
  },
  "model": "us.anthropic.claude-opus-5-5[1m]"
}"#;

    /// Top-level keys that supply credentials or headers, or choose a login
    /// method or gateway.
    const CREDENTIAL_KEYS: &[&str] = &[
        "apiKeyHelper",
        "awsAuthRefresh",
        "awsCredentialExport",
        "customHeadersHelper",
        "forceLoginMethod",
        "forceLoginGatewayUrl",
        "gcpAuthRefresh",
    ];

    fn with_env(name: &str) -> String {
        serde_json::json!({ "env": { name: "value" } }).to_string()
    }

    fn overrides(keys: &[&str]) -> Result<(), Problem> {
        Err(Problem::Overrides(
            keys.iter().map(|key| (*key).to_owned()).collect(),
        ))
    }

    /// Writes `text` to a settings file with `mode`, as Claude Code writes
    /// it (`0644`), in a fresh directory.
    fn settings_file(text: &str, mode: u32) -> (TestDir, PathBuf) {
        let dir = TestDir::new();
        let path = dir.path(SETTINGS_FILE);
        fs::write(&path, text).unwrap();
        chmod(&path, mode);
        (dir, path)
    }

    #[test]
    fn everyday_settings_pass_in_every_context() {
        for rules in [Rules::Bedrock, Rules::Dev] {
            assert_eq!(check(PERSONAL.as_bytes(), rules), Ok(()), "{rules:?}");
        }
    }

    #[test]
    fn the_example_baseline_settings_pass_in_every_context() {
        let example = include_str!("../examples/claude/settings.json");
        for rules in [Rules::Bedrock, Rules::Dev] {
            assert_eq!(check(example.as_bytes(), rules), Ok(()), "{rules:?}");
        }
    }

    #[test]
    fn settings_that_set_up_bedrock_by_hand_are_refused_naming_each_key() {
        assert_eq!(
            check(BEDROCK_BY_HAND.as_bytes(), Rules::Bedrock),
            overrides(&["env.AWS_REGION", "env.CLAUDE_CODE_USE_BEDROCK"])
        );
        assert_eq!(
            check(BEDROCK_BY_HAND.as_bytes(), Rules::Dev),
            overrides(&["env.CLAUDE_CODE_USE_BEDROCK"])
        );
    }

    #[test]
    fn bedrock_refuses_env_names_the_env_table_cant_set() {
        for name in [
            "HITCH_CONTEXT",
            "AWS_PROFILE",
            "AWS_CONFIG_FILE",
            "AWS_CA_BUNDLE",
            "AWS_BEARER_TOKEN_BEDROCK",
            "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
            "SMITHY_CLIENT_SDK_CUSTOM_PARTITION",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_CODE_USE_VERTEX",
            "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "ANTHROPIC_BEDROCK_BASE_URL",
            "ANTHROPIC_CUSTOM_HEADERS",
        ] {
            assert_eq!(
                check(with_env(name).as_bytes(), Rules::Bedrock),
                overrides(&[&format!("env.{name}")]),
                "{name}"
            );
        }
    }

    #[test]
    fn bedrock_allows_model_settings_and_names_outside_the_env_table_rules() {
        for name in [
            "ANTHROPIC_MODEL",
            "ANTHROPIC_DEFAULT_SONNET_MODEL",
            "ANTHROPIC_BEDROCK_REGION_PREFIX",
            "CLAUDE_CODE_MAX_OUTPUT_TOKENS",
            "HTTPS_PROXY",
            "https_proxy",
            "my-variable",
        ] {
            assert_eq!(
                check(with_env(name).as_bytes(), Rules::Bedrock),
                Ok(()),
                "{name}"
            );
        }
    }

    #[test]
    fn dev_refuses_only_what_hitch_removes_or_sets_in_every_context() {
        for name in [
            "HITCH_CONTEXT",
            "CLAUDE_CONFIG_DIR",
            "CLAUDE_CODE_USE_BEDROCK",
            "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
        ] {
            assert_eq!(
                check(with_env(name).as_bytes(), Rules::Dev),
                overrides(&[&format!("env.{name}")]),
                "{name}"
            );
        }
        for name in [
            "AWS_PROFILE",
            "AWS_REGION",
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_BASE_URL",
            "SMITHY_CLIENT_SDK_CUSTOM_PARTITION",
        ] {
            assert_eq!(
                check(with_env(name).as_bytes(), Rules::Dev),
                Ok(()),
                "{name}"
            );
        }
    }

    #[test]
    fn bedrock_refuses_keys_that_supply_credentials_and_dev_allows_them() {
        for key in CREDENTIAL_KEYS {
            let text = serde_json::json!({ *key: "/usr/local/bin/helper" }).to_string();
            assert_eq!(
                check(text.as_bytes(), Rules::Bedrock),
                overrides(&[key]),
                "{key}"
            );
            assert_eq!(check(text.as_bytes(), Rules::Dev), Ok(()), "{key}");
        }
    }

    #[test]
    fn keys_are_matched_exactly() {
        // Claude Code reads keys as written, so these set nothing.
        let text = r#"{"AwsCredentialExport": "x", "Env": {"AWS_REGION": "x"}}"#;
        assert_eq!(check(text.as_bytes(), Rules::Bedrock), Ok(()));
    }

    #[test]
    fn every_override_is_reported_at_once() {
        let text = r#"{
  "awsCredentialExport": "x",
  "env": { "AWS_PROFILE": "x", "ANTHROPIC_BASE_URL": "x", "OK": "x" },
  "apiKeyHelper": "x"
}"#;
        assert_eq!(
            check(text.as_bytes(), Rules::Bedrock),
            overrides(&[
                "env.ANTHROPIC_BASE_URL",
                "env.AWS_PROFILE",
                "apiKeyHelper",
                "awsCredentialExport",
            ])
        );
    }

    #[test]
    fn the_last_of_repeated_keys_counts_as_it_does_for_claude_code() {
        let text = r#"{"env": {"AWS_REGION": "x"}, "env": {}}"#;
        assert_eq!(check(text.as_bytes(), Rules::Bedrock), Ok(()));
        let text = r#"{"env": {}, "env": {"AWS_REGION": "x"}}"#;
        assert_eq!(
            check(text.as_bytes(), Rules::Bedrock),
            overrides(&["env.AWS_REGION"])
        );
    }

    #[test]
    fn text_that_isnt_strict_json_is_refused_with_its_position() {
        for (text, line, column) in [
            ("{\n  // a comment\n}", 2, 3),
            ("{\"theme\": \"dark\",}", 1, 18),
            ("", 1, 0),
        ] {
            assert_eq!(
                check(text.as_bytes(), Rules::Dev),
                Err(Problem::Unparseable { line, column }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_file_or_env_that_isnt_an_object_is_refused() {
        for text in ["[]", "\"settings\"", "null"] {
            assert_eq!(
                check(text.as_bytes(), Rules::Dev),
                Err(Problem::NotAnObject),
                "{text}"
            );
        }
        for text in [r#"{"env": []}"#, r#"{"env": "AWS_REGION=x"}"#] {
            for rules in [Rules::Bedrock, Rules::Dev] {
                assert_eq!(
                    check(text.as_bytes(), rules),
                    Err(Problem::EnvNotAnObject),
                    "{text} {rules:?}"
                );
            }
        }
    }

    #[test]
    fn a_missing_file_passes() {
        let dir = TestDir::new();
        for path in [dir.path(SETTINGS_FILE), dir.path("missing/settings.json")] {
            assert!(check_file(&path, Rules::Bedrock).is_ok(), "{path:?}");
        }
    }

    #[test]
    fn a_file_others_can_read_is_still_checked() {
        let (_dir, path) = settings_file(PERSONAL, 0o644);
        assert!(check_file(&path, Rules::Bedrock).is_ok());

        let (_dir, path) = settings_file(BEDROCK_BY_HAND, 0o644);
        assert!(matches!(
            check_file(&path, Rules::Bedrock),
            Err(SettingsError::Invalid {
                problem: Problem::Overrides(_),
                ..
            })
        ));
    }

    #[test]
    fn a_symlink_is_followed() {
        let (dir, target) = settings_file(BEDROCK_BY_HAND, 0o644);
        let link = dir.path("linked.json");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            check_file(&link, Rules::Bedrock),
            Err(SettingsError::Invalid { .. })
        ));
    }

    #[test]
    fn anything_but_a_regular_file_is_refused() {
        let dir = TestDir::new();
        let path = dir.path(SETTINGS_FILE);
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            check_file(&path, Rules::Dev),
            Err(SettingsError::NotAFile { .. })
        ));
    }

    #[test]
    fn a_file_over_a_mebibyte_is_refused() {
        let padding = " ".repeat(MAX_FILE_SIZE as usize);
        let (_dir, path) = settings_file(&format!("{{}}{padding}"), 0o600);
        assert!(matches!(
            check_file(&path, Rules::Dev),
            Err(SettingsError::TooLarge { .. })
        ));
        let (_dir, path) = settings_file(&format!("{{}}{}", &padding[2..]), 0o600);
        assert!(check_file(&path, Rules::Dev).is_ok());
    }

    #[test]
    fn errors_name_the_file_and_the_keys() {
        let (_dir, path) = settings_file(BEDROCK_BY_HAND, 0o644);
        let message = check_file(&path, Rules::Bedrock).unwrap_err().to_string();
        assert_eq!(
            message,
            format!(
                "refusing to start the harness: {path:?} overrides what hitch sets up \
                 (env.AWS_REGION, env.CLAUDE_CODE_USE_BEDROCK); remove them from the file"
            )
        );

        let (_dir, path) = settings_file("{\n  // a comment\n}", 0o644);
        let message = check_file(&path, Rules::Bedrock).unwrap_err().to_string();
        assert_eq!(
            message,
            format!(
                "refusing to start the harness: {path:?} isn't valid JSON (line 2, column 3), \
                 so hitch can't check it"
            )
        );
    }

    #[test]
    fn errors_escape_key_names_and_never_show_values() {
        let text =
            r#"{"env": {"AWS_\u001b[2J": "sk-secret-value"}, "apiKeyHelper": "sk-secret-value"}"#;
        let (_dir, path) = settings_file(text, 0o644);
        let error = check_file(&path, Rules::Bedrock).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("env.AWS_\\u{1b}[2J, apiKeyHelper"),
            "{message}"
        );
        for shown in [message, format!("{error:?}")] {
            assert!(!shown.contains('\u{1b}'), "{shown:?}");
            assert!(!shown.contains("sk-secret-value"), "{shown:?}");
        }
    }
}
