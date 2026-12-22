//! hitch's config file (requirement R1).

pub mod edit;
pub mod file;
pub mod values;

use std::collections::BTreeMap;
use std::fmt;

use serde::Deserialize;

use values::{
    AccountId, ContextName, EnvName, EnvValue, PermissionSetName, Region, RoleArn, SessionName,
    SsoName, StartUrl,
};

/// A loaded and fully validated config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    sso: BTreeMap<SsoName, SsoSession>,
    contexts: BTreeMap<ContextName, Context>,
}

// Every table denies unknown keys: a misspelt key that was silently ignored
// could weaken the setup (for example, a misspelt `chain_role_arn` would leave
// the harness on the broader permission-set role).

/// An `[sso.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SsoSession {
    pub start_url: StartUrl,
    pub region: Region,
}

/// A `[contexts.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    /// Present for Bedrock contexts.
    pub aws: Option<AwsIdentity>,
    #[serde(default)]
    pub env: BTreeMap<EnvName, EnvValue>,
    /// Starts the harness without a repo's own settings (R11, ADR-025).
    #[serde(default)]
    pub ignore_repo_settings: bool,
}

/// A `[contexts.<name>.aws]` table.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsIdentity {
    pub sso: SsoName,
    pub account_id: AccountId,
    pub role_name: PermissionSetName,
    pub chain_role_arn: Option<RoleArn>,
    pub region: Region,
    pub session_name: Option<SessionName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    sso: BTreeMap<SsoName, SsoSession>,
    #[serde(default)]
    contexts: BTreeMap<ContextName, Context>,
}

/// Why a config file was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The file isn't valid TOML, has an unknown or missing key, or has an
    /// invalid value. `message` never quotes config lines and has control and
    /// formatting characters escaped.
    Parse {
        /// 1-based line and column, when known.
        location: Option<(usize, usize)>,
        message: String,
    },
    /// A context's `aws.sso` names an SSO session that isn't defined.
    UnknownSso { context: ContextName, sso: SsoName },
    /// Two SSO sessions' names differ only by case. hitch names a lock file
    /// after each, and some file systems ignore case.
    SsoNamesDifferByCase { first: SsoName, second: SsoName },
    /// A context's `chain_role_arn` is in a different account from `account_id`.
    ChainRoleInOtherAccount {
        context: ContextName,
        account_id: AccountId,
        role_account: AccountId,
    },
}

impl ConfigError {
    fn from_toml(error: &toml::de::Error, text: &str) -> Self {
        Self::Parse {
            location: error
                .span()
                .and_then(|span| line_and_column(text, span.start)),
            message: escape_for_terminal(error.message()),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse {
                location: Some((line, column)),
                message,
            } => write!(f, "line {line}, column {column}: {message}"),
            Self::Parse {
                location: None,
                message,
            } => f.write_str(message),
            Self::UnknownSso { context, sso } => write!(
                f,
                "context \"{context}\": aws.sso is \"{sso}\", but there is no [sso.{sso}] table"
            ),
            Self::SsoNamesDifferByCase { first, second } => write!(
                f,
                "[sso.{first}] and [sso.{second}] differ only by case; give one another name"
            ),
            Self::ChainRoleInOtherAccount {
                context,
                account_id,
                role_account,
            } => write!(
                f,
                "context \"{context}\": chain_role_arn is in account {role_account}, \
                 but account_id is {account_id}; the chained role must be in the same account"
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The 1-based line and column of byte `offset` in `text`.
fn line_and_column(text: &str, offset: usize) -> Option<(usize, usize)> {
    let before = text.get(..offset)?;
    let line_start = before.rfind('\n').map_or(0, |index| index + 1);
    let line = before.matches('\n').count() + 1;
    let column = before.get(line_start..)?.chars().count() + 1;
    Some((line, column))
}

/// Escapes what `{:?}` would escape (control characters and invisible
/// formatting characters such as a right-to-left override), so a message
/// can't carry terminal tricks taken from the file, for example in a quoted
/// key name. Values and paths get the same treatment through `{:?}`.
pub(crate) fn escape_for_terminal(message: &str) -> String {
    let mut escaped = String::with_capacity(message.len());
    for c in message.chars() {
        // Quotes and backslashes are left alone so text that is already
        // escaped (such as a quoted invalid value) isn't escaped twice.
        if matches!(c, '\\' | '"' | '\'') {
            escaped.push(c);
        } else {
            escaped.extend(c.escape_debug());
        }
    }
    escaped
}

impl Config {
    /// Parses and validates the text of a config file.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            toml::from_str(text).map_err(|error| ConfigError::from_toml(&error, text))?;

        // Sorted, so names that differ only by case are found in the same
        // order every time.
        let mut names: Vec<&SsoName> = raw.sso.keys().collect();
        names.sort_by_key(|name| name.as_str().to_ascii_lowercase());
        if let Some(pair) = names
            .windows(2)
            .find(|pair| pair[0].as_str().eq_ignore_ascii_case(pair[1].as_str()))
        {
            return Err(ConfigError::SsoNamesDifferByCase {
                first: pair[0].clone(),
                second: pair[1].clone(),
            });
        }

        for (name, context) in &raw.contexts {
            let Some(aws) = &context.aws else { continue };
            if !raw.sso.contains_key(&aws.sso) {
                return Err(ConfigError::UnknownSso {
                    context: name.clone(),
                    sso: aws.sso.clone(),
                });
            }
            if let Some(role) = &aws.chain_role_arn
                && role.account() != &aws.account_id
            {
                return Err(ConfigError::ChainRoleInOtherAccount {
                    context: name.clone(),
                    account_id: aws.account_id.clone(),
                    role_account: role.account().clone(),
                });
            }
        }

        Ok(Self {
            sso: raw.sso,
            contexts: raw.contexts,
        })
    }

    /// The context called `name`, if there is one.
    pub fn context(&self, name: &ContextName) -> Option<&Context> {
        self.contexts.get(name)
    }

    /// The context called `name`, or an error naming it.
    pub fn require_context(&self, name: &ContextName) -> Result<&Context, UnknownContext> {
        self.context(name)
            .ok_or_else(|| UnknownContext(name.clone()))
    }

    /// All contexts, sorted by name.
    pub fn contexts(&self) -> impl Iterator<Item = (&ContextName, &Context)> {
        self.contexts.iter()
    }

    /// All SSO sessions, sorted by name.
    pub fn sso_sessions(&self) -> impl Iterator<Item = (&SsoName, &SsoSession)> {
        self.sso.iter()
    }

    /// The SSO session called `name`, if there is one.
    pub fn sso_session(&self, name: &SsoName) -> Option<&SsoSession> {
        self.sso.get(name)
    }

    /// The name of the SSO session that `name` can't be added beside: the
    /// one with the same name, whatever its case.
    pub fn sso_name_taken_by(&self, name: &SsoName) -> Option<&SsoName> {
        self.sso
            .keys()
            .find(|taken| taken.as_str().eq_ignore_ascii_case(name.as_str()))
    }

    /// This config with SSO session `name` set to `session`, for signing in
    /// to a session that setup hasn't written yet. An SSO session refers to
    /// nothing else, so the result is still valid.
    pub(crate) fn with_sso_session(&self, name: SsoName, session: SsoSession) -> Self {
        let mut config = self.clone();
        config.sso.insert(name, session);
        config
    }
}

/// The config file has no context by this name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownContext(pub ContextName);

impl fmt::Display for UnknownContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "there is no context \"{}\" in the config file", self.0)
    }
}

impl std::error::Error for UnknownContext {}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config with each kind of context: a permission set only, a
    /// chained role, and a dev context.
    const EXAMPLE_CONFIG: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

# Permission set only.
[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.apollo.env]
ANTHROPIC_MODEL = "<Bedrock inference profile ID>"

# Permission set, then one more role in the same account.
[contexts.galileo.aws]
sso = "work"
account_id = "111122223333"
role_name = "Developer"
chain_role_arn = "arn:aws:iam::111122223333:role/galileo-agent"
region = "us-east-1"

# No [aws] table, so the harness uses its own login.
[contexts.dev]
"#;

    const SSO: &str = "[sso.work]\n\
                       start_url = \"https://example.awsapps.com/start\"\n\
                       region = \"us-east-1\"\n";

    /// A valid config with one Bedrock context `apollo`, its region on line 9,
    /// followed by `extra` inside the `[contexts.apollo.aws]` table.
    fn with_aws(extra: &str) -> String {
        format!(
            "{SSO}\n[contexts.apollo.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
             role_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n{extra}"
        )
    }

    fn context_name(name: &str) -> ContextName {
        ContextName::parse(name).unwrap()
    }

    fn error(text: &str) -> String {
        Config::parse(text).unwrap_err().to_string()
    }

    #[test]
    fn parses_the_example_config() {
        let config = Config::parse(EXAMPLE_CONFIG).unwrap();

        let apollo = config.context(&context_name("apollo")).unwrap();
        let apollo_aws = apollo.aws.as_ref().unwrap();
        assert_eq!(apollo_aws.account_id.as_str(), "111122223333");
        assert_eq!(apollo_aws.region.as_str(), "us-west-2");
        assert!(apollo_aws.chain_role_arn.is_none());
        assert_eq!(apollo.env.len(), 1);

        let galileo = config.context(&context_name("galileo")).unwrap();
        assert!(galileo.aws.as_ref().unwrap().chain_role_arn.is_some());

        let dev = config.context(&context_name("dev")).unwrap();
        assert!(dev.aws.is_none());
        assert!(dev.env.is_empty());

        let work = config
            .sso_session(&SsoName::parse("work").unwrap())
            .unwrap();
        assert_eq!(work.region.as_str(), "us-east-1");
    }

    #[test]
    fn an_empty_file_has_no_contexts() {
        assert_eq!(Config::parse("").unwrap().contexts().count(), 0);
    }

    #[test]
    fn rejects_unknown_keys_at_every_level() {
        let cases = [
            format!("default_harness = \"claude\"\n{SSO}"),
            format!("{SSO}session_hours = 8\n"),
            "[contexts.dev]\nharness = \"claude\"\n".to_owned(),
            with_aws("profile = \"project\"\n"),
        ];
        for text in cases {
            assert!(
                Config::parse(&text).is_err(),
                "accepted unknown key in:\n{text}"
            );
        }
    }

    #[test]
    fn repo_settings_are_loaded_unless_a_context_ignores_them() {
        let ignores = |text: &str, name: &str| {
            Config::parse(text)
                .unwrap()
                .context(&context_name(name))
                .unwrap()
                .ignore_repo_settings
        };
        assert!(!ignores(EXAMPLE_CONFIG, "apollo"));
        assert!(!ignores(EXAMPLE_CONFIG, "dev"));
        assert!(ignores(
            "[contexts.dev]\nignore_repo_settings = true\n",
            "dev"
        ));
        // `hitch context add` writes a Bedrock context's `[aws]` table
        // without a `[contexts.apollo]` header, so one is added after it.
        let text = format!(
            "{}\n[contexts.apollo]\nignore_repo_settings = true\n",
            with_aws("")
        );
        assert!(ignores(&text, "apollo"));
    }

    #[test]
    fn ignore_repo_settings_must_be_a_boolean() {
        let message = error("[contexts.dev]\nignore_repo_settings = \"true\"\n");
        assert!(message.contains("boolean"), "{message}");
    }

    #[test]
    fn a_misspelt_chain_role_arn_is_an_error_not_ignored() {
        let message = error(&with_aws(
            "chain_role = \"arn:aws:iam::111122223333:role/galileo-agent\"\n",
        ));
        assert!(message.contains("chain_role"), "{message}");
    }

    #[test]
    fn rejects_a_context_naming_a_missing_sso_session() {
        let message = error(&with_aws("").replace("sso = \"work\"", "sso = \"other\""));
        assert!(
            message.contains("apollo") && message.contains("other"),
            "{message}"
        );
    }

    #[test]
    fn rejects_sso_session_names_that_differ_only_by_case() {
        // hitch names a lock file after each, and some file systems ignore
        // case.
        let two = "[sso.Work]\nstart_url = \"https://example.awsapps.com/start\"\nregion = \"us-east-1\"\n\
                   [sso.work]\nstart_url = \"https://other.awsapps.com/start\"\nregion = \"us-east-1\"\n";
        let message = error(two);
        assert!(
            message.contains("[sso.Work]") && message.contains("[sso.work]"),
            "{message}"
        );
        assert!(message.contains("only by case"), "{message}");
        // One of them alone is fine, in either case.
        assert!(Config::parse(&two[..two.find("[sso.work]").unwrap()]).is_ok());
    }

    #[test]
    fn rejects_a_chained_role_in_another_account() {
        let message = error(&with_aws(
            "chain_role_arn = \"arn:aws:iam::444455556666:role/galileo-agent\"\n",
        ));
        assert!(message.contains("444455556666"), "{message}");
    }

    #[test]
    fn accepts_a_chained_role_in_the_same_account() {
        Config::parse(&with_aws(
            "chain_role_arn = \"arn:aws:iam::111122223333:role/galileo-agent\"\n",
        ))
        .unwrap();
    }

    #[test]
    fn rejects_missing_required_fields() {
        let message = error(&with_aws("").replace("region = \"us-west-2\"\n", ""));
        assert!(message.contains("region"), "{message}");
    }

    #[test]
    fn reports_invalid_values_with_their_line() {
        let message = error(&with_aws("").replace("us-west-2", "us-west-2.evil.example"));
        assert!(message.contains("invalid region"), "{message}");
        assert!(message.contains("line 9"), "{message}");
    }

    #[test]
    fn rejects_newline_injection_through_a_region() {
        let message = error(&with_aws("").replace(
            "\"us-west-2\"",
            "\"us-west-2\\ncredential_process = /tmp/evil\"",
        ));
        assert!(message.contains("invalid region"), "{message}");
    }

    #[test]
    fn rejects_invalid_and_reserved_context_names() {
        for header in [
            "[contexts.Apollo]",
            "[contexts.login]",
            "[contexts.\"a b\"]",
        ] {
            assert!(Config::parse(header).is_err(), "accepted {header}");
        }
    }

    #[test]
    fn rejects_env_names_hitch_manages() {
        let message = error("[contexts.dev.env]\nAWS_PROFILE = \"project\"\n");
        assert!(message.contains("AWS_PROFILE"), "{message}");
    }

    #[test]
    fn errors_never_echo_env_values() {
        let message = error("[contexts.dev.env]\nTOKEN = \"hunter2\\u0000\"\n");
        assert!(!message.contains("hunter2"), "{message}");
        assert!(message.contains("line 2"), "{message}");
    }

    #[test]
    fn errors_never_echo_raw_control_characters_from_the_file() {
        let message = error("[contexts.dev.env]\nFOO = \"a\u{1b}[31m\"\n");
        assert!(!message.contains('\u{1b}'), "{message:?}");
    }

    #[test]
    fn errors_escape_control_characters_in_quoted_key_names() {
        // TOML decodes \u001b in a quoted key to a raw escape character, and
        // the unknown-key message quotes the key.
        let message = error("[contexts.dev]\n\"\\u001b[31m\" = 1\n");
        assert!(message.contains("unknown field"), "{message:?}");
        assert!(!message.contains('\u{1b}'), "{message:?}");
    }

    #[test]
    fn errors_escape_invisible_formatting_characters_as_values_do() {
        // A right-to-left override isn't a control character, but it can
        // disguise text in a terminal; `{:?}` escapes it in values and paths.
        let message = error("[contexts.dev]\n\"\\u202e[31m\" = 1\n");
        assert!(message.contains("unknown field"), "{message:?}");
        assert!(!message.contains('\u{202e}'), "{message:?}");
    }

    #[test]
    fn debug_output_never_shows_env_values() {
        let config = Config::parse("[contexts.dev.env]\nTOKEN = \"hunter2\"\n").unwrap();
        assert!(!format!("{config:?}").contains("hunter2"));
    }
}
