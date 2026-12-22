//! Validated values: those in the config file, and the names AWS returns
//! for them.
//!
//! Each type can only be built through `parse`, which enforces the rules in
//! R1. These values end up in file paths, generated files, command lines,
//! AWS endpoint hostnames and the terminal, so the rules are deliberately
//! strict: loosening a rule later doesn't break anyone's config, tightening
//! one would.

use std::fmt;
use std::ops::RangeBounds;

use serde::{Deserialize, Serialize};

/// A configuration value that failed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidValue {
    kind: &'static str,
    /// `None` when the value must not be echoed (it may be a secret).
    value: Option<String>,
    reason: &'static str,
}

impl InvalidValue {
    fn new(kind: &'static str, value: &str, reason: &'static str) -> Self {
        Self {
            kind,
            value: Some(value.to_owned()),
            reason,
        }
    }

    fn withheld(kind: &'static str, reason: &'static str) -> Self {
        Self {
            kind,
            value: None,
            reason,
        }
    }
}

impl fmt::Display for InvalidValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.value {
            // `{:?}` quotes the value and escapes control characters, so a
            // value can't inject terminal escape sequences into the message.
            Some(value) => write!(f, "invalid {} {:?}: {}", self.kind, value, self.reason),
            None => write!(f, "invalid {}: {}", self.kind, self.reason),
        }
    }
}

impl std::error::Error for InvalidValue {}

type Check = Result<(), &'static str>;

/// Defines a string newtype whose only constructor runs `$check`.
macro_rules! validated_string {
    ($(#[$meta:meta])* $name:ident, $kind:literal, $check:path) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(into = "String", try_from = "String")]
        pub struct $name(String);

        impl $name {
            /// Validates `value`.
            pub fn parse(value: &str) -> Result<Self, InvalidValue> {
                Self::try_from(value.to_owned())
            }

            /// The validated value.
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidValue;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                $check(&value).map_err(|reason| InvalidValue::new($kind, &value, reason))?;
                Ok(Self(value))
            }
        }

        impl From<$name> for String {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

validated_string!(
    /// The name of a context, such as `apollo`.
    ContextName,
    "context name",
    check_context_name
);

validated_string!(
    /// The name of an `[sso.*]` table, such as `work`.
    SsoName,
    "SSO session name",
    check_sso_name
);

validated_string!(
    /// An AWS region, such as `us-east-1`.
    Region,
    "region",
    check_region
);

validated_string!(
    /// A 12-digit AWS account ID.
    AccountId,
    "account ID",
    check_account_id
);

validated_string!(
    /// The name of an IAM Identity Center permission set (`role_name`).
    PermissionSetName,
    "role name",
    check_permission_set_name
);

validated_string!(
    /// A role session name for `sts:AssumeRole`.
    SessionName,
    "session name",
    check_session_name
);

validated_string!(
    /// An IAM Identity Center start URL.
    StartUrl,
    "start URL",
    check_start_url
);

validated_string!(
    /// The name of an environment variable a context may set.
    EnvName,
    "environment variable name",
    check_env_name
);

/// The ARN of a role to assume from the permission-set role.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct RoleArn {
    arn: String,
    partition: String,
    account: AccountId,
    name: String,
}

impl RoleArn {
    /// Validates `value`.
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        Self::try_from(value.to_owned())
    }

    /// The account the role is in.
    pub fn account(&self) -> &AccountId {
        &self.account
    }

    /// The full ARN.
    pub fn as_str(&self) -> &str {
        &self.arn
    }

    /// The partition, such as `aws`.
    pub fn partition(&self) -> &str {
        &self.partition
    }

    /// The role's name, without its path. Assumed-role ARNs name the role
    /// this way.
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl TryFrom<String> for RoleArn {
    type Error = InvalidValue;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (partition, account, name) = check_role_arn(&value)
            .map_err(|reason| InvalidValue::new("role ARN", &value, reason))?;
        Ok(Self {
            partition: partition.to_owned(),
            account,
            name: name.to_owned(),
            arn: value,
        })
    }
}

/// Whether `value` is an AWS partition: `aws`, or `aws-` followed by
/// lowercase letters and `-`.
pub(crate) fn is_partition(value: &str) -> bool {
    value == "aws"
        || value.strip_prefix("aws-").is_some_and(|rest| {
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_lowercase() || c == '-')
        })
}

/// Checks a role ARN and returns its partition, account and name.
fn check_role_arn(value: &str) -> Result<(&str, AccountId, &str), &'static str> {
    if value.len() > 2048 {
        return Err("must be at most 2048 characters");
    }
    let fields: Vec<&str> = value.splitn(6, ':').collect();
    let ["arn", partition, service, region, account, resource] = fields[..] else {
        return Err("must look like \"arn:aws:iam::111122223333:role/name\"");
    };
    if !is_partition(partition) {
        return Err("must be in an AWS partition such as \"aws\"");
    }
    if service != "iam" {
        return Err("must be an IAM role ARN");
    }
    if !region.is_empty() {
        return Err("must not include a region");
    }
    let account = AccountId::parse(account).map_err(|_| "must contain a 12-digit account ID")?;
    let path_and_name = resource
        .strip_prefix("role/")
        .ok_or("must be a role ARN (\":role/name\")")?;
    let (path, name) = match path_and_name.rsplit_once('/') {
        Some((path, name)) => (Some(path), name),
        None => (None, path_and_name),
    };
    if !is_iam_name(name, 1..=64) {
        return Err("role name must be 1-64 letters, digits or '+=,.@_-'");
    }
    if let Some(path) = path
        && !path.split('/').all(|segment| is_iam_name(segment, 1..))
    {
        return Err("role path may contain only letters, digits and '+=,.@_-'");
    }
    Ok((partition, account, name))
}

/// The value of an environment variable a context sets.
///
/// It may hold anything, including secrets, so it is never shown in debug
/// output or error messages.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct EnvValue(String);

impl fmt::Debug for EnvValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EnvValue(<redacted>)")
    }
}

impl EnvValue {
    /// Validates `value`.
    pub fn parse(value: &str) -> Result<Self, InvalidValue> {
        Self::try_from(value.to_owned())
    }

    /// The value.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EnvValue {
    type Error = InvalidValue;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.contains('\0') {
            return Err(InvalidValue::withheld(
                "environment variable value",
                "must not contain NUL characters",
            ));
        }
        Ok(Self(value))
    }
}

/// Characters allowed in IAM and Identity Center names.
fn is_iam_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "+=,.@_-".contains(c)
}

/// The rules for the names hitch puts in file names. `capitals` allows
/// `A-Z` as well as `a-z`.
fn check_name(value: &str, capitals: bool) -> Check {
    let letter = |c: char| c.is_ascii_lowercase() || (capitals && c.is_ascii_uppercase());
    let Some(first) = value.chars().next() else {
        return Err("must not be empty");
    };
    if !value
        .chars()
        .all(|c| letter(c) || c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Err(if capitals {
            "may contain only letters, digits, '-' and '_'"
        } else {
            "may contain only lowercase letters, digits, '-' and '_'"
        });
    }
    if !(letter(first) || first.is_ascii_digit()) {
        return Err(if capitals {
            "must start with a letter or digit"
        } else {
            "must start with a lowercase letter or digit"
        });
    }
    if value.len() > 64 {
        return Err("must be at most 64 characters");
    }
    Ok(())
}

/// An SSO session's name is the AWS CLI's `sso-session` name (ADR-026), and
/// those often have capitals. The config refuses two names that differ only
/// by case, which some file systems ignore.
fn check_sso_name(value: &str) -> Check {
    check_name(value, true)
}

/// Names reserved for hitch's own commands, now or later.
const RESERVED_CONTEXT_NAMES: &[&str] = &[
    "context", "creds", "env", "help", "init", "login", "logout", "sso", "status", "version",
];

fn check_context_name(value: &str) -> Check {
    check_name(value, false)?;
    if RESERVED_CONTEXT_NAMES.contains(&value) {
        return Err("is reserved for a hitch command");
    }
    Ok(())
}

fn check_region(value: &str) -> Check {
    const SHAPE: &str = "must look like \"us-east-1\"";
    if value.is_empty() {
        return Err("must not be empty");
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("may contain only lowercase letters, digits and '-'");
    }
    if value.len() > 32 {
        return Err("must be at most 32 characters");
    }
    let parts: Vec<&str> = value.split('-').collect();
    let Some((number, words)) = parts.split_last() else {
        return Err(SHAPE);
    };
    let number_ok = (1..=2).contains(&number.len()) && number.chars().all(|c| c.is_ascii_digit());
    let words_ok = words.len() >= 2
        && words[0].len() >= 2
        && words
            .iter()
            .all(|word| !word.is_empty() && word.chars().all(|c| c.is_ascii_lowercase()));
    if number_ok && words_ok {
        Ok(())
    } else {
        Err(SHAPE)
    }
}

fn check_account_id(value: &str) -> Check {
    if value.len() == 12 && value.chars().all(|c| c.is_ascii_digit()) {
        Ok(())
    } else {
        Err("must be exactly 12 digits")
    }
}

/// Whether `value` has a length in `length` and only IAM name characters.
fn is_iam_name(value: &str, length: impl RangeBounds<usize>) -> bool {
    length.contains(&value.len()) && value.chars().all(is_iam_name_char)
}

fn check_permission_set_name(value: &str) -> Check {
    if is_iam_name(value, 1..=32) {
        Ok(())
    } else {
        Err("must be 1-32 letters, digits or '+=,.@_-'")
    }
}

fn check_session_name(value: &str) -> Check {
    if is_iam_name(value, 2..=64) {
        Ok(())
    } else {
        Err("must be 2-64 letters, digits or '+=,.@_-'")
    }
}

fn check_start_url(value: &str) -> Check {
    let Some(rest) = value.strip_prefix("https://") else {
        return Err("must start with https://");
    };
    if value.len() > 2048 {
        return Err("must be at most 2048 characters");
    }
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    if host.is_empty() {
        return Err("must include a host");
    }
    let host_ok = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        && host.split('.').all(|label| !label.is_empty());
    if !host_ok {
        return Err("host may contain only letters, digits, '-' and single '.' separators");
    }
    if !path
        .chars()
        .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
    {
        return Err("may contain only printable ASCII without spaces, '\"' or '\\'");
    }
    Ok(())
}

/// Prefixes of variables that choose an identity, credentials, an endpoint or
/// a config location. A context's env table may not set them. `SMITHY_` covers
/// `SMITHY_CLIENT_SDK_CUSTOM_PARTITION`, which AWS's Rust SDK reads to decide
/// which domains its endpoints use; a tool the harness starts may be built
/// on it.
const MANAGED_ENV_PREFIXES: &[&str] = &[
    "HITCH_",
    "AWS_",
    "SMITHY_",
    "CLAUDE_CODE_USE_",
    "CLAUDE_CODE_SKIP_",
];
const MANAGED_ENV_NAMES: &[&str] = &["CLAUDE_CONFIG_DIR"];

fn check_env_name(value: &str) -> Check {
    let Some(first) = value.chars().next() else {
        return Err("must not be empty");
    };
    if first.is_ascii_digit()
        || !value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
    {
        return Err("may contain only 'A'-'Z', '0'-'9' and '_', and must not start with a digit");
    }
    if value.len() > 128 {
        return Err("must be at most 128 characters");
    }
    match managed_env_name(value) {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

/// Why a context's env table may not set `name`, apart from the character
/// rules, or `None` if it may. The settings check applies the same rule to a
/// Bedrock context's Claude Code settings (ADR-022).
pub(crate) fn managed_env_name(name: &str) -> Option<&'static str> {
    if MANAGED_ENV_NAMES.contains(&name)
        || MANAGED_ENV_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        return Some("is managed by hitch and can't be set in a context's env table");
    }
    // Besides the `_MODEL` settings, only the prefix that chooses Claude
    // Code's cross-region inference profiles (us., eu., global., ...). It is
    // allowed by exact name, because other `ANTHROPIC_*` names choose a
    // credential, an endpoint or headers.
    if name.starts_with("ANTHROPIC_")
        && !name.ends_with("_MODEL")
        && name != "ANTHROPIC_BEDROCK_REGION_PREFIX"
    {
        return Some(
            "only ANTHROPIC_* model settings (ending in _MODEL) and ANTHROPIC_BEDROCK_REGION_PREFIX can be set",
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_accepts<T: fmt::Debug>(parse: fn(&str) -> Result<T, InvalidValue>, values: &[&str]) {
        for value in values {
            let result = parse(value);
            assert!(
                result.is_ok(),
                "expected {value:?} to be accepted, got {result:?}"
            );
        }
    }

    fn assert_rejects<T: fmt::Debug>(parse: fn(&str) -> Result<T, InvalidValue>, values: &[&str]) {
        for value in values {
            let result = parse(value);
            assert!(
                result.is_err(),
                "expected {value:?} to be rejected, got {result:?}"
            );
        }
    }

    #[test]
    fn context_name_accepts_valid_names() {
        let longest = "a".repeat(64);
        assert_accepts(
            ContextName::parse,
            &["apollo", "apollo-2", "a_b", "0day", "a", &longest],
        );
    }

    #[test]
    fn context_name_rejects_unsafe_names() {
        let too_long = "a".repeat(65);
        assert_rejects(
            ContextName::parse,
            &[
                "",
                "Apollo",
                "-apollo",
                "_apollo",
                "apollo 11",
                "apollo/x",
                "../apollo",
                "apollo\n",
                "apollo'",
                "apollo\"",
                "apolló",
                &too_long,
            ],
        );
    }

    #[test]
    fn context_name_rejects_reserved_command_names() {
        assert_rejects(
            ContextName::parse,
            &[
                "context", "creds", "env", "help", "init", "login", "logout", "sso", "status",
                "version",
            ],
        );
    }

    #[test]
    fn sso_name_takes_capitals_as_the_aws_clis_session_names_do() {
        // The name is the AWS CLI's `sso-session` name (ADR-026), and the
        // CLI takes any. Command names are fine: it is never a command.
        let longest = "A".repeat(64);
        assert_accepts(
            SsoName::parse,
            &[
                "work", "login", "Work", "WORK", "My-SSO_2", "9lives", &longest,
            ],
        );
        let too_long = "A".repeat(65);
        assert_rejects(
            SsoName::parse,
            &[
                "",
                "-work",
                "_work",
                "work 2",
                "work/x",
                "work.x",
                "w\u{f6}rk",
                "work]",
                &too_long,
            ],
        );
    }

    #[test]
    fn context_names_stay_lowercase() {
        assert_rejects(ContextName::parse, &["Apollo", "APOLLO"]);
    }

    #[test]
    fn region_accepts_aws_regions() {
        assert_accepts(
            Region::parse,
            &[
                "us-east-1",
                "eu-central-1",
                "us-gov-west-1",
                "ap-southeast-2",
                "eusc-de-east-1",
            ],
        );
    }

    #[test]
    fn region_rejects_values_that_could_change_a_hostname_or_file() {
        assert_rejects(
            Region::parse,
            &[
                "",
                "US-EAST-1",
                "us-east-1\n",
                "us-east-1\ncredential_process = /tmp/evil",
                "us-east-1 ",
                "useast1",
                "us-east",
                "east-1",
                "u-east-1",
                "us--east-1",
                "us-east-123",
                "us-east-1.evil.example",
                "evil.example",
                "us-east-1/x",
            ],
        );
    }

    #[test]
    fn region_is_at_most_32_characters() {
        let longest = format!("aa-{}-1", "b".repeat(27));
        let too_long = format!("aa-{}-1", "b".repeat(28));
        assert_accepts(Region::parse, &[&longest]);
        assert_rejects(Region::parse, &[&too_long]);
    }

    #[test]
    fn account_id_must_be_twelve_digits() {
        assert_accepts(AccountId::parse, &["111122223333", "000000000000"]);
        assert_rejects(
            AccountId::parse,
            &[
                "",
                "11112222333",
                "1111222233334",
                "11112222333a",
                " 111122223333",
                "1111-2222-3333",
            ],
        );
    }

    #[test]
    fn permission_set_name_follows_identity_center_rules() {
        let longest = "a".repeat(32);
        let too_long = "a".repeat(33);
        assert_accepts(
            PermissionSetName::parse,
            &["ApolloAgent", "Read+Only=x,y.z@w-1_2", &longest],
        );
        assert_rejects(
            PermissionSetName::parse,
            &["", &too_long, "a b", "a/b", "a\"b", "a\nb", "a:b"],
        );
    }

    #[test]
    fn session_name_follows_sts_rules() {
        let longest = "a".repeat(64);
        let too_long = "a".repeat(65);
        assert_accepts(SessionName::parse, &["ab", "user@example.com", &longest]);
        assert_rejects(
            SessionName::parse,
            &["", "a", &too_long, "a b", "a\nb", "a/b"],
        );
    }

    #[test]
    fn start_url_accepts_https_portal_urls() {
        assert_accepts(
            StartUrl::parse,
            &[
                "https://example.awsapps.com/start",
                "https://example.awsapps.com/start/",
                "https://example.awsapps.com/start#/",
                "https://ssoins-1234.portal.us-east-1.app.aws",
            ],
        );
    }

    #[test]
    fn start_url_rejects_other_schemes_hosts_and_characters() {
        assert_rejects(
            StartUrl::parse,
            &[
                "",
                "http://example.awsapps.com/start",
                "ftp://example.awsapps.com/start",
                "example.awsapps.com/start",
                "https:///start",
                "https://user@example.awsapps.com/start",
                "https://example.awsapps.com:8443/start",
                "https://exa mple.awsapps.com/start",
                "https://example..awsapps.com/start",
                "https://example.awsapps.com/st art",
                "https://example.awsapps.com/start\n",
                "https://example.awsapps.com/\"start",
                "https://example.awsapps.com/\\start",
            ],
        );
    }

    #[test]
    fn start_url_is_at_most_2048_characters() {
        let prefix = "https://example.awsapps.com/";
        let longest = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
        let too_long = format!("{longest}a");
        assert_accepts(StartUrl::parse, &[&longest]);
        assert_rejects(StartUrl::parse, &[&too_long]);
    }

    #[test]
    fn validated_strings_serialize_as_their_text() {
        let url = StartUrl::parse("https://example.awsapps.com/start").unwrap();
        let json = serde_json::to_string(&url).unwrap();
        assert_eq!(json, "\"https://example.awsapps.com/start\"");
        assert_eq!(serde_json::from_str::<StartUrl>(&json).unwrap(), url);
        assert!(serde_json::from_str::<Region>("\"evil.example\"").is_err());
    }

    #[test]
    fn role_arn_accepts_iam_role_arns() {
        assert_accepts(
            RoleArn::parse,
            &[
                "arn:aws:iam::111122223333:role/galileo-agent",
                "arn:aws:iam::111122223333:role/team/sub/galileo-agent",
                "arn:aws-us-gov:iam::111122223333:role/galileo-agent",
            ],
        );
    }

    #[test]
    fn role_arn_rejects_anything_but_an_iam_role() {
        let long_name = format!("arn:aws:iam::111122223333:role/{}", "a".repeat(65));
        assert_rejects(
            RoleArn::parse,
            &[
                "",
                "galileo-agent",
                "arn:aws:sts::111122223333:assumed-role/galileo-agent/session",
                "arn:aws:iam::111122223333:user/galileo-agent",
                "arn:aws:iam:us-east-1:111122223333:role/galileo-agent",
                "arn:aws:iam::11112222333:role/galileo-agent",
                "arn:aws:iam::111122223333:role/",
                "arn:aws:iam::111122223333:role//galileo-agent",
                "arn:aws:iam::111122223333:role/galileo agent",
                "arn:aws:iam::111122223333:role/galileo-agent\n",
                "arn:evil:iam::111122223333:role/galileo-agent",
                "arn:aws-:iam::111122223333:role/galileo-agent",
                "arn:aws-US-GOV:iam::111122223333:role/galileo-agent",
                "arn:aws-us.gov:iam::111122223333:role/galileo-agent",
                &long_name,
            ],
        );
    }

    #[test]
    fn role_arn_is_at_most_2048_characters() {
        // A long path keeps every part valid, so only the overall length differs.
        let path = "p/".repeat(1000);
        let longest = format!("arn:aws:iam::111122223333:role/{path}{}", "a".repeat(17));
        let too_long = format!("arn:aws:iam::111122223333:role/{path}{}", "a".repeat(18));
        assert_eq!(longest.len(), 2048);
        assert_accepts(RoleArn::parse, &[&longest]);
        assert_rejects(RoleArn::parse, &[&too_long]);
    }

    #[test]
    fn role_arn_exposes_its_account() {
        let arn = RoleArn::parse("arn:aws:iam::111122223333:role/team/galileo-agent").unwrap();
        assert_eq!(arn.account().as_str(), "111122223333");
    }

    #[test]
    fn role_arn_exposes_its_partition_and_name_without_the_path() {
        let arn =
            RoleArn::parse("arn:aws-us-gov:iam::111122223333:role/team/sub/galileo-agent").unwrap();
        assert_eq!(arn.partition(), "aws-us-gov");
        assert_eq!(arn.name(), "galileo-agent");

        let arn = RoleArn::parse("arn:aws:iam::111122223333:role/galileo-agent").unwrap();
        assert_eq!(arn.partition(), "aws");
        assert_eq!(arn.name(), "galileo-agent");
    }

    #[test]
    fn is_partition_accepts_aws_partitions_only() {
        for partition in ["aws", "aws-us-gov", "aws-cn", "aws-iso-b"] {
            assert!(is_partition(partition), "{partition}");
        }
        for partition in ["", "aws-", "AWS", "aws_cn", "aws-CN", "evil", "aws-cn.x"] {
            assert!(!is_partition(partition), "{partition}");
        }
    }

    #[test]
    fn env_name_accepts_ordinary_and_model_variables() {
        assert_accepts(
            EnvName::parse,
            &[
                "FOO",
                "_FOO",
                "FOO_1",
                "ANTHROPIC_MODEL",
                "ANTHROPIC_DEFAULT_SONNET_MODEL",
                "CLAUDE_CODE_SUBAGENT_MODEL",
                "ANTHROPIC_BEDROCK_REGION_PREFIX",
            ],
        );
    }

    #[test]
    fn env_name_rejects_malformed_names() {
        assert_rejects(
            EnvName::parse,
            &["", "foo", "1FOO", "FOO-BAR", "FOO=BAR", "FOO BAR", "FOO\n"],
        );
    }

    #[test]
    fn env_name_is_at_most_128_characters() {
        let longest = "A".repeat(128);
        let too_long = "A".repeat(129);
        assert_accepts(EnvName::parse, &[&longest]);
        assert_rejects(EnvName::parse, &[&too_long]);
    }

    #[test]
    fn env_name_rejects_variables_that_choose_identity_credentials_or_endpoints() {
        assert_rejects(
            EnvName::parse,
            &[
                "HITCH_CONTEXT",
                "HITCH_ANYTHING",
                "AWS_REGION",
                "AWS_PROFILE",
                "AWS_CA_BUNDLE",
                "AWS_ENDPOINT_URL_BEDROCK_RUNTIME",
                "CLAUDE_CONFIG_DIR",
                "CLAUDE_CODE_USE_BEDROCK",
                "CLAUDE_CODE_USE_VERTEX",
                "CLAUDE_CODE_SKIP_BEDROCK_AUTH",
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "ANTHROPIC_BASE_URL",
                "ANTHROPIC_BEDROCK_BASE_URL",
                "ANTHROPIC_BEDROCK_REGION_PREFIX_X",
                "ANTHROPIC_CUSTOM_HEADERS",
                // Read by the AWS Rust SDK to load its endpoint partitions.
                "SMITHY_CLIENT_SDK_CUSTOM_PARTITION",
                "SMITHY_ANYTHING",
            ],
        );
    }

    #[test]
    fn env_value_rejects_only_nul() {
        assert_accepts(
            EnvValue::parse,
            &["us.anthropic.example-v1", "", "two\nlines"],
        );
        assert_rejects(EnvValue::parse, &["a\0b"]);
    }

    #[test]
    fn env_value_is_never_shown_in_errors_or_debug_output() {
        let error = EnvValue::parse("hunter2\0").unwrap_err();
        assert!(
            !error.to_string().contains("hunter2"),
            "error shows the value: {error}"
        );

        let value = EnvValue::parse("hunter2").unwrap();
        assert!(
            !format!("{value:?}").contains("hunter2"),
            "debug output shows the value: {value:?}"
        );
    }

    #[test]
    fn error_messages_escape_control_characters() {
        let error = ContextName::parse("bad\u{1b}[31m").unwrap_err();
        let message = error.to_string();
        assert!(
            !message.contains('\u{1b}'),
            "raw escape character in {message:?}"
        );
        assert!(
            message.starts_with("invalid context name"),
            "unexpected message {message:?}"
        );
    }
}
