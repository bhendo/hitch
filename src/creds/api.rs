//! What hitch asks of AWS, as a trait, so the credential logic can be tested
//! against a fake. The real one runs the AWS CLI (ADR-026).

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::escape_for_terminal;
use crate::config::values::{AccountId, PermissionSetName, Region, SsoName};
use crate::time::Timestamp;

/// A token, key or other secret. Its `Debug` output is redacted, and it has
/// no `Display`, so it can't end up in a message by accident.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The secret itself.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// Temporary AWS credentials for a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCredentials {
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub session_token: SecretString,
    pub expiration: Timestamp,
}

/// An AWS account the person can reach through an SSO session
/// (`sso:ListAccounts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    /// The account's name, as AWS gives it. It isn't checked, so escape it
    /// before showing it.
    pub name: String,
}

/// The identity a set of credentials belongs to (`sts:GetCallerIdentity`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub account: String,
    pub arn: String,
}

/// Why something hitch asked of AWS failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AwsError {
    /// The AWS CLI has no usable sign-in for the SSO session: there is none,
    /// it has expired and can't be renewed, or AWS refused it. Only a new
    /// sign-in helps.
    NeedsLogin,
    /// AWS answered with an error, such as a role the person isn't assigned
    /// or throttling: its error code and message.
    Service { code: String, message: String },
    /// Anything else, such as a network failure or an AWS CLI that is
    /// missing, too old or too slow, in hitch's own words. It never quotes
    /// what the CLI printed.
    Failed(String),
}

impl fmt::Display for AwsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NeedsLogin => f.write_str("the SSO session has no usable sign-in"),
            // The message is AWS's text, so it is escaped.
            Self::Service { code, message } => {
                write!(f, "{code}: {}", escape_for_terminal(message))
            }
            Self::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for AwsError {}

/// What hitch asks of AWS. `region` is where a call goes: the SSO session's
/// region for the portal's listings, the context's region for STS.
pub trait Aws {
    /// Checks that the AWS CLI runs and is recent enough.
    fn check_version(&self) -> Result<(), AwsError>;

    /// Credentials for `profile` of the AWS CLI config file `config`, which
    /// hitch generated. The SSO access token is renewed first if needed;
    /// [`AwsError::NeedsLogin`] means it couldn't be.
    fn export_credentials(&self, config: &Path, profile: &str)
    -> Result<RoleCredentials, AwsError>;

    /// `sts:GetCallerIdentity` using `credentials`.
    fn get_caller_identity(
        &self,
        region: &Region,
        credentials: &RoleCredentials,
    ) -> Result<CallerIdentity, AwsError>;

    /// Signs in to SSO session `sso` of the AWS CLI config file `config`,
    /// with the person at the terminal and their browser.
    fn sso_login(&self, config: &Path, sso: &SsoName) -> Result<(), AwsError>;

    /// `sso:ListAccounts`: every account the access token's user can reach.
    fn list_accounts(
        &self,
        region: &Region,
        access_token: &SecretString,
    ) -> Result<Vec<Account>, AwsError>;

    /// `sso:ListAccountRoles`: the user's permission sets in `account_id`.
    fn list_account_roles(
        &self,
        region: &Region,
        access_token: &SecretString,
        account_id: &AccountId,
    ) -> Result<Vec<PermissionSetName>, AwsError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_strings_are_redacted_in_debug_output() {
        assert_eq!(
            format!("{:?}", SecretString::new("hunter2")),
            "SecretString(<redacted>)"
        );
    }

    #[test]
    fn role_credentials_never_show_their_secrets_in_debug_output() {
        let secret = |tag: &str| SecretString::new(format!("secret-{tag}"));
        let text = format!(
            "{:?}",
            RoleCredentials {
                access_key_id: secret("key-id"),
                secret_access_key: secret("key"),
                session_token: secret("session"),
                expiration: Timestamp::from_unix_seconds(0),
            }
        );
        assert!(!text.contains("secret-"), "{text}");
    }

    #[test]
    fn an_error_from_aws_shows_its_code_and_escapes_its_message() {
        let error = AwsError::Service {
            code: "AccessDenied".into(),
            message: "no\u{1b}[31m access".into(),
        };
        assert_eq!(error.to_string(), "AccessDenied: no\\u{1b}[31m access");
    }

    #[test]
    fn hitchs_own_description_is_shown_as_it_is() {
        let error = AwsError::Failed("the AWS CLI took too long".into());
        assert_eq!(error.to_string(), "the AWS CLI took too long");
    }
}
