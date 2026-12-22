//! The identity check (requirement R7):
//! credentials must belong to the role the context names, in its account.

use std::fmt;

use super::api::CallerIdentity;
use crate::config::AwsIdentity;
use crate::config::values::{AccountId, PermissionSetName, SessionName, is_partition};

/// The prefix of the IAM roles Identity Center creates for permission sets.
const PERMISSION_SET_ROLE_PREFIX: &str = "AWSReservedSSO_";

/// An STS assumed-role ARN, `arn:<partition>:sts::<account>:assumed-role/<role>/<session>`.
/// The role is named without its IAM path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssumedRole<'a> {
    pub partition: &'a str,
    pub account: &'a str,
    pub role: &'a str,
    pub session: &'a str,
}

impl<'a> AssumedRole<'a> {
    /// Splits `arn`, or returns `None` if it isn't an assumed-role ARN.
    pub fn parse(arn: &'a str) -> Option<Self> {
        let fields: Vec<&str> = arn.split(':').collect();
        let ["arn", partition, "sts", "", account, resource] = fields[..] else {
            return None;
        };
        let (role, session) = resource.strip_prefix("assumed-role/")?.split_once('/')?;
        let valid = is_partition(partition)
            && AccountId::parse(account).is_ok()
            && !role.is_empty()
            && !session.is_empty()
            && !session.contains('/');
        valid.then_some(Self {
            partition,
            account,
            role,
            session,
        })
    }
}

/// Credentials that belong to a different identity from the one expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityMismatch {
    /// What was expected, as a pattern such as
    /// `arn:*:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_*/*`.
    pub expected: String,
    /// The account and ARN AWS reported.
    pub account: String,
    pub arn: String,
}

impl fmt::Display for IdentityMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `{:?}` escapes control characters in what AWS returned.
        write!(
            f,
            "expected {}, but AWS says the credentials are {:?} in account {:?}",
            self.expected, self.arn, self.account
        )
    }
}

/// Checks that `identity` is the role `aws` names: the chained role if there
/// is one, otherwise the permission set's role.
pub fn check(aws: &AwsIdentity, identity: &CallerIdentity) -> Result<(), IdentityMismatch> {
    let account = aws.account_id.as_str();
    let role = AssumedRole::parse(&identity.arn)
        .filter(|role| identity.account == account && role.account == account);
    // Each rule and the pattern describing it, side by side.
    let (matches, expected) = match &aws.chain_role_arn {
        Some(chain) => {
            let session = aws.session_name.as_ref().map(SessionName::as_str);
            let matches = role.is_some_and(|role| {
                role.partition == chain.partition()
                    && role.role == chain.name()
                    && session.is_none_or(|session| role.session == session)
            });
            let expected = format!(
                "arn:{}:sts::{account}:assumed-role/{}/{}",
                chain.partition(),
                chain.name(),
                session.unwrap_or("*"),
            );
            (matches, expected)
        }
        None => (
            role.is_some_and(|role| is_permission_set_role(role.role, &aws.role_name)),
            format!(
                "arn:*:sts::{account}:assumed-role/{PERMISSION_SET_ROLE_PREFIX}{}_*/*",
                aws.role_name
            ),
        ),
    };
    if matches {
        return Ok(());
    }
    Err(IdentityMismatch {
        expected,
        account: identity.account.clone(),
        arn: identity.arn.clone(),
    })
}

/// Whether `role` is the role Identity Center creates for `permission_set`:
/// `AWSReservedSSO_<permission set>_<suffix>`.
///
/// The suffix must be non-empty and alphanumeric. Permission set names may
/// contain `_`, so without that rule `ApolloAgent` would also match the role of
/// a permission set called `ApolloAgent_ReadOnly`. AWS's docs show the suffix
/// only by example (16 hex digits), so its length isn't checked.
fn is_permission_set_role(role: &str, permission_set: &PermissionSetName) -> bool {
    role.strip_prefix(PERMISSION_SET_ROLE_PREFIX)
        .and_then(|rest| rest.strip_prefix(permission_set.as_str()))
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|suffix| {
            !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::values::ContextName;
    use crate::creds::fake::{APOLLO_ROLE, identity};

    const CONFIG: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.underscored.aws]
sso = "work"
account_id = "111122223333"
role_name = "Apollo_Agent"
region = "us-west-2"

[contexts.galileo.aws]
sso = "work"
account_id = "111122223333"
role_name = "Developer"
chain_role_arn = "arn:aws:iam::111122223333:role/team/sub/galileo-agent"
region = "us-east-1"

[contexts.insight.aws]
sso = "work"
account_id = "111122223333"
role_name = "Developer"
chain_role_arn = "arn:aws:iam::111122223333:role/insight-agent"
session_name = "hitch-insight"
region = "us-east-1"
"#;

    fn aws(context: &str) -> AwsIdentity {
        let config = Config::parse(CONFIG).unwrap();
        let name = ContextName::parse(context).unwrap();
        config.context(&name).unwrap().aws.clone().unwrap()
    }

    fn accepts(context: &str, arn: &str) {
        let result = check(&aws(context), &identity("111122223333", arn));
        assert!(result.is_ok(), "{context} refused {arn}: {result:?}");
    }

    fn refuses(context: &str, arn: &str) {
        let result = check(&aws(context), &identity("111122223333", arn));
        assert!(result.is_err(), "{context} accepted {arn}");
    }

    #[test]
    fn parses_assumed_role_arns() {
        assert_eq!(
            AssumedRole::parse(APOLLO_ROLE),
            Some(AssumedRole {
                partition: "aws",
                account: "111122223333",
                role: "AWSReservedSSO_ApolloAgent_0123456789abcdef",
                session: "jane@example.com",
            })
        );
        assert_eq!(
            AssumedRole::parse("arn:aws-us-gov:sts::111122223333:assumed-role/galileo-agent/s")
                .map(|role| role.partition),
            Some("aws-us-gov")
        );
    }

    #[test]
    fn refuses_to_parse_anything_but_an_assumed_role() {
        for arn in [
            "",
            "arn:aws:iam::111122223333:user/jane",
            "arn:aws:iam::111122223333:root",
            "arn:aws:sts::111122223333:federated-user/jane",
            "arn:aws:iam::111122223333:role/galileo-agent",
            "arn:aws:iam::111122223333:assumed-role/galileo-agent/session",
            "arn:aws:sts::111122223333:assumed-role/galileo-agent",
            "arn:aws:sts::111122223333:assumed-role/galileo-agent/",
            "arn:aws:sts::111122223333:assumed-role//session",
            "arn:aws:sts::111122223333:assumed-role/team/galileo-agent/session",
            "arn:aws:sts:us-east-1:111122223333:assumed-role/galileo-agent/session",
            "arn:aws:sts::11112222333:assumed-role/galileo-agent/session",
            "arn:evil:sts::111122223333:assumed-role/galileo-agent/session",
            "arn:aws:sts::111122223333:assumed-role/galileo-agent/session:x",
            "arn:aws:sts::111122223333",
        ] {
            assert_eq!(AssumedRole::parse(arn), None, "{arn}");
        }
    }

    #[test]
    fn accepts_the_permission_sets_role() {
        accepts("apollo", APOLLO_ROLE);
        accepts(
            "apollo",
            "arn:aws-us-gov:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_abc/jane",
        );
        accepts(
            "underscored",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Apollo_Agent_0123456789abcdef/jane",
        );
    }

    #[test]
    fn refuses_other_roles_for_a_permission_set_context() {
        for arn in [
            // Another permission set whose name starts with this one's.
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_ReadOnly_0123456789abcdef/jane",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgentX_0123456789abcdef/jane",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Other_0123456789abcdef/jane",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_/jane",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent/jane",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_01-23/jane",
            "arn:aws:sts::111122223333:assumed-role/ApolloAgent/jane",
            "arn:aws:sts::111122223333:assumed-role/awsreservedsso_ApolloAgent_0123/jane",
            "arn:aws:sts::444455556666:assumed-role/AWSReservedSSO_ApolloAgent_0123456789abcdef/jane",
            "arn:aws:iam::111122223333:user/AWSReservedSSO_ApolloAgent_0123456789abcdef",
        ] {
            refuses("apollo", arn);
        }
    }

    #[test]
    fn refuses_a_reported_account_that_differs_from_the_contexts() {
        let result = check(&aws("apollo"), &identity("444455556666", APOLLO_ROLE));
        assert!(result.is_err());
    }

    #[test]
    fn accepts_the_chained_role_by_its_name_without_the_path() {
        accepts(
            "galileo",
            "arn:aws:sts::111122223333:assumed-role/galileo-agent/jane@example.com",
        );
    }

    #[test]
    fn refuses_other_roles_for_a_chained_context() {
        for arn in [
            // The permission set's role: the chain wasn't applied.
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Developer_0123456789abcdef/jane",
            "arn:aws:sts::111122223333:assumed-role/galileo-agent-2/jane",
            "arn:aws:sts::111122223333:assumed-role/sub/jane",
            "arn:aws:sts::111122223333:assumed-role/agent/jane",
            "arn:aws-us-gov:sts::111122223333:assumed-role/galileo-agent/jane",
            "arn:aws:sts::444455556666:assumed-role/galileo-agent/jane",
        ] {
            refuses("galileo", arn);
        }
    }

    #[test]
    fn a_configured_session_name_must_match() {
        accepts(
            "insight",
            "arn:aws:sts::111122223333:assumed-role/insight-agent/hitch-insight",
        );
        refuses(
            "insight",
            "arn:aws:sts::111122223333:assumed-role/insight-agent/jane",
        );
    }

    #[test]
    fn a_mismatch_says_what_was_expected_and_escapes_what_aws_returned() {
        let mismatch = check(
            &aws("apollo"),
            &identity(
                "111122223333",
                "arn:aws:sts::111122223333:assumed-role/x/\u{1b}[31m",
            ),
        )
        .unwrap_err();
        let message = mismatch.to_string();
        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(
            message.contains("arn:*:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_*/*"),
            "{message}"
        );

        let mismatch = check(&aws("galileo"), &identity("111122223333", APOLLO_ROLE)).unwrap_err();
        assert_eq!(
            mismatch.expected,
            "arn:aws:sts::111122223333:assumed-role/galileo-agent/*"
        );
        let mismatch = check(&aws("insight"), &identity("111122223333", APOLLO_ROLE)).unwrap_err();
        assert_eq!(
            mismatch.expected,
            "arn:aws:sts::111122223333:assumed-role/insight-agent/hitch-insight"
        );
    }
}
