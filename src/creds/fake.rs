//! A scripted fake of what hitch asks of AWS, a fake clock, and fixtures
//! shared by the credential tests.
//!
//! Each call takes the next scripted response for its kind and is recorded
//! with its arguments, secrets included, so tests can check exactly what was
//! asked. A call with no scripted response fails with [`AwsError::Failed`],
//! except the version check, which passes unless a test says otherwise.

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::api::{Account, Aws, AwsError, CallerIdentity, RoleCredentials, SecretString};
use crate::config::values::{AccountId, PermissionSetName, Region, SsoName};
use crate::sso_cache::{SignIns, SsoToken};
use crate::time::{Clock, Timestamp};

/// 2026-12-11T18:00:00Z: where fake clocks start, and what fixture times are
/// relative to.
pub const NOW: u64 = 1_797_012_000;
pub const MINUTE: i64 = 60;
pub const HOUR: i64 = 3600;
pub const DAY: i64 = 86_400;

/// The time `offset` seconds from [`NOW`].
pub fn at(offset: i64) -> Timestamp {
    Timestamp::from_unix_seconds(NOW.checked_add_signed(offset).unwrap())
}

pub fn secret(value: &str) -> SecretString {
    SecretString::new(value)
}

pub fn identity(account: &str, arn: &str) -> CallerIdentity {
    CallerIdentity {
        account: account.into(),
        arn: arn.into(),
    }
}

/// [`AwsError::Failed`] with `message`.
pub fn failed(message: &str) -> AwsError {
    AwsError::Failed(message.into())
}

/// The permission-set role of the tests' `apollo` context.
pub const APOLLO_ROLE: &str = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_ApolloAgent_0123456789abcdef/jane@example.com";

/// Role credentials tagged `tag`: key ID `ASIA<tag>`, secret `key-<tag>`,
/// session token `token-<tag>`.
pub fn credentials(tag: &str, expiration: Timestamp) -> RoleCredentials {
    RoleCredentials {
        access_key_id: secret(&format!("ASIA{tag}")),
        secret_access_key: secret(&format!("key-{tag}")),
        session_token: secret(&format!("token-{tag}")),
        expiration,
    }
}

/// Scripts a launch of `apollo` once signed in: it gets
/// `credentials("fetched", ..)`, which AWS confirms as `apollo`'s role.
pub fn script_apollo_launch(aws: &FakeAws) {
    aws.on_export_credentials(Ok(credentials("fetched", at(HOUR))));
    aws.on_get_caller_identity(Ok(identity("111122223333", APOLLO_ROLE)));
}

/// The AWS CLI's token for the tests' `work` SSO session: access token
/// `access-1`, valid until `expires_at`.
pub fn sso_token(expires_at: Timestamp) -> SsoToken {
    SsoToken {
        access_token: secret("access-1"),
        expires_at,
        renewable_until: Some(at(90 * DAY)),
        start_url: Some("https://example.awsapps.com/start".into()),
        region: Some("us-east-1".into()),
    }
}

/// The AWS CLI's token for `work` after a new sign-in: access token
/// `access-2`.
pub fn new_token() -> SsoToken {
    SsoToken {
        access_token: secret("access-2"),
        ..sso_token(at(HOUR))
    }
}

/// A recorded call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    CheckVersion,
    ExportCredentials {
        /// The contents of the AWS CLI config file when the call was made.
        config: String,
        profile: String,
    },
    GetCallerIdentity {
        region: String,
        access_key_id: String,
    },
    SsoLogin {
        /// The contents of the AWS CLI config file when the call was made.
        config: String,
        sso: String,
    },
    ListAccounts {
        region: String,
        access_token: String,
    },
    ListAccountRoles {
        region: String,
        access_token: String,
        account_id: String,
    },
}

type Queue<T> = VecDeque<Result<T, AwsError>>;

#[derive(Default)]
struct State {
    calls: Vec<Call>,
    version: Option<AwsError>,
    export_credentials: Queue<RoleCredentials>,
    get_caller_identity: Queue<CallerIdentity>,
    /// Each sign-in's result: the token the CLI holds afterwards.
    sso_login: Queue<Option<SsoToken>>,
    sso_token: Option<SsoToken>,
    list_accounts: Queue<Vec<Account>>,
    list_account_roles: Queue<Vec<PermissionSetName>>,
}

#[derive(Default)]
pub struct FakeAws {
    state: Mutex<State>,
}

impl FakeAws {
    /// The calls made so far, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.state.lock().unwrap().calls.clone()
    }

    /// Makes the version check fail with `error`.
    pub fn fail_version_check(&self, error: AwsError) {
        self.state.lock().unwrap().version = Some(error);
    }

    pub fn on_export_credentials(&self, response: Result<RoleCredentials, AwsError>) {
        let mut state = self.state.lock().unwrap();
        state.export_credentials.push_back(response);
    }

    pub fn on_get_caller_identity(&self, response: Result<CallerIdentity, AwsError>) {
        let mut state = self.state.lock().unwrap();
        state.get_caller_identity.push_back(response);
    }

    /// Scripts a sign-in. One that works leaves the CLI holding `token`.
    pub fn on_sso_login(&self, response: Result<Option<SsoToken>, AwsError>) {
        self.state.lock().unwrap().sso_login.push_back(response);
    }

    /// Sets the token the CLI holds for every SSO session.
    pub fn set_sso_token(&self, token: Option<SsoToken>) {
        self.state.lock().unwrap().sso_token = token;
    }

    pub fn on_list_accounts(&self, response: Result<Vec<Account>, AwsError>) {
        self.state.lock().unwrap().list_accounts.push_back(response);
    }

    pub fn on_list_account_roles(&self, response: Result<Vec<PermissionSetName>, AwsError>) {
        let mut state = self.state.lock().unwrap();
        state.list_account_roles.push_back(response);
    }

    /// Records `call` and returns the next response from the queue `pick`
    /// chooses.
    fn respond<T>(
        &self,
        call: Call,
        pick: impl FnOnce(&mut State) -> &mut Queue<T>,
    ) -> Result<T, AwsError> {
        let mut state = self.state.lock().unwrap();
        let unexpected = format!("the fake has no response for {call:?}");
        state.calls.push(call);
        pick(&mut state)
            .pop_front()
            .unwrap_or(Err(AwsError::Failed(unexpected)))
    }
}

/// The contents of the AWS CLI config file a call was given.
fn config_text(config: &Path) -> String {
    fs::read_to_string(config).unwrap_or_else(|error| format!("<{error}>"))
}

impl Aws for FakeAws {
    fn check_version(&self) -> Result<(), AwsError> {
        let mut state = self.state.lock().unwrap();
        state.calls.push(Call::CheckVersion);
        state.version.clone().map_or(Ok(()), Err)
    }

    fn export_credentials(
        &self,
        config: &Path,
        profile: &str,
    ) -> Result<RoleCredentials, AwsError> {
        let call = Call::ExportCredentials {
            config: config_text(config),
            profile: profile.to_owned(),
        };
        self.respond(call, |state| &mut state.export_credentials)
    }

    fn get_caller_identity(
        &self,
        region: &Region,
        credentials: &RoleCredentials,
    ) -> Result<CallerIdentity, AwsError> {
        let call = Call::GetCallerIdentity {
            region: region.to_string(),
            access_key_id: credentials.access_key_id.expose().to_owned(),
        };
        self.respond(call, |state| &mut state.get_caller_identity)
    }

    fn sso_login(&self, config: &Path, sso: &SsoName) -> Result<(), AwsError> {
        let call = Call::SsoLogin {
            config: config_text(config),
            sso: sso.to_string(),
        };
        let token = self.respond(call, |state| &mut state.sso_login)?;
        self.set_sso_token(token);
        Ok(())
    }

    fn list_accounts(
        &self,
        region: &Region,
        access_token: &SecretString,
    ) -> Result<Vec<Account>, AwsError> {
        let call = Call::ListAccounts {
            region: region.to_string(),
            access_token: access_token.expose().to_owned(),
        };
        self.respond(call, |state| &mut state.list_accounts)
    }

    fn list_account_roles(
        &self,
        region: &Region,
        access_token: &SecretString,
        account_id: &AccountId,
    ) -> Result<Vec<PermissionSetName>, AwsError> {
        let call = Call::ListAccountRoles {
            region: region.to_string(),
            access_token: access_token.expose().to_owned(),
            account_id: account_id.to_string(),
        };
        self.respond(call, |state| &mut state.list_account_roles)
    }
}

/// The fake CLI's sign-in is the same for every SSO session.
impl SignIns for FakeAws {
    fn token(&self, _sso: &SsoName) -> Option<SsoToken> {
        self.state.lock().unwrap().sso_token.clone()
    }
}

/// A clock stopped at [`NOW`]. It counts how often it is read, so a test
/// can wait for another thread to reach a point.
#[derive(Default)]
pub struct FakeClock {
    reads: AtomicUsize,
}

impl FakeClock {
    /// How many times the time has been read.
    pub fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        self.reads.fetch_add(1, Ordering::SeqCst);
        at(0)
    }
}
