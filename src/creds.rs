//! Credential logic over the AWS CLI (ADR-010 to ADR-013, ADR-026, and
//! requirement R7).
//!
//! The AWS CLI holds the SSO sign-in and makes the calls. hitch's own files
//! are each context's cached role credentials and the AWS CLI config files
//! it generates. The cache is read without a lock (writes replace it
//! atomically). To change one of its files, a process takes the file's lock,
//! reads the cache again in case another process just changed it, and only
//! then acts. The steps that change a file take a [`ContextLock`] or
//! [`SsoLock`], so they can't run without the lock. No process holds both
//! locks at once.

pub mod api;
#[cfg(test)]
pub(crate) mod fake;
mod files;
mod identity;
mod profile;

use std::cell::Cell;
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use api::{Account, Aws, AwsError, CallerIdentity, RoleCredentials, SecretString};
pub use identity::IdentityMismatch;

use crate::config::values::{
    AccountId, ContextName, PermissionSetName, Region, SessionName, SsoName,
};
use crate::config::{AwsIdentity, Config, SsoSession, UnknownContext};
use crate::paths::{DataPath, layout};
use crate::secret_store::{LockGuard, Secret, SecretStore, StoreError};
use crate::sso_cache::{self, SessionStatus, SignIns};
use crate::time::{Clock, Timestamp};

/// Cached role credentials are used while they have more than this left
/// (ADR-011).
pub const ROLE_CREDENTIALS_MARGIN: Duration = Duration::from_secs(15 * 60);

/// The AWS CLI's access token is handed to a listing only while it has more
/// than this left, so it doesn't expire part way through.
const ACCESS_TOKEN_MARGIN: Duration = Duration::from_secs(60);

/// How long chained-role credentials last: AWS's maximum for role chaining.
pub const CHAINED_ROLE_DURATION: Duration = Duration::from_secs(3600);

/// What hitch can do with files alone: its own, the contexts' cached role
/// credentials, which it reads, locks and deletes, and the AWS CLI's
/// sign-ins, which it only reads. It holds nothing that can call AWS.
/// `hitch logout` and `hitch status` use only this.
pub struct CredFiles<'a> {
    config: &'a Config,
    store: &'a SecretStore,
    clock: &'a dyn Clock,
    sign_ins: &'a dyn SignIns,
}

/// Gets and checks credentials through the AWS CLI, keeping them in the
/// credential files.
pub struct Creds<'a> {
    files: CredFiles<'a>,
    aws: &'a dyn Aws,
}

/// Why credentials couldn't be had. Never contains a secret.
#[derive(Debug)]
pub enum CredsError {
    /// The config file has no context by this name.
    UnknownContext(UnknownContext),
    /// The context has no `[aws]` table.
    NoAwsIdentity(ContextName),
    /// The config file has no SSO session by this name.
    UnknownSso(SsoName),
    /// The AWS CLI has no usable sign-in for the SSO session, and only a new
    /// one helps.
    NotLoggedIn(SsoName),
    /// A sign-in just worked, and the AWS CLI still has no sign-in hitch can
    /// use for the SSO session.
    StillNotLoggedIn(SsoName),
    /// The AWS CLI's sign-in under the SSO session's name is to another
    /// start URL or region than the session's in hitch's config.
    OtherSignIn(SsoName),
    /// The sign-in at the terminal failed or was abandoned.
    LoginFailed { sso: SsoName, error: AwsError },
    /// Something hitch asked of AWS failed for another reason, such as
    /// throttling or a missing role assignment.
    Aws {
        action: &'static str,
        error: AwsError,
    },
    /// The chained role would reuse the permission set's session name, but
    /// that name isn't a valid role session name.
    UnusableSessionName {
        context: ContextName,
        session: String,
    },
    /// The permission set's credentials aren't an assumed role's, so they
    /// give no session name to reuse.
    UnexpectedIdentity,
    /// The credentials belong to a different identity from the context's.
    IdentityMismatch {
        context: ContextName,
        mismatch: IdentityMismatch,
    },
    /// Credentials couldn't be turned into JSON.
    Encode,
    /// The secret store refused or failed.
    Store(StoreError),
}

impl fmt::Display for CredsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Names are validated, so they are safe to show as they are. Text
        // from AWS is escaped by the types that hold it.
        match self {
            Self::UnknownContext(error) => error.fmt(f),
            Self::NoAwsIdentity(name) => write!(
                f,
                "context \"{name}\" has no [contexts.{name}.aws] table, \
                 so hitch doesn't manage AWS credentials for it"
            ),
            Self::UnknownSso(name) => {
                write!(f, "there is no [sso.{name}] table in the config file")
            }
            Self::NotLoggedIn(sso) => write!(
                f,
                "SSO session \"{sso}\" has no usable sign-in; run: hitch login {sso}"
            ),
            Self::StillNotLoggedIn(sso) => write!(
                f,
                "signed in to SSO session \"{sso}\", but the AWS CLI still has no sign-in \
                 hitch can use for it"
            ),
            Self::OtherSignIn(sso) => write!(
                f,
                "SSO session \"{sso}\": the AWS CLI's sign-in under this name is to another \
                 start URL or region, and hitch won't use or replace it; give [sso.{sso}] the \
                 name that ~/.aws/config has for its start URL, or a name the AWS CLI \
                 doesn't use"
            ),
            Self::LoginFailed { sso, error } => {
                write!(f, "could not sign in to SSO session \"{sso}\": {error}")
            }
            Self::Aws { action, error } => write!(f, "could not {action}: {error}"),
            Self::UnusableSessionName { context, session } => write!(
                f,
                "context \"{context}\": the Identity Center session name {session:?} \
                 can't be reused for the chained role; set session_name in \
                 [contexts.{context}.aws]"
            ),
            Self::UnexpectedIdentity => f.write_str(
                "AWS returned an unexpected identity for the permission set's credentials",
            ),
            Self::IdentityMismatch { context, mismatch } => {
                write!(f, "context \"{context}\": {mismatch}")
            }
            Self::Encode => f.write_str("could not encode the role credentials as JSON"),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CredsError {}

impl From<StoreError> for CredsError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// An SSO session from the config: its name and settings.
#[derive(Clone, Copy)]
struct Sso<'a> {
    name: &'a SsoName,
    settings: &'a SsoSession,
}

/// A Bedrock context and the SSO session it uses.
struct Target<'a> {
    name: &'a ContextName,
    aws: &'a AwsIdentity,
    sso: Sso<'a>,
}

/// Proof that this process holds an SSO session's lock, which signing in to
/// it and writing its AWS CLI config require.
struct SsoLock<'a> {
    sso: Sso<'a>,
    _guard: LockGuard,
}

/// Proof that this process holds a context's lock, which the steps that
/// change its files or delete its directory require.
struct ContextLock<'a> {
    context: &'a ContextName,
    _guard: LockGuard,
}

impl<'a> ContextLock<'a> {
    /// Takes context `context`'s lock, waiting up to `wait`.
    fn take(
        store: &SecretStore,
        context: &'a ContextName,
        wait: Duration,
    ) -> Result<Self, CredsError> {
        let guard = store.lock(&layout::role_credentials_lock(context), wait)?;
        Ok(Self {
            context,
            _guard: guard,
        })
    }
}

/// The AWS CLI config file a fetch runs the CLI with, held with the lock
/// that guards it.
#[derive(Clone, Copy)]
enum CliConfig<'l> {
    /// A context's own, kept in its directory.
    Context(&'l ContextLock<'l>),
    /// An SSO session's, for a context that isn't in the config file yet,
    /// so that nothing is left in a directory of its own (ADR-019).
    Session(&'l SsoLock<'l>),
}

impl CliConfig<'_> {
    fn file(self) -> DataPath {
        match self {
            Self::Context(lock) => layout::cli_config(lock.context),
            Self::Session(lock) => layout::sso_cli_config(lock.sso.name),
        }
    }
}

/// Deletes context `name`'s directory under the data root, with everything
/// in it: its harness config directory, AWS files, cached credentials and
/// lock file (ADR-024). The context needn't be in the config. Its lock is
/// taken first, waiting up to `lock_wait`, so a `hitch creds` in progress
/// finishes and its result is deleted too. Returns whether there was a
/// directory.
pub fn delete_context(
    store: &SecretStore,
    name: &ContextName,
    lock_wait: Duration,
) -> Result<bool, CredsError> {
    if store.existing_dir(&layout::context_dir(name))?.is_none() {
        return Ok(false);
    }
    let lock = ContextLock::take(store, name, lock_wait)?;
    remove_context_dir(store, lock)
}

/// Deletes the locked context's directory, its lock file included.
fn remove_context_dir(store: &SecretStore, lock: ContextLock<'_>) -> Result<bool, CredsError> {
    Ok(store.remove_dir(&layout::context_dir(lock.context))?)
}

/// Maps a failure of something hitch asked of AWS: a missing or unusable
/// sign-in means only a new sign-in to `sso` helps, and anything else is
/// [`CredsError::Aws`].
fn not_logged_in_or_failed<'s>(
    action: &'static str,
    sso: &'s SsoName,
) -> impl FnOnce(AwsError) -> CredsError + 's {
    move |error| match error {
        AwsError::NeedsLogin => CredsError::NotLoggedIn(sso.clone()),
        error => CredsError::Aws { action, error },
    }
}

impl<'a> CredFiles<'a> {
    pub fn new(
        config: &'a Config,
        store: &'a SecretStore,
        clock: &'a dyn Clock,
        sign_ins: &'a dyn SignIns,
    ) -> Self {
        Self {
            config,
            store,
            clock,
            sign_ins,
        }
    }

    /// The state of the AWS CLI's sign-in to SSO session `name`, for
    /// `hitch status`. Reads the CLI's token file only (ADR-015).
    pub fn session_status(&self, name: &SsoName) -> Result<SessionStatus, CredsError> {
        let sso = self.sso(name)?;
        let token = self.sign_ins.token(name);
        Ok(sso_cache::status(
            token.as_ref(),
            sso.settings,
            self.clock.now(),
        ))
    }

    /// Deletes the cached credentials of every context that uses SSO
    /// session `name` (`hitch logout`), and what hitch kept for the session
    /// before it shared the AWS CLI's sign-in. The CLI's sign-in itself is
    /// the CLI's to end. Lock files are kept. `lock_wait` bounds each wait
    /// for another process's lock.
    pub fn logout(&self, name: &SsoName, lock_wait: Duration) -> Result<(), CredsError> {
        let sso = self.sso(name)?;
        {
            let _lock = self.lock_sso(sso, lock_wait)?;
            self.forget_old_tokens(name)?;
            self.store.remove(&layout::sso_cli_config(name))?;
        }
        // The session's lock is released first: no process holds both. A
        // renewal in progress finishes first, and its result is deleted.
        for (context, settings) in self.config.contexts() {
            if settings.aws.as_ref().is_some_and(|aws| aws.sso == *name) {
                let _lock = self.lock_context(context, lock_wait)?;
                self.store.remove(&layout::role_credentials(context))?;
            }
        }
        Ok(())
    }

    /// When the context's cached credentials expire, or `None` if there is no
    /// cache or it doesn't parse, for `hitch status`. Reads the cache only.
    pub fn cached_expiration(
        &self,
        context: &ContextName,
    ) -> Result<Option<Timestamp>, CredsError> {
        Ok(self
            .read_cache(context)?
            .map(|(_, credentials)| credentials.expiration))
    }

    /// Deletes the tokens hitch kept for SSO session `name` before it
    /// shared the AWS CLI's sign-in (ADR-026). Nothing reads them, and they
    /// hold a refresh token.
    fn forget_old_tokens(&self, name: &SsoName) -> Result<(), CredsError> {
        Ok(self.store.remove(&layout::old_sso_tokens(name))?)
    }

    /// The Bedrock context `name` and its SSO session.
    fn target<'c>(&'c self, name: &'c ContextName) -> Result<Target<'c>, CredsError> {
        let context = self
            .config
            .require_context(name)
            .map_err(CredsError::UnknownContext)?;
        let aws = context
            .aws
            .as_ref()
            .ok_or_else(|| CredsError::NoAwsIdentity(name.clone()))?;
        Ok(Target {
            name,
            aws,
            sso: self.sso(&aws.sso)?,
        })
    }

    /// The SSO session called `name` in the config.
    fn sso<'c>(&'c self, name: &'c SsoName) -> Result<Sso<'c>, CredsError> {
        let settings = self
            .config
            .sso_session(name)
            .ok_or_else(|| CredsError::UnknownSso(name.clone()))?;
        Ok(Sso { name, settings })
    }

    fn lock_sso<'s>(&self, sso: Sso<'s>, wait: Duration) -> Result<SsoLock<'s>, CredsError> {
        let guard = self.store.lock(&layout::sso_lock(sso.name), wait)?;
        Ok(SsoLock { sso, _guard: guard })
    }

    /// The SSO session's lock, if no process holds it.
    fn try_lock_sso<'s>(&self, sso: Sso<'s>) -> Result<Option<SsoLock<'s>>, CredsError> {
        let guard = self.store.try_lock(&layout::sso_lock(sso.name))?;
        Ok(guard.map(|guard| SsoLock { sso, _guard: guard }))
    }

    fn lock_context<'c>(
        &self,
        context: &'c ContextName,
        wait: Duration,
    ) -> Result<ContextLock<'c>, CredsError> {
        ContextLock::take(self.store, context, wait)
    }

    /// The cache file as it is, if it holds role credentials with more than
    /// [`ROLE_CREDENTIALS_MARGIN`] left. A cache that doesn't parse is a miss.
    fn cached(&self, context: &ContextName) -> Result<Option<SecretString>, CredsError> {
        let Some((file, credentials)) = self.read_cache(context)? else {
            return Ok(None);
        };
        let fresh_after = self.clock.now().saturating_add(ROLE_CREDENTIALS_MARGIN);
        // JSON that parsed is UTF-8.
        Ok((credentials.expiration > fresh_after)
            .then(|| std::str::from_utf8(file.expose()).ok())
            .flatten()
            .map(SecretString::new))
    }

    /// The cache file and the credentials in it, if it parses.
    fn read_cache(
        &self,
        context: &ContextName,
    ) -> Result<Option<(Secret, RoleCredentials)>, CredsError> {
        let Some(file) = self.store.read(&layout::role_credentials(context))? else {
            return Ok(None);
        };
        Ok(RoleCredentials::from_json(file.expose()).map(|credentials| (file, credentials)))
    }

    /// Caches `credentials` and returns the JSON written.
    fn save_role_credentials(
        &self,
        lock: &ContextLock<'_>,
        credentials: &RoleCredentials,
    ) -> Result<SecretString, CredsError> {
        let json = credentials.to_json().map_err(|_| CredsError::Encode)?;
        self.store.write(
            &layout::role_credentials(lock.context),
            json.expose().as_bytes(),
        )?;
        Ok(json)
    }
}

impl<'a> Creds<'a> {
    pub fn new(
        config: &'a Config,
        store: &'a SecretStore,
        aws: &'a dyn Aws,
        clock: &'a dyn Clock,
        sign_ins: &'a dyn SignIns,
    ) -> Self {
        Self {
            files: CredFiles::new(config, store, clock, sign_ins),
            aws,
        }
    }

    /// Credentials for `hitch creds`, as the `credential_process` JSON to
    /// print: the cache file as it is if it has more than
    /// [`ROLE_CREDENTIALS_MARGIN`] left, otherwise new credentials, which are
    /// cached. Never signs in: nobody is there. `lock_wait` bounds the wait
    /// for another process's lock.
    pub fn credential_process(
        &self,
        context: &ContextName,
        lock_wait: Duration,
    ) -> Result<SecretString, CredsError> {
        let target = self.files.target(context)?;
        if let Some(cached) = self.files.cached(context)? {
            return Ok(cached);
        }
        let lock = self.files.lock_context(context, lock_wait)?;
        // Another process may have renewed them while this one waited.
        if let Some(cached) = self.files.cached(context)? {
            return Ok(cached);
        }
        let credentials = self.fetch(&target, CliConfig::Context(&lock))?;
        self.files.save_role_credentials(&lock, &credentials)
    }

    /// Credentials for starting a harness (ADR-010), cached only once AWS
    /// confirms they are the context's role (R7). Returns the confirmed
    /// identity.
    ///
    /// hitch's own cache is never used: it doesn't record which role it
    /// holds, so after a config change it could hold another role's
    /// credentials.
    ///
    /// If the AWS CLI has no usable sign-in for the SSO session, this signs
    /// in at the terminal once, calling `announce` first, and tries again.
    /// `lock_wait` bounds each wait for another process's locks.
    pub fn launch(
        &self,
        context: &ContextName,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
    ) -> Result<CallerIdentity, CredsError> {
        let target = self.files.target(context)?;
        self.files.forget_old_tokens(target.sso.name)?;
        self.signing_in_once(target.sso, announce, lock_wait, || {
            let lock = self.files.lock_context(target.name, lock_wait)?;
            let (credentials, identity) =
                self.fetch_confirmed(&target, CliConfig::Context(&lock))?;
            self.files.save_role_credentials(&lock, &credentials)?;
            Ok(identity)
        })
    }

    /// Like [`Creds::launch`], but leaves nothing behind: for setup, which
    /// checks a context before it is in the config file (ADR-019). Cached
    /// credentials for a context the config lacks would be out of
    /// `hitch logout`'s reach.
    pub fn check(
        &self,
        context: &ContextName,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
    ) -> Result<CallerIdentity, CredsError> {
        let target = self.files.target(context)?;
        self.signing_in_once(target.sso, announce, lock_wait, || {
            let lock = self.files.lock_sso(target.sso, lock_wait)?;
            let config = CliConfig::Session(&lock);
            let confirmed = self.fetch_confirmed(&target, config);
            let removed = self.files.store.remove(&config.file());
            let (_, identity) = confirmed?;
            removed?;
            Ok(identity)
        })
    }

    /// The accounts the person can reach through SSO session `sso`
    /// (ADR-019). Signs in, at the terminal, if the AWS CLI has no usable
    /// access token for the session or the portal refuses it.
    ///
    /// `None` means the CLI signed in and hitch still has no access token
    /// to list with: it can't read the CLI's sign-in (ADR-026).
    pub fn accounts(
        &self,
        sso: &SsoName,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
    ) -> Result<Option<Vec<Account>>, CredsError> {
        self.with_access_token(
            sso,
            announce,
            lock_wait,
            "list your AWS accounts",
            |region, token| self.aws.list_accounts(region, token),
        )
    }

    /// The person's permission sets in `account`, as [`Creds::accounts`].
    pub fn permission_sets(
        &self,
        sso: &SsoName,
        account: &AccountId,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
    ) -> Result<Option<Vec<PermissionSetName>>, CredsError> {
        self.with_access_token(
            sso,
            announce,
            lock_wait,
            "list your permission sets",
            |region, token| self.aws.list_account_roles(region, token, account),
        )
    }

    /// Signs in to SSO session `name` with the AWS CLI (`hitch login`), even
    /// if its sign-in still works. `announce` is called just before the CLI
    /// takes over the terminal. `lock_wait` bounds the wait for another
    /// process signing in to the session.
    pub fn login(
        &self,
        name: &SsoName,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
    ) -> Result<(), CredsError> {
        let lock = self.files.lock_sso(self.files.sso(name)?, lock_wait)?;
        self.files.forget_old_tokens(name)?;
        self.sign_in(&lock, announce)
    }

    /// Runs `attempt`. If it fails because the AWS CLI has no usable
    /// sign-in for the SSO session, signs in at the terminal once and runs
    /// it again. A person is there, so a browser sign-in is fine.
    ///
    /// If another process holds the session's lock, it is signing in:
    /// this one waits for it and tries its sign-in first.
    fn signing_in_once<T>(
        &self,
        sso: Sso<'_>,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
        attempt: impl Fn() -> Result<T, CredsError>,
    ) -> Result<T, CredsError> {
        let failed_for_want_of_a_sign_in =
            |result: &Result<T, CredsError>| matches!(result, Err(CredsError::NotLoggedIn(_)));
        let first = attempt();
        if !failed_for_want_of_a_sign_in(&first) {
            return first;
        }
        let lock = match self.files.try_lock_sso(sso)? {
            Some(lock) => lock,
            None => {
                drop(self.files.lock_sso(sso, lock_wait)?);
                let second = attempt();
                if !failed_for_want_of_a_sign_in(&second) {
                    return second;
                }
                self.files.lock_sso(sso, lock_wait)?
            }
        };
        self.sign_in(&lock, announce)?;
        // Released before the attempt, which may take a lock of its own.
        drop(lock);
        attempt().map_err(|error| match error {
            CredsError::NotLoggedIn(sso) => CredsError::StillNotLoggedIn(sso),
            error => error,
        })
    }

    /// Signs in to the locked SSO session with the AWS CLI, which shows the
    /// person what to do and opens their browser.
    fn sign_in(
        &self,
        lock: &SsoLock<'_>,
        announce: &mut dyn FnMut(&SsoName),
    ) -> Result<(), CredsError> {
        let name = lock.sso.name;
        let file = layout::sso_cli_config(name);
        let config = self.write_cli_config(lock.sso, None, None, &file)?;
        announce(name);
        let signed_in = self.aws.sso_login(&config, name);
        // The config file was only for the sign-in.
        let removed = self.files.store.remove(&file);
        signed_in.map_err(|error| CredsError::LoginFailed {
            sso: name.clone(),
            error,
        })?;
        Ok(removed?)
    }

    /// Makes `call` with the AWS CLI's access token for SSO session `name`,
    /// and the session's region. Signs in first if there is no usable
    /// token, and once more if AWS refuses the token. `None` means that
    /// even after a sign-in there was no token to make the call with.
    fn with_access_token<T>(
        &self,
        name: &SsoName,
        announce: &mut dyn FnMut(&SsoName),
        lock_wait: Duration,
        action: &'static str,
        call: impl Fn(&Region, &SecretString) -> Result<T, AwsError>,
    ) -> Result<Option<T>, CredsError> {
        let sso = self.files.sso(name)?;
        // Whether the last attempt got as far as having a token.
        let had_token = Cell::new(false);
        let called = self.signing_in_once(sso, announce, lock_wait, || {
            had_token.set(false);
            let token = self.access_token(sso)?;
            had_token.set(true);
            call(&sso.settings.region, &token).map_err(not_logged_in_or_failed(action, name))
        });
        match called {
            Ok(result) => Ok(Some(result)),
            Err(CredsError::StillNotLoggedIn(_)) if !had_token.get() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Writes the AWS CLI config for SSO session `sso` to `file`, with the
    /// profiles for `aws` if given, and returns the file's path.
    ///
    /// Every run of the CLI that uses a sign-in gets its config from here,
    /// so this is where a sign-in to somewhere else under the session's
    /// name is refused. The CLI finds a sign-in by the session's name
    /// alone: it would send that sign-in's token to this session's portal,
    /// and a new sign-in would replace it, breaking whatever else uses it.
    fn write_cli_config(
        &self,
        sso: Sso<'_>,
        aws: Option<&AwsIdentity>,
        chain_session: Option<&SessionName>,
        file: &DataPath,
    ) -> Result<PathBuf, CredsError> {
        let sign_in = self.files.sign_ins.token(sso.name);
        if sign_in.is_some_and(|token| !token.is_for(sso.settings)) {
            return Err(CredsError::OtherSignIn(sso.name.clone()));
        }
        let store = self.files.store;
        let text = profile::cli_config(sso.name, sso.settings, aws, chain_session);
        store.write(file, text.as_bytes())?;
        Ok(file.under(store.root()))
    }

    /// The AWS CLI's access token for SSO session `sso`, if it has more than
    /// [`ACCESS_TOKEN_MARGIN`] left. A token for another start URL or
    /// region is never handed over.
    fn access_token(&self, sso: Sso<'_>) -> Result<SecretString, CredsError> {
        let soon = self.files.clock.now().saturating_add(ACCESS_TOKEN_MARGIN);
        match self.files.sign_ins.token(sso.name) {
            Some(token) if !token.is_for(sso.settings) => {
                Err(CredsError::OtherSignIn(sso.name.clone()))
            }
            Some(token) if token.expires_at > soon => Ok(token.access_token),
            _ => Err(CredsError::NotLoggedIn(sso.name.clone())),
        }
    }

    /// New credentials for the target, confirmed to be its role (R7), with
    /// the identity AWS reported. Caches nothing and never signs in.
    fn fetch_confirmed(
        &self,
        target: &Target<'_>,
        config: CliConfig<'_>,
    ) -> Result<(RoleCredentials, CallerIdentity), CredsError> {
        let credentials = self.fetch(target, config)?;
        let identity = self
            .aws
            .get_caller_identity(&target.aws.region, &credentials)
            .map_err(|error| CredsError::Aws {
                action: "confirm the credentials' identity",
                error,
            })?;
        identity::check(target.aws, &identity).map_err(|mismatch| {
            CredsError::IdentityMismatch {
                context: target.name.clone(),
                mismatch,
            }
        })?;
        Ok((credentials, identity))
    }

    /// New credentials for the target's role: the permission set's, or the
    /// chained role's if there is one. The AWS CLI gets them, with the
    /// config file hitch writes for it at `config`.
    fn fetch(
        &self,
        target: &Target<'_>,
        config: CliConfig<'_>,
    ) -> Result<RoleCredentials, CredsError> {
        let aws = target.aws;
        let sso = target.sso;
        let file = config.file();
        let export = |chain_session: Option<&SessionName>, profile, action| {
            let config = self.write_cli_config(sso, Some(aws), chain_session, &file)?;
            self.aws
                .export_credentials(&config, profile)
                .map_err(not_logged_in_or_failed(action, sso.name))
        };
        let permission_set = || {
            export(
                None,
                profile::PERMISSION_SET,
                "get the permission set's credentials",
            )
        };
        if aws.chain_role_arn.is_none() {
            return permission_set();
        }
        let session_name = match &aws.session_name {
            Some(session_name) => session_name.clone(),
            None => self.session_name_of(target, &permission_set()?)?,
        };
        // Only the chained profile is asked for, so a refusal is an error:
        // the permission set's credentials are never used in its place.
        export(
            Some(&session_name),
            profile::CHAINED,
            "assume the chained role",
        )
    }

    /// The session name of `credentials`' assumed role, to reuse for the
    /// chained role so CloudTrail still shows who made the calls.
    fn session_name_of(
        &self,
        target: &Target<'_>,
        credentials: &RoleCredentials,
    ) -> Result<SessionName, CredsError> {
        let identity = self
            .aws
            .get_caller_identity(&target.aws.region, credentials)
            .map_err(|error| CredsError::Aws {
                action: "get the permission set's session name",
                error,
            })?;
        let role =
            identity::AssumedRole::parse(&identity.arn).ok_or(CredsError::UnexpectedIdentity)?;
        SessionName::parse(role.session).map_err(|_| CredsError::UnusableSessionName {
            context: target.name.clone(),
            session: role.session.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Barrier, Mutex};
    use std::thread;
    use std::time::Instant;

    use fake::{
        APOLLO_ROLE, Call, FakeAws, FakeClock, HOUR, MINUTE, at, credentials, failed, identity,
        new_token, script_apollo_launch, sso_token,
    };

    use crate::paths::LockPath;
    use crate::sso_cache::SsoToken;
    use crate::test_support::{TestDir, chmod, context, mode, sso, store};

    const CONFIG: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[sso.other]
start_url = "https://other.awsapps.com/start"
region = "eu-west-1"

[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.galileo.aws]
sso = "work"
account_id = "111122223333"
role_name = "Developer"
chain_role_arn = "arn:aws:iam::111122223333:role/team/galileo-agent"
region = "us-east-2"

[contexts.insight.aws]
sso = "work"
account_id = "444455556666"
role_name = "Developer"
chain_role_arn = "arn:aws:iam::444455556666:role/insight-agent"
session_name = "hitch-insight"
region = "eu-central-1"

[contexts.hubble.aws]
sso = "other"
account_id = "777788889999"
role_name = "Agent"
region = "eu-west-1"

[contexts.dev]
"#;

    const WAIT: Duration = Duration::from_secs(5);

    const GALILEO_PERMISSION_SET_ROLE: &str = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Developer_0123456789abcdef/jane@example.com";
    const GALILEO_ROLE: &str =
        "arn:aws:sts::111122223333:assumed-role/galileo-agent/jane@example.com";

    /// The `credential_process` JSON for `credentials`.
    fn json(credentials: &RoleCredentials) -> String {
        credentials.to_json().unwrap().expose().to_owned()
    }

    fn caller_identity_call(region: &str, access_key_id: &str) -> Call {
        Call::GetCallerIdentity {
            region: region.into(),
            access_key_id: access_key_id.into(),
        }
    }

    /// AWS refusing a call: not something a sign-in fixes.
    fn refused(code: &str) -> AwsError {
        AwsError::Service {
            code: code.into(),
            message: "no".into(),
        }
    }

    /// Waits until `condition` holds, which another thread makes true.
    fn wait_until(condition: impl Fn() -> bool) {
        let started = Instant::now();
        while !condition() {
            assert!(started.elapsed() < WAIT, "timed out waiting");
            thread::sleep(Duration::from_millis(1));
        }
    }

    struct Fixture {
        _dir: TestDir,
        store: SecretStore,
        config: Config,
        aws: FakeAws,
        clock: FakeClock,
        /// The SSO sessions whose sign-ins were announced so far.
        announced: Mutex<Vec<String>>,
    }

    impl Fixture {
        fn new() -> Self {
            let (dir, store) = store();
            Self {
                _dir: dir,
                store,
                config: Config::parse(CONFIG).unwrap(),
                aws: FakeAws::default(),
                clock: FakeClock::default(),
                announced: Mutex::new(Vec::new()),
            }
        }

        fn creds(&self) -> Creds<'_> {
            Creds::new(&self.config, &self.store, &self.aws, &self.clock, &self.aws)
        }

        fn files(&self) -> CredFiles<'_> {
            CredFiles::new(&self.config, &self.store, &self.clock, &self.aws)
        }

        fn announce(&self) -> impl FnMut(&SsoName) + '_ {
            |sso| self.announced.lock().unwrap().push(sso.to_string())
        }

        fn announced(&self) -> Vec<String> {
            self.announced.lock().unwrap().clone()
        }

        /// What `hitch creds` would print.
        fn lookup(&self, name: &str) -> Result<String, CredsError> {
            let json = self.creds().credential_process(&context(name), WAIT)?;
            Ok(json.expose().to_owned())
        }

        fn launch(&self, name: &str) -> Result<CallerIdentity, CredsError> {
            self.creds()
                .launch(&context(name), &mut self.announce(), WAIT)
        }

        fn check(&self, name: &str) -> Result<CallerIdentity, CredsError> {
            self.creds()
                .check(&context(name), &mut self.announce(), WAIT)
        }

        fn login(&self, name: &str) -> Result<(), CredsError> {
            self.creds().login(&sso(name), &mut self.announce(), WAIT)
        }

        fn logout(&self, name: &str) -> Result<(), CredsError> {
            self.files().logout(&sso(name), WAIT)
        }

        fn accounts(&self, name: &str) -> Result<Option<Vec<Account>>, CredsError> {
            self.creds()
                .accounts(&sso(name), &mut self.announce(), WAIT)
        }

        /// Takes `lock` as another process would.
        fn hold(&self, lock: &LockPath) -> LockGuard {
            self.store.try_lock(lock).unwrap().unwrap()
        }

        /// The AWS CLI config hitch generates for context `name`'s
        /// permission set, and for its chained role under `chain_session`.
        fn cli_config(&self, name: &str, chain_session: Option<&str>) -> String {
            let aws = self.config.context(&context(name)).unwrap().aws.as_ref();
            let aws = aws.unwrap();
            let chain_session = chain_session.map(|name| SessionName::parse(name).unwrap());
            profile::cli_config(
                &aws.sso,
                self.config.sso_session(&aws.sso).unwrap(),
                Some(aws),
                chain_session.as_ref(),
            )
        }

        /// The AWS CLI config for a sign-in to SSO session `name`.
        fn sign_in_config(&self, name: &str) -> String {
            let name = sso(name);
            profile::cli_config(&name, self.config.sso_session(&name).unwrap(), None, None)
        }

        /// A call for context `name`'s credentials, from `profile`.
        fn export_call(&self, name: &str, profile: &str, chain_session: Option<&str>) -> Call {
            Call::ExportCredentials {
                config: self.cli_config(name, chain_session),
                profile: profile.into(),
            }
        }

        fn login_call(&self, name: &str) -> Call {
            Call::SsoLogin {
                config: self.sign_in_config(name),
                sso: name.into(),
            }
        }

        fn save_cache(&self, name: &str, credentials: &RoleCredentials) {
            self.write_cache(name, json(credentials).as_bytes());
        }

        fn write_cache(&self, name: &str, contents: &[u8]) {
            self.store
                .write(&layout::role_credentials(&context(name)), contents)
                .unwrap();
        }

        /// The raw contents of a context's role-credentials cache.
        fn cache(&self, name: &str) -> Option<String> {
            let file = self.store.read(&layout::role_credentials(&context(name)));
            file.unwrap()
                .map(|secret| String::from_utf8(secret.expose().to_vec()).unwrap())
        }

        fn cache_path(&self, name: &str) -> PathBuf {
            layout::role_credentials(&context(name)).under(self.store.root())
        }

        /// The cache's contents, read without the store's checks.
        fn cache_unchecked(&self, name: &str) -> String {
            std::fs::read_to_string(self.cache_path(name)).unwrap()
        }

        /// The tokens hitch kept for `name` before it shared the AWS CLI's
        /// sign-in.
        fn old_tokens(&self, name: &str) -> PathBuf {
            layout::old_sso_tokens(&sso(name)).under(self.store.root())
        }

        fn save_old_tokens(&self, name: &str) {
            self.store
                .write(&layout::old_sso_tokens(&sso(name)), b"{}")
                .unwrap();
        }

        fn sign_in_config_file(&self, name: &str) -> PathBuf {
            layout::sso_cli_config(&sso(name)).under(self.store.root())
        }
    }

    // --- hitch creds: the cache ---

    #[test]
    fn cached_credentials_with_more_than_15_minutes_left_are_returned_as_they_are() {
        let fixture = Fixture::new();
        let cached = credentials("cached", at(15 * MINUTE + 1));
        fixture.save_cache("apollo", &cached);

        assert_eq!(fixture.lookup("apollo").unwrap(), json(&cached));
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn cached_credentials_with_15_minutes_or_less_left_are_replaced() {
        let fixture = Fixture::new();
        fixture.save_cache("apollo", &credentials("cached", at(15 * MINUTE)));
        let fetched = credentials("fetched", at(HOUR));
        fixture.aws.on_export_credentials(Ok(fetched.clone()));

        assert_eq!(fixture.lookup("apollo").unwrap(), json(&fetched));
        assert_eq!(fixture.cache("apollo").unwrap(), json(&fetched));
    }

    #[test]
    fn credentials_come_from_the_cli_and_are_cached_owner_only() {
        let fixture = Fixture::new();
        let fetched = credentials("fetched", at(HOUR));
        fixture.aws.on_export_credentials(Ok(fetched.clone()));

        assert_eq!(fixture.lookup("apollo").unwrap(), json(&fetched));
        // One run of the CLI, with the config hitch wrote from its own:
        // nothing of `~/.aws/config` is in it.
        assert_eq!(
            fixture.aws.calls(),
            [fixture.export_call("apollo", profile::PERMISSION_SET, None)]
        );
        assert_eq!(fixture.cache("apollo").unwrap(), json(&fetched));
        assert_eq!(mode(&fixture.cache_path("apollo")), 0o600);
        let cli_config = layout::cli_config(&context("apollo")).under(fixture.store.root());
        assert_eq!(mode(&cli_config), 0o600);
    }

    #[test]
    fn an_unreadable_cache_is_replaced() {
        let fixture = Fixture::new();
        fixture.write_cache("apollo", b"{\"Version\": 1, \"AccessKeyId\": ");
        let fetched = credentials("fetched", at(HOUR));
        fixture.aws.on_export_credentials(Ok(fetched.clone()));

        assert_eq!(fixture.lookup("apollo").unwrap(), json(&fetched));
        assert_eq!(fixture.cache("apollo").unwrap(), json(&fetched));
    }

    #[test]
    fn a_cache_the_store_refuses_is_an_error_not_a_miss() {
        let fixture = Fixture::new();
        let cached = credentials("cached", at(HOUR));
        fixture.save_cache("apollo", &cached);
        chmod(&fixture.cache_path("apollo"), 0o644);

        assert_matches!(
            fixture.lookup("apollo"),
            Err(CredsError::Store(StoreError::Insecure { .. }))
        );
        assert_eq!(fixture.aws.calls(), []);
        assert_eq!(mode(&fixture.cache_path("apollo")), 0o644);
        assert_eq!(fixture.cache_unchecked("apollo"), json(&cached));
    }

    // --- hitch creds: the sign-in ---

    #[test]
    fn without_a_usable_sign_in_the_lookup_says_to_log_in_and_never_signs_in() {
        // Nobody is at `hitch creds`'s terminal (ADR-011).
        let fixture = Fixture::new();
        fixture.aws.on_export_credentials(Err(AwsError::NeedsLogin));

        let error = fixture.lookup("apollo").unwrap_err();
        assert_eq!(
            error.to_string(),
            "SSO session \"work\" has no usable sign-in; run: hitch login work"
        );
        assert_eq!(fixture.aws.calls().len(), 1);
        assert_eq!(fixture.cache("apollo"), None);
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn other_failures_dont_say_to_log_in() {
        let fixture = Fixture::new();
        fixture
            .aws
            .on_export_credentials(Err(refused("ForbiddenException")));

        let error = fixture.lookup("apollo").unwrap_err();
        assert_matches!(&error, CredsError::Aws { .. });
        assert_eq!(
            error.to_string(),
            "could not get the permission set's credentials: ForbiddenException: no"
        );
        assert_eq!(fixture.cache("apollo"), None);
    }

    // --- hitch creds: the role chain ---

    #[test]
    fn a_chained_role_with_a_session_name_is_one_run_of_the_cli() {
        let fixture = Fixture::new();
        let chained = credentials("chained", at(HOUR));
        fixture.aws.on_export_credentials(Ok(chained.clone()));

        assert_eq!(fixture.lookup("insight").unwrap(), json(&chained));
        let call = fixture.export_call("insight", profile::CHAINED, Some("hitch-insight"));
        assert_eq!(fixture.aws.calls(), std::slice::from_ref(&call));
        // The CLI assumes it from the permission set, under the configured
        // name, for an hour.
        let Call::ExportCredentials { config, .. } = call else {
            unreachable!()
        };
        for line in [
            "source_profile = permission-set",
            "role_arn = arn:aws:iam::444455556666:role/insight-agent",
            "role_session_name = hitch-insight",
            "duration_seconds = 3600",
            "region = eu-central-1",
        ] {
            assert!(
                config.lines().any(|found| found == line),
                "{line}: {config}"
            );
        }
    }

    #[test]
    fn a_chained_role_reuses_the_permission_sets_session_name_by_default() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("ps", at(8 * HOUR))));
        aws.on_get_caller_identity(Ok(identity("111122223333", GALILEO_PERMISSION_SET_ROLE)));
        let chained = credentials("chained", at(HOUR));
        aws.on_export_credentials(Ok(chained.clone()));

        assert_eq!(fixture.lookup("galileo").unwrap(), json(&chained));
        assert_eq!(
            aws.calls(),
            [
                // Until hitch knows the name, the CLI's config has no
                // chained profile for it to assume under a name of its own.
                fixture.export_call("galileo", profile::PERMISSION_SET, None),
                caller_identity_call("us-east-2", "ASIAps"),
                fixture.export_call("galileo", profile::CHAINED, Some("jane@example.com")),
            ]
        );
        assert_eq!(fixture.cache("galileo").unwrap(), json(&chained));
    }

    #[test]
    fn a_session_name_that_cant_be_reused_is_an_error() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("ps", at(8 * HOUR))));
        aws.on_get_caller_identity(Ok(identity(
            "111122223333",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Developer_0123456789abcdef/j",
        )));

        let error = fixture.lookup("galileo").unwrap_err();
        assert_matches!(&error, CredsError::UnusableSessionName { .. });
        assert!(error.to_string().contains("session_name"), "{error}");
        assert_eq!(aws.calls().len(), 2);
        assert_eq!(fixture.cache("galileo"), None);
    }

    #[test]
    fn a_permission_set_identity_that_isnt_an_assumed_role_is_an_error() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("ps", at(8 * HOUR))));
        aws.on_get_caller_identity(Ok(identity(
            "111122223333",
            "arn:aws:iam::111122223333:user/jane",
        )));

        assert_matches!(
            fixture.lookup("galileo"),
            Err(CredsError::UnexpectedIdentity)
        );
        assert_eq!(fixture.cache("galileo"), None);
    }

    #[test]
    fn a_failed_chain_never_falls_back_to_the_permission_sets_credentials() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("ps", at(8 * HOUR))));
        aws.on_get_caller_identity(Ok(identity("111122223333", GALILEO_PERMISSION_SET_ROLE)));
        aws.on_export_credentials(Err(refused("AccessDenied")));

        let error = fixture.lookup("galileo").unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not assume the chained role: AccessDenied: no"
        );
        assert_eq!(fixture.cache("galileo"), None);
    }

    #[test]
    fn only_bedrock_contexts_have_credentials() {
        let fixture = Fixture::new();
        assert_matches!(fixture.lookup("dev"), Err(CredsError::NoAwsIdentity(_)));
        assert_matches!(fixture.lookup("nope"), Err(CredsError::UnknownContext(_)));
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn a_context_uses_its_own_sso_session() {
        let fixture = Fixture::new();
        fixture
            .aws
            .on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        fixture.lookup("hubble").unwrap();

        let calls = fixture.aws.calls();
        let Call::ExportCredentials { config, .. } = &calls[0] else {
            unreachable!()
        };
        for line in [
            "[sso-session other]",
            "sso_start_url = https://other.awsapps.com/start",
            "sso_region = eu-west-1",
            "sso_session = other",
            "sso_account_id = 777788889999",
            "sso_role_name = Agent",
        ] {
            assert!(
                config.lines().any(|found| found == line),
                "{line}: {config}"
            );
        }
        assert!(!config.contains("work"), "{config}");
    }

    // --- hitch creds: concurrency ---

    #[test]
    fn a_lookup_reads_the_cache_again_after_waiting_for_the_context_lock() {
        let fixture = Fixture::new();
        fixture.save_cache("apollo", &credentials("stale", at(MINUTE)));
        let held = fixture.hold(&layout::role_credentials_lock(&context("apollo")));

        let result = thread::scope(|scope| {
            let lookup = scope.spawn(|| fixture.lookup("apollo"));
            // The lookup has found the stale cache: checking its expiry is its
            // first clock read.
            wait_until(|| fixture.clock.reads() > 0);
            // Another process finishes its renewal and releases the lock.
            fixture.save_cache("apollo", &credentials("fresh", at(HOUR)));
            drop(held);
            lookup.join().unwrap()
        });

        assert_eq!(result.unwrap(), json(&credentials("fresh", at(HOUR))));
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn concurrent_lookups_run_the_cli_once() {
        const THREADS: usize = 8;
        let fixture = Fixture::new();
        let fetched = credentials("a", at(HOUR));
        fixture.aws.on_export_credentials(Ok(fetched.clone()));

        let barrier = Barrier::new(THREADS);
        let results: Vec<_> = thread::scope(|scope| {
            let lookups: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        fixture.lookup("apollo")
                    })
                })
                .collect();
            lookups
                .into_iter()
                .map(|lookup| lookup.join().unwrap())
                .collect()
        });

        for result in results {
            assert_eq!(result.unwrap(), json(&fetched));
        }
        assert_eq!(fixture.aws.calls().len(), 1);
    }

    #[test]
    fn a_lookup_gives_up_on_a_lock_held_for_longer_than_its_wait() {
        let fixture = Fixture::new();
        let lock = layout::role_credentials_lock(&context("apollo"));
        let _held = fixture.hold(&lock);
        let wait = Duration::from_millis(100);

        let started = Instant::now();
        let result = fixture.creds().credential_process(&context("apollo"), wait);
        assert_matches!(
            result,
            Err(CredsError::Store(StoreError::LockTimeout { path }))
                if path == lock.path().under(fixture.store.root())
        );
        assert!(started.elapsed() >= wait);
        assert_eq!(fixture.aws.calls(), []);
    }

    // --- launch ---

    #[test]
    fn launch_gets_credentials_from_the_cli_and_caches_them_once_confirmed() {
        let fixture = Fixture::new();
        // hitch's own cache isn't used: it may hold another role's.
        fixture.save_cache("apollo", &credentials("cached", at(HOUR)));
        script_apollo_launch(&fixture.aws);

        assert_eq!(
            fixture.launch("apollo").unwrap(),
            identity("111122223333", APOLLO_ROLE)
        );
        assert_eq!(
            fixture.aws.calls(),
            [
                fixture.export_call("apollo", profile::PERMISSION_SET, None),
                caller_identity_call("us-west-2", "ASIAfetched")
            ]
        );
        assert_eq!(
            fixture.cache("apollo").unwrap(),
            json(&credentials("fetched", at(HOUR)))
        );
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn launch_deletes_the_tokens_hitch_kept_before_it_shared_the_clis_sign_in() {
        // Nothing reads them, and they hold a refresh token. A person whose
        // AWS CLI is already signed in may never run `hitch login` again.
        let fixture = Fixture::new();
        fixture.save_old_tokens("work");
        fixture.save_old_tokens("other");
        script_apollo_launch(&fixture.aws);

        fixture.launch("apollo").unwrap();
        assert!(!fixture.old_tokens("work").exists());
        // Another session's are left for its own contexts' launches.
        assert!(fixture.old_tokens("other").exists());
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn launch_refuses_credentials_for_another_identity_and_caches_nothing() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        let cached = credentials("cached", at(HOUR));
        fixture.save_cache("apollo", &cached);
        aws.on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        let other = "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123/jane";
        aws.on_get_caller_identity(Ok(identity("111122223333", other)));

        let error = fixture.launch("apollo").unwrap_err();
        assert_matches!(&error, CredsError::IdentityMismatch { .. });
        assert!(
            error.to_string().contains("AWSReservedSSO_Admin_0123"),
            "{error}"
        );
        assert_eq!(fixture.cache("apollo").unwrap(), json(&cached));
    }

    #[test]
    fn launch_confirms_the_chained_role_not_the_permission_set() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("ps", at(8 * HOUR))));
        aws.on_get_caller_identity(Ok(identity("111122223333", GALILEO_PERMISSION_SET_ROLE)));
        let chained = credentials("chained", at(HOUR));
        aws.on_export_credentials(Ok(chained.clone()));
        aws.on_get_caller_identity(Ok(identity("111122223333", GALILEO_ROLE)));

        assert_eq!(
            fixture.launch("galileo").unwrap(),
            identity("111122223333", GALILEO_ROLE)
        );
        assert_eq!(
            aws.calls().last(),
            Some(&caller_identity_call("us-east-2", "ASIAchained"))
        );
        assert_eq!(fixture.cache("galileo").unwrap(), json(&chained));
    }

    #[test]
    fn launch_caches_nothing_if_the_identity_cant_be_confirmed() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        aws.on_get_caller_identity(Err(refused("ExpiredToken")));

        let error = fixture.launch("apollo").unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not confirm the credentials' identity: ExpiredToken: no"
        );
        assert_eq!(fixture.cache("apollo"), None);
    }

    #[test]
    fn errors_and_debug_output_never_show_secrets_or_terminal_tricks() {
        let fixture = Fixture::new();
        fixture.aws.on_export_credentials(Err(AwsError::Service {
            code: "Bad".into(),
            message: "bad\u{1b}[31m".into(),
        }));
        let error = fixture.lookup("apollo").unwrap_err();
        assert!(!error.to_string().contains('\u{1b}'), "{error}");

        let fixture = Fixture::new();
        fixture
            .aws
            .on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        fixture
            .aws
            .on_get_caller_identity(Ok(identity("999999999999", "arn:aws:iam::1:root")));
        let error = fixture.launch("apollo").unwrap_err();
        let message = format!("{error} {error:?}");
        for secret in ["ASIAfetched", "key-fetched", "token-fetched"] {
            assert!(!message.contains(secret), "{message}");
        }
    }

    // --- launch: signing in ---

    #[test]
    fn launch_signs_in_first_when_the_cli_has_no_usable_sign_in() {
        let fixture = Fixture::new();
        fixture.aws.on_export_credentials(Err(AwsError::NeedsLogin));
        fixture.aws.on_sso_login(Ok(None));
        script_apollo_launch(&fixture.aws);
        // What hitch kept before it shared the CLI's sign-in.
        fixture.save_old_tokens("work");

        assert_eq!(
            fixture.launch("apollo").unwrap(),
            identity("111122223333", APOLLO_ROLE)
        );
        let export = fixture.export_call("apollo", profile::PERMISSION_SET, None);
        assert_eq!(
            fixture.aws.calls(),
            [
                export.clone(),
                // The sign-in's config has the session and nothing else.
                fixture.login_call("work"),
                export,
                caller_identity_call("us-west-2", "ASIAfetched"),
            ]
        );
        assert_eq!(fixture.announced(), ["work"]);
        assert!(!fixture.sign_in_config_file("work").exists());
        assert!(!fixture.old_tokens("work").exists());
    }

    #[test]
    fn launch_signs_in_at_most_once() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(None));
        aws.on_export_credentials(Err(AwsError::NeedsLogin));

        let error = fixture.launch("apollo").unwrap_err();
        assert_matches!(&error, CredsError::StillNotLoggedIn(_));
        assert_eq!(
            error.to_string(),
            "signed in to SSO session \"work\", but the AWS CLI still has no sign-in \
             hitch can use for it"
        );
        assert_eq!(aws.calls().len(), 3);
        assert_eq!(fixture.announced(), ["work"]);
    }

    #[test]
    fn launch_doesnt_sign_in_for_other_failures() {
        // A sign-in wouldn't help, and it opens a browser.
        let fixture = Fixture::new();
        fixture
            .aws
            .on_export_credentials(Err(refused("ForbiddenException")));

        assert_matches!(fixture.launch("apollo"), Err(CredsError::Aws { .. }));
        assert_eq!(fixture.aws.calls().len(), 1);
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn a_sign_in_that_fails_ends_the_launch() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Err(failed("the AWS CLI's sign-in didn't finish")));

        let error = fixture.launch("apollo").unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not sign in to SSO session \"work\": the AWS CLI's sign-in didn't finish"
        );
        assert_eq!(aws.calls().len(), 2);
        assert!(!fixture.sign_in_config_file("work").exists());
    }

    #[test]
    fn a_launch_that_waited_for_another_processs_sign_in_uses_it() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        script_apollo_launch(aws);
        // Another process is signing in.
        let held = fixture.hold(&layout::sso_lock(&sso("work")));

        let result = thread::scope(|scope| {
            let launch = scope.spawn(|| fixture.launch("apollo"));
            wait_until(|| aws.calls().len() == 1);
            // Time for the launch to find the lock held.
            thread::sleep(Duration::from_millis(100));
            drop(held);
            launch.join().unwrap()
        });

        result.unwrap();
        let signed_in = |call: &Call| matches!(call, Call::SsoLogin { .. });
        assert!(!aws.calls().iter().any(signed_in));
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn a_launch_signs_in_itself_if_the_other_processs_sign_in_didnt_help() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(None));
        script_apollo_launch(aws);
        let held = fixture.hold(&layout::sso_lock(&sso("work")));

        let result = thread::scope(|scope| {
            let launch = scope.spawn(|| fixture.launch("apollo"));
            wait_until(|| aws.calls().len() == 1);
            thread::sleep(Duration::from_millis(100));
            drop(held);
            launch.join().unwrap()
        });

        result.unwrap();
        let export = fixture.export_call("apollo", profile::PERMISSION_SET, None);
        assert_eq!(
            aws.calls(),
            [
                export.clone(),
                export.clone(),
                fixture.login_call("work"),
                export,
                caller_identity_call("us-west-2", "ASIAfetched"),
            ]
        );
    }

    // --- login ---

    #[test]
    fn login_signs_in_with_the_cli_even_if_its_sign_in_still_works() {
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(sso_token(at(HOUR))));
        fixture.aws.on_sso_login(Ok(None));
        fixture.save_old_tokens("work");

        fixture.login("work").unwrap();
        assert_eq!(fixture.aws.calls(), [fixture.login_call("work")]);
        assert_eq!(fixture.announced(), ["work"]);
        assert!(!fixture.sign_in_config_file("work").exists());
        // What hitch kept before it shared the CLI's sign-in goes.
        assert!(!fixture.old_tokens("work").exists());
    }

    #[test]
    fn login_waits_for_another_process_signing_in() {
        let fixture = Fixture::new();
        fixture.aws.on_sso_login(Ok(None));
        let _held = fixture.hold(&layout::sso_lock(&sso("work")));

        let result = fixture.creds().login(
            &sso("work"),
            &mut fixture.announce(),
            Duration::from_millis(50),
        );
        assert_matches!(
            result,
            Err(CredsError::Store(StoreError::LockTimeout { .. }))
        );
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn a_login_that_fails_says_so() {
        let fixture = Fixture::new();
        fixture
            .aws
            .on_sso_login(Err(failed("the AWS CLI's sign-in didn't finish")));
        assert_matches!(fixture.login("work"), Err(CredsError::LoginFailed { .. }));
    }

    #[test]
    fn login_needs_a_configured_sso_session() {
        let fixture = Fixture::new();
        assert_matches!(fixture.login("nope"), Err(CredsError::UnknownSso(_)));
        assert_eq!(fixture.aws.calls(), []);
    }

    // --- checking a context, for setup ---

    #[test]
    fn check_confirms_the_identity_and_leaves_nothing_behind() {
        let fixture = Fixture::new();
        script_apollo_launch(&fixture.aws);

        assert_eq!(
            fixture.check("apollo").unwrap(),
            identity("111122223333", APOLLO_ROLE)
        );
        assert_eq!(
            fixture.aws.calls(),
            [
                fixture.export_call("apollo", profile::PERMISSION_SET, None),
                caller_identity_call("us-west-2", "ASIAfetched")
            ]
        );
        // No cache, and no directory for a context the config may never
        // get: the CLI's config was the session's, and is gone.
        assert_eq!(fixture.cache("apollo"), None);
        assert!(!fixture.store.root().join("contexts").exists());
        assert!(!fixture.sign_in_config_file("work").exists());
    }

    #[test]
    fn check_refuses_another_identity() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        aws.on_get_caller_identity(Ok(identity("111122223333", GALILEO_ROLE)));

        assert_matches!(
            fixture.check("apollo"),
            Err(CredsError::IdentityMismatch { .. })
        );
        assert!(!fixture.sign_in_config_file("work").exists());
    }

    #[test]
    fn check_signs_in_once_as_a_launch_does() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.on_export_credentials(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(None));
        script_apollo_launch(aws);

        fixture.check("apollo").unwrap();
        assert_eq!(aws.calls()[1], fixture.login_call("work"));
        assert_eq!(aws.calls().len(), 4);
        assert_eq!(fixture.announced(), ["work"]);
    }

    // --- listing accounts and permission sets, for setup ---

    fn list_accounts_call(access_token: &str) -> Call {
        Call::ListAccounts {
            region: "us-east-1".into(),
            access_token: access_token.into(),
        }
    }

    fn apollo_account() -> Account {
        Account {
            id: AccountId::parse("111122223333").unwrap(),
            name: "Apollo".into(),
        }
    }

    #[test]
    fn accounts_are_listed_with_the_clis_access_token() {
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(sso_token(at(HOUR))));
        fixture.aws.on_list_accounts(Ok(vec![apollo_account()]));

        assert_eq!(
            fixture.accounts("work").unwrap(),
            Some(vec![apollo_account()])
        );
        assert_eq!(fixture.aws.calls(), [list_accounts_call("access-1")]);
        assert_eq!(fixture.announced(), Vec::<String>::new());
    }

    #[test]
    fn listing_signs_in_first_without_a_token_that_will_last() {
        // None at all, or one with a minute or less left.
        for token in [None, Some(sso_token(at(MINUTE)))] {
            let fixture = Fixture::new();
            fixture.aws.set_sso_token(token);
            fixture.aws.on_sso_login(Ok(Some(new_token())));
            fixture.aws.on_list_accounts(Ok(vec![apollo_account()]));

            fixture.accounts("work").unwrap();
            assert_eq!(
                fixture.aws.calls(),
                [fixture.login_call("work"), list_accounts_call("access-2")]
            );
        }
        // One second more is enough.
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(sso_token(at(MINUTE + 1))));
        fixture.aws.on_list_accounts(Ok(vec![]));
        fixture.accounts("work").unwrap();
        assert_eq!(fixture.aws.calls(), [list_accounts_call("access-1")]);
    }

    // --- a sign-in to somewhere else under the same name ---

    /// The CLI's tokens for a session called `work` in `~/.aws/config` that
    /// is another Identity Center's, or the same one in another region.
    fn tokens_for_elsewhere() -> [SsoToken; 2] {
        [
            SsoToken {
                start_url: Some("https://other.awsapps.com/start".into()),
                ..sso_token(at(HOUR))
            },
            SsoToken {
                region: Some("eu-west-1".into()),
                ..sso_token(at(HOUR))
            },
        ]
    }

    #[test]
    fn a_sign_in_to_somewhere_else_under_the_same_name_is_never_used_or_replaced() {
        // The CLI names the token file after the session's name alone. With
        // hitch's config it would send that token to this session's portal,
        // and a new sign-in would overwrite it.
        type Step = fn(&Fixture) -> Result<(), CredsError>;
        let steps: [(&str, Step); 5] = [
            ("creds", |fixture| fixture.lookup("apollo").map(drop)),
            ("launch", |fixture| fixture.launch("apollo").map(drop)),
            ("check", |fixture| fixture.check("apollo").map(drop)),
            ("login", |fixture| fixture.login("work")),
            ("accounts", |fixture| fixture.accounts("work").map(drop)),
        ];
        for token in tokens_for_elsewhere() {
            for (what, step) in steps {
                let fixture = Fixture::new();
                fixture.aws.set_sso_token(Some(token.clone()));

                let error = step(&fixture).unwrap_err();
                assert_matches!(&error, CredsError::OtherSignIn(_), "{what}");
                assert_eq!(fixture.aws.calls(), [], "{what}");
                assert_eq!(fixture.announced(), Vec::<String>::new(), "{what}");
            }
        }
    }

    #[test]
    fn a_sign_in_that_doesnt_say_where_it_is_for_is_used() {
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(SsoToken {
            start_url: None,
            region: None,
            ..sso_token(at(HOUR))
        }));
        fixture.aws.on_list_accounts(Ok(vec![]));
        fixture.accounts("work").unwrap();
        assert_eq!(fixture.aws.calls(), [list_accounts_call("access-1")]);
    }

    #[test]
    fn listing_signs_in_again_when_the_portal_refuses_the_token() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.set_sso_token(Some(sso_token(at(HOUR))));
        aws.on_list_accounts(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(Some(new_token())));
        aws.on_list_accounts(Ok(vec![apollo_account()]));

        assert_eq!(
            fixture.accounts("work").unwrap(),
            Some(vec![apollo_account()])
        );
        assert_eq!(
            aws.calls(),
            [
                list_accounts_call("access-1"),
                fixture.login_call("work"),
                list_accounts_call("access-2"),
            ]
        );
    }

    #[test]
    fn listing_signs_in_at_most_once() {
        let fixture = Fixture::new();
        let aws = &fixture.aws;
        aws.set_sso_token(Some(sso_token(at(HOUR))));
        aws.on_list_accounts(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(Some(new_token())));
        aws.on_list_accounts(Err(AwsError::NeedsLogin));

        assert_matches!(
            fixture.accounts("work"),
            Err(CredsError::StillNotLoggedIn(_))
        );
        assert_eq!(aws.calls().len(), 3);
    }

    #[test]
    fn a_sign_in_whose_token_hitch_cant_read_gives_no_listing_and_no_error() {
        // The CLI may keep a sign-in somewhere hitch can't read. Setup then
        // asks for the account instead of listing them.
        let fixture = Fixture::new();
        fixture.aws.on_sso_login(Ok(None));

        assert_eq!(fixture.accounts("work").unwrap(), None);
        assert_eq!(fixture.aws.calls(), [fixture.login_call("work")]);
    }

    #[test]
    fn listing_doesnt_sign_in_for_other_failures() {
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(sso_token(at(HOUR))));
        fixture
            .aws
            .on_list_accounts(Err(refused("TooManyRequestsException")));

        let error = fixture.accounts("work").unwrap_err();
        assert_eq!(
            error.to_string(),
            "could not list your AWS accounts: TooManyRequestsException: no"
        );
        assert_eq!(fixture.aws.calls().len(), 1);
    }

    #[test]
    fn listing_needs_a_configured_sso_session() {
        let fixture = Fixture::new();
        assert_matches!(fixture.accounts("nope"), Err(CredsError::UnknownSso(_)));
    }

    #[test]
    fn permission_sets_are_listed_for_the_account() {
        let fixture = Fixture::new();
        fixture.aws.set_sso_token(Some(sso_token(at(HOUR))));
        let names = vec![PermissionSetName::parse("ApolloAgent").unwrap()];
        fixture.aws.on_list_account_roles(Ok(names.clone()));

        let listed = fixture.creds().permission_sets(
            &sso("work"),
            &apollo_account().id,
            &mut fixture.announce(),
            WAIT,
        );
        assert_eq!(listed.unwrap(), Some(names));
        assert_eq!(
            fixture.aws.calls(),
            [Call::ListAccountRoles {
                region: "us-east-1".into(),
                access_token: "access-1".into(),
                account_id: "111122223333".into(),
            }]
        );
    }

    // --- logout ---

    #[test]
    fn logout_deletes_the_cached_credentials_of_contexts_using_the_session() {
        let fixture = Fixture::new();
        for name in ["apollo", "galileo", "insight", "hubble"] {
            fixture.save_cache(name, &credentials(name, at(HOUR)));
        }
        for name in ["work", "other"] {
            fixture.save_old_tokens(name);
        }

        fixture.logout("work").unwrap();

        for name in ["apollo", "galileo", "insight"] {
            assert_eq!(fixture.cache(name), None, "{name}");
        }
        assert!(fixture.cache("hubble").is_some());
        // What hitch kept before it shared the CLI's sign-in goes too.
        assert!(!fixture.old_tokens("work").exists());
        assert!(fixture.old_tokens("other").exists());
        // The sign-in is the CLI's to end.
        assert_eq!(fixture.aws.calls(), []);
        // Lock files are never deleted.
        let root = fixture.store.root();
        assert!(layout::sso_lock(&sso("work")).path().under(root).exists());
        assert!(
            layout::role_credentials_lock(&context("apollo"))
                .path()
                .under(root)
                .exists()
        );
    }

    #[test]
    fn logout_with_nothing_to_delete_succeeds() {
        let fixture = Fixture::new();
        fixture.logout("work").unwrap();
    }

    #[test]
    fn logout_needs_a_configured_sso_session() {
        let fixture = Fixture::new();
        assert_matches!(fixture.logout("nope"), Err(CredsError::UnknownSso(_)));
    }

    #[test]
    fn logout_waits_for_a_renewal_in_progress_and_then_deletes_its_result() {
        let fixture = Fixture::new();
        fixture.save_cache("apollo", &credentials("cached", at(HOUR)));
        fixture.save_old_tokens("work");
        let held = fixture.hold(&layout::role_credentials_lock(&context("apollo")));

        thread::scope(|scope| {
            let logout = scope.spawn(|| fixture.logout("work"));
            // Logout is done with the session and has moved on to the
            // contexts.
            wait_until(|| !fixture.old_tokens("work").exists());
            // The renewal in progress finishes and releases the lock.
            fixture.save_cache("apollo", &credentials("renewed", at(HOUR)));
            drop(held);
            logout.join().unwrap().unwrap();
        });
        assert_eq!(fixture.cache("apollo"), None);
    }

    // --- deleting a context ---

    impl Fixture {
        fn delete_context(&self, name: &str, wait: Duration) -> Result<bool, CredsError> {
            delete_context(&self.store, &context(name), wait)
        }

        fn context_dir(&self, name: &str) -> PathBuf {
            layout::context_dir(&context(name)).under(self.store.root())
        }
    }

    #[test]
    fn delete_context_deletes_its_directory_and_nothing_else() {
        let fixture = Fixture::new();
        for name in ["apollo", "galileo"] {
            fixture.save_cache(name, &credentials(name, at(HOUR)));
        }
        let claude = fixture
            .store
            .ensure_dir(&layout::claude_config_dir(&context("apollo")))
            .unwrap();
        fs::write(claude.join("CLAUDE.md"), b"project notes").unwrap();

        assert!(fixture.delete_context("apollo", WAIT).unwrap());

        assert!(!fixture.context_dir("apollo").exists());
        assert!(fixture.cache("galileo").is_some());
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn delete_context_without_a_directory_creates_nothing() {
        let fixture = Fixture::new();
        assert!(!fixture.delete_context("apollo", WAIT).unwrap());
        assert!(!fixture.store.root().join("contexts").exists());
    }

    #[test]
    fn delete_context_waits_for_the_contexts_lock() {
        // A `hitch creds` holding it finishes first, so its result can't
        // land after the directory is gone.
        let fixture = Fixture::new();
        fixture.save_cache("apollo", &credentials("apollo", at(HOUR)));
        let lock = layout::role_credentials_lock(&context("apollo"));
        let held = fixture.hold(&lock);

        let result = fixture.delete_context("apollo", Duration::from_millis(50));
        assert_matches!(
            result,
            Err(CredsError::Store(StoreError::LockTimeout { path }))
                if path == lock.path().under(fixture.store.root())
        );
        assert!(fixture.cache("apollo").is_some());

        drop(held);
        assert!(fixture.delete_context("apollo", WAIT).unwrap());
        assert!(!fixture.context_dir("apollo").exists());
    }

    // --- status ---

    #[test]
    fn cached_expiration_is_when_the_cached_credentials_expire() {
        let fixture = Fixture::new();
        let files = fixture.files();
        assert_eq!(files.cached_expiration(&context("apollo")).unwrap(), None);

        // Expired credentials are still reported, with their time.
        fixture.save_cache("apollo", &credentials("cached", at(-HOUR)));
        assert_eq!(
            files.cached_expiration(&context("apollo")).unwrap(),
            Some(at(-HOUR))
        );

        fixture.write_cache("apollo", b"{\"Version\": 1, ");
        assert_eq!(files.cached_expiration(&context("apollo")).unwrap(), None);
    }

    #[test]
    fn asking_when_the_cache_expires_writes_nothing() {
        let fixture = Fixture::new();
        fixture.save_cache("apollo", &credentials("cached", at(MINUTE)));
        let before = fixture.cache("apollo");

        fixture
            .files()
            .cached_expiration(&context("apollo"))
            .unwrap();
        assert_eq!(fixture.cache("apollo"), before);
        assert_eq!(fixture.aws.calls(), []);
    }
}
