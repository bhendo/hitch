//! Setting up a context by asking a few questions (ADR-019).
//!
//! The questions go to `output` (stderr) and the answers come from `input`
//! (stdin), one line each. Nothing is written until every answer is in and,
//! for a Bedrock context, the role's identity has been checked.

use std::error::Error;
use std::fmt;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Duration;

use crate::config::edit::{self, Addition};
use crate::config::values::{
    AccountId, ContextName, InvalidValue, PermissionSetName, Region, RoleArn, SsoName, StartUrl,
};
use crate::config::{AwsIdentity, Config, SsoSession, escape_for_terminal, file};
use crate::creds::Creds;
use crate::creds::api::{Account, Aws, CallerIdentity};
use crate::secret_store::SecretStore;
use crate::sso_cache::SignIns;
use crate::time::Clock;

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

/// Lists longer than this mention that typing part of a name narrows them.
const LONG_LIST: usize = 10;

/// Setup stopped before it finished, because the answers ran out. Nothing
/// was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("setup stopped; nothing was added to the config file")
    }
}

impl Error for Stopped {}

/// What setup uses from outside.
pub struct Setup<'a> {
    /// The config file to add to.
    pub config_file: &'a Path,
    pub store: &'a SecretStore,
    /// The AWS CLI, or why hitch can't run it. Only a Bedrock context
    /// needs it.
    pub aws: Result<&'a dyn Aws, String>,
    /// The AWS CLI's sign-ins, as far as hitch can read them.
    pub sign_ins: &'a dyn SignIns,
    pub clock: &'a dyn Clock,
    /// How long to wait for another process's lock.
    pub lock_wait: Duration,
    /// Where the answers come from.
    pub input: &'a mut dyn BufRead,
    /// Where the questions go.
    pub output: &'a mut dyn Write,
}

/// A context that setup added.
#[derive(Debug)]
pub struct Added {
    /// The config file's new contents.
    pub config: Config,
    /// For a Bedrock context, the identity its role was checked to have.
    pub identity: Option<CallerIdentity>,
}

/// Says that context `name` isn't in `config`, and asks whether to set it
/// up. Anything but yes is no, so a mistyped name doesn't start a setup.
pub fn offer(setup: &mut Setup<'_>, name: &ContextName, config: &Config) -> Result<bool> {
    let path = setup.config_file;
    writeln!(
        setup.output,
        "hitch: there is no context \"{name}\" in {path:?}"
    )?;
    let names: Vec<&str> = config.contexts().map(|(name, _)| name.as_str()).collect();
    if !names.is_empty() {
        writeln!(
            setup.output,
            "hitch: its contexts are: {}",
            names.join(", ")
        )?;
    }
    confirm(
        setup.input,
        setup.output,
        &format!("Set up \"{name}\" now? [y/N] "),
    )
}

/// Asks `question` on `output` and reads the answer from `input`. Only `y`
/// or `yes`, in any case, is yes; anything else, the end of the input
/// included, is no.
pub(crate) fn confirm(
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    question: &str,
) -> Result<bool> {
    Ok(ask(input, output, question)?
        .is_some_and(|answer| matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes")))
}

/// Asks `question` on `output` and reads one answer from `input`, without
/// surrounding spaces, or `None` if the input has ended.
fn ask(input: &mut dyn BufRead, output: &mut dyn Write, question: &str) -> Result<Option<String>> {
    write!(output, "{question}")?;
    output.flush()?;
    let mut answer = String::new();
    if input.read_line(&mut answer)? == 0 {
        writeln!(output)?;
        return Ok(None);
    }
    Ok(Some(answer.trim().to_owned()))
}

/// Asks how to set up context `name`, checks the answers, and adds the
/// context to the config file, whose text was `text` when it was read
/// (`None`: there was no file).
pub fn add_context(setup: &mut Setup<'_>, name: &ContextName, text: Option<&str>) -> Result<Added> {
    let path = setup.config_file;
    let old = file::parse(path, text.unwrap_or_default())?;
    if old.context(name).is_some() {
        return Err(format!("there is already a context \"{name}\" in {path:?}").into());
    }
    let ways = [
        "Bedrock, with an AWS role from an SSO session".to_owned(),
        "The harness's own login, without AWS".to_owned(),
    ];
    let bedrock = setup.choose(
        &format!("How should \"{name}\" reach the model"),
        &ways,
        Some(0),
    )? == 0;
    if !bedrock {
        return setup.finish(name, text, None, None);
    }
    let (sso, session, is_new) = setup.choose_sso(&old)?;
    let added = setup.bedrock(&old, &sso, &session).and_then(|aws| {
        let new_sso = is_new.then_some((&sso, &session));
        setup.finish(name, text, Some(&aws), new_sso)
    });
    if added.is_err() && is_new {
        setup.note_sign_in(&sso);
    }
    added
}

impl Setup<'_> {
    /// Adds context `name` with `aws`, and SSO session `new_sso` if it is
    /// new, to the config file, whose text was `text`. A Bedrock context is
    /// checked as a launch would check it, before anything is written (R7).
    fn finish(
        &mut self,
        name: &ContextName,
        text: Option<&str>,
        aws: Option<&AwsIdentity>,
        new_sso: Option<(&SsoName, &SsoSession)>,
    ) -> Result<Added> {
        let path = self.config_file;
        let addition = Addition {
            context: name,
            aws,
            sso: new_sso,
        };
        let (new_text, config) = edit::add(text.unwrap_or_default(), &addition)
            .map_err(|error| format!("could not add to the config file {path:?}: {error}"))?;
        let identity = if aws.is_some() {
            let aws = self.aws.clone()?;
            let creds = Creds::new(&config, self.store, aws, self.clock, self.sign_ins);
            let mut notice = sign_in_notice(&mut *self.output);
            Some(creds.check(name, &mut notice, self.lock_wait)?)
        } else {
            None
        };
        file::replace(path, text, &new_text)?;
        // Nothing after the write may fail: the context is added.
        let _ = writeln!(self.output, "hitch: added context \"{name}\" to {path:?}");
        Ok(Added { config, identity })
    }

    /// Says, when setup fails for a new SSO session, that the AWS CLI is
    /// signed in to it. Nothing in the config file refers to the session,
    /// and the sign-in is the CLI's to end (ADR-026).
    fn note_sign_in(&mut self, sso: &SsoName) {
        if self.sign_ins.token(sso).is_some() {
            let _ = writeln!(
                self.output,
                "hitch: the AWS CLI is still signed in to SSO session \"{sso}\"; \
                 \"aws sso logout\" ends every sign-in it holds"
            );
        }
    }

    /// Which SSO session a Bedrock context uses: a configured one, or a new
    /// one (always, if none is configured). Returns its name and settings,
    /// and whether it is new.
    fn choose_sso(&mut self, config: &Config) -> Result<(SsoName, SsoSession, bool)> {
        let sessions: Vec<(&SsoName, &SsoSession)> = config.sso_sessions().collect();
        let existing = if sessions.is_empty() {
            None
        } else {
            let mut options: Vec<String> = sessions
                .iter()
                .map(|(name, session)| {
                    format!("{name} ({}, {})", session.start_url, session.region)
                })
                .collect();
            options.push("A new SSO session".into());
            let index = self.choose("SSO session", &options, Some(0))?;
            sessions.get(index).copied()
        };
        Ok(match existing {
            Some((name, session)) => (name.clone(), session.clone(), false),
            None => {
                let (name, session) = self.new_sso(config)?;
                (name, session, true)
            }
        })
    }

    /// The Bedrock questions after the SSO session: the account, permission
    /// set, extra role and region. Signs in to the session if needed.
    fn bedrock(
        &mut self,
        config: &Config,
        sso: &SsoName,
        session: &SsoSession,
    ) -> Result<AwsIdentity> {
        // Before any sign-in: the AWS CLI is there and recent enough.
        let aws = self.aws.clone()?;
        aws.check_version()?;
        let listing = config.with_sso_session(sso.clone(), session.clone());
        let creds = Creds::new(&listing, self.store, aws, self.clock, self.sign_ins);

        let accounts =
            creds.accounts(sso, &mut sign_in_notice(&mut *self.output), self.lock_wait)?;
        // What can't be listed is typed instead: hitch has no access token
        // to list with, even though the AWS CLI signed in (ADR-026).
        let (account_id, permission_sets) = match accounts {
            Some(mut accounts) => {
                if accounts.is_empty() {
                    return Err(
                        format!("SSO session \"{sso}\" can't reach any AWS accounts").into(),
                    );
                }
                accounts.sort_by_cached_key(|account| {
                    (account.name.to_lowercase(), account.id.clone())
                });
                let labels: Vec<String> = accounts.iter().map(account_label).collect();
                let account_id = accounts
                    .swap_remove(self.choose_one("Account", &labels)?)
                    .id;
                let permission_sets = creds.permission_sets(
                    sso,
                    &account_id,
                    &mut sign_in_notice(&mut *self.output),
                    self.lock_wait,
                )?;
                (account_id, permission_sets)
            }
            None => {
                writeln!(
                    self.output,
                    "hitch: the AWS CLI signed in to SSO session \"{sso}\", but hitch can't \
                     read its sign-in to list what you can reach; type it instead"
                )?;
                let account_id = self.value("Account ID", None, checked(AccountId::parse))?;
                (account_id, None)
            }
        };
        let role_name = match permission_sets {
            Some(mut permission_sets) => {
                if permission_sets.is_empty() {
                    return Err(
                        format!("you have no permission sets in account {account_id}").into(),
                    );
                }
                permission_sets.sort();
                let labels: Vec<String> = permission_sets.iter().map(ToString::to_string).collect();
                permission_sets.swap_remove(self.choose_one("Permission set", &labels)?)
            }
            None => self.value(
                "Permission set name",
                None,
                checked(PermissionSetName::parse),
            )?,
        };

        let chain_role_arn = self.optional(
            "Role to assume from the permission set, as an ARN (empty for none)",
            |answer| {
                let role = checked(RoleArn::parse)(answer)?;
                if role.account() != &account_id {
                    return Err(format!(
                        "the role is in account {}; it must be in account {account_id}",
                        role.account()
                    ));
                }
                Ok(role)
            },
        )?;
        let default_region = region_default(config, sso);
        let region = self.value(
            "Region for Bedrock",
            default_region.as_ref().map(Region::as_str),
            checked(Region::parse),
        )?;
        Ok(AwsIdentity {
            sso: sso.clone(),
            account_id,
            role_name,
            chain_role_arn,
            region,
            session_name: None,
        })
    }

    /// The questions for a new SSO session: its name, start URL and region.
    fn new_sso(&mut self, config: &Config) -> Result<(SsoName, SsoSession)> {
        writeln!(
            self.output,
            "A new SSO session: an IAM Identity Center sign-in, shared by the contexts that use it.\n\
             To share the AWS CLI's sign-in too, use the name ~/.aws/config gives its sso-session."
        )?;
        let name = self.value("Name for the SSO session", None, |answer| {
            let name = checked(SsoName::parse)(answer)?;
            if let Some(taken) = config.sso_name_taken_by(&name) {
                return Err(format!("there is already an SSO session \"{taken}\""));
            }
            Ok(name)
        })?;
        let start_url = self.value(
            "Start URL, such as https://example.awsapps.com/start",
            None,
            checked(StartUrl::parse),
        )?;
        let region = self.value(
            "Region of IAM Identity Center",
            None,
            checked(Region::parse),
        )?;
        Ok((name, SsoSession { start_url, region }))
    }

    /// Asks `question` and reads one answer, without surrounding spaces.
    /// Fails with [`Stopped`] if the answers have run out.
    fn line(&mut self, question: &str) -> Result<String> {
        ask(self.input, self.output, question)?.ok_or_else(|| Stopped.into())
    }

    /// Shows `options`, numbered from 1, and returns the index of the one
    /// chosen. Enter chooses `default`. An answer that isn't a number shows
    /// only the options that contain it, ignoring case.
    fn choose(&mut self, title: &str, options: &[String], default: Option<usize>) -> Result<usize> {
        writeln!(self.output, "{title}:")?;
        let question = match default {
            Some(index) => format!("Choose [{}]: ", index + 1),
            None if options.len() > LONG_LIST => {
                "Choose a number, or type part of a name to narrow the list: ".into()
            }
            None => "Choose: ".into(),
        };
        let mut shown: Vec<usize> = (0..options.len()).collect();
        loop {
            for &index in &shown {
                writeln!(self.output, "  {}) {}", index + 1, options[index])?;
            }
            let answer = self.line(&question)?;
            if answer.is_empty() {
                if let Some(index) = default {
                    return Ok(index);
                }
                continue;
            }
            let number = answer.parse::<usize>().ok();
            if let Some(number) = number
                && (1..=options.len()).contains(&number)
            {
                return Ok(number - 1);
            }
            // Anything else narrows the list, including digits, which may
            // be part of an account ID.
            let needle = answer.to_lowercase();
            let matching: Vec<usize> = (0..options.len())
                .filter(|&index| options[index].to_lowercase().contains(&needle))
                .collect();
            if !matching.is_empty() {
                shown = matching;
            } else if number.is_some() {
                writeln!(
                    self.output,
                    "hitch: choose a number from 1 to {}",
                    options.len()
                )?;
            } else {
                writeln!(self.output, "hitch: nothing matches {answer:?}")?;
            }
        }
    }

    /// [`Setup::choose`] without a default, except that a single option is
    /// chosen without asking.
    fn choose_one(&mut self, title: &str, options: &[String]) -> Result<usize> {
        if let [only] = options {
            writeln!(self.output, "{title}: {only}")?;
            return Ok(0);
        }
        self.choose(title, options, None)
    }

    /// Asks `question` until `parse` accepts the answer. Enter gives
    /// `default`, if there is one, and otherwise asks again.
    fn value<T>(
        &mut self,
        question: &str,
        default: Option<&str>,
        parse: impl Fn(&str) -> Result<T, String>,
    ) -> Result<T> {
        let question = match default {
            Some(default) => format!("{question} [{default}]: "),
            None => format!("{question}: "),
        };
        loop {
            let answer = self.line(&question)?;
            let answer = match (answer.is_empty(), default) {
                (false, _) => answer,
                (true, Some(default)) => default.to_owned(),
                (true, None) => continue,
            };
            match parse(&answer) {
                Ok(value) => return Ok(value),
                Err(message) => writeln!(self.output, "hitch: {message}")?,
            }
        }
    }

    /// Like [`Setup::value`], where Enter means none.
    fn optional<T>(
        &mut self,
        question: &str,
        parse: impl Fn(&str) -> Result<T, String>,
    ) -> Result<Option<T>> {
        loop {
            let answer = self.line(&format!("{question}: "))?;
            if answer.is_empty() {
                return Ok(None);
            }
            match parse(&answer) {
                Ok(value) => return Ok(Some(value)),
                Err(message) => writeln!(self.output, "hitch: {message}")?,
            }
        }
    }
}

/// `parse`, with its error as a message. The message escapes the value.
fn checked<T>(parse: fn(&str) -> Result<T, InvalidValue>) -> impl Fn(&str) -> Result<T, String> {
    move |answer| parse(answer).map_err(|error| error.to_string())
}

/// An account as a menu shows it. The name comes from AWS, so it is escaped.
fn account_label(account: &Account) -> String {
    if account.name.is_empty() {
        account.id.to_string()
    } else {
        format!("{} ({})", escape_for_terminal(&account.name), account.id)
    }
}

/// The region that every Bedrock context using SSO session `sso` has, if
/// there are any and they agree.
fn region_default(config: &Config, sso: &SsoName) -> Option<Region> {
    let mut regions = config
        .contexts()
        .filter_map(|(_, context)| context.aws.as_ref())
        .filter(|aws| aws.sso == *sso)
        .map(|aws| &aws.region);
    let first = regions.next()?;
    regions.all(|region| region == first).then(|| first.clone())
}

/// Tells the person at the terminal that the AWS CLI is about to sign in
/// to an SSO session: it prints its own instructions and opens the browser.
pub(crate) fn sign_in_notice(stderr: &mut dyn Write) -> impl FnMut(&SsoName) + '_ {
    move |sso| {
        let _ = writeln!(
            stderr,
            "hitch: signing in to SSO session \"{sso}\" with the AWS CLI"
        );
        let _ = stderr.flush();
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;

    use super::*;
    use crate::config::values::{AccountId, PermissionSetName};
    use crate::creds::api::{Account, AwsError};
    use crate::creds::fake::{
        APOLLO_ROLE, Call, FakeAws, FakeClock, HOUR, at, credentials, failed, identity, new_token,
        script_apollo_launch, sso_token,
    };
    use crate::paths::layout;
    use crate::test_support::{TestDir, context, mode};

    const CONFIG: &str = r#"# My contexts.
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

    const WAIT: Duration = Duration::from_secs(5);

    const NO_AWS_CLI: &str = "there is no \"aws\" on PATH";

    struct Fixture {
        dir: TestDir,
        store: SecretStore,
        aws: FakeAws,
        clock: FakeClock,
        /// Whether hitch found no AWS CLI to run.
        no_aws_cli: bool,
    }

    /// What a setup did: its result and everything it printed.
    struct Ran<T> {
        result: Result<T>,
        output: String,
    }

    impl Fixture {
        /// With `config` as the config file, if there is one.
        fn new(config: Option<&str>) -> Self {
            let dir = TestDir::new();
            let store = SecretStore::open(&dir.path("data")).unwrap();
            if let Some(config) = config {
                fs::create_dir(dir.path("config")).unwrap();
                fs::write(dir.path("config/config.toml"), config).unwrap();
            }
            Self {
                dir,
                store,
                aws: FakeAws::default(),
                clock: FakeClock::default(),
                no_aws_cli: false,
            }
        }

        /// With the AWS CLI signed in to `work`: access token `access-1`,
        /// valid for another hour.
        fn logged_in(config: &str) -> Self {
            let fixture = Self::new(Some(config));
            fixture.aws.set_sso_token(Some(sso_token(at(HOUR))));
            fixture
        }

        fn config_file(&self) -> PathBuf {
            self.dir.path("config/config.toml")
        }

        fn file(&self) -> Option<String> {
            fs::read_to_string(self.config_file()).ok()
        }

        /// Runs `step` on a setup whose answers are `answers`.
        fn with_setup<T>(
            &self,
            answers: &str,
            step: impl FnOnce(&mut Setup<'_>) -> Result<T>,
        ) -> Ran<T> {
            let mut input = Cursor::new(answers.as_bytes().to_vec());
            let mut output = Vec::new();
            let config_file = self.config_file();
            let result = step(&mut Setup {
                config_file: &config_file,
                store: &self.store,
                aws: if self.no_aws_cli {
                    Err(NO_AWS_CLI.into())
                } else {
                    Ok(&self.aws)
                },
                sign_ins: &self.aws,
                clock: &self.clock,
                lock_wait: WAIT,
                input: &mut input,
                output: &mut output,
            });
            Ran {
                result,
                output: String::from_utf8(output).unwrap(),
            }
        }

        fn add(&self, name: &str, answers: &str) -> Ran<Added> {
            let text = self.file();
            self.with_setup(answers, |setup| {
                add_context(setup, &context(name), text.as_deref())
            })
        }

        fn offer(&self, answers: &str) -> Ran<bool> {
            let config = Config::parse(&self.file().unwrap()).unwrap();
            self.with_setup(answers, |setup| offer(setup, &context("apolo"), &config))
        }
    }

    fn account(id: &str, name: &str) -> Account {
        Account {
            id: AccountId::parse(id).unwrap(),
            name: name.into(),
        }
    }

    fn permission_sets(names: &[&str]) -> Vec<PermissionSetName> {
        names
            .iter()
            .map(|name| PermissionSetName::parse(name).unwrap())
            .collect()
    }

    /// Scripts AWS's side of choosing `apollo`'s account and permission set
    /// and checking the role: two accounts, two permission sets.
    fn script_apollo_choices(aws: &FakeAws) {
        aws.on_list_accounts(Ok(vec![
            account("444455556666", "Galileo"),
            account("111122223333", "Apollo"),
        ]));
        aws.on_list_account_roles(Ok(permission_sets(&["ReadOnly", "ApolloAgent"])));
        script_apollo_launch(aws);
    }

    fn list_calls(access_token: &str) -> [Call; 2] {
        [
            Call::ListAccounts {
                region: "us-east-1".into(),
                access_token: access_token.into(),
            },
            Call::ListAccountRoles {
                region: "us-east-1".into(),
                access_token: access_token.into(),
                account_id: "111122223333".into(),
            },
        ]
    }

    /// Asserts that `calls` are the check of `apollo`'s role: its permission
    /// set's credentials from the CLI, with a config for the role alone,
    /// and their identity.
    #[track_caller]
    fn assert_check_calls(calls: &[Call]) {
        let [
            Call::ExportCredentials { config, profile },
            Call::GetCallerIdentity {
                region,
                access_key_id,
            },
        ] = calls
        else {
            panic!("{calls:#?}");
        };
        assert_eq!(profile, "permission-set");
        for line in [
            "[sso-session work]",
            "sso_start_url = https://example.awsapps.com/start",
            "sso_account_id = 111122223333",
            "sso_role_name = ApolloAgent",
        ] {
            assert!(
                config.lines().any(|found| found == line),
                "{line}: {config}"
            );
        }
        assert_eq!(
            (region.as_str(), access_key_id.as_str()),
            ("us-west-2", "ASIAfetched")
        );
    }

    const INSIGHT_AWS: &str = "\n[contexts.insight.aws]\nsso = \"work\"\n\
                               account_id = \"111122223333\"\nrole_name = \"ApolloAgent\"\n\
                               region = \"us-west-2\"\n";

    // --- offering setup ---

    #[test]
    fn offering_setup_lists_the_contexts_and_defaults_to_no() {
        let fixture = Fixture::new(Some(CONFIG));
        let ran = fixture.offer("\n");
        assert!(!ran.result.unwrap());
        assert!(
            ran.output.contains("no context \"apolo\""),
            "{}",
            ran.output
        );
        assert!(ran.output.contains("apollo, dev"), "{}", ran.output);
        assert!(ran.output.contains("[y/N]"), "{}", ran.output);

        for no in ["n\n", "no\n", "x\n", ""] {
            assert!(!fixture.offer(no).result.unwrap(), "{no:?}");
        }
        for yes in ["y\n", "Y\n", "yes\n", " yes \n"] {
            assert!(fixture.offer(yes).result.unwrap(), "{yes:?}");
        }
    }

    // --- contexts without AWS ---

    #[test]
    fn a_context_without_aws_takes_one_answer() {
        let fixture = Fixture::new(Some(CONFIG));
        let ran = fixture.add("scratch", "2\n");

        let added = ran.result.unwrap();
        assert_eq!(
            fixture.file().unwrap(),
            format!("{CONFIG}\n[contexts.scratch]\n")
        );
        assert_eq!(added.config.context(&context("scratch")).unwrap().aws, None);
        assert!(added.identity.is_none());
        assert_eq!(fixture.aws.calls(), []);
        assert!(ran.output.contains("Bedrock"), "{}", ran.output);
    }

    #[test]
    fn a_context_without_aws_needs_no_aws_cli() {
        let mut fixture = Fixture::new(Some(CONFIG));
        fixture.no_aws_cli = true;
        fixture.add("scratch", "2\n").result.unwrap();
        assert!(fixture.file().unwrap().ends_with("[contexts.scratch]\n"));
    }

    #[test]
    fn an_existing_context_is_refused_before_any_question() {
        let fixture = Fixture::new(Some(CONFIG));
        let ran = fixture.add("apollo", "2\n");
        let error = ran.result.unwrap_err().to_string();
        assert!(error.contains("already a context \"apollo\""), "{error}");
        assert_eq!(ran.output, "");
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn a_config_file_that_doesnt_load_is_refused() {
        let fixture = Fixture::new(Some("[contexts.Bad]\n"));
        let error = fixture
            .add("scratch", "2\n")
            .result
            .unwrap_err()
            .to_string();
        assert!(error.contains("config file"), "{error}");
        assert_eq!(fixture.file().unwrap(), "[contexts.Bad]\n");
    }

    // --- Bedrock contexts ---

    #[test]
    fn a_bedrock_context_is_chosen_from_lists_checked_and_then_written() {
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        // Bedrock, SSO session work, Apollo, ApolloAgent, no extra role, the
        // region the session's other context uses.
        let ran = fixture.add("insight", "1\n1\n1\n1\n\n\n");

        let added = ran.result.unwrap();
        assert_eq!(fixture.file().unwrap(), format!("{CONFIG}{INSIGHT_AWS}"));
        assert_eq!(added.identity, Some(identity("111122223333", APOLLO_ROLE)));
        let calls = fixture.aws.calls();
        assert_eq!(calls[0], Call::CheckVersion);
        assert_eq!(calls[1..3], list_calls("access-1"));
        assert_check_calls(&calls[3..]);
        // Sorted by name, and the account ID shown with each.
        let output = &ran.output;
        let apollo = output.find("1) Apollo (111122223333)").expect(output);
        let galileo = output.find("2) Galileo (444455556666)").expect(output);
        assert!(apollo < galileo, "{output}");
        assert!(output.contains("1) ApolloAgent"), "{output}");
        assert!(output.contains("2) ReadOnly"), "{output}");
        assert!(output.contains("[us-west-2]"), "{output}");
    }

    #[test]
    fn an_only_account_and_permission_set_are_chosen_without_asking() {
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        aws.on_list_accounts(Ok(vec![account("111122223333", "Apollo")]));
        aws.on_list_account_roles(Ok(permission_sets(&["ApolloAgent"])));
        script_apollo_launch(aws);

        fixture.add("insight", "1\n1\n\n\n").result.unwrap();
        assert_eq!(fixture.file().unwrap(), format!("{CONFIG}{INSIGHT_AWS}"));
    }

    #[test]
    fn an_extra_role_must_be_in_the_chosen_account() {
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        script_apollo_choices(aws);
        // The permission set's identity (scripted above) gives the session
        // name; the chained role's is the one checked.
        let chained = "arn:aws:sts::111122223333:assumed-role/insight-agent/jane@example.com";
        aws.on_export_credentials(Ok(credentials("chained", at(HOUR))));
        aws.on_get_caller_identity(Ok(identity("111122223333", chained)));

        let answers = "1\n1\n1\n1\n\
                       arn:aws:iam::999999999999:role/insight-agent\n\
                       arn:aws:iam::111122223333:role/insight-agent\n\n";
        let ran = fixture.add("insight", answers);

        assert!(ran.output.contains("999999999999"), "{}", ran.output);
        let file = fixture.file().unwrap();
        assert!(
            file.contains("chain_role_arn = \"arn:aws:iam::111122223333:role/insight-agent\"\n"),
            "{file}"
        );
        ran.result.unwrap();
    }

    #[test]
    fn invalid_answers_are_asked_again() {
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        let answers = "3\n1\n0\n1\nnope\n1\n1\n\nus east\neu-west-1\n";
        let ran = fixture.add("insight", answers);

        ran.result.unwrap();
        let file = fixture.file().unwrap();
        assert!(file.ends_with("region = \"eu-west-1\"\n"), "{file}");
        assert!(
            ran.output.contains("invalid region \"us east\""),
            "{}",
            ran.output
        );
    }

    #[test]
    fn typing_part_of_a_name_narrows_a_list() {
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        // "apo" leaves Apollo alone, still numbered 1.
        let ran = fixture.add("insight", "1\n1\nAPO\n1\n1\n\n\n");

        ran.result.unwrap();
        assert_eq!(ran.output.matches("Galileo").count(), 1, "{}", ran.output);
        let apollo = "1) Apollo (111122223333)";
        assert_eq!(ran.output.matches(apollo).count(), 2, "{}", ran.output);
        assert!(fixture.file().unwrap().ends_with(INSIGHT_AWS));
    }

    #[test]
    fn typing_part_of_an_account_id_narrows_the_list() {
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        // Digits that aren't a number on the list are part of an ID: here
        // Apollo's, still numbered 1. A number on the list is still a choice.
        let ran = fixture.add("insight", "1\n1\n1111\n1\n1\n\n\n");

        ran.result.unwrap();
        assert_eq!(ran.output.matches("Galileo").count(), 1, "{}", ran.output);
        assert!(fixture.file().unwrap().ends_with(INSIGHT_AWS));
    }

    #[test]
    fn the_region_has_no_default_when_the_sessions_contexts_disagree() {
        let config = format!(
            "{CONFIG}\n[contexts.galileo.aws]\nsso = \"work\"\naccount_id = \"444455556666\"\n\
             role_name = \"Agent\"\nregion = \"eu-central-1\"\n"
        );
        let fixture = Fixture::logged_in(&config);
        script_apollo_choices(&fixture.aws);
        // The empty answer is asked again.
        let ran = fixture.add("insight", "1\n1\n1\n1\n\n\nus-west-2\n");

        ran.result.unwrap();
        assert!(!ran.output.contains("[us-west-2]"), "{}", ran.output);
        assert!(fixture.file().unwrap().ends_with(INSIGHT_AWS));
    }

    #[test]
    fn a_new_sso_session_on_a_fresh_machine_is_signed_in_to_and_written_first() {
        let fixture = Fixture::new(None);
        let aws = &fixture.aws;
        aws.on_sso_login(Ok(Some(new_token())));
        script_apollo_choices(aws);
        // Bedrock (no SSO session to choose), the new session's name, start
        // URL and region, Apollo, ApolloAgent, no extra role, then a region:
        // there is no default.
        let answers = "1\nwork\nhttps://example.awsapps.com/start\nus-east-1\n1\n1\n\nus-west-2\n";
        let ran = fixture.add("insight", answers);

        ran.result.unwrap();
        // The name decides whether the AWS CLI's own sign-in is shared.
        assert!(
            ran.output
                .contains("use the name ~/.aws/config gives its sso-session"),
            "{}",
            ran.output
        );
        // The question for the name suggests none.
        assert!(
            ran.output.contains("Name for the SSO session: "),
            "{}",
            ran.output
        );
        assert_eq!(
            fixture.file().unwrap(),
            "[sso.work]\nstart_url = \"https://example.awsapps.com/start\"\n\
             region = \"us-east-1\"\n\n[contexts.insight.aws]\nsso = \"work\"\n\
             account_id = \"111122223333\"\nrole_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"
        );
        assert_eq!(mode(&fixture.config_file()), 0o600);
        let notice = "hitch: signing in to SSO session \"work\" with the AWS CLI\n";
        assert_eq!(ran.output.matches(notice).count(), 1, "{}", ran.output);
        let calls = fixture.aws.calls();
        // The version check and the sign-in, then the listings and the
        // check with the new access token.
        assert_eq!(calls[0], Call::CheckVersion);
        assert_matches!(&calls[1], Call::SsoLogin { sso, .. } if sso == "work");
        assert_eq!(calls[2..4], list_calls("access-2"));
        assert_check_calls(&calls[4..]);
    }

    #[test]
    fn a_new_sso_session_needs_a_name_not_in_use() {
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        script_apollo_choices(aws);
        // `WORK` would share `work`'s lock file where case is ignored.
        let answers = "1\n2\nwork\nWORK\nother\nhttps://example.awsapps.com/start\nus-east-1\n\
                       1\n1\n\nus-west-2\n";
        let ran = fixture.add("insight", answers);

        assert_eq!(
            ran.output
                .matches("already an SSO session \"work\"")
                .count(),
            2,
            "{}",
            ran.output
        );
        let file = fixture.file().unwrap();
        assert!(file.contains("[sso.other]\n"), "{file}");
        assert!(file.ends_with("sso = \"other\"\naccount_id = \"111122223333\"\nrole_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"), "{file}");
    }

    #[test]
    fn the_account_and_permission_set_are_typed_if_hitch_cant_read_the_clis_sign_in() {
        // The CLI signs in, and hitch finds no token to list with. The
        // role is still checked before anything is written.
        let fixture = Fixture::new(Some(CONFIG));
        let aws = &fixture.aws;
        aws.on_sso_login(Ok(None));
        script_apollo_launch(aws);
        // Bedrock, SSO session work, then both typed (the first try isn't
        // an account ID), no extra role, the default region.
        let ran = fixture.add("insight", "1\n1\nApollo\n111122223333\nApolloAgent\n\n\n");

        ran.result.unwrap();
        assert_eq!(fixture.file().unwrap(), format!("{CONFIG}{INSIGHT_AWS}"));
        let output = &ran.output;
        assert!(output.contains("can't read its sign-in"), "{output}");
        assert!(output.contains("Account ID: "), "{output}");
        assert!(output.contains("invalid account ID \"Apollo\""), "{output}");
        assert!(output.contains("Permission set name: "), "{output}");
        let calls = fixture.aws.calls();
        // One sign-in, and no listing: there is no token to send.
        assert_eq!(calls[0], Call::CheckVersion);
        assert_matches!(&calls[1], Call::SsoLogin { .. });
        assert_check_calls(&calls[2..]);
    }

    #[test]
    fn account_names_from_aws_are_escaped() {
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        aws.on_list_accounts(Ok(vec![
            account("111122223333", "Apollo\u{1b}[31m"),
            account("444455556666", "Galileo"),
        ]));
        let ran = fixture.add("insight", "1\n1\n");
        assert!(!ran.output.contains('\u{1b}'), "{:?}", ran.output);
        assert!(ran.output.contains("Apollo\\u{1b}[31m"), "{:?}", ran.output);
    }

    // --- nothing left behind ---

    #[test]
    fn setting_up_leaves_no_files_for_the_context() {
        // The context may never reach the config file, where `hitch logout`
        // and `hitch context delete` find what to delete.
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        fixture.add("insight", "1\n1\n1\n1\n\n\n").result.unwrap();

        let root = fixture.store.root();
        assert!(!root.join("contexts").exists());
        let left: Vec<_> = fs::read_dir(root.join("sso"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(left, ["work.lock"]);
        let cache = fixture
            .store
            .read(&layout::role_credentials(&context("insight")));
        assert!(cache.unwrap().is_none());
    }

    #[test]
    fn a_failed_setup_of_a_new_sso_session_says_the_cli_is_still_signed_in() {
        let fixture = Fixture::new(None);
        let aws = &fixture.aws;
        aws.on_sso_login(Ok(Some(new_token())));
        aws.on_list_accounts(Ok(vec![account("111122223333", "Apollo")]));
        aws.on_list_account_roles(Ok(permission_sets(&["ApolloAgent"])));
        // The answers run out at the region.
        let answers = "1\nwork\nhttps://example.awsapps.com/start\nus-east-1\n\n";
        let ran = fixture.add("insight", answers);

        assert!(ran.result.is_err());
        assert_eq!(fixture.file(), None);
        let note = "hitch: the AWS CLI is still signed in to SSO session \"work\"; \
                    \"aws sso logout\" ends every sign-in it holds\n";
        assert!(ran.output.ends_with(note), "{}", ran.output);
    }

    #[test]
    fn a_failed_setup_says_nothing_of_a_sign_in_the_config_file_has_or_that_never_happened() {
        // A session in the config file: `hitch status` shows its sign-in.
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        let ran = fixture.add("insight", "1\n1\n");
        assert!(ran.result.is_err());
        assert!(!ran.output.contains("still signed in"), "{}", ran.output);

        // A new session whose sign-in failed.
        let fixture = Fixture::new(None);
        fixture.aws.on_sso_login(Err(failed("no")));
        let answers = "1\nwork\nhttps://example.awsapps.com/start\nus-east-1\n";
        let ran = fixture.add("insight", answers);
        assert!(ran.result.is_err());
        assert!(!ran.output.contains("still signed in"), "{}", ran.output);
    }

    #[test]
    fn running_out_of_answers_writes_nothing() {
        let fixture = Fixture::logged_in(CONFIG);
        script_apollo_choices(&fixture.aws);
        let ran = fixture.add("insight", "1\n1\n");
        let error = ran.result.unwrap_err();
        assert!(error.downcast_ref::<Stopped>().is_some(), "{error}");
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn a_failed_identity_check_writes_nothing() {
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        aws.on_list_accounts(Ok(vec![account("111122223333", "Apollo")]));
        aws.on_list_account_roles(Ok(permission_sets(&["ApolloAgent"])));
        aws.on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        aws.on_get_caller_identity(Ok(identity(
            "111122223333",
            "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Other_0123456789abcdef/jane",
        )));

        let ran = fixture.add("insight", "1\n1\n\n\n");
        assert!(ran.result.is_err());
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn a_sign_in_the_portal_still_refuses_stops_setup() {
        // Typing the account wouldn't help: the check that follows would
        // be refused the same way, after another trip to the browser.
        let fixture = Fixture::logged_in(CONFIG);
        let aws = &fixture.aws;
        aws.on_list_accounts(Err(AwsError::NeedsLogin));
        aws.on_sso_login(Ok(Some(new_token())));
        aws.on_list_accounts(Err(AwsError::NeedsLogin));
        let ran = fixture.add("insight", "1\n1\n111122223333\nApolloAgent\n\n\n");

        let error = ran.result.unwrap_err().to_string();
        assert!(error.contains("still has no sign-in"), "{error}");
        assert!(!ran.output.contains("Account ID"), "{}", ran.output);
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn listing_failures_stop_setup() {
        let fixture = Fixture::logged_in(CONFIG);
        fixture.aws.on_list_accounts(Err(AwsError::Service {
            code: "TooManyRequestsException".into(),
            message: "Rate exceeded".into(),
        }));
        let ran = fixture.add("insight", "1\n1\n");
        let error = ran.result.unwrap_err().to_string();
        assert!(error.contains("TooManyRequestsException"), "{error}");
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn a_missing_aws_cli_stops_a_bedrock_setup_before_any_sign_in() {
        let mut fixture = Fixture::new(Some(CONFIG));
        fixture.no_aws_cli = true;
        let ran = fixture.add("insight", "1\n1\n");
        assert_eq!(ran.result.unwrap_err().to_string(), NO_AWS_CLI);
        assert_eq!(fixture.aws.calls(), []);
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }

    #[test]
    fn an_aws_cli_that_is_too_old_stops_a_bedrock_setup_before_any_sign_in() {
        let fixture = Fixture::new(Some(CONFIG));
        fixture
            .aws
            .fail_version_check(failed("the AWS CLI is too old"));
        let ran = fixture.add("insight", "1\n1\n");
        assert_eq!(
            ran.result.unwrap_err().to_string(),
            "the AWS CLI is too old"
        );
        assert_eq!(fixture.aws.calls(), [Call::CheckVersion]);
        assert_eq!(fixture.file().unwrap(), CONFIG);
    }
}
