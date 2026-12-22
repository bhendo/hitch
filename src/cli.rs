//! The command line. Launches follow ADR-010.
//!
//! [`run`] does everything except replace hitch with the harness. What hitch
//! was started with and everything it uses from outside (the AWS CLI, the
//! clock, the terminal) are passed in, so tests drive it with fakes and a
//! fresh home directory. `main.rs` passes in the real ones and does the
//! `exec`.

use std::env;
use std::error::Error;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::aws_cli::{self, Limit, MINIMUM_VERSION, dotted};
use crate::config::values::{ContextName, InvalidValue, SsoName};
use crate::config::{self, Config, Context};
use crate::creds::api::Aws;
use crate::creds::{CredFiles, Creds};
use crate::delete::{self, Delete};
use crate::harness::Harness;
use crate::launch::{
    self, AWS_CLI_FLAG, CONFIG_FILE_FLAG, CREDS_COMMAND, CredsProgram, DATA_DIR_FLAG, HOME_FLAG,
    LaunchPlan,
};
use crate::paths::{self, Paths, PathsError};
use crate::secret_store::SecretStore;
use crate::setup::{self, Setup, sign_in_notice};
use crate::sso_cache::{SessionStatus, SignIns, TokenFiles};
use crate::time::{Clock, Timestamp};

/// How long `hitch creds` waits for another process's lock (ADR-011).
const CREDS_LOCK_WAIT: Duration = Duration::from_secs(10);

/// When `hitch creds` stops the AWS CLI, counted from its own start, so
/// from before any wait for a lock. Claude Code gives up on a credential
/// lookup after 60 seconds (ADR-011).
const CREDS_TIME_LIMIT: Duration = Duration::from_secs(50);

/// How long each run of the AWS CLI may take when a person is waiting,
/// apart from a sign-in, which has no limit.
const INTERACTIVE_CLI_LIMIT: Duration = Duration::from_secs(60);

/// How long a launch, `hitch login` or `hitch logout` waits for another
/// process's lock. Another process may hold the SSO session's lock through a
/// whole browser sign-in, so this is generous; a person can interrupt it.
const INTERACTIVE_LOCK_WAIT: Duration = Duration::from_secs(15 * 60);

/// What hitch was started with.
pub struct Process {
    /// The command-line arguments, starting with the program name.
    pub args: Vec<OsString>,
    /// The whole environment.
    pub env: Vec<(OsString, OsString)>,
    /// The running binary's path, if the system reports it.
    pub current_exe: Option<PathBuf>,
    /// The working directory, if it still exists.
    pub current_dir: Option<PathBuf>,
}

/// What hitch uses from outside.
pub struct System<'a> {
    /// Makes what runs the AWS CLI as a setup says. Nothing is run until
    /// it is used.
    pub aws: &'a dyn Fn(aws_cli::Setup) -> &'a dyn Aws,
    pub clock: &'a dyn Clock,
    pub stdout: &'a mut dyn Write,
    pub stderr: &'a mut dyn Write,
    /// Where setup reads its answers.
    pub stdin: &'a mut dyn BufRead,
    /// Whether stdin and stderr are both terminals, so a launch may ask
    /// questions.
    pub interactive: bool,
}

/// What `main` does once [`run`] returns.
pub enum Outcome {
    /// Exit with this status.
    Exit(u8),
    /// Replace hitch with the plan's harness. Its files are already written.
    Exec(LaunchPlan),
}

/// Runs the command line in `process`.
pub fn run(process: Process, mut system: System<'_>) -> Outcome {
    let invocation = match parse(&process.args) {
        Ok(invocation) => invocation,
        Err(message) => {
            let _ = writeln!(
                system.stderr,
                "hitch: {message}\nRun \"hitch help\" for usage."
            );
            return Outcome::Exit(2);
        }
    };
    execute(invocation, process, &mut system).unwrap_or_else(|error| {
        // Every error hitch reports escapes the values it quotes and holds
        // no secrets.
        let _ = writeln!(system.stderr, "hitch: {error}");
        Outcome::Exit(1)
    })
}

const USAGE: &str = "\
Usage:
  hitch <context> <harness> [args...]  Start the harness for a context; the only harness is claude
  hitch login [sso]                    Sign in to an SSO session with the AWS CLI, in the browser
  hitch logout [sso]                   Delete the cached credentials of an SSO session's contexts
  hitch status [context]               Show SSO sessions and contexts
  hitch context add <name>             Set up a new context by answering a few questions
  hitch context delete <name>          Delete a context: its tables in the config file, and its directory
  hitch help                           Show this help
  hitch version                        Show hitch's version

Starting a context that doesn't exist, from a terminal, offers to set it up.
The config file is $XDG_CONFIG_HOME/hitch/config.toml, by default ~/.config/hitch/config.toml.
Contexts with an AWS identity need the AWS CLI, and share its SSO sign-ins.
";

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

/// Runs `invocation`. Every command but a launch exits with status 0 when it
/// succeeds.
fn execute(invocation: Invocation, process: Process, system: &mut System<'_>) -> Result<Outcome> {
    match invocation {
        Invocation::Launch {
            context,
            harness,
            args,
        } => return launch(&context, harness, args, process, system).map(Outcome::Exec),
        Invocation::Login(name) => {
            let (paths, config) = load(&process)?;
            let sso = only_sso(&config, name, "login")?;
            let aws = interactive_aws(&process.env, &paths, system)?;
            // Before the browser opens.
            aws.check_version()?;
            let store = SecretStore::open(paths.data_root())?;
            let sign_ins = sign_ins(&process.env);
            Creds::new(&config, &store, aws, system.clock, &sign_ins).login(
                &sso,
                &mut sign_in_notice(system.stderr),
                INTERACTIVE_LOCK_WAIT,
            )?;
            let _ = writeln!(system.stderr, "hitch: signed in to SSO session \"{sso}\"");
        }
        Invocation::Logout(name) => {
            let (paths, config) = load(&process)?;
            let sso = only_sso(&config, name, "logout")?;
            let store = SecretStore::open(paths.data_root())?;
            let sign_ins = sign_ins(&process.env);
            CredFiles::new(&config, &store, system.clock, &sign_ins)
                .logout(&sso, INTERACTIVE_LOCK_WAIT)?;
            let _ = writeln!(
                system.stderr,
                "hitch: deleted the cached credentials of the contexts that use SSO session \"{sso}\""
            );
            // The sign-in is shared with everything else that uses the AWS
            // CLI's, so it isn't hitch's to end (ADR-026).
            if sign_ins.token(&sso).is_some() {
                let _ = writeln!(
                    system.stderr,
                    "hitch: the AWS CLI is still signed in to it; \"aws sso logout\" ends every \
                     sign-in it holds"
                );
            }
        }
        Invocation::Status(context) => {
            let (paths, config) = load(&process)?;
            let store = SecretStore::open(paths.data_root())?;
            let sign_ins = sign_ins(&process.env);
            let files = CredFiles::new(&config, &store, system.clock, &sign_ins);
            let text = status(&config, &files, system.clock.now(), context.as_ref())?;
            system.stdout.write_all(text.as_bytes())?;
            system.stdout.flush()?;
        }
        Invocation::Creds {
            context,
            config_file,
            data_dir,
            aws_cli,
            home,
        } => {
            let started = Instant::now();
            // The locations come from the command line, never from the
            // environment, which the harness controls.
            let paths = Paths::new(config_file, data_dir)?;
            for (what, path) in [(AWS_CLI_FLAG, &aws_cli), (HOME_FLAG, &home)] {
                if !path.is_absolute() {
                    let path = path.clone();
                    return Err(PathsError::NotAbsolute { what, path }.into());
                }
            }
            let config = config::file::load(paths.config_file())?;
            let store = SecretStore::open(paths.data_root())?;
            // The AWS CLI was checked at launch. Checking it again would
            // slow down every lookup.
            let sign_ins = TokenFiles::new(Some(home.clone()));
            let aws = (system.aws)(aws_cli::Setup {
                binary: aws_cli,
                home,
                data_root: paths.data_root().to_path_buf(),
                env: process.env,
                limit: Limit::Until(started + CREDS_TIME_LIMIT),
            });
            let json = Creds::new(&config, &store, aws, system.clock, &sign_ins)
                .credential_process(&context, CREDS_LOCK_WAIT)?;
            writeln!(system.stdout, "{}", json.expose())?;
            system.stdout.flush()?;
        }
        Invocation::ContextAdd(name) => {
            let paths = Paths::from_env(lookup(&process.env))?;
            let text = config::file::read_text(paths.config_file())?;
            let store = SecretStore::open(paths.data_root())?;
            let aws = interactive_aws(&process.env, &paths, system);
            let sign_ins = sign_ins(&process.env);
            let added = setup::add_context(
                &mut setup_with(paths.config_file(), &store, aws, &sign_ins, system),
                &name,
                text.as_deref(),
            )?;
            if let Some(identity) = added.identity {
                // `{:?}` escapes the ARN, which comes from AWS.
                writeln!(
                    system.stderr,
                    "hitch: context \"{name}\" runs as {:?}",
                    identity.arn
                )?;
            }
        }
        Invocation::ContextDelete(name) => {
            let paths = Paths::from_env(lookup(&process.env))?;
            let text = config::file::read_text(paths.config_file())?;
            let store = SecretStore::open(paths.data_root())?;
            delete::delete_context(
                &mut Delete {
                    config_file: paths.config_file(),
                    store: &store,
                    lock_wait: INTERACTIVE_LOCK_WAIT,
                    input: &mut *system.stdin,
                    output: &mut *system.stderr,
                },
                &name,
                text.as_deref(),
            )?;
        }
        Invocation::Help => system.stdout.write_all(USAGE.as_bytes())?,
        Invocation::Version => writeln!(system.stdout, "hitch {}", env!("CARGO_PKG_VERSION"))?,
    }
    Ok(Outcome::Exit(0))
}

/// Starts a harness for `context`, following the launch flow in ADR-010.
fn launch(
    context: &ContextName,
    harness: Harness,
    args: Vec<OsString>,
    process: Process,
    system: &mut System<'_>,
) -> Result<LaunchPlan> {
    // Refused before anything else ("Launch flow"): the outer session's
    // variables would tie the new harness to it.
    if lookup(&process.env)("CLAUDECODE").is_some() {
        return Err(
            "refusing to start a harness from inside a Claude Code session \
                    (CLAUDECODE is set); start hitch from a plain terminal"
                .into(),
        );
    }
    let paths = Paths::from_env(lookup(&process.env))?;
    let text = config::file::read_text(paths.config_file())?;
    let config = config::file::parse(paths.config_file(), text.as_deref().unwrap_or_default())?;
    let sign_ins = sign_ins(&process.env);
    // Found once, for setup and for the launch: where the AWS CLI and the
    // home directory are, and what runs the CLI. Only a context with an AWS
    // identity needs them.
    let cli = cli_setup(&process.env, &paths).map(|setup| {
        let found = (setup.binary.clone(), setup.home.clone());
        (found, (system.aws)(setup))
    });
    let config = if config.context(context).is_some() {
        config
    } else {
        let aws = cli.as_ref().map(|(_, aws)| *aws).map_err(Clone::clone);
        let text = text.as_deref();
        set_up(context, &paths, text, &config, aws, &sign_ins, system)?
    };
    let entry = config.require_context(context)?;
    let cli = match &entry.aws {
        Some(_) => Some(cli?),
        None => None,
    };
    let path_var = lookup(&process.env)("PATH");
    let binary = hitch_binary(
        process
            .args
            .first()
            .map_or(OsStr::new(""), OsString::as_os_str),
        path_var.as_deref(),
        process.current_dir.as_deref(),
        process.current_exe.as_deref(),
    )?;
    let creds = cli.as_ref().map(|((aws_cli, home), _)| CredsProgram {
        hitch: &binary,
        aws_cli,
        home,
    });
    // Planned first, so a path the AWS config can't hold (R2) fails before
    // any sign-in.
    let plan = launch::plan(&paths, creds, context, entry, harness, args, process.env)?;
    let store = SecretStore::open(paths.data_root())?;
    // Also before any sign-in: settings that would undo hitch's environment
    // fail first (R10).
    plan.check_settings(&store)?;
    if let Some((_, aws)) = cli {
        // Checked at every launch: `hitch creds` runs this binary for as
        // long as the harness does, without checking it again.
        aws.check_version()?;
        let creds = Creds::new(&config, &store, aws, system.clock, &sign_ins);
        let identity = creds.launch(
            context,
            &mut sign_in_notice(system.stderr),
            INTERACTIVE_LOCK_WAIT,
        )?;
        // `{:?}` escapes the ARN, which comes from AWS.
        let _ = writeln!(
            system.stderr,
            "hitch: context \"{context}\" is running as {:?}",
            identity.arn
        );
    }
    plan.prepare(&store)?;
    Ok(plan)
}

/// Offers to set up `context`, which `config` (read from `text`) lacks,
/// and returns the config with it. Only a person at a terminal is asked;
/// anything else is told how to set it up (ADR-019).
fn set_up(
    context: &ContextName,
    paths: &Paths,
    text: Option<&str>,
    config: &Config,
    aws: Result<&dyn Aws, String>,
    sign_ins: &dyn SignIns,
    system: &mut System<'_>,
) -> Result<Config> {
    let path = paths.config_file();
    if !system.interactive {
        let message = match text {
            None => format!(
                "there is no config file at {path:?}; \
                 set up a context with: hitch context add {context}"
            ),
            Some(_) => format!(
                "{}; set it up with: hitch context add {context}",
                config::UnknownContext(context.clone())
            ),
        };
        return Err(message.into());
    }
    let store = SecretStore::open(paths.data_root())?;
    let mut setup = setup_with(path, &store, aws, sign_ins, system);
    if !setup::offer(&mut setup, context, config)? {
        return Err(format!("context \"{context}\" was not set up").into());
    }
    Ok(setup::add_context(&mut setup, context, text)?.config)
}

/// Setup for the config file at `config_file`, asking at the terminal.
/// `aws` is the AWS CLI, or why hitch can't run it.
fn setup_with<'s>(
    config_file: &'s Path,
    store: &'s SecretStore,
    aws: Result<&'s dyn Aws, String>,
    sign_ins: &'s dyn SignIns,
    system: &'s mut System<'_>,
) -> Setup<'s> {
    Setup {
        config_file,
        store,
        aws,
        sign_ins,
        clock: system.clock,
        lock_wait: INTERACTIVE_LOCK_WAIT,
        input: &mut *system.stdin,
        output: &mut *system.stderr,
    }
}

/// What the AWS CLI is run with when a person runs hitch: the first `aws`
/// on `PATH` and the home directory, both from hitch's own environment.
/// `hitch creds` is told both instead (ADR-026).
fn cli_setup(env: &[(OsString, OsString)], paths: &Paths) -> Result<aws_cli::Setup, String> {
    let binary = aws_cli::find(lookup(env)("PATH").as_deref()).ok_or_else(|| {
        format!(
            "there is no \"aws\" on PATH; contexts with an AWS identity need AWS CLI {} or \
             later",
            dotted(MINIMUM_VERSION)
        )
    })?;
    let home = paths::home(&lookup(env)).map_err(
        |_| "HOME must be set to an absolute path: the AWS CLI keeps its sign-in under it",
    )?;
    Ok(aws_cli::Setup {
        binary,
        home,
        data_root: paths.data_root().to_path_buf(),
        env: env.to_vec(),
        limit: Limit::Each(INTERACTIVE_CLI_LIMIT),
    })
}

/// What runs the AWS CLI for a command a person runs, or why hitch can't
/// run it.
fn interactive_aws<'a>(
    env: &[(OsString, OsString)],
    paths: &Paths,
    system: &System<'a>,
) -> Result<&'a dyn Aws, String> {
    cli_setup(env, paths).map(|setup| (system.aws)(setup))
}

/// The AWS CLI's sign-ins, under the home directory in `env` if there is
/// one.
fn sign_ins(env: &[(OsString, OsString)]) -> TokenFiles {
    TokenFiles::new(paths::home(&lookup(env)).ok())
}

/// hitch's locations, from the environment, and its config file.
fn load(process: &Process) -> Result<(Paths, Config)> {
    let paths = Paths::from_env(lookup(&process.env))?;
    let config = config::file::load(paths.config_file())?;
    Ok((paths, config))
}

/// A lookup of one variable in `env`.
fn lookup(env: &[(OsString, OsString)]) -> impl Fn(&str) -> Option<OsString> + '_ {
    move |name| {
        env.iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    }
}

/// The SSO session `name`, or the only one in the config if no name is
/// given.
fn only_sso(config: &Config, name: Option<SsoName>, command: &str) -> Result<SsoName> {
    if let Some(name) = name {
        return Ok(name);
    }
    let names: Vec<&SsoName> = config.sso_sessions().map(|(name, _)| name).collect();
    match names.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err("the config file has no [sso.<name>] table".into()),
        _ => {
            let names: Vec<&str> = names.iter().map(|name| name.as_str()).collect();
            Err(format!(
                "there are several SSO sessions ({}); name one: hitch {command} <sso>",
                names.join(", ")
            )
            .into())
        }
    }
}

/// What `hitch status` prints: the state of each SSO session, then of each
/// context, or of one context and its SSO session.
fn status(
    config: &Config,
    files: &CredFiles<'_>,
    now: Timestamp,
    only: Option<&ContextName>,
) -> Result<String> {
    let (sessions, contexts): (Vec<&SsoName>, Vec<(&ContextName, &Context)>) = match only {
        Some(name) => {
            let context = config.require_context(name)?;
            let session = context.aws.iter().map(|aws| &aws.sso).collect();
            (session, vec![(name, context)])
        }
        None => (
            config.sso_sessions().map(|(name, _)| name).collect(),
            config.contexts().collect(),
        ),
    };

    // Every value shown was validated when the config was loaded, or is a
    // time hitch formats.
    let mut text = String::new();
    for name in sessions {
        let state = match files.session_status(name)? {
            SessionStatus::NotSignedIn => format!("not signed in; run: hitch login {name}"),
            SessionStatus::OtherSession => "the AWS CLI's sign-in under this name is to another \
                                            start URL or region"
                .to_owned(),
            SessionStatus::Active { expires_at } => {
                format!("signed in; access token valid until {expires_at}")
            }
            SessionStatus::Renewable => {
                "signed in; the AWS CLI will renew the access token when it is next needed"
                    .to_owned()
            }
            SessionStatus::Expired => format!("sign-in expired; run: hitch login {name}"),
        };
        writeln!(text, "SSO session {name}: {state}")?;
    }
    for (name, context) in contexts {
        let Some(aws) = &context.aws else {
            writeln!(
                text,
                "context {name}: no AWS identity; the harness uses its own login"
            )?;
            continue;
        };
        let role = match &aws.chain_role_arn {
            Some(chain) => format!("role {} from permission set", chain.as_str()),
            None => "permission set".to_owned(),
        };
        let cached = match files.cached_expiration(name)? {
            None => "no cached credentials".to_owned(),
            Some(expiration) if expiration > now => {
                format!("credentials cached until {expiration}")
            }
            Some(expiration) => format!("cached credentials expired at {expiration}"),
        };
        writeln!(
            text,
            "context {name}: {role} {} in account {}, region {}, SSO session {}; {cached}",
            aws.role_name, aws.account_id, aws.region, aws.sso
        )?;
    }
    Ok(text)
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Invocation {
    Launch {
        context: ContextName,
        harness: Harness,
        args: Vec<OsString>,
    },
    Login(Option<SsoName>),
    Logout(Option<SsoName>),
    Status(Option<ContextName>),
    ContextAdd(ContextName),
    ContextDelete(ContextName),
    Creds {
        context: ContextName,
        config_file: PathBuf,
        data_dir: PathBuf,
        aws_cli: PathBuf,
        home: PathBuf,
    },
    Help,
    Version,
}

/// Parses `args`, which start with the program name.
fn parse(args: &[OsString]) -> Result<Invocation, String> {
    let Some((first, rest)) = args.get(1..).and_then(<[OsString]>::split_first) else {
        return Err("give a context and a harness, or a command".into());
    };
    let no_more = |invocation| match rest {
        [] => Ok(invocation),
        [extra, ..] => Err(unexpected(extra)),
    };
    match first.to_str() {
        Some("help" | "--help" | "-h") => no_more(Invocation::Help),
        Some("version" | "--version" | "-V") => no_more(Invocation::Version),
        Some("login") => Ok(Invocation::Login(optional(rest, SsoName::parse)?)),
        Some("logout") => Ok(Invocation::Logout(optional(rest, SsoName::parse)?)),
        Some("status") => Ok(Invocation::Status(optional(rest, ContextName::parse)?)),
        Some(CREDS_COMMAND) => parse_creds(rest),
        Some("context") => parse_context(rest),
        _ if first.as_encoded_bytes().starts_with(b"-") => Err(format!("unknown option {first:?}")),
        _ => {
            let context = value(first, ContextName::parse)?;
            let Some((harness, args)) = rest.split_first() else {
                return Err(format!(
                    "give a harness to start: hitch {context} claude [args...]"
                ));
            };
            let harness = Harness::parse(harness).map_err(|error| error.to_string())?;
            Ok(Invocation::Launch {
                context,
                harness,
                args: args.to_vec(),
            })
        }
    }
}

/// `hitch creds <context> --config-file <file> --data-dir <dir> --aws-cli
/// <file> --home <dir>`, with the options in any order. The generated AWS
/// config is its only expected caller.
fn parse_creds(args: &[OsString]) -> Result<Invocation, String> {
    let Some((context, mut options)) = args.split_first() else {
        return Err("hitch creds needs a context".into());
    };
    let context = value(context, ContextName::parse)?;
    let mut config_file = None;
    let mut data_dir = None;
    let mut aws_cli = None;
    let mut home = None;
    while let Some((option, rest)) = options.split_first() {
        let slot = match option.to_str() {
            Some(CONFIG_FILE_FLAG) => &mut config_file,
            Some(DATA_DIR_FLAG) => &mut data_dir,
            Some(AWS_CLI_FLAG) => &mut aws_cli,
            Some(HOME_FLAG) => &mut home,
            _ => return Err(unexpected(option)),
        };
        let Some((path, rest)) = rest.split_first() else {
            return Err(format!("{option:?} needs a value"));
        };
        if slot.replace(PathBuf::from(path)).is_some() {
            return Err(format!("{option:?} is given twice"));
        }
        options = rest;
    }
    let required = |path: Option<PathBuf>, option: &str| {
        path.ok_or_else(|| format!("hitch creds needs {option}"))
    };
    Ok(Invocation::Creds {
        context,
        config_file: required(config_file, CONFIG_FILE_FLAG)?,
        data_dir: required(data_dir, DATA_DIR_FLAG)?,
        aws_cli: required(aws_cli, AWS_CLI_FLAG)?,
        home: required(home, HOME_FLAG)?,
    })
}

/// `hitch context add <name>` or `hitch context delete <name>`.
fn parse_context(args: &[OsString]) -> Result<Invocation, String> {
    const CONTEXT_USAGE: &str =
        "the context commands are: hitch context add <name>, hitch context delete <name>";
    let invocation = match args.first().and_then(|command| command.to_str()) {
        Some("add") => Invocation::ContextAdd,
        Some("delete") => Invocation::ContextDelete,
        _ => return Err(CONTEXT_USAGE.into()),
    };
    match args {
        [_, name] => Ok(invocation(value(name, ContextName::parse)?)),
        [_, _, extra, ..] => Err(unexpected(extra)),
        _ => Err(CONTEXT_USAGE.into()),
    }
}

/// The optional name after `login`, `logout` or `status`.
fn optional<T>(
    args: &[OsString],
    parse: fn(&str) -> Result<T, InvalidValue>,
) -> Result<Option<T>, String> {
    match args {
        [] => Ok(None),
        [name] => value(name, parse).map(Some),
        [_, extra, ..] => Err(unexpected(extra)),
    }
}

/// `arg` checked by `parse`. The error escapes it.
fn value<T>(arg: &OsStr, parse: fn(&str) -> Result<T, InvalidValue>) -> Result<T, String> {
    let text = arg
        .to_str()
        .ok_or_else(|| format!("{arg:?} is not valid UTF-8"))?;
    parse(text).map_err(|error| error.to_string())
}

fn unexpected(arg: &OsStr) -> String {
    format!("unexpected argument {arg:?}")
}

/// The path of this hitch binary, for the generated AWS config (ADR-005):
/// where it was found on `PATH`, or the path it was run by, if that is the
/// running binary. A package manager's
/// symlink such as `/opt/homebrew/bin/hitch` then survives upgrades, unlike
/// the versioned path it leads to. Otherwise, the running binary's own path.
fn hitch_binary(
    argv0: &OsStr,
    path_var: Option<&OsStr>,
    current_dir: Option<&Path>,
    current_exe: Option<&Path>,
) -> Result<PathBuf> {
    let current_exe = current_exe.ok_or("could not find the path of the hitch binary")?;
    Ok(match invoked_path(argv0, path_var, current_dir) {
        Some(invoked) if same_file(&invoked, current_exe) => invoked,
        _ => current_exe.to_path_buf(),
    })
}

/// Where `argv0` leads, if that is an absolute path: itself if it contains
/// a `/`, taken from `current_dir` if relative, otherwise its first match on
/// `path_var`.
fn invoked_path(
    argv0: &OsStr,
    path_var: Option<&OsStr>,
    current_dir: Option<&Path>,
) -> Option<PathBuf> {
    let argv0 = Path::new(argv0);
    let path = if argv0.as_os_str().as_encoded_bytes().contains(&b'/') {
        current_dir.map_or_else(|| argv0.to_path_buf(), |dir| dir.join(argv0))
    } else {
        env::split_paths(path_var?)
            .map(|dir| dir.join(argv0))
            .find(|path| path.is_file())?
    };
    // Collecting the components drops `.` ones, such as from `./hitch`. A
    // relative path would depend on where the harness runs.
    Some(path.components().collect::<PathBuf>()).filter(|path| path.is_absolute())
}

/// Whether `a` and `b` are the same file, following symlinks.
fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::process::Command;

    use crate::config::values::{AccountId, PermissionSetName};
    use crate::creds::api::{Account, AwsError, RoleCredentials};
    use crate::creds::fake::{
        APOLLO_ROLE, Call, DAY, FakeAws, FakeClock, HOUR, MINUTE, at, credentials, failed,
        identity, script_apollo_launch,
    };
    use crate::paths::layout;
    use crate::test_support::{
        TestDir, chmod, context, credential_process_line, mode, os, relative_from_anywhere,
        split_command_line, sso,
    };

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

    /// A command line: the program name, then `args`.
    fn command_line(args: &[&str]) -> Vec<OsString> {
        os(&[&["hitch"], args].concat())
    }

    fn usage_error(args: &[&str]) -> String {
        parse(&command_line(args)).unwrap_err()
    }

    // --- parsing ---

    #[test]
    fn a_launch_passes_everything_after_the_harness_on_unchanged() {
        let mut args = command_line(&["apollo", "claude", "--resume", "login", "--data-dir"]);
        args.push(OsStr::from_bytes(b"\xff").to_owned());
        let mut expected = os(&["--resume", "login", "--data-dir"]);
        expected.push(OsStr::from_bytes(b"\xff").to_owned());
        assert_eq!(
            parse(&args),
            Ok(Invocation::Launch {
                context: context("apollo"),
                harness: Harness::Claude,
                args: expected,
            })
        );
    }

    #[test]
    fn a_launch_needs_a_known_harness() {
        assert!(usage_error(&["apollo"]).contains("harness"));
        assert!(usage_error(&["apollo", "bash"]).contains("\"bash\""));
    }

    #[test]
    fn login_logout_and_status_take_an_optional_name() {
        let parsed = |args: &[&str]| parse(&command_line(args)).unwrap();
        assert_eq!(parsed(&["login"]), Invocation::Login(None));
        assert_eq!(
            parsed(&["login", "work"]),
            Invocation::Login(Some(sso("work")))
        );
        assert_eq!(parsed(&["logout"]), Invocation::Logout(None));
        assert_eq!(
            parsed(&["logout", "work"]),
            Invocation::Logout(Some(sso("work")))
        );
        assert_eq!(parsed(&["status"]), Invocation::Status(None));
        assert_eq!(
            parsed(&["status", "apollo"]),
            Invocation::Status(Some(context("apollo")))
        );
        for command in ["login", "logout", "status"] {
            assert!(
                usage_error(&[command, "a", "b"]).contains("\"b\""),
                "{command}"
            );
        }
    }

    #[test]
    fn context_add_and_delete_take_one_name() {
        assert_eq!(
            parse(&command_line(&["context", "add", "apollo"])),
            Ok(Invocation::ContextAdd(context("apollo")))
        );
        assert_eq!(
            parse(&command_line(&["context", "delete", "apollo"])),
            Ok(Invocation::ContextDelete(context("apollo")))
        );
        for args in [
            &["context"][..],
            &["context", "remove", "apollo"],
            &["context", "add"],
            &["context", "delete"],
        ] {
            let error = usage_error(args);
            assert!(
                error.contains("hitch context add <name>")
                    && error.contains("hitch context delete <name>"),
                "{args:?}: {error}"
            );
        }
        for command in ["add", "delete"] {
            assert!(usage_error(&["context", command, "a", "b"]).contains("\"b\""));
            assert!(usage_error(&["context", command, "Apollo"]).contains("invalid context name"));
        }
    }

    #[test]
    fn help_and_version_have_their_usual_spellings() {
        for spelling in ["help", "--help", "-h"] {
            assert_eq!(parse(&command_line(&[spelling])), Ok(Invocation::Help));
        }
        for spelling in ["version", "--version", "-V"] {
            assert_eq!(parse(&command_line(&[spelling])), Ok(Invocation::Version));
        }
    }

    #[test]
    fn an_empty_command_line_or_an_unknown_option_is_a_usage_error() {
        assert!(!usage_error(&[]).is_empty());
        assert!(usage_error(&["--verbose"]).contains("\"--verbose\""));
    }

    #[test]
    fn reserved_command_names_arent_contexts() {
        // `init` and `env` are reserved for later commands, and `sso` for a
        // command group. `context` is a command (`context_add_takes_one_name`).
        for name in ["init", "env", "sso"] {
            assert!(
                usage_error(&[name, "claude"]).contains("reserved"),
                "{name}"
            );
        }
    }

    #[test]
    fn usage_errors_escape_the_arguments_they_quote() {
        let escape = "\u{1b}[31m";
        let mut cases = vec![
            command_line(&[escape, "claude"]),
            command_line(&["apollo", escape]),
            command_line(&["login", escape]),
            command_line(&["status", "apollo", escape]),
            command_line(&["creds", "apollo", escape]),
        ];
        cases.push(vec![
            "hitch".into(),
            OsStr::from_bytes(b"\xff\x1b").to_owned(),
        ]);
        for args in cases {
            let message = parse(&args).unwrap_err();
            assert!(!message.contains('\u{1b}'), "{message:?}");
        }
    }

    /// Every option `hitch creds` needs, with a value.
    const CREDS_OPTIONS: [&str; 8] = [
        CONFIG_FILE_FLAG,
        "/c/config.toml",
        DATA_DIR_FLAG,
        "/d/hitch",
        AWS_CLI_FLAG,
        "/b/aws",
        HOME_FLAG,
        "/h",
    ];

    #[test]
    fn creds_takes_the_context_and_its_four_locations_in_any_order() {
        let expected = Invocation::Creds {
            context: context("apollo"),
            config_file: "/c/config.toml".into(),
            data_dir: "/d/hitch".into(),
            aws_cli: "/b/aws".into(),
            home: "/h".into(),
        };
        let reversed: Vec<&str> = CREDS_OPTIONS
            .rchunks(2)
            .flat_map(|option| option.iter().copied())
            .collect();
        for options in [&CREDS_OPTIONS[..], &reversed] {
            let args = command_line(&[&[CREDS_COMMAND, "apollo"], options].concat());
            assert_eq!(parse(&args), Ok(expected.clone()));
        }
    }

    #[test]
    fn creds_refuses_missing_repeated_or_unknown_options() {
        let with_all =
            |extra: &[&'static str]| [&["creds", "apollo"], &CREDS_OPTIONS[..], extra].concat();
        let mut cases: Vec<Vec<&str>> = vec![
            vec!["creds"],
            // An option without its value.
            with_all(&[])[..9].to_vec(),
            with_all(&[CONFIG_FILE_FLAG, "/c"]),
            with_all(&["--profile", "x"]),
        ];
        // Each option is needed.
        for missing in (0..CREDS_OPTIONS.len()).step_by(2) {
            let mut options = CREDS_OPTIONS.to_vec();
            options.drain(missing..missing + 2);
            cases.push([&["creds", "apollo"][..], &options].concat());
        }
        for args in cases {
            assert!(parse(&command_line(&args)).is_err(), "accepted {args:?}");
        }
    }

    #[test]
    fn creds_parses_the_command_line_the_launch_plan_generates() {
        // The generated `credential_process` line, split as a shell or the
        // AWS CLI would, must give back the same context and locations.
        let dir = TestDir::new();
        let config_file = dir.path("Jo Smith/config.toml");
        let data_root = dir.path("Jo Smith/hitch");
        let config = Config::parse(CONFIG).unwrap();
        let paths = Paths::new(config_file.clone(), data_root.clone()).unwrap();
        let apollo = context("apollo");
        let home = dir.path("Jo Smith");
        let plan = launch::plan(
            &paths,
            Some(CredsProgram {
                hitch: Path::new("/opt/bin/hitch"),
                aws_cli: Path::new("/opt/bin/aws"),
                home: &home,
            }),
            &apollo,
            config.context(&apollo).unwrap(),
            Harness::Claude,
            vec![],
            [],
        )
        .unwrap();
        let store = SecretStore::open(&data_root).unwrap();
        plan.prepare(&store).unwrap();
        let aws_config =
            fs::read_to_string(layout::aws_config(&context("apollo")).under(&data_root)).unwrap();
        let line = credential_process_line(&aws_config);

        let words = split_command_line(line);
        assert_eq!(words[0], "/opt/bin/hitch");
        let args: Vec<OsString> = words.iter().map(OsString::from).collect();
        assert_eq!(
            parse(&args),
            Ok(Invocation::Creds {
                context: context("apollo"),
                config_file,
                data_dir: data_root,
                aws_cli: "/opt/bin/aws".into(),
                home,
            })
        );
    }

    // --- the hitch binary's path ---

    /// A directory with an executable `real/hitch`, standing in for the
    /// running binary.
    struct Binaries {
        dir: TestDir,
    }

    impl Binaries {
        fn new() -> Self {
            let dir = TestDir::new();
            fs::create_dir(dir.path("real")).unwrap();
            fs::write(dir.path("real/hitch"), "binary").unwrap();
            Self { dir }
        }

        fn current_exe(&self) -> PathBuf {
            self.dir.path("real/hitch")
        }

        fn find(&self, argv0: &str, path_var: Option<&str>, cwd: Option<&Path>) -> PathBuf {
            hitch_binary(
                OsStr::new(argv0),
                path_var.map(OsStr::new),
                cwd,
                Some(&self.current_exe()),
            )
            .unwrap()
        }
    }

    #[test]
    fn the_binary_is_where_it_was_found_on_path_not_where_a_symlink_leads() {
        // Package managers install a symlink such as /opt/homebrew/bin/hitch
        // to a versioned path, which an upgrade removes.
        let binaries = Binaries::new();
        fs::create_dir(binaries.dir.path("bin")).unwrap();
        symlink(binaries.current_exe(), binaries.dir.path("bin/hitch")).unwrap();
        let path_var = format!("/nonexistent:{}", binaries.dir.path("bin").display());

        assert_eq!(
            binaries.find("hitch", Some(&path_var), None),
            binaries.dir.path("bin/hitch")
        );
    }

    #[test]
    fn the_binary_is_the_path_it_was_run_by() {
        let binaries = Binaries::new();
        let link = binaries.dir.path("link");
        symlink(binaries.current_exe(), &link).unwrap();
        assert_eq!(binaries.find(link.to_str().unwrap(), None, None), link);
        // A relative path is taken from the working directory, without `.`.
        assert_eq!(
            binaries.find("./link", None, Some(binaries.dir.root())),
            link
        );
    }

    #[test]
    fn the_binary_is_the_running_one_if_the_path_leads_elsewhere() {
        let binaries = Binaries::new();
        fs::create_dir(binaries.dir.path("other")).unwrap();
        fs::write(binaries.dir.path("other/hitch"), "another binary").unwrap();
        let path_var = binaries.dir.path("other").display().to_string();

        // Found on PATH, but not the running binary.
        assert_eq!(
            binaries.find("hitch", Some(&path_var), None),
            binaries.current_exe()
        );
        // Run by a path that is now another file.
        let other = binaries.dir.path("other/hitch");
        assert_eq!(
            binaries.find(other.to_str().unwrap(), None, None),
            binaries.current_exe()
        );
        // A relative path with no working directory to resolve it.
        assert_eq!(
            binaries.find("real/hitch", None, None),
            binaries.current_exe()
        );
        // Not on PATH at all.
        assert_eq!(binaries.find("hitch", None, None), binaries.current_exe());
    }

    #[test]
    fn relative_paths_are_never_used() {
        // A relative path depends on where the harness runs. These lead to
        // the running binary from the test's own working directory.
        let binaries = Binaries::new();
        let link = binaries.dir.path("link");
        symlink(binaries.current_exe(), &link).unwrap();
        assert_eq!(
            binaries.find(&relative_from_anywhere(&link), None, None),
            binaries.current_exe()
        );
        let relative_dir = relative_from_anywhere(binaries.dir.root());
        assert_eq!(
            binaries.find("link", Some(&relative_dir), None),
            binaries.current_exe()
        );
    }

    #[test]
    fn without_the_running_binarys_path_there_is_no_binary() {
        assert!(hitch_binary(OsStr::new("hitch"), None, None, None).is_err());
    }

    // --- running commands ---

    /// A home directory with a config file, stand-ins for the hitch binary
    /// and the AWS CLI on `PATH`, and fakes for everything outside.
    struct Fixture {
        dir: TestDir,
        home: PathBuf,
        env: Vec<(OsString, OsString)>,
        aws: FakeAws,
        clock: FakeClock,
        /// What hitch set the AWS CLI up with, each time it made a runner.
        setups: RefCell<Vec<aws_cli::Setup>>,
        /// What hitch reads from stdin.
        stdin: String,
        /// Whether stdin and stderr are terminals.
        interactive: bool,
    }

    /// What a run did.
    struct Ran {
        outcome: Outcome,
        stdout: String,
        stderr: String,
    }

    impl Fixture {
        fn new(config: &str) -> Self {
            Self::with_home("home", config)
        }

        /// With the home directory at `home` in a fresh test directory.
        fn with_home(home: &str, config: &str) -> Self {
            let dir = TestDir::new();
            let home = dir.path(home);
            let config_dir = home.join(".config/hitch");
            fs::create_dir_all(&config_dir).unwrap();
            fs::write(config_dir.join("config.toml"), config).unwrap();
            fs::create_dir(dir.path("bin")).unwrap();
            fs::write(dir.path("bin/hitch"), "binary").unwrap();
            fs::write(dir.path("bin/aws"), "binary").unwrap();
            let path = format!("{}:/usr/bin:/bin", dir.path("bin").display());
            let env = vec![
                ("HOME".into(), home.clone().into()),
                ("PATH".into(), path.into()),
                ("AWS_PROFILE".into(), "project".into()),
            ];
            Self {
                dir,
                home,
                env,
                aws: FakeAws::default(),
                clock: FakeClock::default(),
                setups: RefCell::new(Vec::new()),
                stdin: String::new(),
                interactive: false,
            }
        }

        fn binary(&self) -> PathBuf {
            self.dir.path("bin/hitch")
        }

        /// The stand-in for the AWS CLI, the first `aws` on `PATH`.
        fn aws_cli(&self) -> PathBuf {
            self.dir.path("bin/aws")
        }

        /// Takes the AWS CLI off `PATH`.
        fn remove_aws_cli(&self) {
            fs::remove_file(self.aws_cli()).unwrap();
        }

        fn config_file(&self) -> PathBuf {
            self.home.join(".config/hitch/config.toml")
        }

        fn data_root(&self) -> PathBuf {
            self.home.join(".local/share/hitch")
        }

        fn store(&self) -> SecretStore {
            SecretStore::open(&self.data_root()).unwrap()
        }

        /// Signs the AWS CLI in to `work`: its token file under the home
        /// directory holds an access token that expires at `expires_at`,
        /// and what a renewal needs if `renewable`.
        fn log_in(&self, expires_at: Timestamp, renewable: bool) {
            self.write_token_file("https://example.awsapps.com/start", expires_at, renewable);
        }

        fn write_token_file(&self, start_url: &str, expires_at: Timestamp, renewable: bool) {
            let mut fields = vec![
                ("startUrl", start_url.to_owned()),
                ("region", "us-east-1".to_owned()),
                ("accessToken", "access-1".to_owned()),
                ("expiresAt", expires_at.to_string()),
            ];
            if renewable {
                fields.extend([
                    ("clientId", "fake-client-id".to_owned()),
                    ("clientSecret", "fake-client-secret".to_owned()),
                    ("registrationExpiresAt", at(90 * DAY).to_string()),
                    ("refreshToken", "fake-refresh-token".to_owned()),
                ]);
            }
            let fields: std::collections::BTreeMap<_, _> = fields.into_iter().collect();
            let file = self.token_file();
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, serde_json::to_string(&fields).unwrap()).unwrap();
        }

        /// The AWS CLI's token file for `work`.
        fn token_file(&self) -> PathBuf {
            crate::sso_cache::token_file(&self.home, &sso("work"))
        }

        fn save_cache(&self, name: &str, credentials: &RoleCredentials) {
            self.store()
                .write(
                    &layout::role_credentials(&context(name)),
                    credentials.to_json().unwrap().expose().as_bytes(),
                )
                .unwrap();
        }

        fn cache(&self, name: &str) -> Option<String> {
            let file = self
                .store()
                .read(&layout::role_credentials(&context(name)))
                .unwrap();
            file.map(|secret| String::from_utf8(secret.expose().to_vec()).unwrap())
        }

        fn run(&self, args: &[&str]) -> Ran {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let aws = |setup: aws_cli::Setup| -> &dyn Aws {
                self.setups.borrow_mut().push(setup);
                &self.aws
            };
            let mut stdin = std::io::Cursor::new(self.stdin.as_bytes().to_vec());
            let outcome = run(
                Process {
                    args: command_line(args),
                    env: self.env.clone(),
                    current_exe: Some(self.binary()),
                    current_dir: Some(self.dir.root().to_path_buf()),
                },
                System {
                    aws: &aws,
                    clock: &self.clock,
                    stdout: &mut stdout,
                    stderr: &mut stderr,
                    stdin: &mut stdin,
                    interactive: self.interactive,
                },
            );
            Ran {
                outcome,
                stdout: String::from_utf8(stdout).unwrap(),
                stderr: String::from_utf8(stderr).unwrap(),
            }
        }

        /// Whether the AWS CLI signed in.
        fn signed_in(&self) -> bool {
            let signed_in = |call: &Call| matches!(call, Call::SsoLogin { .. });
            self.aws.calls().iter().any(signed_in)
        }
    }

    impl Ran {
        /// The exit status, if hitch exits rather than starting the harness.
        fn exit(&self) -> Option<u8> {
            match self.outcome {
                Outcome::Exit(code) => Some(code),
                Outcome::Exec(_) => None,
            }
        }

        /// The harness command. Its `Debug` output would show every
        /// variable's value, so failures here never print it.
        fn command(&self) -> Command {
            match &self.outcome {
                Outcome::Exec(plan) => plan.command(),
                Outcome::Exit(code) => panic!("exited with {code}: {}", self.stderr),
            }
        }
    }

    /// The value `command` sets for `name`.
    fn env_of(command: &Command, name: &str) -> Option<String> {
        command
            .get_envs()
            .find(|(key, _)| *key == name)
            .and_then(|(_, value)| value)
            .map(|value| value.to_str().unwrap().to_owned())
    }

    #[test]
    fn a_dev_launch_starts_the_harness_without_aws_calls() {
        let fixture = Fixture::new(CONFIG);
        let ran = fixture.run(&["dev", "claude", "--resume"]);

        let command = ran.command();
        assert_eq!(command.get_program(), "claude");
        assert_eq!(command.get_args().collect::<Vec<_>>(), ["--resume"]);
        let claude_dir = layout::claude_config_dir(&context("dev")).under(&fixture.data_root());
        assert_eq!(
            env_of(&command, "CLAUDE_CONFIG_DIR").as_deref(),
            claude_dir.to_str()
        );
        assert_eq!(env_of(&command, "AWS_PROFILE").unwrap(), "project");
        assert_eq!(mode(&claude_dir), 0o700);
        assert_eq!(fixture.aws.calls(), []);
        assert_eq!(ran.stderr, "");
    }

    #[test]
    fn a_dev_launch_needs_no_aws_cli_or_home_directory() {
        let fixture = Fixture::new(CONFIG);
        fixture.remove_aws_cli();
        assert_eq!(fixture.run(&["dev", "claude"]).exit(), None);

        let mut fixture = Fixture::new(CONFIG);
        without_home(&mut fixture);
        assert_eq!(fixture.run(&["dev", "claude"]).exit(), None);
    }

    /// Takes `HOME` out of the environment. hitch's own directories are
    /// then found by the XDG variables.
    fn without_home(fixture: &mut Fixture) {
        let home = fixture.home.clone();
        fixture.env.retain(|(name, _)| name != "HOME");
        fixture.env.extend([
            ("XDG_CONFIG_HOME".into(), home.join(".config").into()),
            ("XDG_DATA_HOME".into(), home.join(".local/share").into()),
        ]);
    }

    #[test]
    fn a_bedrock_launch_confirms_the_identity_and_writes_the_aws_files() {
        let fixture = Fixture::new(CONFIG);
        script_apollo_launch(&fixture.aws);

        let ran = fixture.run(&["apollo", "claude"]);
        let command = ran.command();
        assert_eq!(env_of(&command, "CLAUDE_CODE_USE_BEDROCK").unwrap(), "1");
        assert_eq!(env_of(&command, "AWS_PROFILE"), None);
        assert_eq!(
            fixture.cache("apollo").unwrap(),
            credentials("fetched", at(HOUR)).to_json().unwrap().expose()
        );
        let aws_config =
            fs::read_to_string(layout::aws_config(&context("apollo")).under(&fixture.data_root()))
                .unwrap();
        assert!(
            aws_config.contains(&format!(
                "credential_process = \"{}\" creds apollo --config-file \"{}\" --data-dir \"{}\" \
                 --aws-cli \"{}\" --home \"{}\"\n",
                fixture.binary().display(),
                fixture.config_file().display(),
                fixture.data_root().display(),
                fixture.aws_cli().display(),
                fixture.home.display()
            )),
            "{aws_config}"
        );
        assert_eq!(
            ran.stderr,
            format!("hitch: context \"apollo\" is running as {APOLLO_ROLE:?}\n")
        );
        assert!(!fixture.signed_in());
    }

    #[test]
    fn a_bedrock_launch_runs_the_aws_cli_it_found_on_path_with_the_home_directory() {
        let fixture = Fixture::new(CONFIG);
        script_apollo_launch(&fixture.aws);
        fixture.run(&["apollo", "claude"]).command();

        let setups = fixture.setups.borrow();
        let [setup] = setups.as_slice() else {
            panic!("expected one setup, not {}", setups.len());
        };
        assert_eq!(setup.binary, fixture.aws_cli());
        assert_eq!(setup.home, fixture.home);
        assert_eq!(setup.data_root, fixture.data_root());
        assert_eq!(setup.env, fixture.env);
        // A person is waiting, so each run of the CLI has its own limit.
        assert_eq!(setup.limit, Limit::Each(INTERACTIVE_CLI_LIMIT));
        // It is checked before it is used.
        assert_eq!(fixture.aws.calls()[0], Call::CheckVersion);
    }

    #[test]
    fn a_bedrock_launch_signs_in_first_if_needed() {
        let fixture = Fixture::new(CONFIG);
        fixture.aws.on_export_credentials(Err(AwsError::NeedsLogin));
        fixture.aws.on_sso_login(Ok(None));
        script_apollo_launch(&fixture.aws);

        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), None, "{}", ran.stderr);
        assert!(fixture.signed_in());
        assert_eq!(
            ran.stderr,
            format!(
                "hitch: signing in to SSO session \"work\" with the AWS CLI\n\
                 hitch: context \"apollo\" is running as {APOLLO_ROLE:?}\n"
            )
        );
    }

    #[test]
    fn a_bedrock_launch_with_the_wrong_identity_writes_nothing_and_starts_nothing() {
        let fixture = Fixture::new(CONFIG);
        fixture
            .aws
            .on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        fixture.aws.on_get_caller_identity(Ok(identity(
            "111122223333",
            "arn:aws:sts::111122223333:assumed-role/Other/jane",
        )));

        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(
            ran.stderr.starts_with("hitch: context \"apollo\": "),
            "{}",
            ran.stderr
        );
        assert_eq!(fixture.cache("apollo"), None);
        let apollo = context("apollo");
        for path in [
            layout::aws_config(&apollo),
            layout::claude_config_dir(&apollo),
        ] {
            assert!(!path.under(&fixture.data_root()).exists(), "{path:?}");
        }
    }

    #[test]
    fn a_bedrock_launch_checks_paths_before_signing_in() {
        // R2: `$` isn't allowed in the generated AWS config, so the launch
        // fails before it runs the AWS CLI at all.
        let fixture = Fixture::with_home("ho$me", CONFIG);
        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(
            ran.stderr.contains("generated AWS config"),
            "{}",
            ran.stderr
        );
        assert_eq!(fixture.aws.calls(), []);
    }

    /// Settings that point Claude Code at another AWS profile.
    const OVERRIDING_SETTINGS: &str = r#"{"env": {"AWS_PROFILE": "project"}}"#;

    impl Fixture {
        /// Writes `contents` to `relative` in the baseline beside the config
        /// file.
        fn write_baseline(&self, relative: &str, contents: &str) {
            let path = self.home.join(".config/hitch/claude").join(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        /// The context's Claude Code config directory.
        fn claude_dir(&self, name: &str) -> PathBuf {
            layout::claude_config_dir(&context(name)).under(&self.data_root())
        }
    }

    #[test]
    fn a_new_context_starts_as_a_copy_of_the_baseline() {
        let fixture = Fixture::new(CONFIG);
        fixture.write_baseline("settings.json", r#"{"theme": "dark"}"#);
        fixture.write_baseline("CLAUDE.md", "notes");
        fixture.run(&["dev", "claude"]).command();

        let claude = fixture.claude_dir("dev");
        assert_eq!(
            fs::read_to_string(claude.join("CLAUDE.md")).unwrap(),
            "notes"
        );
        assert_eq!(
            fs::read_to_string(claude.join("settings.json")).unwrap(),
            r#"{"theme": "dark"}"#
        );
    }

    #[test]
    fn a_launch_whose_settings_override_hitch_is_refused_before_signing_in() {
        let fixture = Fixture::new(CONFIG);
        let settings = fixture
            .store()
            .ensure_dir(&layout::claude_config_dir(&context("apollo")))
            .unwrap()
            .join("settings.json");
        fs::write(&settings, OVERRIDING_SETTINGS).unwrap();
        chmod(&settings, 0o644);

        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(
            ran.stderr,
            format!(
                "hitch: refusing to start the harness: {settings:?} overrides what hitch sets up \
                 (env.AWS_PROFILE); remove them from the file\n"
            )
        );
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn a_baseline_whose_settings_override_hitch_is_refused_before_signing_in() {
        let fixture = Fixture::new(CONFIG);
        fixture.write_baseline("settings.json", OVERRIDING_SETTINGS);

        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(ran.stderr.contains("env.AWS_PROFILE"), "{}", ran.stderr);
        assert_eq!(fixture.aws.calls(), []);
        assert!(!fixture.claude_dir("apollo").exists());
    }

    const NO_AWS_CLI: &str = "hitch: there is no \"aws\" on PATH; contexts with an AWS identity \
                              need AWS CLI 2.13.0 or later\n";

    #[test]
    fn a_bedrock_launch_needs_the_aws_cli() {
        let fixture = Fixture::new(CONFIG);
        fixture.remove_aws_cli();
        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stderr, NO_AWS_CLI);
        assert!(!fixture.claude_dir("apollo").exists());
    }

    #[test]
    fn a_bedrock_launch_needs_a_home_directory_for_the_clis_sign_in() {
        // Unset, or relative: the CLI runs from another directory.
        for home in [None, Some("relative/home")] {
            let mut fixture = Fixture::new(CONFIG);
            without_home(&mut fixture);
            fixture
                .env
                .extend(home.map(|home| ("HOME".into(), home.into())));
            let ran = fixture.run(&["apollo", "claude"]);
            assert_eq!(ran.exit(), Some(1), "{home:?}");
            assert_eq!(
                ran.stderr,
                "hitch: HOME must be set to an absolute path: the AWS CLI keeps its sign-in \
                 under it\n",
                "{home:?}"
            );
            assert_eq!(fixture.aws.calls(), [], "{home:?}");
        }
    }

    #[test]
    fn a_bedrock_launch_checks_the_aws_cli_before_using_it() {
        let fixture = Fixture::new(CONFIG);
        fixture
            .aws
            .fail_version_check(failed("the AWS CLI is too old"));
        let ran = fixture.run(&["apollo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stderr, "hitch: the AWS CLI is too old\n");
        assert_eq!(fixture.aws.calls(), [Call::CheckVersion]);
        assert!(!fixture.claude_dir("apollo").exists());
    }

    /// `CLAUDECODE` as Claude Code sets it for the shells it starts.
    fn inside_claude_code(fixture: &mut Fixture) {
        fixture.env.push(("CLAUDECODE".into(), "1".into()));
    }

    #[test]
    fn a_launch_from_inside_claude_code_is_refused() {
        for name in ["dev", "apollo"] {
            let mut fixture = Fixture::new(CONFIG);
            // Without the check, both launches would succeed.
            script_apollo_launch(&fixture.aws);
            inside_claude_code(&mut fixture);

            let ran = fixture.run(&[name, "claude"]);
            assert_eq!(ran.exit(), Some(1), "{name}");
            assert_eq!(
                ran.stderr,
                "hitch: refusing to start a harness from inside a Claude Code session \
                 (CLAUDECODE is set); start hitch from a plain terminal\n",
                "{name}"
            );
            assert_eq!(fixture.aws.calls(), [], "{name}");
            let contexts = fixture.data_root().join("contexts");
            assert!(!contexts.exists(), "{name}");
        }
    }

    #[test]
    fn commands_other_than_a_launch_work_inside_claude_code() {
        // Claude Code runs `hitch creds` itself, and a person may run the
        // others from a shell inside it.
        let mut fixture = Fixture::new(CONFIG);
        fixture.save_cache("apollo", &credentials("cached", at(HOUR)));
        inside_claude_code(&mut fixture);
        assert_eq!(run_creds(&fixture, "apollo").exit(), Some(0));
        for args in [&["status"][..], &["logout"], &["help"], &["version"]] {
            let ran = fixture.run(args);
            assert_eq!(ran.exit(), Some(0), "{args:?}: {}", ran.stderr);
        }
    }

    // --- setting up a context ---

    fn config_text(fixture: &Fixture) -> Option<String> {
        fs::read_to_string(fixture.config_file()).ok()
    }

    /// Scripts AWS's side of setting up `insight` with `apollo`'s account and
    /// permission set: the only ones listed, then the check.
    fn script_insight_setup(aws: &FakeAws) {
        aws.on_list_accounts(Ok(vec![Account {
            id: AccountId::parse("111122223333").unwrap(),
            name: "Apollo".into(),
        }]));
        aws.on_list_account_roles(Ok(vec![PermissionSetName::parse("ApolloAgent").unwrap()]));
        script_apollo_launch(aws);
    }

    const INSIGHT: &str = "\n[contexts.insight.aws]\nsso = \"work\"\n\
                           account_id = \"111122223333\"\nrole_name = \"ApolloAgent\"\n\
                           region = \"us-west-2\"\n";

    #[test]
    fn launching_an_unknown_context_from_a_script_says_how_to_set_it_up() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.stdin = "y\n2\n".into();
        let ran = fixture.run(&["galileo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(
            ran.stderr,
            "hitch: there is no context \"galileo\" in the config file; \
             set it up with: hitch context add galileo\n"
        );
        assert_eq!(config_text(&fixture).unwrap(), CONFIG);
    }

    #[test]
    fn launching_an_unknown_context_from_a_terminal_sets_it_up_then_starts_it() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.interactive = true;
        fixture.stdin = "y\n2\n".into();
        let ran = fixture.run(&["scratch", "claude", "--resume"]);

        let command = ran.command();
        assert_eq!(command.get_args().collect::<Vec<_>>(), ["--resume"]);
        let claude_dir = layout::claude_config_dir(&context("scratch")).under(&fixture.data_root());
        assert_eq!(
            env_of(&command, "CLAUDE_CONFIG_DIR").as_deref(),
            claude_dir.to_str()
        );
        assert_eq!(
            config_text(&fixture).unwrap(),
            format!("{CONFIG}\n[contexts.scratch]\n")
        );
        assert!(
            ran.stderr.contains("Set up \"scratch\" now? [y/N]"),
            "{}",
            ran.stderr
        );
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn a_bedrock_context_set_up_from_a_launch_starts_with_its_role() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.log_in(at(HOUR), false);
        fixture.interactive = true;
        // Yes, Bedrock, SSO session work, no extra role, the default region.
        fixture.stdin = "y\n1\n1\n\n\n".into();
        script_insight_setup(&fixture.aws);
        script_apollo_launch(&fixture.aws);
        let ran = fixture.run(&["insight", "claude"]);

        let command = ran.command();
        assert_eq!(env_of(&command, "AWS_REGION").as_deref(), Some("us-west-2"));
        assert_eq!(config_text(&fixture).unwrap(), format!("{CONFIG}{INSIGHT}"));
        assert!(
            ran.stderr.contains("context \"insight\" is running as"),
            "{}",
            ran.stderr
        );
        // Setup and the launch share one runner.
        assert_eq!(fixture.setups.borrow().len(), 1);
    }

    #[test]
    fn declining_setup_starts_nothing() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.interactive = true;
        fixture.stdin = "\n2\n".into();
        let ran = fixture.run(&["apolo", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(
            ran.stderr.contains("its contexts are: apollo, dev"),
            "{}",
            ran.stderr
        );
        assert!(
            ran.stderr
                .ends_with("hitch: context \"apolo\" was not set up\n"),
            "{}",
            ran.stderr
        );
        assert_eq!(config_text(&fixture).unwrap(), CONFIG);
    }

    #[test]
    fn launching_without_a_config_file_from_a_terminal_sets_up_the_first_context() {
        let mut fixture = Fixture::new(CONFIG);
        fs::remove_file(fixture.config_file()).unwrap();
        fixture.interactive = true;
        fixture.stdin = "y\n2\n".into();
        let ran = fixture.run(&["scratch", "claude"]);
        assert_eq!(ran.exit(), None, "{}", ran.stderr);
        assert_eq!(config_text(&fixture).unwrap(), "[contexts.scratch]\n");
    }

    #[test]
    fn launching_without_a_config_file_from_a_script_says_how_to_set_one_up() {
        let fixture = Fixture::new(CONFIG);
        fs::remove_file(fixture.config_file()).unwrap();
        let ran = fixture.run(&["scratch", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(
            ran.stderr,
            format!(
                "hitch: there is no config file at {:?}; \
                 set up a context with: hitch context add scratch\n",
                fixture.config_file()
            )
        );
        assert_eq!(config_text(&fixture), None);
    }

    #[test]
    fn launching_from_inside_claude_code_never_offers_setup() {
        let mut fixture = Fixture::new(CONFIG);
        inside_claude_code(&mut fixture);
        fixture.interactive = true;
        fixture.stdin = "y\n2\n".into();
        let ran = fixture.run(&["scratch", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(ran.stderr.contains("CLAUDECODE"), "{}", ran.stderr);
        assert_eq!(config_text(&fixture).unwrap(), CONFIG);
    }

    #[test]
    fn context_add_sets_up_a_context_without_starting_it() {
        let mut fixture = Fixture::new(CONFIG);
        // Answers may come from a pipe.
        fixture.stdin = "2\n".into();
        let ran = fixture.run(&["context", "add", "scratch"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            config_text(&fixture).unwrap(),
            format!("{CONFIG}\n[contexts.scratch]\n")
        );
        assert!(
            ran.stderr.contains("added context \"scratch\""),
            "{}",
            ran.stderr
        );
        assert_eq!(ran.stdout, "");
    }

    #[test]
    fn context_add_shows_the_identity_it_checked() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.log_in(at(HOUR), false);
        fixture.stdin = "1\n1\n\n\n".into();
        script_insight_setup(&fixture.aws);
        let ran = fixture.run(&["context", "add", "insight"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert!(
            ran.stderr.ends_with(&format!(
                "hitch: context \"insight\" runs as {APOLLO_ROLE:?}\n"
            )),
            "{}",
            ran.stderr
        );
        assert_eq!(config_text(&fixture).unwrap(), format!("{CONFIG}{INSIGHT}"));
    }

    #[test]
    fn context_add_refuses_a_context_that_exists() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.stdin = "2\n".into();
        let ran = fixture.run(&["context", "add", "apollo"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(
            ran.stderr.contains("already a context \"apollo\""),
            "{}",
            ran.stderr
        );
        assert_eq!(config_text(&fixture).unwrap(), CONFIG);
    }

    // --- deleting a context ---

    /// `CONFIG` without `apollo`.
    const CONFIG_WITHOUT_APOLLO: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.dev]
"#;

    impl Fixture {
        /// The context's directory under the data root.
        fn context_dir(&self, name: &str) -> PathBuf {
            layout::context_dir(&context(name)).under(&self.data_root())
        }

        /// Gives the context a directory as a launch and a session leave
        /// it: cached credentials, and a Claude Code config directory.
        fn use_context(&self, name: &str) {
            self.save_cache(name, &credentials(name, at(HOUR)));
            let claude = self
                .store()
                .ensure_dir(&layout::claude_config_dir(&context(name)))
                .unwrap();
            fs::write(claude.join("CLAUDE.md"), "project notes").unwrap();
        }
    }

    #[test]
    fn context_delete_removes_the_context_and_its_directory() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.log_in(at(HOUR), false);
        fixture.use_context("apollo");
        fixture.use_context("dev");
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "apollo"]);

        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(config_text(&fixture).unwrap(), CONFIG_WITHOUT_APOLLO);
        assert!(!fixture.context_dir("apollo").exists());
        assert!(fixture.claude_dir("dev").join("CLAUDE.md").exists());
        assert!(fixture.cache("dev").is_some());
        assert!(fixture.token_file().exists());
        assert_eq!(fixture.aws.calls(), []);
        let config = fixture.config_file();
        let dir = fixture.context_dir("apollo");
        assert_eq!(
            ran.stderr,
            format!(
                "hitch: deleting context \"apollo\" removes:\n  \
                 its tables in {config:?}\n  \
                 {dir:?}, with its Claude Code sessions, memories and settings\n\
                 hitch: stop its sessions first, background ones included \
                 (hitch apollo claude agents); this can't be undone\n\
                 Delete context \"apollo\"? [y/N] \
                 hitch: removed context \"apollo\" from {config:?}\n\
                 hitch: deleted {dir:?}\n"
            )
        );
        assert_eq!(ran.stdout, "");
    }

    #[test]
    fn context_delete_deletes_nothing_without_a_yes() {
        for answer in ["", "\n", "n\n", "yes please\n"] {
            let mut fixture = Fixture::new(CONFIG);
            fixture.use_context("apollo");
            fixture.stdin = answer.into();

            let ran = fixture.run(&["context", "delete", "apollo"]);

            assert_eq!(ran.exit(), Some(1), "{answer:?}");
            assert!(
                ran.stderr
                    .ends_with("hitch: context \"apollo\" was not deleted\n"),
                "{answer:?}: {}",
                ran.stderr
            );
            assert_eq!(config_text(&fixture).unwrap(), CONFIG);
            assert!(fixture.claude_dir("apollo").join("CLAUDE.md").exists());
            assert!(fixture.cache("apollo").is_some());
        }
    }

    #[test]
    fn context_delete_deletes_the_directory_of_a_context_removed_by_hand() {
        let mut fixture = Fixture::new(CONFIG_WITHOUT_APOLLO);
        fixture.use_context("apollo");
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "apollo"]);

        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert!(!ran.stderr.contains("its tables"), "{}", ran.stderr);
        // `hitch apollo claude agents` would offer to set apollo up.
        assert!(!ran.stderr.contains("claude agents"), "{}", ran.stderr);
        assert_eq!(config_text(&fixture).unwrap(), CONFIG_WITHOUT_APOLLO);
        assert!(!fixture.context_dir("apollo").exists());
    }

    #[test]
    fn a_context_delete_that_fails_part_way_names_what_is_left() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.use_context("apollo");
        let stuck = fixture.claude_dir("apollo");
        chmod(&stuck, 0o500);
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "apollo"]);

        let contexts = fixture.data_root().join("contexts");
        let left: Vec<PathBuf> = fs::read_dir(&contexts)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        for dir in &left {
            chmod(&dir.join("claude"), 0o700);
        }
        assert_eq!(ran.exit(), Some(1));
        let [hidden] = left.as_slice() else {
            panic!("expected one directory left, found {left:?}")
        };
        assert!(
            ran.stderr.contains(&format!("{hidden:?}"))
                && ran.stderr.ends_with("delete it by hand\n"),
            "{}",
            ran.stderr
        );
        assert!(!fixture.context_dir("apollo").exists());
        assert_eq!(config_text(&fixture).unwrap(), CONFIG_WITHOUT_APOLLO);
    }

    #[test]
    fn context_delete_of_a_context_without_a_directory_only_edits_the_config() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "dev"]);

        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert!(!ran.stderr.contains("memories"), "{}", ran.stderr);
        assert!(!ran.stderr.contains("deleted"), "{}", ran.stderr);
        assert!(!config_text(&fixture).unwrap().contains("dev"));
        assert!(!fixture.context_dir("dev").exists());
    }

    #[test]
    fn context_delete_of_an_unknown_context_asks_nothing() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "galileo"]);

        assert_eq!(ran.exit(), Some(1));
        assert_eq!(
            ran.stderr,
            format!(
                "hitch: there is no context \"galileo\" in {:?}, and no directory {:?}\n",
                fixture.config_file(),
                fixture.context_dir("galileo")
            )
        );
        assert_eq!(config_text(&fixture).unwrap(), CONFIG);
    }

    #[test]
    fn context_delete_needs_no_aws_cli() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.remove_aws_cli();
        fixture.use_context("apollo");
        fixture.stdin = "y\n".into();

        let ran = fixture.run(&["context", "delete", "apollo"]);

        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert!(!fixture.context_dir("apollo").exists());
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn config_errors_name_the_config_file() {
        let fixture = Fixture::new("[contexts.dev]\nharness = 1\n");
        let ran = fixture.run(&["dev", "claude"]);
        assert_eq!(ran.exit(), Some(1));
        let path = format!("{:?}", fixture.config_file());
        assert!(ran.stderr.contains(&path), "{}", ran.stderr);
        assert!(ran.stderr.contains("line 2"), "{}", ran.stderr);

        fs::remove_file(fixture.config_file()).unwrap();
        let ran = fixture.run(&["status"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(ran.stderr.contains(&path), "{}", ran.stderr);
    }

    #[test]
    fn usage_errors_exit_with_status_2_and_point_to_help() {
        let fixture = Fixture::new(CONFIG);
        let ran = fixture.run(&["dev"]);
        assert_eq!(ran.exit(), Some(2));
        assert!(ran.stderr.starts_with("hitch: "), "{}", ran.stderr);
        assert!(
            ran.stderr.ends_with("Run \"hitch help\" for usage.\n"),
            "{}",
            ran.stderr
        );
        assert_eq!(ran.stdout, "");
    }

    #[test]
    fn help_and_version_print_to_stdout() {
        let fixture = Fixture::new(CONFIG);
        let ran = fixture.run(&["help"]);
        assert_eq!(ran.exit(), Some(0));
        assert!(ran.stdout.starts_with("Usage:\n"), "{}", ran.stdout);
        // `hitch creds` is internal.
        assert!(!ran.stdout.contains("creds"), "{}", ran.stdout);

        let ran = fixture.run(&["version"]);
        assert_eq!(ran.exit(), Some(0));
        assert_eq!(ran.stdout, format!("hitch {}\n", env!("CARGO_PKG_VERSION")));
    }

    // --- hitch creds ---

    /// Runs `hitch creds` for `name` with the fixture's locations, as the
    /// generated AWS config gives them.
    fn run_creds(fixture: &Fixture, name: &str) -> Ran {
        let config_file = fixture.config_file();
        let data_root = fixture.data_root();
        let aws_cli = fixture.aws_cli();
        fixture.run(&[
            CREDS_COMMAND,
            name,
            CONFIG_FILE_FLAG,
            config_file.to_str().unwrap(),
            DATA_DIR_FLAG,
            data_root.to_str().unwrap(),
            AWS_CLI_FLAG,
            aws_cli.to_str().unwrap(),
            HOME_FLAG,
            fixture.home.to_str().unwrap(),
        ])
    }

    #[test]
    fn creds_prints_the_credentials_as_json() {
        let fixture = Fixture::new(CONFIG);
        let fetched = credentials("fetched", at(HOUR));
        fixture.aws.on_export_credentials(Ok(fetched.clone()));

        let ran = run_creds(&fixture, "apollo");
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stdout,
            format!("{}\n", fetched.to_json().unwrap().expose())
        );
        assert_eq!(ran.stderr, "");
        // The AWS CLI was checked at launch. Checking it again would add
        // its start-up time to every lookup.
        assert_matches!(
            fixture.aws.calls().as_slice(),
            [Call::ExportCredentials { .. }]
        );
    }

    #[test]
    fn creds_takes_its_locations_from_the_command_line_never_the_environment() {
        // The harness, and so a repo's settings, control the environment.
        let mut fixture = Fixture::new(CONFIG);
        fixture
            .aws
            .on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        fixture.env = vec![
            ("HOME".into(), "/nonexistent".into()),
            ("PATH".into(), "/nonexistent/bin".into()),
            ("XDG_CONFIG_HOME".into(), "/nonexistent/config".into()),
            ("XDG_DATA_HOME".into(), "/nonexistent/data".into()),
        ];
        let ran = run_creds(&fixture, "apollo");
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);

        let setups = fixture.setups.borrow();
        assert_eq!(setups[0].binary, fixture.aws_cli());
        assert_eq!(setups[0].home, fixture.home);
        assert_eq!(setups[0].data_root, fixture.data_root());
    }

    #[test]
    fn creds_looks_for_the_clis_sign_in_under_the_home_it_was_given() {
        // The sign-in there is to somewhere else, so the CLI is never run
        // with it. The environment's home directory says nothing.
        let mut fixture = Fixture::new(CONFIG);
        fixture.write_token_file("https://other.awsapps.com/start", at(HOUR), true);
        fixture.env = vec![("HOME".into(), "/nonexistent".into())];
        let ran = run_creds(&fixture, "apollo");
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stdout, "");
        assert!(ran.stderr.contains("another start URL"), "{}", ran.stderr);
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn creds_stops_the_aws_cli_before_claude_code_gives_up() {
        // Claude Code waits 60 seconds for a lookup (ADR-011). Whatever
        // the lookup waited for first, the CLI is stopped 50 seconds after
        // `hitch creds` started, which leaves 10 to start and to finish.
        let fixture = Fixture::new(CONFIG);
        fixture
            .aws
            .on_export_credentials(Ok(credentials("fetched", at(HOUR))));
        let before = Instant::now();
        run_creds(&fixture, "apollo");
        let after = Instant::now();

        let Limit::Until(deadline) = fixture.setups.borrow()[0].limit else {
            panic!("each run of the CLI would get a time limit of its own");
        };
        let fifty_seconds = Duration::from_secs(50);
        assert!(deadline >= before + fifty_seconds);
        assert!(deadline <= after + fifty_seconds);
        assert!(CREDS_LOCK_WAIT < fifty_seconds);
    }

    #[test]
    fn creds_failures_go_to_stderr_with_nothing_on_stdout() {
        let fixture = Fixture::new(CONFIG);
        fixture.aws.on_export_credentials(Err(AwsError::NeedsLogin));
        let ran = run_creds(&fixture, "apollo");
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stdout, "");
        assert_eq!(
            ran.stderr,
            "hitch: SSO session \"work\" has no usable sign-in; run: hitch login work\n"
        );
        // It never signs in: nobody is there.
        assert!(!fixture.signed_in());
    }

    #[test]
    fn creds_needs_absolute_locations() {
        let fixture = Fixture::new(CONFIG);
        for relative in (1..CREDS_OPTIONS.len()).step_by(2) {
            let mut options = CREDS_OPTIONS;
            options[relative] = "relative/path";
            let ran = fixture.run(&[&["creds", "apollo"][..], &options].concat());
            assert_eq!(ran.exit(), Some(1), "{options:?}");
            assert!(ran.stderr.contains("absolute"), "{}", ran.stderr);
            assert!(ran.stderr.contains("relative/path"), "{}", ran.stderr);
        }
        assert_eq!(fixture.aws.calls(), []);
    }

    // --- login and logout ---

    const TWO_SESSIONS: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[sso.other]
start_url = "https://other.awsapps.com/start"
region = "eu-west-1"
"#;

    #[test]
    fn login_signs_in_to_the_only_sso_session_with_the_aws_cli() {
        let fixture = Fixture::new(CONFIG);
        fixture.aws.on_sso_login(Ok(None));

        let ran = fixture.run(&["login"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stderr,
            "hitch: signing in to SSO session \"work\" with the AWS CLI\n\
             hitch: signed in to SSO session \"work\"\n"
        );
        assert_matches!(
            fixture.aws.calls().as_slice(),
            [Call::CheckVersion, Call::SsoLogin { sso, .. }] if sso == "work"
        );
        assert_eq!(ran.stdout, "");
    }

    #[test]
    fn login_needs_a_name_when_there_are_several_sso_sessions() {
        let fixture = Fixture::new(TWO_SESSIONS);
        let ran = fixture.run(&["login"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(ran.stderr.contains("other, work"), "{}", ran.stderr);
        assert_eq!(fixture.aws.calls(), []);

        fixture.aws.on_sso_login(Ok(None));
        let ran = fixture.run(&["login", "other"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
    }

    #[test]
    fn login_needs_an_sso_session() {
        let fixture = Fixture::new("[contexts.dev]\n");
        let ran = fixture.run(&["login"]);
        assert_eq!(ran.exit(), Some(1));
        assert!(ran.stderr.contains("[sso."), "{}", ran.stderr);
    }

    #[test]
    fn login_needs_the_aws_cli_and_checks_it_before_signing_in() {
        let fixture = Fixture::new(CONFIG);
        fixture.remove_aws_cli();
        let ran = fixture.run(&["login"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stderr, NO_AWS_CLI);

        let fixture = Fixture::new(CONFIG);
        fixture
            .aws
            .fail_version_check(failed("the AWS CLI is too old"));
        fixture.aws.on_sso_login(Ok(None));
        let ran = fixture.run(&["login"]);
        assert_eq!(ran.exit(), Some(1));
        assert_eq!(ran.stderr, "hitch: the AWS CLI is too old\n");
        assert!(!fixture.signed_in());
    }

    #[test]
    fn logout_deletes_cached_credentials_and_leaves_the_clis_sign_in() {
        let fixture = Fixture::new(CONFIG);
        // It needs no AWS CLI: it only deletes hitch's own files.
        fixture.remove_aws_cli();
        fixture.log_in(at(HOUR), true);
        fixture.save_cache("apollo", &credentials("cached", at(HOUR)));

        let ran = fixture.run(&["logout"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stderr,
            "hitch: deleted the cached credentials of the contexts that use SSO session \
             \"work\"\n\
             hitch: the AWS CLI is still signed in to it; \"aws sso logout\" ends every \
             sign-in it holds\n"
        );
        assert_eq!(fixture.cache("apollo"), None);
        // The sign-in is shared with everything else that uses the CLI's.
        assert!(fixture.token_file().exists());
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn logout_says_nothing_of_a_sign_in_the_cli_doesnt_have() {
        let fixture = Fixture::new(CONFIG);
        let ran = fixture.run(&["logout"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stderr,
            "hitch: deleted the cached credentials of the contexts that use SSO session \
             \"work\"\n"
        );
    }

    // --- status ---

    const STATUS_CONFIG: &str = r#"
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
chain_role_arn = "arn:aws:iam::111122223333:role/galileo-agent"
region = "us-east-1"

[contexts.hubble.aws]
sso = "other"
account_id = "777788889999"
role_name = "Agent"
region = "eu-west-1"

[contexts.dev]
"#;

    #[test]
    fn status_shows_each_sso_session_and_context() {
        let fixture = Fixture::new(STATUS_CONFIG);
        // It reads files only: it needs no AWS CLI.
        fixture.remove_aws_cli();
        fixture.log_in(at(HOUR), false);
        fixture.save_cache("apollo", &credentials("cached", at(50 * MINUTE)));
        fixture.save_cache("hubble", &credentials("old", at(-MINUTE)));

        let ran = fixture.run(&["status"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stdout,
            "SSO session other: not signed in; run: hitch login other\n\
             SSO session work: signed in; access token valid until 2026-12-11T19:00:00Z\n\
             context apollo: permission set ApolloAgent in account 111122223333, \
             region us-west-2, SSO session work; credentials cached until 2026-12-11T18:50:00Z\n\
             context dev: no AWS identity; the harness uses its own login\n\
             context galileo: role arn:aws:iam::111122223333:role/galileo-agent \
             from permission set Developer in account 111122223333, \
             region us-east-1, SSO session work; no cached credentials\n\
             context hubble: permission set Agent in account 777788889999, \
             region eu-west-1, SSO session other; cached credentials expired at 2026-12-11T17:59:00Z\n"
        );
        assert_eq!(fixture.aws.calls(), []);
    }

    #[test]
    fn status_shows_renewable_and_expired_sso_sessions() {
        let fixture = Fixture::new(CONFIG);
        fixture.log_in(at(-HOUR), true);
        let ran = fixture.run(&["status"]);
        assert!(
            ran.stdout.starts_with(
                "SSO session work: signed in; the AWS CLI will renew the access token when it is next needed\n"
            ),
            "{}",
            ran.stdout
        );

        fixture.log_in(at(-HOUR), false);
        let ran = fixture.run(&["status"]);
        assert!(
            ran.stdout
                .starts_with("SSO session work: sign-in expired; run: hitch login work\n"),
            "{}",
            ran.stdout
        );
    }

    #[test]
    fn status_shows_a_sign_in_to_somewhere_else_under_the_sessions_name() {
        let fixture = Fixture::new(CONFIG);
        fixture.write_token_file("https://other.awsapps.com/start", at(HOUR), true);
        let ran = fixture.run(&["status"]);
        assert!(
            ran.stdout.starts_with(
                "SSO session work: the AWS CLI's sign-in under this name is to another start URL or region\n"
            ),
            "{}",
            ran.stdout
        );
    }

    #[test]
    fn status_without_a_home_directory_finds_no_sign_in() {
        let mut fixture = Fixture::new(CONFIG);
        fixture.log_in(at(HOUR), false);
        without_home(&mut fixture);
        let ran = fixture.run(&["status"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert!(
            ran.stdout
                .starts_with("SSO session work: not signed in; run: hitch login work\n"),
            "{}",
            ran.stdout
        );
    }

    #[test]
    fn status_for_one_context_shows_only_it_and_its_sso_session() {
        let fixture = Fixture::new(STATUS_CONFIG);
        let ran = fixture.run(&["status", "hubble"]);
        assert_eq!(ran.exit(), Some(0), "{}", ran.stderr);
        assert_eq!(
            ran.stdout,
            "SSO session other: not signed in; run: hitch login other\n\
             context hubble: permission set Agent in account 777788889999, \
             region eu-west-1, SSO session other; no cached credentials\n"
        );

        let ran = fixture.run(&["status", "dev"]);
        assert_eq!(
            ran.stdout,
            "context dev: no AWS identity; the harness uses its own login\n"
        );

        let ran = fixture.run(&["status", "nope"]);
        assert_eq!(ran.exit(), Some(1));
    }
}
