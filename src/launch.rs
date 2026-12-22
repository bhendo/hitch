//! The launch plan (ADR-010 and requirements R2, R5, R6, R11).
//!
//! Starting a harness is worked out as data first: the program, its
//! arguments, its environment, and the directories and files to create.
//! Applying the plan and replacing hitch with the harness are thin final steps.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::baseline::{self, BaselineError};
use crate::claude_settings::{self, Rules, SETTINGS_FILE, SettingsError};
use crate::config::Context;
use crate::config::values::ContextName;
use crate::env::{self, Environment};
use crate::harness::{ArgsError, Harness};
use crate::paths::{DataPath, Paths, layout};
use crate::secret_store::{SecretStore, StoreError};

/// The hidden command the generated AWS config runs for credentials.
pub const CREDS_COMMAND: &str = "creds";

/// The `hitch creds` option that gives hitch's config file, so the harness's
/// environment can't redirect it.
pub const CONFIG_FILE_FLAG: &str = "--config-file";

/// The `hitch creds` option that gives hitch's data directory, so the
/// harness's environment can't redirect it.
pub const DATA_DIR_FLAG: &str = "--data-dir";

/// The `hitch creds` option that gives the AWS CLI to run, so the harness's
/// `PATH` can't choose another (ADR-026).
pub const AWS_CLI_FLAG: &str = "--aws-cli";

/// The `hitch creds` option that gives the home directory, where the AWS CLI
/// keeps its sign-in, so the harness's environment can't redirect it.
pub const HOME_FLAG: &str = "--home";

/// What the generated AWS config runs for credentials, and with what: this
/// hitch binary, the AWS CLI, and the home directory the CLI keeps its
/// sign-in under. hitch finds all three at launch and writes them as
/// absolute paths, so the harness's environment can't choose others
/// (ADR-005, ADR-026).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredsProgram<'a> {
    pub hitch: &'a Path,
    pub aws_cli: &'a Path,
    pub home: &'a Path,
}

/// Everything needed to start a harness for a context.
#[derive(Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    program: OsString,
    args: Vec<OsString>,
    env: Environment,
    /// The context's Claude Code config directory.
    config_dir: DataPath,
    /// The baseline a new config directory starts as a copy of.
    baseline: PathBuf,
    /// The settings check's rules for the context.
    rules: Rules,
    files: Vec<PlannedFile>,
}

/// A file the plan writes under the data root.
#[derive(Debug, PartialEq, Eq)]
struct PlannedFile {
    path: DataPath,
    contents: String,
}

/// Why a harness can't be launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchError {
    /// A path the generated AWS config would contain isn't absolute or has a
    /// character outside the set AWS documents for `credential_process`.
    UnsafePath { what: &'static str, path: PathBuf },
    /// The context has an AWS identity, and the plan wasn't given what its
    /// credentials are fetched with.
    NoCredsProgram(ContextName),
    /// The harness's arguments would undo the context's choice to ignore
    /// repo settings (R11, ADR-025).
    Args {
        context: ContextName,
        error: ArgsError,
    },
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Args { context, error } => write!(
                f,
                "context \"{context}\" sets ignore_repo_settings, so {error}"
            ),
            Self::NoCredsProgram(context) => write!(
                f,
                "context \"{context}\" has an AWS identity, which needs the hitch binary's \
                 path and the AWS CLI"
            ),
            // `{:?}` escapes control characters in the path.
            Self::UnsafePath { what, path } => write!(
                f,
                "can't use the {what} {path:?} in the generated AWS config: it must be an \
                 absolute path made only of letters, digits, spaces, '-', '_', '.' and '/'"
            ),
        }
    }
}

impl std::error::Error for LaunchError {}

/// Why the settings check failed or the plan couldn't be applied.
#[derive(Debug)]
pub enum PrepareError {
    Store(StoreError),
    Baseline(BaselineError),
    Settings(SettingsError),
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Baseline(error) => error.fmt(f),
            Self::Settings(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PrepareError {}

impl From<StoreError> for PrepareError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<BaselineError> for PrepareError {
    fn from(error: BaselineError) -> Self {
        Self::Baseline(error)
    }
}

impl From<SettingsError> for PrepareError {
    fn from(error: SettingsError) -> Self {
        Self::Settings(error)
    }
}

/// Plans starting `harness` with `args` for `context`, called `name`.
///
/// `paths` are hitch's config file and data root, `creds` is what a context
/// with an AWS identity gets its credentials with, and `inherited` is the
/// environment hitch was started with.
pub fn plan(
    paths: &Paths,
    creds: Option<CredsProgram<'_>>,
    name: &ContextName,
    context: &Context,
    harness: Harness,
    args: Vec<OsString>,
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<LaunchPlan, LaunchError> {
    let mut files = Vec::new();
    if let Some(aws) = &context.aws {
        let creds = creds.ok_or_else(|| LaunchError::NoCredsProgram(name.clone()))?;
        let binary = quoted("hitch binary", creds.hitch)?;
        let config_file = quoted("config file", paths.config_file())?;
        let data_dir = quoted("data directory", paths.data_root())?;
        let aws_cli = quoted("AWS CLI", creds.aws_cli)?;
        let home = quoted("home directory", creds.home)?;
        // `hitch creds` gets everything it finds things by explicitly: its
        // config file and data root, the AWS CLI, and the home directory
        // the CLI's sign-in is under. The harness's environment can't point
        // it somewhere else.
        files.push(PlannedFile {
            path: layout::aws_config(name),
            contents: format!(
                "# Generated by hitch for context \"{name}\". Rewritten on every launch; do not edit.\n\
                 [default]\n\
                 region = {region}\n\
                 credential_process = {binary} {CREDS_COMMAND} {name} \
                 {CONFIG_FILE_FLAG} {config_file} {DATA_DIR_FLAG} {data_dir} \
                 {AWS_CLI_FLAG} {aws_cli} {HOME_FLAG} {home}\n",
                region = aws.region,
            ),
        });
        // Without it, keys in `~/.aws/credentials` would win over
        // `credential_process`.
        files.push(PlannedFile {
            path: layout::aws_credentials(name),
            contents: String::new(),
        });
    }

    let args = harness
        .args(args, context.ignore_repo_settings)
        .map_err(|error| LaunchError::Args {
            context: name.clone(),
            error,
        })?;
    Ok(LaunchPlan {
        program: harness.program().into(),
        args,
        env: env::build(inherited, name, context, paths.data_root()),
        config_dir: layout::claude_config_dir(name),
        baseline: paths.baseline(harness),
        rules: if context.aws.is_some() {
            Rules::Bedrock
        } else {
            Rules::Dev
        },
        files,
    })
}

/// `path` in double quotes, for the `credential_process` command line.
///
/// The path must be absolute and use only the characters AWS documents for
/// `credential_process` paths, without the backslash. None of them is special
/// inside double quotes to a POSIX shell, to Python's `shlex.split` (the AWS
/// CLI), or to the AWS config file parsers, which may treat `#` or `;` after a
/// space as the start of a comment.
fn quoted(what: &'static str, path: &Path) -> Result<String, LaunchError> {
    let is_safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '/');
    match path.to_str() {
        Some(text) if path.is_absolute() && text.chars().all(is_safe) => Ok(format!("\"{text}\"")),
        _ => Err(LaunchError::UnsafePath {
            what,
            path: path.to_path_buf(),
        }),
    }
}

impl LaunchPlan {
    /// Checks the Claude Code settings the harness would start with: the
    /// context's own, or the baseline's if the context has no config
    /// directory yet (ADR-022). Creates nothing, so it can run before any
    /// sign-in.
    pub fn check_settings(&self, store: &SecretStore) -> Result<(), PrepareError> {
        let dir = match store.existing_dir(&self.config_dir)? {
            Some(dir) => dir,
            None => self.baseline.clone(),
        };
        claude_settings::check_file(&dir.join(SETTINGS_FILE), self.rules)?;
        Ok(())
    }

    /// Creates the context's config directory, as a copy of the baseline if
    /// it is new, checks its settings again, then writes the plan's files.
    /// Everything goes through `store`, so it gets the store's owner-only and
    /// symlink checks.
    pub fn prepare(&self, store: &SecretStore) -> Result<(), PrepareError> {
        // Both checks repeat `check_settings`: the files may have changed
        // while the launch waited for a sign-in.
        store.create_dir_with(&self.config_dir, |staging| -> Result<(), PrepareError> {
            baseline::copy(&self.baseline, staging)?;
            // Before the copy is renamed into place, since fixing the
            // baseline couldn't repair a bad copy. The error names the
            // baseline's file, not the copy's.
            claude_settings::check_file(&staging.join(SETTINGS_FILE), self.rules)
                .map_err(|error| error.naming(self.baseline.join(SETTINGS_FILE)))?;
            Ok(())
        })?;
        self.check_settings(store)?;
        for file in &self.files {
            store.write(&file.path, file.contents.as_bytes())?;
        }
        Ok(())
    }

    /// The command that starts the harness with exactly the plan's
    /// environment. The caller replaces hitch with it (`exec`), or later may
    /// start it as a child instead.
    pub fn command(&self) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            // Nothing is inherited: the plan's environment is complete.
            .env_clear()
            .envs(self.env.iter());
        command
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;

    use crate::config::Config;
    use crate::test_support::{
        TestDir, chmod, context, credential_process_line, mode, split_command_line, store,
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

[contexts.untrusted]
ignore_repo_settings = true
"#;

    const BINARY: &str = "/opt/homebrew/bin/hitch";
    const CONFIG_FILE: &str = "/home/u/.config/hitch/config.toml";
    const DATA_ROOT: &str = "/home/u/.local/share/hitch";
    const AWS_CLI: &str = "/opt/homebrew/bin/aws";
    const HOME: &str = "/home/u";

    /// The five paths the generated AWS config contains.
    struct Locations {
        binary: PathBuf,
        config_file: PathBuf,
        data_root: PathBuf,
        aws_cli: PathBuf,
        home: PathBuf,
    }

    impl Default for Locations {
        fn default() -> Self {
            Self {
                binary: BINARY.into(),
                config_file: CONFIG_FILE.into(),
                data_root: DATA_ROOT.into(),
                aws_cli: AWS_CLI.into(),
                home: HOME.into(),
            }
        }
    }

    fn inherited() -> Vec<(OsString, OsString)> {
        [("PATH", "/usr/bin:/bin"), ("AWS_PROFILE", "project")]
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect()
    }

    fn plan_at(
        locations: &Locations,
        name: &str,
        args: Vec<OsString>,
    ) -> Result<LaunchPlan, LaunchError> {
        let config = Config::parse(CONFIG).unwrap();
        let paths = Paths::new(locations.config_file.clone(), locations.data_root.clone()).unwrap();
        let name = context(name);
        let creds = CredsProgram {
            hitch: &locations.binary,
            aws_cli: &locations.aws_cli,
            home: &locations.home,
        };
        plan(
            &paths,
            Some(creds),
            &name,
            config.context(&name).unwrap(),
            Harness::Claude,
            args,
            inherited(),
        )
    }

    fn plan_for(name: &str) -> LaunchPlan {
        plan_at(&Locations::default(), name, vec![]).unwrap()
    }

    /// The contents of the plan's `aws/config` file.
    fn aws_config(plan: &LaunchPlan) -> &str {
        let path = layout::aws_config(&context("apollo"));
        &plan
            .files
            .iter()
            .find(|file| file.path == path)
            .unwrap()
            .contents
    }

    #[test]
    fn a_bedrock_plan_writes_the_aws_config_exactly() {
        assert_eq!(
            aws_config(&plan_for("apollo")),
            "# Generated by hitch for context \"apollo\". Rewritten on every launch; do not edit.\n\
             [default]\n\
             region = us-west-2\n\
             credential_process = \"/opt/homebrew/bin/hitch\" creds apollo \
             --config-file \"/home/u/.config/hitch/config.toml\" \
             --data-dir \"/home/u/.local/share/hitch\" \
             --aws-cli \"/opt/homebrew/bin/aws\" --home \"/home/u\"\n"
        );
    }

    #[test]
    fn a_bedrock_plan_needs_what_its_credentials_are_fetched_with_and_a_dev_plan_doesnt() {
        let config = Config::parse(CONFIG).unwrap();
        let paths = Paths::new(CONFIG_FILE.into(), DATA_ROOT.into()).unwrap();
        let plan_without = |name: &str| {
            let name = context(name);
            let entry = config.context(&name).unwrap();
            plan(
                &paths,
                None,
                &name,
                entry,
                Harness::Claude,
                vec![],
                inherited(),
            )
        };
        assert_eq!(
            plan_without("apollo"),
            Err(LaunchError::NoCredsProgram(context("apollo")))
        );
        assert!(plan_without("dev").is_ok());
    }

    #[test]
    fn a_bedrock_plan_writes_an_empty_credentials_file_and_creates_the_claude_dir() {
        let plan = plan_for("apollo");
        let apollo = context("apollo");
        assert_eq!(
            plan.files.iter().map(|file| &file.path).collect::<Vec<_>>(),
            [
                &layout::aws_config(&apollo),
                &layout::aws_credentials(&apollo)
            ]
        );
        assert_eq!(plan.files[1].contents, "");
        assert_eq!(plan.config_dir, layout::claude_config_dir(&apollo));
        assert_eq!(plan.rules, Rules::Bedrock);
    }

    #[test]
    fn a_dev_plan_only_creates_the_claude_dir() {
        let plan = plan_for("dev");
        assert!(plan.files.is_empty(), "{:?}", plan.files);
        assert_eq!(plan.config_dir, layout::claude_config_dir(&context("dev")));
        assert_eq!(plan.rules, Rules::Dev);
    }

    #[test]
    fn the_baseline_is_beside_the_config_file() {
        assert_eq!(
            plan_for("dev").baseline,
            Path::new("/home/u/.config/hitch/claude")
        );
    }

    #[test]
    fn the_plan_runs_the_harness_with_its_arguments_and_the_built_environment() {
        let args: Vec<OsString> = vec!["--resume".into(), OsStr::from_bytes(b"\xff").to_owned()];
        let plan = plan_at(&Locations::default(), "apollo", args.clone()).unwrap();
        assert_eq!(plan.program, "claude");
        assert_eq!(plan.args, args);

        let config = Config::parse(CONFIG).unwrap();
        let apollo = context("apollo");
        let expected = env::build(
            inherited(),
            &apollo,
            config.context(&apollo).unwrap(),
            Path::new(DATA_ROOT),
        );
        assert_eq!(plan.env, expected);
    }

    #[test]
    fn a_context_that_ignores_repo_settings_loads_only_user_settings() {
        let plan = plan_at(&Locations::default(), "untrusted", vec!["-c".into()]).unwrap();
        assert_eq!(plan.args, ["--setting-sources", "user", "-c"]);
    }

    #[test]
    fn a_launch_that_would_undo_ignoring_repo_settings_is_refused() {
        let args = vec!["--setting-sources".into(), "project".into()];
        assert_eq!(
            plan_at(&Locations::default(), "untrusted", args),
            Err(LaunchError::Args {
                context: context("untrusted"),
                error: ArgsError::SettingSources,
            })
        );
    }

    #[test]
    fn the_creds_command_cant_be_a_context_name() {
        // Otherwise `hitch creds ...` could be read as a launch, or the
        // reverse.
        assert!(ContextName::parse(CREDS_COMMAND).is_err());
    }

    #[test]
    fn credential_process_has_only_safe_bytes_and_splits_into_the_intended_arguments() {
        let locations = Locations {
            binary: "/Users/Jo Smith/bin/hitch".into(),
            config_file: "/Users/Jo Smith/.config/hitch/config.toml".into(),
            data_root: "/Users/Jo Smith/.local/share/hitch".into(),
            aws_cli: "/Users/Jo Smith/bin/aws".into(),
            home: "/Users/Jo Smith".into(),
        };
        let plan = plan_at(&locations, "apollo", vec![]).unwrap();
        let line = credential_process_line(aws_config(&plan));

        for byte in line.bytes() {
            assert!(
                byte.is_ascii_alphanumeric() || b" -_./\"".contains(&byte),
                "unsafe byte {:?} in {line:?}",
                byte as char
            );
        }
        assert_eq!(
            split_command_line(line),
            [
                "/Users/Jo Smith/bin/hitch",
                CREDS_COMMAND,
                "apollo",
                CONFIG_FILE_FLAG,
                "/Users/Jo Smith/.config/hitch/config.toml",
                DATA_DIR_FLAG,
                "/Users/Jo Smith/.local/share/hitch",
                AWS_CLI_FLAG,
                "/Users/Jo Smith/bin/aws",
                HOME_FLAG,
                "/Users/Jo Smith",
            ]
        );
    }

    /// Characters that a shell, an AWS config parser or `shlex` would treat
    /// specially, plus characters AWS doesn't document for these paths.
    const UNSAFE: &[&str] = &[
        "\"", "\\", "$", "`", "'", "#", ";", " #", " ;", "\n", "\r", "\t", "\u{1b}", "é", "*", "~",
        "%", "!", "&", "|", "(", "<",
    ];

    #[test]
    fn quoted_accepts_absolute_paths_of_safe_characters() {
        assert_eq!(
            quoted("x", Path::new("/Users/Jo Smith/.local/bin/hitch-1.0_a")),
            Ok("\"/Users/Jo Smith/.local/bin/hitch-1.0_a\"".to_owned())
        );
    }

    #[test]
    fn quoted_refuses_relative_non_utf8_and_unsafe_paths() {
        let mut paths: Vec<PathBuf> = vec![
            "hitch".into(),
            "bin/hitch".into(),
            OsStr::from_bytes(b"/opt/\xff/hitch").into(),
        ];
        paths.extend(
            UNSAFE
                .iter()
                .map(|bad| format!("/opt/a{bad}b/hitch").into()),
        );
        for path in paths {
            assert!(quoted("x", &path).is_err(), "accepted {path:?}");
        }
    }

    #[test]
    fn bedrock_plans_check_each_path_in_the_aws_config() {
        let cases = [
            (
                "hitch binary",
                Locations {
                    binary: "/opt/$x/hitch".into(),
                    ..Locations::default()
                },
            ),
            (
                "config file",
                Locations {
                    config_file: "/home/$x/config.toml".into(),
                    ..Locations::default()
                },
            ),
            (
                "data directory",
                Locations {
                    data_root: "/home/$x/hitch".into(),
                    ..Locations::default()
                },
            ),
            (
                "AWS CLI",
                Locations {
                    aws_cli: "/opt/$x/aws".into(),
                    ..Locations::default()
                },
            ),
            (
                "home directory",
                Locations {
                    home: "/home/$x".into(),
                    ..Locations::default()
                },
            ),
        ];
        for (what, locations) in cases {
            assert!(
                matches!(
                    plan_at(&locations, "apollo", vec![]),
                    Err(LaunchError::UnsafePath { what: w, .. }) if w == what
                ),
                "accepted an unsafe {what}"
            );
        }
    }

    #[test]
    fn dev_plans_ignore_paths_they_dont_write() {
        let locations = Locations {
            binary: "relative$hitch".into(),
            ..Locations::default()
        };
        assert!(plan_at(&locations, "dev", vec![]).is_ok());
    }

    #[test]
    fn errors_escape_the_paths_they_quote() {
        let locations = Locations {
            binary: "/opt/\u{1b}[31m/hitch".into(),
            ..Locations::default()
        };
        let message = plan_at(&locations, "apollo", vec![])
            .unwrap_err()
            .to_string();
        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(message.contains("hitch binary"), "{message:?}");
    }

    /// A plan for `name` whose data root is a fresh store, with its config
    /// file in the same test directory.
    fn prepared(name: &str) -> (TestDir, SecretStore, LaunchPlan) {
        let (dir, store) = store();
        let locations = Locations {
            config_file: dir.path("config/hitch/config.toml"),
            data_root: store.root().to_path_buf(),
            ..Locations::default()
        };
        let plan = plan_at(&locations, name, vec![]).unwrap();
        (dir, store, plan)
    }

    /// Writes `contents` to `relative` in the plan's baseline.
    fn write_baseline(plan: &LaunchPlan, relative: &str, contents: &str) {
        let path = plan.baseline.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// Writes the context's own `settings.json` as Claude Code does (`0644`).
    fn write_context_settings(store: &SecretStore, plan: &LaunchPlan, contents: &str) {
        let path = store
            .ensure_dir(&plan.config_dir)
            .unwrap()
            .join(SETTINGS_FILE);
        fs::write(&path, contents).unwrap();
        chmod(&path, 0o644);
    }

    /// Settings that point Claude Code at another AWS profile.
    const OVERRIDING: &str = r#"{"env": {"AWS_PROFILE": "project"}}"#;

    #[test]
    fn prepare_creates_the_claude_dir_and_writes_the_files_owner_only() {
        let (_dir, store, plan) = prepared("apollo");
        plan.prepare(&store).unwrap();

        let claude = layout::claude_config_dir(&context("apollo")).under(store.root());
        assert!(claude.is_dir());
        assert_eq!(mode(&claude), 0o700);
        for file in &plan.files {
            let path = file.path.under(store.root());
            assert_eq!(fs::read_to_string(&path).unwrap(), file.contents);
            assert_eq!(mode(&path), 0o600, "{path:?}");
        }
    }

    #[test]
    fn prepare_copies_the_baseline_into_a_new_claude_dir() {
        let (_dir, store, plan) = prepared("apollo");
        write_baseline(&plan, "settings.json", r#"{"theme": "dark"}"#);
        write_baseline(&plan, "skills/review/SKILL.md", "review");
        plan.prepare(&store).unwrap();

        let claude = plan.config_dir.under(store.root());
        assert_eq!(mode(&claude), 0o700);
        assert_eq!(
            fs::read_to_string(claude.join("settings.json")).unwrap(),
            r#"{"theme": "dark"}"#
        );
        assert_eq!(
            fs::read_to_string(claude.join("skills/review/SKILL.md")).unwrap(),
            "review"
        );
    }

    #[test]
    fn prepare_leaves_an_existing_claude_dir_alone() {
        let (_dir, store, plan) = prepared("apollo");
        write_context_settings(&store, &plan, r#"{"theme": "light"}"#);
        write_baseline(&plan, "settings.json", r#"{"theme": "dark"}"#);
        write_baseline(&plan, "CLAUDE.md", "notes");
        plan.prepare(&store).unwrap();

        let claude = plan.config_dir.under(store.root());
        assert_eq!(
            fs::read_to_string(claude.join("settings.json")).unwrap(),
            r#"{"theme": "light"}"#
        );
        assert!(!claude.join("CLAUDE.md").exists());
    }

    #[test]
    fn prepare_without_a_baseline_creates_an_empty_claude_dir() {
        let (_dir, store, plan) = prepared("dev");
        plan.prepare(&store).unwrap();
        let claude = plan.config_dir.under(store.root());
        assert_eq!(fs::read_dir(&claude).unwrap().count(), 0);
    }

    #[test]
    fn a_baseline_that_cant_be_copied_leaves_no_claude_dir() {
        let (_dir, store, plan) = prepared("apollo");
        write_baseline(&plan, "settings.json", "{}");
        let _socket = std::os::unix::net::UnixListener::bind(plan.baseline.join("socket")).unwrap();

        assert!(matches!(
            plan.prepare(&store),
            Err(PrepareError::Baseline(_))
        ));
        assert!(!plan.config_dir.under(store.root()).exists());
        assert!(
            !layout::aws_config(&context("apollo"))
                .under(store.root())
                .exists()
        );
    }

    #[test]
    fn check_settings_checks_the_contexts_own_file() {
        let (_dir, store, plan) = prepared("apollo");
        write_baseline(&plan, "settings.json", "{}");
        write_context_settings(&store, &plan, OVERRIDING);
        let error = plan.check_settings(&store).unwrap_err();
        assert!(matches!(error, PrepareError::Settings(_)), "{error}");
        assert!(
            error.to_string().contains(&format!(
                "{:?}",
                plan.config_dir.under(store.root()).join(SETTINGS_FILE)
            )),
            "{error}"
        );
    }

    #[test]
    fn check_settings_checks_the_baseline_for_a_new_context_and_creates_nothing() {
        let (_dir, store, plan) = prepared("apollo");
        write_baseline(&plan, "settings.json", OVERRIDING);
        let error = plan.check_settings(&store).unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("{:?}", plan.baseline.join(SETTINGS_FILE))),
            "{error}"
        );
        assert!(!plan.config_dir.under(store.root()).exists());
    }

    #[test]
    fn check_settings_applies_the_contexts_rules() {
        // A dev context keeps the shell's AWS variables, so its settings may
        // set them too.
        let (_dir, store, plan) = prepared("dev");
        write_context_settings(&store, &plan, OVERRIDING);
        plan.check_settings(&store).unwrap();
    }

    #[test]
    fn check_settings_passes_without_any_settings() {
        let (_dir, store, plan) = prepared("apollo");
        plan.check_settings(&store).unwrap();
        store.ensure_dir(&plan.config_dir).unwrap();
        plan.check_settings(&store).unwrap();
    }

    #[test]
    fn prepare_checks_the_baseline_again_before_copying_it() {
        // The baseline may change while a launch waits for a sign-in. A bad
        // copy in `claude/` couldn't be repaired by fixing the baseline, so
        // nothing is created.
        let (_dir, store, plan) = prepared("apollo");
        write_baseline(&plan, "settings.json", OVERRIDING);
        let error = plan.prepare(&store).unwrap_err();
        assert!(matches!(error, PrepareError::Settings(_)), "{error}");
        assert!(
            error
                .to_string()
                .contains(&format!("{:?}", plan.baseline.join(SETTINGS_FILE))),
            "{error}"
        );
        assert!(!plan.config_dir.under(store.root()).exists());
        assert!(
            !layout::aws_config(&context("apollo"))
                .under(store.root())
                .exists()
        );
    }

    #[test]
    fn prepare_checks_an_existing_claude_dirs_settings_again_before_writing_the_aws_files() {
        // The context's own file may change while a launch waits too.
        let (_dir, store, plan) = prepared("apollo");
        write_context_settings(&store, &plan, OVERRIDING);
        assert!(matches!(
            plan.prepare(&store),
            Err(PrepareError::Settings(_))
        ));
        assert!(
            !layout::aws_config(&context("apollo"))
                .under(store.root())
                .exists()
        );
    }

    #[test]
    fn prepare_refuses_a_claude_dir_other_users_can_access() {
        let (_dir, store, plan) = prepared("dev");
        let claude = store
            .ensure_dir(&layout::claude_config_dir(&context("dev")))
            .unwrap();
        chmod(&claude, 0o755);

        assert!(matches!(
            plan.prepare(&store),
            Err(PrepareError::Store(StoreError::Insecure { .. }))
        ));
    }

    /// A plan that runs `program` with `args` and `env`, to observe what
    /// `command` passes on.
    fn plan_running(program: &str, args: &[&str], env: &[(&str, &str)]) -> LaunchPlan {
        LaunchPlan {
            program: program.into(),
            args: args.iter().map(OsString::from).collect(),
            env: env
                .iter()
                .map(|(name, value)| (OsString::from(name), OsString::from(value)))
                .collect(),
            config_dir: layout::claude_config_dir(&context("dev")),
            baseline: PathBuf::new(),
            rules: Rules::Dev,
            files: vec![],
        }
    }

    #[test]
    fn the_command_passes_exactly_the_plans_environment() {
        // The test process has variables such as PATH and HOME; none of them
        // may reach the child.
        let plan = plan_running("/usr/bin/env", &[], &[("HITCH_CONTEXT", "dev"), ("A", "1")]);
        let output = plan.command().output().unwrap();
        assert!(output.status.success());
        // A leaked variable's value may be a secret, and values can span
        // lines, so a failure shows nothing from the child's output.
        assert!(
            output.stdout == b"A=1\nHITCH_CONTEXT=dev\n",
            "the child's environment differs from the plan's ({} lines)",
            output.stdout.split(|&byte| byte == b'\n').count() - 1
        );
    }

    #[test]
    fn the_command_passes_the_arguments_unchanged() {
        let plan = plan_running("/bin/echo", &["a  b", "$HOME", "*"], &[]);
        let output = plan.command().output().unwrap();
        assert_eq!(String::from_utf8(output.stdout).unwrap(), "a  b $HOME *\n");
    }
}
