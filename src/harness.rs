//! The harnesses hitch can start, and their arguments (requirements R6, R11).

use std::ffi::{OsStr, OsString};
use std::fmt;

/// A harness hitch knows how to start. Version 1 supports only Claude Code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Claude,
}

/// A harness name that isn't on the allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownHarness(OsString);

impl fmt::Display for UnknownHarness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `{:?}` quotes the name and escapes control characters.
        write!(
            f,
            "unknown harness {:?}; the only supported harness is \"claude\"",
            self.0
        )
    }
}

impl std::error::Error for UnknownHarness {}

/// Claude Code's option that chooses the settings files it loads.
const SETTING_SOURCES: &str = "--setting-sources";

/// Claude Code's subcommands that work only as the first argument: those
/// for background sessions and their supervisor (ADR-025). `daemon` and
/// `kill` aren't in `claude --help`.
const FIRST_ARGUMENT_COMMANDS: [&str; 7] =
    ["attach", "daemon", "kill", "logs", "respawn", "rm", "stop"];

/// Why a launch's arguments can't be combined with ignoring repo settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    /// They pass `--setting-sources`, which would replace hitch's.
    SettingSources,
    /// They start with this first-argument command and contain `--`, after
    /// which the setting sources hitch adds would be an argument.
    Separator(&'static str),
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingSources => f.write_str(
                "hitch passes --setting-sources to claude itself; remove it from the command line",
            ),
            Self::Separator(command) => write!(
                f,
                "hitch adds --setting-sources after the arguments of `claude {command}`, \
                 where `--` would make it an argument; remove `--` from the command line"
            ),
        }
    }
}

impl std::error::Error for ArgsError {}

impl Harness {
    /// Looks up a harness by the name given on the command line.
    pub fn parse(name: &OsStr) -> Result<Self, UnknownHarness> {
        if name == Self::Claude.name() {
            Ok(Self::Claude)
        } else {
            Err(UnknownHarness(name.to_owned()))
        }
    }

    /// The harness's name on the command line, which also names its
    /// baseline directory.
    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
        }
    }

    /// The program to run, found on `PATH`.
    pub fn program(self) -> &'static str {
        match self {
            Self::Claude => "claude",
        }
    }

    /// The harness's arguments: `args`, plus, with `ignore_repo_settings`,
    /// what stops it loading a repo's own settings (R11, ADR-025).
    pub fn args(
        self,
        mut args: Vec<OsString>,
        ignore_repo_settings: bool,
    ) -> Result<Vec<OsString>, ArgsError> {
        if !ignore_repo_settings {
            return Ok(args);
        }
        // A new harness must decide how it ignores repo settings.
        let Self::Claude = self;
        // Claude Code uses the last one it is given.
        if args.iter().any(|arg| is_setting_sources(arg)) {
            return Err(ArgsError::SettingSources);
        }
        let user_only = [OsString::from(SETTING_SOURCES), "user".into()];
        let Some(command) = args.first().and_then(|first| {
            FIRST_ARGUMENT_COMMANDS
                .into_iter()
                .find(|name| first == name)
        }) else {
            // First, where no option of the person's can take it as its
            // value.
            return Ok(user_only.into_iter().chain(args).collect());
        };
        // Last: after an option, Claude Code would read the command as a
        // prompt.
        if args.iter().any(|arg| arg == "--") {
            return Err(ArgsError::Separator(command));
        }
        args.extend(user_only);
        Ok(args)
    }
}

/// Whether `arg` is Claude Code's `--setting-sources`, in either form.
fn is_setting_sources(arg: &OsStr) -> bool {
    matches!(
        arg.as_encoded_bytes()
            .strip_prefix(SETTING_SOURCES.as_bytes()),
        Some([] | [b'=', ..])
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    use crate::test_support::os;

    #[test]
    fn claude_is_allowed_and_runs_the_claude_program() {
        let harness = Harness::parse(OsStr::new("claude")).unwrap();
        assert_eq!(harness, Harness::Claude);
        assert_eq!(harness.program(), "claude");
    }

    #[test]
    fn anything_else_is_refused() {
        for name in [
            "",
            "Claude",
            "claude ",
            "claude\n",
            "codex",
            "/usr/local/bin/claude",
            "./claude",
            "sh",
        ] {
            assert!(
                Harness::parse(OsStr::new(name)).is_err(),
                "accepted {name:?}"
            );
        }
        assert!(Harness::parse(OsStr::from_bytes(b"claude\xff")).is_err());
    }

    const USER_ONLY: &[&str] = &["--setting-sources", "user"];

    #[test]
    fn arguments_pass_through_unchanged_unless_repo_settings_are_ignored() {
        let args = vec![
            OsString::from("--setting-sources"),
            "project".into(),
            OsStr::from_bytes(b"\xff").to_owned(),
        ];
        assert_eq!(Harness::Claude.args(args.clone(), false), Ok(args));
    }

    #[test]
    fn ignoring_repo_settings_loads_only_user_settings_first() {
        // First, where nothing the person passes can take it as an
        // option's value.
        for args in [
            &[][..],
            &["-c"],
            &["--model"],
            &["-p", "--", "hi"],
            &["--bg", "fix it"],
            &["agents"],
            &["mcp", "list"],
            &["-p", "stop"],
            &["-p", "--setting-sourcesx"],
        ] {
            assert_eq!(
                Harness::Claude.args(os(args), true),
                Ok(os(&[USER_ONLY, args].concat())),
                "{args:?}"
            );
        }
        let args = vec![OsStr::from_bytes(b"\xff").to_owned()];
        let mut expected = os(USER_ONLY);
        expected.extend(args.clone());
        assert_eq!(Harness::Claude.args(args, true), Ok(expected));
    }

    #[test]
    fn first_argument_commands_get_the_setting_sources_last() {
        // They work only as the first argument, and `attach`'s agent view
        // dispatches new sessions.
        for args in [
            &["attach", "abc123"][..],
            &["daemon", "stop", "--any"],
            &["kill", "abc123"],
            &["logs", "abc123"],
            &["respawn", "--all"],
            &["rm", "abc123"],
            &["stop", "abc123"],
        ] {
            assert_eq!(
                Harness::Claude.args(os(args), true),
                Ok(os(&[args, USER_ONLY].concat())),
                "{args:?}"
            );
        }
    }

    #[test]
    fn a_setting_sources_of_the_persons_own_is_refused() {
        // Claude Code uses the last one it is given.
        for args in [
            &["--setting-sources", "user,project"][..],
            &["--setting-sources=project"],
            &["-p", "hi", "--setting-sources", "user"],
            &["agents", "--setting-sources", "project"],
            &["attach", "abc123", "--setting-sources", "project"],
        ] {
            assert_eq!(
                Harness::Claude.args(os(args), true),
                Err(ArgsError::SettingSources),
                "{args:?}"
            );
        }
    }

    #[test]
    fn a_first_argument_command_with_a_separator_is_refused() {
        // After `--`, the setting sources hitch adds last would be an
        // argument.
        assert_eq!(
            Harness::Claude.args(os(&["attach", "--", "abc123"]), true),
            Err(ArgsError::Separator("attach"))
        );
    }

    #[test]
    fn args_errors_say_what_to_remove() {
        let message = ArgsError::SettingSources.to_string();
        assert!(message.contains("--setting-sources"), "{message}");
        let message = ArgsError::Separator("attach").to_string();
        assert!(message.contains("claude attach"), "{message}");
        assert!(message.contains("`--`"), "{message}");
    }

    #[test]
    fn errors_escape_the_name() {
        let message = Harness::parse(OsStr::new("x\u{1b}[31m"))
            .unwrap_err()
            .to_string();
        assert!(!message.contains('\u{1b}'), "{message:?}");
        assert!(message.contains("claude"), "{message:?}");
    }
}
