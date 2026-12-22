//! Where hitch keeps its files.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::harness::Harness;

/// hitch's config file and data root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    config_file: PathBuf,
    data_root: PathBuf,
}

/// Why hitch's directories couldn't be worked out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathsError {
    /// `HOME` is unset or empty, and an XDG variable that would replace it isn't set.
    NoHome,
    /// `HOME` isn't an absolute path.
    RelativeHome,
    /// An explicitly given path isn't absolute.
    NotAbsolute { what: &'static str, path: PathBuf },
}

impl fmt::Display for PathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => f.write_str("HOME is not set, so hitch can't find its directories"),
            Self::RelativeHome => f.write_str("HOME must be an absolute path"),
            Self::NotAbsolute { what, path } => {
                write!(f, "{what} must be an absolute path, not {path:?}")
            }
        }
    }
}

impl std::error::Error for PathsError {}

impl Paths {
    /// Works out hitch's directories from environment variables, following
    /// the XDG Base Directory conventions on every platform. `var` looks up
    /// one variable; pass `std::env::var_os` outside tests.
    pub fn from_env(var: impl Fn(&str) -> Option<OsString>) -> Result<Self, PathsError> {
        let config_home = base_dir(&var, "XDG_CONFIG_HOME", ".config")?;
        let data_home = base_dir(&var, "XDG_DATA_HOME", ".local/share")?;
        Ok(Self {
            config_file: config_home.join("hitch").join("config.toml"),
            data_root: data_home.join("hitch"),
        })
    }

    /// Uses explicitly given locations, such as those passed to `hitch creds`
    /// by the generated AWS config, so the harness's environment can't
    /// redirect them.
    pub fn new(config_file: PathBuf, data_root: PathBuf) -> Result<Self, PathsError> {
        for (what, path) in [
            ("config file", &config_file),
            ("data directory", &data_root),
        ] {
            if !path.is_absolute() {
                return Err(PathsError::NotAbsolute {
                    what,
                    path: path.clone(),
                });
            }
        }
        Ok(Self {
            config_file,
            data_root,
        })
    }

    /// The config file, normally `~/.config/hitch/config.toml`.
    pub fn config_file(&self) -> &Path {
        &self.config_file
    }

    /// The data root, normally `~/.local/share/hitch`.
    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    /// The baseline that new contexts' config directories for `harness`
    /// start from, beside the config file: normally `~/.config/hitch/claude`.
    pub fn baseline(&self, harness: Harness) -> PathBuf {
        // The config file is absolute, so it always has a parent.
        let config_dir = self.config_file.parent().unwrap_or(Path::new("/"));
        config_dir.join(harness.name())
    }
}

/// A path inside hitch's data root: directories, then a final name. Every
/// component is a plain name (letters, digits, `.`, `-`, `_`, not starting
/// with `.`), so it can't point outside the root or at a hidden temporary file.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct DataPath {
    dirs: Vec<String>,
    name: String,
}

/// A lock file inside the data root.
///
/// It is a separate type from [`DataPath`] so the store can't be asked to
/// replace or delete a lock file (either would let two processes each hold
/// "the" lock) or to lock a data file. Only deleting a whole context's
/// directory takes its lock file with it (ADR-024).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LockPath(DataPath);

/// A rejected [`DataPath`] component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidDataPath;

impl fmt::Display for InvalidDataPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid path inside the data directory")
    }
}

impl std::error::Error for InvalidDataPath {}

impl DataPath {
    /// Validates `components`; the last one is the final name.
    pub fn new(components: &[&str]) -> Result<Self, InvalidDataPath> {
        let Some((name, dirs)) = components.split_last() else {
            return Err(InvalidDataPath);
        };
        if !components.iter().all(|c| is_plain_name(c)) {
            return Err(InvalidDataPath);
        }
        Ok(Self::from_names(dirs, name))
    }

    /// Builds a path from components that are plain names by construction.
    fn from_names(dirs: &[&str], name: &str) -> Self {
        debug_assert!(dirs.iter().chain([&name]).all(|c| is_plain_name(c)));
        Self {
            dirs: dirs.iter().map(|dir| (*dir).to_owned()).collect(),
            name: name.to_owned(),
        }
    }

    /// The directories above the final name, from the data root down.
    pub fn dirs(&self) -> &[String] {
        &self.dirs
    }

    /// The final name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// All components, from the data root down.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.dirs
            .iter()
            .map(String::as_str)
            .chain([self.name.as_str()])
    }

    /// This path below `root`.
    pub fn under(&self, root: &Path) -> PathBuf {
        let mut path = root.to_path_buf();
        path.extend(&self.dirs);
        path.push(&self.name);
        path
    }
}

impl fmt::Debug for DataPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined: Vec<&str> = self.components().collect();
        write!(f, "DataPath({:?})", joined.join("/"))
    }
}

impl LockPath {
    /// Validates `components`, as [`DataPath::new`] does.
    pub fn new(components: &[&str]) -> Result<Self, InvalidDataPath> {
        DataPath::new(components).map(Self)
    }

    /// The lock file's location.
    pub fn path(&self) -> &DataPath {
        &self.0
    }
}

fn is_plain_name(component: &str) -> bool {
    !component.is_empty()
        && component.len() <= 255
        && !component.starts_with('.')
        && component
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// The files and directories in the data root.
///
/// Context and SSO session names are validated to plain names, so these paths
/// are always valid.
pub mod layout {
    use super::{DataPath, LockPath};
    use crate::config::values::{ContextName, SsoName};

    /// The lock a process holds while it signs in to an SSO session, and
    /// which guards [`sso_cli_config`].
    pub fn sso_lock(sso: &SsoName) -> LockPath {
        LockPath(DataPath::from_names(&["sso"], &format!("{sso}.lock")))
    }

    /// The AWS CLI config for a sign-in to an SSO session, or for checking a
    /// context that isn't in the config file yet. Deleted after use.
    pub fn sso_cli_config(sso: &SsoName) -> DataPath {
        DataPath::from_names(&["sso"], &format!("{sso}.config"))
    }

    /// The access token a listing hands the AWS CLI, from process `process`
    /// (ADR-026). Deleted when the listing ends.
    pub fn cli_input(process: u32) -> DataPath {
        DataPath::from_names(&["tmp"], &format!("list-{process}.json"))
    }

    /// The tokens hitch kept for an SSO session before it shared the AWS
    /// CLI's sign-in (ADR-026). Nothing reads them; they are deleted at the
    /// session's next launch, login or logout.
    pub fn old_sso_tokens(sso: &SsoName) -> DataPath {
        DataPath::from_names(&["sso"], &format!("{sso}.json"))
    }

    /// The context's directory. Every path of the context's below is built
    /// inside it, so deleting it deletes them all.
    pub fn context_dir(context: &ContextName) -> DataPath {
        DataPath::from_names(&["contexts"], context.as_str())
    }

    /// `name`, in the directories `dirs` inside the context's directory.
    fn in_context(context: &ContextName, dirs: &[&str], name: &str) -> DataPath {
        let dirs: Vec<&str> = ["contexts", context.as_str()]
            .into_iter()
            .chain(dirs.iter().copied())
            .collect();
        DataPath::from_names(&dirs, name)
    }

    /// The context's Claude Code config directory (`CLAUDE_CONFIG_DIR`).
    pub fn claude_config_dir(context: &ContextName) -> DataPath {
        in_context(context, &[], "claude")
    }

    /// The context's generated AWS config file.
    pub fn aws_config(context: &ContextName) -> DataPath {
        in_context(context, &["aws"], "config")
    }

    /// The AWS CLI config hitch's own calls for the context use: the SSO
    /// session and the context's role. The harness never sees it.
    pub fn cli_config(context: &ContextName) -> DataPath {
        in_context(context, &["aws"], "cli-config")
    }

    /// The context's empty AWS credentials file.
    pub fn aws_credentials(context: &ContextName) -> DataPath {
        in_context(context, &["aws"], "credentials")
    }

    /// The context's role credentials, in `credential_process` format.
    pub fn role_credentials(context: &ContextName) -> DataPath {
        in_context(context, &["aws", "creds"], "default.json")
    }

    /// The lock guarding [`role_credentials`].
    pub fn role_credentials_lock(context: &ContextName) -> LockPath {
        LockPath(in_context(context, &["aws", "creds"], "default.lock"))
    }
}

/// The XDG base directory `xdg_var`, or `$HOME/<fallback>`.
fn base_dir(
    var: &impl Fn(&str) -> Option<OsString>,
    xdg_var: &str,
    fallback: &str,
) -> Result<PathBuf, PathsError> {
    if let Some(dir) = var(xdg_var).map(PathBuf::from)
        && dir.is_absolute()
    {
        return Ok(dir);
    }
    Ok(home(var)?.join(fallback))
}

/// The home directory: `HOME`, which must be set to an absolute path.
pub fn home(var: &impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, PathsError> {
    let home = var("HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .ok_or(PathsError::NoHome)?;
    if !home.is_absolute() {
        return Err(PathsError::RelativeHome);
    }
    Ok(home)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::env;

    #[test]
    fn defaults_to_xdg_locations_under_home() {
        let paths = Paths::from_env(env(&[("HOME", "/home/u")])).unwrap();
        assert_eq!(
            paths.config_file(),
            Path::new("/home/u/.config/hitch/config.toml")
        );
        assert_eq!(paths.data_root(), Path::new("/home/u/.local/share/hitch"));
    }

    #[test]
    fn absolute_xdg_variables_replace_the_defaults() {
        let paths = Paths::from_env(env(&[
            ("HOME", "/home/u"),
            ("XDG_CONFIG_HOME", "/cfg"),
            ("XDG_DATA_HOME", "/data"),
        ]))
        .unwrap();
        assert_eq!(paths.config_file(), Path::new("/cfg/hitch/config.toml"));
        assert_eq!(paths.data_root(), Path::new("/data/hitch"));
    }

    #[test]
    fn the_baseline_is_beside_the_config_file() {
        let paths = Paths::from_env(env(&[("HOME", "/home/u")])).unwrap();
        assert_eq!(
            paths.baseline(Harness::Claude),
            Path::new("/home/u/.config/hitch/claude")
        );
        let paths =
            Paths::from_env(env(&[("HOME", "/home/u"), ("XDG_CONFIG_HOME", "/cfg")])).unwrap();
        assert_eq!(
            paths.baseline(Harness::Claude),
            Path::new("/cfg/hitch/claude")
        );
    }

    #[test]
    fn relative_or_empty_xdg_variables_are_ignored() {
        // The XDG spec says relative paths are invalid and must be ignored.
        let paths = Paths::from_env(env(&[
            ("HOME", "/home/u"),
            ("XDG_CONFIG_HOME", "cfg"),
            ("XDG_DATA_HOME", ""),
        ]))
        .unwrap();
        assert_eq!(
            paths.config_file(),
            Path::new("/home/u/.config/hitch/config.toml")
        );
        assert_eq!(paths.data_root(), Path::new("/home/u/.local/share/hitch"));
    }

    #[test]
    fn home_must_be_set_and_absolute() {
        assert_eq!(Paths::from_env(env(&[])), Err(PathsError::NoHome));
        assert_eq!(
            Paths::from_env(env(&[("HOME", "")])),
            Err(PathsError::NoHome)
        );
        assert_eq!(
            Paths::from_env(env(&[("HOME", "home/u")])),
            Err(PathsError::RelativeHome)
        );
    }

    #[test]
    fn home_is_not_needed_when_both_xdg_variables_are_set() {
        let paths = Paths::from_env(env(&[
            ("XDG_CONFIG_HOME", "/cfg"),
            ("XDG_DATA_HOME", "/data"),
        ]));
        assert!(paths.is_ok(), "{paths:?}");
    }

    #[test]
    fn explicit_paths_must_be_absolute() {
        let config = PathBuf::from("/cfg/hitch/config.toml");
        let data = PathBuf::from("/data/hitch");
        assert!(Paths::new(config.clone(), data.clone()).is_ok());
        assert_eq!(
            Paths::new("config.toml".into(), data),
            Err(PathsError::NotAbsolute {
                what: "config file",
                path: "config.toml".into()
            })
        );
        assert_eq!(
            Paths::new(config, "hitch".into()),
            Err(PathsError::NotAbsolute {
                what: "data directory",
                path: "hitch".into()
            })
        );
    }

    #[test]
    fn data_path_accepts_plain_names() {
        let path = DataPath::new(&["contexts", "apollo_1-x", "aws", "default.json"]).unwrap();
        assert_eq!(
            path.under(Path::new("/data/hitch")),
            Path::new("/data/hitch/contexts/apollo_1-x/aws/default.json")
        );
    }

    #[test]
    fn data_path_rejects_anything_that_could_leave_the_root() {
        let too_long = "a".repeat(256);
        let cases: &[&[&str]] = &[
            &[],
            &[""],
            &[".."],
            &["sso", ".."],
            &["."],
            &[".hidden"],
            &["a/b"],
            &["/abs"],
            &["a b"],
            &["a\n"],
            &["a\0"],
            &[&too_long],
        ];
        for components in cases {
            assert!(
                DataPath::new(components).is_err(),
                "accepted {components:?}"
            );
        }
    }

    #[test]
    fn data_root_layout() {
        use crate::config::values::{ContextName, SsoName};
        let sso = SsoName::parse("work").unwrap();
        let context = ContextName::parse("apollo_1-x").unwrap();
        let root = Path::new("/r");
        let cases = [
            (layout::sso_lock(&sso).path().clone(), "/r/sso/work.lock"),
            (layout::sso_cli_config(&sso), "/r/sso/work.config"),
            (layout::old_sso_tokens(&sso), "/r/sso/work.json"),
            (layout::cli_input(4321), "/r/tmp/list-4321.json"),
            (layout::context_dir(&context), "/r/contexts/apollo_1-x"),
            (
                layout::claude_config_dir(&context),
                "/r/contexts/apollo_1-x/claude",
            ),
            (
                layout::aws_config(&context),
                "/r/contexts/apollo_1-x/aws/config",
            ),
            (
                layout::cli_config(&context),
                "/r/contexts/apollo_1-x/aws/cli-config",
            ),
            (
                layout::aws_credentials(&context),
                "/r/contexts/apollo_1-x/aws/credentials",
            ),
            (
                layout::role_credentials(&context),
                "/r/contexts/apollo_1-x/aws/creds/default.json",
            ),
            (
                layout::role_credentials_lock(&context).path().clone(),
                "/r/contexts/apollo_1-x/aws/creds/default.lock",
            ),
        ];
        for (path, expected) in cases {
            assert_eq!(path.under(root), Path::new(expected));
            let components: Vec<&str> = path.components().collect();
            assert!(
                DataPath::new(&components).is_ok(),
                "{path:?} fails validation"
            );
        }
    }
}
