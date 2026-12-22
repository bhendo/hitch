//! Reading and replacing the config file (ADR-020).
//!
//! The config file isn't under the data root, so the secret store's rules
//! don't apply to it. It may be a symlink into a dotfiles repository: hitch
//! replaces the file the link points to and keeps the link.

use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::config::Config;
use crate::secret_store::{DIR_MODE, FILE_MODE, create_private_file};

/// Why the config file wasn't replaced.
#[derive(Debug)]
pub enum WriteError {
    /// The file changed after hitch read it.
    Changed(PathBuf),
    Io {
        action: &'static str,
        path: PathBuf,
        error: io::Error,
    },
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `{:?}` escapes control characters in paths.
        match self {
            Self::Changed(path) => write!(
                f,
                "the config file {path:?} changed after hitch read it, \
                 so hitch left it as it was; run hitch again"
            ),
            Self::Io {
                action,
                path,
                error,
            } => write!(f, "could not {action} {path:?}: {error}"),
        }
    }
}

impl std::error::Error for WriteError {}

/// The config file's text, or `None` if there is no file.
pub fn read(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The config file at `path`, loaded and checked. A missing file is an
/// error. Errors name the file.
pub fn load(path: &Path) -> Result<Config, String> {
    // Paths are shown with `{:?}`, which escapes control characters.
    let text = read_text(path)?.ok_or_else(|| format!("there is no config file at {path:?}"))?;
    parse(path, &text)
}

/// The config file's text, as [`read`] returns it, with an error that names
/// the file.
pub fn read_text(path: &Path) -> Result<Option<String>, String> {
    read(path).map_err(|error| format!("could not read the config file {path:?}: {error}"))
}

/// Checks `text`, read from the config file at `path`, with an error that
/// names the file.
pub fn parse(path: &Path, text: &str) -> Result<Config, String> {
    Config::parse(text).map_err(|error| format!("in the config file {path:?}: {error}"))
}

/// Replaces the config file at `path` with `new`. `old` is what [`read`]
/// returned before the change was made: if the file no longer holds it, the
/// file is left alone.
///
/// The new text is written to a temporary file in the same directory and
/// renamed into place, so `hitch creds` in a running session never reads
/// half a file. A new file is created owner-only, in an owner-only
/// directory if that is missing too; an existing file keeps its mode.
pub fn replace(path: &Path, old: Option<&str>, new: &str) -> Result<(), WriteError> {
    let target = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_symlink() => {
            fs::canonicalize(path).map_err(io_error("follow the symlink", path))?
        }
        _ => path.to_owned(),
    };
    let current = read(&target).map_err(io_error("read", &target))?;
    if current.as_deref() != old {
        return Err(WriteError::Changed(path.to_owned()));
    }
    let (Some(dir), Some(name)) = (target.parent(), target.file_name()) else {
        return Err(WriteError::Io {
            action: "write",
            path: target,
            error: io::ErrorKind::InvalidInput.into(),
        });
    };
    let mode = match fs::metadata(&target) {
        Ok(metadata) => metadata.permissions().mode() & 0o777,
        Err(_) => FILE_MODE,
    };
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(io_error("create the directory", dir))?;
    let mut temp_name = name.to_owned();
    temp_name.push(format!(".hitch-{}.tmp", std::process::id()));
    let temp = dir.join(temp_name);
    let written = write_new(&temp, mode, new).and_then(|()| fs::rename(&temp, &target));
    if written.is_err() {
        let _ = fs::remove_file(&temp);
    }
    written.map_err(io_error("write", &target))
}

/// Writes `text` to a new file at `path` with permissions `mode`.
fn write_new(path: &Path, mode: u32, text: &str) -> io::Result<()> {
    // Created owner-only, so it is never readable by others, even briefly.
    let mut file = create_private_file(path)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

fn io_error<'p>(action: &'static str, path: &'p Path) -> impl FnOnce(io::Error) -> WriteError + 'p {
    move |error| WriteError::Io {
        action,
        path: path.to_owned(),
        error,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::test_support::{TestDir, chmod, mode};

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn read_finds_no_file() {
        let dir = TestDir::new();
        assert_eq!(read(&dir.path("config.toml")).unwrap(), None);
    }

    #[test]
    fn replaces_the_file_keeping_its_mode() {
        let dir = TestDir::new();
        let path = dir.path("config.toml");
        fs::write(&path, "old\n").unwrap();
        chmod(&path, 0o644);
        let old = read(&path).unwrap();
        assert_eq!(old.as_deref(), Some("old\n"));

        replace(&path, old.as_deref(), "new\n").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(mode(&path), 0o644);
        assert_eq!(names(dir.root()), ["config.toml"]);
    }

    #[test]
    fn creates_a_missing_file_and_directory_owner_only() {
        let dir = TestDir::new();
        let path = dir.path("hitch/config.toml");

        replace(&path, None, "new\n").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new\n");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path("hitch")), 0o700);
    }

    #[test]
    fn leaves_a_file_that_changed_since_it_was_read() {
        let dir = TestDir::new();
        let path = dir.path("config.toml");
        fs::write(&path, "edited\n").unwrap();

        let error = replace(&path, Some("old\n"), "new\n").unwrap_err();

        assert!(matches!(error, WriteError::Changed(_)), "{error:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "edited\n");
    }

    #[test]
    fn leaves_a_file_that_appeared_since_it_was_read() {
        let dir = TestDir::new();
        let path = dir.path("config.toml");
        fs::write(&path, "edited\n").unwrap();

        let error = replace(&path, None, "new\n").unwrap_err();

        assert!(matches!(error, WriteError::Changed(_)), "{error:?}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "edited\n");
    }

    #[test]
    fn replaces_the_target_of_a_symlink_and_keeps_the_link() {
        let dir = TestDir::new();
        fs::create_dir(dir.path("dotfiles")).unwrap();
        let target = dir.path("dotfiles/hitch.toml");
        fs::write(&target, "old\n").unwrap();
        let link = dir.path("config.toml");
        symlink(&target, &link).unwrap();

        replace(&link, Some("old\n"), "new\n").unwrap();

        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(&target).unwrap(), "new\n");
        assert_eq!(names(&dir.path("dotfiles")), ["hitch.toml"]);
    }

    #[test]
    fn errors_escape_the_path() {
        let error = WriteError::Changed(PathBuf::from("/tmp/a\u{1b}[31m/config.toml"));
        let message = error.to_string();
        assert!(!message.contains('\u{1b}'), "{message:?}");
    }
}
