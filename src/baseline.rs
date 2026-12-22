//! Copying the baseline into a new context (ADR-021).
//!
//! The baseline is the person's own directory, often a symlink into a
//! dotfiles repository, so symlinks in it are followed. The context always
//! gets regular files and directories: a link would let a choice made in one
//! context reach every other context and the baseline itself.

use std::fmt;
use std::fs::{self, DirBuilder, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::secret_store::{DIR_MODE, FILE_MODE, create_new_file};

/// How many directories deep the baseline may nest.
const MAX_DEPTH: usize = 32;

/// Why the baseline couldn't be copied.
#[derive(Debug)]
pub enum BaselineError {
    /// Reading from the baseline or writing the copy failed. `path` is in
    /// the baseline.
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The baseline exists but isn't a directory.
    NotADirectory { path: PathBuf },
    /// Something in the baseline is neither a file nor a directory.
    Unsupported { path: PathBuf },
    /// A directory in the baseline is nested too deep.
    TooDeep { path: PathBuf },
    /// A directory in the baseline is a link to one that contains it.
    Loop { path: PathBuf },
}

impl fmt::Display for BaselineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Paths are shown with `{:?}`, which escapes control characters.
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(f, "could not {action} {path:?} from the baseline: {source}"),
            Self::NotADirectory { path } => {
                write!(f, "the baseline {path:?} is not a directory")
            }
            Self::Unsupported { path } => write!(
                f,
                "can't copy {path:?} from the baseline: it is not a regular file or a directory"
            ),
            Self::TooDeep { path } => write!(
                f,
                "can't copy {path:?} from the baseline: it is nested more than {MAX_DEPTH} \
                 directories deep"
            ),
            Self::Loop { path } => write!(
                f,
                "can't copy {path:?} from the baseline: it links to a directory that contains it"
            ),
        }
    }
}

impl std::error::Error for BaselineError {}

/// Copies everything in the baseline `from` into the empty directory `to`.
/// A missing baseline copies nothing.
pub fn copy(from: &Path, to: &Path) -> Result<(), BaselineError> {
    match fs::metadata(from) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(failed("inspect", from)(error)),
        Ok(metadata) if !metadata.is_dir() => Err(BaselineError::NotADirectory {
            path: from.to_path_buf(),
        }),
        Ok(metadata) => copy_dir(from, to, &mut vec![identity(&metadata)]),
    }
}

/// A directory's device and inode, which tell it apart however it was
/// reached.
fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

/// Copies the contents of `from` into `to`. `ancestors` holds the identity
/// of `from` and of each directory above it, up to the baseline.
fn copy_dir(from: &Path, to: &Path, ancestors: &mut Vec<(u64, u64)>) -> Result<(), BaselineError> {
    for entry in fs::read_dir(from).map_err(failed("read", from))? {
        let source = entry.map_err(failed("read", from))?.path();
        let Some(name) = source.file_name() else {
            continue;
        };
        let target = to.join(name);
        // Follows a symlink, so a linked file or directory is copied as
        // what it points to.
        let metadata = fs::metadata(&source).map_err(failed("inspect", &source))?;
        if metadata.is_dir() {
            // Only ancestors count: the same directory linked twice side by
            // side is copied twice.
            if ancestors.contains(&identity(&metadata)) {
                return Err(BaselineError::Loop { path: source });
            }
            // `ancestors` holds the baseline and each directory down to
            // `source`'s parent, so its length is `source`'s depth.
            if ancestors.len() > MAX_DEPTH {
                return Err(BaselineError::TooDeep { path: source });
            }
            DirBuilder::new()
                .mode(DIR_MODE)
                .create(&target)
                .map_err(failed("copy", &source))?;
            ancestors.push(identity(&metadata));
            let copied = copy_dir(&source, &target, ancestors);
            ancestors.pop();
            copied?;
        } else if metadata.is_file() {
            let owner_can_run = metadata.permissions().mode() & 0o100 != 0;
            // `create_new` never follows a symlink at the target.
            let mode = if owner_can_run { 0o700 } else { FILE_MODE };
            let mut copy = create_new_file(&target, mode).map_err(failed("copy", &source))?;
            let mut original = File::open(&source).map_err(failed("read", &source))?;
            io::copy(&mut original, &mut copy).map_err(failed("copy", &source))?;
        } else {
            return Err(BaselineError::Unsupported { path: source });
        }
    }
    Ok(())
}

/// Wraps an I/O error from `action` on the baseline's `path`, for use with
/// `map_err`.
fn failed(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> BaselineError {
    move |source| BaselineError::Io {
        action,
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    use crate::test_support::{TestDir, chmod, mode};

    /// A test directory with an empty `baseline/` and an empty `copy/`.
    fn dirs() -> (TestDir, PathBuf, PathBuf) {
        let dir = TestDir::new();
        let (baseline, copy) = (dir.path("baseline"), dir.path("copy"));
        fs::create_dir(&baseline).unwrap();
        fs::create_dir(&copy).unwrap();
        (dir, baseline, copy)
    }

    fn write(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// Every path under `dir`, relative to it, sorted, directories ending
    /// in `/`.
    fn tree(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(current) = pending.pop() {
            for entry in fs::read_dir(&current).unwrap() {
                let path = entry.unwrap().path();
                let relative = path.strip_prefix(dir).unwrap().display().to_string();
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    found.push(format!("{relative}/"));
                    pending.push(path);
                } else {
                    found.push(relative);
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn a_missing_baseline_copies_nothing() {
        let (dir, _, copy) = dirs();
        copy_ok(&dir.path("missing"), &copy);
        assert_eq!(tree(&copy), Vec::<String>::new());
    }

    fn copy_ok(from: &Path, to: &Path) {
        if let Err(error) = super::copy(from, to) {
            panic!("{error}");
        }
    }

    #[test]
    fn files_and_directories_are_copied_owner_only() {
        let (_dir, baseline, copy) = dirs();
        write(&baseline.join("settings.json"), "{}");
        write(&baseline.join("CLAUDE.md"), "@~/dotfiles/CLAUDE.md\n");
        write(&baseline.join("skills/review/SKILL.md"), "review");
        fs::create_dir(baseline.join("agents")).unwrap();

        copy_ok(&baseline, &copy);
        assert_eq!(
            tree(&copy),
            [
                "CLAUDE.md",
                "agents/",
                "settings.json",
                "skills/",
                "skills/review/",
                "skills/review/SKILL.md"
            ]
        );
        assert_eq!(
            fs::read_to_string(copy.join("skills/review/SKILL.md")).unwrap(),
            "review"
        );
        for file in ["settings.json", "CLAUDE.md", "skills/review/SKILL.md"] {
            assert_eq!(mode(&copy.join(file)), 0o600, "{file}");
        }
        for dir in ["agents", "skills", "skills/review"] {
            assert_eq!(mode(&copy.join(dir)), 0o700, "{dir}");
        }
    }

    #[test]
    fn files_the_owner_can_run_stay_runnable() {
        let (_dir, baseline, copy) = dirs();
        for (name, from) in [("run.sh", 0o755), ("own.sh", 0o700), ("read.md", 0o444)] {
            write(&baseline.join(name), "x");
            chmod(&baseline.join(name), from);
        }
        copy_ok(&baseline, &copy);
        assert_eq!(mode(&copy.join("run.sh")), 0o700);
        assert_eq!(mode(&copy.join("own.sh")), 0o700);
        assert_eq!(mode(&copy.join("read.md")), 0o600);
    }

    #[test]
    fn symlinks_are_followed_and_copied_as_what_they_point_to() {
        let (dir, baseline, copy) = dirs();
        write(
            &dir.path("dotfiles/claude/settings.json"),
            "{\"theme\": \"dark\"}",
        );
        write(&dir.path("dotfiles/skills/review/SKILL.md"), "review");
        symlink(
            dir.path("dotfiles/claude/settings.json"),
            baseline.join("settings.json"),
        )
        .unwrap();
        symlink(dir.path("dotfiles/skills"), baseline.join("skills")).unwrap();
        // The baseline itself may be a link, too.
        let linked = dir.path("linked");
        symlink(&baseline, &linked).unwrap();

        copy_ok(&linked, &copy);
        assert_eq!(
            tree(&copy),
            [
                "settings.json",
                "skills/",
                "skills/review/",
                "skills/review/SKILL.md"
            ]
        );
        assert_eq!(
            fs::read_to_string(copy.join("settings.json")).unwrap(),
            "{\"theme\": \"dark\"}"
        );
        assert!(
            fs::symlink_metadata(copy.join("settings.json"))
                .unwrap()
                .is_file()
        );
        assert!(fs::symlink_metadata(copy.join("skills")).unwrap().is_dir());
    }

    #[test]
    fn a_baseline_that_isnt_a_directory_is_an_error() {
        let (dir, _, copy) = dirs();
        write(&dir.path("file"), "x");
        assert!(matches!(
            super::copy(&dir.path("file"), &copy),
            Err(BaselineError::NotADirectory { .. })
        ));
    }

    #[test]
    fn anything_but_files_and_directories_is_an_error() {
        let (_dir, baseline, copy) = dirs();
        let _socket = UnixListener::bind(baseline.join("socket")).unwrap();
        assert!(matches!(
            super::copy(&baseline, &copy),
            Err(BaselineError::Unsupported { .. })
        ));
    }

    #[test]
    fn a_link_to_nothing_is_an_error() {
        let (dir, baseline, copy) = dirs();
        symlink(dir.path("missing"), baseline.join("CLAUDE.md")).unwrap();
        assert!(matches!(
            super::copy(&baseline, &copy),
            Err(BaselineError::Io { .. })
        ));
    }

    #[test]
    fn a_file_that_cant_be_read_is_an_error() {
        let (_dir, baseline, copy) = dirs();
        write(&baseline.join("settings.json"), "{}");
        chmod(&baseline.join("settings.json"), 0o000);
        assert!(matches!(
            super::copy(&baseline, &copy),
            Err(BaselineError::Io { .. })
        ));
    }

    #[test]
    fn nesting_is_limited() {
        let (_dir, baseline, copy) = dirs();
        let deepest =
            (1..=MAX_DEPTH).fold(baseline.clone(), |path, level| path.join(level.to_string()));
        write(&deepest.join("file"), "x");
        copy_ok(&baseline, &copy);

        let (_dir, baseline, copy) = dirs();
        let deepest =
            (1..=MAX_DEPTH + 1).fold(baseline.clone(), |path, level| path.join(level.to_string()));
        fs::create_dir_all(&deepest).unwrap();
        assert!(matches!(
            super::copy(&baseline, &copy),
            Err(BaselineError::TooDeep { .. })
        ));
    }

    #[test]
    fn a_directory_linked_inside_itself_is_an_error() {
        let (_dir, baseline, copy) = dirs();
        write(&baseline.join("skills/review/SKILL.md"), "review");
        symlink(
            baseline.join("skills"),
            baseline.join("skills/review/again"),
        )
        .unwrap();
        assert!(matches!(
            super::copy(&baseline, &copy),
            Err(BaselineError::Loop { .. })
        ));
    }

    #[test]
    fn a_directory_linked_twice_side_by_side_is_copied_twice() {
        let (dir, baseline, copy) = dirs();
        write(&dir.path("shared/SKILL.md"), "shared");
        symlink(dir.path("shared"), baseline.join("one")).unwrap();
        symlink(dir.path("shared"), baseline.join("two")).unwrap();
        copy_ok(&baseline, &copy);
        assert_eq!(
            tree(&copy),
            ["one/", "one/SKILL.md", "two/", "two/SKILL.md"]
        );
    }

    #[test]
    fn errors_name_the_baseline_path_escaped() {
        let (_dir, baseline, copy) = dirs();
        let _socket = UnixListener::bind(baseline.join("so\x1bcket")).unwrap();
        let message = super::copy(&baseline, &copy).unwrap_err().to_string();
        assert!(!message.contains('\x1b'), "{message:?}");
        assert!(message.contains("so\\u{1b}cket"), "{message:?}");
        assert!(message.contains("baseline"), "{message:?}");
    }
}
