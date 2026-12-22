//! Private files under hitch's data root (requirement R3).
//!
//! This uses only the standard library, which has no `O_NOFOLLOW` and no
//! `getuid`, so the protections are built from what std does offer:
//!
//! - **Writes** go to a new temporary file created with `create_new`
//!   (`O_CREAT | O_EXCL`, which never follows a symlink), then are renamed into
//!   place. A rename replaces a symlink at the final name instead of following it.
//! - **Reads and lock files** are checked with `lstat` before opening, so a
//!   symlink, a non-regular file or an insecure file is refused.
//! - **Ownership** is enforced through permissions: every directory and file
//!   must have no group or other permission bits. A file only its owner can
//!   access, which hitch is able to open, belongs to hitch's user (or root).
//!
//! Only the data root and what is below it are checked. The root's ancestors
//! may be symlinks (on macOS, `/var` is one). Races by another process running
//! as the same user are out of scope (ADR-002).
//!
//! Two of its primitives are shared with code that works outside the data
//! root (the config file, the baseline copy and the settings check):
//! creating a file with its mode set as it is created, and a read capped at
//! `MAX_FILE_SIZE`.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::paths::{DataPath, LockPath};

/// Mode for files hitch creates: owner read and write only.
pub(crate) const FILE_MODE: u32 = 0o600;

/// Mode for directories hitch creates: owner only.
pub(crate) const DIR_MODE: u32 = 0o700;

/// Permission bits that give group or other users any access.
const GROUP_OR_OTHER: u32 = 0o077;

/// The largest file hitch reads. Its own files are a few kilobytes at most.
pub(crate) const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// How often [`SecretStore::lock`] retries a held lock.
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Distinguishes temporary files written at the same time by one process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// hitch's private data root.
#[derive(Debug)]
pub struct SecretStore {
    root: PathBuf,
}

/// Why a store operation failed. Never contains file contents.
#[derive(Debug)]
pub enum StoreError {
    /// An I/O operation failed.
    Io {
        action: &'static str,
        path: PathBuf,
        source: io::Error,
    },
    /// The path is a symlink.
    Symlink { path: PathBuf },
    /// The path isn't the expected kind of file system object.
    WrongType {
        path: PathBuf,
        expected: &'static str,
    },
    /// Group or other users have permissions on the path.
    Insecure { path: PathBuf, mode: u32 },
    /// The file is larger than any file hitch writes.
    TooLarge { path: PathBuf },
    /// Another process held the lock for longer than the caller would wait.
    LockTimeout { path: PathBuf },
    /// A directory being deleted was moved to `path`, a hidden name beside
    /// it, but not all of it could be deleted.
    PartlyDeleted { path: PathBuf, source: io::Error },
}

impl StoreError {
    /// Wraps an I/O error from `action` on `path`, for use with `map_err`.
    fn io(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> Self {
        move |source| Self::Io {
            action,
            path: path.to_path_buf(),
            source,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Paths are shown with `{:?}`, which escapes control characters.
        match self {
            Self::Io {
                action,
                path,
                source,
            } => write!(f, "could not {action} {path:?}: {source}"),
            Self::Symlink { path } => {
                write!(f, "refusing to use {path:?}: it is a symlink")
            }
            Self::WrongType { path, expected } => {
                write!(f, "refusing to use {path:?}: it is not a {expected}")
            }
            Self::Insecure { path, mode } => write!(
                f,
                "refusing to use {path:?}: its permissions ({mode:o}) let other users access it; \
                 run chmod go-rwx on it"
            ),
            Self::TooLarge { path } => write!(
                f,
                "refusing to read {path:?}: it is larger than {MAX_FILE_SIZE} bytes"
            ),
            Self::LockTimeout { path } => write!(
                f,
                "timed out waiting for {path:?}, which another hitch process is holding"
            ),
            Self::PartlyDeleted { path, source } => write!(
                f,
                "could not delete everything in {path:?}: {source}; \
                 hitch won't find it again, so delete it by hand"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl SecretStore {
    /// Opens the data root at `root`, creating it and any missing parents
    /// with owner-only permissions.
    pub fn open(root: &Path) -> Result<Self, StoreError> {
        // The XDG spec asks for missing base directories to be created 0700.
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(root)
            .map_err(StoreError::io("create", root))?;
        check_private(root, Kind::Directory)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// The data root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Writes `contents` to `file`, replacing it atomically, creating missing
    /// directories on the way. The file is owner-only.
    pub fn write(&self, file: &DataPath, contents: &[u8]) -> Result<(), StoreError> {
        let dir = self.ensure_dirs(file.dirs())?;
        let target = dir.join(file.name());
        let temp = staging_path(&dir, file.name());
        let result = create_private_file(&temp)
            .and_then(|mut handle| {
                handle.write_all(contents)?;
                handle.sync_all()
            })
            .map_err(StoreError::io("write", &target))
            // Renaming replaces whatever is at `target`, including a symlink,
            // rather than writing through it.
            .and_then(|()| fs::rename(&temp, &target).map_err(StoreError::io("replace", &target)));
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    /// Creates the directory `dir` and any missing parents owner-only, or
    /// checks them if they exist. Returns its full path.
    pub fn ensure_dir(&self, dir: &DataPath) -> Result<PathBuf, StoreError> {
        self.ensure_dirs(dir.components())
    }

    /// The directory `dir`, checked as [`ensure_dir`](Self::ensure_dir)
    /// checks it, or `None` if it or a directory above it doesn't exist.
    /// Never creates anything.
    pub fn existing_dir(&self, dir: &DataPath) -> Result<Option<PathBuf>, StoreError> {
        self.existing_dirs(dir.components())
    }

    /// Creates the directory `dir` already filled, if it doesn't exist.
    /// `fill` fills a new owner-only directory beside it, which is then
    /// renamed into place, so `dir` never appears part-filled. Returns
    /// whether this call created `dir`. If `dir` exists, or another process
    /// creates it first, it is checked as [`ensure_dir`](Self::ensure_dir)
    /// checks it and what `fill` made is deleted. Missing parents are
    /// created owner-only.
    pub fn create_dir_with<E: From<StoreError>>(
        &self,
        dir: &DataPath,
        fill: impl FnOnce(&Path) -> Result<(), E>,
    ) -> Result<bool, E> {
        let parent = self.ensure_dirs(dir.dirs())?;
        let target = parent.join(dir.name());
        if inspect(&target, Kind::Directory)?.is_some() {
            return Ok(false);
        }
        let staging = staging_path(&parent, dir.name());
        DirBuilder::new()
            .mode(DIR_MODE)
            .create(&staging)
            .map_err(StoreError::io("create", &staging))?;
        let result = check_private(&staging, Kind::Directory)
            .map_err(E::from)
            .and_then(|()| fill(&staging))
            .and_then(|()| match fs::rename(&staging, &target) {
                Ok(()) => Ok(true),
                // Another process created it first. Theirs is kept, after the
                // same checks: a symlink or a file there is refused.
                Err(error) => match inspect(&target, Kind::Directory)? {
                    Some(_) => Ok(false),
                    None => Err(StoreError::io("create", &target)(error).into()),
                },
            });
        if !matches!(result, Ok(true)) {
            // Deletes what `fill` made; a symlink inside is deleted itself,
            // never followed.
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }

    /// Reads `file`, or returns `None` if it or a directory above it doesn't
    /// exist. Never creates anything.
    pub fn read(&self, file: &DataPath) -> Result<Option<Secret>, StoreError> {
        let Some(mut path) = self.existing_dirs(file.dirs())? else {
            return Ok(None);
        };
        path.push(file.name());
        // Checked with `lstat` first, so a symlink is refused, not followed.
        let Some(metadata) = inspect(&path, Kind::File)? else {
            return Ok(None);
        };
        let handle = File::open(&path).map_err(StoreError::io("open", &path))?;
        match read_capped(handle, metadata.len()).map_err(StoreError::io("read", &path))? {
            Some(contents) => Ok(Some(Secret(contents))),
            None => Err(StoreError::TooLarge { path }),
        }
    }

    /// Deletes `file` if it exists. A symlink is deleted itself, never its
    /// target. Lock files are a separate type and can't be deleted.
    pub fn remove(&self, file: &DataPath) -> Result<(), StoreError> {
        let Some(mut path) = self.existing_dirs(file.dirs())? else {
            return Ok(());
        };
        path.push(file.name());
        // `remove_file` deletes a symlink itself rather than following it.
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                Err(StoreError::io("delete", &path)(error))
            }
            _ => Ok(()),
        }
    }

    /// Deletes the directory `dir` and everything in it, if it exists.
    /// Returns whether it did. `dir` and the directories above it are
    /// checked as [`ensure_dir`](Self::ensure_dir) checks them, so a
    /// symlink at `dir` is refused. Below it nothing is checked or
    /// followed: a symlink inside is deleted itself, never its target.
    ///
    /// `dir` is first renamed to a hidden name beside it, so it disappears
    /// at once, and a deletion that fails part way leaves nothing at `dir`.
    /// The error, [`StoreError::PartlyDeleted`], names the hidden directory,
    /// which nothing in hitch finds again.
    ///
    /// Lock files inside are deleted too, which ADR-012 otherwise forbids,
    /// so this is only for a directory no process will use again, deleted
    /// with its locks held (ADR-024).
    pub fn remove_dir(&self, dir: &DataPath) -> Result<bool, StoreError> {
        let Some(path) = self.existing_dir(dir)? else {
            return Ok(false);
        };
        let staging = staging_path(path.parent().unwrap_or(&self.root), dir.name());
        fs::rename(&path, &staging).map_err(StoreError::io("move", &path))?;
        // Doesn't follow symlinks, at the top or below.
        fs::remove_dir_all(&staging).map_err(|source| StoreError::PartlyDeleted {
            path: staging.clone(),
            source,
        })?;
        Ok(true)
    }

    /// Takes the exclusive lock `lock` if it is free, without waiting. The
    /// lock is held until the guard is dropped.
    pub fn try_lock(&self, lock: &LockPath) -> Result<Option<LockGuard>, StoreError> {
        let (path, file) = self.open_lock_file(lock)?;
        Ok(try_lock_file(&file, &path)?.then(|| LockGuard { _file: file }))
    }

    /// Takes the exclusive lock `lock`, waiting up to `wait` for another
    /// process to release it.
    pub fn lock(&self, lock: &LockPath, wait: Duration) -> Result<LockGuard, StoreError> {
        let deadline = Instant::now() + wait;
        let (path, file) = self.open_lock_file(lock)?;
        loop {
            if try_lock_file(&file, &path)? {
                return Ok(LockGuard { _file: file });
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(StoreError::LockTimeout { path });
            }
            thread::sleep(LOCK_POLL_INTERVAL.min(deadline - now));
        }
    }

    /// Opens the lock file, creating it owner-only if it doesn't exist. An
    /// existing lock file must pass the same checks as any private file.
    fn open_lock_file(&self, lock: &LockPath) -> Result<(PathBuf, File), StoreError> {
        let lock = lock.path();
        let mut path = self.ensure_dirs(lock.dirs())?;
        path.push(lock.name());
        // Two processes may race to create it; the loser checks the winner's file.
        for _ in 0..3 {
            if inspect(&path, Kind::File)?.is_some() {
                let file = File::open(&path).map_err(StoreError::io("open", &path))?;
                return Ok((path, file));
            }
            match create_private_file(&path) {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(StoreError::io("create", &path)(error)),
            }
        }
        Err(StoreError::io("open", &path)(io::Error::other(
            "the lock file kept appearing and disappearing",
        )))
    }

    /// Checks the root and every directory in `dirs` below it, creating
    /// missing ones owner-only. Returns the deepest.
    fn ensure_dirs(
        &self,
        dirs: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> Result<PathBuf, StoreError> {
        let mut path = self.root.clone();
        check_private(&path, Kind::Directory)?;
        for name in dirs {
            path.push(name);
            if inspect(&path, Kind::Directory)?.is_none() {
                match DirBuilder::new().mode(DIR_MODE).create(&path) {
                    // Another process may have just created it; it is
                    // checked below either way.
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(StoreError::io("create", &path)(error)),
                }
                check_private(&path, Kind::Directory)?;
            }
        }
        Ok(path)
    }

    /// Checks the root and every directory in `dirs` below it, or returns
    /// `None` if one doesn't exist.
    fn existing_dirs(
        &self,
        dirs: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> Result<Option<PathBuf>, StoreError> {
        let mut path = self.root.clone();
        check_private(&path, Kind::Directory)?;
        for name in dirs {
            path.push(name);
            if inspect(&path, Kind::Directory)?.is_none() {
                return Ok(None);
            }
        }
        Ok(Some(path))
    }
}

/// A held lock, released when dropped.
#[derive(Debug)]
pub struct LockGuard {
    _file: File,
}

/// The contents of a private file. Its `Debug` output is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// The contents.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The kind of file system object a path must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Directory,
    File,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "regular file",
        }
    }

    fn matches(self, file_type: fs::FileType) -> bool {
        match self {
            Self::Directory => file_type.is_dir(),
            Self::File => file_type.is_file(),
        }
    }
}

/// A temporary name beside `name` in `dir`, unique to this process and
/// call. A plain name never starts with `.`, so this can't be another path
/// in the store.
fn staging_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Creates a new file only its owner can access. `create_new` fails rather
/// than follow a symlink, and the mode is set as the file is created, so it is
/// never readable by others.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    create_new_file(path, FILE_MODE)
}

/// Creates a new file with permissions `mode`. `create_new` fails rather than
/// follow a symlink, and the mode is set as the file is created.
pub(crate) fn create_new_file(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

/// Reads `file` to the end, or returns `None` if it holds more than
/// [`MAX_FILE_SIZE`] bytes. `len` is the size the caller found, used only to
/// size the buffer; it is capped so a huge file can't force a huge
/// allocation, and `take` bounds the read itself.
pub(crate) fn read_capped(file: File, len: u64) -> io::Result<Option<Vec<u8>>> {
    let mut contents = Vec::with_capacity(len.min(MAX_FILE_SIZE) as usize + 1);
    file.take(MAX_FILE_SIZE + 1).read_to_end(&mut contents)?;
    Ok((contents.len() as u64 <= MAX_FILE_SIZE).then_some(contents))
}

/// Tries to take the exclusive lock on `file`. Returns whether it was taken.
fn try_lock_file(file: &File, path: &Path) -> Result<bool, StoreError> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(error)) => Err(StoreError::io("lock", path)(error)),
    }
}

/// Checks `path` with `lstat`: it must not be a symlink, must be `kind`, and
/// must be owner-only. Returns `None` if it doesn't exist.
fn inspect(path: &Path, kind: Kind) -> Result<Option<fs::Metadata>, StoreError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StoreError::io("inspect", path)(error)),
    };
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(StoreError::Symlink {
            path: path.to_path_buf(),
        });
    }
    if !kind.matches(file_type) {
        return Err(StoreError::WrongType {
            path: path.to_path_buf(),
            expected: kind.name(),
        });
    }
    let mode = metadata.permissions().mode() & 0o7777;
    if mode & GROUP_OR_OTHER != 0 {
        return Err(StoreError::Insecure {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(Some(metadata))
}

/// Like [`inspect`], but `path` must exist.
fn check_private(path: &Path, kind: Kind) -> Result<(), StoreError> {
    match inspect(path, kind)? {
        Some(_) => Ok(()),
        None => Err(StoreError::io("inspect", path)(
            io::ErrorKind::NotFound.into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::ffi::OsString;

    use crate::test_support::{TestDir, chmod, mode, store};

    /// Replaces whatever is at `path` with a symlink to `target`.
    fn replace_with_symlink(path: &Path, target: &Path) {
        fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(target, path).unwrap();
    }

    /// The names in `dir`.
    fn entries(dir: &Path) -> Vec<OsString> {
        fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    fn data_path(components: &[&str]) -> DataPath {
        DataPath::new(components).unwrap()
    }

    /// `sso/work.json`, the file most tests use.
    fn sample() -> DataPath {
        data_path(&["sso", "work.json"])
    }

    fn lock_path() -> LockPath {
        LockPath::new(&["sso", "work.lock"]).unwrap()
    }

    /// Writes the sample file and returns its full path.
    fn write_sample(store: &SecretStore) -> PathBuf {
        store.write(&sample(), b"token").unwrap();
        sample().under(store.root())
    }

    #[test]
    fn open_creates_the_root_and_missing_parents_owner_only() {
        let dir = TestDir::new();
        let root = dir.path("share/hitch");
        SecretStore::open(&root).unwrap();
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&dir.path("share")), 0o700);
    }

    #[test]
    fn open_refuses_a_root_other_users_can_access_and_leaves_it_alone() {
        let dir = TestDir::new();
        let root = dir.path("hitch");
        fs::create_dir(&root).unwrap();
        chmod(&root, 0o750);
        assert_matches!(SecretStore::open(&root), Err(StoreError::Insecure { .. }));
        assert_eq!(mode(&root), 0o750, "permissions were changed");
    }

    #[test]
    fn open_refuses_a_symlinked_root() {
        let dir = TestDir::new();
        let real = dir.path("real");
        fs::create_dir(&real).unwrap();
        chmod(&real, 0o700);
        let link = dir.path("hitch");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_matches!(SecretStore::open(&link), Err(StoreError::Symlink { .. }));
    }

    #[test]
    fn open_refuses_a_root_that_is_a_file() {
        let dir = TestDir::new();
        let root = dir.path("hitch");
        fs::write(&root, b"").unwrap();
        assert_matches!(SecretStore::open(&root), Err(_));
    }

    #[test]
    fn write_then_read_returns_the_contents() {
        let (_dir, store) = store();
        store.write(&sample(), b"token").unwrap();
        assert_eq!(store.read(&sample()).unwrap().unwrap().expose(), b"token");
    }

    #[test]
    fn written_files_and_new_directories_are_owner_only() {
        let (_dir, store) = store();
        let file = data_path(&["contexts", "apollo", "aws", "creds", "default.json"]);
        store.write(&file, b"{}").unwrap();
        assert_eq!(mode(&file.under(store.root())), 0o600);
        for dir in [
            &["contexts"][..],
            &["contexts", "apollo"],
            &["contexts", "apollo", "aws"],
            &["contexts", "apollo", "aws", "creds"],
        ] {
            assert_eq!(mode(&data_path(dir).under(store.root())), 0o700, "{dir:?}");
        }
    }

    #[test]
    fn ensure_dir_creates_the_directory_and_its_parents_owner_only() {
        let (_dir, store) = store();
        let dir = data_path(&["contexts", "apollo", "claude"]);
        let path = store.ensure_dir(&dir).unwrap();
        assert_eq!(path, dir.under(store.root()));
        for components in [
            &["contexts"][..],
            &["contexts", "apollo"],
            &["contexts", "apollo", "claude"],
        ] {
            assert_eq!(
                mode(&data_path(components).under(store.root())),
                0o700,
                "{components:?}"
            );
        }
    }

    #[test]
    fn ensure_dir_accepts_an_existing_private_directory() {
        let (_dir, store) = store();
        let dir = data_path(&["contexts", "apollo", "claude"]);
        store.ensure_dir(&dir).unwrap();
        fs::write(dir.under(store.root()).join("settings.json"), b"{}").unwrap();
        store.ensure_dir(&dir).unwrap();
        assert_eq!(entries(&dir.under(store.root())), ["settings.json"]);
    }

    #[test]
    fn ensure_dir_refuses_an_existing_directory_other_users_can_access() {
        let (_dir, store) = store();
        let dir = data_path(&["contexts", "apollo", "claude"]);
        let path = store.ensure_dir(&dir).unwrap();
        chmod(&path, 0o755);

        assert_matches!(store.ensure_dir(&dir), Err(StoreError::Insecure { .. }));
        assert_eq!(mode(&path), 0o755, "permissions were changed");
    }

    #[test]
    fn ensure_dir_refuses_a_symlinked_directory() {
        let (dir, store) = store();
        let elsewhere = dir.path("elsewhere");
        DirBuilder::new().mode(DIR_MODE).create(&elsewhere).unwrap();
        let claude = data_path(&["contexts", "apollo", "claude"]);
        store
            .ensure_dir(&data_path(&["contexts", "apollo"]))
            .unwrap();
        std::os::unix::fs::symlink(&elsewhere, claude.under(store.root())).unwrap();

        assert_matches!(store.ensure_dir(&claude), Err(StoreError::Symlink { .. }));
    }

    #[test]
    fn ensure_dir_refuses_a_file_in_the_way() {
        let (_dir, store) = store();
        let claude = data_path(&["contexts", "apollo", "claude"]);
        store.write(&claude, b"").unwrap();

        assert_matches!(store.ensure_dir(&claude), Err(StoreError::WrongType { .. }));
    }

    fn claude_dir() -> DataPath {
        data_path(&["contexts", "apollo", "claude"])
    }

    /// Fills nothing; for directories that must not be filled.
    fn never_fill(_: &Path) -> Result<(), StoreError> {
        panic!("filled a directory that exists")
    }

    #[test]
    fn existing_dir_finds_a_directory_without_creating_one() {
        let (_dir, store) = store();
        assert_eq!(store.existing_dir(&claude_dir()).unwrap(), None);
        assert_eq!(entries(store.root()), Vec::<OsString>::new());

        let path = store.ensure_dir(&claude_dir()).unwrap();
        assert_eq!(store.existing_dir(&claude_dir()).unwrap(), Some(path));
    }

    #[test]
    fn existing_dir_refuses_what_ensure_dir_refuses() {
        let (dir, store) = store();
        let path = store.ensure_dir(&claude_dir()).unwrap();
        chmod(&path, 0o755);
        assert_matches!(
            store.existing_dir(&claude_dir()),
            Err(StoreError::Insecure { .. })
        );

        fs::remove_dir(&path).unwrap();
        let elsewhere = dir.path("elsewhere");
        DirBuilder::new().mode(DIR_MODE).create(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_matches!(
            store.existing_dir(&claude_dir()),
            Err(StoreError::Symlink { .. })
        );
    }

    #[test]
    fn create_dir_with_fills_the_directory_before_it_appears() {
        let (_dir, store) = store();
        let target = claude_dir().under(store.root());
        let created = store
            .create_dir_with(&claude_dir(), |staging: &Path| -> Result<(), StoreError> {
                assert_eq!(staging.parent(), target.parent());
                assert_eq!(mode(staging), 0o700);
                assert!(!target.exists());
                fs::write(staging.join("settings.json"), b"{}").unwrap();
                Ok(())
            })
            .unwrap();
        assert!(created);
        assert_eq!(mode(&target), 0o700);
        assert_eq!(entries(&target), ["settings.json"]);
        assert_eq!(entries(target.parent().unwrap()), ["claude"]);
        for components in [&["contexts"][..], &["contexts", "apollo"]] {
            let path = data_path(components).under(store.root());
            assert_eq!(mode(&path), 0o700, "{path:?}");
        }
    }

    #[test]
    fn create_dir_with_leaves_an_existing_directory_alone() {
        let (_dir, store) = store();
        let path = store.ensure_dir(&claude_dir()).unwrap();
        fs::write(path.join("settings.json"), b"{}").unwrap();

        assert!(!store.create_dir_with(&claude_dir(), never_fill).unwrap());
        assert_eq!(entries(&path), ["settings.json"]);
    }

    #[test]
    fn create_dir_with_refuses_an_existing_directory_other_users_can_access() {
        let (_dir, store) = store();
        let path = store.ensure_dir(&claude_dir()).unwrap();
        chmod(&path, 0o755);
        assert_matches!(
            store.create_dir_with(&claude_dir(), never_fill),
            Err(StoreError::Insecure { .. })
        );
    }

    #[test]
    fn create_dir_with_leaves_nothing_when_filling_fails() {
        let (_dir, store) = store();
        let result = store.create_dir_with(&claude_dir(), |staging: &Path| {
            fs::create_dir(staging.join("skills")).unwrap();
            fs::write(staging.join("skills/review.md"), b"x").unwrap();
            Err(StoreError::io("copy", staging)(io::Error::other("failed")))
        });
        assert_matches!(result, Err(StoreError::Io { action: "copy", .. }));
        let parent = data_path(&["contexts", "apollo"]).under(store.root());
        assert_eq!(entries(&parent), Vec::<OsString>::new());
    }

    #[test]
    fn create_dir_with_keeps_a_directory_another_process_created_first() {
        let (_dir, store) = store();
        let target = claude_dir().under(store.root());
        let created = store
            .create_dir_with(&claude_dir(), |staging: &Path| -> Result<(), StoreError> {
                fs::write(staging.join("settings.json"), b"ours").unwrap();
                DirBuilder::new().mode(DIR_MODE).create(&target).unwrap();
                fs::write(target.join("settings.json"), b"theirs").unwrap();
                Ok(())
            })
            .unwrap();
        assert!(!created);
        assert_eq!(fs::read(target.join("settings.json")).unwrap(), b"theirs");
        assert_eq!(entries(target.parent().unwrap()), ["claude"]);
    }

    #[test]
    fn create_dir_with_refuses_a_symlink_another_process_put_in_its_place() {
        let (dir, store) = store();
        let target = claude_dir().under(store.root());
        let elsewhere = dir.path("elsewhere");
        DirBuilder::new().mode(DIR_MODE).create(&elsewhere).unwrap();
        let result = store.create_dir_with(&claude_dir(), |_: &Path| -> Result<(), StoreError> {
            std::os::unix::fs::symlink(&elsewhere, &target).unwrap();
            Ok(())
        });
        assert_matches!(result, Err(StoreError::Symlink { .. }));
        assert_eq!(entries(target.parent().unwrap()), ["claude"]);
        assert_eq!(entries(&elsewhere), Vec::<OsString>::new());
    }

    #[test]
    fn reading_something_missing_returns_none_and_creates_nothing() {
        let (_dir, store) = store();
        let file = data_path(&["contexts", "apollo", "aws", "creds", "default.json"]);
        assert!(store.read(&file).unwrap().is_none());
        assert!(!store.root().join("contexts").exists());
    }

    #[test]
    fn read_refuses_a_symlink() {
        let (dir, store) = store();
        let path = write_sample(&store);
        let elsewhere = dir.path("elsewhere.json");
        fs::write(&elsewhere, b"planted").unwrap();
        chmod(&elsewhere, 0o600);
        replace_with_symlink(&path, &elsewhere);

        assert_matches!(store.read(&sample()), Err(StoreError::Symlink { .. }));
    }

    #[test]
    fn read_refuses_a_file_other_users_can_access() {
        let (_dir, store) = store();
        let path = write_sample(&store);
        chmod(&path, 0o640);

        assert_matches!(store.read(&sample()), Err(StoreError::Insecure { .. }));
    }

    #[test]
    fn read_refuses_something_that_is_not_a_regular_file() {
        let (_dir, store) = store();
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(sample().under(store.root()))
            .unwrap();

        assert_matches!(store.read(&sample()), Err(StoreError::WrongType { .. }));
    }

    #[test]
    fn read_refuses_an_oversized_file() {
        let (_dir, store) = store();
        store
            .write(&sample(), &vec![b'x'; MAX_FILE_SIZE as usize + 1])
            .unwrap();

        assert_matches!(store.read(&sample()), Err(StoreError::TooLarge { .. }));
    }

    #[test]
    fn read_refuses_a_directory_other_users_can_access() {
        let (_dir, store) = store();
        write_sample(&store);
        chmod(&store.root().join("sso"), 0o755);

        assert_matches!(store.read(&sample()), Err(StoreError::Insecure { .. }));
    }

    #[test]
    fn write_replaces_a_planted_symlink_instead_of_writing_through_it() {
        let (dir, store) = store();
        let path = write_sample(&store);
        let outside = dir.path("world-readable.json");
        fs::write(&outside, b"").unwrap();
        replace_with_symlink(&path, &outside);

        store.write(&sample(), b"new token").unwrap();

        assert_eq!(
            fs::read(&outside).unwrap(),
            b"",
            "wrote through the symlink"
        );
        assert!(
            !fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(mode(&path), 0o600);
    }

    #[test]
    fn write_overwrites_and_leaves_no_temporary_files() {
        let (_dir, store) = store();
        store.write(&sample(), b"first").unwrap();
        store.write(&sample(), b"second").unwrap();

        assert_eq!(store.read(&sample()).unwrap().unwrap().expose(), b"second");
        assert_eq!(entries(&store.root().join("sso")), ["work.json"]);
    }

    #[test]
    fn write_refuses_a_directory_other_users_can_access() {
        let (_dir, store) = store();
        write_sample(&store);
        chmod(&store.root().join("sso"), 0o755);

        assert_matches!(
            store.write(&sample(), b"token"),
            Err(StoreError::Insecure { .. })
        );
    }

    #[test]
    fn write_refuses_a_symlinked_directory() {
        let (dir, store) = store();
        let elsewhere = dir.path("elsewhere");
        DirBuilder::new().mode(DIR_MODE).create(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, store.root().join("sso")).unwrap();

        assert_matches!(
            store.write(&sample(), b"token"),
            Err(StoreError::Symlink { .. })
        );
        assert!(!elsewhere.join("work.json").exists());
    }

    #[test]
    fn a_failed_write_leaves_no_temporary_file() {
        let (_dir, store) = store();
        // A non-empty directory at the target makes the rename fail.
        DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(sample().under(store.root()).join("blocker"))
            .unwrap();

        assert_matches!(store.write(&sample(), b"token"), Err(_));
        assert_eq!(
            entries(&store.root().join("sso")),
            ["work.json"],
            "a temporary file was left behind"
        );
    }

    fn context_dir() -> DataPath {
        data_path(&["contexts", "apollo"])
    }

    /// A context directory as hitch and Claude Code leave it: a lock file,
    /// a cache file, and a directory Claude Code created `0755`.
    fn fill_context_dir(store: &SecretStore) -> PathBuf {
        let lock = LockPath::new(&["contexts", "apollo", "aws", "creds", "default.lock"]).unwrap();
        drop(store.lock(&lock, Duration::ZERO).unwrap());
        let cache = data_path(&["contexts", "apollo", "aws", "creds", "default.json"]);
        store.write(&cache, b"credentials").unwrap();
        let projects = store
            .ensure_dir(&data_path(&["contexts", "apollo", "claude", "projects"]))
            .unwrap();
        chmod(&projects, 0o755);
        fs::write(projects.join("session.jsonl"), b"project work").unwrap();
        context_dir().under(store.root())
    }

    #[test]
    fn remove_dir_deletes_the_directory_and_everything_in_it() {
        let (_dir, store) = store();
        let path = fill_context_dir(&store);

        assert!(store.remove_dir(&context_dir()).unwrap());
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "{path:?} is still there"
        );
        assert_eq!(
            entries(path.parent().unwrap()),
            Vec::<OsString>::new(),
            "something was left beside it"
        );
    }

    #[test]
    fn remove_dir_of_a_missing_directory_creates_nothing() {
        let (_dir, store) = store();
        assert!(!store.remove_dir(&context_dir()).unwrap());
        assert_eq!(entries(store.root()), Vec::<OsString>::new());
    }

    #[test]
    fn remove_dir_deletes_symlinks_inside_never_their_targets() {
        let (dir, store) = store();
        let path = fill_context_dir(&store);
        let outside = dir.path("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep.txt"), b"keep me").unwrap();
        std::os::unix::fs::symlink(&outside, path.join("claude/linked-dir")).unwrap();
        std::os::unix::fs::symlink(outside.join("keep.txt"), path.join("claude/linked-file"))
            .unwrap();

        assert!(store.remove_dir(&context_dir()).unwrap());
        assert!(fs::symlink_metadata(&path).is_err());
        assert_eq!(fs::read(outside.join("keep.txt")).unwrap(), b"keep me");
    }

    #[test]
    fn remove_dir_refuses_a_symlinked_or_shared_directory() {
        let (dir, store) = store();
        let path = fill_context_dir(&store);
        chmod(&path, 0o755);
        assert_matches!(
            store.remove_dir(&context_dir()),
            Err(StoreError::Insecure { .. })
        );
        assert!(path.join("claude").exists());

        let elsewhere = dir.path("elsewhere");
        fs::rename(&path, &elsewhere).unwrap();
        chmod(&elsewhere, 0o700);
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert_matches!(
            store.remove_dir(&context_dir()),
            Err(StoreError::Symlink { .. })
        );
        assert!(elsewhere.join("claude").exists());
    }

    #[test]
    fn a_failed_remove_dir_leaves_nothing_at_the_directory() {
        let (_dir, store) = store();
        let path = fill_context_dir(&store);
        let stuck = path.join("claude/projects");
        chmod(&stuck, 0o500);

        let result = store.remove_dir(&context_dir());
        let parent = path.parent().unwrap();
        let left = entries(parent);
        for name in &left {
            chmod(&parent.join(name).join("claude/projects"), 0o700);
        }
        assert_matches!(
            result,
            Err(StoreError::PartlyDeleted { path, .. }) if left.iter().any(|name| parent.join(name) == path)
        );
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "{path:?} is still there"
        );
        assert_eq!(left.len(), 1, "{left:?}");
    }

    #[test]
    fn remove_deletes_a_file_and_ignores_a_missing_one() {
        let (_dir, store) = store();
        let path = write_sample(&store);
        store.remove(&sample()).unwrap();
        assert!(!path.exists());
        store.remove(&sample()).unwrap();
        store
            .remove(&data_path(&["contexts", "apollo", "aws", "config"]))
            .unwrap();
    }

    #[test]
    fn remove_deletes_a_symlink_not_its_target() {
        let (dir, store) = store();
        let path = write_sample(&store);
        let target = dir.path("target.json");
        fs::write(&target, b"keep me").unwrap();
        replace_with_symlink(&path, &target);

        store.remove(&sample()).unwrap();
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "the symlink is still there"
        );
        assert_eq!(fs::read(&target).unwrap(), b"keep me");
    }

    #[test]
    fn remove_refuses_a_directory_other_users_can_access() {
        let (_dir, store) = store();
        let path = write_sample(&store);
        chmod(&store.root().join("sso"), 0o755);

        assert_matches!(store.remove(&sample()), Err(StoreError::Insecure { .. }));
        assert!(path.exists());
    }

    #[test]
    fn secret_debug_output_is_redacted() {
        let (_dir, store) = store();
        write_sample(&store);
        let secret = store.read(&sample()).unwrap().unwrap();
        // Exact match: a derived `Debug` would print the bytes as numbers,
        // which a substring check for the text would miss.
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    }

    #[test]
    fn errors_escape_control_characters_in_paths() {
        let dir = TestDir::new();
        let root = dir.path("bad\u{1b}[31m");
        fs::create_dir(&root).unwrap();
        chmod(&root, 0o755);
        let message = SecretStore::open(&root).unwrap_err().to_string();
        assert!(!message.contains('\u{1b}'), "{message:?}");
    }

    #[test]
    fn the_root_is_checked_again_on_every_use() {
        let (_dir, store) = store();
        write_sample(&store);
        chmod(store.root(), 0o755);

        assert_matches!(store.read(&sample()), Err(StoreError::Insecure { .. }));
    }

    #[test]
    fn a_lock_is_exclusive_until_its_guard_is_dropped() {
        let (_dir, store) = store();
        let guard = store.try_lock(&lock_path()).unwrap();
        assert!(guard.is_some(), "a free lock wasn't taken");
        assert!(
            store.try_lock(&lock_path()).unwrap().is_none(),
            "a held lock was taken twice"
        );
        drop(guard);
        assert!(
            store.try_lock(&lock_path()).unwrap().is_some(),
            "a released lock wasn't taken"
        );
    }

    #[test]
    fn lock_files_are_owner_only_and_kept_after_release() {
        let (_dir, store) = store();
        drop(store.try_lock(&lock_path()).unwrap());
        assert_eq!(mode(&lock_path().path().under(store.root())), 0o600);
    }

    #[test]
    fn lock_waits_up_to_the_given_time_and_then_fails() {
        let (_dir, store) = store();
        let held = store.try_lock(&lock_path()).unwrap();
        let started = Instant::now();
        assert_matches!(
            store.lock(&lock_path(), Duration::from_millis(200)),
            Err(StoreError::LockTimeout { .. })
        );
        assert!(started.elapsed() >= Duration::from_millis(200));
        drop(held);
        assert!(store.lock(&lock_path(), Duration::from_millis(200)).is_ok());
    }

    #[test]
    fn lock_refuses_a_symlinked_or_insecure_lock_file() {
        let (dir, store) = store();
        drop(store.try_lock(&lock_path()).unwrap());
        let path = lock_path().path().under(store.root());

        chmod(&path, 0o644);
        assert_matches!(
            store.try_lock(&lock_path()),
            Err(StoreError::Insecure { .. })
        );

        let elsewhere = dir.path("elsewhere.lock");
        fs::write(&elsewhere, b"").unwrap();
        chmod(&elsewhere, 0o600);
        replace_with_symlink(&path, &elsewhere);
        assert_matches!(
            store.try_lock(&lock_path()),
            Err(StoreError::Symlink { .. })
        );
    }

    #[test]
    fn concurrent_first_use_of_a_lock_and_its_directories_succeeds() {
        // The race is timing-dependent, so it is repeated on fresh paths to
        // make a missed failure unlikely.
        const THREADS: usize = 16;
        const ROUNDS: usize = 20;
        let (_dir, store) = store();
        for round in 0..ROUNDS {
            let context = format!("ctx{round}");
            let lock =
                LockPath::new(&["contexts", &context, "aws", "creds", "default.lock"]).unwrap();
            let barrier = std::sync::Barrier::new(THREADS);
            let results: Vec<_> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            store.try_lock(&lock).map(|guard| guard.is_some())
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            for result in &results {
                assert!(result.is_ok(), "round {round}: {result:?}");
            }
        }
    }
}
