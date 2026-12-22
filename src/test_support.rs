//! Helpers shared by the unit tests. Tests never touch the real home
//! directory (R9): they work in fresh directories under the system temp
//! directory.

use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::values::{ContextName, SsoName};
use crate::secret_store::SecretStore;

/// A fresh directory under the system temp directory, removed on drop.
pub struct TestDir(PathBuf);

impl TestDir {
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "hitch-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    /// The directory itself.
    pub fn root(&self) -> &Path {
        &self.0
    }

    /// `relative` inside this directory.
    pub fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A store at `hitch` in a fresh test directory. Keep the `TestDir` alive
/// while using the store.
pub fn store() -> (TestDir, SecretStore) {
    let dir = TestDir::new();
    let store = SecretStore::open(&dir.path("hitch")).unwrap();
    (dir, store)
}

/// An environment lookup that finds only `pairs`, for code that takes its
/// environment as a function.
pub fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.into())
    }
}

/// The permission bits of `path`, without following a symlink.
pub fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

pub fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A relative path to `path` from any working directory: enough `..` to
/// reach `/`, then `path`.
pub fn relative_from_anywhere(path: &Path) -> String {
    let path = path.to_str().unwrap().trim_start_matches('/');
    format!("{}{path}", "../".repeat(64))
}

pub fn context(name: &str) -> ContextName {
    ContextName::parse(name).unwrap()
}

pub fn sso(name: &str) -> SsoName {
    SsoName::parse(name).unwrap()
}

/// Command-line arguments.
pub fn os(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

/// The value of the `credential_process` line in a generated AWS config.
pub fn credential_process_line(aws_config: &str) -> &str {
    aws_config
        .lines()
        .find_map(|line| line.strip_prefix("credential_process = "))
        .unwrap()
}

/// Splits a command line the way a POSIX shell or Python's `shlex.split`
/// does, for lines with no `\`, `$`, `` ` `` or `'`, which callers must rule
/// out first.
pub fn split_command_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_default();
            }
            ' ' if !quoted => words.extend(word.take()),
            c => word.get_or_insert_default().push(c),
        }
    }
    assert!(!quoted, "unterminated quote in {line:?}");
    words.extend(word);
    words
}
