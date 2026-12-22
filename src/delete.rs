//! Deleting a context (ADR-024): its tables in the config file, then its
//! directory under the data root, once the person confirms.
//!
//! The config file is changed first. Once the context is gone from it, no
//! new `hitch creds` can act for the context. If the directory then can't
//! be moved aside, it stays where it was, and running `hitch context
//! delete` again deletes it. If it was moved but not all of it could be
//! deleted, the error names the hidden directory left, to delete by hand.

use std::error::Error;
use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Duration;

use crate::config::values::ContextName;
use crate::config::{edit, file};
use crate::creds;
use crate::paths::layout;
use crate::secret_store::SecretStore;
use crate::setup::confirm;

type Result<T, E = Box<dyn Error>> = std::result::Result<T, E>;

/// What deleting a context uses from outside.
pub struct Delete<'a> {
    /// The config file to remove the context from.
    pub config_file: &'a Path,
    pub store: &'a SecretStore,
    /// How long to wait for a `hitch creds` that holds the context's lock.
    pub lock_wait: Duration,
    /// Where the answer comes from.
    pub input: &'a mut dyn BufRead,
    /// Where the question goes.
    pub output: &'a mut dyn Write,
}

/// Says what deleting context `name` removes, asks to confirm, then
/// removes it from the config file, whose text was `text` when it was read
/// (`None`: there was no file), and deletes its directory. A context that
/// is only in one of the two places is deleted from that one.
pub fn delete_context(
    delete: &mut Delete<'_>,
    name: &ContextName,
    text: Option<&str>,
) -> Result<()> {
    let path = delete.config_file;
    let old_text = text.unwrap_or_default();
    let in_config = file::parse(path, old_text)?.context(name).is_some();
    let context_dir = layout::context_dir(name);
    let dir = delete.store.existing_dir(&context_dir)?;
    if !in_config && dir.is_none() {
        let dir = context_dir.under(delete.store.root());
        return Err(format!(
            "there is no context \"{name}\" in {path:?}, and no directory {dir:?}"
        )
        .into());
    }

    let output = &mut *delete.output;
    writeln!(output, "hitch: deleting context \"{name}\" removes:")?;
    if in_config {
        writeln!(output, "  its tables in {path:?}")?;
    }
    if let Some(dir) = &dir {
        writeln!(
            output,
            "  {dir:?}, with its Claude Code sessions, memories and settings"
        )?;
    }
    // Without the context in the config, `hitch <name> claude` would offer
    // to set it up instead.
    let listing = if in_config {
        format!(" (hitch {name} claude agents)")
    } else {
        String::new()
    };
    writeln!(
        output,
        "hitch: stop its sessions first, background ones included{listing}; \
         this can't be undone"
    )?;
    if !confirm(
        delete.input,
        output,
        &format!("Delete context \"{name}\"? [y/N] "),
    )? {
        return Err(format!("context \"{name}\" was not deleted").into());
    }

    if in_config {
        let (new_text, _) = edit::remove(old_text, name).map_err(|error| {
            format!("could not remove context \"{name}\" from the config file {path:?}: {error}")
        })?;
        file::replace(path, text, &new_text)?;
        writeln!(output, "hitch: removed context \"{name}\" from {path:?}")?;
    }
    if let Some(dir) = dir
        && creds::delete_context(delete.store, name, delete.lock_wait)?
    {
        writeln!(output, "hitch: deleted {dir:?}")?;
    }
    Ok(())
}
