//! hitch: start AI coding agents with a per-context config directory and AWS identity.
//!
//! Comments cite decisions as ADR-NNN and security requirements as R1, R2,
//! ...; both are in `docs/project_notes/decisions.md`, the requirements in
//! ADR-002.

pub mod aws_cli;
pub mod baseline;
pub mod claude_settings;
pub mod cli;
pub mod config;
pub mod creds;
pub mod delete;
pub mod env;
pub mod harness;
pub mod launch;
pub mod paths;
pub mod secret_store;
pub mod setup;
pub mod sha1;
pub mod sso_cache;
pub mod time;

#[cfg(test)]
mod test_support;
