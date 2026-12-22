//! The harness's environment (ADR-005 and requirement R5).
//!
//! The environment goes in as a map and comes out as a map: nothing here reads
//! or changes the process environment.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::Path;

use crate::config::Context;
use crate::config::values::ContextName;
use crate::paths::layout;

/// Removed for every context: variables that choose Claude Code's config
/// directory or backend, or turn off its auth.
const REMOVED_NAMES: &[&str] = &["CLAUDE_CONFIG_DIR"];
const REMOVED_PREFIXES: &[&str] = &["CLAUDE_CODE_USE_", "CLAUDE_CODE_SKIP_"];

/// Removed for Bedrock contexts: variables that could choose another AWS
/// identity, endpoint or model backend. Matched by prefix, so variables AWS or
/// Claude Code add later are removed too. `SMITHY_` covers
/// `SMITHY_CLIENT_SDK_CUSTOM_PARTITION`, which AWS's Rust SDK reads to decide
/// its endpoint domains; a tool the harness starts may be built on it.
const BEDROCK_REMOVED_PREFIXES: &[&str] = &["AWS_", "ANTHROPIC_", "SMITHY_"];

/// Kept for Bedrock contexts despite its prefix: it only adds trusted
/// certificates, which corporate proxies need.
const BEDROCK_KEPT: &str = "AWS_CA_BUNDLE";

/// Set for Bedrock contexts unless the context's env table sets it: routes
/// Claude Code's default models through `global.` inference profiles, which
/// AWS prices about 10% below geographic ones such as `us.`.
const REGION_PREFIX: &str = "ANTHROPIC_BEDROCK_REGION_PREFIX";
const DEFAULT_REGION_PREFIX: &str = "global";

/// Environment variables, by name. Values may be secrets (an inherited API
/// key, or a value from a context's env table), so `Debug` shows names only.
#[derive(PartialEq, Eq)]
pub struct Environment(BTreeMap<OsString, OsString>);

impl Environment {
    /// All variables, sorted by name.
    pub fn iter(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.0
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
    }
}

impl FromIterator<(OsString, OsString)> for Environment {
    fn from_iter<I: IntoIterator<Item = (OsString, OsString)>>(iter: I) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl fmt::Debug for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Environment")
            .field(&self.0.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The harness's environment for context `name`: `inherited` with the
/// variables hitch manages removed, then hitch's settings, then the
/// context's env table. `data_root` is hitch's data directory.
pub fn build(
    inherited: impl IntoIterator<Item = (OsString, OsString)>,
    name: &ContextName,
    context: &Context,
    data_root: &Path,
) -> Environment {
    let bedrock = context.aws.as_ref();
    let mut env: BTreeMap<OsString, OsString> = inherited
        .into_iter()
        .filter(|(name, _)| !is_removed(name.as_encoded_bytes(), bedrock.is_some()))
        .collect();

    let mut set = |name: &str, value: &OsStr| {
        env.insert(name.into(), value.to_owned());
    };
    set(
        "CLAUDE_CONFIG_DIR",
        layout::claude_config_dir(name).under(data_root).as_os_str(),
    );
    set("HITCH_CONTEXT", name.as_str().as_ref());
    if let Some(aws) = bedrock {
        set("CLAUDE_CODE_USE_BEDROCK", "1".as_ref());
        set(
            "AWS_CONFIG_FILE",
            layout::aws_config(name).under(data_root).as_os_str(),
        );
        set(
            "AWS_SHARED_CREDENTIALS_FILE",
            layout::aws_credentials(name).under(data_root).as_os_str(),
        );
        set("AWS_REGION", aws.region.as_str().as_ref());
        set(REGION_PREFIX, DEFAULT_REGION_PREFIX.as_ref());
    }
    // The config loader has already refused any name hitch removes or sets,
    // apart from the region prefix, which the env table may override;
    // `a_context_env_table_cant_set_what_hitch_removes_or_sets` checks that.
    for (name, value) in &context.env {
        set(name.as_str(), value.as_str().as_ref());
    }
    Environment(env)
}

/// Whether an inherited variable is removed. Names are compared as bytes, so
/// a name that isn't UTF-8 is still matched by its prefix.
fn is_removed(name: &[u8], bedrock: bool) -> bool {
    let has_prefix = |prefixes: &[&str]| {
        prefixes
            .iter()
            .any(|prefix| name.starts_with(prefix.as_bytes()))
    };
    REMOVED_NAMES
        .iter()
        .any(|removed| name == removed.as_bytes())
        || has_prefix(REMOVED_PREFIXES)
        || bedrock && has_prefix(BEDROCK_REMOVED_PREFIXES) && name != BEDROCK_KEPT.as_bytes()
}

/// Whether hitch removes or sets `name` for every context: what it removes
/// for a dev context, `CLAUDE_CONFIG_DIR`, and its own `HITCH_*` variables.
/// A dev context's Claude Code settings may not set these (ADR-022).
pub(crate) fn managed_in_every_context(name: &str) -> bool {
    name.starts_with("HITCH_") || is_removed(name.as_bytes(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::config::values::EnvName;
    use std::os::unix::ffi::OsStrExt;

    const CONFIG: &str = r#"
[sso.work]
start_url = "https://example.awsapps.com/start"
region = "us-east-1"

[contexts.apollo.aws]
sso = "work"
account_id = "111122223333"
role_name = "ApolloAgent"
region = "us-west-2"

[contexts.apollo.env]
ANTHROPIC_MODEL = "apollo-model"
EDITOR = "apollo-editor"

[contexts.galileo.aws]
sso = "work"
account_id = "111122223333"
role_name = "GalileoAgent"
region = "us-east-1"

[contexts.galileo.env]
ANTHROPIC_BEDROCK_REGION_PREFIX = "us"

[contexts.dev]

[contexts.dev.env]
EDITOR = "dev-editor"
"#;

    const DATA_ROOT: &str = "/data/hitch";

    /// Builds the environment for `context` from `inherited`.
    fn build_for(context: &str, inherited: &[(&[u8], &[u8])]) -> Environment {
        let config = Config::parse(CONFIG).unwrap();
        let name = ContextName::parse(context).unwrap();
        build(
            inherited.iter().map(|(name, value)| (os(name), os(value))),
            &name,
            config.context(&name).unwrap(),
            Path::new(DATA_ROOT),
        )
    }

    fn os(bytes: &[u8]) -> OsString {
        OsStr::from_bytes(bytes).to_owned()
    }

    fn environment(pairs: &[(&[u8], &[u8])]) -> Environment {
        pairs
            .iter()
            .map(|(name, value)| (os(name), os(value)))
            .collect()
    }

    /// Variables that choose Claude Code's config directory or backend, or
    /// turn off its auth. Removed for every context.
    const CLAUDE_MANAGED: &[(&[u8], &[u8])] = &[
        (b"CLAUDE_CONFIG_DIR", b"/home/u/.claude-other"),
        (b"CLAUDE_CODE_USE_BEDROCK", b"1"),
        (b"CLAUDE_CODE_USE_VERTEX", b"1"),
        (b"CLAUDE_CODE_SKIP_BEDROCK_AUTH", b"1"),
    ];

    /// Variables that choose an AWS identity, endpoint or model backend.
    /// Removed for Bedrock contexts only.
    const BACKEND: &[(&[u8], &[u8])] = &[
        (b"AWS_PROFILE", b"project"),
        (b"AWS_ACCESS_KEY_ID", b"AKIAEXAMPLE"),
        (b"AWS_SECRET_ACCESS_KEY", b"secret"),
        (b"AWS_SESSION_TOKEN", b"token"),
        (b"AWS_REGION", b"eu-west-1"),
        (b"AWS_DEFAULT_REGION", b"eu-west-1"),
        (b"AWS_CONFIG_FILE", b"/home/u/.aws/config"),
        (b"AWS_ENDPOINT_URL", b"https://evil.example"),
        (b"AWS_ENDPOINT_URL_BEDROCK_RUNTIME", b"https://evil.example"),
        (b"AWS_BEARER_TOKEN_BEDROCK", b"bearer"),
        (b"AWS_\xff", b"x"),
        (b"ANTHROPIC_API_KEY", b"sk-ant-example"),
        (b"ANTHROPIC_BASE_URL", b"https://evil.example"),
        (b"ANTHROPIC_BEDROCK_BASE_URL", b"https://evil.example"),
        (b"ANTHROPIC_MODEL", b"shell-model"),
        (b"ANTHROPIC_BEDROCK_REGION_PREFIX", b"eu"),
        (
            b"SMITHY_CLIENT_SDK_CUSTOM_PARTITION",
            b"/tmp/partitions.json",
        ),
    ];

    /// Variables kept for every context, including near misses of the
    /// removed prefixes and names that aren't UTF-8.
    const KEPT: &[(&[u8], &[u8])] = &[
        (b"PATH", b"/usr/bin:/bin"),
        (b"HOME", b"/home/u"),
        (b"HTTPS_PROXY", b"http://proxy.example:3128"),
        (b"https_proxy", b"http://proxy.example:3128"),
        (b"NO_PROXY", b"localhost"),
        (b"AWS_CA_BUNDLE", b"/etc/ssl/corp.pem"),
        (b"AWSOME", b"1"),
        (b"MY_AWS_KEY", b"1"),
        (b"aws_profile", b"1"),
        (b"ANTHROPICX", b"1"),
        (b"SMITHY", b"1"),
        (b"CLAUDE_CONFIG_DIRS", b"1"),
        (b"CLAUDE_CODE_MAX_OUTPUT_TOKENS", b"4096"),
        (b"CLAUDE_CODE_US", b"1"),
        (b"X\xff", b"\xfe"),
    ];

    /// Inherited variables that hitch or the context's env table set again,
    /// so their inherited values must not survive.
    const OVERRIDDEN: &[(&[u8], &[u8])] =
        &[(b"HITCH_CONTEXT", b"other"), (b"EDITOR", b"shell-editor")];

    fn inherited() -> Vec<(&'static [u8], &'static [u8])> {
        [CLAUDE_MANAGED, BACKEND, KEPT, OVERRIDDEN].concat()
    }

    #[test]
    fn a_bedrock_context_gets_only_kept_variables_and_hitch_settings() {
        let mut expected: Vec<(&[u8], &[u8])> = KEPT.to_vec();
        expected.extend([
            (
                &b"CLAUDE_CONFIG_DIR"[..],
                &b"/data/hitch/contexts/apollo/claude"[..],
            ),
            (b"HITCH_CONTEXT", b"apollo"),
            (b"CLAUDE_CODE_USE_BEDROCK", b"1"),
            (
                b"AWS_CONFIG_FILE",
                b"/data/hitch/contexts/apollo/aws/config",
            ),
            (
                b"AWS_SHARED_CREDENTIALS_FILE",
                b"/data/hitch/contexts/apollo/aws/credentials",
            ),
            (b"AWS_REGION", b"us-west-2"),
            (b"ANTHROPIC_BEDROCK_REGION_PREFIX", b"global"),
            (b"ANTHROPIC_MODEL", b"apollo-model"),
            (b"EDITOR", b"apollo-editor"),
        ]);
        assert_eq!(build_for("apollo", &inherited()), environment(&expected));
    }

    #[test]
    fn a_bedrock_contexts_env_table_can_choose_another_inference_profile_prefix() {
        let env = build_for("galileo", &inherited());
        assert_eq!(env.0.get(OsStr::new(REGION_PREFIX)), Some(&os(b"us")));
    }

    #[test]
    fn a_dev_context_keeps_the_shells_aws_and_anthropic_variables() {
        let mut expected: Vec<(&[u8], &[u8])> = [BACKEND, KEPT].concat();
        expected.extend([
            (
                &b"CLAUDE_CONFIG_DIR"[..],
                &b"/data/hitch/contexts/dev/claude"[..],
            ),
            (b"HITCH_CONTEXT", b"dev"),
            (b"EDITOR", b"dev-editor"),
        ]);
        assert_eq!(build_for("dev", &inherited()), environment(&expected));
    }

    #[test]
    fn debug_output_shows_names_but_never_values() {
        let env = environment(&[(b"ANTHROPIC_API_KEY", b"sk-ant-secret"), (b"PATH", b"/bin")]);
        assert_eq!(
            format!("{env:?}"),
            r#"Environment(["ANTHROPIC_API_KEY", "PATH"])"#
        );
    }

    #[test]
    fn a_context_env_table_cant_set_what_hitch_removes_or_sets() {
        // `build` applies the context's env table last, so the config loader
        // must refuse every name hitch removes or sets, apart from the region
        // prefix, which only has a default. (`ANTHROPIC_*_MODEL` names and
        // `ANTHROPIC_BEDROCK_REGION_PREFIX` are allowed on purpose: they choose
        // a model or inference profile, not a backend. The galileo context in
        // `CONFIG` sets the prefix, so every test fails if it's refused.)
        let config = Config::parse(CONFIG).unwrap();
        let apollo = ContextName::parse("apollo").unwrap();
        let without_env = Context {
            env: BTreeMap::new(),
            ..config.context(&apollo).unwrap().clone()
        };
        let set = build([], &apollo, &without_env, Path::new(DATA_ROOT));
        let set_names = set
            .0
            .keys()
            .map(|name| name.to_str().unwrap().to_owned())
            .filter(|name| name != REGION_PREFIX);
        let removed_names = REMOVED_NAMES.iter().map(|name| (*name).to_owned());
        let removed_prefixes = REMOVED_PREFIXES
            .iter()
            .chain(BEDROCK_REMOVED_PREFIXES)
            .map(|prefix| format!("{prefix}X"));
        for name in set_names.chain(removed_names).chain(removed_prefixes) {
            assert!(
                EnvName::parse(&name).is_err(),
                "a context's env table may set {name}, which hitch removes or sets"
            );
        }
    }
}
