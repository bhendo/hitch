//! Adding contexts to the config file, and removing them, while keeping its
//! comments and layout (ADR-020, ADR-024).

use std::collections::BTreeMap;
use std::fmt;

use toml_edit::{DocumentMut, Item, Table, value};

use super::values::{ContextName, SsoName};
use super::{AwsIdentity, Config, ConfigError, Context, SsoSession};

/// What to add: a context, with its AWS identity if it uses Bedrock, and
/// the SSO session it uses if that is new too.
pub struct Addition<'a> {
    pub context: &'a ContextName,
    pub aws: Option<&'a AwsIdentity>,
    pub sso: Option<(&'a SsoName, &'a SsoSession)>,
}

/// Why hitch didn't change the config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// The file doesn't load as it is.
    Invalid(ConfigError),
    ContextExists(ContextName),
    MissingContext(ContextName),
    SsoExists(SsoName),
    /// The file writes this key's tables in a form hitch can't add to, such
    /// as an inline table.
    Unextendable(&'static str),
    /// The edited file wouldn't hold exactly the old config with the
    /// change: with the reason, if it wouldn't load at all.
    Unexpected(Option<ConfigError>),
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => write!(f, "{error}"),
            Self::ContextExists(name) => write!(f, "there is already a context \"{name}\""),
            Self::MissingContext(name) => write!(f, "there is no context \"{name}\""),
            Self::SsoExists(name) => write!(f, "there is already an SSO session \"{name}\""),
            Self::Unextendable(key) => write!(
                f,
                "{key} is written as an inline table, which hitch can't add to; \
                 add the context by hand"
            ),
            Self::Unexpected(Some(error)) => {
                write!(f, "the change would make the file invalid: {error}")
            }
            Self::Unexpected(None) => f.write_str(
                "hitch couldn't change the file without changing what else it holds; \
                 edit it by hand",
            ),
        }
    }
}

impl std::error::Error for EditError {}

/// `text` with `addition` added at the end, and the config it then holds.
///
/// The new tables go after everything else in the file, including comments
/// after its last key, which may be commented-out keys of the last table.
/// The result is checked to hold exactly the old config plus the addition.
pub fn add(text: &str, addition: &Addition<'_>) -> Result<(String, Config), EditError> {
    let old = Config::parse(text).map_err(EditError::Invalid)?;
    if old.contexts.contains_key(addition.context) {
        return Err(EditError::ContextExists(addition.context.clone()));
    }
    if let Some((name, _)) = addition.sso
        && old.sso.contains_key(name)
    {
        return Err(EditError::SsoExists(name.clone()));
    }
    // The file loaded, so it is valid TOML.
    let mut doc: DocumentMut = text.parse().map_err(|_| EditError::Unexpected(None))?;
    let mut tables = NewTables::after(&mut doc);

    if let Some((name, session)) = addition.sso {
        let table = tables.next(&[
            ("start_url", session.start_url.as_str()),
            ("region", session.region.as_str()),
        ]);
        parent(&mut doc, "sso")?.insert(name.as_str(), Item::Table(table));
    }
    let context = match addition.aws {
        Some(aws) => {
            let mut fields = vec![
                ("sso", aws.sso.as_str()),
                ("account_id", aws.account_id.as_str()),
                ("role_name", aws.role_name.as_str()),
            ];
            if let Some(role) = &aws.chain_role_arn {
                fields.push(("chain_role_arn", role.as_str()));
            }
            fields.push(("region", aws.region.as_str()));
            if let Some(session_name) = &aws.session_name {
                fields.push(("session_name", session_name.as_str()));
            }
            // Only `[contexts.<name>.aws]` gets a header.
            let mut context = Table::new();
            context.set_implicit(true);
            context.insert("aws", Item::Table(tables.next(&fields)));
            context
        }
        None => tables.next(&[]),
    };
    parent(&mut doc, "contexts")?.insert(addition.context.as_str(), Item::Table(context));

    let mut expected = old;
    if let Some((name, session)) = addition.sso {
        expected.sso.insert(name.clone(), session.clone());
    }
    expected.contexts.insert(
        addition.context.clone(),
        Context {
            aws: addition.aws.cloned(),
            env: BTreeMap::new(),
            ignore_repo_settings: false,
        },
    );
    checked(&doc, expected)
}

/// `text` without context `name`'s tables, and the config it then holds.
///
/// Comment lines that touch one of its tables with a header, just above
/// the header or just after the table's last key, go with it; comments
/// that a blank line separates from it stay (ADR-024). A comment that
/// touches both a removed table and the header of one that stays belongs
/// to that header. Comments between two of the context's tables go, blank
/// lines or not. The result is checked to hold exactly the old config
/// without the context.
pub fn remove(text: &str, name: &ContextName) -> Result<(String, Config), EditError> {
    let old = Config::parse(text).map_err(EditError::Invalid)?;
    if !old.contexts.contains_key(name) {
        return Err(EditError::MissingContext(name.clone()));
    }
    // The file loaded, so it is valid TOML.
    let mut doc: DocumentMut = text.parse().map_err(|_| EditError::Unexpected(None))?;
    let comments = comments_left(&doc, name);
    doc.get_mut("contexts")
        .and_then(Item::as_table_like_mut)
        .and_then(|contexts| contexts.remove(name.as_str()))
        .ok_or(EditError::Unexpected(None))?;
    for (next, text) in comments {
        match next {
            Some(path) => table_mut(&mut doc, &path)
                .ok_or(EditError::Unexpected(None))?
                .decor_mut()
                .set_prefix(text),
            None => doc.set_trailing(text),
        }
    }

    let mut expected = old;
    expected.contexts.remove(name);
    checked(&doc, expected)
}

/// `doc` as text, checked to hold exactly `expected`, and the config it
/// holds.
fn checked(doc: &DocumentMut, expected: Config) -> Result<(String, Config), EditError> {
    let text = doc.to_string();
    let config = Config::parse(&text).map_err(|error| EditError::Unexpected(Some(error)))?;
    if config != expected {
        return Err(EditError::Unexpected(None));
    }
    Ok((text, config))
}

/// A table written with a header: where it is in the document, its path of
/// keys, and the comment and blank lines before its header.
struct Header<'d> {
    position: isize,
    path: Vec<String>,
    prefix: &'d str,
}

/// The comments that stay around each run of context `name`'s header
/// tables once they're removed, as the new prefix of the table after the
/// run (by its path), or as the document's trailing text (`None`).
fn comments_left(doc: &DocumentMut, name: &ContextName) -> Vec<(Option<Vec<String>>, String)> {
    let mut headers = Vec::new();
    collect_headers(doc.as_table(), &mut Vec::new(), &mut headers);
    headers.sort_by_key(|header| header.position);
    let removed = |header: &Header<'_>| {
        matches!(header.path.as_slice(), [contexts, context, ..]
            if contexts == "contexts" && context == name.as_str())
    };
    let trailing = doc.trailing().as_str().unwrap_or_default();
    let runs = headers.iter().enumerate().filter(|&(index, header)| {
        removed(header) && (index == 0 || !removed(&headers[index - 1]))
    });
    runs.map(|(index, first)| {
        let next = headers[index..].iter().find(|header| !removed(header));
        let below = next.map_or(trailing, |next| next.prefix);
        let text = kept(first.prefix, below, index == 0, next.is_some());
        (next.map(|next| next.path.clone()), text)
    })
    .collect()
}

/// Adds the tables in `table` that are written with a header to `found`.
fn collect_headers<'d>(table: &'d Table, path: &mut Vec<String>, found: &mut Vec<Header<'d>>) {
    for (key, item) in table.iter() {
        let Some(child) = item.as_table() else {
            continue;
        };
        path.push(key.to_owned());
        // Only a table with a header has a position: `toml_edit` gives
        // implicit and dotted tables none.
        if let Some(position) = child.position() {
            let prefix = child.decor().prefix().and_then(|prefix| prefix.as_str());
            found.push(Header {
                position,
                path: path.clone(),
                prefix: prefix.unwrap_or_default(),
            });
        }
        collect_headers(child, path, found);
        path.pop();
    }
}

fn table_mut<'d>(doc: &'d mut DocumentMut, path: &[String]) -> Option<&'d mut Table> {
    path.iter().try_fold(doc.as_table_mut(), |table, key| {
        table.get_mut(key)?.as_table_mut()
    })
}

/// The comment and blank lines that stay where a run of removed tables
/// was: the first table's `prefix` up to its last blank line, and `below`,
/// what follows the run, from its first blank line on. The lines between
/// touch a removed table. If `below` has no blank line, all of it touches
/// the run and goes too, unless it also touches the header that follows,
/// which it then belongs to. A blank line separates what stays, unless it
/// would start or end the file.
fn kept(prefix: &str, below: &str, at_start: bool, before_header: bool) -> String {
    let is_blank = |line: &&str| line.ends_with('\n') && line.trim().is_empty();
    let above: Vec<&str> = prefix.split_inclusive('\n').collect();
    let below: Vec<&str> = below.split_inclusive('\n').collect();
    let last_blank = above.iter().rposition(is_blank);
    let first_blank = below.iter().position(is_blank);
    let above = &above[..last_blank.unwrap_or(0)];
    let above = &above[..above
        .iter()
        .rposition(|line| !is_blank(line))
        .map_or(0, |index| index + 1)];
    let below = match first_blank {
        Some(index) => &below[index..],
        None if before_header => &below[..],
        None => &[],
    };
    let below = &below[below
        .iter()
        .position(|line| !is_blank(line))
        .unwrap_or(below.len())..];
    let gap = (last_blank.is_some() || first_blank.is_some())
        && !(at_start && above.is_empty())
        && (before_header || !below.is_empty());
    let mut text = above.concat();
    if gap {
        text.push('\n');
    }
    text.push_str(&below.concat());
    text
}

/// Builds the new tables, each placed after every table already in the
/// document.
struct NewTables {
    position: isize,
    /// What goes before the first new table's header: the document's
    /// trailing comments, if it has any.
    prefix: Option<String>,
}

impl NewTables {
    fn after(doc: &mut DocumentMut) -> Self {
        let trailing = doc.trailing().as_str().unwrap_or_default();
        let trailing = trailing.trim_end_matches(['\n', '\r']);
        let prefix = (!trailing.is_empty()).then(|| format!("{trailing}\n\n"));
        doc.set_trailing("");
        Self {
            position: last_position(doc.as_table()),
            prefix,
        }
    }

    /// A table of string `fields`, placed after the tables so far.
    fn next(&mut self, fields: &[(&str, &str)]) -> Table {
        let mut table = Table::new();
        for (key, text) in fields {
            table.insert(key, value(*text));
        }
        self.position += 1;
        table.set_position(Some(self.position));
        if let Some(prefix) = self.prefix.take() {
            table.decor_mut().set_prefix(prefix);
        }
        table
    }
}

/// The highest position of `table` and the tables in it.
fn last_position(table: &Table) -> isize {
    table
        .iter()
        .filter_map(|(_, item)| item.as_table())
        .map(last_position)
        .chain(table.position())
        .max()
        .unwrap_or(0)
}

/// The top-level table `key`, created without a header if it is missing.
fn parent<'d>(doc: &'d mut DocumentMut, key: &'static str) -> Result<&'d mut Table, EditError> {
    doc.entry(key)
        .or_insert_with(|| {
            let mut table = Table::new();
            table.set_implicit(true);
            Item::Table(table)
        })
        .as_table_mut()
        .ok_or(EditError::Unextendable(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::values::{
        AccountId, PermissionSetName, Region, RoleArn, SessionName, StartUrl,
    };

    const SSO: &str = "[sso.work]\n\
                       start_url = \"https://example.awsapps.com/start\"\n\
                       region = \"us-east-1\"\n";

    fn name(name: &str) -> ContextName {
        ContextName::parse(name).unwrap()
    }

    fn sso_name(name: &str) -> SsoName {
        SsoName::parse(name).unwrap()
    }

    fn apollo_aws(sso: &str) -> AwsIdentity {
        AwsIdentity {
            sso: sso_name(sso),
            account_id: AccountId::parse("111122223333").unwrap(),
            role_name: PermissionSetName::parse("ApolloAgent").unwrap(),
            chain_role_arn: None,
            region: Region::parse("us-west-2").unwrap(),
            session_name: None,
        }
    }

    fn other_sso() -> SsoSession {
        SsoSession {
            start_url: StartUrl::parse("https://other.awsapps.com/start").unwrap(),
            region: Region::parse("eu-west-1").unwrap(),
        }
    }

    /// `add` that must succeed, checked to return the config its text holds.
    fn added(text: &str, addition: &Addition<'_>) -> String {
        let (new_text, config) = add(text, addition).unwrap();
        assert_eq!(Config::parse(&new_text), Ok(config));
        new_text
    }

    fn dev(context: &str) -> (ContextName, Option<AwsIdentity>) {
        (name(context), None)
    }

    #[test]
    fn adds_a_context_without_aws_to_an_empty_file() {
        let (context, aws) = dev("dev");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        assert_eq!(added("", &addition), "[contexts.dev]\n");
    }

    #[test]
    fn adds_a_bedrock_context_at_the_end_keeping_comments_and_layout() {
        let text = format!("# hitch\n{SSO}\n# For local work.\n[contexts.dev]\n");
        let context = name("apollo");
        let aws = apollo_aws("work");
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: None,
        };
        assert_eq!(
            added(&text, &addition),
            format!(
                "{text}\n[contexts.apollo.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
                 role_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"
            )
        );
    }

    #[test]
    fn comments_after_the_last_table_stay_with_it() {
        // Commented-out keys after the last table belong to it. Written after
        // them, the new context can't pick them up when they're uncommented.
        let text = format!(
            "{SSO}\n[contexts.galileo.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
             role_name = \"Developer\"\nregion = \"us-east-1\"\n\
             # chain_role_arn = \"arn:aws:iam::111122223333:role/galileo-agent\"\n\n"
        );
        let (context, aws) = dev("dev");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        let new_text = added(&text, &addition);
        assert_eq!(new_text, format!("{text}[contexts.dev]\n"));
    }

    #[test]
    fn adds_a_new_sso_session_before_its_context_at_the_end() {
        let text = format!("{SSO}\n[contexts.dev]\n");
        let context = name("apollo");
        let aws = apollo_aws("other");
        let session = other_sso();
        let other = sso_name("other");
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: Some((&other, &session)),
        };
        assert_eq!(
            added(&text, &addition),
            format!(
                "{text}\n[sso.other]\nstart_url = \"https://other.awsapps.com/start\"\n\
                 region = \"eu-west-1\"\n\n[contexts.apollo.aws]\nsso = \"other\"\n\
                 account_id = \"111122223333\"\nrole_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"
            )
        );
    }

    #[test]
    fn adds_the_first_sso_session_and_context_to_an_empty_file() {
        let context = name("apollo");
        let aws = apollo_aws("work");
        let session = SsoSession {
            start_url: StartUrl::parse("https://example.awsapps.com/start").unwrap(),
            region: Region::parse("us-east-1").unwrap(),
        };
        let work = sso_name("work");
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: Some((&work, &session)),
        };
        assert_eq!(
            added("", &addition),
            format!(
                "{SSO}\n[contexts.apollo.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
                 role_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n"
            )
        );
    }

    #[test]
    fn writes_the_chained_role_and_session_name() {
        let context = name("galileo");
        let aws = AwsIdentity {
            chain_role_arn: Some(
                RoleArn::parse("arn:aws:iam::111122223333:role/galileo-agent").unwrap(),
            ),
            session_name: Some(SessionName::parse("first.last").unwrap()),
            ..apollo_aws("work")
        };
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: None,
        };
        let new_text = added(SSO, &addition);
        assert!(
            new_text.ends_with(
                "role_name = \"ApolloAgent\"\n\
                 chain_role_arn = \"arn:aws:iam::111122223333:role/galileo-agent\"\n\
                 region = \"us-west-2\"\nsession_name = \"first.last\"\n"
            ),
            "{new_text}"
        );
    }

    #[test]
    fn adds_to_contexts_written_as_a_table_of_inline_tables() {
        let text = "[contexts]\ndev = {}\n";
        let (context, aws) = dev("scratch");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        let (_, config) = add(text, &addition).unwrap();
        assert!(config.context(&name("dev")).is_some());
        assert!(config.context(&name("scratch")).is_some());
    }

    #[test]
    fn refuses_a_context_that_exists() {
        let (context, aws) = dev("dev");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        assert_eq!(
            add("[contexts.dev]\n", &addition),
            Err(EditError::ContextExists(name("dev")))
        );
    }

    #[test]
    fn refuses_an_sso_session_that_exists() {
        let context = name("apollo");
        let aws = apollo_aws("work");
        let session = other_sso();
        let work = sso_name("work");
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: Some((&work, &session)),
        };
        assert_eq!(
            add(SSO, &addition),
            Err(EditError::SsoExists(sso_name("work")))
        );
    }

    #[test]
    fn refuses_a_file_that_doesnt_load() {
        let (context, aws) = dev("dev");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        assert!(matches!(
            add("[contexts.Bad]\n", &addition),
            Err(EditError::Invalid(_))
        ));
    }

    #[test]
    fn refuses_tables_written_inline() {
        let (context, aws) = dev("scratch");
        let addition = Addition {
            context: &context,
            aws: aws.as_ref(),
            sso: None,
        };
        assert_eq!(
            add("contexts = { dev = {} }\n", &addition),
            Err(EditError::Unextendable("contexts"))
        );
    }

    // --- removing ---

    /// `remove` that must succeed, checked to return the config its text
    /// holds, which is `text`'s without `context`.
    fn removed(text: &str, context: &str) -> String {
        let (new_text, config) = remove(text, &name(context)).unwrap();
        assert_eq!(Config::parse(&new_text), Ok(config.clone()));
        let mut expected = Config::parse(text).unwrap();
        expected.contexts.remove(&name(context));
        assert_eq!(config, expected);
        new_text
    }

    const GALILEO: &str = "[contexts.galileo.aws]\nsso = \"work\"\n\
                          account_id = \"111122223333\"\nrole_name = \"Developer\"\n\
                          region = \"us-east-1\"\n";

    const APOLLO: &str = "[contexts.apollo.aws]\nsso = \"work\"\naccount_id = \"111122223333\"\n\
                        role_name = \"ApolloAgent\"\nregion = \"us-west-2\"\n";

    #[test]
    fn removes_a_context_with_the_comments_that_touch_it() {
        // Comments after another table's last key stay with it; those just
        // above or after the context's tables go with them.
        let text = format!(
            "# hitch\n{SSO}\n{GALILEO}\
             # chain_role_arn = \"arn:aws:iam::111122223333:role/galileo-agent\"\n\n\
             # Apollo, until March.\n{APOLLO}# session_name = \"first.last\"\n\n\
             [contexts.apollo.env]\nANTHROPIC_MODEL = \"claude-opus\"\n\
             # ANTHROPIC_BEDROCK_REGION_PREFIX = \"us\"\n\n\
             # For local work.\n[contexts.dev]\n"
        );
        assert_eq!(
            removed(&text, "apollo"),
            format!(
                "# hitch\n{SSO}\n{GALILEO}\
                 # chain_role_arn = \"arn:aws:iam::111122223333:role/galileo-agent\"\n\n\
                 # For local work.\n[contexts.dev]\n"
            )
        );
    }

    #[test]
    fn the_last_context_takes_the_comments_after_it() {
        // Left behind, they would read as the previous context's keys.
        let text = format!(
            "{SSO}\n[contexts.dev]\n\n# Apollo.\n{APOLLO}\
             # chain_role_arn = \"arn:aws:iam::111122223333:role/apollo-agent\"\n"
        );
        assert_eq!(removed(&text, "apollo"), format!("{SSO}\n[contexts.dev]\n"));

        let text =
            format!("{SSO}\n[contexts.dev]\n\n{APOLLO}# region = \"us-east-1\"\n\n# The end.\n");
        assert_eq!(
            removed(&text, "apollo"),
            format!("{SSO}\n[contexts.dev]\n\n# The end.\n")
        );
    }

    #[test]
    fn comments_touching_the_next_header_stay_with_it() {
        let text = "[contexts.galileo]\n\n[contexts.apollo.env]\nANTHROPIC_MODEL = \"x\"\n\
                    # For local work.\n[contexts.dev]\n";
        assert_eq!(
            removed(text, "apollo"),
            "[contexts.galileo]\n\n# For local work.\n[contexts.dev]\n"
        );
    }

    #[test]
    fn removing_the_first_table_leaves_no_blank_line_at_the_start() {
        let text = "# Apollo.\n[contexts.apollo]\n\n[contexts.dev]\n";
        assert_eq!(removed(text, "apollo"), "[contexts.dev]\n");

        let text = "# hitch's contexts.\n\n# Apollo.\n[contexts.apollo]\n\n[contexts.dev]\n";
        assert_eq!(
            removed(text, "apollo"),
            "# hitch's contexts.\n\n[contexts.dev]\n"
        );
    }

    #[test]
    fn comments_between_the_contexts_own_tables_go_with_them() {
        // Even a blank line apart from both, they are about the context.
        let text = format!(
            "{SSO}\n{APOLLO}\n# Apollo's model.\n\n[contexts.apollo.env]\nANTHROPIC_MODEL = \"x\"\n\n\
             [contexts.dev]\n"
        );
        assert_eq!(removed(&text, "apollo"), format!("{SSO}\n[contexts.dev]\n"));
    }

    #[test]
    fn an_edit_that_changes_anything_else_is_refused() {
        let doc: DocumentMut = "[contexts.dev]\n".parse().unwrap();
        let expected = Config::parse("[contexts.other]\n").unwrap();
        assert_eq!(checked(&doc, expected), Err(EditError::Unexpected(None)));
    }

    #[test]
    fn removes_every_table_of_the_context_wherever_it_is() {
        let text = format!(
            "{SSO}\n{APOLLO}\n[contexts.dev]\n\n[contexts.apollo.env]\nANTHROPIC_MODEL = \"x\"\n"
        );
        assert_eq!(removed(&text, "apollo"), format!("{SSO}\n[contexts.dev]\n"));

        // A context's own header after its `[aws]` table, where a key such
        // as `ignore_repo_settings` is added by hand to a context that
        // `hitch context add` wrote.
        let text = format!(
            "{SSO}\n{APOLLO}\n[contexts.apollo]\nignore_repo_settings = true\n\n[contexts.dev]\n"
        );
        assert_eq!(removed(&text, "apollo"), format!("{SSO}\n[contexts.dev]\n"));
    }

    #[test]
    fn removes_the_last_context_as_hitch_writes_it() {
        let text = format!("{SSO}\n{APOLLO}\n[contexts.dev]\n");
        assert_eq!(removed(&text, "dev"), format!("{SSO}\n{APOLLO}"));
        assert_eq!(removed("[contexts.dev]\n", "dev"), "");
    }

    #[test]
    fn removes_a_context_written_inline_or_with_dotted_keys() {
        let cases = [
            "[contexts]\ndev = {}\napollo = { env = { ANTHROPIC_MODEL = \"x\" } }\n",
            "contexts = { apollo = {}, dev = {} }\n",
            "contexts.dev = {}\ncontexts.apollo.env.ANTHROPIC_MODEL = \"x\"\n",
        ];
        for text in cases {
            let new_text = removed(text, "apollo");
            assert!(!new_text.contains("apollo"), "{text:?} became {new_text:?}");
            assert!(new_text.contains("dev"), "{text:?} became {new_text:?}");
        }
    }

    #[test]
    fn refuses_to_remove_a_context_that_isnt_there() {
        assert_eq!(
            remove("[contexts.dev]\n", &name("apollo")),
            Err(EditError::MissingContext(name("apollo")))
        );
        assert!(matches!(
            remove("[contexts.Bad]\n", &name("apollo")),
            Err(EditError::Invalid(_))
        ));
    }

    #[test]
    fn refuses_an_addition_that_wouldnt_load() {
        // The context names an SSO session that neither exists nor is added.
        let context = name("apollo");
        let aws = apollo_aws("missing");
        let addition = Addition {
            context: &context,
            aws: Some(&aws),
            sso: None,
        };
        assert!(matches!(add(SSO, &addition), Err(EditError::Unexpected(_))));
    }
}
