//! The AWS CLI's SSO sign-in, read from its token file (ADR-026).
//!
//! hitch shares the AWS CLI's sign-in and never writes it: `aws sso login`
//! creates the token file, and the CLI renews it. hitch reads the file for
//! two things only: `hitch status`, and the access token that listing
//! accounts needs during setup. Getting credentials goes through the CLI and
//! never reads it.
//!
//! AWS documents where the file is, not what is in it. The field names here
//! are the ones the CLI and the AWS SDKs write. A file hitch can't read is
//! treated as no sign-in, and never reported: `serde_json`'s messages can
//! quote the offending value, which here may be a token.

use std::fs::{self, File};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::config::SsoSession;
use crate::config::values::SsoName;
use crate::creds::api::SecretString;
use crate::secret_store::read_capped;
use crate::sha1;
use crate::time::Timestamp;

/// An SSO session's tokens, as the AWS CLI stored them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoToken {
    pub access_token: SecretString,
    /// When the access token expires.
    pub expires_at: Timestamp,
    /// If the file has what a renewal needs (a refresh token and the client
    /// it was issued to), when that client's registration expires.
    pub renewable_until: Option<Timestamp>,
    /// The start URL and region the sign-in was for, if the file says.
    pub start_url: Option<String>,
    pub region: Option<String>,
}

impl SsoToken {
    /// Whether the token can be a sign-in to `session`: it isn't for another
    /// start URL or region. The CLI names the token file after the session's
    /// name alone, so a session of the same name in `~/.aws/config` may be a
    /// sign-in to somewhere else.
    pub fn is_for(&self, session: &SsoSession) -> bool {
        let agrees = |found: &Option<String>, configured: &str| {
            found.as_deref().is_none_or(|found| found == configured)
        };
        agrees(&self.start_url, session.start_url.as_str())
            && agrees(&self.region, session.region.as_str())
    }
}

/// An SSO session's state for `hitch status`, worked out from the AWS CLI's
/// token file alone. It can't tell whether AWS would still accept the tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// The CLI has no token hitch can read for the session.
    NotSignedIn,
    /// The CLI's token under this session name is for another start URL or
    /// region than the config's.
    OtherSession,
    /// The access token hasn't expired.
    Active { expires_at: Timestamp },
    /// The access token has expired, and the CLI holds what it needs to
    /// renew it.
    Renewable,
    /// Only a new sign-in helps.
    Expired,
}

/// Where hitch reads the AWS CLI's sign-ins from. Passed in, so tests supply
/// their own.
pub trait SignIns {
    /// The token the AWS CLI holds for SSO session `sso`, or `None` if
    /// there is none hitch can read.
    fn token(&self, sso: &SsoName) -> Option<SsoToken>;
}

/// The AWS CLI's token files under a home directory. Without a home
/// directory there is nothing to read.
pub struct TokenFiles {
    home: Option<PathBuf>,
}

impl TokenFiles {
    pub fn new(home: Option<PathBuf>) -> Self {
        Self { home }
    }
}

impl SignIns for TokenFiles {
    fn token(&self, sso: &SsoName) -> Option<SsoToken> {
        read(self.home.as_deref()?, sso)
    }
}

/// Where the AWS CLI keeps the token of SSO session `sso`, for a person
/// whose home directory is `home`: `~/.aws/sso/cache/<SHA-1 of the name>.json`.
pub fn token_file(home: &Path, sso: &SsoName) -> PathBuf {
    let name = format!("{}.json", sha1::hex_digest(sso.as_str().as_bytes()));
    home.join(".aws/sso/cache").join(name)
}

/// The token file's fields that hitch reads. Other fields are ignored: the
/// file belongs to the CLI, and the SDKs that renew it may add their own.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenFile {
    access_token: SecretString,
    expires_at: String,
    refresh_token: Option<SecretString>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
    registration_expires_at: Option<String>,
    start_url: Option<String>,
    region: Option<String>,
}

/// The token the AWS CLI holds for SSO session `sso` under `home`, or `None`
/// if there is no file or hitch can't read it.
fn read(home: &Path, sso: &SsoName) -> Option<SsoToken> {
    let path = token_file(home, sso);
    // A symlink is followed, as the CLI follows it: the file is the CLI's,
    // and hitch only reads it.
    let metadata = fs::metadata(&path).ok().filter(fs::Metadata::is_file)?;
    let contents = read_capped(File::open(&path).ok()?, metadata.len()).ok()??;
    let file: TokenFile = serde_json::from_slice(&contents).ok()?;
    let time = |text: &str| Timestamp::parse_rfc3339(text).ok();
    let can_renew =
        file.refresh_token.is_some() && file.client_id.is_some() && file.client_secret.is_some();
    Some(SsoToken {
        access_token: file.access_token,
        expires_at: time(&file.expires_at)?,
        renewable_until: file
            .registration_expires_at
            .filter(|_| can_renew)
            .and_then(|text| time(&text)),
        start_url: file.start_url,
        region: file.region,
    })
}

/// The state of an SSO session whose token file holds `token`, at `now`.
/// `session` is the session's settings in hitch's config.
pub fn status(token: Option<&SsoToken>, session: &SsoSession, now: Timestamp) -> SessionStatus {
    let Some(token) = token else {
        return SessionStatus::NotSignedIn;
    };
    if !token.is_for(session) {
        SessionStatus::OtherSession
    } else if token.expires_at > now {
        SessionStatus::Active {
            expires_at: token.expires_at,
        }
    } else if token.renewable_until.is_some_and(|until| until > now) {
        SessionStatus::Renewable
    } else {
        SessionStatus::Expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::values::{Region, StartUrl};
    use crate::creds::fake::{DAY, HOUR, at, sso_token};
    use crate::test_support::{TestDir, sso};

    /// A token file as AWS CLI 2.44.5 writes it after `aws sso login`.
    const TOKEN_FILE: &str = r#"{"startUrl": "https://example.awsapps.com/start", "region": "us-east-1", "accessToken": "fake-access-token", "expiresAt": "2026-12-11T19:00:00Z", "clientId": "fake-client-id", "clientSecret": "fake-client-secret", "registrationExpiresAt": "2027-03-11T18:00:00Z", "refreshToken": "fake-refresh-token"}"#;

    /// A home directory whose AWS CLI token file for `work` holds `contents`.
    fn home_with(contents: &str) -> TestDir {
        let home = TestDir::new();
        let file = token_file(home.root(), &sso("work"));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, contents).unwrap();
        home
    }

    fn token() -> SsoToken {
        SsoToken {
            access_token: SecretString::new("fake-access-token"),
            ..sso_token(at(HOUR))
        }
    }

    fn work() -> SsoSession {
        SsoSession {
            start_url: StartUrl::parse("https://example.awsapps.com/start").unwrap(),
            region: Region::parse("us-east-1").unwrap(),
        }
    }

    #[test]
    fn the_token_file_is_named_after_the_session_names_sha1() {
        assert_eq!(
            token_file(Path::new("/Users/jane"), &sso("work")),
            Path::new("/Users/jane/.aws/sso/cache/e274eeff768c6396088ec6eb091f4bf4d47ab1e0.json")
        );
        // The name as written: the CLI's `Work` is another sign-in.
        assert_eq!(
            token_file(Path::new("/Users/jane"), &sso("Work")),
            Path::new("/Users/jane/.aws/sso/cache/00040bab8a787438c2c0cf5248ac025642115fad.json")
        );
    }

    #[test]
    fn a_token_the_cli_wrote_is_read() {
        let home = home_with(TOKEN_FILE);
        assert_eq!(read(home.root(), &sso("work")), Some(token()));
        assert_eq!(read(home.root(), &sso("other")), None);
    }

    #[test]
    fn token_files_are_read_under_the_home_directory_they_are_given() {
        let home = home_with(TOKEN_FILE);
        let files = TokenFiles::new(Some(home.root().to_path_buf()));
        assert_eq!(files.token(&sso("work")), Some(token()));
        assert_eq!(files.token(&sso("other")), None);
        // Without a home directory there is nowhere to look.
        assert_eq!(TokenFiles::new(None).token(&sso("work")), None);
    }

    #[test]
    fn a_token_is_read_without_what_a_renewal_needs() {
        // Each of these alone makes a renewal impossible.
        for missing in [
            r#", "refreshToken": "fake-refresh-token""#,
            r#""clientId": "fake-client-id", "#,
            r#""clientSecret": "fake-client-secret", "#,
            r#""registrationExpiresAt": "2027-03-11T18:00:00Z", "#,
        ] {
            let home = home_with(&TOKEN_FILE.replace(missing, ""));
            let expected = SsoToken {
                renewable_until: None,
                ..token()
            };
            assert_eq!(read(home.root(), &sso("work")), Some(expected), "{missing}");
        }
        // The start URL and region are there for `hitch status` only.
        let home = home_with(&TOKEN_FILE.replace(
            r#""startUrl": "https://example.awsapps.com/start", "region": "us-east-1", "#,
            "",
        ));
        let expected = SsoToken {
            start_url: None,
            region: None,
            ..token()
        };
        assert_eq!(read(home.root(), &sso("work")), Some(expected));
    }

    #[test]
    fn other_tools_fields_and_time_formats_are_accepted() {
        // The AWS SDKs rewrite the file when they renew the token, and write
        // times their own way.
        let rewritten = TOKEN_FILE
            .replace("2026-12-11T19:00:00Z", "2026-12-11T19:00:00.123456+00:00")
            .replacen('{', r#"{"provider": "another tool", "#, 1);
        let home = home_with(&rewritten);
        assert_eq!(read(home.root(), &sso("work")), Some(token()));
    }

    #[test]
    fn a_file_hitch_cant_use_is_no_token() {
        for contents in [
            String::new(),
            "not json".to_owned(),
            "[]".to_owned(),
            "{}".to_owned(),
            TOKEN_FILE.replace(r#""accessToken": "fake-access-token", "#, ""),
            TOKEN_FILE.replace(r#""fake-access-token""#, "42"),
            TOKEN_FILE.replace("2026-12-11T19:00:00Z", "tomorrow"),
            TOKEN_FILE.replace(r#""expiresAt": "2026-12-11T19:00:00Z", "#, ""),
            // More than hitch reads.
            format!("{TOKEN_FILE}{}", " ".repeat(1024 * 1024)),
        ] {
            let home = home_with(&contents);
            let length = contents.len();
            assert_eq!(read(home.root(), &sso("work")), None, "{length} bytes");
        }
    }

    #[test]
    fn a_registration_time_hitch_cant_read_means_no_renewal() {
        let home = home_with(&TOKEN_FILE.replace("2027-03-11T18:00:00Z", "later"));
        let read = read(home.root(), &sso("work")).unwrap();
        assert_eq!(read.renewable_until, None);
    }

    #[test]
    fn a_missing_file_or_a_directory_is_no_token() {
        let home = TestDir::new();
        assert_eq!(read(home.root(), &sso("work")), None);
        fs::create_dir_all(token_file(home.root(), &sso("work"))).unwrap();
        assert_eq!(read(home.root(), &sso("work")), None);
    }

    #[test]
    fn a_pipe_in_place_of_the_token_file_is_never_opened() {
        // Opening a pipe waits for something to write to it, so
        // `hitch status` would hang.
        let home = TestDir::new();
        let file = token_file(home.root(), &sso("work"));
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&file).status();
        assert!(made.unwrap().success());

        let (sender, receiver) = std::sync::mpsc::channel();
        let root = home.root().to_path_buf();
        std::thread::spawn(move || sender.send(read(&root, &sso("work"))));
        let token = receiver.recv_timeout(std::time::Duration::from_secs(5));
        assert_eq!(token, Ok(None), "reading the pipe never returned");
    }

    #[test]
    fn a_tokens_debug_output_shows_no_secret() {
        let text = format!("{:?}", token());
        assert!(!text.contains("fake-access-token"), "{text}");
    }

    #[test]
    fn status_follows_the_access_tokens_expiry_and_whether_it_can_be_renewed() {
        let session = work();
        assert_eq!(status(None, &session, at(0)), SessionStatus::NotSignedIn);
        assert_eq!(
            status(Some(&token()), &session, at(0)),
            SessionStatus::Active {
                expires_at: at(HOUR)
            }
        );
        // The expiry itself is too late.
        assert_eq!(
            status(Some(&token()), &session, at(HOUR)),
            SessionStatus::Renewable
        );
        assert_eq!(
            status(Some(&token()), &session, at(90 * DAY)),
            SessionStatus::Expired
        );
        let unrenewable = SsoToken {
            renewable_until: None,
            ..token()
        };
        assert_eq!(
            status(Some(&unrenewable), &session, at(HOUR - 1)),
            SessionStatus::Active {
                expires_at: at(HOUR)
            }
        );
        assert_eq!(
            status(Some(&unrenewable), &session, at(HOUR)),
            SessionStatus::Expired
        );
    }

    #[test]
    fn status_says_when_the_token_is_for_another_start_url_or_region() {
        let session = work();
        let elsewhere = [
            SsoToken {
                start_url: Some("https://other.awsapps.com/start".into()),
                ..token()
            },
            SsoToken {
                region: Some("eu-west-1".into()),
                ..token()
            },
        ];
        for token in elsewhere {
            assert_eq!(
                status(Some(&token), &session, at(0)),
                SessionStatus::OtherSession
            );
        }
        // A file that doesn't say is taken as the session's.
        let unsaid = SsoToken {
            start_url: None,
            region: None,
            ..token()
        };
        assert!(matches!(
            status(Some(&unsaid), &session, at(0)),
            SessionStatus::Active { .. }
        ));
    }
}
