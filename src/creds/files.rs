//! The JSON file hitch keeps under its data root: a context's cached role
//! credentials.
//!
//! Reading never reports why a file didn't parse: `serde_json`'s messages can
//! quote the offending value, which in this file is a secret. A file that
//! doesn't parse is treated as missing.

use serde::{Deserialize, Serialize};

use super::api::{RoleCredentials, SecretString};
use crate::time::Timestamp;

/// The only `credential_process` output version AWS defines.
const CREDENTIAL_PROCESS_VERSION: u8 = 1;

/// `credential_process` output: the documented field names, in order.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct CredentialProcessOutput {
    version: u8,
    access_key_id: SecretString,
    secret_access_key: SecretString,
    session_token: SecretString,
    expiration: Timestamp,
}

impl RoleCredentials {
    /// The credentials in `credential_process` output format, which is also
    /// the cache file's format, so the file can be printed unchanged.
    pub fn to_json(&self) -> Result<SecretString, serde_json::Error> {
        let output = CredentialProcessOutput {
            version: CREDENTIAL_PROCESS_VERSION,
            access_key_id: self.access_key_id.clone(),
            secret_access_key: self.secret_access_key.clone(),
            session_token: self.session_token.clone(),
            expiration: self.expiration,
        };
        serde_json::to_string(&output).map(SecretString::new)
    }

    /// Parses `credential_process` output, or returns `None` if it isn't valid.
    pub fn from_json(json: &[u8]) -> Option<Self> {
        let output: CredentialProcessOutput = serde_json::from_slice(json).ok()?;
        (output.version == CREDENTIAL_PROCESS_VERSION).then_some(Self {
            access_key_id: output.access_key_id,
            secret_access_key: output.secret_access_key,
            session_token: output.session_token,
            expiration: output.expiration,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::creds::fake::{at, secret};

    fn role_credentials() -> RoleCredentials {
        RoleCredentials {
            access_key_id: secret("ASIAEXAMPLE"),
            secret_access_key: secret("fake-secret-key"),
            session_token: secret("token\"quoted\""),
            expiration: at(0),
        }
    }

    const ROLE_CREDENTIALS_JSON: &str = r#"{"Version":1,"AccessKeyId":"ASIAEXAMPLE","SecretAccessKey":"fake-secret-key","SessionToken":"token\"quoted\"","Expiration":"2026-12-11T18:00:00Z"}"#;

    #[test]
    fn role_credentials_are_written_in_credential_process_format() {
        assert_eq!(
            role_credentials().to_json().unwrap().expose(),
            ROLE_CREDENTIALS_JSON
        );
    }

    #[test]
    fn role_credentials_are_read_back() {
        assert_eq!(
            RoleCredentials::from_json(ROLE_CREDENTIALS_JSON.as_bytes()),
            Some(role_credentials())
        );
    }

    #[test]
    fn invalid_role_credentials_are_treated_as_missing() {
        let valid = ROLE_CREDENTIALS_JSON;
        let cases = [
            String::new(),
            "not json".to_owned(),
            "{}".to_owned(),
            valid.replace("\"Version\":1", "\"Version\":2"),
            valid.replace("\"Version\":1,", ""),
            valid.replace("\"SessionToken\":\"token\\\"quoted\\\"\",", ""),
            valid.replace("2026-12-11T18:00:00Z", "2026-12-11T18:00:00.000Z"),
            valid.replace("\"ASIAEXAMPLE\"", "42"),
            valid.replace('}', ",\"Extra\":1}"),
        ];
        for json in cases {
            assert_eq!(RoleCredentials::from_json(json.as_bytes()), None, "{json}");
        }
    }
}
