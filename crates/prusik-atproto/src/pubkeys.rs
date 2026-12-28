use std::collections::HashSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prusik_ports::{HttpClient, HttpRequest};
use prusik_types::AccountDid;
use serde::Deserialize;
use url::Url;

use crate::AtprotoError;

/// PDS collections queried for user SSH public keys (Tangled 1.0 + legacy).
pub const SSH_KEY_COLLECTIONS: [&str; 3] = [
    "org.tangled.key.sshKey",
    "org.tangled.publicKey",
    "sh.tangled.publicKey",
];

const PUBKEY_PAGE_LIMIT: usize = 100;
const PUBKEY_MAX_PAGES: usize = 8;

/// Parsed SSH public key from a PDS record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SshPublicKey {
    pub algorithm: String,
    pub wire_blob: Vec<u8>,
    pub raw_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyParseError {
    #[error("SSH public key line is missing algorithm and base64 blob")]
    Incomplete,
    #[error("SSH public key blob is not valid base64: {0}")]
    Base64(String),
    #[error("SSH public key wire blob is truncated")]
    Truncated,
    #[error("declared algorithm {declared:?} does not match wire blob algorithm {embedded:?}")]
    AlgorithmMismatch { declared: String, embedded: String },
}

/// Parses an OpenSSH `authorized_keys`-style single line (`<algo> <base64>
/// [comment]`) and verifies that the embedded wire-format algorithm matches the
/// declared algorithm.
pub fn parse_authorized_key(line: &str) -> Result<SshPublicKey, KeyParseError> {
    let parts: Vec<&str> = line.split_whitespace().take(2).collect();
    let [algo, blob_b64] = parts.as_slice() else {
        return Err(KeyParseError::Incomplete);
    };
    let blob = STANDARD
        .decode(blob_b64)
        .map_err(|e| KeyParseError::Base64(e.to_string()))?;
    let embedded = embedded_algorithm(&blob)?;
    if embedded != algo.as_bytes() {
        return Err(KeyParseError::AlgorithmMismatch {
            declared: (*algo).to_owned(),
            embedded: String::from_utf8_lossy(embedded).into_owned(),
        });
    }
    Ok(SshPublicKey {
        algorithm: (*algo).to_owned(),
        wire_blob: blob,
        raw_line: line.trim().to_owned(),
    })
}

fn embedded_algorithm(blob: &[u8]) -> Result<&[u8], KeyParseError> {
    let head = blob.get(..4).ok_or(KeyParseError::Truncated)?;
    let len = u32::from_be_bytes(head.try_into().expect("4 bytes")) as usize;
    let end = len.checked_add(4).ok_or(KeyParseError::Truncated)?;
    blob.get(4..end).ok_or(KeyParseError::Truncated)
}

#[derive(Deserialize)]
struct ListRecordsResp {
    records: Vec<RecordEnvelope>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct RecordEnvelope {
    value: SshKeyRecord,
}

#[derive(Deserialize)]
struct SshKeyRecord {
    #[serde(rename = "publicKey", alias = "key", default)]
    public_key: Option<String>,
    #[serde(default)]
    usages: Option<Vec<String>>,
}

impl SshKeyRecord {
    fn allows_auth(&self) -> bool {
        self.usages
            .as_ref()
            .is_none_or(|usages| usages.iter().any(|u| u == "auth"))
    }
}

/// Fetches all authentication-capable SSH public keys published on `pds` for
/// `did` across [`SSH_KEY_COLLECTIONS`], deduplicated by wire blob.
pub async fn fetch_pds_ssh_keys(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
) -> Result<Vec<SshPublicKey>, AtprotoError> {
    let mut keys = Vec::new();
    let mut seen_blobs = HashSet::new();

    for collection in SSH_KEY_COLLECTIONS {
        let mut cursor: Option<String> = None;
        for _ in 0..PUBKEY_MAX_PAGES {
            let mut url = pds.clone();
            url.path_segments_mut()
                .map_err(|_| AtprotoError::BadEndpoint(pds.as_str().to_owned()))?
                .pop_if_empty()
                .extend(["xrpc", "com.atproto.repo.listRecords"]);
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("repo", did.as_str());
                pairs.append_pair("collection", collection);
                pairs.append_pair("limit", &PUBKEY_PAGE_LIMIT.to_string());
                if let Some(c) = &cursor {
                    pairs.append_pair("cursor", c);
                }
            }

            let resp = http.execute(HttpRequest::get(url)).await?;
            if resp.status.as_u16() == 400 || resp.status.as_u16() == 404 {
                break;
            }
            if !resp.status.is_success() {
                return Err(AtprotoError::PdsStatus {
                    did: did.clone(),
                    status: resp.status.as_u16(),
                });
            }

            let page: ListRecordsResp = serde_json::from_slice(&resp.body)
                .map_err(|e| AtprotoError::MalformedDocument(e.to_string()))?;
            for env in page.records.into_iter().take(PUBKEY_PAGE_LIMIT) {
                if !env.value.allows_auth() {
                    continue;
                }
                let Some(line) = env.value.public_key.as_deref() else {
                    continue;
                };
                if let Ok(parsed) = parse_authorized_key(line)
                    && seen_blobs.insert(parsed.wire_blob.clone())
                {
                    keys.push(parsed);
                }
            }

            match page.cursor.filter(|c| !c.is_empty()) {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
    }

    Ok(keys)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::{HeaderMap, StatusCode};
    use prusik_ports::{BoxFuture, HttpResponse, PortError};
    use serde_json::json;

    use super::*;

    fn ssh_field(bytes: &[u8]) -> Vec<u8> {
        let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(bytes);
        out
    }

    fn make_ed25519_line(seed: u8) -> String {
        let mut blob = ssh_field(b"ssh-ed25519");
        blob.extend(ssh_field(&[seed; 32]));
        format!("ssh-ed25519 {} user@host", STANDARD.encode(blob))
    }

    #[test]
    fn parse_authorized_key_validates_wire_algorithm() {
        let line = make_ed25519_line(7);
        let key = parse_authorized_key(&line).unwrap();
        assert_eq!(key.algorithm, "ssh-ed25519");

        // Algorithm mismatch rejected
        let mismatched = line.replacen("ssh-ed25519", "ssh-rsa", 1);
        assert!(matches!(
            parse_authorized_key(&mismatched),
            Err(KeyParseError::AlgorithmMismatch { .. })
        ));
        assert!(matches!(
            parse_authorized_key("ssh-ed25519"),
            Err(KeyParseError::Incomplete)
        ));
    }

    #[test]
    fn fetch_pds_ssh_keys_merges_collections_filters_usages_and_deduplicates() {
        struct MockPds {
            k1: String,
            k2: String,
            k_sign_only: String,
        }
        impl HttpClient for MockPds {
            fn execute<'a>(
                &'a self,
                req: HttpRequest,
            ) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
                let query = req.url.query().unwrap_or("");
                let body = if query.contains("org.tangled.key.sshKey") {
                    json!({
                        "records": [
                            { "value": { "publicKey": self.k1, "usages": ["auth"] } },
                            { "value": { "publicKey": self.k_sign_only, "usages": ["sign"] } },
                            { "value": { "publicKey": "not-valid" } },
                        ]
                    })
                } else if query.contains("sh.tangled.publicKey") {
                    json!({
                        "records": [
                            { "value": { "key": self.k1 } }, // duplicate of k1
                            { "value": { "key": self.k2 } },
                        ]
                    })
                } else {
                    json!({ "records": [] })
                };
                let bytes = serde_json::to_vec(&body).unwrap();
                Box::pin(async move {
                    Ok(HttpResponse {
                        status: StatusCode::OK,
                        headers: HeaderMap::new(),
                        body: Bytes::from(bytes),
                    })
                })
            }
        }

        let k1 = make_ed25519_line(1);
        let k2 = make_ed25519_line(2);
        let k_sign_only = make_ed25519_line(3);

        let pds = MockPds {
            k1: k1.clone(),
            k2: k2.clone(),
            k_sign_only,
        };
        let keys = futures::executor::block_on(fetch_pds_ssh_keys(
            &pds,
            &Url::parse("https://pds.example.com").unwrap(),
            &AccountDid::new("did:plc:alice").unwrap(),
        ))
        .unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], parse_authorized_key(&k1).unwrap());
        assert_eq!(keys[1], parse_authorized_key(&k2).unwrap());
    }
}
