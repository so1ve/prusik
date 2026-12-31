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

/// PDS collections queried for user armored OpenPGP/GPG public keys.
pub const GPG_KEY_COLLECTIONS: [&str; 2] = ["org.tangled.key.gpgKey", "org.tangled.key.pgpKey"];

/// Key usage filter when querying `org.tangled.key.sshKey` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SshKeyUsage {
    Auth,
    Sign,
}

const PUBKEY_PAGE_LIMIT: usize = 100;
const PUBKEY_MAX_PAGES: usize = 8;
const MAX_SSH_KEY_FIELDS: usize = 8;

/// Parsed SSH public key from a PDS record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SshPublicKey {
    pub wire_blob: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyParseError {
    #[error("SSH public key line is missing algorithm and base64 blob")]
    Incomplete,
    #[error("SSH public key blob is not valid base64: {0}")]
    Base64(String),
    #[error("SSH public key wire blob is truncated")]
    Truncated,
    #[error("SSH public key wire blob is malformed: {0}")]
    Malformed(&'static str),
    #[error("declared algorithm {declared:?} does not match wire blob algorithm {embedded:?}")]
    AlgorithmMismatch { declared: String, embedded: String },
}

fn is_valid_algorithm_name(name: &[u8]) -> bool {
    !name.is_empty() && name.iter().all(|b| b.is_ascii_graphic() && *b != b',')
}

/// Strictly validates a decoded OpenSSH wire-format public key blob:
/// - Parses as `2..=8` non-empty `u32` big-endian length-prefixed fields
///   consuming the exact byte length (no truncated fields or trailing garbage)
/// - Field 0 (key algorithm name) consists solely of ASCII graphic characters
///   excluding `,`.
///
/// Returns the embedded algorithm byte slice on success.
pub fn validate_ssh_wire_blob(blob: &[u8]) -> Result<&[u8], KeyParseError> {
    let mut cursor = blob;
    let mut field_count = 0usize;
    let mut algorithm: Option<&[u8]> = None;

    while !cursor.is_empty() {
        if field_count >= MAX_SSH_KEY_FIELDS {
            return Err(KeyParseError::Malformed(
                "wire blob exceeds maximum of 8 fields",
            ));
        }
        let Some((head, rest)) = cursor.split_at_checked(4) else {
            return Err(KeyParseError::Truncated);
        };
        let len = usize::try_from(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
            .map_err(|_| KeyParseError::Truncated)?;
        if len == 0 {
            return Err(KeyParseError::Malformed("wire blob contains empty field"));
        }
        let Some((field, tail)) = rest.split_at_checked(len) else {
            return Err(KeyParseError::Truncated);
        };
        if field_count == 0 {
            if !is_valid_algorithm_name(field) {
                return Err(KeyParseError::Malformed(
                    "algorithm contains invalid characters",
                ));
            }
            algorithm = Some(field);
        }
        field_count += 1;
        cursor = tail;
    }

    match algorithm {
        Some(algo) if field_count >= 2 => Ok(algo),
        _ => Err(KeyParseError::Malformed(
            "wire blob must contain algorithm and key material",
        )),
    }
}

/// Parses an OpenSSH `authorized_keys`-style single line (`<algo> <base64>
/// [comment]`), strictly validating the decoded SSH wire blob and verifying
/// that the embedded wire-format algorithm matches the declared algorithm.
pub fn parse_authorized_key(line: &str) -> Result<SshPublicKey, KeyParseError> {
    let mut parts = line.split_whitespace();
    let (Some(algo), Some(blob_b64)) = (parts.next(), parts.next()) else {
        return Err(KeyParseError::Incomplete);
    };
    let blob = STANDARD
        .decode(blob_b64)
        .map_err(|e| KeyParseError::Base64(e.to_string()))?;
    let embedded = validate_ssh_wire_blob(&blob)?;
    if embedded != algo.as_bytes() {
        return Err(KeyParseError::AlgorithmMismatch {
            declared: algo.to_owned(),
            embedded: String::from_utf8_lossy(embedded).into_owned(),
        });
    }

    Ok(SshPublicKey { wire_blob: blob })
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
#[serde(rename_all = "camelCase")]
struct SshKeyRecord {
    #[serde(alias = "key", default)]
    public_key: Option<String>,
    #[serde(default)]
    usages: Option<Vec<String>>,
}

impl SshKeyRecord {
    fn allows(&self, usage: SshKeyUsage) -> bool {
        let needle = match usage {
            SshKeyUsage::Auth => "auth",
            SshKeyUsage::Sign => "sign",
        };
        self.usages
            .as_ref()
            .is_none_or(|usages| usages.iter().any(|u| u == needle))
    }
}

/// Fetches all authentication-capable SSH public keys published on `pds` for
/// `did` across [`SSH_KEY_COLLECTIONS`], deduplicated by wire blob.
pub async fn fetch_pds_ssh_keys(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
) -> Result<Vec<SshPublicKey>, AtprotoError> {
    fetch_pds_ssh_keys_for_usage(http, pds, did, SshKeyUsage::Auth).await
}

/// Fetches all signing-capable SSH public keys published on `pds` for `did`
/// across [`SSH_KEY_COLLECTIONS`], deduplicated by wire blob.
pub async fn fetch_pds_signing_ssh_keys(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
) -> Result<Vec<SshPublicKey>, AtprotoError> {
    fetch_pds_ssh_keys_for_usage(http, pds, did, SshKeyUsage::Sign).await
}

async fn fetch_pds_ssh_keys_for_usage(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
    usage: SshKeyUsage,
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
                if !env.value.allows(usage) {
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

#[derive(Deserialize)]
struct GpgListRecordsResp {
    records: Vec<GpgRecordEnvelope>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct GpgRecordEnvelope {
    value: GpgKeyRecord,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GpgKeyRecord {
    #[serde(alias = "key", alias = "armored", default)]
    public_key: Option<String>,
}

/// Fetches armored OpenPGP/GPG public key blocks published on `pds` for `did`
/// across [`GPG_KEY_COLLECTIONS`], deduplicated verbatim.
pub async fn fetch_pds_gpg_keys(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
) -> Result<Vec<String>, AtprotoError> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();

    for collection in GPG_KEY_COLLECTIONS {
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

            let page: GpgListRecordsResp = serde_json::from_slice(&resp.body)
                .map_err(|e| AtprotoError::MalformedDocument(e.to_string()))?;
            for env in page.records.into_iter().take(PUBKEY_PAGE_LIMIT) {
                let Some(armored) = env.value.public_key.as_deref().map(str::trim) else {
                    continue;
                };
                if armored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
                    && seen.insert(armored.to_owned())
                {
                    keys.push(armored.to_owned());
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
    fn parse_authorized_key_accepts_valid_ed25519_ecdsa_rsa_and_sk_ed25519_keys() {
        let make_blob = |algo: &str, fields: &[&[u8]]| -> Vec<u8> {
            let mut blob = ssh_field(algo.as_bytes());
            for field in fields {
                blob.extend(ssh_field(field));
            }
            blob
        };
        let check_valid = |algo: &str, fields: &[&[u8]]| {
            let blob = make_blob(algo, fields);
            let line = format!("{algo} {} test@prusik", STANDARD.encode(&blob));
            assert_eq!(parse_authorized_key(&line).unwrap().wire_blob, blob);
        };

        check_valid("ssh-ed25519", &[&[0x11; 32]]);
        check_valid("ecdsa-sha2-nistp256", &[b"nistp256", &[0x04; 65]]);
        check_valid("ssh-rsa", &[&[0x01, 0x00, 0x01], &[0xaa; 256]]);
        check_valid("sk-ssh-ed25519@openssh.com", &[&[0x22; 32], b"ssh:"]);
        // Exactly 8 fields (algorithm + 7 data fields) is the maximum allowed.
        check_valid("ssh-ed25519", &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]]);
    }

    #[test]
    fn parse_authorized_key_rejects_malformed_wire_blobs() {
        let wrap = |algo: &str, blob: &[u8]| format!("{algo} {}", STANDARD.encode(blob));

        // Incomplete line and declared/wire algorithm mismatch
        assert!(matches!(
            parse_authorized_key("ssh-ed25519"),
            Err(KeyParseError::Incomplete)
        ));
        let mismatched = make_ed25519_line(7).replacen("ssh-ed25519", "ssh-rsa", 1);
        assert!(matches!(
            parse_authorized_key(&mismatched),
            Err(KeyParseError::AlgorithmMismatch { .. })
        ));

        // Empty blob
        assert!(matches!(
            validate_ssh_wire_blob(&[]),
            Err(KeyParseError::Malformed(_))
        ));
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &[])),
            Err(KeyParseError::Incomplete)
        ));

        // Algorithm-only (single field, missing key material)
        let algo_only = ssh_field(b"ssh-ed25519");
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &algo_only)),
            Err(KeyParseError::Malformed(_))
        ));

        // Truncated header (< 4 bytes) and truncated field body
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &[0, 0, 1])),
            Err(KeyParseError::Truncated)
        ));
        let mut trunc_key = ssh_field(b"ssh-ed25519");
        trunc_key.extend_from_slice(&32u32.to_be_bytes());
        trunc_key.extend_from_slice(&[9u8; 16]);
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &trunc_key)),
            Err(KeyParseError::Truncated)
        ));

        // u32::MAX length prefix
        let mut overlong = u32::MAX.to_be_bytes().to_vec();
        overlong.extend_from_slice(b"short");
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &overlong)),
            Err(KeyParseError::Truncated)
        ));

        // Trailing garbage bytes after valid key
        let mut trailing = ssh_field(b"ssh-ed25519");
        trailing.extend(ssh_field(&[7u8; 32]));
        trailing.extend_from_slice(&[0xde, 0xad]);
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &trailing)),
            Err(KeyParseError::Truncated)
        ));

        // Empty field (length 0)
        let mut empty_field = ssh_field(b"ssh-ed25519");
        empty_field.extend(ssh_field(&[]));
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &empty_field)),
            Err(KeyParseError::Malformed(_))
        ));

        // > 8 fields (9 fields total)
        let mut nine_fields = ssh_field(b"ssh-ed25519");
        for i in 1u8..=8 {
            nine_fields.extend(ssh_field(&[i]));
        }
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519", &nine_fields)),
            Err(KeyParseError::Malformed(_))
        ));

        // Algorithm containing comma or non-graphic ASCII
        let mut comma_algo = ssh_field(b"ssh-ed25519,bad");
        comma_algo.extend(ssh_field(&[1u8; 32]));
        assert!(matches!(
            parse_authorized_key(&wrap("ssh-ed25519,bad", &comma_algo)),
            Err(KeyParseError::Malformed(_))
        ));

        let mut space_algo = ssh_field(b"ssh ed25519");
        space_algo.extend(ssh_field(&[1u8; 32]));
        assert!(matches!(
            validate_ssh_wire_blob(&space_algo),
            Err(KeyParseError::Malformed(_))
        ));

        // authorized_keys options prefix rejected
        let valid_line = make_ed25519_line(7);
        let with_opts = format!("command=\"true\",no-pty {valid_line}");
        assert!(parse_authorized_key(&with_opts).is_err());
    }

    #[test]
    fn fetch_pds_ssh_keys_merges_collections_filters_usages_and_deduplicates() {
        let k1 = make_ed25519_line(1);
        let k2 = make_ed25519_line(2);
        let k_sign_only = make_ed25519_line(3);

        let k1_handler = k1.clone();
        let k2_handler = k2.clone();
        let pds = prusik_testutil::MockHttpClient::with_handler(move |req| {
            let query = req.url.query().unwrap_or("");
            let body = if query.contains("org.tangled.key.sshKey") {
                json!({
                    "records": [
                        { "value": { "publicKey": k1_handler, "usages": ["auth"] } },
                        { "value": { "publicKey": k_sign_only, "usages": ["sign"] } },
                        { "value": { "publicKey": "not-valid" } },
                    ]
                })
            } else if query.contains("sh.tangled.publicKey") {
                json!({
                    "records": [
                        { "value": { "key": k1_handler } }, // duplicate of k1
                        { "value": { "key": k2_handler } },
                    ]
                })
            } else {
                json!({ "records": [] })
            };
            Ok(prusik_testutil::ok_json_response(&body))
        });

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

    #[test]
    fn fetch_pds_ssh_keys_paginates_skips_404_and_propagates_500() {
        let k1 = make_ed25519_line(11);
        let k2 = make_ed25519_line(12);
        let k3 = make_ed25519_line(13);
        let did = AccountDid::new("did:plc:alice").unwrap();
        let pds_url = Url::parse("https://pds.example.com").unwrap();

        let (k1_h, k2_h, k3_h) = (k1.clone(), k2.clone(), k3.clone());
        let pds = prusik_testutil::MockHttpClient::with_handler(move |req| {
            let pairs: std::collections::HashMap<_, _> = req.url.query_pairs().collect();
            let collection = pairs.get("collection").map(std::borrow::Cow::as_ref);
            let cursor = pairs.get("cursor").map(std::borrow::Cow::as_ref);
            match (collection, cursor) {
                (Some("org.tangled.key.sshKey"), None) => {
                    Ok(prusik_testutil::ok_json_response(&json!({
                        "records": [{ "value": { "publicKey": k1_h, "usages": ["auth"] } }],
                        "cursor": "page-2"
                    })))
                }
                (Some("org.tangled.key.sshKey"), Some("page-2")) => {
                    Ok(prusik_testutil::ok_json_response(&json!({
                        "records": [{ "value": { "publicKey": k2_h, "usages": ["auth"] } }],
                        "cursor": ""
                    })))
                }
                // 404 on an unused collection is skipped without erroring.
                (Some("org.tangled.publicKey"), _) => Ok(prusik_ports::HttpResponse {
                    status: http::StatusCode::NOT_FOUND,
                    headers: http::HeaderMap::new(),
                    body: bytes::Bytes::new(),
                }),
                (Some("sh.tangled.publicKey"), None) => {
                    Ok(prusik_testutil::ok_json_response(&json!({
                        "records": [{ "value": { "key": k3_h } }]
                    })))
                }
                other => panic!("unexpected listRecords request: {other:?}"),
            }
        });

        let keys = futures::executor::block_on(fetch_pds_ssh_keys(&pds, &pds_url, &did)).unwrap();
        assert_eq!(
            keys,
            vec![
                parse_authorized_key(&k1).unwrap(),
                parse_authorized_key(&k2).unwrap(),
                parse_authorized_key(&k3).unwrap(),
            ]
        );

        // 500 from PDS propagates as transient AtprotoError::PdsStatus.
        let pds_500 = prusik_testutil::MockHttpClient::with_handler(|_req| {
            Ok(prusik_ports::HttpResponse {
                status: http::StatusCode::INTERNAL_SERVER_ERROR,
                headers: http::HeaderMap::new(),
                body: bytes::Bytes::new(),
            })
        });
        let err =
            futures::executor::block_on(fetch_pds_ssh_keys(&pds_500, &pds_url, &did)).unwrap_err();
        assert!(matches!(
            err,
            AtprotoError::PdsStatus { did: ref d, status: 500 } if *d == did
        ));
        assert!(err.is_transient());
    }

    #[test]
    fn fetch_pds_signing_ssh_keys_and_gpg_keys_filter_usages_and_armored_blocks() {
        let k_auth = make_ed25519_line(21);
        let k_sign = make_ed25519_line(22);
        let k_legacy = make_ed25519_line(23);
        let pgp_block =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n-----END PGP PUBLIC KEY BLOCK-----";

        let (k_auth_h, k_sign_h, k_legacy_h) = (k_auth.clone(), k_sign.clone(), k_legacy.clone());
        let pds = prusik_testutil::MockHttpClient::with_handler(move |req| {
            let query = req.url.query().unwrap_or("");
            let body = if query.contains("org.tangled.key.sshKey") {
                json!({
                    "records": [
                        { "value": { "publicKey": k_auth_h, "usages": ["auth"] } },
                        { "value": { "publicKey": k_sign_h, "usages": ["sign"] } },
                    ]
                })
            } else if query.contains("sh.tangled.publicKey") {
                json!({ "records": [{ "value": { "key": k_legacy_h } }] })
            } else if query.contains("org.tangled.key.gpgKey") {
                json!({
                    "records": [
                        { "value": { "publicKey": pgp_block } },
                        { "value": { "publicKey": "not a pgp block" } },
                    ]
                })
            } else {
                json!({ "records": [] })
            };
            Ok(prusik_testutil::ok_json_response(&body))
        });

        let pds_url = Url::parse("https://pds.example.com").unwrap();
        let did = AccountDid::new("did:plc:signer0000000000000001").unwrap();

        let sign_keys =
            futures::executor::block_on(fetch_pds_signing_ssh_keys(&pds, &pds_url, &did)).unwrap();
        assert_eq!(
            sign_keys,
            vec![
                parse_authorized_key(&k_sign).unwrap(),
                parse_authorized_key(&k_legacy).unwrap(),
            ]
        );

        let gpg_keys =
            futures::executor::block_on(fetch_pds_gpg_keys(&pds, &pds_url, &did)).unwrap();
        assert_eq!(gpg_keys, vec![pgp_block.to_owned()]);
    }
}
