use std::collections::HashSet;
use std::hash::Hash;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prusik_ports::{HttpClient, HttpRequest};
use prusik_types::AccountDid;
use serde::Deserialize;
use serde::de::DeserializeOwned;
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
struct ListRecordsResp<R> {
    records: Vec<RecordEnvelope<R>>,
    #[serde(default)]
    cursor: Option<String>,
}

#[derive(Deserialize)]
struct RecordEnvelope<R> {
    value: R,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SshKeyRecord {
    #[serde(alias = "key", default)]
    public_key: Option<String>,
    #[serde(default)]
    usages: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct GpgKeyRecord {
    #[serde(alias = "key", alias = "armored", default)]
    public_key: Option<String>,
}

async fn fetch_pds_keys<R, K>(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
    collections: &[&str],
    mut extract: impl FnMut(R) -> Option<K>,
) -> Result<Vec<K>, AtprotoError>
where
    R: DeserializeOwned,
    K: Eq + Hash + Clone,
{
    let mut keys = Vec::new();
    let mut seen = HashSet::new();

    for collection in collections {
        let mut cursor: Option<String> = None;
        for _ in 0..PUBKEY_MAX_PAGES {
            let mut url = pds.clone();
            url.path_segments_mut()
                .map_err(|_| {
                    AtprotoError::Resolution(format!("invalid service endpoint URL: {pds}"))
                })?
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
            if matches!(resp.status.as_u16(), 400 | 404) {
                break;
            }

            if !resp.status.is_success() {
                return Err(AtprotoError::UpstreamStatus {
                    context: format!("PDS listRecords for {did}"),
                    status: resp.status.as_u16(),
                });
            }

            let page: ListRecordsResp<R> = serde_json::from_slice(&resp.body)
                .map_err(|e| AtprotoError::Resolution(format!("malformed DID document: {e}")))?;
            for env in page.records.into_iter().take(PUBKEY_PAGE_LIMIT) {
                if let Some(key) = extract(env.value)
                    && seen.insert(key.clone())
                {
                    keys.push(key);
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

async fn fetch_pds_ssh_keys_for_usage(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
    usage: SshKeyUsage,
) -> Result<Vec<SshPublicKey>, AtprotoError> {
    let needle = match usage {
        SshKeyUsage::Auth => "auth",
        SshKeyUsage::Sign => "sign",
    };

    fetch_pds_keys(http, pds, did, &SSH_KEY_COLLECTIONS, |rec: SshKeyRecord| {
        let allowed = rec
            .usages
            .as_ref()
            .is_none_or(|u| u.iter().any(|x| x == needle));

        allowed
            .then_some(rec.public_key)
            .flatten()
            .and_then(|line| parse_authorized_key(&line).ok())
    })
    .await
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

/// Fetches armored OpenPGP/GPG public key blocks published on `pds` for `did`
/// across [`GPG_KEY_COLLECTIONS`], deduplicated verbatim.
pub async fn fetch_pds_gpg_keys(
    http: &dyn HttpClient,
    pds: &Url,
    did: &AccountDid,
) -> Result<Vec<String>, AtprotoError> {
    fetch_pds_keys(http, pds, did, &GPG_KEY_COLLECTIONS, |rec: GpgKeyRecord| {
        let armored = rec.public_key.as_deref()?.trim();

        armored
            .contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            .then(|| armored.to_owned())
    })
    .await
}

#[cfg(test)]
mod tests {
    use prusik_testutil::{MockHttpClient, ok_json_response, status_response};
    use serde_json::json;

    use super::*;

    fn ssh_blob(algo: &[u8], fields: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in std::iter::once(algo).chain(fields.iter().copied()) {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }

        out
    }

    fn ed25519_line(seed: u8) -> String {
        format!(
            "ssh-ed25519 {} user@host",
            STANDARD.encode(ssh_blob(b"ssh-ed25519", &[&[seed; 32]]))
        )
    }

    #[test]
    fn parse_authorized_key_valid_and_malformed_wire_blobs() {
        for (algo, fields) in [
            ("ssh-ed25519", &[&[0x11u8; 32][..]][..]),
            ("ecdsa-sha2-nistp256", &[b"nistp256", &[0x04; 65]]),
            ("ssh-rsa", &[&[0x01, 0x00, 0x01], &[0xaa; 256]]),
            ("sk-ssh-ed25519@openssh.com", &[&[0x22; 32], b"ssh:"]),
            ("ssh-ed25519", &[&[1], &[2], &[3], &[4], &[5], &[6], &[7]]),
        ] {
            let blob = ssh_blob(algo.as_bytes(), fields);
            let line = format!("{algo} {} test@prusik", STANDARD.encode(&blob));
            assert_eq!(parse_authorized_key(&line).unwrap().wire_blob, blob);
        }

        let wrap = |algo: &str, blob: &[u8]| format!("{algo} {}", STANDARD.encode(blob));
        let mut trunc_key = ssh_blob(b"ssh-ed25519", &[]);
        trunc_key.extend_from_slice(&32u32.to_be_bytes());
        trunc_key.extend_from_slice(&[9u8; 16]);
        let mut overlong = u32::MAX.to_be_bytes().to_vec();
        overlong.extend_from_slice(b"short");
        let mut trailing = ssh_blob(b"ssh-ed25519", &[&[7u8; 32]]);
        trailing.extend_from_slice(&[0xde, 0xad]);

        for bad in [
            "ssh-ed25519".to_owned(),
            ed25519_line(7).replacen("ssh-ed25519", "ssh-rsa", 1),
            wrap("ssh-ed25519", &[]),
            wrap("ssh-ed25519", &ssh_blob(b"ssh-ed25519", &[])),
            wrap("ssh-ed25519", &[0, 0, 1]),
            wrap("ssh-ed25519", &trunc_key),
            wrap("ssh-ed25519", &overlong),
            wrap("ssh-ed25519", &trailing),
            wrap("ssh-ed25519", &ssh_blob(b"ssh-ed25519", &[&[]])),
            wrap(
                "ssh-ed25519",
                &ssh_blob(
                    b"ssh-ed25519",
                    &[&[1], &[2], &[3], &[4], &[5], &[6], &[7], &[8]],
                ),
            ),
            wrap(
                "ssh-ed25519,bad",
                &ssh_blob(b"ssh-ed25519,bad", &[&[1; 32]]),
            ),
            format!("command=\"true\",no-pty {}", ed25519_line(7)),
        ] {
            assert!(parse_authorized_key(&bad).is_err(), "{bad}");
        }

        assert!(validate_ssh_wire_blob(&[]).is_err());
        assert!(validate_ssh_wire_blob(&ssh_blob(b"ssh ed25519", &[&[1; 32]])).is_err());
    }

    #[test]
    fn fetch_pds_keys_paginates_filters_usages_skips_404_dedups_and_propagates_500() {
        let (k1, k2, k3, k_sign) = (
            ed25519_line(1),
            ed25519_line(2),
            ed25519_line(3),
            ed25519_line(4),
        );
        let pgp =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n-----END PGP PUBLIC KEY BLOCK-----";
        let (k1h, k2h, k3h, ksh) = (k1.clone(), k2.clone(), k3.clone(), k_sign.clone());

        let pds = MockHttpClient::with_handler(move |req| {
            let pairs: std::collections::HashMap<_, _> = req.url.query_pairs().collect();
            let col = pairs.get("collection").map(std::borrow::Cow::as_ref);
            let cur = pairs.get("cursor").map(std::borrow::Cow::as_ref);

            match (col, cur) {
                (Some("org.tangled.key.sshKey"), None) => Ok(ok_json_response(&json!({
                    "records": [
                        { "value": { "publicKey": k1h, "usages": ["auth"] } },
                        { "value": { "publicKey": ksh, "usages": ["sign"] } },
                        { "value": { "publicKey": "not-valid" } },
                    ],
                    "cursor": "page-2"
                }))),
                (Some("org.tangled.key.sshKey"), Some("page-2")) => Ok(ok_json_response(&json!({
                    "records": [{ "value": { "publicKey": k2h, "usages": ["auth"] } }],
                    "cursor": ""
                }))),
                (Some("org.tangled.publicKey"), _) => {
                    Ok(status_response(http::StatusCode::NOT_FOUND))
                }
                (Some("sh.tangled.publicKey"), None) => Ok(ok_json_response(&json!({
                    "records": [
                        { "value": { "key": k1h } }, // dup
                        { "value": { "key": k3h } },
                    ]
                }))),
                (Some("org.tangled.key.gpgKey"), None) => Ok(ok_json_response(&json!({
                    "records": [
                        { "value": { "publicKey": pgp } },
                        { "value": { "publicKey": "not a pgp block" } },
                    ]
                }))),
                _ => Ok(ok_json_response(&json!({ "records": [] }))),
            }
        });

        let pds_url = Url::parse("https://pds.example.com").unwrap();
        let did = AccountDid::new("did:plc:alice").unwrap();

        futures::executor::block_on(async {
            let auth = fetch_pds_ssh_keys(&pds, &pds_url, &did).await.unwrap();
            assert_eq!(
                auth,
                [&k1, &k2, &k3].map(|l| parse_authorized_key(l).unwrap())
            );

            let sign = fetch_pds_signing_ssh_keys(&pds, &pds_url, &did)
                .await
                .unwrap();
            assert_eq!(
                sign,
                [&k_sign, &k1, &k3].map(|l| parse_authorized_key(l).unwrap())
            );
            assert_eq!(
                fetch_pds_gpg_keys(&pds, &pds_url, &did).await.unwrap(),
                vec![pgp]
            );

            let pds_500 = MockHttpClient::with_handler(|_| {
                Ok(status_response(http::StatusCode::INTERNAL_SERVER_ERROR))
            });
            let err = fetch_pds_ssh_keys(&pds_500, &pds_url, &did)
                .await
                .unwrap_err();
            assert!(
                matches!(err, AtprotoError::UpstreamStatus { status: 500, .. })
                    && err.is_transient()
            );
        });
    }
}
