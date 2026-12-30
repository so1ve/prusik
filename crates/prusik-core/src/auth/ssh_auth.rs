//! Trusted HMAC-SHA256 gateway authentication (`Authorization: PrusikSsh ...`)
//! and `GET /_internal/ssh/repo-access` endpoint for `prusik ssh-gateway`.
//!
//! Tokens use RFC 2104 HMAC-SHA256 over the base64url-encoded JSON claims:
//! `PrusikSsh <b64url(json)>.<b64url(hmac_sha256(secret, b64url(json)))>`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Method, StatusCode, header};
use prusik_ports::ListRecordsQuery;
use prusik_social::collaborator_collection;
use prusik_types::{AccountDid, RepoDid, Visibility, WireError, constant_time_eq};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::KnotService;
use crate::http_types::{CoreRequest, CoreResponse, CoreResult};

/// HTTP `Authorization` scheme name used by `prusik ssh-gateway`.
pub const SSH_AUTH_SCHEME: &str = "PrusikSsh";

/// Literal `Authorization` header prefix (`"PrusikSsh "`).
pub const SSH_AUTH_PREFIX: &str = "PrusikSsh ";

/// Allowed clock skew in seconds when validating expired `PrusikSsh` tokens.
pub const SSH_TOKEN_CLOCK_SKEW_SECS: i64 = 60;

/// Maximum allowed future `exp` horizon in seconds (supports 1800–3600s
/// streaming push tokens plus clock skew).
pub const SSH_TOKEN_MAX_FUTURE_SECS: i64 = 3660;

/// Default TTL in seconds for `Transfer` gateway tokens (30 minutes, matching
/// long-running streaming `git-receive-pack` pushes).
pub const SSH_TRANSFER_TOKEN_TTL_SECS: i64 = 1800;

/// Default TTL in seconds for `RepoAccess` gateway tokens.
pub const SSH_REPO_ACCESS_TOKEN_TTL_SECS: i64 = 60;

const COLLABORATOR_PAGE_LIMIT: u32 = 100;

/// Claims carried inside an HMAC-signed `PrusikSsh` internal gateway token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum SshGatewayClaims {
    /// Authorizes Git Smart HTTP / Git LFS transfer read or write requests
    /// acting as `sub`.
    Transfer { sub: AccountDid, exp: i64 },
    /// Authorizes `GET /_internal/ssh/repo-access` lookups for `git@`
    /// offered-key authentication.
    RepoAccess { exp: i64 },
}

impl SshGatewayClaims {
    /// Returns the Unix timestamp (seconds) at which these claims expire.
    pub const fn exp(&self) -> i64 {
        match self {
            Self::Transfer { exp, .. } | Self::RepoAccess { exp } => *exp,
        }
    }
}

/// JSON response payload returned by `GET /_internal/ssh/repo-access`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SshRepoAccessResponse {
    pub repo_did: RepoDid,
    pub visibility: Visibility,
    pub owner: AccountDid,
    pub collaborators: Vec<AccountDid>,
}

/// Returns `true` if `header_value` begins with the `"PrusikSsh "` scheme
/// prefix.
pub fn is_ssh_gateway_auth_header(header_value: &str) -> bool {
    header_value.trim_start().starts_with(SSH_AUTH_PREFIX)
}

/// Computes RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        block[..hashed.len()].copy_from_slice(&hashed);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Signs `claims` with `secret`, returning the complete `Authorization` header
/// value `"PrusikSsh <b64url(json)>.<b64url(hmac_sha256)>"`.
///
/// The HMAC is computed over the exact base64url-encoded payload segment
/// (`HMAC-SHA256(secret, b64url(json))`).
pub fn sign_ssh_gateway_token(secret: &str, claims: &SshGatewayClaims) -> String {
    let payload_json =
        serde_json::to_vec(claims).expect("SshGatewayClaims JSON serialization is infallible");
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let mac = hmac_sha256(secret.as_bytes(), payload_b64.as_bytes());
    let mac_b64 = URL_SAFE_NO_PAD.encode(mac);
    format!("{SSH_AUTH_PREFIX}{payload_b64}.{mac_b64}")
}

/// Verifies a `PrusikSsh` `Authorization` header against `secret` and
/// `now_unix_secs` using constant-time HMAC comparison.
///
/// Returns `None` if `secret` is empty, the header scheme or framing is
/// malformed, the HMAC does not match, the claims JSON is invalid, the token
/// is expired (`exp + 60 < now_unix_secs`), or its expiry is absurdly far in
/// the future (`exp > now_unix_secs + 3660`).
pub fn verify_ssh_gateway_token(
    secret: &str,
    header_value: &str,
    now_unix_secs: i64,
) -> Option<SshGatewayClaims> {
    if secret.is_empty() {
        return None;
    }
    let token = header_value.trim().strip_prefix(SSH_AUTH_PREFIX)?;
    let (payload_b64, mac_b64) = token.split_once('.')?;
    if payload_b64.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
        return None;
    }

    let provided_mac = URL_SAFE_NO_PAD.decode(mac_b64).ok()?;
    let expected_mac = hmac_sha256(secret.as_bytes(), payload_b64.as_bytes());
    if !constant_time_eq(&provided_mac, &expected_mac) {
        return None;
    }

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let claims: SshGatewayClaims = serde_json::from_slice(&payload_bytes).ok()?;
    let exp = claims.exp();
    if exp.saturating_add(SSH_TOKEN_CLOCK_SKEW_SECS) < now_unix_secs {
        return None;
    }
    if exp > now_unix_secs.saturating_add(SSH_TOKEN_MAX_FUTURE_SECS) {
        return None;
    }
    Some(claims)
}

impl KnotService {
    /// Lists all active, non-blocked collaborator account DIDs recorded in
    /// `org.tangled.graph.collaborator` for `repo_did` (excluding `owner`).
    async fn active_repo_collaborators(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
    ) -> CoreResult<Vec<AccountDid>> {
        let col = collaborator_collection();
        let mut collaborators = Vec::new();
        let mut cursor: Option<String> = None;

        loop {
            let page = self
                .meta
                .list_records(
                    repo_did,
                    ListRecordsQuery {
                        collection: col.clone(),
                        limit: COLLABORATOR_PAGE_LIMIT,
                        cursor: cursor.clone(),
                        reverse: true,
                    },
                )
                .await?;
            let page_len = page.len();
            let next_cursor = page.last().map(|rec| rec.rkey.as_str().to_owned());

            for rec in page {
                if let Ok(did) = AccountDid::new(rec.rkey.as_str())
                    && &did != owner
                    && !self.is_account_blocked(&did).await?
                {
                    collaborators.push(did);
                }
            }

            if page_len < COLLABORATOR_PAGE_LIMIT as usize || next_cursor == cursor {
                break;
            }
            cursor = next_cursor;
        }

        Ok(collaborators)
    }

    /// Resolves repository visibility, owner, and active non-blocked
    /// collaborators for SSH offered-key (`git@`) authentication using the
    /// exact same path rules as Git Smart HTTP (`seg1` alone as `RepoDid`, or
    /// `seg1` + `seg2` as `owner/name`).
    ///
    /// Returns `Ok(None)` when the repository does not exist on this knot.
    pub async fn resolve_ssh_repo_access(
        &self,
        seg1: &str,
        seg2: Option<&str>,
    ) -> CoreResult<Option<SshRepoAccessResponse>> {
        let target = match self.resolve_git_route_repo(seg1, seg2).await {
            Ok(target) => target,
            Err(err) if err.status == StatusCode::NOT_FOUND => return Ok(None),
            Err(err) => return Err(err),
        };
        let collaborators = self
            .active_repo_collaborators(&target.repo.did, &target.repo.owner)
            .await?;
        Ok(Some(SshRepoAccessResponse {
            repo_did: target.repo.did,
            visibility: target.repo.visibility,
            owner: target.repo.owner,
            collaborators,
        }))
    }

    /// `GET /_internal/ssh/repo-access?seg1=<...>[&seg2=<...>]`
    ///
    /// Resolves a repository using the exact same rules as Git Smart HTTP
    /// (`seg1` alone as `RepoDid`, or `seg1` + `seg2` as `owner/name`) and
    /// returns its visibility, owner, and active non-blocked collaborators for
    /// `prusik ssh-gateway` offered-key authentication.
    pub(crate) async fn handle_ssh_repo_access(&self, req: &CoreRequest) -> CoreResponse {
        let Some(secret) = self.ssh_gateway_secret() else {
            return CoreResponse::wire_error(&WireError::not_found(
                "SSH gateway internal endpoints are disabled",
            ));
        };
        if req.method != Method::GET {
            return CoreResponse::empty(StatusCode::METHOD_NOT_ALLOWED);
        }

        let Some(auth_hdr) = req.header_str(&header::AUTHORIZATION) else {
            return CoreResponse::wire_error(&WireError::auth_required(
                "missing SSH gateway Authorization header",
            ));
        };
        let now = self.clock.now_unix_seconds();
        let Some(SshGatewayClaims::RepoAccess { .. }) =
            verify_ssh_gateway_token(secret, auth_hdr, now)
        else {
            return CoreResponse::wire_error(&WireError::auth_required(
                "invalid SSH gateway authorization token",
            ));
        };

        let Some(seg1) = req.query_param("seg1").filter(|s| !s.is_empty()) else {
            return CoreResponse::wire_error(&WireError::invalid_request(
                "missing seg1 query parameter",
            ));
        };
        let seg2 = req.query_param("seg2").filter(|s| !s.is_empty());

        let resp = match self.resolve_ssh_repo_access(&seg1, seg2.as_deref()).await {
            Ok(Some(resp)) => resp,
            Ok(None) => {
                return CoreResponse::wire_error(&WireError::repo_not_found(
                    "repository not found on this knot",
                ));
            }
            Err(err) => return CoreResponse::core_error(err),
        };
        CoreResponse::ok_json(&resp).with_static_header(header::CACHE_CONTROL, "no-store")
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::lowercase_hex;

    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_vectors() {
        // RFC 4231 Test Case 1 (20-byte key)
        let mac1 = hmac_sha256(&[0x0bu8; 20], b"Hi There");
        assert_eq!(
            lowercase_hex(&mac1),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2 ("Jefe")
        let mac2 = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            lowercase_hex(&mac2),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 6 (131-byte key > 64-byte SHA-256 block size)
        let mac6 = hmac_sha256(
            &[0xaau8; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            lowercase_hex(&mac6),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn sign_and_verify_transfer_and_repo_access_tokens() {
        let secret = "super-secret-gateway-hmac-key";
        let now = 1_700_000_000;
        let sub = AccountDid::new("did:plc:alice").unwrap();

        let transfer = SshGatewayClaims::Transfer {
            sub: sub.clone(),
            exp: now + SSH_TRANSFER_TOKEN_TTL_SECS,
        };
        let transfer_json: serde_json::Value = serde_json::to_value(&transfer).unwrap();
        assert_eq!(
            transfer_json,
            serde_json::json!({
                "kind": "transfer",
                "sub": "did:plc:alice",
                "exp": now + SSH_TRANSFER_TOKEN_TTL_SECS,
            })
        );

        let transfer_hdr = sign_ssh_gateway_token(secret, &transfer);
        assert!(is_ssh_gateway_auth_header(&transfer_hdr));
        assert_eq!(
            verify_ssh_gateway_token(secret, &transfer_hdr, now),
            Some(transfer.clone())
        );

        let repo_access = SshGatewayClaims::RepoAccess {
            exp: now + SSH_REPO_ACCESS_TOKEN_TTL_SECS,
        };
        let repo_access_json: serde_json::Value = serde_json::to_value(&repo_access).unwrap();
        assert_eq!(
            repo_access_json,
            serde_json::json!({
                "kind": "repo-access",
                "exp": now + SSH_REPO_ACCESS_TOKEN_TTL_SECS,
            })
        );
        let access_hdr = sign_ssh_gateway_token(secret, &repo_access);
        assert_eq!(
            verify_ssh_gateway_token(secret, &access_hdr, now),
            Some(repo_access)
        );
    }

    #[test]
    fn verify_rejects_bad_sig_wrong_secret_expiry_far_future_and_malformed_headers() {
        let secret = "gateway-secret-1";
        let now = 1_700_000_000;
        let sub = AccountDid::new("did:plc:alice").unwrap();

        let valid = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::Transfer {
                sub: sub.clone(),
                exp: now + 300,
            },
        );

        // Wrong secret and empty secret rejected
        assert_eq!(verify_ssh_gateway_token("other-secret", &valid, now), None);
        assert_eq!(verify_ssh_gateway_token("", &valid, now), None);

        // Tampered payload or MAC rejected
        let (prefix_payload, mac) = valid.rsplit_once('.').unwrap();
        let tampered_mac = format!("{prefix_payload}.{}", "A".repeat(mac.len()));
        assert_eq!(verify_ssh_gateway_token(secret, &tampered_mac, now), None);

        let extra_dot = format!("{valid}.extra");
        assert_eq!(verify_ssh_gateway_token(secret, &extra_dot, now), None);

        assert_eq!(
            verify_ssh_gateway_token(secret, "Bearer some.jwt.token", now),
            None
        );

        // Boundary expiry checks: exp + 60 == now allowed, exp + 60 < now
        // rejected
        let boundary_ok = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::RepoAccess {
                exp: now - SSH_TOKEN_CLOCK_SKEW_SECS,
            },
        );
        assert!(verify_ssh_gateway_token(secret, &boundary_ok, now).is_some());

        let expired = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::RepoAccess {
                exp: now - SSH_TOKEN_CLOCK_SKEW_SECS - 1,
            },
        );
        assert_eq!(verify_ssh_gateway_token(secret, &expired, now), None);

        // Boundary far-future checks: exp == now + 3660 allowed, exp > now +
        // 3660 rejected
        let max_future_ok = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::Transfer {
                sub: sub.clone(),
                exp: now + SSH_TOKEN_MAX_FUTURE_SECS,
            },
        );
        assert!(verify_ssh_gateway_token(secret, &max_future_ok, now).is_some());

        let too_far = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::Transfer {
                sub,
                exp: now + SSH_TOKEN_MAX_FUTURE_SECS + 1,
            },
        );
        assert_eq!(verify_ssh_gateway_token(secret, &too_far, now), None);
    }
}
