//! Pure `PrusikSsh` internal HMAC-SHA256 gateway authentication protocol
//! shared between `prusik-core` and `prusik-ssh`.
//!
//! Tokens use RFC 2104 HMAC-SHA256 over the base64url-encoded JSON claims:
//! `PrusikSsh <b64url(json)>.<b64url(hmac_sha256(secret, b64url(json)))>`.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use prusik_types::{AccountDid, RepoDid, Visibility};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::xrpc::XrpcQuery;

type HmacSha256 = Hmac<Sha256>;

/// Internal HTTP endpoint path used by `prusik ssh-gateway` to resolve
/// repository visibility, owner, and collaborator allowlists.
pub const SSH_REPO_ACCESS_ENDPOINT: &str = "/_internal/ssh/repo-access";

/// Query parameters for `GET /_internal/ssh/repo-access`.
#[derive(Debug, Clone, PartialEq, Eq, XrpcQuery)]
pub struct SshRepoAccessQuery {
    pub seg1: String,
    pub seg2: Option<String>,
}

/// HTTP `Authorization` scheme name for internal SSH gateway tokens
/// (`"PrusikSsh"`).
pub const SSH_GATEWAY_AUTH_SCHEME: &str = "PrusikSsh";

/// Allowed clock skew in seconds when validating expired `PrusikSsh` tokens.
pub const SSH_GATEWAY_CLOCK_SKEW_SECS: i64 = 60;

/// Maximum allowed future `exp` horizon in seconds (supports 1800–3600s
/// streaming push tokens plus clock skew).
pub const SSH_GATEWAY_MAX_FUTURE_SECS: i64 = 3660;

/// Default TTL in seconds for `Transfer` gateway tokens (30 minutes, matching
/// long-running streaming `git-receive-pack` pushes).
pub const SSH_TRANSFER_TOKEN_TTL_SECS: i64 = 1800;

/// Default TTL in seconds for `RepoAccess` gateway tokens.
pub const SSH_REPO_ACCESS_TOKEN_TTL_SECS: i64 = 60;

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

/// Errors returned while verifying a `PrusikSsh` internal gateway token.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SshGatewayAuthError {
    #[error("SSH gateway secret is not configured")]
    EmptySecret,
    #[error("malformed PrusikSsh Authorization header")]
    MalformedHeader,
    #[error("invalid PrusikSsh token signature")]
    InvalidSignature,
    #[error("invalid PrusikSsh token claims")]
    InvalidClaims,
    #[error("PrusikSsh token has expired")]
    Expired,
    #[error("PrusikSsh token expiry is too far in the future")]
    TooFarInFuture,
}

/// Returns `true` if `header_value` begins with the `"PrusikSsh "` scheme
/// prefix.
pub fn is_ssh_gateway_auth_header(header_value: &str) -> bool {
    header_value
        .trim_start()
        .strip_prefix(SSH_GATEWAY_AUTH_SCHEME)
        .is_some_and(|rest| rest.starts_with(' '))
}

/// Signs `claims` with `secret`, returning the complete `Authorization` header
/// value `"PrusikSsh <b64url(json)>.<b64url(hmac_sha256)>"`.
///
/// The HMAC is computed over the exact base64url-encoded payload segment
/// (`HMAC-SHA256(secret, b64url(json))`).
pub fn sign_ssh_gateway_token(secret: &str, claims: &SshGatewayClaims) -> String {
    let payload_json = serde_json::to_vec(claims).unwrap();
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(payload_b64.as_bytes());
    let mac_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    format!("{SSH_GATEWAY_AUTH_SCHEME} {payload_b64}.{mac_b64}")
}

/// Verifies a `PrusikSsh` `Authorization` header against `secret` and
/// `now_unix_secs` using constant-time HMAC comparison.
///
/// Rejects empty secrets, malformed header framing, mismatched HMACs, invalid
/// claims JSON, expired tokens (`exp + 60 < now_unix_secs`), and tokens with an
/// expiry further than `3660s` in the future.
pub fn verify_ssh_gateway_token(
    secret: &str,
    header_value: &str,
    now_unix_secs: i64,
) -> Result<SshGatewayClaims, SshGatewayAuthError> {
    if secret.is_empty() {
        return Err(SshGatewayAuthError::EmptySecret);
    }

    let token = header_value
        .trim()
        .strip_prefix(SSH_GATEWAY_AUTH_SCHEME)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or(SshGatewayAuthError::MalformedHeader)?;
    let (payload_b64, mac_b64) = token
        .split_once('.')
        .ok_or(SshGatewayAuthError::MalformedHeader)?;
    if payload_b64.is_empty() || mac_b64.is_empty() || mac_b64.contains('.') {
        return Err(SshGatewayAuthError::MalformedHeader);
    }

    let provided_mac = URL_SAFE_NO_PAD
        .decode(mac_b64)
        .map_err(|_| SshGatewayAuthError::InvalidSignature)?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(payload_b64.as_bytes());
    mac.verify_slice(&provided_mac)
        .map_err(|_| SshGatewayAuthError::InvalidSignature)?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| SshGatewayAuthError::InvalidClaims)?;
    let claims: SshGatewayClaims =
        serde_json::from_slice(&payload_bytes).map_err(|_| SshGatewayAuthError::InvalidClaims)?;
    let exp = claims.exp();
    if exp.saturating_add(SSH_GATEWAY_CLOCK_SKEW_SECS) < now_unix_secs {
        return Err(SshGatewayAuthError::Expired);
    }

    if exp > now_unix_secs.saturating_add(SSH_GATEWAY_MAX_FUTURE_SECS) {
        return Err(SshGatewayAuthError::TooFarInFuture);
    }

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_rejection_boundaries() {
        let secret = "gateway-secret-1";
        let now = 1_700_000_000;
        let sub = AccountDid::new("did:plc:alice").unwrap();

        for (claims, expected_json) in [
            (
                SshGatewayClaims::Transfer {
                    sub: sub.clone(),
                    exp: now + SSH_TRANSFER_TOKEN_TTL_SECS,
                },
                serde_json::json!({ "kind": "transfer", "sub": "did:plc:alice", "exp": now + SSH_TRANSFER_TOKEN_TTL_SECS }),
            ),
            (
                SshGatewayClaims::RepoAccess {
                    exp: now + SSH_REPO_ACCESS_TOKEN_TTL_SECS,
                },
                serde_json::json!({ "kind": "repo-access", "exp": now + SSH_REPO_ACCESS_TOKEN_TTL_SECS }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&claims).unwrap(), expected_json);
            let hdr = sign_ssh_gateway_token(secret, &claims);
            assert!(is_ssh_gateway_auth_header(&hdr));
            assert_eq!(verify_ssh_gateway_token(secret, &hdr, now), Ok(claims));
        }

        let valid = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::Transfer {
                sub: sub.clone(),
                exp: now + 300,
            },
        );
        let (prefix_payload, mac) = valid.rsplit_once('.').unwrap();
        let tampered = format!("{prefix_payload}.{}", "A".repeat(mac.len()));
        let extra_dot = format!("{valid}.extra");
        let expired = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::RepoAccess {
                exp: now - SSH_GATEWAY_CLOCK_SKEW_SECS - 1,
            },
        );
        let too_far = sign_ssh_gateway_token(
            secret,
            &SshGatewayClaims::Transfer {
                sub: sub.clone(),
                exp: now + SSH_GATEWAY_MAX_FUTURE_SECS + 1,
            },
        );

        for (sec, hdr, expected) in [
            (
                "other-secret",
                valid.as_str(),
                SshGatewayAuthError::InvalidSignature,
            ),
            ("", valid.as_str(), SshGatewayAuthError::EmptySecret),
            (
                secret,
                tampered.as_str(),
                SshGatewayAuthError::InvalidSignature,
            ),
            (
                secret,
                extra_dot.as_str(),
                SshGatewayAuthError::MalformedHeader,
            ),
            (
                secret,
                "Bearer some.jwt.token",
                SshGatewayAuthError::MalformedHeader,
            ),
            (secret, expired.as_str(), SshGatewayAuthError::Expired),
            (
                secret,
                too_far.as_str(),
                SshGatewayAuthError::TooFarInFuture,
            ),
        ] {
            assert_eq!(verify_ssh_gateway_token(sec, hdr, now), Err(expected));
        }

        for claims in [
            SshGatewayClaims::RepoAccess {
                exp: now - SSH_GATEWAY_CLOCK_SKEW_SECS,
            },
            SshGatewayClaims::Transfer {
                sub,
                exp: now + SSH_GATEWAY_MAX_FUTURE_SECS,
            },
        ] {
            assert!(
                verify_ssh_gateway_token(secret, &sign_ssh_gateway_token(secret, &claims), now)
                    .is_ok()
            );
        }
    }
}
