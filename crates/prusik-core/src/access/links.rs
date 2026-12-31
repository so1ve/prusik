//! Short-lived signed read links (`tangled-link+jwt`) minted by
//! `org.tangled.repo.mintLink` and verified on XRPC and Git read routes.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use prusik_atproto::{sign_es256k_jwt, verify_secp256k1};
use prusik_protocol::xrpc::{UploadPackProbe, XrpcEndpoint, is_git_linkable, is_xrpc_linkable};
use prusik_types::{AccountDid, Nsid, RepoDid, WireError};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::KnotService;
use crate::http_types::{CoreRequest, CoreResult};

const LINK_JWT_TYP: &str = "tangled-link+jwt";
const LINK_LIFETIME_SECS: i64 = 60;
const GIT_LINK_LIFETIME_SECS: i64 = 900;
const MAX_LINK_PAIRS: usize = 32;
const MAX_LINK_QUERY_BYTES: usize = 4_096;
const MAX_DOWNLOAD_FILENAME_BYTES: usize = 255;

/// Verified compact read link token extracted from `?token=...` or Git Basic
/// `x-access-token:<token>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLink {
    pub member: AccountDid,
    pub download: Option<String>,
}

/// Output of [`mint_read_link`] (also the canonical wire payload for
/// `org.tangled.repo.mintLink`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MintedLink {
    pub url: String,
    pub expires_at: String,
}

/// Target surface authorized by a minted read link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Git,
    Xrpc,
}

/// Classifies `method` as a linkable Git or XRPC read method, or rejects it
/// with `400 InvalidRequest`.
pub fn classify_link_method(method: &str) -> CoreResult<LinkKind> {
    if is_git_linkable(method) {
        Ok(LinkKind::Git)
    } else if is_xrpc_linkable(method) {
        Ok(LinkKind::Xrpc)
    } else {
        Err(WireError::invalid_request(format!(
            "{method} isn't a method a link can open"
        )))
    }
}

#[derive(Serialize, Deserialize)]
struct LinkJwtHeader {
    alg: String,
    typ: String,
}

#[derive(Serialize, Deserialize)]
struct LinkJwtClaims {
    iss: String,
    aud: String,
    sub: String,
    iat: i64,
    exp: i64,
    repos: Vec<String>,
    method: String,
    q: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    download: Option<String>,
}

fn canonical_query_from_pairs(mut pairs: Vec<(String, String)>) -> String {
    pairs.sort();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(&k, &v);
    }
    ser.finish()
}

fn parse_link_params(params: Map<String, Value>) -> CoreResult<String> {
    let mut pairs = Vec::new();
    for (name, value) in params {
        if name.is_empty() || name == "token" {
            return Err(WireError::invalid_request(format!(
                "link param cannot be named {name:?}"
            )));
        }
        let items = match value {
            Value::Array(arr) => arr,
            single => vec![single],
        };
        for item in items {
            let text = match item {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) if !n.is_f64() => n.to_string(),
                _ => {
                    return Err(WireError::invalid_request(format!(
                        "param {name} must be a string, integer, boolean, or list of those"
                    )));
                }
            };
            pairs.push((name.clone(), text));
        }
    }
    if pairs.len() > MAX_LINK_PAIRS {
        return Err(WireError::invalid_request(format!(
            "link accepts at most {MAX_LINK_PAIRS} params"
        )));
    }
    let query = canonical_query_from_pairs(pairs);
    if query.len() > MAX_LINK_QUERY_BYTES {
        return Err(WireError::invalid_request(format!(
            "link query exceeds {MAX_LINK_QUERY_BYTES} bytes"
        )));
    }

    Ok(query)
}

fn validate_download_name(name: &str) -> CoreResult<String> {
    if name.is_empty()
        || name.len() > MAX_DOWNLOAD_FILENAME_BYTES
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '"' | '\r' | '\n'))
    {
        return Err(WireError::invalid_request("invalid download filename"));
    }

    Ok(name.to_owned())
}

fn verify_link_jwt(
    svc: &KnotService,
    token: &str,
    expected_repo: &RepoDid,
    expected_method: &str,
    expected_canonical_query: &str,
) -> Option<VerifiedLink> {
    let mut parts = token.split('.');
    let h_b64 = parts.next()?;
    let p_b64 = parts.next()?;
    let s_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let header: LinkJwtHeader =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h_b64).ok()?).ok()?;
    if header.alg != "ES256K" || !header.typ.eq_ignore_ascii_case(LINK_JWT_TYP) {
        return None;
    }
    let claims: LinkJwtClaims =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p_b64).ok()?).ok()?;
    let sig = URL_SAFE_NO_PAD.decode(s_b64).ok()?;
    if sig.len() != 64 {
        return None;
    }
    let signing_input = format!("{h_b64}.{p_b64}");
    verify_secp256k1(
        &svc.signer.public_key_compressed(),
        signing_input.as_bytes(),
        &sig,
    )
    .ok()?;

    let now = svc.clock.now_unix_seconds();
    if claims.iss != svc.knot_id.as_str()
        || claims.aud != svc.knot_id.as_str()
        || claims.exp <= now
        || claims.method != expected_method
        || !claims.repos.iter().any(|r| r == expected_repo.as_str())
    {
        return None;
    }
    let expected_q = URL_SAFE_NO_PAD.encode(Sha256::digest(expected_canonical_query.as_bytes()));
    if claims.q != expected_q {
        return None;
    }
    let member = AccountDid::new(&claims.sub).ok()?;

    Some(VerifiedLink {
        member,
        download: claims.download,
    })
}

/// Verifies a `?token=<jwt>` query parameter on an XRPC read request.
///
/// Checks for the presence of `?token=` first before consulting
/// [`is_xrpc_linkable`]. Returns `None` when absent or invalid (degrading to
/// anonymous per `knot2`).
pub fn verify_xrpc_link(
    svc: &KnotService,
    req: &CoreRequest,
    repo_did: &RepoDid,
    method: &str,
) -> Option<VerifiedLink> {
    let token = req.query_param("token")?;
    if !is_xrpc_linkable(method) {
        return None;
    }
    let pairs: Vec<(String, String)> = req
        .query_pairs()
        .into_iter()
        .filter(|(k, _)| k != "token")
        .collect();
    let canonical = canonical_query_from_pairs(pairs);
    verify_link_jwt(svc, &token, repo_did, method, &canonical)
}

/// Verifies a `tangled-link+jwt` minted for `org.tangled.git.uploadPack`.
pub fn verify_git_link(svc: &KnotService, repo_did: &RepoDid, token: &str) -> Option<AccountDid> {
    verify_link_jwt(svc, token, repo_did, UploadPackProbe::NSID, "").map(|l| l.member)
}

/// Validates parameters and mints a short-lived signed read link URL for an
/// authorized repository member.
pub fn mint_read_link(
    svc: &KnotService,
    repo_did: &RepoDid,
    member: &AccountDid,
    method: &Nsid,
    params: Map<String, Value>,
    download: Option<&str>,
) -> CoreResult<MintedLink> {
    let kind = classify_link_method(method.as_str())?;
    let is_git = kind == LinkKind::Git;
    if is_git && (!params.is_empty() || download.is_some()) {
        return Err(WireError::invalid_request(
            "a git read link takes no params or download name",
        ));
    }

    let canonical_query = parse_link_params(params)?;
    let download = download.map(validate_download_name).transpose()?;

    let now = svc.now_unix_seconds();
    let ttl = if is_git {
        GIT_LINK_LIFETIME_SECS
    } else {
        LINK_LIFETIME_SECS
    };
    let expires_at = now.saturating_add_secs(ttl);
    let q = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_query.as_bytes()));

    let claims = LinkJwtClaims {
        iss: svc.knot_id.as_str().to_owned(),
        aud: svc.knot_id.as_str().to_owned(),
        sub: member.as_str().to_owned(),
        iat: now.get(),
        exp: expires_at.get(),
        repos: vec![repo_did.as_str().to_owned()],
        method: method.as_str().to_owned(),
        q,
        download,
    };
    let token = sign_es256k_jwt(svc.signer.as_ref(), LINK_JWT_TYP, &claims)?;

    let url = if is_git {
        let mut git_url = svc.config.service_url.clone();
        git_url.set_path(&format!("/{}", repo_did.as_str()));
        let _ = git_url.set_username("x-access-token");
        let _ = git_url.set_password(Some(&token));
        git_url.to_string()
    } else {
        let base = svc.config.service_url.as_str().trim_end_matches('/');
        if canonical_query.is_empty() {
            format!("{base}/xrpc/{method}?token={token}")
        } else {
            format!("{base}/xrpc/{method}?{canonical_query}&token={token}")
        }
    };

    Ok(MintedLink {
        url,
        expires_at: expires_at.to_rfc3339_utc(),
    })
}
