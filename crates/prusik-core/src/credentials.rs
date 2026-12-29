//! Repository credentials: key reservations (`reserveKey`), delegated
//! repository tokens (`mintToken`), and short-lived signed read links
//! (`mintLink` / `verify_*_link`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header;
use prusik_atproto::{multikey_secp256k1, sign_es256k_jwt, verify_secp256k1};
use prusik_ports::{
    Clock, Entropy, FirehoseHub, HttpClient, KeyReservation, ObjectStore, PortError, RegistryStore,
    RepoMetaStore, Signer,
};
use prusik_types::{AccountDid, Nsid, RepoDid, RepoRkey, ServiceDid, WireError, lowercase_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};

pub const RESERVE_KEY_NSID: &str = "org.tangled.repo.reserveKey";
pub const MINT_TOKEN_NSID: &str = "org.tangled.repo.mintToken";
pub const MINT_LINK_NSID: &str = "org.tangled.repo.mintLink";

const RESERVATION_TTL_SECS: i64 = 3_600;
const MAX_MINT_TOKEN_LIFETIME_SECS: i64 = 60;

const LINK_JWT_TYP: &str = "tangled-link+jwt";
const LINK_LIFETIME_SECS: i64 = 60;
const GIT_LINK_LIFETIME_SECS: i64 = 900;
const GIT_UPLOAD_PACK_METHOD: &str = "org.tangled.git.uploadPack";
const MAX_LINK_PAIRS: usize = 32;
const MAX_LINK_QUERY_BYTES: usize = 4_096;
const MAX_DOWNLOAD_FILENAME_BYTES: usize = 255;

const SPINDLE_REPO_READS: &[&str] = &[
    "org.tangled.ci.getPipeline",
    "org.tangled.ci.getWorkflowDefinition",
    "org.tangled.ci.listWorkflowDefinitions",
    "org.tangled.ci.queryPipelines",
    "org.tangled.ci.subscribePipelineLogs",
];

const SPINDLE_REPO_PUSH_METHODS: &[&str] = &[
    "org.tangled.ci.approvePipeline",
    "org.tangled.ci.cancelPipeline",
    "org.tangled.ci.retryPipeline",
    "org.tangled.event.notifyEvent",
    "org.tangled.secret.addSecret",
    "org.tangled.secret.listSecrets",
    "org.tangled.secret.removeSecret",
    "org.tangled.webhook.createWebhook",
    "org.tangled.webhook.deleteWebhook",
    "org.tangled.webhook.listWebhookDeliveries",
    "org.tangled.webhook.listWebhooks",
    "org.tangled.webhook.retryWebhookDelivery",
    "org.tangled.webhook.updateWebhook",
];

/// Read XRPC methods eligible for `org.tangled.repo.mintLink` signed URLs.
pub const LINKABLE: &[&str] = &[
    "org.tangled.git.getArchive",
    "org.tangled.git.getBlame",
    "org.tangled.git.getBlob",
    "org.tangled.git.getBranch",
    "org.tangled.git.getDiff",
    "org.tangled.git.getEntry",
    "org.tangled.git.getTag",
    "org.tangled.git.getTree",
    "org.tangled.git.listBranches",
    "org.tangled.git.listCommits",
    "org.tangled.git.listLanguages",
    "org.tangled.git.listRefs",
    "org.tangled.git.listTags",
    "com.atproto.repo.describeRepo",
    "com.atproto.repo.getRecord",
    "com.atproto.repo.listRecords",
    "com.atproto.sync.getBlob",
    "com.atproto.sync.getBlocks",
    "com.atproto.sync.getLatestCommit",
    "com.atproto.sync.getRecord",
    "com.atproto.sync.getRepo",
    "com.atproto.sync.getRepoStatus",
    "com.atproto.sync.listBlobs",
    "org.tangled.repo.listRecordVersions",
    "org.tangled.space.listRepoOps",
];

/// Verified compact read link token extracted from `?token=...` or Git Basic
/// `x-access-token:<token>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLink {
    pub member: AccountDid,
    pub download: Option<String>,
}

#[derive(Deserialize)]
struct ReserveKeyInput {
    repo: RepoDid,
    #[serde(default)]
    rkey: Option<String>,
}

#[derive(Deserialize)]
struct MintTokenInput {
    repo: RepoDid,
    aud: String,
    lxm: Nsid,
    exp: i64,
}

#[derive(Deserialize)]
struct MintLinkInput {
    repo: RepoDid,
    method: Nsid,
    #[serde(default)]
    params: Map<String, Value>,
    #[serde(default)]
    download: Option<String>,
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
            return Err(CoreError::new(WireError::invalid_request(format!(
                "link param cannot be named {name:?}"
            ))));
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
                    return Err(CoreError::new(WireError::invalid_request(format!(
                        "param {name} must be a string, integer, boolean, or list of those"
                    ))));
                }
            };
            pairs.push((name.clone(), text));
        }
    }
    if pairs.len() > MAX_LINK_PAIRS {
        return Err(CoreError::new(WireError::invalid_request(format!(
            "link accepts at most {MAX_LINK_PAIRS} params"
        ))));
    }
    let query = canonical_query_from_pairs(pairs);
    if query.len() > MAX_LINK_QUERY_BYTES {
        return Err(CoreError::new(WireError::invalid_request(format!(
            "link query exceeds {MAX_LINK_QUERY_BYTES} bytes"
        ))));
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
        return Err(CoreError::new(WireError::invalid_request(
            "invalid download filename",
        )));
    }
    Ok(name.to_owned())
}

fn parse_did_service(raw: &str) -> CoreResult<(ServiceDid, Option<String>)> {
    match raw.split_once('#') {
        Some((did_part, fragment)) => {
            if fragment.is_empty()
                || !fragment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return Err(CoreError::new(WireError::invalid_request(
                    "invalid audience DID fragment",
                )));
            }
            let did = ServiceDid::new(did_part)?;
            Ok((did, Some(fragment.to_owned())))
        }
        None => Ok((ServiceDid::new(raw)?, None)),
    }
}

impl<O, M, R, F, H, C, E, S> KnotService<O, M, R, F, H, C, E, S>
where
    O: ObjectStore,
    M: RepoMetaStore,
    R: RegistryStore,
    F: FirehoseHub,
    H: HttpClient,
    C: Clock,
    E: Entropy,
    S: Signer,
{
    /// `POST /xrpc/org.tangled.repo.reserveKey`
    pub(crate) async fn reserve_key(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[RESERVE_KEY_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.require_can_create_repo(&auth.issuer).await?;

        let input: ReserveKeyInput = parse_json_body(&req.body)?;
        if input.repo.as_str() == self.knot_id.as_str() {
            return Err(CoreError::new(WireError::invalid_request(
                "repo mustn't be knot's own identity",
            )));
        }
        if self.registry.get_repo(&input.repo).await?.is_some() {
            return Err(CoreError::new(WireError::conflict(
                "that repo DID is already hosted on this knot",
            )));
        }
        if self.registry.is_deleted(&input.repo).await? {
            return Err(CoreError::new(WireError::conflict(
                "repository DID was previously deleted",
            )));
        }

        let now = self.now_unix_seconds();
        if let Some(existing) = self.registry.get_reservation(&input.repo, now).await?
            && existing.owner != auth.issuer
        {
            return Err(CoreError::new(WireError::conflict(
                "that repo DID is reserved by another account",
            )));
        }

        let rkey = match input.rkey.as_deref() {
            Some(raw) if !raw.is_empty() => RepoRkey::new(raw)?,
            _ => RepoRkey::new("reserved")?,
        };
        let key = multikey_secp256k1(&self.signer.public_key_compressed());
        let reservation = KeyReservation {
            repo_did: input.repo.clone(),
            owner: auth.issuer,
            rkey,
            signing_key_multibase: key.clone(),
            expires_at: now.saturating_add_secs(RESERVATION_TTL_SECS),
        };
        self.registry
            .put_reservation(reservation)
            .await
            .map_err(|err| match err {
                PortError::AlreadyExists(msg) => CoreError::new(WireError::conflict(msg)),
                other => CoreError::from(other),
            })?;

        Ok(CoreResponse::ok_json(&json!({
            "repo": input.repo.as_str(),
            "key": key,
        })))
    }

    /// `POST /xrpc/org.tangled.repo.mintToken`
    pub(crate) async fn mint_token(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: MintTokenInput = parse_json_body(&req.body)?;
        let (aud_did, _fragment) = parse_did_service(&input.aud)?;

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::RepoOnly(&input.repo),
                &[MINT_TOKEN_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self.registry.get_repo(&input.repo).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), false)
            .await?;

        let method_str = input.lxm.as_str();
        let is_spindle_read = SPINDLE_REPO_READS.contains(&method_str);
        let is_spindle_push = SPINDLE_REPO_PUSH_METHODS.contains(&method_str);

        if !is_spindle_read && !self.can_push_repo(&hosted, &auth.issuer).await? {
            return Err(CoreError::new(WireError::forbidden(
                "minting this repo token requires push access",
            )));
        }

        if is_spindle_read || is_spindle_push {
            let spindle = self.repo_spindle(&hosted.did).await?;
            let matches_spindle = spindle
                .as_deref()
                .is_some_and(|named| named == input.aud || named == aud_did.as_str());
            if !matches_spindle {
                return Err(CoreError::new(WireError::forbidden(
                    "this token only goes to the spindle this repo names",
                )));
            }
        } else if !self
            .is_indexer_allowed_on_repo(&hosted.did, &aud_did)
            .await?
        {
            return Err(CoreError::new(WireError::forbidden(
                "this token only goes to an indexer this repo allows",
            )));
        }

        let now = self.clock.now_unix_seconds();
        if input.exp <= now {
            return Err(CoreError::new(WireError::invalid_request(
                "token exp must be in the future",
            )));
        }
        let expires_at = input
            .exp
            .min(now.saturating_add(MAX_MINT_TOKEN_LIFETIME_SECS));

        let mut nonce = [0u8; 16];
        self.entropy.fill_bytes(&mut nonce)?;
        let jti = lowercase_hex(&nonce);

        let payload_json = json!({
            "iss": hosted.did.as_str(),
            "aud": input.aud,
            "lxm": method_str,
            "iat": now,
            "exp": expires_at,
            "jti": jti,
            "act": { "sub": auth.issuer.as_str() },
        });
        let token = sign_es256k_jwt(self.signer.as_ref(), "JWT", &payload_json)?;

        Ok(CoreResponse::ok_json(&json!({ "token": token })))
    }

    /// `POST /xrpc/org.tangled.repo.mintLink`
    pub(crate) async fn mint_link(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let input: MintLinkInput = parse_json_body(&req.body)?;
        let is_git = input.method.as_str() == GIT_UPLOAD_PACK_METHOD;
        if is_git && (!input.params.is_empty() || input.download.is_some()) {
            return Err(CoreError::new(WireError::invalid_request(
                "a git read link takes no params or download name",
            )));
        }
        if !is_git && !LINKABLE.contains(&input.method.as_str()) {
            return Err(CoreError::new(WireError::invalid_request(format!(
                "{} isn't a method a link can open",
                input.method
            ))));
        }

        let canonical_query = parse_link_params(input.params)?;
        let download = input
            .download
            .as_deref()
            .map(validate_download_name)
            .transpose()?;

        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOrRepo(&input.repo),
                &[MINT_LINK_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let hosted = self.registry.get_repo(&input.repo).await?.ok_or_else(|| {
            CoreError::new(WireError::repo_not_found(
                "repository not found on this knot",
            ))
        })?;
        self.require_xrpc_member_read(&hosted, Some(&auth.issuer), false)
            .await?;

        let now = self.now_unix_seconds();
        let ttl = if is_git {
            GIT_LINK_LIFETIME_SECS
        } else {
            LINK_LIFETIME_SECS
        };
        let expires_at = now.saturating_add_secs(ttl);
        let q = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_query.as_bytes()));

        let claims = LinkJwtClaims {
            iss: self.knot_id.as_str().to_owned(),
            aud: self.knot_id.as_str().to_owned(),
            sub: auth.issuer.as_str().to_owned(),
            iat: now.get(),
            exp: expires_at.get(),
            repos: vec![hosted.did.as_str().to_owned()],
            method: input.method.as_str().to_owned(),
            q,
            download,
        };
        let token = sign_es256k_jwt(self.signer.as_ref(), LINK_JWT_TYP, &claims)?;

        let url = if is_git {
            let mut git_url = self.config.service_url.clone();
            git_url.set_path(&format!("/{}", hosted.did.as_str()));
            let _ = git_url.set_username("x-access-token");
            let _ = git_url.set_password(Some(&token));
            git_url.to_string()
        } else {
            let base = self.config.service_url.as_str().trim_end_matches('/');
            if canonical_query.is_empty() {
                format!("{base}/xrpc/{}?token={token}", input.method)
            } else {
                format!(
                    "{base}/xrpc/{}?{canonical_query}&token={token}",
                    input.method
                )
            }
        };

        let resp = CoreResponse::ok_json(&json!({
            "url": url,
            "expiresAt": prusik_reads::format_rfc3339(expires_at, 0),
        }))
        .with_static_header(header::CACHE_CONTROL, "no-store");
        Ok(resp)
    }

    fn verify_link_jwt(
        &self,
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
            &self.signer.public_key_compressed(),
            signing_input.as_bytes(),
            &sig,
        )
        .ok()?;

        let now = self.clock.now_unix_seconds();
        if claims.iss != self.knot_id.as_str()
            || claims.aud != self.knot_id.as_str()
            || claims.exp <= now
            || claims.method != expected_method
            || !claims.repos.iter().any(|r| r == expected_repo.as_str())
        {
            return None;
        }
        let expected_q =
            URL_SAFE_NO_PAD.encode(Sha256::digest(expected_canonical_query.as_bytes()));
        if claims.q != expected_q {
            return None;
        }
        let member = AccountDid::new(&claims.sub).ok()?;
        Some(VerifiedLink {
            member,
            download: claims.download,
        })
    }

    /// Verifies a `?token=<jwt>` query parameter on a [`LINKABLE`] XRPC read
    /// request. Returns `None` if absent or invalid (degrading to anonymous).
    pub(crate) fn verify_xrpc_link(
        &self,
        req: &CoreRequest,
        repo: &RepoDid,
        nsid: &str,
    ) -> Option<VerifiedLink> {
        if !LINKABLE.contains(&nsid) {
            return None;
        }
        let token = req.query_param("token")?;
        let pairs: Vec<(String, String)> = req
            .query_pairs()
            .into_iter()
            .filter(|(k, _)| k != "token")
            .collect();
        let canonical = canonical_query_from_pairs(pairs);
        self.verify_link_jwt(&token, repo, nsid, &canonical)
    }

    /// Verifies a `tangled-link+jwt` minted for `org.tangled.git.uploadPack`.
    pub(crate) fn verify_git_link(&self, token: &str, repo: &RepoDid) -> Option<AccountDid> {
        self.verify_link_jwt(token, repo, GIT_UPLOAD_PACK_METHOD, "")
            .map(|l| l.member)
    }
}
