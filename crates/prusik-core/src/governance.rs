//! Governance, ACL, invite codes, key reservations, repository token minting,
//! short-lived read links, and storage quota accounting.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header;
use prusik_atproto::{multikey_secp256k1, verify_secp256k1};
use prusik_atrepo::{Ipld, decode as decode_cbor};
use prusik_ports::{
    BlockRecord, Clock, Entropy, FirehoseHub, HostedRepo, HttpClient, InviteCodeRecord,
    KeyReservation, MemberRecord, ObjectStore, PortError, RecordCommitTx, RecordWrite,
    RecordWriteKind, RegistryStore, RepoMetaStore, Signer, SwapCondition,
};
use prusik_social::{
    CREATE_RECORD_NSID, DELETE_RECORD_NSID, WriteRecordInput, collaborator_collection,
    manifest_collection,
};
use prusik_types::{
    AccountDid, Nsid, RecordBody, RecordCollection, RecordRkey, RepoDid, RepoRkey, ServiceDid,
    StorageUsage, UnixSeconds, Visibility, WireError, lowercase_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::{Host, Url};

use crate::KnotService;
use crate::auth::{AudienceScope, AuthScheme, ReplayMode};
use crate::http_types::{CoreError, CoreRequest, CoreResponse, CoreResult, parse_json_body};
use crate::space::{DEFAULT_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS, MIN_LEASE_TTL_SECS};

pub(crate) const RESERVE_KEY_NSID: &str = "org.tangled.repo.reserveKey";
pub(crate) const MINT_TOKEN_NSID: &str = "org.tangled.repo.mintToken";
pub(crate) const MINT_LINK_NSID: &str = "org.tangled.repo.mintLink";
pub(crate) const CREATE_INVITE_CODE_NSID: &str = "org.tangled.temp.server.createInviteCode";
pub(crate) const REDEEM_INVITE_CODE_NSID: &str = "org.tangled.temp.server.redeemInviteCode";
pub(crate) const KNOT_MEMBER_COLLECTION: &str = "org.tangled.knot.member";
pub(crate) const KNOT_BLOCK_COLLECTION: &str = "org.tangled.knot.block";
pub(crate) const INDEXER_ALLOW_COLLECTION: &str = "org.tangled.space.indexer.allow";

const INVITE_TTL_SECS: i64 = 2 * 24 * 60 * 60;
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
pub(crate) const LINKABLE: &[&str] = &[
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
pub(crate) struct VerifiedLink {
    pub(crate) member: AccountDid,
    pub(crate) download: Option<String>,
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

#[derive(Deserialize)]
struct CreateInviteInput {
    #[serde(rename = "maxUses", default)]
    max_uses: Option<u32>,
}

#[derive(Deserialize)]
struct RedeemInviteInput {
    code: String,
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

pub(crate) fn format_rfc3339(ts: UnixSeconds) -> String {
    chrono::DateTime::from_timestamp(ts.get(), 0)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub(crate) fn url_is_https_or_loopback(url: &Url) -> bool {
    if !url.has_host() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => match url.host() {
            Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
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

fn indexer_allow_collection() -> RecordCollection {
    RecordCollection::new(INDEXER_ALLOW_COLLECTION).expect("valid NSID")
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
    /// Reads the `spindle` DID configured in a repository's manifest record, if
    /// present.
    pub(crate) async fn repo_spindle(&self, repo: &RepoDid) -> CoreResult<Option<String>> {
        let Some(rec) = self
            .meta
            .record(repo, &manifest_collection(), &RecordRkey::self_key())
            .await?
        else {
            return Ok(None);
        };
        let Ok(Ipld::Map(map)) = decode_cbor(&rec.body) else {
            return Ok(None);
        };
        match map.get("spindle") {
            Some(Ipld::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
            _ => Ok(None),
        }
    }

    /// Returns all allowed `(ServiceDid, ttl_secs)` indexers for `repo`
    /// (combining `config.trusted_indexers` and any
    /// `org.tangled.space.indexer.allow` records stored on `repo`).
    pub(crate) async fn allowed_indexers_for_repo(
        &self,
        repo: &RepoDid,
    ) -> CoreResult<Vec<(ServiceDid, u64)>> {
        let mut map: BTreeMap<ServiceDid, u64> = BTreeMap::new();
        for did in &self.config.trusted_indexers {
            map.insert(did.clone(), DEFAULT_LEASE_TTL_SECS);
        }
        let allow_col = indexer_allow_collection();
        let records = self
            .meta
            .list_records(
                repo,
                prusik_ports::ListRecordsQuery {
                    collection: allow_col,
                    limit: 100,
                    cursor: None,
                    reverse: false,
                },
            )
            .await?;
        for rec in records {
            let Ok(did) = ServiceDid::new(rec.rkey.as_str()) else {
                continue;
            };
            let mut ttl = DEFAULT_LEASE_TTL_SECS;
            if let Ok(Ipld::Map(fields)) = decode_cbor(&rec.body)
                && let Some(Ipld::Integer(v)) = fields.get("ttl")
                && let Ok(secs) = u64::try_from(*v)
            {
                ttl = secs.clamp(MIN_LEASE_TTL_SECS, MAX_LEASE_TTL_SECS);
            }
            map.insert(did, ttl);
        }
        Ok(map.into_iter().collect())
    }

    /// Checks whether `service` is allowed as an indexer on `repo` for optional
    /// method `lxm`.
    ///
    /// When the repository carries an explicit
    /// `org.tangled.space.indexer.allow` record for `service`, its `lxm` list
    /// is enforced whenever `lxm` is `Some`. Configured `trusted_indexers`
    /// without a narrowing allow record retain default read access across
    /// methods.
    pub(crate) async fn is_indexer_allowed_on_repo_for_method(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
        lxm: Option<&str>,
    ) -> CoreResult<bool> {
        let allow_rec = match RecordRkey::new(service.as_str()) {
            Ok(rkey) => {
                self.meta
                    .record(repo, &indexer_allow_collection(), &rkey)
                    .await?
            }
            Err(_) => None,
        };
        if let Some(rec) = allow_rec {
            let Ok(Ipld::Map(fields)) = decode_cbor(&rec.body) else {
                return Ok(false);
            };
            if let Some(Ipld::List(items)) = fields.get("lxm") {
                return Ok(match lxm {
                    Some(method) => items
                        .iter()
                        .any(|item| matches!(item, Ipld::String(s) if s == method)),
                    None => !items.is_empty(),
                });
            }
            return Ok(self.config.trusted_indexers.contains(service));
        }
        Ok(self.config.trusted_indexers.contains(service))
    }

    pub(crate) async fn is_indexer_allowed_on_repo(
        &self,
        repo: &RepoDid,
        service: &ServiceDid,
    ) -> CoreResult<bool> {
        self.is_indexer_allowed_on_repo_for_method(repo, service, None)
            .await
    }

    pub(crate) async fn is_listed_indexer(&self, service: &ServiceDid) -> CoreResult<bool> {
        if self.config.trusted_indexers.contains(service) {
            return Ok(true);
        }
        let Ok(rkey) = RecordRkey::new(service.as_str()) else {
            return Ok(false);
        };
        let allow_col = indexer_allow_collection();
        for repo in self.list_all_hosted_repos().await? {
            if repo.visibility == Visibility::Private
                && self
                    .meta
                    .record(&repo.did, &allow_col, &rkey)
                    .await?
                    .is_some()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    // -----------------------------------------------------------------------
    // Storage quota enforcement & usage sync
    // -----------------------------------------------------------------------

    pub(crate) async fn repo_storage_usage_or_zero(
        &self,
        repo: &RepoDid,
    ) -> CoreResult<StorageUsage> {
        match self.meta.storage_usage(repo).await {
            Ok(usage) => Ok(usage),
            Err(PortError::Unsupported(_)) => Ok(StorageUsage::default()),
            Err(err) => Err(CoreError::from(err)),
        }
    }

    async fn owner_storage_bytes_or_zero(&self, owner: &AccountDid) -> CoreResult<u64> {
        match self.registry.owner_storage_bytes(owner).await {
            Ok(bytes) => Ok(bytes),
            Err(PortError::Unsupported(_)) => Ok(0),
            Err(err) => Err(CoreError::from(err)),
        }
    }

    /// Enforces configured per-repository and per-owner storage byte quotas
    /// before accepting incoming pack, LFS, or blob writes.
    pub(crate) async fn enforce_storage_quota(
        &self,
        repo: &HostedRepo,
        incoming_bytes: u64,
    ) -> CoreResult<()> {
        let quota = self.config.storage_quota;
        if quota.max_repo_bytes.is_none() && quota.max_owner_bytes.is_none() {
            return Ok(());
        }
        if quota.max_repo_bytes.is_some() {
            let current = self.repo_storage_usage_or_zero(&repo.did).await?;
            let projected = current.total_bytes().saturating_add(incoming_bytes);
            if !quota.allows_repo_bytes(projected) {
                return Err(CoreError::new(WireError::quota_exceeded(format!(
                    "repository storage quota exceeded ({projected} bytes)"
                ))));
            }
        }
        if quota.max_owner_bytes.is_some() {
            let current_owner = self.owner_storage_bytes_or_zero(&repo.owner).await?;
            let projected = current_owner.saturating_add(incoming_bytes);
            if !quota.allows_owner_bytes(projected) {
                return Err(CoreError::new(WireError::quota_exceeded(format!(
                    "owner storage quota exceeded ({projected} bytes)"
                ))));
            }
        }
        Ok(())
    }

    /// Best-effort sync of a repository's exact [`StorageUsage::total_bytes`]
    /// into [`RegistryStore::update_repo_storage_bytes`].
    pub(crate) async fn sync_repo_storage_bytes(&self, repo: &RepoDid) {
        if let Ok(usage) = self.meta.storage_usage(repo).await {
            let _ = self
                .registry
                .update_repo_storage_bytes(repo, usage.total_bytes())
                .await;
        }
    }

    // -----------------------------------------------------------------------
    // Key reservation (`org.tangled.repo.reserveKey`)
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.repo.reserveKey`
    pub(crate) async fn handle_reserve_key(&self, req: &CoreRequest) -> CoreResponse {
        match self.reserve_key_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn reserve_key_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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

    // -----------------------------------------------------------------------
    // Repository token minting (`org.tangled.repo.mintToken`)
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.repo.mintToken`
    pub(crate) async fn handle_mint_token(&self, req: &CoreRequest) -> CoreResponse {
        match self.mint_token_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn mint_token_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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

        let header_json = json!({ "alg": "ES256K", "typ": "JWT" });
        let payload_json = json!({
            "iss": hosted.did.as_str(),
            "aud": input.aud,
            "lxm": method_str,
            "iat": now,
            "exp": expires_at,
            "jti": jti,
            "act": { "sub": auth.issuer.as_str() },
        });
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header_json)
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?,
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&payload_json)
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?,
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = self.signer.sign_secp256k1(signing_input.as_bytes())?;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));

        Ok(CoreResponse::ok_json(&json!({ "token": token })))
    }

    // -----------------------------------------------------------------------
    // Short-lived read link minting & verification
    // (`org.tangled.repo.mintLink`)
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.repo.mintLink`
    pub(crate) async fn handle_mint_link(&self, req: &CoreRequest) -> CoreResponse {
        match self.mint_link_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn mint_link_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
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

        let header = LinkJwtHeader {
            alg: "ES256K".to_owned(),
            typ: LINK_JWT_TYP.to_owned(),
        };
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
        let header_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&header)
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?,
        );
        let payload_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&claims)
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?,
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig = self.signer.sign_secp256k1(signing_input.as_bytes())?;
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));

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
            "expiresAt": format_rfc3339(expires_at),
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

    // -----------------------------------------------------------------------
    // Invite codes (`createInviteCode` / `redeemInviteCode`)
    // -----------------------------------------------------------------------

    /// `POST /xrpc/org.tangled.temp.server.createInviteCode`
    pub(crate) async fn handle_create_invite_code(&self, req: &CoreRequest) -> CoreResponse {
        match self.create_invite_code_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn create_invite_code_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let admin = self
            .authenticate_admin_jwt_or_basic(req, CREATE_INVITE_CODE_NSID)
            .await?;

        let max_uses = if req.body.is_empty() {
            1
        } else {
            let input: CreateInviteInput = parse_json_body(&req.body)?;
            input.max_uses.unwrap_or(1).max(1)
        };

        let mut raw = [0u8; 16];
        self.entropy.fill_bytes(&mut raw)?;
        let code = lowercase_hex(&raw);
        let now = self.now_unix_seconds();
        let expires_at = now.saturating_add_secs(INVITE_TTL_SECS);

        self.registry
            .create_invite_code(InviteCodeRecord {
                code: code.clone(),
                created_by: admin,
                created_at: now,
                expires_at: Some(expires_at),
                max_uses,
                uses: 0,
                revoked: false,
            })
            .await?;

        let invite_url = format!("https://{}/invite/{code}", self.config.hostname);
        let expires_str = format_rfc3339(expires_at);
        Ok(CoreResponse::ok_json(&json!({
            "code": code,
            "url": invite_url,
            "uri": invite_url,
            "expiresAt": expires_str,
        })))
    }

    /// `POST /xrpc/org.tangled.temp.server.redeemInviteCode`
    pub(crate) async fn handle_redeem_invite_code(&self, req: &CoreRequest) -> CoreResponse {
        match self.redeem_invite_code_inner(req).await {
            Ok(resp) => resp,
            Err(err) => CoreResponse::core_error(err),
        }
    }

    async fn redeem_invite_code_inner(&self, req: &CoreRequest) -> CoreResult<CoreResponse> {
        let auth = self
            .authenticate_required(
                req,
                AuthScheme::BearerOnly,
                AudienceScope::KnotOnly,
                &[REDEEM_INVITE_CODE_NSID],
                ReplayMode::SingleUse,
            )
            .await?;

        self.ensure_not_blocked(&auth.issuer).await?;

        let input: RedeemInviteInput = parse_json_body(&req.body)?;
        let now = self.now_unix_seconds();

        let redeemed = self
            .registry
            .redeem_invite_code(&input.code, &auth.issuer, now)
            .await
            .map_err(|err| match err {
                PortError::NotFound(_) | PortError::InvalidInput(_) => {
                    CoreError::new(WireError::invite_not_found(
                        "this invite code is unknown, already spent, or expired",
                    ))
                }
                other => CoreError::from(other),
            })?;

        // Ensure idempotent membership even if a custom store only consumes
        // `uses` inside `redeem_invite_code`.
        if !self.is_account_member(&auth.issuer).await? {
            let _ = self
                .registry
                .add_member(MemberRecord {
                    did: auth.issuer,
                    invited_by: Some(redeemed.created_by),
                    created_at: now,
                })
                .await;
        }

        Ok(CoreResponse::ok_json(&json!({})))
    }

    // -----------------------------------------------------------------------
    // Knot-level governance records (`org.tangled.knot.member` & `block`)
    // -----------------------------------------------------------------------

    pub(crate) async fn handle_knot_governance_record(
        &self,
        req: &CoreRequest,
        nsid: &str,
        input: WriteRecordInput,
    ) -> CoreResult<CoreResponse> {
        let admin = self.authenticate_admin_jwt_or_basic(req, nsid).await?;
        let now = self.now_unix_seconds();

        let subject_raw = input
            .rkey
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                input
                    .record
                    .as_ref()
                    .and_then(|v| v.get("subject").or_else(|| v.get("did")))
                    .and_then(Value::as_str)
            })
            .ok_or_else(|| {
                CoreError::new(WireError::invalid_request(
                    "missing subject DID rkey for knot governance record",
                ))
            })?;
        let subject = AccountDid::new(subject_raw)?;

        match (input.collection.as_str(), nsid) {
            (KNOT_MEMBER_COLLECTION, CREATE_RECORD_NSID) => {
                if self.is_admin(&subject) {
                    return Err(CoreError::new(WireError::invalid_grant(
                        "a knot admin is already a member, so a member grant can't name them",
                    )));
                }
                self.registry
                    .add_member(MemberRecord {
                        did: subject.clone(),
                        invited_by: Some(admin),
                        created_at: now,
                    })
                    .await?;
                let body = RecordBody::from_cbor(&json!({
                    "$type": KNOT_MEMBER_COLLECTION,
                    "subject": subject.as_str(),
                    "createdAt": format_rfc3339(now),
                }))
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;
                Ok(CoreResponse::ok_json(&json!({
                    "uri": format!("at://{}/{KNOT_MEMBER_COLLECTION}/{subject}", self.knot_id),
                    "cid": body.cid().to_string(),
                    "validationStatus": "valid",
                })))
            }
            (KNOT_MEMBER_COLLECTION, DELETE_RECORD_NSID) => {
                self.registry.remove_member(&subject).await?;
                Ok(CoreResponse::ok_json(&json!({})))
            }
            (KNOT_BLOCK_COLLECTION, CREATE_RECORD_NSID) => {
                if self.is_admin(&subject) {
                    return Err(CoreError::new(WireError::forbidden(
                        "admin cannot be banned",
                    )));
                }
                let reason = input
                    .record
                    .as_ref()
                    .and_then(|v| v.get("reason"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                self.registry
                    .block_account(BlockRecord {
                        did: subject.clone(),
                        reason,
                        created_at: now,
                    })
                    .await?;

                // Cascade collaborator removal across all hosted repos.
                self.cascade_remove_collaborator(&subject).await;

                let body = RecordBody::from_cbor(&json!({
                    "$type": KNOT_BLOCK_COLLECTION,
                    "subject": subject.as_str(),
                    "createdAt": format_rfc3339(now),
                }))
                .map_err(|e| CoreError::new(WireError::internal(e.to_string())))?;
                Ok(CoreResponse::ok_json(&json!({
                    "uri": format!("at://{}/{KNOT_BLOCK_COLLECTION}/{subject}", self.knot_id),
                    "cid": body.cid().to_string(),
                    "validationStatus": "valid",
                })))
            }
            (KNOT_BLOCK_COLLECTION, DELETE_RECORD_NSID) => {
                self.registry.unblock_account(&subject).await?;
                Ok(CoreResponse::ok_json(&json!({})))
            }
            _ => Err(CoreError::new(WireError::invalid_request(format!(
                "unsupported knot governance operation {nsid} on {}",
                input.collection
            )))),
        }
    }

    async fn cascade_remove_collaborator(&self, subject: &AccountDid) {
        let Ok(rkey) = RecordRkey::new(subject.as_str()) else {
            return;
        };
        let col = collaborator_collection();
        let Ok(repos) = self.list_all_hosted_repos().await else {
            return;
        };
        for repo in repos {
            if self
                .meta
                .record(&repo.did, &col, &rkey)
                .await
                .ok()
                .flatten()
                .is_none()
            {
                continue;
            }
            let writes = vec![RecordWrite {
                collection: col.clone(),
                rkey: rkey.clone(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Delete,
                social: None,
            }];
            if let Ok(prepared) = self
                .prepare_at_commit(&repo.did, repo.visibility, &writes)
                .await
            {
                let _ = self
                    .meta
                    .commit_records(
                        &repo.did,
                        RecordCommitTx {
                            writes,
                            at_commit: prepared.signed,
                            outbox: prepared.outbox.clone(),
                        },
                    )
                    .await;
                if repo.visibility == Visibility::Public
                    && let Some(outbox) = prepared.outbox.as_ref()
                {
                    self.try_deliver_public_outbox(outbox).await;
                }
            }
        }
    }
}
