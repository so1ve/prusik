//! Internal HTTP compute-offload client ([`HttpComputeOffload`]) and Axum
//! server handlers
//! (`/_internal/compute/{ingest-pack,compact,read,remote-sync}`).
//!
//! Powers split-compute topologies including Cloudflare Containers, Google
//! Cloud Run, AWS Lambda, and self-hosted dedicated compute workers.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use futures::TryStreamExt;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_git::{
    CompactionPolicy, DeepenSpec, FetchFilter, GitError, PackBuildRequest, PackObjectReader,
    RemoteAuth, build_pack, compact_packs, discover_remote_refs, fetch_remote_pack, ingest_pack,
    pack_object_key,
};
use prusik_ports::{
    BoxFuture, ByteStream, Clock, CompactionSummary, ComputeOffload, Entropy, HeavyIngestRequest,
    HeavyReadKind, HeavyReadRequest, HttpClient, ObjectStore, PackState, PortError,
    PreparedPackSummary, PutOptions, RegistryStore, RemoteSyncAuth, RemoteSyncRequest,
    RemoteSyncSummary, RepoMetaStore,
};
use prusik_reads::{
    ArchiveFormat, GetArchiveParams, GetBlameParams, GetDiffParams, GitObjectReader, GitReadEngine,
    ReadsError,
};
use prusik_types::{ObjectKind, Oid, PackLimits, RefName, RepoDid, Tid, UnixSeconds, WireError};
use serde::{Deserialize, Serialize};
use url::Url;

type ComputeResult<T> = Result<T, Box<WireError>>;

fn map_wire<E: Into<WireError>>(err: E) -> Box<WireError> {
    Box::new(err.into())
}

const DEFAULT_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Request body accepted by `POST /_internal/compute/compact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactRequest {
    pub repo_did: RepoDid,
    #[serde(default)]
    pub extra_roots: Vec<Oid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_threshold_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retire_grace_secs: Option<i64>,
}

/// HTTP client implementation of [`ComputeOffload`] targeting an internal
/// compute service exposing `/_internal/compute/*`.
#[derive(Clone)]
pub struct HttpComputeOffload {
    base_url: Url,
    shared_secret: String,
    client: reqwest::Client,
}

impl fmt::Debug for HttpComputeOffload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpComputeOffload")
            .field("base_url", &self.base_url.as_str())
            .field("shared_secret", &"<redacted>")
            .finish()
    }
}

impl HttpComputeOffload {
    /// Creates a new [`HttpComputeOffload`] client targeting `base_url` with
    /// Bearer `shared_secret`.
    pub fn new(base_url: Url, shared_secret: impl Into<String>) -> Result<Self, PortError> {
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(PortError::InvalidInput(format!(
                "compute offload URL must use http or https scheme, got {:?}",
                base_url.scheme()
            )));
        }
        let shared_secret = shared_secret.into();
        if shared_secret.is_empty() {
            return Err(PortError::InvalidInput(
                "compute offload shared secret must not be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                PortError::Internal(format!("failed to build compute reqwest client: {e}"))
            })?;
        Ok(Self {
            base_url,
            shared_secret,
            client,
        })
    }

    fn endpoint(&self, suffix: &str) -> Result<Url, PortError> {
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        let trimmed = url.path().trim_end_matches('/');
        url.set_path(&format!("{trimmed}/{suffix}"));
        Ok(url)
    }

    async fn post_json<Req, Resp>(&self, suffix: &str, payload: &Req) -> Result<Resp, PortError>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let url = self.endpoint(suffix)?;
        let resp = self
            .client
            .post(url)
            .bearer_auth(&self.shared_secret)
            .json(payload)
            .send()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        if !status.is_success() {
            return Err(map_compute_http_status(status, &bytes));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| PortError::Internal(format!("invalid compute response JSON: {e}")))
    }
}

impl ComputeOffload for HttpComputeOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/ingest-pack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        let req = CompactRequest {
            repo_did: repo.clone(),
            extra_roots: Vec::new(),
            inline_threshold_bytes: None,
            retire_grace_secs: None,
        };
        Box::pin(async move { self.post_json("_internal/compute/compact", &req).await })
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async move {
            let url = self.endpoint("_internal/compute/read")?;
            let max_bytes = req.max_response_bytes;
            let resp = self
                .client
                .post(url)
                .bearer_auth(&self.shared_secret)
                .json(&req)
                .send()
                .await
                .map_err(|e| map_compute_reqwest_err(&e))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.bytes().await.unwrap_or_default();
                return Err(map_compute_http_status(status, &body));
            }
            if let Some(limit) = max_bytes
                && resp.content_length().is_some_and(|len| len > limit)
            {
                return Err(PortError::TooLarge { limit });
            }

            let mut received = 0u64;
            let stream = resp
                .bytes_stream()
                .map_err(|e| map_compute_reqwest_err(&e))
                .and_then(move |chunk| {
                    let check = if let Some(limit) = max_bytes {
                        received = received.saturating_add(chunk.len() as u64);
                        if received > limit {
                            Err(PortError::TooLarge { limit })
                        } else {
                            Ok(chunk)
                        }
                    } else {
                        Ok(chunk)
                    };
                    futures::future::ready(check)
                });
            Ok(Box::pin(stream) as ByteStream)
        })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/remote-sync", &req).await })
    }
}

fn map_compute_reqwest_err(err: &reqwest::Error) -> PortError {
    if err.is_timeout() {
        PortError::Timeout(err.to_string())
    } else {
        PortError::Unavailable(err.to_string())
    }
}

fn map_compute_http_status(status: StatusCode, body: &[u8]) -> PortError {
    let preview: String = String::from_utf8_lossy(body)
        .trim()
        .chars()
        .take(256)
        .collect();
    let msg = if preview.is_empty() {
        format!("compute endpoint returned HTTP {status}")
    } else {
        format!("compute endpoint returned HTTP {status}: {preview}")
    };
    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::Unauthorized(msg),
        StatusCode::NOT_FOUND => PortError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => PortError::InvalidInput(msg),
        StatusCode::CONFLICT => PortError::CasConflict(msg),
        StatusCode::PAYLOAD_TOO_LARGE => PortError::QuotaExceeded(msg),
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            PortError::Unavailable(msg)
        }
        _ => PortError::Internal(msg),
    }
}

/// Shared state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub inline_pack_threshold_bytes: u64,
    pub max_body_bytes: usize,
}

impl ComputeServerState {
    /// Generates a fresh monotonic TID for naming newly ingested or compacted
    /// packs.
    fn next_pack_id(&self) -> String {
        let mut rand_bytes = [0u8; 2];
        let _ = self.entropy.fill_bytes(&mut rand_bytes);
        let clock_id = u16::from_be_bytes(rand_bytes) & 0x03ff;
        Tid::from_parts(self.clock.now_unix_micros(), clock_id)
            .map(|t| t.to_string())
            .unwrap_or_else(|_| format!("pack-{}", self.clock.now_unix_micros()))
    }
}

/// Constant-time byte slice equality (no early exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let len = a.len().max(b.len());
    for i in 0..len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

fn verify_compute_auth(headers: &HeaderMap, expected: Option<&str>) -> Result<(), Response> {
    let Some(secret) = expected.filter(|s| !s.is_empty()) else {
        return Err(wire_error_response(&WireError::not_found(
            "internal compute offload endpoints are disabled",
        )));
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), secret.as_bytes()) => Ok(()),
        _ => Err(wire_error_response(&WireError::auth_required(
            "missing or invalid compute bearer token",
        ))),
    }
}

fn wire_error_response(err: &WireError) -> Response {
    let body = serde_json::to_vec(&serde_json::json!({
        "error": err.error.as_ref(),
        "message": err.message,
    }))
    .unwrap_or_default();
    Response::builder()
        .status(err.status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn json_ok_response<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(err) => wire_error_response(&WireError::internal(format!(
            "failed to serialize compute response: {err}"
        ))),
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    state: &ComputeServerState,
    req: Request,
) -> Result<T, Response> {
    let (parts, body) = req.into_parts();
    verify_compute_auth(&parts.headers, state.shared_secret.as_deref())?;
    let bytes = axum::body::to_bytes(body, state.max_body_bytes)
        .await
        .map_err(|_| {
            wire_error_response(&WireError::request_too_large(format!(
                "compute request body exceeds {} byte limit",
                state.max_body_bytes
            )))
        })?;
    serde_json::from_slice(&bytes)
        .map_err(|e| wire_error_response(&WireError::invalid_request(format!("invalid JSON: {e}"))))
}

/// Builds a standalone Axum [`Router`] exposing the `/_internal/compute/*`
/// endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/_internal/compute/ingest-pack", post(handle_ingest_pack))
        .route("/_internal/compute/compact", post(handle_compact))
        .route("/_internal/compute/read", post(handle_heavy_read))
        .route("/_internal/compute/remote-sync", post(handle_remote_sync))
        .with_state(state)
}

/// Axum handler for `POST /_internal/compute/ingest-pack`.
pub async fn handle_ingest_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyIngestRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_ingest_pack(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/compact`.
pub async fn handle_compact(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: CompactRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_compact(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/read`.
pub async fn handle_heavy_read(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyReadRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_heavy_read(&state, payload).await {
        Ok((content_type, bytes)) => {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if let Ok(val) = HeaderValue::from_str(content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, val);
            }
            resp
        }
        Err(err) => wire_error_response(&err),
    }
}

/// Axum handler for `POST /_internal/compute/remote-sync`.
pub async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: RemoteSyncRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_remote_sync(&state, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

async fn execute_ingest_pack(
    state: &ComputeServerState,
    req: HeavyIngestRequest,
) -> ComputeResult<PreparedPackSummary> {
    let raw_pack = if let Some(bytes) = req.pack_bytes {
        bytes
    } else if let Some(staging_key) = &req.staging_key {
        state
            .objects
            .get(staging_key)
            .await
            .map_err(map_wire)?
            .ok_or_else(|| {
                Box::new(WireError::not_found(format!(
                    "staged pack object {staging_key:?} not found"
                )))
            })?
    } else {
        return Err(Box::new(WireError::invalid_request(
            "HeavyIngestRequest must provide either pack_bytes or staging_key",
        )));
    };

    let pack_id = state.next_pack_id();
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        Arc::clone(&state.meta),
        Arc::clone(&state.objects),
        req.limits,
    );
    let required_targets: Vec<Oid> = req
        .ref_commands
        .iter()
        .filter_map(|u| u.transition.new_oid())
        .collect();

    let ingested = ingest_pack(
        &raw_pack,
        &pack_id,
        req.object_format,
        req.limits,
        Some(&reader),
        &required_targets,
    )
    .await
    .map_err(map_wire)?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    state
        .objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await
        .map_err(map_wire)?;

    Ok(PreparedPackSummary {
        pack_id,
        byte_size,
        object_count: ingested.object_count,
        pack_key: Some(pack_key),
        objects: ingested.objects,
        commits: ingested.commits,
    })
}

/// Executes an LSM packfile compaction + reachability GC pass for a repository,
/// uploading the consolidated L1 pack (when above `inline_threshold_bytes`) and
/// atomically swapping metadata via `RepoMetaStore::apply_compaction`.
pub async fn execute_compact(
    state: &ComputeServerState,
    req: CompactRequest,
) -> ComputeResult<CompactionSummary> {
    let Some(repo) = state.meta.get_repo(&req.repo_did).await.map_err(map_wire)? else {
        return Err(Box::new(WireError::repo_not_found("repository not found")));
    };

    let packs = state.meta.list_packs(&repo.did).await.map_err(map_wire)?;
    let mut active_packs = 0usize;
    let mut old_active_bytes = 0u64;
    for pack in &packs {
        if pack.state == PackState::Active {
            active_packs += 1;
            old_active_bytes = old_active_bytes.saturating_add(pack.byte_size);
        }
    }
    if active_packs == 0 {
        return Ok(CompactionSummary::default());
    }

    let new_pack_id = state.next_pack_id();
    let reader = PackObjectReader::new(
        repo.did.clone(),
        repo.object_format,
        Arc::clone(&state.meta),
        Arc::clone(&state.objects),
        PackLimits::native_default(),
    );

    let compacted = compact_packs(&reader, &new_pack_id, &req.extra_roots)
        .await
        .map_err(map_wire)?;

    let inline_threshold = req
        .inline_threshold_bytes
        .unwrap_or(state.inline_pack_threshold_bytes);
    if compacted.byte_size > inline_threshold {
        let pack_key = pack_object_key(&repo.did, &new_pack_id);
        state
            .objects
            .put(
                &pack_key,
                compacted.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .map_err(map_wire)?;
    }

    let mut policy = state.compaction_policy;
    if let Some(grace) = req.retire_grace_secs {
        policy.retire_grace_secs = grace;
    }

    let objects_kept = compacted.object_count;
    let objects_pruned = compacted.pruned_objects;
    let bytes_written = compacted.byte_size;
    let packs_retired = compacted.retire_pack_ids.len();
    let bytes_reclaimed = old_active_bytes.saturating_sub(bytes_written);

    let now = UnixSeconds::new(state.clock.now_unix_seconds());
    let swap_tx = compacted.into_swap_tx(now, &policy, inline_threshold);
    state
        .meta
        .apply_compaction(&repo.did, swap_tx)
        .await
        .map_err(map_wire)?;

    if let Ok(usage) = state.meta.storage_usage(&repo.did).await {
        let _ = state
            .registry
            .update_repo_storage_bytes(&repo.did, usage.total_bytes())
            .await;
    }

    Ok(CompactionSummary {
        new_pack_id: Some(new_pack_id),
        packs_merged: active_packs,
        packs_retired,
        objects_kept,
        objects_pruned,
        bytes_written,
        bytes_reclaimed,
    })
}

struct PackReadAdapter(PackObjectReader);

impl GitObjectReader for PackReadAdapter {
    fn header<'a>(
        &'a self,
        oid: &'a Oid,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, u64)>, PortError>> {
        Box::pin(async move { self.0.header(oid).await.map_err(map_git_err_to_port) })
    }

    fn read<'a>(
        &'a self,
        oid: &'a Oid,
        max_bytes: u64,
    ) -> BoxFuture<'a, Result<Option<(ObjectKind, Bytes)>, PortError>> {
        Box::pin(async move {
            self.0
                .read(oid, max_bytes)
                .await
                .map_err(map_git_err_to_port)
        })
    }
}

fn map_git_err_to_port(err: GitError) -> PortError {
    match err {
        GitError::Port(e) => e,
        GitError::LimitExceeded(e) => PortError::TooLarge {
            limit: match e {
                prusik_types::PackLimitExceeded::PackBytes { limit, .. }
                | prusik_types::PackLimitExceeded::ObjectBytes { limit, .. }
                | prusik_types::PackLimitExceeded::TotalInflatedBytes { limit, .. } => limit,
                prusik_types::PackLimitExceeded::Objects { limit, .. }
                | prusik_types::PackLimitExceeded::DeltaDepth { limit, .. } => limit as u64,
            },
        },
        other => PortError::Corrupt(other.to_string()),
    }
}

fn check_response_limit(bytes: &Bytes, max_bytes: Option<u64>) -> ComputeResult<()> {
    if let Some(limit) = max_bytes
        && bytes.len() as u64 > limit
    {
        return Err(Box::new(WireError::request_too_large(format!(
            "compute read response size {} exceeds limit of {limit} bytes",
            bytes.len()
        ))));
    }
    Ok(())
}

async fn execute_heavy_read(
    state: &ComputeServerState,
    req: HeavyReadRequest,
) -> ComputeResult<(&'static str, Bytes)> {
    let reader = PackObjectReader::new(
        req.repo_did.clone(),
        req.object_format,
        Arc::clone(&state.meta),
        Arc::clone(&state.objects),
        PackLimits::native_default(),
    );

    match req.kind {
        HeavyReadKind::Archive {
            commit,
            format,
            prefix,
        } => {
            let archive_fmt = ArchiveFormat::parse_xrpc(&format).map_err(map_wire)?;
            let engine = GitReadEngine::new(
                req.repo_did,
                PackReadAdapter(reader),
                Arc::clone(&state.meta),
            )
            .with_clock(Arc::clone(&state.clock));
            let archive = engine
                .get_archive(GetArchiveParams {
                    refspec: commit.to_hex(),
                    prefix: prefix.unwrap_or_default(),
                    format: archive_fmt,
                    max_archive_bytes: req.max_response_bytes,
                })
                .await
                .map_err(|err| match err {
                    ReadsError::ArchiveTooLarge { limit } => {
                        Box::new(WireError::request_too_large(format!(
                            "archive exceeds limit of {limit} bytes"
                        )))
                    }
                    other => map_wire(other),
                })?;
            check_response_limit(&archive.bytes, req.max_response_bytes)?;
            Ok((archive.content_type, archive.bytes))
        }
        HeavyReadKind::Blame { commit, path } => {
            let engine = GitReadEngine::new(
                req.repo_did,
                PackReadAdapter(reader),
                Arc::clone(&state.meta),
            )
            .with_clock(Arc::clone(&state.clock));
            let blame = engine
                .get_blame(GetBlameParams {
                    refspec: commit.to_hex(),
                    path: path.into_string(),
                })
                .await
                .map_err(map_wire)?;
            let bytes = Bytes::from(serde_json::to_vec(&blame).map_err(|e| {
                Box::new(WireError::internal(format!("blame serialize error: {e}")))
            })?);
            check_response_limit(&bytes, req.max_response_bytes)?;
            Ok(("application/json", bytes))
        }
        HeavyReadKind::Diff { base, head, path } => {
            let engine = GitReadEngine::new(
                req.repo_did,
                PackReadAdapter(reader),
                Arc::clone(&state.meta),
            )
            .with_clock(Arc::clone(&state.clock));
            let paths = path.map(|p| vec![p.into_string()]).unwrap_or_default();
            let diff = engine
                .get_diff(GetDiffParams {
                    base: base.map(Oid::to_hex).unwrap_or_default(),
                    head: head.to_hex(),
                    paths,
                })
                .await
                .map_err(map_wire)?;
            let bytes = Bytes::from(serde_json::to_vec(&diff).map_err(|e| {
                Box::new(WireError::internal(format!("diff serialize error: {e}")))
            })?);
            check_response_limit(&bytes, req.max_response_bytes)?;
            Ok(("application/json", bytes))
        }
        HeavyReadKind::UploadPack {
            wants,
            haves,
            filter,
            deepen,
        } => {
            let parsed_filter = match filter {
                Some(spec) if !spec.is_empty() => FetchFilter::parse(&spec).map_err(map_wire)?,
                _ => FetchFilter::None,
            };
            let built = build_pack(
                &reader,
                &PackBuildRequest {
                    wants,
                    haves,
                    filter: parsed_filter,
                    shallow: Vec::new(),
                    deepen: DeepenSpec {
                        depth: deepen,
                        ..DeepenSpec::default()
                    },
                },
            )
            .await
            .map_err(map_wire)?;
            check_response_limit(&built.pack_bytes, req.max_response_bytes)?;
            Ok(("application/x-git-packfile", built.pack_bytes))
        }
    }
}

async fn execute_remote_sync(
    state: &ComputeServerState,
    req: RemoteSyncRequest,
) -> ComputeResult<RemoteSyncSummary> {
    let url = Url::parse(&req.source_url).map_err(|e| {
        Box::new(WireError::invalid_request(format!(
            "invalid remote source URL: {e}"
        )))
    })?;
    let auth = match req.auth {
        RemoteSyncAuth::None => RemoteAuth::None,
        RemoteSyncAuth::Bearer { token } => RemoteAuth::Bearer(token),
        RemoteSyncAuth::Basic { username, password } => RemoteAuth::Basic {
            user: username,
            password,
        },
    };

    let discovery = discover_remote_refs(state.http.as_ref(), &url, &auth)
        .await
        .map_err(map_wire)?;
    if let Some(expected) = req.object_format
        && expected != discovery.object_format
    {
        return Err(Box::new(WireError::invalid_request(format!(
            "remote repository uses {}, expected {expected}",
            discovery.object_format
        ))));
    }

    let mut refs = BTreeMap::new();
    let mut seen_wants = HashSet::new();
    let mut wants = Vec::new();
    for remote_ref in &discovery.refs {
        let Some(oid) = remote_ref.oid else {
            continue;
        };
        if !req.ref_prefixes.is_empty()
            && !req
                .ref_prefixes
                .iter()
                .any(|prefix| remote_ref.name.starts_with(prefix))
        {
            continue;
        }
        if let Ok(ref_name) = RefName::new(&remote_ref.name) {
            refs.insert(ref_name, oid);
            if !oid.is_null() && seen_wants.insert(oid) {
                wants.push(oid);
            }
        }
    }

    let default_branch = discovery.default_branch();
    if wants.is_empty() {
        return Ok(RemoteSyncSummary {
            object_format: discovery.object_format,
            default_branch,
            pack: None,
            refs,
        });
    }

    let pack_bytes = fetch_remote_pack(
        state.http.as_ref(),
        &url,
        &auth,
        &discovery,
        &wants,
        &[],
        &req.limits,
    )
    .await
    .map_err(map_wire)?;

    let pack_id = state.next_pack_id();
    let ingested = ingest_pack(
        &pack_bytes,
        &pack_id,
        discovery.object_format,
        req.limits,
        None,
        &wants,
    )
    .await
    .map_err(map_wire)?;

    let byte_size = ingested.pack_bytes.len() as u64;
    let pack_key = pack_object_key(&req.repo_did, &pack_id);
    state
        .objects
        .put(&pack_key, ingested.pack_bytes, PutOptions::default())
        .await
        .map_err(map_wire)?;

    Ok(RemoteSyncSummary {
        object_format: discovery.object_format,
        default_branch,
        pack: Some(PreparedPackSummary {
            pack_id,
            byte_size,
            object_count: ingested.object_count,
            pack_key: Some(pack_key),
            objects: ingested.objects,
            commits: ingested.commits,
        }),
        refs,
    })
}

/// Default inline pack size threshold (64 KiB) used when building
/// [`ComputeServerState`].
pub const DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES: u64 = DEFAULT_INLINE_PACK_THRESHOLD_BYTES;

#[cfg(test)]
mod tests {
    use prusik_git::{compute_object_oid, write_pack_from_objects};
    use prusik_ports::HostedRepo;
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey, Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    use super::*;
    use crate::{
        HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteRegistryStore,
        SqliteRepoMetaStore, SystemClock,
    };

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Arc::new(SqliteRepoMetaStore::in_memory()),
            registry: Arc::new(SqliteRegistryStore::in_memory().unwrap()),
            http: Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: secret.map(str::to_owned),
            compaction_policy: CompactionPolicy::default(),
            inline_pack_threshold_bytes: DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES,
            max_body_bytes: crate::DEFAULT_MAX_BODY_BYTES,
        })
    }

    #[test]
    fn constant_time_eq_compares_lengths_and_bytes() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-longer"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn compute_endpoints_return_404_when_disabled_and_401_on_bad_auth() {
        let disabled = compute_router(test_compute_state(None));
        let resp = disabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer anything")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let enabled = compute_router(test_compute_state(Some("s3cr3t-compute")));
        let no_auth = enabled
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_auth = enabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn http_compute_offload_client_roundtrips_ingest_and_read() {
        let state = test_compute_state(Some("top-secret-key"));
        let repo = HostedRepo {
            did: RepoDid::new("did:plc:computerepo").unwrap(),
            owner: AccountDid::new("did:plc:alice").unwrap(),
            rkey: RepoRkey::new("demo").unwrap(),
            name: RepoName::new("demo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1_700_000_000,
        };
        state.meta.create_repo(repo.clone()).await.unwrap();
        state.registry.register_repo(repo.clone()).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = Url::parse(&format!("http://{addr}")).unwrap();
        let client = HttpComputeOffload::new(base_url, "top-secret-key").unwrap();
        assert!(!format!("{client:?}").contains("top-secret-key"));

        // Build a valid single-blob pack and offload ingestion.
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
        let (pack_bytes, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())])
                .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: ObjectFormat::Sha1,
                staging_key: None,
                pack_bytes: Some(pack_bytes),
                ref_commands: Vec::new(),
                limits: PackLimits::native_default(),
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 1);
        assert_eq!(summary.objects.len(), 1);
        assert_eq!(summary.objects[0].oid, blob_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        // Bad client secret is rejected with PortError::Unauthorized.
        let bad_client =
            HttpComputeOffload::new(Url::parse(&format!("http://{addr}")).unwrap(), "wrong")
                .unwrap();
        let err = bad_client.run_compaction(&repo.did).await.unwrap_err();
        assert!(matches!(err, PortError::Unauthorized(_)));

        server_task.abort();
    }
}
