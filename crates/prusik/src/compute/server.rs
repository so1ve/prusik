//! Thin Axum transport handlers for `/_internal/compute/*` delegating domain
//! execution to [`prusik_core::domain::compute`].
//!
//! Powers split-compute topologies including Cloudflare Containers, Google
//! Cloud Run, AWS Lambda, and self-hosted dedicated compute workers.

use std::future::Future;
use std::io::Write;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Router, middleware};
use bytes::Bytes;
use flate2::write::GzDecoder;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use prusik_core::CoreRequest;
use prusik_core::domain::compute::{
    ComputeContext, execute_archive, execute_compact, execute_ingest_pack, execute_local_fork,
    execute_receive_pack, execute_remote_sync, execute_upload_pack,
};
use prusik_core::domain::identity::KNOT_VERSION;
use prusik_core::transport::format_xrpc_archive_response;
use prusik_core::transport::transfer::format_git_upload_archive_response;
use prusik_git::CompactionPolicy;
use prusik_ports::{
    Clock, CompactionRequest, Entropy, HeavyIngestRequest, HttpClient, LocalForkRequest,
    ObjectStore, PortError, RegistryStore, RemoteSyncRequest, RepoMetaStore,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams, ReadBudgets};
use prusik_types::{ObjectFormat, PackLimits, RepoDid, Visibility, WireError, constant_time_eq};
use serde::{Deserialize, Serialize};
use tower_http::trace::TraceLayer;

use crate::http_util::{
    GuardMode, InboundRequestGuard, core_bytes_response_to_axum, inbound_request_guard,
    wire_error_response,
};
use crate::{
    DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock,
};

/// Default maximum HTTP request body size accepted by `prusik compute`
/// (1 GiB pack ceiling + 1 MiB pkt-line/framing headroom) so >256 MiB
/// streaming pushes reach [`PackLimits::native_default`].
pub const DEFAULT_COMPUTE_MAX_BODY_BYTES: usize = 1024 * 1024 * 1024 + 1024 * 1024;

const MAX_UPLOAD_PACK_REQUEST_BYTES: usize = 16 * 1024 * 1024;
const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 64 * 1024;

/// Header carrying the target repository DID on streaming binary compute
/// endpoints (`receive-pack`, `upload-pack`).
pub const HEADER_REPO_DID: &str = "x-prusik-repo-did";
/// Header carrying the repository Git object format (`sha1` or `sha256`) on
/// streaming binary compute endpoints (`receive-pack`, `upload-pack`).
pub const HEADER_OBJECT_FORMAT: &str = "x-prusik-object-format";
/// Optional header carrying the shared object-store key of a JSON-encoded
/// `RepoGitSnapshot` on streaming binary compute endpoints.
pub const HEADER_SNAPSHOT_KEY: &str = "x-prusik-snapshot-key";
/// Structured header carrying the violated byte limit on HTTP `413` responses.
pub const HEADER_SIZE_LIMIT: &str = "x-prusik-size-limit";

/// JSON request payload for `POST /_internal/compute/archive` (matching
/// `ComputeStreamSpec::Archive` fields without `kind`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveComputeRequest {
    pub repo_did: RepoDid,
    pub object_format: ObjectFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_key: Option<String>,
    pub refspec: String,
    pub prefix: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub git_wire: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_none_match: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_range: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<String>,
}

/// Shared state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Option<Arc<dyn RepoMetaStore>>,
    pub registry: Option<Arc<dyn RegistryStore>>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub max_concurrent_requests: usize,
}

impl ComputeServerState {
    /// Builds a stateless [`ComputeServerState`] for `prusik compute`
    /// deployments backed solely by `objects` (no knot signing key and no
    /// local SQLite databases).
    pub fn stateless(
        objects: Arc<dyn ObjectStore>,
        http_limits: HttpLimits,
        shared_secret: impl Into<String>,
        max_body_bytes: usize,
    ) -> Result<Self, PortError> {
        let shared_secret = shared_secret.into();
        if shared_secret.trim().is_empty() {
            return Err(PortError::InvalidInput(
                "compute mode requires a non-empty compute secret".to_owned(),
            ));
        }

        Ok(Self {
            objects,
            meta: None,
            registry: None,
            http: Arc::new(ReqwestHttpClient::new(http_limits)?),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: Some(shared_secret),
            compaction_policy: CompactionPolicy::default(),
            max_body_bytes,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        })
    }

    /// Overrides the LSM compaction policy used by
    /// `/_internal/compute/compact`.
    pub fn with_compaction_policy(mut self, compaction_policy: CompactionPolicy) -> Self {
        self.compaction_policy = compaction_policy;
        self
    }

    /// Overrides the inbound per-request wall-clock timeout enforced by
    /// [`compute_service_router`].
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides the maximum concurrent in-flight request limit enforced by
    /// [`compute_service_router`].
    pub fn with_max_concurrent_requests(mut self, max_concurrent_requests: usize) -> Self {
        self.max_concurrent_requests = max_concurrent_requests.max(1);
        self
    }

    /// Builds the core [`ComputeContext`] passed into
    /// [`prusik_core::domain::compute`] executors.
    pub fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects),
            meta: self.meta.as_ref().map(Arc::clone),
            registry: self.registry.as_ref().map(Arc::clone),
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            compaction_policy: self.compaction_policy,
            pack_limits: PackLimits::native_default(),
        }
    }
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

fn wire_error_with_size_limit(err: &WireError, size_limit: Option<u64>) -> Response {
    let mut resp = wire_error_response(err);
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE
        && let Some(limit) = size_limit
    {
        resp.headers_mut().insert(
            HeaderName::from_static(HEADER_SIZE_LIMIT),
            HeaderValue::from(limit),
        );
    }

    resp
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
    let json_limit = state.max_body_bytes.min(DEFAULT_XRPC_MAX_BODY_BYTES);
    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| len > json_limit)
    {
        return Err(wire_error_with_size_limit(
            &WireError::request_too_large(format!(
                "compute request body exceeds {json_limit} byte limit"
            )),
            Some(json_limit as u64),
        ));
    }
    let bytes = axum::body::to_bytes(body, json_limit).await.map_err(|_| {
        wire_error_with_size_limit(
            &WireError::request_too_large(format!(
                "compute request body exceeds {json_limit} byte limit"
            )),
            Some(json_limit as u64),
        )
    })?;

    serde_json::from_slice(&bytes)
        .map_err(|e| wire_error_response(&WireError::invalid_request(format!("invalid JSON: {e}"))))
}

struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("decompressed body exceeds limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn read_streaming_body(
    headers: &HeaderMap,
    body: Body,
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
    label: &str,
) -> Result<Bytes, Response> {
    if headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| len > max_compressed_bytes)
    {
        return Err(wire_error_with_size_limit(
            &WireError::request_too_large(format!(
                "{label} body exceeds {max_compressed_bytes} byte limit"
            )),
            Some(max_compressed_bytes as u64),
        ));
    }

    let is_gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));

    let mut stream = body.into_data_stream();
    let mut compressed_seen = 0usize;

    if is_gzip {
        let mut decoder = GzDecoder::new(BoundedVecWriter::new(max_decompressed_bytes));
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| {
                wire_error_response(&WireError::invalid_request(format!(
                    "failed to read {label} request body: {err}"
                )))
            })?;
            compressed_seen = compressed_seen.saturating_add(chunk.len());
            if compressed_seen > max_compressed_bytes {
                return Err(wire_error_with_size_limit(
                    &WireError::request_too_large(format!(
                        "{label} body exceeds {max_compressed_bytes} byte limit"
                    )),
                    Some(max_compressed_bytes as u64),
                ));
            }
            if !chunk.is_empty()
                && let Err(err) = decoder.write_all(&chunk)
            {
                if decoder.get_ref().exceeded {
                    return Err(wire_error_with_size_limit(
                        &WireError::request_too_large(format!(
                            "decompressed {label} body exceeds {max_decompressed_bytes} byte limit"
                        )),
                        Some(max_decompressed_bytes as u64),
                    ));
                }
                return Err(wire_error_response(&WireError::invalid_request(format!(
                    "invalid gzip {label} body: {err}"
                ))));
            }
        }
        if let Err(err) = decoder.try_finish() {
            if decoder.get_ref().exceeded {
                return Err(wire_error_with_size_limit(
                    &WireError::request_too_large(format!(
                        "decompressed {label} body exceeds {max_decompressed_bytes} byte limit"
                    )),
                    Some(max_decompressed_bytes as u64),
                ));
            }
            return Err(wire_error_response(&WireError::invalid_request(format!(
                "invalid gzip {label} body: {err}"
            ))));
        }
        let writer = decoder.finish().map_err(|err| {
            wire_error_response(&WireError::invalid_request(format!(
                "invalid gzip {label} body: {err}"
            )))
        })?;
        Ok(Bytes::from(writer.buf))
    } else {
        let mut raw = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|err| {
                wire_error_response(&WireError::invalid_request(format!(
                    "failed to read {label} request body: {err}"
                )))
            })?;
            compressed_seen = compressed_seen.saturating_add(chunk.len());
            if compressed_seen > max_compressed_bytes {
                return Err(wire_error_with_size_limit(
                    &WireError::request_too_large(format!(
                        "{label} body exceeds {max_compressed_bytes} byte limit"
                    )),
                    Some(max_compressed_bytes as u64),
                ));
            }
            raw.extend_from_slice(&chunk);
        }
        Ok(Bytes::from(raw))
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_repo_headers(
    headers: &HeaderMap,
) -> Result<(RepoDid, ObjectFormat, Option<String>), Response> {
    let Some(raw_repo_did) = header_str(headers, HEADER_REPO_DID) else {
        return Err(wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_REPO_DID} header"
        ))));
    };
    let repo_did = RepoDid::new(raw_repo_did).map_err(|err| {
        wire_error_response(&WireError::invalid_request(format!(
            "invalid {HEADER_REPO_DID} header: {err}"
        )))
    })?;

    let Some(raw_format) = header_str(headers, HEADER_OBJECT_FORMAT) else {
        return Err(wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_OBJECT_FORMAT} header"
        ))));
    };
    let object_format = ObjectFormat::from_str(raw_format).map_err(|err| {
        wire_error_response(&WireError::invalid_request(format!(
            "invalid {HEADER_OBJECT_FORMAT} header: {err}"
        )))
    })?;

    let snapshot_key = header_str(headers, HEADER_SNAPSHOT_KEY).map(str::to_owned);
    Ok((repo_did, object_format, snapshot_key))
}

async fn handle_compute_health() -> Response {
    json_ok_response(&serde_json::json!({
        "version": format!("prusik {KNOT_VERSION}"),
        "mode": "compute",
    }))
}

/// Builds a standalone Axum [`Router`] exposing the `/_internal/compute/*`
/// endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/_internal/compute/ingest-pack", post(handle_ingest_pack))
        .route("/_internal/compute/receive-pack", post(handle_receive_pack))
        .route("/_internal/compute/compact", post(handle_compact))
        .route("/_internal/compute/remote-sync", post(handle_remote_sync))
        .route("/_internal/compute/local-fork", post(handle_local_fork))
        .route("/_internal/compute/upload-pack", post(handle_upload_pack))
        .route("/_internal/compute/archive", post(handle_archive))
        .with_state(state)
}

/// Builds an Axum [`Router`] for `prusik compute` deployments exposing ONLY
/// `GET /xrpc/_health` and `POST /_internal/compute/*` (no public knot routes
/// and no `subscribeRepos` WebSockets), guarded by the shared inbound
/// concurrency limiter and request timeout middleware.
pub fn compute_service_router(state: Arc<ComputeServerState>) -> Router {
    let guard = InboundRequestGuard::new(
        state.max_concurrent_requests,
        state.request_timeout,
        GuardMode::InternalCompute,
    );
    Router::new()
        .route("/xrpc/_health", get(handle_compute_health))
        .merge(compute_router(state))
        .layer(middleware::from_fn_with_state(guard, inbound_request_guard))
        .layer(TraceLayer::new_for_http())
}

/// Serves `state` in stateless compute mode on `listener` until `shutdown`
/// resolves, mounting only `GET /xrpc/_health` and `POST /_internal/compute/*`
/// with no background outbox or compaction sweepers.
pub async fn serve_compute<F>(
    listener: tokio::net::TcpListener,
    state: Arc<ComputeServerState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = compute_service_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

async fn handle_ingest_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyIngestRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let ctx = state.context();
    let limit = ctx.pack_limits.max_pack_bytes;
    match execute_ingest_pack(&ctx, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_with_size_limit(&err, Some(limit)),
    }
}

async fn handle_receive_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = verify_compute_auth(&parts.headers, state.shared_secret.as_deref()) {
        return resp;
    }
    let (repo_did, object_format, snapshot_key) = match parse_repo_headers(&parts.headers) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };

    let ctx = state.context();
    let max_decompressed = state.max_body_bytes.min(
        usize::try_from(
            ctx.pack_limits
                .max_pack_bytes
                .saturating_add(RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES),
        )
        .unwrap_or(usize::MAX),
    );
    let decoded_body = match read_streaming_body(
        &parts.headers,
        body,
        state.max_body_bytes,
        max_decompressed,
        "receive-pack",
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };

    match execute_receive_pack(&ctx, repo_did, object_format, snapshot_key, &decoded_body).await {
        Ok(result) => json_ok_response(&result),
        Err(err) => wire_error_with_size_limit(&err, Some(ctx.pack_limits.max_pack_bytes)),
    }
}

async fn handle_compact(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    let payload: CompactionRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_compact(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err),
    }
}

async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: RemoteSyncRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let ctx = state.context();
    let limit = ctx.pack_limits.max_pack_bytes;
    match execute_remote_sync(&ctx, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_with_size_limit(&err, Some(limit)),
    }
}

async fn handle_local_fork(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    let payload: LocalForkRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let ctx = state.context();
    let limit = ctx.pack_limits.max_pack_bytes;
    match execute_local_fork(&ctx, payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_with_size_limit(&err, Some(limit)),
    }
}

async fn handle_upload_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = verify_compute_auth(&parts.headers, state.shared_secret.as_deref()) {
        return resp;
    }
    let (repo_did, object_format, snapshot_key) = match parse_repo_headers(&parts.headers) {
        Ok(parsed) => parsed,
        Err(resp) => return resp,
    };

    let upload_limit = state.max_body_bytes.min(MAX_UPLOAD_PACK_REQUEST_BYTES);
    let decoded_body = match read_streaming_body(
        &parts.headers,
        body,
        upload_limit,
        upload_limit,
        "upload-pack",
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(resp) => return resp,
    };

    let ctx = state.context();
    match execute_upload_pack(&ctx, repo_did, object_format, snapshot_key, &decoded_body).await {
        Ok(reply) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/x-git-upload-pack-result")
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::PRAGMA, "no-cache")
            .header(header::EXPIRES, "Fri, 01 Jan 1980 00:00:00 GMT")
            .body(Body::from(reply))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(err) => wire_error_with_size_limit(&err, Some(ctx.pack_limits.max_pack_bytes)),
    }
}

async fn handle_archive(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    let payload: ArchiveComputeRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let format = if payload.git_wire {
        ArchiveFormat::parse_git(&payload.format)
    } else {
        ArchiveFormat::parse_xrpc(&payload.format)
    };
    let format = match format {
        Ok(fmt) => fmt,
        Err(err) => return wire_error_response(&WireError::from(err)),
    };

    let ctx = state.context();
    let archive = match execute_archive(
        &ctx,
        payload.repo_did.clone(),
        payload.object_format,
        payload.snapshot_key,
        GetArchiveParams {
            refspec: payload.refspec,
            prefix: payload.prefix,
            format,
            max_archive_bytes: None,
        },
    )
    .await
    {
        Ok(archive) => archive,
        Err(err) => {
            return wire_error_with_size_limit(
                &err,
                Some(ReadBudgets::native_default().max_archive_bytes),
            );
        }
    };

    let core_resp = if payload.git_wire {
        format_git_upload_archive_response(&archive.bytes)
    } else {
        let mut synthetic_headers = HeaderMap::new();
        if let Some(val) = payload.if_none_match.as_deref()
            && let Ok(hv) = HeaderValue::from_str(val)
        {
            synthetic_headers.insert(header::IF_NONE_MATCH, hv);
        }
        if let Some(val) = payload.if_range.as_deref()
            && let Ok(hv) = HeaderValue::from_str(val)
        {
            synthetic_headers.insert(header::IF_RANGE, hv);
        }
        if let Some(val) = payload.range.as_deref()
            && let Ok(hv) = HeaderValue::from_str(val)
        {
            synthetic_headers.insert(header::RANGE, hv);
        }
        let synthetic_req = CoreRequest {
            method: http::Method::GET,
            path: "/xrpc/org.tangled.git.getArchive".to_owned(),
            query: None,
            headers: synthetic_headers,
            body: Bytes::new(),
        };
        format_xrpc_archive_response(
            &synthetic_req,
            &payload.repo_did,
            payload.visibility.unwrap_or(Visibility::Private),
            payload.service_url.as_deref().unwrap_or(""),
            archive,
        )
    };

    core_bytes_response_to_axum(core_resp)
}

#[cfg(test)]
mod tests {
    use prusik_ports::{ComputeOffload, HostedRepo, PortError, PutOptions};
    use prusik_testutil::git_fixtures::{compute_object_oid, make_commit, make_tree};
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, RepoName, RepoRkey,
        Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use crate::{HttpComputeOffload, ObjectStoreAdapter, SqliteRegistryStore, SqliteRepoMetaStore};

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Some(Arc::new(SqliteRepoMetaStore::in_memory())),
            registry: Some(Arc::new(SqliteRegistryStore::in_memory().unwrap())),
            http: Arc::new(
                ReqwestHttpClient::new(HttpLimits {
                    block_private_addresses: false,
                    ..HttpLimits::default()
                })
                .unwrap(),
            ),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: secret.map(str::to_owned),
            compaction_policy: CompactionPolicy::default(),
            max_body_bytes: crate::DEFAULT_MAX_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        })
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
    async fn stateless_compute_fails_fast_without_snapshot_and_reports_structured_size_limit() {
        let state = Arc::new(
            ComputeServerState::stateless(
                Arc::new(ObjectStoreAdapter::in_memory()),
                HttpLimits::default(),
                "stateless-secret",
                64,
            )
            .unwrap(),
        );
        assert!(state.meta.is_none());
        assert!(state.registry.is_none());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(state);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = HttpComputeOffload::new(
            Url::parse(&format!("http://{addr}")).unwrap(),
            "stateless-secret",
        )
        .unwrap();

        // Missing snapshot_key on stateless compute fails fast with 400
        // InvalidInput.
        let missing_snap = client
            .run_compaction(CompactionRequest {
                repo_did: RepoDid::new("did:plc:nosnapshot").unwrap(),
                object_format: None,
                snapshot_key: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(missing_snap, PortError::InvalidInput(_)),
            "expected InvalidInput, got {missing_snap:?}"
        );

        // Request body exceeding max_body_bytes=64 emits X-Prusik-Size-Limit:
        // 64 and HttpComputeOffload maps it structurally into
        // PortError::TooLarge { limit: 64 }.
        let oversized = client
            .run_compaction(CompactionRequest {
                repo_did: RepoDid::new("did:plc:oversizedreq1234567890").unwrap(),
                object_format: Some(ObjectFormat::Sha1),
                snapshot_key: Some(
                    "staging/snapshots/very-long-key-exceeding-64-bytes.json".into(),
                ),
            })
            .await
            .unwrap_err();
        assert_eq!(oversized, PortError::TooLarge { limit: 64 });

        server_task.abort();
    }

    #[tokio::test]
    async fn http_compute_offload_client_roundtrips_ingest_and_rejects_bad_auth() {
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
        state
            .meta
            .as_ref()
            .unwrap()
            .create_repo(repo.clone())
            .await
            .unwrap();
        state
            .registry
            .as_ref()
            .unwrap()
            .register_repo(repo.clone())
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = Url::parse(&format!("http://{addr}")).unwrap();
        let client = HttpComputeOffload::new(base_url, "top-secret-key").unwrap();
        assert!(!format!("{client:?}").contains("top-secret-key"));

        let fmt = ObjectFormat::Sha1;
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial compute commit\n");
        let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
        let (pack_bytes, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
            ],
        );
        let staging_key = "staging/packs/test-ingest.pack".to_owned();
        state
            .objects
            .put(&staging_key, pack_bytes, PutOptions::default())
            .await
            .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: fmt,
                staging_key: Some(staging_key),
                ref_commands: Vec::new(),
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 3);
        assert_eq!(summary.objects.len(), 3);
        assert_eq!(summary.commits.len(), 1);
        assert_eq!(summary.commits[0].oid, commit_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        let bad_client =
            HttpComputeOffload::new(Url::parse(&format!("http://{addr}")).unwrap(), "wrong")
                .unwrap();
        let err = bad_client
            .run_compaction(CompactionRequest {
                repo_did: repo.did.clone(),
                object_format: None,
                snapshot_key: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PortError::Unauthorized(_)));

        let http_client = reqwest::Client::new();
        let unauth_rp = http_client
            .post(format!("http://{addr}/_internal/compute/receive-pack"))
            .header(HEADER_REPO_DID, repo.did.as_str())
            .header(HEADER_OBJECT_FORMAT, "sha1")
            .body(Vec::new())
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_rp.status(), StatusCode::UNAUTHORIZED);

        server_task.abort();
    }

    #[tokio::test]
    async fn json_endpoints_enforce_4mib_cap_even_when_compute_max_body_is_1gib() {
        let state = Arc::new(
            ComputeServerState::stateless(
                Arc::new(ObjectStoreAdapter::in_memory()),
                HttpLimits::compute_default(),
                "secret-cap",
                DEFAULT_COMPUTE_MAX_BODY_BYTES,
            )
            .unwrap(),
        );
        let app = compute_service_router(state);
        let huge_json = vec![b' '; DEFAULT_XRPC_MAX_BODY_BYTES + 1];

        let resp = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer secret-cap")
                    .body(Body::from(huge_json))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            resp.headers()
                .get(HEADER_SIZE_LIMIT)
                .and_then(|v| v.to_str().ok()),
            Some(DEFAULT_XRPC_MAX_BODY_BYTES.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn handle_receive_pack_stream_decompresses_gzip_and_rejects_gzip_bomb() {
        use std::io::Write as _;

        use flate2::Compression;
        use flate2::write::GzEncoder;
        use prusik_ports::{OffloadedReceivePackResult, RepoGitSnapshot};
        use prusik_testutil::git_fixtures::build_receive_pack_body;
        use prusik_types::Oid;

        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let repo_did = RepoDid::new("did:plc:streamgzip01").unwrap();
        let snapshot_key = format!("staging/snapshots/{repo_did}/empty.json");
        objects
            .put(
                &snapshot_key,
                Bytes::from(
                    serde_json::to_vec(&RepoGitSnapshot {
                        object_format: ObjectFormat::Sha1,
                        ..RepoGitSnapshot::default()
                    })
                    .unwrap(),
                ),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let state = Arc::new(
            ComputeServerState::stateless(
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                HttpLimits::compute_default(),
                "gzip-secret",
                32 * 1024,
            )
            .unwrap(),
        );
        let app = compute_service_router(state);

        // 1. Valid multi-chunk gzip receive-pack request succeeds.
        let blob = b"streamed gzip payload\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
        let (pack_bytes, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())]);
        let rp_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            blob_oid,
            "refs/heads/main",
            "report-status",
            &pack_bytes,
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&rp_body).unwrap();
        let gz_bytes = gz.finish().unwrap();

        // Feed in tiny 17-byte chunks to verify streaming chunked
        // decompression.
        let chunked: Vec<Result<Bytes, std::io::Error>> = gz_bytes
            .chunks(17)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/receive-pack")
                    .header(header::AUTHORIZATION, "Bearer gzip-secret")
                    .header(HEADER_REPO_DID, repo_did.as_str())
                    .header(HEADER_OBJECT_FORMAT, "sha1")
                    .header(HEADER_SNAPSHOT_KEY, &snapshot_key)
                    .header(header::CONTENT_ENCODING, "gzip")
                    .body(Body::from_stream(futures::stream::iter(chunked)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_bytes = axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let parsed: OffloadedReceivePackResult = serde_json::from_slice(&ok_bytes).unwrap();
        assert!(parsed.unpack_error.is_none());
        assert_eq!(parsed.pack.unwrap().object_count, 1);

        // 2. Small compressed gzip bomb expanding past 32 KiB fails with 413 +
        //    HEADER_SIZE_LIMIT.
        let mut bomb_gz = GzEncoder::new(Vec::new(), Compression::fast());
        bomb_gz.write_all(&vec![0u8; 96 * 1024]).unwrap();
        let bomb_bytes = bomb_gz.finish().unwrap();
        assert!(bomb_bytes.len() < 4 * 1024);

        let bomb_resp = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/receive-pack")
                    .header(header::AUTHORIZATION, "Bearer gzip-secret")
                    .header(HEADER_REPO_DID, repo_did.as_str())
                    .header(HEADER_OBJECT_FORMAT, "sha1")
                    .header(HEADER_SNAPSHOT_KEY, &snapshot_key)
                    .header(header::CONTENT_ENCODING, "gzip")
                    .body(Body::from(bomb_bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            bomb_resp
                .headers()
                .get(HEADER_SIZE_LIMIT)
                .and_then(|v| v.to_str().ok()),
            Some("32768")
        );
    }

    #[tokio::test]
    async fn stateless_compute_executes_local_fork_upload_pack_and_archive() {
        use std::collections::BTreeMap;

        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use prusik_core::ComputeStreamSpec;
        use prusik_git::{ingest_pack, pack_object_key, write_flush, write_str};
        use prusik_ports::{PackMeta, PackState, RepoGitSnapshot};
        use prusik_types::RefName;

        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let src_did = RepoDid::new("did:plc:statelesssrc01").unwrap();
        let dst_did = RepoDid::new("did:plc:statelessdst01").unwrap();
        let fmt = ObjectFormat::Sha1;

        let blob = b"hello stateless compute stream\n";
        let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "stateless initial\n");
        let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
        let (pack_bytes, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
            ],
        );

        let pack_id = "p1".to_owned();
        let ingested = ingest_pack(
            &pack_bytes,
            &pack_id,
            fmt,
            PackLimits::native_default(),
            None,
            &[commit_oid],
        )
        .await
        .unwrap();
        let pack_key = pack_object_key(&src_did, &pack_id);
        objects
            .put(
                &pack_key,
                ingested.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let mut refs = BTreeMap::new();
        refs.insert(RefName::new("refs/heads/main").unwrap(), commit_oid);
        let snapshot = RepoGitSnapshot {
            object_format: fmt,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs,
            packs: vec![PackMeta {
                pack_id,
                level: 0,
                byte_size: ingested.pack_bytes.len() as u64,
                object_count: ingested.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: 1_700_000_000,
            }],
            objects: ingested.objects,
            commits: ingested.commits,
        };
        let snapshot_key = format!("staging/snapshots/{src_did}/snap1.json");
        objects
            .put(
                &snapshot_key,
                Bytes::from(serde_json::to_vec(&snapshot).unwrap()),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let state = Arc::new(
            ComputeServerState::stateless(
                Arc::clone(&objects) as Arc<dyn ObjectStore>,
                HttpLimits::compute_default(),
                "stream-secret",
                DEFAULT_COMPUTE_MAX_BODY_BYTES,
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_service_router(state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = HttpComputeOffload::new(
            Url::parse(&format!("http://{addr}")).unwrap(),
            "stream-secret",
        )
        .unwrap();

        // 1. POST /_internal/compute/local-fork via
        //    ComputeOffload::run_local_fork
        let fork_summary = client
            .run_local_fork(LocalForkRequest {
                source_repo_did: src_did.clone(),
                dest_repo_did: dst_did.clone(),
                object_format: fmt,
                snapshot_key: snapshot_key.clone(),
            })
            .await
            .unwrap();
        assert_eq!(fork_summary.object_format, fmt);
        assert_eq!(
            fork_summary
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&commit_oid)
        );
        let fork_pack = fork_summary.pack.expect("local fork wrote pack");
        assert_eq!(fork_pack.object_count, 3);
        let fork_pack_key = fork_pack.pack_key.as_deref().unwrap();
        assert!(fork_pack_key.contains(dst_did.as_str()));
        assert!(objects.head(fork_pack_key).await.unwrap().is_some());

        // 2. POST /_internal/compute/upload-pack via stream_compute_spec
        let mut up_req = Vec::new();
        write_str(&mut up_req, "command=fetch\n").unwrap();
        up_req.extend_from_slice(b"0001");
        write_str(&mut up_req, &format!("want {commit_oid}\n")).unwrap();
        write_str(&mut up_req, "done\n").unwrap();
        write_flush(&mut up_req);

        let up_resp = client
            .stream_compute_spec(&ComputeStreamSpec::UploadPack {
                repo_did: src_did.clone(),
                object_format: fmt,
                snapshot_key: snapshot_key.clone(),
                request_body_b64: BASE64.encode(&up_req),
            })
            .await
            .unwrap();
        assert_eq!(up_resp.status(), StatusCode::OK);
        assert_eq!(
            up_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/x-git-upload-pack-result")
        );
        assert_eq!(
            up_resp
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache")
        );
        let up_body = up_resp.bytes().await.unwrap();
        assert!(up_body.windows(4).any(|w| w == b"PACK"));

        // 3. POST /_internal/compute/archive (XRPC tar.gz + 304 conditional +
        //    git_wire tar)
        let xrpc_spec = ComputeStreamSpec::Archive {
            repo_did: src_did.clone(),
            object_format: fmt,
            snapshot_key: snapshot_key.clone(),
            refspec: "main".into(),
            prefix: "demo".into(),
            format: "tar.gz".into(),
            git_wire: false,
            visibility: Some(Visibility::Public),
            service_url: Some("https://knot.example.test".into()),
            if_none_match: None,
            if_range: None,
            range: None,
        };
        let arch_resp = client.stream_compute_spec(&xrpc_spec).await.unwrap();
        assert_eq!(arch_resp.status(), StatusCode::OK);
        assert_eq!(
            arch_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/gzip")
        );
        let etag = arch_resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_owned();
        let arch_bytes = arch_resp.bytes().await.unwrap();
        assert!(arch_bytes.starts_with(&[0x1f, 0x8b]));

        // Conditional If-None-Match returns 304 Not Modified.
        let cond_resp = client
            .stream_compute_spec(&ComputeStreamSpec::Archive {
                repo_did: src_did.clone(),
                object_format: fmt,
                snapshot_key: snapshot_key.clone(),
                refspec: "main".into(),
                prefix: "demo".into(),
                format: "tar.gz".into(),
                git_wire: false,
                visibility: Some(Visibility::Public),
                service_url: Some("https://knot.example.test".into()),
                if_none_match: Some(etag),
                if_range: None,
                range: None,
            })
            .await
            .unwrap();
        assert_eq!(cond_resp.status(), StatusCode::NOT_MODIFIED);

        // git_wire=true with format="tar" returns ACK + sideband archive
        // stream.
        let git_wire_resp = client
            .stream_compute_spec(&ComputeStreamSpec::Archive {
                repo_did: src_did,
                object_format: fmt,
                snapshot_key,
                refspec: "main".into(),
                prefix: "demo".into(),
                format: "tar".into(),
                git_wire: true,
                visibility: None,
                service_url: None,
                if_none_match: None,
                if_range: None,
                range: None,
            })
            .await
            .unwrap();
        assert_eq!(git_wire_resp.status(), StatusCode::OK);
        assert_eq!(
            git_wire_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/x-git-upload-archive-result")
        );
        let git_wire_bytes = git_wire_resp.bytes().await.unwrap();
        assert!(git_wire_bytes.starts_with(b"0008ACK\n0000"));

        server.abort();
    }
}
