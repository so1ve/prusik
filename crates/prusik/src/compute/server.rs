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
use flate2::write::MultiGzDecoder;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use prusik_core::domain::compute::{
    ComputeContext, execute_archive, execute_compact, execute_local_fork, execute_receive_pack,
    execute_remote_sync, execute_upload_pack,
};
use prusik_core::domain::identity::KNOT_VERSION;
use prusik_core::transport::format_xrpc_archive_response;
use prusik_core::transport::transfer::format_git_upload_archive_response;
use prusik_core::{CoreRequest, NATIVE_MAX_ARCHIVE_BYTES};
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, Clock, CompactionRequest, Entropy, HttpClient,
    LocalForkRequest, ObjectStore, PortError, RemoteSyncRequest,
};
use prusik_types::{ObjectFormat, PackLimits, RepoDid, WireError, constant_time_eq};
use serde::Serialize;
use tower_http::trace::TraceLayer;

use crate::http_util::{
    BoundedBodyError, GuardMode, InboundRequestGuard, core_bytes_response_to_axum,
    inbound_request_guard, read_bounded_body, wire_error_response,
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
const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 1024 * 1024;

/// Header carrying the target repository DID on streaming binary compute
/// endpoints (`receive-pack`, `upload-pack`).
pub const HEADER_REPO_DID: &str = "x-prusik-repo-did";
/// Header carrying the repository Git object format (`sha1` or `sha256`) on
/// streaming binary compute endpoints (`receive-pack`, `upload-pack`).
pub const HEADER_OBJECT_FORMAT: &str = "x-prusik-object-format";
/// Required header carrying the shared object-store key of a gzip-compressed
/// NDJSON `RepoGitSnapshot` on streaming binary compute endpoints.
pub const HEADER_SNAPSHOT_KEY: &str = "x-prusik-snapshot-key";
/// Structured header carrying the violated byte limit on HTTP `413` responses.
pub const HEADER_SIZE_LIMIT: &str = "x-prusik-size-limit";

/// Shared stateless state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: String,
    pub max_body_bytes: usize,
    pub pack_limits: PackLimits,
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
            http: Arc::new(ReqwestHttpClient::new(http_limits)?),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret,
            max_body_bytes,
            pack_limits: PackLimits::native_default(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
        })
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
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            pack_limits: self.pack_limits,
        }
    }
}

fn verify_compute_auth(headers: &HeaderMap, expected: &str) -> Result<(), Response> {
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match provided {
        Some(token)
            if !expected.is_empty() && constant_time_eq(token.as_bytes(), expected.as_bytes()) =>
        {
            Ok(())
        }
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
    verify_compute_auth(&parts.headers, &state.shared_secret)?;
    let json_limit = state.max_body_bytes.min(DEFAULT_XRPC_MAX_BODY_BYTES);
    let bytes = match read_bounded_body(&parts.headers, body, json_limit).await {
        Ok(bytes) => bytes,
        Err(BoundedBodyError::TooLarge { limit }) => {
            return Err(wire_error_with_size_limit(
                &WireError::request_too_large(format!(
                    "compute request body exceeds {limit} byte limit"
                )),
                Some(limit as u64),
            ));
        }
        Err(BoundedBodyError::Read(err)) => {
            return Err(wire_error_response(&WireError::invalid_request(format!(
                "failed to read compute request body: {err}"
            ))));
        }
    };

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

enum RequestEncoding {
    Identity,
    Gzip,
}

fn parse_content_encoding(headers: &HeaderMap, label: &str) -> Result<RequestEncoding, Response> {
    let mut encodings = Vec::new();
    for val in headers.get_all(header::CONTENT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            return Err(wire_error_response(&WireError::named(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "UnsupportedMediaType",
                format!("invalid Content-Encoding header for {label}"),
            )));
        };
        for token in raw.split(',') {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                encodings.push(trimmed);
            }
        }
    }

    match encodings.as_slice() {
        [] => Ok(RequestEncoding::Identity),
        [enc] if enc.eq_ignore_ascii_case("identity") => Ok(RequestEncoding::Identity),
        [enc] if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") => {
            Ok(RequestEncoding::Gzip)
        }
        other => Err(wire_error_response(&WireError::named(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UnsupportedMediaType",
            format!(
                "unsupported Content-Encoding {:?} for {label}",
                other.join(", ")
            ),
        ))),
    }
}

async fn read_streaming_body(
    headers: &HeaderMap,
    body: Body,
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
    label: &str,
) -> Result<Bytes, Response> {
    match parse_content_encoding(headers, label)? {
        RequestEncoding::Identity => {
            let effective_limit = max_compressed_bytes.min(max_decompressed_bytes);
            match read_bounded_body(headers, body, effective_limit).await {
                Ok(bytes) => Ok(bytes),
                Err(BoundedBodyError::TooLarge { limit }) => Err(wire_error_with_size_limit(
                    &WireError::request_too_large(format!(
                        "{label} body exceeds {limit} byte limit"
                    )),
                    Some(limit as u64),
                )),
                Err(BoundedBodyError::Read(err)) => {
                    Err(wire_error_response(&WireError::invalid_request(format!(
                        "failed to read {label} request body: {err}"
                    ))))
                }
            }
        }
        RequestEncoding::Gzip => {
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

            let mut stream = body.into_data_stream();
            let mut compressed_seen = 0usize;
            let mut decoder = MultiGzDecoder::new(BoundedVecWriter::new(max_decompressed_bytes));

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
        }
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_repo_headers(headers: &HeaderMap) -> Result<(RepoDid, ObjectFormat, String), Response> {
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

    let Some(snapshot_key) = header_str(headers, HEADER_SNAPSHOT_KEY) else {
        return Err(wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_SNAPSHOT_KEY} header"
        ))));
    };

    Ok((repo_did, object_format, snapshot_key.to_owned()))
}

async fn handle_compute_health() -> Response {
    json_ok_response(&serde_json::json!({
        "version": format!("prusik {KNOT_VERSION}"),
        "mode": "compute",
    }))
}

/// Builds a standalone Axum [`Router`] exposing the 6 stateless
/// `/_internal/compute/*` endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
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

async fn handle_receive_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = verify_compute_auth(&parts.headers, &state.shared_secret) {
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

    match execute_receive_pack(&ctx, repo_did, object_format, &snapshot_key, decoded_body).await {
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
        Ok(result) => json_ok_response(&result),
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
    if let Err(resp) = verify_compute_auth(&parts.headers, &state.shared_secret) {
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
    match execute_upload_pack(&ctx, repo_did, object_format, &snapshot_key, &decoded_body).await {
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

    let ctx = state.context();
    let archive = match execute_archive(&ctx, &payload).await {
        Ok(archive) => archive,
        Err(err) => {
            return wire_error_with_size_limit(&err, Some(NATIVE_MAX_ARCHIVE_BYTES));
        }
    };

    let core_resp = match &payload.wire {
        ArchiveWireMode::GitUploadArchive => format_git_upload_archive_response(&archive.bytes),
        ArchiveWireMode::Xrpc {
            visibility,
            service_url,
            if_match,
            if_none_match,
            if_range,
            range,
        } => {
            let mut synthetic_headers = HeaderMap::new();
            for (name, raw) in [
                (header::IF_MATCH, if_match.as_deref()),
                (header::IF_NONE_MATCH, if_none_match.as_deref()),
                (header::IF_RANGE, if_range.as_deref()),
                (header::RANGE, range.as_deref()),
            ] {
                if let Some(val) = raw
                    && let Ok(hv) = HeaderValue::from_str(val)
                {
                    synthetic_headers.insert(name, hv);
                }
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
                *visibility,
                service_url,
                archive,
            )
        }
    };

    core_bytes_response_to_axum(core_resp)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use prusik_git::{ingest_pack, pack_object_key, write_flush, write_str};
    use prusik_ports::{
        OffloadedCompactionResult, OffloadedReceivePackResult, PackMeta, PackState, PutOptions,
        RemoteSyncSummary, RepoGitSnapshot, staged_snapshot_key,
    };
    use prusik_testutil::git_fixtures::{
        build_receive_pack_body, compute_object_oid, make_commit, make_tree,
    };
    use prusik_testutil::{encode_git_snapshot_ndjson_gz, write_pack_from_objects};
    use prusik_types::{BranchName, ObjectFormat, ObjectKind, Oid, RefName, Tid, Visibility};
    use tower::ServiceExt;

    use super::*;
    use crate::ObjectStoreAdapter;

    fn test_compute_state(secret: &str, max_body_bytes: usize) -> Arc<ComputeServerState> {
        Arc::new(
            ComputeServerState::stateless(
                Arc::new(ObjectStoreAdapter::in_memory()),
                HttpLimits {
                    block_private_addresses: false,
                    ..HttpLimits::default()
                },
                secret,
                max_body_bytes,
            )
            .unwrap(),
        )
    }

    #[tokio::test]
    async fn compute_endpoints_reject_bad_auth_missing_snapshot_and_removed_ingest_pack() {
        let app = compute_router(test_compute_state(
            "s3cr3t-compute",
            crate::DEFAULT_MAX_BODY_BYTES,
        ));

        // Removed `/_internal/compute/ingest-pack` route returns 404.
        let removed = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/ingest-pack")
                    .header(header::AUTHORIZATION, "Bearer s3cr3t-compute")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(removed.status(), StatusCode::NOT_FOUND);

        // Missing or wrong bearer auth returns 401.
        let no_auth = app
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

        let wrong_auth = app
            .clone()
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

        // Missing snapshot header on streaming endpoints returns 400.
        let missing_snap_hdr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/receive-pack")
                    .header(header::AUTHORIZATION, "Bearer s3cr3t-compute")
                    .header(HEADER_REPO_DID, "did:plc:nosnapshot")
                    .header(HEADER_OBJECT_FORMAT, "sha1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_snap_hdr.status(), StatusCode::BAD_REQUEST);

        // Missing snapshot_key JSON field on compact fails deserialization with
        // 400.
        let missing_snap_json = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer s3cr3t-compute")
                    .body(Body::from(
                        r#"{"repo_did":"did:plc:nosnapshot","object_format":"sha1"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_snap_json.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn stateless_compute_reports_structured_size_limit_header() {
        let app = compute_router(test_compute_state("stateless-secret", 64));
        let body = serde_json::to_vec(&CompactionRequest {
            repo_did: RepoDid::new("did:plc:oversizedreq1234567890").unwrap(),
            object_format: ObjectFormat::Sha1,
            snapshot_key: "staging/snapshots/very-long-key-exceeding-64-bytes.ndjson.gz".into(),
        })
        .unwrap();
        assert!(body.len() > 64);

        let oversized = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer stateless-secret")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            oversized
                .headers()
                .get(HEADER_SIZE_LIMIT)
                .and_then(|v| v.to_str().ok()),
            Some("64")
        );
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

        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let repo_did = RepoDid::new("did:plc:streamgzip01").unwrap();
        let snapshot_key = staged_snapshot_key(
            &repo_did,
            &Tid::from_parts(1_700_000_000_000_001, 1).unwrap(),
        );
        let snapshot_bytes = encode_git_snapshot_ndjson_gz(&RepoGitSnapshot {
            object_format: ObjectFormat::Sha1,
            ..RepoGitSnapshot::default()
        })
        .unwrap();
        objects
            .put(
                &snapshot_key,
                snapshot_bytes,
                PutOptions {
                    content_type: Some("application/gzip".into()),
                    ..PutOptions::default()
                },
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
        let pack = parsed.pack.unwrap();
        assert_eq!(pack.object_count, 1);
        assert!(
            objects
                .head(&pack_object_key(&repo_did, &pack.pack_id))
                .await
                .unwrap()
                .is_some()
        );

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
    async fn stateless_compute_executes_compact_local_fork_upload_pack_and_archive() {
        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let src_did = RepoDid::new("did:plc:statelesssrc01").unwrap();
        let dst_did = RepoDid::new("did:plc:statelessdst01").unwrap();
        let fmt = ObjectFormat::Sha1;

        let blob = b"hello stateless compute stream\n";
        let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
        let orphan_blob = b"unreachable orphan pruned by compact\n";
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "stateless initial\n");
        let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
        let (pack_bytes, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Blob, orphan_blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
            ],
        );

        let pack_id = "p1".to_owned();
        let ingested = ingest_pack(
            pack_bytes,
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
                clean: false,
            }],
            objects: ingested.objects,
            commits: ingested.commits,
        };
        let snapshot_key = staged_snapshot_key(
            &src_did,
            &Tid::from_parts(1_700_000_000_000_002, 1).unwrap(),
        );
        objects
            .put(
                &snapshot_key,
                encode_git_snapshot_ndjson_gz(&snapshot).unwrap(),
                PutOptions {
                    content_type: Some("application/gzip".into()),
                    ..PutOptions::default()
                },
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
        let app = compute_service_router(state);

        // 1. POST /_internal/compute/compact prunes orphan blob and returns a
        //    stateless CompactionPlan.
        let compact_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(
                        serde_json::to_vec(&CompactionRequest {
                            repo_did: src_did.clone(),
                            object_format: fmt,
                            snapshot_key: snapshot_key.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(compact_resp.status(), StatusCode::OK);
        let compact_body = axum::body::to_bytes(compact_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let compact_res: OffloadedCompactionResult = serde_json::from_slice(&compact_body).unwrap();
        assert_eq!(compact_res.summary.objects_kept, 3);
        assert_eq!(compact_res.summary.objects_pruned, 1);
        assert_eq!(compact_res.summary.packs_retired, 1);
        assert!(compact_res.plan.is_some());

        // 2. POST /_internal/compute/local-fork writes pack for dest_repo_did.
        let fork_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/local-fork")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(
                        serde_json::to_vec(&LocalForkRequest {
                            source_repo_did: src_did.clone(),
                            dest_repo_did: dst_did.clone(),
                            object_format: fmt,
                            snapshot_key: snapshot_key.clone(),
                        })
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fork_resp.status(), StatusCode::OK);
        let fork_body = axum::body::to_bytes(fork_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let fork_summary: RemoteSyncSummary = serde_json::from_slice(&fork_body).unwrap();
        assert_eq!(fork_summary.object_format, fmt);
        assert_eq!(
            fork_summary
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&commit_oid)
        );
        let fork_pack = fork_summary.pack.expect("local fork wrote pack");
        assert_eq!(fork_pack.object_count, 3);
        let fork_pack_key = pack_object_key(&dst_did, &fork_pack.pack_id);
        assert!(objects.head(&fork_pack_key).await.unwrap().is_some());

        // 3. POST /_internal/compute/upload-pack streams raw Git v2 fetch
        //    reply.
        let mut up_req = Vec::new();
        write_str(&mut up_req, "command=fetch\n").unwrap();
        up_req.extend_from_slice(b"0001");
        write_str(&mut up_req, &format!("want {commit_oid}\n")).unwrap();
        write_str(&mut up_req, "done\n").unwrap();
        write_flush(&mut up_req);

        let up_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/upload-pack")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .header(HEADER_REPO_DID, src_did.as_str())
                    .header(HEADER_OBJECT_FORMAT, "sha1")
                    .header(HEADER_SNAPSHOT_KEY, &snapshot_key)
                    .body(Body::from(up_req))
                    .unwrap(),
            )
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
        let up_body = axum::body::to_bytes(up_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(up_body.windows(4).any(|w| w == b"PACK"));

        // 4. POST /_internal/compute/archive (XRPC tar.gz + 304 conditional +
        //    GitUploadArchive tar).
        let xrpc_req = ArchiveComputeRequest {
            repo_did: src_did.clone(),
            object_format: fmt,
            snapshot_key: snapshot_key.clone(),
            refspec: "main".into(),
            prefix: "demo".into(),
            format: "tar.gz".into(),
            wire: ArchiveWireMode::Xrpc {
                visibility: Visibility::Public,
                service_url: "https://knot.example.test".into(),
                if_match: None,
                if_none_match: None,
                if_range: None,
                range: None,
            },
        };
        let arch_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/archive")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(serde_json::to_vec(&xrpc_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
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
        let arch_bytes = axum::body::to_bytes(arch_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(arch_bytes.starts_with(&[0x1f, 0x8b]));

        // Conditional If-Match mismatch returns 412 Precondition Failed, and
        // matching If-Match succeeds with 200 OK.
        let if_match_fail_req = ArchiveComputeRequest {
            wire: ArchiveWireMode::Xrpc {
                visibility: Visibility::Public,
                service_url: "https://knot.example.test".into(),
                if_match: Some("\"stale-etag\"".into()),
                if_none_match: None,
                if_range: None,
                range: None,
            },
            ..xrpc_req.clone()
        };
        let if_match_fail_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/archive")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(serde_json::to_vec(&if_match_fail_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(if_match_fail_resp.status(), StatusCode::PRECONDITION_FAILED);
        assert_eq!(
            if_match_fail_resp
                .headers()
                .get(header::ETAG)
                .and_then(|v| v.to_str().ok()),
            Some(etag.as_str())
        );

        // Conditional If-None-Match returns 304 Not Modified.
        let cond_req = ArchiveComputeRequest {
            wire: ArchiveWireMode::Xrpc {
                visibility: Visibility::Public,
                service_url: "https://knot.example.test".into(),
                if_match: Some(etag.clone()),
                if_none_match: Some(etag),
                if_range: None,
                range: None,
            },
            ..xrpc_req
        };
        let cond_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/archive")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(serde_json::to_vec(&cond_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cond_resp.status(), StatusCode::NOT_MODIFIED);

        // GitUploadArchive mode with format="tar" returns ACK + sideband
        // stream.
        let git_wire_req = ArchiveComputeRequest {
            repo_did: src_did,
            object_format: fmt,
            snapshot_key,
            refspec: "main".into(),
            prefix: "demo".into(),
            format: "tar".into(),
            wire: ArchiveWireMode::GitUploadArchive,
        };
        let git_wire_resp = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/archive")
                    .header(header::AUTHORIZATION, "Bearer stream-secret")
                    .body(Body::from(serde_json::to_vec(&git_wire_req).unwrap()))
                    .unwrap(),
            )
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
        let git_wire_bytes = axum::body::to_bytes(git_wire_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(git_wire_bytes.starts_with(b"0008ACK\n0000"));
    }

    #[tokio::test]
    async fn streaming_body_supports_multi_member_gzip_rejects_bad_encoding_and_maps_io_to_400() {
        use std::io::Write as _;

        use flate2::Compression;
        use flate2::write::GzEncoder;

        // 1. Multi-member RFC 1952 gzip stream decompresses completely.
        let mut multi_gz = Vec::new();
        for part in [&b"first-member-"[..], &b"second-member"[..]] {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(part).unwrap();
            multi_gz.extend_from_slice(&enc.finish().unwrap());
        }
        let mut gz_headers = HeaderMap::new();
        gz_headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        let decoded = read_streaming_body(
            &gz_headers,
            Body::from(multi_gz),
            4096,
            4096,
            "receive-pack",
        )
        .await
        .unwrap();
        assert_eq!(decoded.as_ref(), b"first-member-second-member");

        // 2. Unsupported Content-Encoding (`deflate`, `br`) returns 415.
        for enc in ["deflate", "br", "gzip, gzip"] {
            let mut bad_headers = HeaderMap::new();
            bad_headers.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_str(enc).unwrap(),
            );
            let err_resp =
                read_streaming_body(&bad_headers, Body::from("raw"), 4096, 4096, "receive-pack")
                    .await
                    .unwrap_err();
            assert_eq!(
                err_resp.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "enc={enc}"
            );
        }

        // 3. Uncompressed branch enforces
        //    `max_compressed.min(max_decompressed)`.
        let too_large = read_streaming_body(
            &HeaderMap::new(),
            Body::from(vec![b'x'; 20]),
            1024,
            16,
            "receive-pack",
        )
        .await
        .unwrap_err();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            too_large
                .headers()
                .get(HEADER_SIZE_LIMIT)
                .and_then(|v| v.to_str().ok()),
            Some("16")
        );

        // 4. Transport I/O error on JSON and streaming bodies returns 400
        //    without `X-Prusik-Size-Limit` (never misclassified as 413).
        let app = compute_router(test_compute_state("io-secret", 4096));
        let failing_stream =
            futures::stream::once(async { Err::<Bytes, _>(std::io::Error::other("rst_stream")) });
        let json_io_resp = app
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer io-secret")
                    .body(Body::from_stream(failing_stream))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(json_io_resp.status(), StatusCode::BAD_REQUEST);
        assert!(json_io_resp.headers().get(HEADER_SIZE_LIMIT).is_none());
    }
}
