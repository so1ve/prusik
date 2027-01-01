//! Thin Axum transport handlers for `/_internal/compute/*` delegating domain
//! execution to the shared [`prusik_core`] executors.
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
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Router, middleware};
use bytes::Bytes;
use flate2::write::MultiGzDecoder;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use prusik_core::{
    ComputeContext, KNOT_VERSION, MAX_UPLOAD_PACK_REQUEST_BYTES, NATIVE_MAX_ARCHIVE_BYTES,
    apply_git_no_cache_headers, execute_archive, execute_compact, execute_local_fork,
    execute_receive_pack, execute_remote_sync, execute_upload_pack,
    format_git_upload_archive_response, format_xrpc_archive_response,
};
use prusik_git::UPLOAD_PACK_RESULT_MIME;
use prusik_ports::{
    ArchiveComputeRequest, ArchiveWireMode, COMPUTE_ENDPOINT_ARCHIVE, COMPUTE_ENDPOINT_COMPACT,
    COMPUTE_ENDPOINT_LOCAL_FORK, COMPUTE_ENDPOINT_RECEIVE_PACK, COMPUTE_ENDPOINT_REMOTE_SYNC,
    COMPUTE_ENDPOINT_UPLOAD_PACK, COMPUTE_HEADER_OBJECT_FORMAT, COMPUTE_HEADER_REPO_DID,
    COMPUTE_HEADER_SIZE_LIMIT, COMPUTE_HEADER_SNAPSHOT_KEY, Clock, CompactionRequest, Entropy,
    HttpClient, LocalForkRequest, ObjectStore, PortError, RemoteSyncRequest,
};
use prusik_protocol::xrpc::HEALTH_PATH;
use prusik_types::{ObjectFormat, PackLimits, RepoDid, WireError, constant_time_eq};
use serde::Serialize;
use tower_http::trace::TraceLayer;

use crate::http_util::{
    BoundedBodyError, GuardMode, InboundRequestGuard, core_bytes_response_to_axum,
    inbound_request_guard, parse_content_length, read_bounded_body, wire_error_response,
};
use crate::{
    DEFAULT_MAX_CONCURRENT_REQUESTS, DEFAULT_REQUEST_TIMEOUT, DEFAULT_XRPC_MAX_BODY_BYTES,
    HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock,
};

/// Default maximum HTTP request body size accepted by `prusik compute`
/// (1 GiB pack ceiling + 1 MiB pkt-line/framing headroom) so >256 MiB
/// streaming pushes reach [`PackLimits::native_default`].
pub const DEFAULT_COMPUTE_MAX_BODY_BYTES: usize = 1024 * 1024 * 1024 + 1024 * 1024;

const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 1024 * 1024;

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

    /// Builds the [`ComputeContext`] shared by the compute executors.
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

async fn require_compute_auth(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
    next: middleware::Next,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let expected = state.shared_secret.as_bytes();
    if !expected.is_empty()
        && provided.is_some_and(|token| constant_time_eq(token.as_bytes(), expected))
    {
        return next.run(req).await;
    }

    wire_error_response(&WireError::auth_required(
        "missing or invalid compute bearer token",
    ))
}

fn wire_error_with_size_limit(err: &WireError, size_limit: Option<u64>) -> Response {
    let mut resp = wire_error_response(err);
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE
        && let Some(limit) = size_limit
    {
        resp.headers_mut().insert(
            HeaderName::from_static(COMPUTE_HEADER_SIZE_LIMIT),
            HeaderValue::from(limit),
        );
    }

    resp
}

fn too_large_response(subject: impl std::fmt::Display, limit: usize) -> Response {
    wire_error_with_size_limit(
        &WireError::request_too_large(format!("{subject} exceeds {limit} byte limit")),
        Some(limit as u64),
    )
}

fn map_gzip_error(
    exceeded: bool,
    max_decompressed_bytes: usize,
    label: &str,
    err: &std::io::Error,
) -> Response {
    if exceeded {
        too_large_response(
            format_args!("decompressed {label} body"),
            max_decompressed_bytes,
        )
    } else {
        wire_error_response(&WireError::invalid_request(format!(
            "invalid gzip {label} body: {err}"
        )))
    }
}

fn json_ok_response<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => core_bytes_response_to_axum(prusik_core::CoreResponse::bytes(
            StatusCode::OK,
            "application/json",
            bytes,
        )),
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
    let json_limit = state.max_body_bytes.min(DEFAULT_XRPC_MAX_BODY_BYTES);
    let bytes = read_bounded_body(&parts.headers, body, json_limit)
        .await
        .map_err(|err| match err {
            BoundedBodyError::TooLarge { limit } => {
                too_large_response("compute request body", limit)
            }
            BoundedBodyError::Read(e) => wire_error_response(&WireError::invalid_request(format!(
                "failed to read compute request body: {e}"
            ))),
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
                Err(BoundedBodyError::TooLarge { limit }) => {
                    Err(too_large_response(format_args!("{label} body"), limit))
                }
                Err(BoundedBodyError::Read(err)) => {
                    Err(wire_error_response(&WireError::invalid_request(format!(
                        "failed to read {label} request body: {err}"
                    ))))
                }
            }
        }
        RequestEncoding::Gzip => {
            if parse_content_length(headers).is_some_and(|len| len > max_compressed_bytes) {
                return Err(too_large_response(
                    format_args!("{label} body"),
                    max_compressed_bytes,
                ));
            }

            let mut stream = body.into_data_stream();
            let mut compressed_seen = 0usize;
            let mut decoder = MultiGzDecoder::new(BoundedVecWriter::new(max_decompressed_bytes));

            let handle_gz = |decoder: &MultiGzDecoder<BoundedVecWriter>, err: &std::io::Error| {
                map_gzip_error(
                    decoder.get_ref().exceeded,
                    max_decompressed_bytes,
                    label,
                    err,
                )
            };

            while let Some(chunk_res) = stream.next().await {
                let chunk = chunk_res.map_err(|err| {
                    wire_error_response(&WireError::invalid_request(format!(
                        "failed to read {label} request body: {err}"
                    )))
                })?;

                compressed_seen = compressed_seen.saturating_add(chunk.len());
                if compressed_seen > max_compressed_bytes {
                    return Err(too_large_response(
                        format_args!("{label} body"),
                        max_compressed_bytes,
                    ));
                }

                if !chunk.is_empty()
                    && let Err(err) = decoder.write_all(&chunk)
                {
                    return Err(handle_gz(&decoder, &err));
                }
            }

            if let Err(err) = decoder.try_finish() {
                return Err(handle_gz(&decoder, &err));
            }

            let writer = decoder
                .finish()
                .map_err(|err| map_gzip_error(false, max_decompressed_bytes, label, &err))?;

            Ok(Bytes::from(writer.buf))
        }
    }
}

fn required_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Response> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            wire_error_response(&WireError::invalid_request(format!(
                "missing {name} header"
            )))
        })
}

fn parse_repo_headers(headers: &HeaderMap) -> Result<(RepoDid, ObjectFormat, String), Response> {
    let repo_did =
        RepoDid::new(required_header(headers, COMPUTE_HEADER_REPO_DID)?).map_err(|err| {
            wire_error_response(&WireError::invalid_request(format!(
                "invalid {COMPUTE_HEADER_REPO_DID} header: {err}"
            )))
        })?;
    let object_format =
        ObjectFormat::from_str(required_header(headers, COMPUTE_HEADER_OBJECT_FORMAT)?).map_err(
            |err| {
                wire_error_response(&WireError::invalid_request(format!(
                    "invalid {COMPUTE_HEADER_OBJECT_FORMAT} header: {err}"
                )))
            },
        )?;
    let snapshot_key = required_header(headers, COMPUTE_HEADER_SNAPSHOT_KEY)?.to_owned();

    Ok((repo_did, object_format, snapshot_key))
}

async fn handle_compute_health() -> Response {
    json_ok_response(&serde_json::json!({
        "version": format!("prusik {KNOT_VERSION}"),
        "mode": "compute",
    }))
}

/// Builds a standalone Axum [`Router`] exposing the 6 stateless
/// `/_internal/compute/*` endpoints protected by bearer-token authentication.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route(COMPUTE_ENDPOINT_RECEIVE_PACK, post(handle_receive_pack))
        .route(COMPUTE_ENDPOINT_COMPACT, post(handle_compact))
        .route(COMPUTE_ENDPOINT_REMOTE_SYNC, post(handle_remote_sync))
        .route(COMPUTE_ENDPOINT_LOCAL_FORK, post(handle_local_fork))
        .route(COMPUTE_ENDPOINT_UPLOAD_PACK, post(handle_upload_pack))
        .route(COMPUTE_ENDPOINT_ARCHIVE, post(handle_archive))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            require_compute_auth,
        ))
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
        .route(HEALTH_PATH, get(handle_compute_health))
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

struct StreamingComputeInput {
    repo_did: RepoDid,
    object_format: ObjectFormat,
    snapshot_key: String,
    body: Bytes,
}

async fn read_streaming_compute_input(
    req: Request,
    max_compressed_bytes: usize,
    max_decompressed_bytes: usize,
    label: &str,
) -> Result<StreamingComputeInput, Response> {
    let (parts, body) = req.into_parts();
    let (repo_did, object_format, snapshot_key) = parse_repo_headers(&parts.headers)?;
    let body = read_streaming_body(
        &parts.headers,
        body,
        max_compressed_bytes,
        max_decompressed_bytes,
        label,
    )
    .await?;

    Ok(StreamingComputeInput {
        repo_did,
        object_format,
        snapshot_key,
        body,
    })
}

async fn handle_json_compute<Req, Resp, F, Fut>(
    state: &ComputeServerState,
    req: Request,
    report_pack_limit: bool,
    exec: F,
) -> Response
where
    Req: serde::de::DeserializeOwned,
    Resp: Serialize,
    F: FnOnce(ComputeContext, Req) -> Fut,
    Fut: Future<Output = Result<Resp, WireError>>,
{
    let payload: Req = match read_json_body(state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let ctx = state.context();
    let size_limit = report_pack_limit.then_some(ctx.pack_limits.max_pack_bytes);

    match exec(ctx, payload).await {
        Ok(result) => json_ok_response(&result),
        Err(err) => wire_error_with_size_limit(&err, size_limit),
    }
}

async fn handle_receive_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let ctx = state.context();
    let max_decompressed = state.max_body_bytes.min(
        usize::try_from(
            ctx.pack_limits
                .max_pack_bytes
                .saturating_add(RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES),
        )
        .unwrap_or(usize::MAX),
    );

    let input = match read_streaming_compute_input(
        req,
        state.max_body_bytes,
        max_decompressed,
        "receive-pack",
    )
    .await
    {
        Ok(input) => input,
        Err(resp) => return resp,
    };

    match execute_receive_pack(
        &ctx,
        input.repo_did,
        input.object_format,
        &input.snapshot_key,
        input.body,
    )
    .await
    {
        Ok(result) => json_ok_response(&result),
        Err(err) => wire_error_with_size_limit(&err, Some(ctx.pack_limits.max_pack_bytes)),
    }
}

async fn handle_compact(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    handle_json_compute(
        &state,
        req,
        false,
        |ctx, payload: CompactionRequest| async move { execute_compact(&ctx, payload).await },
    )
    .await
}

async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    handle_json_compute(
        &state,
        req,
        true,
        |ctx, payload: RemoteSyncRequest| async move { execute_remote_sync(&ctx, payload).await },
    )
    .await
}

async fn handle_local_fork(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    handle_json_compute(
        &state,
        req,
        true,
        |ctx, payload: LocalForkRequest| async move { execute_local_fork(&ctx, payload).await },
    )
    .await
}

async fn handle_upload_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let upload_limit = state.max_body_bytes.min(MAX_UPLOAD_PACK_REQUEST_BYTES);
    let input =
        match read_streaming_compute_input(req, upload_limit, upload_limit, "upload-pack").await {
            Ok(input) => input,
            Err(resp) => return resp,
        };

    let ctx = state.context();

    match execute_upload_pack(
        &ctx,
        input.repo_did,
        input.object_format,
        &input.snapshot_key,
        &input.body,
    )
    .await
    {
        Ok(reply) => {
            let mut resp =
                prusik_core::CoreResponse::bytes(StatusCode::OK, UPLOAD_PACK_RESULT_MIME, reply);
            apply_git_no_cache_headers(&mut resp.headers);
            core_bytes_response_to_axum(resp)
        }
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

            format_xrpc_archive_response(
                &http::Method::GET,
                &synthetic_headers,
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

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use prusik_git::{ingest_pack, pack_object_key, write_flush, write_str};
    use prusik_ports::{
        OffloadedCompactionResult, OffloadedReceivePackResult, PackMeta, PackState, PutOptions,
        RemoteSyncSummary, RepoGitSnapshot, staged_snapshot_key,
    };
    use prusik_testutil::git_fixtures::{
        build_receive_pack_body, compute_object_oid, make_commit, make_tree,
    };
    use prusik_testutil::{encode_git_snapshot_ndjson_gz, write_pack_from_objects};
    use prusik_types::{
        BranchName, ObjectFormat, ObjectKind, Oid, RefName, Tid, UnixSeconds, Visibility,
    };
    use tower::ServiceExt;

    use super::*;
    use crate::ObjectStoreAdapter;

    fn test_compute_state(
        objects: Arc<dyn ObjectStore>,
        secret: &str,
        max_body_bytes: usize,
    ) -> Arc<ComputeServerState> {
        Arc::new(
            ComputeServerState::stateless(
                objects,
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

    async fn post_compute(
        app: &Router,
        uri: &str,
        auth: Option<&str>,
        headers: &[(&str, &str)],
        body: Body,
    ) -> Response {
        let mut req = Request::builder().method(http::Method::POST).uri(uri);
        if let Some(tok) = auth {
            req = req.header(header::AUTHORIZATION, format!("Bearer {tok}"));
        }

        for &(k, v) in headers {
            req = req.header(k, v);
        }

        app.clone().oneshot(req.body(body).unwrap()).await.unwrap()
    }

    fn hdr<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
        resp.headers().get(name).and_then(|v| v.to_str().ok())
    }

    fn gzip_bytes(data: &[u8], level: Compression) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), level);
        enc.write_all(data).unwrap();

        enc.finish().unwrap()
    }

    #[tokio::test]
    async fn compute_endpoints_reject_bad_auth_missing_snapshot_and_enforce_size_limits() {
        let app = compute_router(test_compute_state(
            Arc::new(ObjectStoreAdapter::in_memory()),
            "s3cr3t",
            crate::DEFAULT_MAX_BODY_BYTES,
        ));

        for (uri, auth, hdrs, body, expected) in [
            (
                "/_internal/compute/ingest-pack",
                Some("s3cr3t"),
                &[][..],
                "{}",
                StatusCode::NOT_FOUND,
            ),
            (
                "/_internal/compute/compact",
                None,
                &[][..],
                "{}",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/_internal/compute/compact",
                Some("wrong"),
                &[][..],
                "{}",
                StatusCode::UNAUTHORIZED,
            ),
            (
                "/_internal/compute/receive-pack",
                Some("s3cr3t"),
                &[
                    (COMPUTE_HEADER_REPO_DID, "did:plc:nosnapshot"),
                    (COMPUTE_HEADER_OBJECT_FORMAT, "sha1"),
                ][..],
                "",
                StatusCode::BAD_REQUEST,
            ),
            (
                "/_internal/compute/compact",
                Some("s3cr3t"),
                &[][..],
                r#"{"repo_did":"did:plc:nosnapshot","object_format":"sha1"}"#,
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let resp = post_compute(&app, uri, auth, hdrs, Body::from(body)).await;
            assert_eq!(resp.status(), expected, "uri={uri}");
        }

        // Small max_body_bytes and 4 MiB JSON cap under 1 GiB compute max both
        // emit X-Prusik-Size-Limit.
        for (max_body, payload_len, expected_hdr) in [
            (64usize, 128usize, "64".to_owned()),
            (
                DEFAULT_COMPUTE_MAX_BODY_BYTES,
                DEFAULT_XRPC_MAX_BODY_BYTES + 1,
                DEFAULT_XRPC_MAX_BODY_BYTES.to_string(),
            ),
        ] {
            let app = compute_service_router(test_compute_state(
                Arc::new(ObjectStoreAdapter::in_memory()),
                "cap",
                max_body,
            ));

            let resp = post_compute(
                &app,
                "/_internal/compute/compact",
                Some("cap"),
                &[],
                Body::from(vec![b' '; payload_len]),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(
                hdr(&resp, COMPUTE_HEADER_SIZE_LIMIT),
                Some(expected_hdr.as_str())
            );
        }
    }

    #[tokio::test]
    async fn streaming_body_handles_gzip_multi_member_bomb_bad_encoding_and_io_error() {
        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let repo_did = RepoDid::new("did:plc:streamgzip01").unwrap();
        let snapshot_key = staged_snapshot_key(
            &repo_did,
            &Tid::from_parts(1_700_000_000_000_001, 1).unwrap(),
        );
        objects
            .put(
                &snapshot_key,
                encode_git_snapshot_ndjson_gz(&RepoGitSnapshot {
                    object_format: ObjectFormat::Sha1,
                    ..RepoGitSnapshot::default()
                })
                .unwrap(),
                PutOptions {
                    content_type: Some("application/gzip".into()),
                    ..PutOptions::default()
                },
            )
            .await
            .unwrap();

        let app = compute_service_router(test_compute_state(
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            "gzip-secret",
            32 * 1024,
        ));
        let repo_hdrs = [
            (COMPUTE_HEADER_REPO_DID, repo_did.as_str()),
            (COMPUTE_HEADER_OBJECT_FORMAT, "sha1"),
            (COMPUTE_HEADER_SNAPSHOT_KEY, snapshot_key.as_str()),
            ("content-encoding", "gzip"),
        ];

        // 1. Chunked gzip receive-pack succeeds and writes pack to ObjectStore.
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
        let gz_bytes = gzip_bytes(&rp_body, Compression::default());
        let chunked: Vec<Result<Bytes, std::io::Error>> = gz_bytes
            .chunks(17)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();

        let ok_resp = post_compute(
            &app,
            "/_internal/compute/receive-pack",
            Some("gzip-secret"),
            &repo_hdrs,
            Body::from_stream(futures::stream::iter(chunked)),
        )
        .await;
        assert_eq!(ok_resp.status(), StatusCode::OK);

        let parsed: OffloadedReceivePackResult = serde_json::from_slice(
            &axum::body::to_bytes(ok_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        let pack = parsed.pack.unwrap();
        assert_eq!((parsed.unpack_error, pack.object_count), (None, 1));
        assert!(
            objects
                .head(&pack_object_key(&repo_did, &pack.pack_id))
                .await
                .unwrap()
                .is_some()
        );

        // 2. Small gzip bomb expanding past 32 KiB returns 413 +
        //    X-Prusik-Size-Limit.
        let bomb = gzip_bytes(&vec![0u8; 96 * 1024], Compression::fast());
        assert!(bomb.len() < 4 * 1024);

        let bomb_resp = post_compute(
            &app,
            "/_internal/compute/receive-pack",
            Some("gzip-secret"),
            &repo_hdrs,
            Body::from(bomb),
        )
        .await;
        assert_eq!(bomb_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(hdr(&bomb_resp, COMPUTE_HEADER_SIZE_LIMIT), Some("32768"));

        // 3. Multi-member gzip, unsupported encodings (415), uncompressed cap
        //    (413), and I/O error (400).
        let mut multi_gz = gzip_bytes(b"first-member-", Compression::default());
        multi_gz.extend_from_slice(&gzip_bytes(b"second-member", Compression::default()));
        let mut gz_h = HeaderMap::new();
        gz_h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));

        assert_eq!(
            read_streaming_body(&gz_h, Body::from(multi_gz), 4096, 4096, "rp")
                .await
                .unwrap()
                .as_ref(),
            b"first-member-second-member"
        );

        for enc in ["deflate", "br", "gzip, gzip"] {
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_str(enc).unwrap(),
            );
            assert_eq!(
                read_streaming_body(&h, Body::from("raw"), 4096, 4096, "rp")
                    .await
                    .unwrap_err()
                    .status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE
            );
        }

        let too_large = read_streaming_body(
            &HeaderMap::new(),
            Body::from(vec![b'x'; 20]),
            1024,
            16,
            "rp",
        )
        .await
        .unwrap_err();
        assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(hdr(&too_large, COMPUTE_HEADER_SIZE_LIMIT), Some("16"));

        let io_resp = post_compute(
            &app,
            "/_internal/compute/compact",
            Some("gzip-secret"),
            &[],
            Body::from_stream(futures::stream::once(async {
                Err::<Bytes, _>(std::io::Error::other("rst_stream"))
            })),
        )
        .await;

        assert_eq!(io_resp.status(), StatusCode::BAD_REQUEST);
        assert!(hdr(&io_resp, COMPUTE_HEADER_SIZE_LIMIT).is_none());
    }

    #[tokio::test]
    async fn stateless_compute_executes_compact_local_fork_upload_pack_and_archive() {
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
                (ObjectKind::Blob, b"orphan\n".as_slice()),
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
        objects
            .put(
                &pack_object_key(&src_did, &pack_id),
                ingested.pack_bytes.clone(),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let snapshot_key = staged_snapshot_key(
            &src_did,
            &Tid::from_parts(1_700_000_000_000_002, 1).unwrap(),
        );
        let snapshot = RepoGitSnapshot {
            object_format: fmt,
            default_branch: Some(BranchName::new("main").unwrap()),
            refs: BTreeMap::from([(RefName::new("refs/heads/main").unwrap(), commit_oid)]),
            packs: vec![PackMeta {
                pack_id,
                level: 0,
                byte_size: ingested.pack_bytes.len() as u64,
                object_count: ingested.object_count,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: UnixSeconds::new(1_700_000_000),
                clean: false,
            }],
            objects: ingested.objects,
            commits: ingested.commits,
        };
        objects
            .put(
                &snapshot_key,
                encode_git_snapshot_ndjson_gz(&snapshot).unwrap(),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let app = compute_service_router(test_compute_state(
            Arc::clone(&objects) as Arc<dyn ObjectStore>,
            "stream-secret",
            DEFAULT_COMPUTE_MAX_BODY_BYTES,
        ));

        // 1. compact
        let compact_resp = post_compute(
            &app,
            "/_internal/compute/compact",
            Some("stream-secret"),
            &[],
            Body::from(
                serde_json::to_vec(&CompactionRequest {
                    repo_did: src_did.clone(),
                    object_format: fmt,
                    snapshot_key: snapshot_key.clone(),
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(compact_resp.status(), StatusCode::OK);

        let compact_res: OffloadedCompactionResult = serde_json::from_slice(
            &axum::body::to_bytes(compact_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                compact_res.summary.objects_kept,
                compact_res.summary.objects_pruned
            ),
            (3, 1)
        );

        // 2. local-fork
        let fork_resp = post_compute(
            &app,
            "/_internal/compute/local-fork",
            Some("stream-secret"),
            &[],
            Body::from(
                serde_json::to_vec(&LocalForkRequest {
                    source_repo_did: src_did.clone(),
                    dest_repo_did: dst_did.clone(),
                    object_format: fmt,
                    snapshot_key: snapshot_key.clone(),
                })
                .unwrap(),
            ),
        )
        .await;
        assert_eq!(fork_resp.status(), StatusCode::OK);

        let fork_summary: RemoteSyncSummary = serde_json::from_slice(
            &axum::body::to_bytes(fork_resp.into_body(), 64 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(fork_summary.pack.unwrap().object_count, 3);

        // 3. upload-pack
        let mut up_req = Vec::new();
        write_str(&mut up_req, "command=fetch\n").unwrap();
        up_req.extend_from_slice(b"0001");
        write_str(&mut up_req, &format!("want {commit_oid}\n")).unwrap();
        write_str(&mut up_req, "done\n").unwrap();
        write_flush(&mut up_req);

        let up_resp = post_compute(
            &app,
            "/_internal/compute/upload-pack",
            Some("stream-secret"),
            &[
                (COMPUTE_HEADER_REPO_DID, src_did.as_str()),
                (COMPUTE_HEADER_OBJECT_FORMAT, "sha1"),
                (COMPUTE_HEADER_SNAPSHOT_KEY, snapshot_key.as_str()),
            ],
            Body::from(up_req),
        )
        .await;
        assert_eq!(up_resp.status(), StatusCode::OK);
        assert_eq!(hdr(&up_resp, "content-type"), Some(UPLOAD_PACK_RESULT_MIME));
        assert_eq!(hdr(&up_resp, "cache-control"), Some("no-store"));

        let up_body = axum::body::to_bytes(up_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        assert!(up_body.windows(4).any(|w| w == b"PACK"));

        // 4. archive (XRPC tar.gz + If-None-Match 304 + If-Match 412 +
        //    GitUploadArchive tar)
        let mk_archive = |format: &str, wire: ArchiveWireMode| ArchiveComputeRequest {
            repo_did: src_did.clone(),
            object_format: fmt,
            snapshot_key: snapshot_key.clone(),
            refspec: "main".into(),
            prefix: "demo".into(),
            format: format.into(),
            wire,
        };
        let xrpc_wire =
            |if_match: Option<String>, if_none_match: Option<String>| ArchiveWireMode::Xrpc {
                visibility: Visibility::Public,
                service_url: "https://knot.example.test".into(),
                if_match,
                if_none_match,
                if_range: None,
                range: None,
            };

        let arch_resp = post_compute(
            &app,
            "/_internal/compute/archive",
            Some("stream-secret"),
            &[],
            Body::from(serde_json::to_vec(&mk_archive("tar.gz", xrpc_wire(None, None))).unwrap()),
        )
        .await;
        assert_eq!(arch_resp.status(), StatusCode::OK);
        assert_eq!(hdr(&arch_resp, "content-type"), Some("application/gzip"));
        let etag = hdr(&arch_resp, "etag").unwrap().to_owned();
        assert!(
            axum::body::to_bytes(arch_resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .starts_with(&[0x1f, 0x8b])
        );

        for (im, inm, expected) in [
            (
                Some("\"stale\"".into()),
                None,
                StatusCode::PRECONDITION_FAILED,
            ),
            (Some(etag.clone()), Some(etag), StatusCode::NOT_MODIFIED),
        ] {
            let r = post_compute(
                &app,
                "/_internal/compute/archive",
                Some("stream-secret"),
                &[],
                Body::from(serde_json::to_vec(&mk_archive("tar.gz", xrpc_wire(im, inm))).unwrap()),
            )
            .await;
            assert_eq!(r.status(), expected);
        }

        let git_resp = post_compute(
            &app,
            "/_internal/compute/archive",
            Some("stream-secret"),
            &[],
            Body::from(
                serde_json::to_vec(&mk_archive("tar", ArchiveWireMode::GitUploadArchive)).unwrap(),
            ),
        )
        .await;

        assert_eq!(git_resp.status(), StatusCode::OK);
        assert_eq!(
            hdr(&git_resp, "content-type"),
            Some("application/x-git-upload-archive-result")
        );
        assert!(
            axum::body::to_bytes(git_resp.into_body(), 64 * 1024)
                .await
                .unwrap()
                .starts_with(b"0008ACK\n0000")
        );
    }
}
