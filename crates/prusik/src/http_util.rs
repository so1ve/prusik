//! Shared HTTP URL normalization, bounded request-body reading, inbound
//! concurrency/timeout guard middleware, and Axum wire-error response helpers.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::{Sink, SinkExt, StreamExt};
use http::{HeaderMap, Method, StatusCode, header};
use prusik_core::{CoreResponse, finalize_response};
use prusik_protocol::xrpc::{HEALTH_PATH, SUBSCRIBE_REPOS_PATH};
use prusik_types::WireError;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use url::Url;

/// Per-frame WebSocket write timeout shared across Firehose and WS reverse
/// proxy connections so stalled peers are dropped promptly.
pub const WS_SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// Best-effort WebSocket close-handshake timeout on graceful shutdown or
/// disconnect.
pub const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Parses a valid non-negative integer `Content-Length` header value.
pub fn parse_content_length(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
}

/// Sends a single WebSocket message with [`WS_SEND_TIMEOUT`], aborting early
/// when `shutdown` is cancelled.
pub async fn send_ws_bounded<S, Item, E>(
    sink: &mut S,
    item: Item,
    shutdown: &CancellationToken,
) -> bool
where
    S: Sink<Item, Error = E> + Unpin,
{
    tokio::select! {
        biased;
        () = shutdown.cancelled() => false,
        res = tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(item)) => matches!(res, Ok(Ok(()))),
    }
}

/// Sends a WebSocket close frame best-effort bounded by [`WS_CLOSE_TIMEOUT`].
pub async fn send_close_bounded<S, Item, E>(sink: &mut S, item: Item)
where
    S: Sink<Item, Error = E> + Unpin,
{
    let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, sink.send(item)).await;
}

/// Validates that `url` uses `http://` or `https://` and contains a host.
pub fn validate_http_base_url(url: &Url, label: &str) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") || !url.has_host() {
        return Err(format!(
            "{label} must use http:// or https:// with a host, got {url}"
        ));
    }
    Ok(())
}

/// Appends a relative path (and optional `?query`) onto `base`, stripping any
/// fragment and normalizing slashes between `base.path()` and `path_and_query`.
pub fn join_url_path_and_query(base: &Url, path_and_query: &str) -> Url {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let mut url = base.clone();
    let base_path = url.path().trim_end_matches('/');
    let rel_path = path.trim_start_matches('/');
    url.set_path(&format!("{base_path}/{rel_path}"));
    url.set_query(query);
    url.set_fragment(None);
    url
}

/// Failure modes returned by [`read_bounded_body`], separating byte-limit
/// violations (`413 Payload Too Large`) from transport/stream read errors
/// (`400 Bad Request`).
pub enum BoundedBodyError {
    TooLarge { limit: usize },
    Read(axum::Error),
}

/// Reads an Axum request [`Body`] up to `limit` bytes, pre-checking
/// `Content-Length` and streaming chunks so transport I/O errors are never
/// misclassified as `413 RequestTooLarge`.
pub async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    limit: usize,
) -> Result<Bytes, BoundedBodyError> {
    if parse_content_length(headers).is_some_and(|len| len > limit) {
        return Err(BoundedBodyError::TooLarge { limit });
    }

    let mut stream = body.into_data_stream();
    let mut single: Option<Bytes> = None;
    let mut buf: Vec<u8> = Vec::new();
    let mut total = 0usize;

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(BoundedBodyError::Read)?;
        if chunk.is_empty() {
            continue;
        }
        total = total.saturating_add(chunk.len());
        if total > limit {
            return Err(BoundedBodyError::TooLarge { limit });
        }
        if let Some(first) = single.take() {
            buf.reserve(first.len() + chunk.len());
            buf.extend_from_slice(&first);
            buf.extend_from_slice(&chunk);
        } else if buf.is_empty() {
            single = Some(chunk);
        } else {
            buf.extend_from_slice(&chunk);
        }
    }

    Ok(match single {
        Some(chunk) => chunk,
        None => Bytes::from(buf),
    })
}

/// Converts a buffered [`CoreResponse`] into an Axum [`Response`].
pub fn core_bytes_response_to_axum(resp: CoreResponse) -> Response {
    let CoreResponse {
        status,
        headers,
        body,
    } = resp;
    let bytes = body.into_bytes().unwrap_or_default();
    let mut builder = Response::builder().status(status);
    if let Some(resp_headers) = builder.headers_mut() {
        *resp_headers = headers;
    }
    builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// Serializes a [`WireError`] into an Axum JSON error response without CORS or
/// `Cache-Control` finalization (used by internal compute endpoints).
pub fn wire_error_response(err: &WireError) -> Response {
    core_bytes_response_to_axum(CoreResponse::wire_error(err))
}

/// Serializes a [`WireError`] with global CORS and conditional
/// `Cache-Control: no-store` headers applied via [`finalize_response`].
pub fn finalized_wire_error_response(err: &WireError, had_auth: bool) -> Response {
    core_bytes_response_to_axum(finalize_response(CoreResponse::wire_error(err), had_auth))
}

/// Controls how [`inbound_request_guard`] handles WebSocket upgrades and wire
/// error finalization across public knot and internal compute routers.
#[derive(Clone, Copy)]
pub enum GuardMode {
    /// Public knot router: bypasses `subscribeRepos` WebSocket upgrades and
    /// finalizes error responses with CORS / `Cache-Control: no-store`.
    PublicKnot,
    /// Internal compute router: guards compute routes and emits internal wire
    /// error responses without public CORS finalization.
    InternalCompute,
}

/// Shared concurrency-limit and request-timeout middleware state.
#[derive(Clone)]
pub struct InboundRequestGuard {
    in_flight: Arc<Semaphore>,
    request_timeout: Duration,
    mode: GuardMode,
}

impl InboundRequestGuard {
    pub fn new(max_concurrent_requests: usize, request_timeout: Duration, mode: GuardMode) -> Self {
        Self {
            in_flight: Arc::new(Semaphore::new(max_concurrent_requests.max(1))),
            request_timeout,
            mode,
        }
    }
}

fn is_health_probe(req: &Request) -> bool {
    matches!(*req.method(), Method::GET | Method::HEAD) && req.uri().path() == HEALTH_PATH
}

fn is_subscribe_repos_ws_upgrade(req: &Request) -> bool {
    if req.uri().path() != SUBSCRIBE_REPOS_PATH {
        return false;
    }
    if req.method() == Method::GET {
        return req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    }

    req.method() == Method::CONNECT
}

/// Enforces maximum concurrent in-flight requests (`503 Overloaded` with
/// `Retry-After: 1`) and per-request wall-clock timeout (`504
/// UpstreamUnavailable`) for both `prusik serve` and `prusik compute`.
///
/// Always exempts `GET`/`HEAD /xrpc/_health` liveness probes and public
/// `subscribeRepos` WebSocket upgrades (which enforce their own dedicated
/// connection cap).
pub async fn inbound_request_guard(
    State(guard): State<InboundRequestGuard>,
    req: Request,
    next: Next,
) -> Response {
    if is_health_probe(&req)
        || (matches!(guard.mode, GuardMode::PublicKnot) && is_subscribe_repos_ws_upgrade(&req))
    {
        return next.run(req).await;
    }

    let had_auth = req.headers().contains_key(header::AUTHORIZATION);
    let make_err = |err: &WireError| match guard.mode {
        GuardMode::PublicKnot => finalized_wire_error_response(err, had_auth),
        GuardMode::InternalCompute => wire_error_response(err),
    };

    let Ok(_permit) = Arc::clone(&guard.in_flight).try_acquire_owned() else {
        return make_err(
            &WireError::overloaded("server at maximum concurrent request capacity")
                .with_retry_after(1),
        );
    };

    let timeout = guard.request_timeout;
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => make_err(&WireError::named(
            StatusCode::GATEWAY_TIMEOUT,
            "UpstreamUnavailable",
            format!("request timed out after {}s", timeout.as_secs()),
        )),
    }
}
