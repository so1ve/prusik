//! Shared HTTP URL normalization, hop-by-hop header filtering, inbound
//! concurrency/timeout guard middleware, and Axum wire-error response helpers.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use prusik_core::{CoreResponse, finalize_response};
use prusik_types::WireError;
use tokio::sync::Semaphore;
use url::Url;

const PROXY_AUTHENTICATE: HeaderName = HeaderName::from_static("proxy-authenticate");
const PROXY_AUTHORIZATION: HeaderName = HeaderName::from_static("proxy-authorization");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");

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

/// Parses any header names nominated as hop-by-hop in `Connection` headers.
pub fn connection_listed_headers(headers: &HeaderMap) -> HashSet<String> {
    let mut set = HashSet::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    set.insert(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    set
}

/// Returns `true` when `name` is an RFC 9110 hop-by-hop header or listed in
/// `Connection`.
pub fn is_hop_by_hop(name: &HeaderName, connection_tokens: &HashSet<String>) -> bool {
    *name == header::CONNECTION
        || *name == KEEP_ALIVE
        || *name == PROXY_AUTHENTICATE
        || *name == PROXY_AUTHORIZATION
        || *name == header::TE
        || *name == header::TRAILER
        || *name == header::TRANSFER_ENCODING
        || *name == header::UPGRADE
        || connection_tokens.contains(name.as_str())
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
    /// Internal compute router: guards every route and emits internal wire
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

fn is_subscribe_repos_ws_upgrade(req: &Request) -> bool {
    req.method() == Method::GET
        && req.uri().path() == "/xrpc/com.atproto.sync.subscribeRepos"
        && req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// Enforces maximum concurrent in-flight requests (`503 Overloaded` with
/// `Retry-After: 1`) and per-request wall-clock timeout (`504
/// UpstreamUnavailable`) for both `prusik serve` and `prusik compute`.
pub async fn inbound_request_guard(
    State(guard): State<InboundRequestGuard>,
    req: Request,
    next: Next,
) -> Response {
    if matches!(guard.mode, GuardMode::PublicKnot) && is_subscribe_repos_ws_upgrade(&req) {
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
