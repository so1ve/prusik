//! Optional Topology B HTTP/1.1, HTTP/2, and WebSocket reverse proxy for
//! `prusik ssh-gateway`.
//!
//! Forwards public HTTP(S) traffic and persistent `subscribeRepos` WebSocket
//! streams to the upstream Knot (`*.workers.dev` or custom origin domain),
//! aligning the outbound `Host` header with the upstream URL's authority (and
//! TLS SNI) while preserving client metadata via `X-Forwarded-For`,
//! `X-Forwarded-Proto`, and `X-Forwarded-Host`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{
    CloseFrame as AxumCloseFrame, Message as AxumWsMessage, WebSocket, WebSocketUpgrade,
};
use axum::extract::{ConnectInfo, Request, State};
use axum::response::{IntoResponse, Response};
use futures::{SinkExt, StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame as TungCloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as TungError, Message as TungWsMessage};
use tower_http::trace::TraceLayer;
use url::Url;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
const PROXY_AUTHENTICATE: HeaderName = HeaderName::from_static("proxy-authenticate");
const PROXY_AUTHORIZATION: HeaderName = HeaderName::from_static("proxy-authorization");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");

#[derive(Clone)]
struct ProxyState {
    upstream: Url,
    client: reqwest::Client,
    shutdown_rx: watch::Receiver<bool>,
}

/// Builds an Axum [`Router`] that reverse-proxies HTTP/1.1, HTTP/2, and
/// WebSocket upgrades to `upstream`.
pub fn proxy_router(upstream: Url, shutdown_rx: watch::Receiver<bool>) -> Result<Router, String> {
    if !matches!(upstream.scheme(), "http" | "https") || !upstream.has_host() {
        return Err(format!(
            "HTTP proxy upstream must use http:// or https:// with a host, got {upstream}"
        ));
    }

    let client = reqwest::Client::builder()
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        // Never transparently decompress upstream responses in a reverse proxy.
        .no_gzip()
        .build()
        .map_err(|err| format!("failed to build reverse proxy HTTP client: {err}"))?;

    let state = Arc::new(ProxyState {
        upstream,
        client,
        shutdown_rx,
    });

    Ok(Router::new()
        .fallback(handle_proxy_request)
        .with_state(state)
        .layer(TraceLayer::new_for_http()))
}

/// Serves the optional Topology B HTTP+WebSocket reverse proxy on `listener`
/// until `shutdown_rx` transitions to `true`.
pub async fn serve_http_proxy(
    listener: TcpListener,
    upstream: Url,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let app = proxy_router(upstream, shutdown_rx.clone())?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .map_err(|err| format!("HTTP reverse proxy exited with error: {err}"))
}

fn is_hop_by_hop(name: &HeaderName, connection_tokens: &HashSet<String>) -> bool {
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

fn connection_listed_headers(headers: &HeaderMap) -> HashSet<String> {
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

fn build_upstream_url(base: &Url, path_and_query: &str, websocket: bool) -> Result<Url, String> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path_and_query, None),
    };
    let mut url = base.clone();
    if websocket {
        let ws_scheme = match url.scheme() {
            "https" => "wss",
            "http" => "ws",
            other => return Err(format!("unsupported upstream scheme {other:?}")),
        };
        url.set_scheme(ws_scheme)
            .map_err(|()| format!("failed to set WebSocket scheme {ws_scheme}"))?;
    }
    let base_path = url.path().trim_end_matches('/');
    let rel_path = path.trim_start_matches('/');
    url.set_path(&format!("{base_path}/{rel_path}"));
    url.set_query(query);
    url.set_fragment(None);
    Ok(url)
}

fn apply_forwarded_headers(out: &mut HeaderMap, inbound: &HeaderMap, peer: SocketAddr) {
    let peer_ip = peer.ip().to_canonical().to_string();
    let xff = match inbound.get(&X_FORWARDED_FOR).and_then(|v| v.to_str().ok()) {
        Some(existing) if !existing.trim().is_empty() => format!("{existing}, {peer_ip}"),
        _ => peer_ip,
    };
    if let Ok(val) = HeaderValue::from_str(&xff) {
        out.insert(X_FORWARDED_FOR, val);
    }

    let proto = inbound
        .get(&X_FORWARDED_PROTO)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("http");
    if let Ok(val) = HeaderValue::from_str(proto) {
        out.insert(X_FORWARDED_PROTO, val);
    }

    if let Some(orig_host) = inbound
        .get(&X_FORWARDED_HOST)
        .or_else(|| inbound.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        && let Ok(val) = HeaderValue::from_str(orig_host)
    {
        out.insert(X_FORWARDED_HOST, val);
    }
}

fn is_websocket_upgrade_request(method: &Method, headers: &HeaderMap) -> bool {
    *method == Method::GET
        && headers
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn proxy_error_response(status: StatusCode, message: &str) -> Response {
    (status, message.to_owned()).into_response()
}

async fn handle_proxy_request(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
    req: Request,
) -> Response {
    if is_websocket_upgrade_request(req.method(), req.headers())
        && let Ok(ws_upgrade) = ws
    {
        return handle_websocket_proxy(state, peer, ws_upgrade, req).await;
    }

    handle_http_proxy(state, peer, req).await
}

async fn handle_http_proxy(state: Arc<ProxyState>, peer: SocketAddr, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    let upstream_url = match build_upstream_url(&state.upstream, path_and_query, false) {
        Ok(url) => url,
        Err(err) => return proxy_error_response(StatusCode::BAD_GATEWAY, &err),
    };

    let conn_tokens = connection_listed_headers(&parts.headers);
    let mut outbound_headers = HeaderMap::new();
    for (name, value) in &parts.headers {
        // Strip hop-by-hop headers and inbound `Host` so `reqwest` sets `Host`
        // to match the upstream URL's authority and TLS SNI (required for
        // `*.workers.dev` and custom origin domains).
        if *name == header::HOST || is_hop_by_hop(name, &conn_tokens) {
            continue;
        }
        outbound_headers.append(name.clone(), value.clone());
    }
    apply_forwarded_headers(&mut outbound_headers, &parts.headers, peer);

    let mut builder = state
        .client
        .request(parts.method.clone(), upstream_url)
        .headers(outbound_headers);

    if !matches!(parts.method, Method::GET | Method::HEAD | Method::OPTIONS) {
        let stream = body.into_data_stream().map_err(std::io::Error::other);
        builder = builder.body(reqwest::Body::wrap_stream(stream));
    }

    let upstream_resp = match builder.send().await {
        Ok(resp) => resp,
        Err(err) => {
            tracing::warn!(error = %err, "HTTP reverse proxy upstream request failed");
            let status = if err.is_timeout() {
                StatusCode::GATEWAY_TIMEOUT
            } else {
                StatusCode::BAD_GATEWAY
            };
            return proxy_error_response(status, "upstream request failed");
        }
    };

    let status = upstream_resp.status();
    let resp_conn_tokens = connection_listed_headers(upstream_resp.headers());
    let mut resp_builder = Response::builder().status(status);
    if let Some(headers_mut) = resp_builder.headers_mut() {
        for (name, value) in upstream_resp.headers() {
            if is_hop_by_hop(name, &resp_conn_tokens) {
                continue;
            }
            headers_mut.append(name.clone(), value.clone());
        }
    }

    let resp_body = Body::from_stream(upstream_resp.bytes_stream());
    resp_builder
        .body(resp_body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn handle_websocket_proxy(
    state: Arc<ProxyState>,
    peer: SocketAddr,
    ws_upgrade: WebSocketUpgrade,
    req: Request,
) -> Response {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let ws_url = match build_upstream_url(&state.upstream, path_and_query, true) {
        Ok(url) => url,
        Err(err) => return proxy_error_response(StatusCode::BAD_GATEWAY, &err),
    };

    let mut ws_req = match ws_url.as_str().into_client_request() {
        Ok(req) => req,
        Err(err) => {
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                &format!("invalid upstream WebSocket URL: {err}"),
            );
        }
    };

    // Preserve selected end-to-end headers while letting `ws_url`'s authority
    // remain the `Host` header and TLS SNI target.
    for hdr in [
        header::AUTHORIZATION,
        header::USER_AGENT,
        header::ORIGIN,
        header::SEC_WEBSOCKET_PROTOCOL,
    ] {
        if let Some(val) = req.headers().get(&hdr) {
            ws_req.headers_mut().insert(hdr, val.clone());
        }
    }
    apply_forwarded_headers(ws_req.headers_mut(), req.headers(), peer);

    let (upstream_ws, upstream_resp) = match tokio_tungstenite::connect_async(ws_req).await {
        Ok(pair) => pair,
        Err(TungError::Http(resp)) => {
            // Propagate pre-upgrade HTTP rejections (e.g. 400 InvalidRequest on
            // bad `?cursor=` in `subscribeRepos`) verbatim without upgrading.
            let status = resp.status();
            let resp_conn_tokens = connection_listed_headers(resp.headers());
            let mut builder = Response::builder().status(status);
            if let Some(headers_mut) = builder.headers_mut() {
                for (name, value) in resp.headers() {
                    if is_hop_by_hop(name, &resp_conn_tokens) {
                        continue;
                    }
                    headers_mut.append(name.clone(), value.clone());
                }
            }
            let body = resp.into_body().unwrap_or_default();
            return builder
                .body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
        }
        Err(err) => {
            tracing::warn!(error = %err, "WebSocket reverse proxy upstream connect failed");
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream WebSocket connect failed",
            );
        }
    };

    let ws_upgrade = match upstream_resp
        .headers()
        .get(header::SEC_WEBSOCKET_PROTOCOL)
        .and_then(|v| v.to_str().ok())
    {
        Some(proto) => ws_upgrade.protocols([proto.to_owned()]),
        None => ws_upgrade,
    };

    let shutdown_rx = state.shutdown_rx.clone();
    ws_upgrade.on_upgrade(move |client_ws| bridge_websockets(client_ws, upstream_ws, shutdown_rx))
}

async fn wait_for_shutdown(shutdown_rx: &mut watch::Receiver<bool>) {
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }
}

async fn bridge_websockets(
    client_ws: WebSocket,
    upstream_ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut upstream_tx, mut upstream_rx) = upstream_ws.split();

    loop {
        tokio::select! {
            () = wait_for_shutdown(&mut shutdown_rx) => {
                let _ = client_tx
                    .send(AxumWsMessage::Close(Some(AxumCloseFrame {
                        code: 1001,
                        reason: axum::extract::ws::Utf8Bytes::from_static("gateway shutting down"),
                    })))
                    .await;
                let _ = upstream_tx
                    .send(TungWsMessage::Close(Some(TungCloseFrame {
                        code: CloseCode::Away,
                        reason: "gateway shutting down".into(),
                    })))
                    .await;
                break;
            }
            inbound = client_rx.next() => {
                match inbound {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, AxumWsMessage::Close(_));
                        if let Some(mapped) = axum_to_tungstenite(msg)
                            && upstream_tx.send(mapped).await.is_err()
                        {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = upstream_tx.send(TungWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            outbound = upstream_rx.next() => {
                match outbound {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, TungWsMessage::Close(_));
                        if let Some(mapped) = tungstenite_to_axum(msg)
                            && client_tx.send(mapped).await.is_err()
                        {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        let _ = client_tx.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
        }
    }
}

fn axum_to_tungstenite(msg: AxumWsMessage) -> Option<TungWsMessage> {
    match msg {
        AxumWsMessage::Text(text) => Some(TungWsMessage::Text(text.as_str().into())),
        AxumWsMessage::Binary(bytes) => Some(TungWsMessage::Binary(bytes)),
        AxumWsMessage::Ping(bytes) => Some(TungWsMessage::Ping(bytes)),
        AxumWsMessage::Pong(bytes) => Some(TungWsMessage::Pong(bytes)),
        AxumWsMessage::Close(frame) => Some(TungWsMessage::Close(frame.map(|f| TungCloseFrame {
            code: CloseCode::from(f.code),
            reason: f.reason.as_str().into(),
        }))),
    }
}

fn tungstenite_to_axum(msg: TungWsMessage) -> Option<AxumWsMessage> {
    match msg {
        TungWsMessage::Text(text) => Some(AxumWsMessage::Text(text.as_str().into())),
        TungWsMessage::Binary(bytes) => Some(AxumWsMessage::Binary(bytes)),
        TungWsMessage::Ping(bytes) => Some(AxumWsMessage::Ping(bytes)),
        TungWsMessage::Pong(bytes) => Some(AxumWsMessage::Pong(bytes)),
        TungWsMessage::Close(frame) => Some(AxumWsMessage::Close(frame.map(|f| AxumCloseFrame {
            code: f.code.into(),
            reason: f.reason.as_str().into(),
        }))),
        TungWsMessage::Frame(_) => None,
    }
}
