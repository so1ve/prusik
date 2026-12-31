//! Optional HTTP/1.1, HTTP/2, and WebSocket reverse proxy for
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
use futures::{Sink, SinkExt, StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame as TungCloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as TungError, Message as TungWsMessage};
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;
use url::Url;

use crate::http_util::{join_url_path_and_query, validate_http_base_url};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(15);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

const PROXY_AUTHENTICATE: HeaderName = HeaderName::from_static("proxy-authenticate");
const PROXY_AUTHORIZATION: HeaderName = HeaderName::from_static("proxy-authorization");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

#[derive(Clone)]
struct ProxyState {
    upstream: Url,
    client: reqwest::Client,
    connect_timeout: Duration,
    shutdown: CancellationToken,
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

fn copy_non_hop_by_hop_headers(src: &HeaderMap, dst: &mut HeaderMap) {
    let conn_tokens = connection_listed_headers(src);
    for (name, value) in src {
        if !is_hop_by_hop(name, &conn_tokens) {
            dst.append(name.clone(), value.clone());
        }
    }
}

fn proxy_router(
    upstream: Url,
    connect_timeout: Duration,
    shutdown: CancellationToken,
) -> Result<Router, String> {
    validate_http_base_url(&upstream, "HTTP proxy upstream")?;

    let client = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::none())
        // Never transparently decompress upstream responses in a reverse proxy.
        .no_gzip()
        .build()
        .map_err(|err| format!("failed to build reverse proxy HTTP client: {err}"))?;

    let state = Arc::new(ProxyState {
        upstream,
        client,
        connect_timeout,
        shutdown,
    });

    Ok(Router::new()
        .fallback(handle_proxy_request)
        .with_state(state)
        .layer(TraceLayer::new_for_http()))
}

/// Serves the optional HTTP+WebSocket reverse proxy on `listener` until
/// `shutdown` is cancelled.
pub async fn serve_http_proxy(
    listener: TcpListener,
    upstream: Url,
    shutdown: CancellationToken,
) -> Result<(), String> {
    serve_http_proxy_with_timeout(listener, upstream, UPSTREAM_CONNECT_TIMEOUT, shutdown).await
}

async fn serve_http_proxy_with_timeout(
    listener: TcpListener,
    upstream: Url,
    connect_timeout: Duration,
    shutdown: CancellationToken,
) -> Result<(), String> {
    let app = proxy_router(upstream, connect_timeout, shutdown.clone())?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown.cancelled_owned())
    .await
    .map_err(|err| format!("HTTP reverse proxy exited with error: {err}"))
}

fn build_upstream_url(base: &Url, path_and_query: &str, websocket: bool) -> Result<Url, String> {
    let mut url = join_url_path_and_query(base, path_and_query);
    if websocket {
        let ws_scheme = match url.scheme() {
            "https" => "wss",
            "http" => "ws",
            other => return Err(format!("unsupported upstream scheme {other:?}")),
        };
        url.set_scheme(ws_scheme)
            .map_err(|()| format!("failed to set WebSocket scheme {ws_scheme}"))?;
    }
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

fn proxy_error_response(status: StatusCode, message: &str) -> Response {
    (status, message.to_owned()).into_response()
}

async fn handle_proxy_request(
    State(state): State<Arc<ProxyState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
    req: Request,
) -> Response {
    if let Ok(ws_upgrade) = ws {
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
    let mut resp_builder = Response::builder().status(status);
    if let Some(headers_mut) = resp_builder.headers_mut() {
        copy_non_hop_by_hop_headers(upstream_resp.headers(), headers_mut);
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

    let connect_res = tokio::select! {
        biased;
        () = state.shutdown.cancelled() => {
            return proxy_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "gateway shutting down",
            );
        }
        res = tokio::time::timeout(
            state.connect_timeout,
            tokio_tungstenite::connect_async(ws_req),
        ) => res,
    };

    let (upstream_ws, upstream_resp) = match connect_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(TungError::Http(resp))) => {
            // Propagate pre-upgrade HTTP rejections (e.g. 400 InvalidRequest on
            // bad `?cursor=` in `subscribeRepos`) verbatim without upgrading.
            let status = resp.status();
            let mut builder = Response::builder().status(status);
            if let Some(headers_mut) = builder.headers_mut() {
                copy_non_hop_by_hop_headers(resp.headers(), headers_mut);
            }
            let body = resp.into_body().unwrap_or_default();
            return builder
                .body(Body::from(body))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "WebSocket reverse proxy upstream connect failed");
            return proxy_error_response(
                StatusCode::BAD_GATEWAY,
                "upstream WebSocket connect failed",
            );
        }
        Err(_) => {
            tracing::warn!("WebSocket reverse proxy upstream connect timed out");
            return proxy_error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "upstream WebSocket connect timed out",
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

    let shutdown = state.shutdown.clone();
    ws_upgrade.on_upgrade(move |client_ws| bridge_websockets(client_ws, upstream_ws, shutdown))
}

async fn send_ws_bounded<S, Item, E>(
    sink: &mut S,
    item: Item,
    shutdown: &CancellationToken,
) -> Result<(), ()>
where
    S: Sink<Item, Error = E> + Unpin,
{
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Err(()),
        res = tokio::time::timeout(WS_SEND_TIMEOUT, sink.send(item)) => match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) | Err(_) => Err(()),
        },
    }
}

async fn send_close_bounded<S, Item, E>(sink: &mut S, item: Item)
where
    S: Sink<Item, Error = E> + Unpin,
{
    let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, sink.send(item)).await;
}

async fn bridge_websockets(
    client_ws: WebSocket,
    upstream_ws: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    shutdown: CancellationToken,
) {
    let (mut client_tx, mut client_rx) = client_ws.split();
    let (mut upstream_tx, mut upstream_rx) = upstream_ws.split();

    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                tokio::join!(
                    send_close_bounded(
                        &mut client_tx,
                        AxumWsMessage::Close(Some(AxumCloseFrame {
                            code: 1001,
                            reason: axum::extract::ws::Utf8Bytes::from_static("gateway shutting down"),
                        })),
                    ),
                    send_close_bounded(
                        &mut upstream_tx,
                        TungWsMessage::Close(Some(TungCloseFrame {
                            code: CloseCode::Away,
                            reason: "gateway shutting down".into(),
                        })),
                    ),
                );
                break;
            }
            inbound = client_rx.next() => {
                match inbound {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, AxumWsMessage::Close(_));
                        if let Some(mapped) = axum_to_tungstenite(msg)
                            && send_ws_bounded(&mut upstream_tx, mapped, &shutdown)
                                .await
                                .is_err()
                        {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        send_close_bounded(&mut upstream_tx, TungWsMessage::Close(None)).await;
                        break;
                    }
                }
            }
            outbound = upstream_rx.next() => {
                match outbound {
                    Some(Ok(msg)) => {
                        let is_close = matches!(msg, TungWsMessage::Close(_));
                        if let Some(mapped) = tungstenite_to_axum(msg)
                            && send_ws_bounded(&mut client_tx, mapped, &shutdown)
                                .await
                                .is_err()
                        {
                            break;
                        }
                        if is_close {
                            break;
                        }
                    }
                    Some(Err(_)) | None => {
                        send_close_bounded(&mut client_tx, AxumWsMessage::Close(None)).await;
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
        // Both sides auto-reply to RFC 6455 Ping frames via tungstenite;
        // forwarding Ping/Pong would cause duplicate Pong replies.
        AxumWsMessage::Ping(_) | AxumWsMessage::Pong(_) => None,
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
        TungWsMessage::Ping(_) | TungWsMessage::Pong(_) | TungWsMessage::Frame(_) => None,
        TungWsMessage::Close(frame) => Some(AxumWsMessage::Close(frame.map(|f| AxumCloseFrame {
            code: f.code.into(),
            reason: f.reason.as_str().into(),
        }))),
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::Version;
    use prusik_atrepo::{Ipld, decode_frame, identity_frame};
    use prusik_types::{RepoDid, Tid};
    use serde_json::Value;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::http::server::{serve, test_knot};

    fn hpack_literal(out: &mut Vec<u8>, name: &str, value: &str) {
        assert!(name.len() < 127 && value.len() < 127);
        out.push(0x00);
        out.push(name.len() as u8);
        out.extend_from_slice(name.as_bytes());
        out.push(value.len() as u8);
        out.extend_from_slice(value.as_bytes());
    }

    fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut frame = Vec::with_capacity(9 + payload.len());
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.push(frame_type);
        frame.push(flags);
        frame.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    async fn read_h2_frame(stream: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
        let mut hdr = [0u8; 9];
        stream.read_exact(&mut hdr).await.unwrap();
        let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
        let frame_type = hdr[3];
        let flags = hdr[4];
        let stream_id = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.unwrap();
        (frame_type, flags, stream_id, payload)
    }

    #[tokio::test]
    async fn http_and_websocket_reverse_proxy_forwards_knot_and_firehose() {
        let knot = test_knot();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_shutdown = CancellationToken::new();
        let upstream_task = tokio::spawn(serve(
            upstream_listener,
            Arc::clone(&knot),
            upstream_shutdown.clone().cancelled_owned(),
        ));

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_shutdown = CancellationToken::new();
        let upstream_url = Url::parse(&format!("http://{upstream_addr}")).unwrap();
        let proxy_task = tokio::spawn(serve_http_proxy(
            proxy_listener,
            upstream_url,
            proxy_shutdown.clone(),
        ));

        // Seed a Firehose frame on the upstream knot so cursor=0 replays it
        // through the WebSocket proxy.
        let repo_did = RepoDid::new("did:plc:proxywsrepo1234567890").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let f1 = identity_frame(0, repo_did.as_str(), "2026-01-01T00:00:01Z").unwrap();
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo_did, &rev1, Bytes::from(f1))
                .await
                .unwrap(),
            1
        );

        // 1. HTTP/1.1 and cleartext HTTP/2 (h2c) proxying.
        let http1 = reqwest::Client::builder().http1_only().build().unwrap();
        let h2c = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        for (client, expected_ver) in [(&http1, Version::HTTP_11), (&h2c, Version::HTTP_2)] {
            let resp = client
                .get(format!(
                    "http://{proxy_addr}/xrpc/org.tangled.knot.describeKnot"
                ))
                .header(header::HOST, "knot.so1ve.dev")
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(resp.version(), expected_ver);
            let desc: Value = resp.json().await.unwrap();
            assert_eq!(desc["did"], "did:web:knot.example.test");
        }

        // 2. Pre-upgrade HTTP error on `subscribeRepos?cursor=-5` propagates
        //    verbatim without upgrading.
        let bad_cursor = http1
            .get(format!(
                "http://{proxy_addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=-5"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);
        let err_json: Value = bad_cursor.json().await.unwrap();
        assert_eq!(err_json["error"], "InvalidRequest");

        // 3. WebSocket upgrade through reverse proxy replays seq=1, forwards
        //    live seq=2, and passes text `ping` -> `pong`.
        let ws_url = format!("ws://{proxy_addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0");
        let (mut ws, resp) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        let Some(Ok(TungWsMessage::Binary(replay_bytes))) = ws.next().await else {
            panic!("expected binary replay frame through WebSocket reverse proxy");
        };
        let decoded1 = decode_frame(&replay_bytes).unwrap();
        let Ipld::Map(map1) = decoded1.body else {
            panic!("expected CBOR map");
        };
        assert_eq!(map1.get("seq"), Some(&Ipld::Integer(1)));

        let f2 = identity_frame(0, repo_did.as_str(), "2026-01-01T00:00:02Z").unwrap();
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo_did, &rev2, Bytes::from(f2))
                .await
                .unwrap(),
            2
        );
        let Some(Ok(TungWsMessage::Binary(live_bytes))) = ws.next().await else {
            panic!("expected live binary frame through WebSocket reverse proxy");
        };
        let decoded2 = decode_frame(&live_bytes).unwrap();
        let Ipld::Map(map2) = decoded2.body else {
            panic!("expected CBOR map");
        };
        assert_eq!(map2.get("seq"), Some(&Ipld::Integer(2)));

        ws.send(TungWsMessage::Text("ping".into())).await.unwrap();
        let Some(Ok(TungWsMessage::Text(pong))) = ws.next().await else {
            panic!("expected text pong through WebSocket reverse proxy");
        };
        assert_eq!(pong.as_str(), "pong");

        // 4. RFC 8441 HTTP/2 Extended CONNECT WebSocket upgrade is accepted
        //    directly via Axum's `WebSocketUpgrade` extractor and receives
        //    HTTP/2 200 + binary replay frame over stream 1.
        let mut h2_stream = TcpStream::connect(proxy_addr).await.unwrap();
        h2_stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        h2_stream
            .write_all(&h2_frame(0x04, 0x00, 0, &[]))
            .await
            .unwrap();
        // Read server SETTINGS and acknowledge.
        let (ft, flags, ..) = read_h2_frame(&mut h2_stream).await;
        assert_eq!(ft, 0x04);
        assert_eq!(flags & 0x01, 0);
        h2_stream
            .write_all(&h2_frame(0x04, 0x01, 0, &[]))
            .await
            .unwrap();

        let mut hpack = Vec::new();
        hpack_literal(&mut hpack, ":method", "CONNECT");
        hpack_literal(&mut hpack, ":protocol", "websocket");
        hpack_literal(&mut hpack, ":scheme", "http");
        hpack_literal(&mut hpack, ":authority", &proxy_addr.to_string());
        hpack_literal(
            &mut hpack,
            ":path",
            "/xrpc/com.atproto.sync.subscribeRepos?cursor=0",
        );
        hpack_literal(&mut hpack, "sec-websocket-version", "13");
        h2_stream
            .write_all(&h2_frame(0x01, 0x04, 1, &hpack))
            .await
            .unwrap();

        // Wait for HEADERS on stream 1 (status 200) followed by a DATA frame
        // carrying the WebSocket binary replay frame.
        let mut got_headers_200 = false;
        let mut got_ws_data = false;
        for _ in 0..10 {
            let (frame_type, _, stream_id, payload) =
                tokio::time::timeout(Duration::from_secs(2), read_h2_frame(&mut h2_stream))
                    .await
                    .expect("timed out reading HTTP/2 Extended CONNECT response");
            if stream_id == 1 && frame_type == 0x01 {
                // Static table index 8 (`:status: 200`) encodes as 0x88.
                assert!(
                    payload.contains(&0x88),
                    "expected HTTP/2 :status 200 in HEADERS payload, got {payload:x?}"
                );
                got_headers_200 = true;
            } else if stream_id == 1 && frame_type == 0x00 && !payload.is_empty() {
                // RFC 6455 binary frame header starts with FIN|opcode=0x82.
                assert_eq!(payload[0], 0x82);
                got_ws_data = true;
                break;
            }
        }
        assert!(got_headers_200 && got_ws_data);
        drop(h2_stream);

        // 5. Graceful shutdown closes active WebSocket cleanly and stops proxy.
        proxy_shutdown.cancel();
        let close = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("WebSocket did not receive close frame on proxy shutdown");
        assert!(matches!(close, Some(Ok(TungWsMessage::Close(_))) | None));
        drop(ws);

        tokio::time::timeout(Duration::from_secs(2), proxy_task)
            .await
            .expect("HTTP reverse proxy did not exit cleanly on shutdown")
            .unwrap()
            .unwrap();

        upstream_shutdown.cancel();
        upstream_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn ws_proxy_connect_timeout_and_shutdown_abort_do_not_hang() {
        // Hanging upstream TCP listener that accepts sockets and never sends
        // an HTTP upgrade response.
        let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_addr = blackhole.local_addr().unwrap();
        let blackhole_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = blackhole.accept().await {
                held.push(stream);
            }
        });

        // 1. Short connect timeout returns 504 Gateway Timeout promptly.
        let timeout_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let timeout_addr = timeout_listener.local_addr().unwrap();
        let timeout_shutdown = CancellationToken::new();
        let timeout_proxy = tokio::spawn(serve_http_proxy_with_timeout(
            timeout_listener,
            Url::parse(&format!("http://{blackhole_addr}")).unwrap(),
            Duration::from_millis(100),
            timeout_shutdown.clone(),
        ));

        let err = tokio::time::timeout(
            Duration::from_secs(2),
            tokio_tungstenite::connect_async(format!(
                "ws://{timeout_addr}/xrpc/com.atproto.sync.subscribeRepos"
            )),
        )
        .await
        .expect("WS proxy connect timeout did not trigger")
        .unwrap_err();
        match err {
            TungError::Http(resp) => assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT),
            other => panic!("expected 504 Gateway Timeout, got {other:?}"),
        }

        timeout_shutdown.cancel();
        timeout_proxy.await.unwrap().unwrap();

        // 2. Shutdown cancellation aborts an in-flight upstream WS connect even
        //    when the connect timeout is long (10s).
        let abort_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let abort_addr = abort_listener.local_addr().unwrap();
        let abort_shutdown = CancellationToken::new();
        let abort_proxy = tokio::spawn(serve_http_proxy(
            abort_listener,
            Url::parse(&format!("http://{blackhole_addr}")).unwrap(),
            abort_shutdown.clone(),
        ));

        let client_task = tokio::spawn(async move {
            tokio_tungstenite::connect_async(format!(
                "ws://{abort_addr}/xrpc/com.atproto.sync.subscribeRepos"
            ))
            .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        abort_shutdown.cancel();

        let client_err = tokio::time::timeout(Duration::from_secs(2), client_task)
            .await
            .expect("client hung waiting on WS connect during proxy shutdown")
            .unwrap()
            .unwrap_err();
        match client_err {
            TungError::Http(resp) => assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE),
            TungError::Io(_) | TungError::ConnectionClosed | TungError::AlreadyClosed => {}
            other => panic!("unexpected error on shutdown abort: {other:?}"),
        }
        tokio::time::timeout(Duration::from_secs(2), abort_proxy)
            .await
            .expect("proxy hung on shutdown during in-flight WS connect")
            .unwrap()
            .unwrap();

        blackhole_task.abort();
    }
}
