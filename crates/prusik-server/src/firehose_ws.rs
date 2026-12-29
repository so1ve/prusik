//! WebSocket handler for `com.atproto.sync.subscribeRepos` cursor replay and
//! live Firehose frame streaming.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use bytes::Bytes;
use http::{Uri, header};
use prusik_core::{FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq};
use prusik_ports::FirehoseHub;
use prusik_types::WireError;
use tokio::sync::{broadcast, watch};
use tokio::time::{Interval, MissedTickBehavior};

use crate::axum_server::{AxumAppState, NativeKnot, wire_error_axum};

const WS_REPLAY_BATCH_SIZE: u32 = 1000;
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
const WS_CLOSE_GOING_AWAY: u16 = 1001;
const WS_CLOSE_TRY_AGAIN_LATER: u16 = 1013;

fn extract_cursor_param(uri: &Uri) -> Option<String> {
    let raw = uri.query()?;
    url::form_urlencoded::parse(raw.as_bytes())
        .find(|(k, _)| k == "cursor")
        .map(|(_, v)| v.into_owned())
}

pub async fn handle_subscribe_repos(
    State(state): State<AxumAppState>,
    uri: Uri,
    headers: http::HeaderMap,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let had_auth = headers.contains_key(header::AUTHORIZATION);
    let raw_cursor = extract_cursor_param(&uri);
    let cursor = match parse_firehose_cursor(raw_cursor.as_deref()) {
        Ok(c) => c,
        Err(err) => return wire_error_axum(&err.into_wire(), had_auth),
    };

    let Ok(ws) = ws else {
        return wire_error_axum(
            &WireError::invalid_request(
                "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
            ),
            had_auth,
        );
    };

    let knot = state.knot;
    let shutdown_rx = state.shutdown_rx;

    // Subscribe BEFORE upgrading/replaying so no frame committed during replay
    // is lost across the replay-to-live boundary.
    let live_rx = knot.firehose.subscribe();
    ws.on_upgrade(move |socket| handle_firehose_socket(socket, knot, cursor, live_rx, shutdown_rx))
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: impl Into<Utf8Bytes>) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

fn is_shutting_down(shutdown_rx: &Option<watch::Receiver<bool>>) -> bool {
    shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow())
}

async fn wait_for_shutdown(shutdown_rx: &mut Option<watch::Receiver<bool>>) {
    let Some(rx) = shutdown_rx.as_mut() else {
        std::future::pending::<()>().await;
        return;
    };
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

async fn handle_firehose_socket(
    mut socket: WebSocket,
    knot: Arc<NativeKnot>,
    cursor: Option<i64>,
    mut live_rx: broadcast::Receiver<prusik_ports::FirehoseFrame>,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
) {
    let mut last_sent_seq: i64 = cursor.unwrap_or(0);

    if is_shutting_down(&shutdown_rx) {
        send_close(
            &mut socket,
            WS_CLOSE_GOING_AWAY,
            Utf8Bytes::from_static("server shutting down"),
        )
        .await;
        return;
    }

    if let Some(requested_cursor) = cursor {
        match knot
            .service
            .subscribe_replay_frames(Some(requested_cursor), WS_REPLAY_BATCH_SIZE)
            .await
        {
            Ok(FirehoseReplayOutcome::FutureCursor(err_frame)) => {
                let _ = socket.send(Message::Binary(err_frame)).await;
                send_close(
                    &mut socket,
                    WS_CLOSE_POLICY_VIOLATION,
                    Utf8Bytes::from_static("FutureCursor"),
                )
                .await;
                return;
            }
            Ok(FirehoseReplayOutcome::LiveOnly) => {}
            Ok(FirehoseReplayOutcome::Replay { info_frame, frames }) => {
                if let Some(info) = info_frame
                    && socket.send(Message::Binary(info)).await.is_err()
                {
                    return;
                }
                let mut batch_len = frames.len();
                for frame in frames {
                    if is_shutting_down(&shutdown_rx) {
                        send_close(
                            &mut socket,
                            WS_CLOSE_GOING_AWAY,
                            Utf8Bytes::from_static("server shutting down"),
                        )
                        .await;
                        return;
                    }
                    last_sent_seq = frame.seq;
                    if socket.send(Message::Binary(frame.bytes)).await.is_err() {
                        return;
                    }
                }
                // Drain remaining retained history if more than one batch
                // existed.
                while batch_len == WS_REPLAY_BATCH_SIZE as usize {
                    if is_shutting_down(&shutdown_rx) {
                        send_close(
                            &mut socket,
                            WS_CLOSE_GOING_AWAY,
                            Utf8Bytes::from_static("server shutting down"),
                        )
                        .await;
                        return;
                    }
                    let next_batch = match knot
                        .firehose
                        .replay_frames(last_sent_seq, WS_REPLAY_BATCH_SIZE)
                        .await
                    {
                        Ok(batch) => batch,
                        Err(err) => {
                            tracing::warn!(error = %err, "firehose replay batch failed");
                            send_close(
                                &mut socket,
                                WS_CLOSE_TRY_AGAIN_LATER,
                                Utf8Bytes::from_static("replay error"),
                            )
                            .await;
                            return;
                        }
                    };
                    batch_len = next_batch.len();
                    for frame in next_batch {
                        if is_shutting_down(&shutdown_rx) {
                            send_close(
                                &mut socket,
                                WS_CLOSE_GOING_AWAY,
                                Utf8Bytes::from_static("server shutting down"),
                            )
                            .await;
                            return;
                        }
                        let stamped = match stamp_frame_seq(&frame.bytes, frame.seq) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                tracing::error!(error = %err, seq = frame.seq, "failed to stamp replay frame");
                                return;
                            }
                        };
                        last_sent_seq = frame.seq;
                        if socket.send(Message::Binary(stamped)).await.is_err() {
                            return;
                        }
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "firehose replay initialization failed");
                send_close(
                    &mut socket,
                    WS_CLOSE_TRY_AGAIN_LATER,
                    Utf8Bytes::from_static("replay unavailable"),
                )
                .await;
                return;
            }
        }
    }

    let mut ping_interval: Interval = tokio::time::interval(WS_KEEPALIVE_INTERVAL);
    ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                send_close(
                    &mut socket,
                    WS_CLOSE_GOING_AWAY,
                    Utf8Bytes::from_static("server shutting down"),
                )
                .await;
                break;
            }
            recv = live_rx.recv() => {
                match recv {
                    Ok(frame) => {
                        if frame.seq <= last_sent_seq {
                            continue;
                        }
                        let stamped = match stamp_frame_seq(&frame.bytes, frame.seq) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                tracing::error!(error = %err, seq = frame.seq, "failed to stamp live firehose frame");
                                continue;
                            }
                        };
                        last_sent_seq = frame.seq;
                        if socket.send(Message::Binary(stamped)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(skipped, "firehose subscriber lagged behind broadcast buffer");
                        send_close(
                            &mut socket,
                            WS_CLOSE_TRY_AGAIN_LATER,
                            format!("lagged by {skipped} frames"),
                        )
                        .await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        send_close(
                            &mut socket,
                            WS_CLOSE_GOING_AWAY,
                            Utf8Bytes::from_static("firehose closed"),
                        )
                        .await;
                        break;
                    }
                }
            }
            inbound = socket.recv() => {
                match inbound {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        if text.as_str() == "ping"
                            && socket
                                .send(Message::Text(Utf8Bytes::from_static("pong")))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(Message::Pong(_) | Message::Binary(_))) => {}
                }
            }
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use prusik_atproto::K256Signer;
    use prusik_atrepo::{Ipld, decode_frame, identity_frame};
    use prusik_core::KnotConfig;
    use prusik_types::{RepoDid, Tid};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use url::Url;

    use super::*;
    use crate::axum_server::serve;

    fn test_knot() -> Arc<NativeKnot> {
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
        Arc::new(NativeKnot::in_memory(config, signer).unwrap())
    }

    async fn spawn_test_server(
        knot: Arc<NativeKnot>,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = serve(listener, knot, async move {
                let _ = rx.await;
            })
            .await;
        });

        (addr, tx)
    }

    /// Minimal RFC 6455 test client for verifying Axum WebSocket upgrades,
    /// binary frames, text ping/pong, and close status codes without adding
    /// external WS client dependencies.
    struct TestWsClient {
        stream: TcpStream,
        buf: Vec<u8>,
    }

    enum WsFrame {
        Text(String),
        Binary(Vec<u8>),
        Close(Option<u16>),
        Ping,
        Pong(Vec<u8>),
    }

    impl TestWsClient {
        async fn connect(addr: std::net::SocketAddr, path_and_query: &str) -> (String, Self) {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let req = format!(
                "GET {path_and_query} HTTP/1.1\r\n\
                 Host: {addr}\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            );
            stream.write_all(req.as_bytes()).await.unwrap();

            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                let n = stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading WS upgrade headers");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let header_str = String::from_utf8(buf[..header_end].to_vec()).unwrap();
            let leftover = buf[header_end..].to_vec();

            (
                header_str,
                Self {
                    stream,
                    buf: leftover,
                },
            )
        }

        async fn read_exact_buffered(&mut self, len: usize) -> Vec<u8> {
            let mut tmp = [0u8; 4096];
            while self.buf.len() < len {
                let n = self.stream.read(&mut tmp).await.unwrap();
                assert!(n > 0, "unexpected EOF reading WS frame");
                self.buf.extend_from_slice(&tmp[..n]);
            }
            let out = self.buf[..len].to_vec();
            self.buf.drain(..len);

            out
        }

        async fn next_frame(&mut self) -> WsFrame {
            let head = self.read_exact_buffered(2).await;
            let opcode = head[0] & 0x0f;
            let masked = (head[1] & 0x80) != 0;
            let mut payload_len = u64::from(head[1] & 0x7f);
            if payload_len == 126 {
                let ext = self.read_exact_buffered(2).await;
                payload_len = u64::from(u16::from_be_bytes([ext[0], ext[1]]));
            } else if payload_len == 127 {
                let ext = self.read_exact_buffered(8).await;
                payload_len = u64::from_be_bytes(ext.try_into().unwrap());
            }
            let mask = if masked {
                Some(self.read_exact_buffered(4).await)
            } else {
                None
            };
            let mut payload = self.read_exact_buffered(payload_len as usize).await;
            if let Some(mask) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= mask[i % 4];
                }
            }
            match opcode {
                0x1 => WsFrame::Text(String::from_utf8(payload).unwrap()),
                0x2 => WsFrame::Binary(payload),
                0x8 => {
                    let code = if payload.len() >= 2 {
                        Some(u16::from_be_bytes([payload[0], payload[1]]))
                    } else {
                        None
                    };
                    WsFrame::Close(code)
                }
                0x9 => WsFrame::Ping,
                0xA => WsFrame::Pong(payload),
                other => panic!("unexpected WS opcode {other}"),
            }
        }

        async fn send_masked(&mut self, opcode: u8, payload: &[u8]) {
            let mask = [0x12u8, 0x34, 0x56, 0x78];
            let mut frame = Vec::with_capacity(6 + payload.len());
            frame.push(0x80 | opcode);
            assert!(payload.len() < 126);
            frame.push(0x80 | (payload.len() as u8));
            frame.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                frame.push(b ^ mask[i % 4]);
            }
            self.stream.write_all(&frame).await.unwrap();
        }
    }

    #[tokio::test]
    async fn ws_subscribe_repos_replays_stamps_live_seq_deduplicates_and_handles_future_cursor() {
        let knot = test_knot();
        let (addr, shutdown) = spawn_test_server(Arc::clone(&knot)).await;

        let repo = RepoDid::new("did:plc:wsrepo1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let rev3 = Tid::from_parts(1_700_000_000_000_003, 1).unwrap();

        // Deliver two unstamped frames (seq=0 in raw CBOR, matching outbox
        // behavior)
        let f1 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:01Z").unwrap();
        let f2 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:02Z").unwrap();
        assert_eq!(
            knot.firehose
                .deliver_public_frame(&repo, &rev1, Bytes::from(f1))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            knot.firehose
                .deliver_public_frame(&repo, &rev2, Bytes::from(f2))
                .await
                .unwrap(),
            2
        );

        // Verify live HTTP endpoints over real TCP listener
        let http = reqwest::Client::new();
        let health = http
            .get(format!("http://{addr}/xrpc/_health"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let desc: serde_json::Value = http
            .get(format!("http://{addr}/xrpc/org.tangled.knot.describeKnot"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(desc["did"], "did:web:knot.example.test");

        // 1. Connect with cursor=0: receives stamped replay seq=1 and seq=2,
        //    then live seq=3
        let (headers, mut ws) =
            TestWsClient::connect(addr, "/xrpc/com.atproto.sync.subscribeRepos?cursor=0").await;
        assert!(headers.starts_with("HTTP/1.1 101"), "headers: {headers}");
        assert!(headers.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

        for expected_seq in [1i64, 2i64] {
            let WsFrame::Binary(bytes) = ws.next_frame().await else {
                panic!("expected binary replay frame for seq {expected_seq}");
            };
            let decoded = decode_frame(&bytes).unwrap();
            assert_eq!(decoded.op, 1);
            assert_eq!(decoded.event_type.as_deref(), Some("#identity"));
            let Ipld::Map(body) = decoded.body else {
                panic!("expected map body");
            };
            assert_eq!(body.get("seq"), Some(&Ipld::Integer(expected_seq.into())));
        }

        // Duplicate delivery of rev2 must NOT emit a duplicate frame; rev3 must
        // emit live seq=3
        let f2_dup = identity_frame(0, repo.as_str(), "2026-01-01T00:00:02Z").unwrap();
        assert_eq!(
            knot.firehose
                .deliver_public_frame(&repo, &rev2, Bytes::from(f2_dup))
                .await
                .unwrap(),
            2
        );
        let f3 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:03Z").unwrap();
        assert_eq!(
            knot.firehose
                .deliver_public_frame(&repo, &rev3, Bytes::from(f3))
                .await
                .unwrap(),
            3
        );

        let WsFrame::Binary(live_bytes) = ws.next_frame().await else {
            panic!("expected live binary frame for seq 3");
        };
        let live_decoded = decode_frame(&live_bytes).unwrap();
        let Ipld::Map(live_body) = live_decoded.body else {
            panic!("expected map body");
        };
        assert_eq!(live_body.get("seq"), Some(&Ipld::Integer(3)));

        // Text "ping" -> "pong" and RFC 6455 Ping -> Pong
        ws.send_masked(0x1, b"ping").await;
        assert!(matches!(ws.next_frame().await, WsFrame::Text(t) if t == "pong"));
        ws.send_masked(0x9, b"hi").await;
        assert!(matches!(ws.next_frame().await, WsFrame::Pong(p) if p == b"hi"));

        // 2. Connect with FutureCursor (cursor=999): emits op=-1 FutureCursor
        //    frame & closes 1008
        let (headers_future, mut ws_future) =
            TestWsClient::connect(addr, "/xrpc/com.atproto.sync.subscribeRepos?cursor=999").await;
        assert!(headers_future.starts_with("HTTP/1.1 101"));

        let WsFrame::Binary(err_bytes) = ws_future.next_frame().await else {
            panic!("expected binary FutureCursor error frame");
        };
        let err_decoded = decode_frame(&err_bytes).unwrap();
        assert_eq!(err_decoded.op, -1);
        let Ipld::Map(err_body) = err_decoded.body else {
            panic!("expected map body");
        };
        assert_eq!(
            err_body.get("error"),
            Some(&Ipld::String("FutureCursor".into()))
        );

        let WsFrame::Close(code) = ws_future.next_frame().await else {
            panic!("expected WebSocket close after FutureCursor");
        };
        assert_eq!(code, Some(WS_CLOSE_POLICY_VIOLATION));

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn ws_subscribe_repos_sends_clean_close_and_exits_on_graceful_shutdown() {
        let knot = test_knot();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            serve(listener, knot, async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
        });

        let (headers, mut ws) =
            TestWsClient::connect(addr, "/xrpc/com.atproto.sync.subscribeRepos").await;
        assert!(headers.starts_with("HTTP/1.1 101"), "headers: {headers}");

        // Trigger graceful shutdown while the WebSocket subscriber is idle.
        shutdown_tx.send(()).unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), ws.next_frame())
            .await
            .expect("idle WebSocket did not receive Close frame on shutdown");
        assert!(
            matches!(frame, WsFrame::Close(Some(WS_CLOSE_GOING_AWAY))),
            "expected Close(1001 Going Away) on graceful shutdown"
        );
        drop(ws);

        // Server must complete graceful shutdown promptly without hanging.
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("axum::serve hung waiting for idle WebSocket on shutdown")
            .unwrap();
    }
}
