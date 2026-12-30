//! WebSocket handler for `com.atproto.sync.subscribeRepos` cursor replay and
//! live Firehose frame streaming.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use bytes::Bytes;
use http::{Uri, header};
use prusik_core::store::firehose::{
    FirehoseReplayOutcome, parse_firehose_cursor, stamp_frame_seq, subscribe_replay_frames,
};
use prusik_ports::{FirehoseFrame, FirehoseReplay};
use prusik_types::WireError;
use tokio::sync::broadcast;
use tokio::time::{Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::firehose::SqliteFirehoseHub;
use super::server::{AxumAppState, NativeKnot};
use crate::http_util::finalized_wire_error_response;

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
        Err(err) => return finalized_wire_error_response(&err, had_auth),
    };

    let Ok(ws) = ws else {
        return finalized_wire_error_response(
            &WireError::invalid_request(
                "com.atproto.sync.subscribeRepos requires a WebSocket upgrade",
            ),
            had_auth,
        );
    };

    let knot = state.knot;
    let shutdown = state.shutdown;

    // Subscribe BEFORE upgrading/replaying so no frame committed during replay
    // is lost across the replay-to-live boundary.
    let live_rx = knot.firehose_hub.subscribe();

    ws.on_upgrade(move |socket| handle_firehose_socket(socket, knot, cursor, live_rx, shutdown))
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: impl Into<Utf8Bytes>) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

async fn close_for_shutdown(socket: &mut WebSocket) {
    send_close(
        socket,
        WS_CLOSE_GOING_AWAY,
        Utf8Bytes::from_static("server shutting down"),
    )
    .await;
}

async fn send_replay_batch(
    socket: &mut WebSocket,
    shutdown: &CancellationToken,
    frames: Vec<FirehoseFrame>,
    stamp_seq: bool,
    last_sent_seq: &mut i64,
) -> bool {
    for frame in frames {
        if shutdown.is_cancelled() {
            close_for_shutdown(socket).await;
            return false;
        }

        let bytes = if stamp_seq {
            match stamp_frame_seq(&frame.bytes, frame.seq) {
                Ok(stamped) => stamped,
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        seq = frame.seq,
                        "failed to stamp replay frame"
                    );
                    return false;
                }
            }
        } else {
            frame.bytes
        };

        *last_sent_seq = frame.seq;
        if socket.send(Message::Binary(bytes)).await.is_err() {
            return false;
        }
    }

    true
}

async fn replay_history(
    socket: &mut WebSocket,
    firehose: &SqliteFirehoseHub,
    requested_cursor: i64,
    shutdown: &CancellationToken,
    last_sent_seq: &mut i64,
) -> bool {
    let outcome =
        match subscribe_replay_frames(firehose, Some(requested_cursor), WS_REPLAY_BATCH_SIZE).await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                tracing::warn!(error = %err, "firehose replay initialization failed");
                send_close(
                    socket,
                    WS_CLOSE_TRY_AGAIN_LATER,
                    Utf8Bytes::from_static("replay unavailable"),
                )
                .await;
                return false;
            }
        };

    match outcome {
        FirehoseReplayOutcome::FutureCursor(err_frame) => {
            let _ = socket.send(Message::Binary(err_frame)).await;
            send_close(
                socket,
                WS_CLOSE_POLICY_VIOLATION,
                Utf8Bytes::from_static("FutureCursor"),
            )
            .await;
            false
        }
        FirehoseReplayOutcome::LiveOnly => true,
        FirehoseReplayOutcome::Replay { info_frame, frames } => {
            if let Some(info) = info_frame
                && socket.send(Message::Binary(info)).await.is_err()
            {
                return false;
            }

            let mut batch_len = frames.len();
            if !send_replay_batch(socket, shutdown, frames, false, last_sent_seq).await {
                return false;
            }

            // Drain remaining retained history if more than one batch existed.
            while batch_len == WS_REPLAY_BATCH_SIZE as usize {
                if shutdown.is_cancelled() {
                    close_for_shutdown(socket).await;
                    return false;
                }

                let next_batch = match firehose
                    .replay_frames(*last_sent_seq, WS_REPLAY_BATCH_SIZE)
                    .await
                {
                    Ok(batch) => batch,
                    Err(err) => {
                        tracing::warn!(error = %err, "firehose replay batch failed");
                        send_close(
                            socket,
                            WS_CLOSE_TRY_AGAIN_LATER,
                            Utf8Bytes::from_static("replay error"),
                        )
                        .await;
                        return false;
                    }
                };
                batch_len = next_batch.len();

                if !send_replay_batch(socket, shutdown, next_batch, true, last_sent_seq).await {
                    return false;
                }
            }

            true
        }
    }
}

async fn stream_live(
    socket: &mut WebSocket,
    live_rx: &mut broadcast::Receiver<FirehoseFrame>,
    shutdown: &CancellationToken,
    last_sent_seq: &mut i64,
) {
    let mut ping_interval: Interval = tokio::time::interval(WS_KEEPALIVE_INTERVAL);
    ping_interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        tokio::select! {
            () = shutdown.cancelled() => {
                close_for_shutdown(socket).await;
                break;
            }
            recv = live_rx.recv() => {
                match recv {
                    Ok(frame) => {
                        if frame.seq <= *last_sent_seq {
                            continue;
                        }
                        let stamped = match stamp_frame_seq(&frame.bytes, frame.seq) {
                            Ok(bytes) => bytes,
                            Err(err) => {
                                tracing::error!(
                                    error = %err,
                                    seq = frame.seq,
                                    "failed to stamp live firehose frame"
                                );
                                continue;
                            }
                        };
                        *last_sent_seq = frame.seq;
                        if socket.send(Message::Binary(stamped)).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(
                            skipped,
                            "firehose subscriber lagged behind broadcast buffer"
                        );
                        send_close(
                            socket,
                            WS_CLOSE_TRY_AGAIN_LATER,
                            format!("lagged by {skipped} frames"),
                        )
                        .await;
                        break;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        send_close(
                            socket,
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

async fn handle_firehose_socket(
    mut socket: WebSocket,
    knot: Arc<NativeKnot>,
    cursor: Option<i64>,
    mut live_rx: broadcast::Receiver<FirehoseFrame>,
    shutdown: CancellationToken,
) {
    if shutdown.is_cancelled() {
        close_for_shutdown(&mut socket).await;
        return;
    }

    let mut last_sent_seq = cursor.unwrap_or(0);
    if let Some(requested_cursor) = cursor
        && !replay_history(
            &mut socket,
            &knot.firehose_hub,
            requested_cursor,
            &shutdown,
            &mut last_sent_seq,
        )
        .await
    {
        return;
    }

    stream_live(&mut socket, &mut live_rx, &shutdown, &mut last_sent_seq).await;
}

#[cfg(test)]
mod tests {
    use futures::{SinkExt, StreamExt};
    use http::StatusCode;
    use prusik_atrepo::{Ipld, decode_frame, identity_frame};
    use prusik_types::{RepoDid, Tid};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message as WsMsg;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

    use super::*;
    use crate::http::server::{serve, test_knot};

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

    #[tokio::test]
    async fn ws_subscribe_repos_replays_stamps_live_seq_deduplicates_and_handles_future_cursor() {
        let knot = test_knot();
        let (addr, shutdown) = spawn_test_server(Arc::clone(&knot)).await;

        let repo = RepoDid::new("did:plc:wsrepo1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let rev3 = Tid::from_parts(1_700_000_000_000_003, 1).unwrap();

        let f1 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:01Z").unwrap();
        let f2 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:02Z").unwrap();
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo, &rev1, Bytes::from(f1))
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo, &rev2, Bytes::from(f2))
                .await
                .unwrap(),
            2
        );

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
        //    then live seq=3.
        let (mut ws, resp) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        for expected_seq in [1i64, 2i64] {
            let Some(Ok(WsMsg::Binary(bytes))) = ws.next().await else {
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
        // emit live seq=3.
        let f2_dup = identity_frame(0, repo.as_str(), "2026-01-01T00:00:02Z").unwrap();
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo, &rev2, Bytes::from(f2_dup))
                .await
                .unwrap(),
            2
        );
        let f3 = identity_frame(0, repo.as_str(), "2026-01-01T00:00:03Z").unwrap();
        assert_eq!(
            knot.service
                .firehose
                .deliver_public_frame(&repo, &rev3, Bytes::from(f3))
                .await
                .unwrap(),
            3
        );

        let Some(Ok(WsMsg::Binary(live_bytes))) = ws.next().await else {
            panic!("expected live binary frame for seq 3");
        };
        let live_decoded = decode_frame(&live_bytes).unwrap();
        let Ipld::Map(live_body) = live_decoded.body else {
            panic!("expected map body");
        };
        assert_eq!(live_body.get("seq"), Some(&Ipld::Integer(3)));

        // Text "ping" -> "pong" and RFC 6455 Ping -> Pong.
        ws.send(WsMsg::Text("ping".into())).await.unwrap();
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Text(t))) if t.as_str() == "pong"));
        ws.send(WsMsg::Ping(Bytes::from_static(b"hi")))
            .await
            .unwrap();
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Pong(p))) if p.as_ref() == b"hi"));

        // 2. Connect with FutureCursor (cursor=999): emits op=-1 FutureCursor
        //    frame & closes 1008.
        let (mut ws_future, resp_future) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=999"
        ))
        .await
        .unwrap();
        assert_eq!(resp_future.status(), StatusCode::SWITCHING_PROTOCOLS);

        let Some(Ok(WsMsg::Binary(err_bytes))) = ws_future.next().await else {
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

        let Some(Ok(WsMsg::Close(Some(frame)))) = ws_future.next().await else {
            panic!("expected WebSocket close after FutureCursor");
        };
        assert_eq!(frame.code, CloseCode::Policy);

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

        let (mut ws, resp) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        // Trigger graceful shutdown while the WebSocket subscriber is idle.
        shutdown_tx.send(()).unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), ws.next())
            .await
            .expect("idle WebSocket did not receive Close frame on shutdown");
        assert!(
            matches!(frame, Some(Ok(WsMsg::Close(Some(ref cf)))) if cf.code == CloseCode::Away),
            "expected Close(1001 Going Away) on graceful shutdown, got {frame:?}"
        );
        drop(ws);

        // Server must complete graceful shutdown promptly without hanging.
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("axum::serve hung waiting for idle WebSocket on shutdown")
            .unwrap();
    }
}
