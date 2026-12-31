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
    FirehoseReplayOutcome, parse_firehose_cursor, subscribe_replay_frames,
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
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(15);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
const WS_CLOSE_GOING_AWAY: u16 = 1001;
const WS_CLOSE_TRY_AGAIN_LATER: u16 = 1013;

enum SendOutcome {
    Sent,
    Shutdown,
    Closed,
}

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

    let Ok(ws_permit) = Arc::clone(&state.ws_connections).try_acquire_owned() else {
        return finalized_wire_error_response(
            &WireError::overloaded("server at maximum concurrent WebSocket capacity")
                .with_retry_after(1),
            had_auth,
        );
    };

    let knot = state.knot;
    let shutdown = state.shutdown;

    // Subscribe BEFORE upgrading/replaying so no frame committed during replay
    // is lost across the replay-to-live boundary.
    let live_rx = knot.firehose_hub.subscribe();

    ws.on_upgrade(move |socket| async move {
        let _ws_permit = ws_permit;
        handle_firehose_socket(socket, knot, cursor, live_rx, shutdown).await;
    })
}

async fn send_ws(
    socket: &mut WebSocket,
    msg: Message,
    shutdown: &CancellationToken,
) -> SendOutcome {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => SendOutcome::Shutdown,
        res = tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)) => match res {
            Ok(Ok(())) => SendOutcome::Sent,
            Ok(Err(_)) | Err(_) => SendOutcome::Closed,
        },
    }
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: impl Into<Utf8Bytes>) {
    let _ = tokio::time::timeout(
        WS_CLOSE_TIMEOUT,
        socket.send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))),
    )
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
    last_sent_seq: &mut i64,
) -> bool {
    for frame in frames {
        if shutdown.is_cancelled() {
            close_for_shutdown(socket).await;
            return false;
        }

        // `prusik-sqlite` already stamps `seq` into `firehose_frames.bytes`
        // at delivery time, so replay frames are sent verbatim without CBOR
        // re-encoding.
        *last_sent_seq = frame.seq;
        if !matches!(
            send_ws(socket, Message::Binary(frame.bytes), shutdown).await,
            SendOutcome::Sent
        ) {
            return false;
        }
    }

    true
}

async fn drain_replay_batches(
    socket: &mut WebSocket,
    firehose: &SqliteFirehoseHub,
    shutdown: &CancellationToken,
    last_sent_seq: &mut i64,
    check_eviction_gap: bool,
) -> bool {
    loop {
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

        let batch_len = next_batch.len();
        if batch_len == 0 {
            return true;
        }

        if check_eviction_gap && next_batch[0].seq > last_sent_seq.saturating_add(1) {
            send_close(
                socket,
                WS_CLOSE_TRY_AGAIN_LATER,
                Utf8Bytes::from_static("lagged past retention"),
            )
            .await;
            return false;
        }

        if !send_replay_batch(socket, shutdown, next_batch, last_sent_seq).await {
            return false;
        }

        if batch_len < WS_REPLAY_BATCH_SIZE as usize {
            return true;
        }
    }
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
            if matches!(
                send_ws(socket, Message::Binary(err_frame), shutdown).await,
                SendOutcome::Sent
            ) {
                send_close(
                    socket,
                    WS_CLOSE_POLICY_VIOLATION,
                    Utf8Bytes::from_static("FutureCursor"),
                )
                .await;
            }
            false
        }
        FirehoseReplayOutcome::LiveOnly => true,
        FirehoseReplayOutcome::Replay { info_frame, frames } => {
            if let Some(info) = info_frame
                && !matches!(
                    send_ws(socket, Message::Binary(info), shutdown).await,
                    SendOutcome::Sent
                )
            {
                return false;
            }

            let batch_len = frames.len();
            if !send_replay_batch(socket, shutdown, frames, last_sent_seq).await {
                return false;
            }

            if batch_len == WS_REPLAY_BATCH_SIZE as usize {
                return drain_replay_batches(socket, firehose, shutdown, last_sent_seq, false)
                    .await;
            }

            true
        }
    }
}

async fn catch_up_after_lag(
    socket: &mut WebSocket,
    firehose: &SqliteFirehoseHub,
    shutdown: &CancellationToken,
    last_sent_seq: &mut i64,
    skipped: u64,
) -> bool {
    let oldest = match firehose.oldest_seq().await {
        Ok(oldest) => oldest,
        Err(err) => {
            tracing::warn!(error = %err, "firehose lag catch-up failed to query oldest_seq");
            send_close(
                socket,
                WS_CLOSE_TRY_AGAIN_LATER,
                Utf8Bytes::from_static("replay unavailable"),
            )
            .await;
            return false;
        }
    };
    let latest = match firehose.latest_seq().await {
        Ok(latest) => latest,
        Err(err) => {
            tracing::warn!(error = %err, "firehose lag catch-up failed to query latest_seq");
            send_close(
                socket,
                WS_CLOSE_TRY_AGAIN_LATER,
                Utf8Bytes::from_static("replay unavailable"),
            )
            .await;
            return false;
        }
    };

    let evicted_gap = match oldest {
        Some(oldest_seq) => oldest_seq > last_sent_seq.saturating_add(1),
        None => latest > *last_sent_seq,
    };
    if evicted_gap {
        tracing::debug!(
            skipped,
            last_sent_seq = *last_sent_seq,
            ?oldest,
            latest,
            "firehose subscriber lagged past retention window"
        );
        send_close(
            socket,
            WS_CLOSE_TRY_AGAIN_LATER,
            format!("lagged by {skipped} frames"),
        )
        .await;
        return false;
    }

    drain_replay_batches(socket, firehose, shutdown, last_sent_seq, true).await
}

async fn stream_live(
    socket: &mut WebSocket,
    firehose: &SqliteFirehoseHub,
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
                        *last_sent_seq = frame.seq;
                        if !matches!(
                            send_ws(socket, Message::Binary(frame.bytes), shutdown).await,
                            SendOutcome::Sent
                        ) {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        if !catch_up_after_lag(
                            socket,
                            firehose,
                            shutdown,
                            last_sent_seq,
                            skipped,
                        )
                        .await
                        {
                            break;
                        }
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
                    Some(Ok(Message::Text(text))) => {
                        if text.as_str() == "ping"
                            && !matches!(
                                send_ws(
                                    socket,
                                    Message::Text(Utf8Bytes::from_static("pong")),
                                    shutdown,
                                )
                                .await,
                                SendOutcome::Sent
                            )
                        {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    // `tungstenite` already queues an RFC 6455 Pong reply on
                    // incoming Ping frames automatically.
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
                }
            }
            _ = ping_interval.tick() => {
                if !matches!(
                    send_ws(socket, Message::Ping(Bytes::new()), shutdown).await,
                    SendOutcome::Sent
                ) {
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

    let mut last_sent_seq = match cursor {
        Some(requested_cursor) => {
            let mut seq = requested_cursor;
            if !replay_history(
                &mut socket,
                &knot.firehose_hub,
                requested_cursor,
                &shutdown,
                &mut seq,
            )
            .await
            {
                return;
            }
            seq
        }
        None => match knot.firehose_hub.latest_seq().await {
            Ok(seq) => seq,
            Err(err) => {
                tracing::warn!(error = %err, "firehose initialization failed to query latest_seq");
                send_close(
                    &mut socket,
                    WS_CLOSE_TRY_AGAIN_LATER,
                    Utf8Bytes::from_static("firehose unavailable"),
                )
                .await;
                return;
            }
        },
    };

    stream_live(
        &mut socket,
        &knot.firehose_hub,
        &mut live_rx,
        &shutdown,
        &mut last_sent_seq,
    )
    .await;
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
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = serve(listener, knot, async move {
                let _ = rx.await;
            })
            .await;
        });

        (addr, tx, handle)
    }

    fn frame_seq(bytes: &[u8]) -> i64 {
        let decoded = decode_frame(bytes).unwrap();
        let Ipld::Map(body) = decoded.body else {
            panic!("expected map body");
        };
        let Some(Ipld::Integer(seq)) = body.get("seq") else {
            panic!("expected integer seq in body");
        };
        i64::try_from(*seq).unwrap()
    }

    #[tokio::test]
    async fn ws_subscribe_repos_replays_stamps_live_seq_deduplicates_and_handles_future_cursor() {
        let knot = test_knot();
        let (addr, shutdown, server_task) = spawn_test_server(Arc::clone(&knot)).await;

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
            assert_eq!(frame_seq(&bytes), expected_seq);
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
        assert_eq!(frame_seq(&live_bytes), 3);

        // RFC 6455 Ping -> single auto-Pong (no duplicate Pong before text
        // "pong" reply!).
        ws.send(WsMsg::Ping(Bytes::from_static(b"hi")))
            .await
            .unwrap();
        ws.send(WsMsg::Text("ping".into())).await.unwrap();
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Pong(p))) if p.as_ref() == b"hi"));
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Text(t))) if t.as_str() == "pong"));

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

        drop(ws);
        drop(ws_future);
        let _ = shutdown.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_subscribe_repos_sends_clean_close_and_exits_on_graceful_shutdown() {
        let knot = test_knot();
        let (addr, shutdown_tx, server_task) = spawn_test_server(knot).await;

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

    #[tokio::test]
    async fn ws_subscribe_repos_catches_up_after_broadcast_lag_without_spurious_1013() {
        let knot = test_knot();
        let (addr, shutdown_tx, server_task) = spawn_test_server(Arc::clone(&knot)).await;

        let repo = RepoDid::new("did:plc:wslagcatchup").unwrap();
        // Seed 5 initial frames, connect with cursor=0, and pause client reads
        // while delivering 1,100 more frames (>1,024 broadcast ring capacity).
        let (mut ws, resp) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        let total_frames = 1_100i64;
        for i in 1..=total_frames {
            let rev = Tid::from_parts(1_700_000_000_000_000 + i as u64, 1).unwrap();
            let frame = identity_frame(0, repo.as_str(), "2026-01-01T00:00:00Z").unwrap();
            assert_eq!(
                knot.service
                    .firehose
                    .deliver_public_frame(&repo, &rev, Bytes::from(frame))
                    .await
                    .unwrap(),
                i
            );
        }

        for expected_seq in 1..=total_frames {
            let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for seq {expected_seq}"));
            let Some(Ok(WsMsg::Binary(bytes))) = msg else {
                panic!("expected binary frame for seq {expected_seq}, got {msg:?}");
            };
            assert_eq!(frame_seq(&bytes), expected_seq);
        }

        // Subsequent live frame still streams cleanly without disconnect.
        let tail_seq = total_frames + 1;
        let tail_rev = Tid::from_parts(1_700_000_000_000_000 + tail_seq as u64, 1).unwrap();
        let tail_frame = identity_frame(0, repo.as_str(), "2026-01-01T00:00:01Z").unwrap();
        knot.service
            .firehose
            .deliver_public_frame(&repo, &tail_rev, Bytes::from(tail_frame))
            .await
            .unwrap();
        let Some(Ok(WsMsg::Binary(tail_bytes))) =
            tokio::time::timeout(Duration::from_secs(2), ws.next())
                .await
                .expect("timed out waiting for post-lag live frame")
        else {
            panic!("expected live binary frame after lag catch-up");
        };
        assert_eq!(frame_seq(&tail_bytes), tail_seq);

        drop(ws);
        let _ = shutdown_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_subscribe_repos_enforces_dedicated_ws_concurrency_cap() {
        let mut config = prusik_core::KnotConfig::new(
            "knot.example.test",
            url::Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let knot = Arc::new(
            NativeKnot::in_memory(
                config,
                prusik_atproto::K256Signer::from_slice(&[9u8; 32]).unwrap(),
            )
            .unwrap()
            .with_max_concurrent_ws(1),
        );
        let (addr, shutdown_tx, server_task) = spawn_test_server(knot).await;

        let url = format!("ws://{addr}/xrpc/com.atproto.sync.subscribeRepos");
        let (ws1, resp1) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::SWITCHING_PROTOCOLS);

        // Second concurrent WS upgrade is rejected with 503 Overloaded.
        let err2 = tokio_tungstenite::connect_async(&url).await.unwrap_err();
        match err2 {
            tokio_tungstenite::tungstenite::Error::Http(resp) => {
                assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(
                    resp.headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("1")
                );
            }
            other => panic!("expected HTTP 503 on WS cap overflow, got {other:?}"),
        }

        // Closing the first WS releases the permit for a subsequent client.
        drop(ws1);
        let mut reconnected = false;
        for _ in 0..20 {
            if let Ok((ws3, resp3)) = tokio_tungstenite::connect_async(&url).await {
                assert_eq!(resp3.status(), StatusCode::SWITCHING_PROTOCOLS);
                drop(ws3);
                reconnected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(reconnected, "expected WS permit to release after close");

        let _ = shutdown_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_subscribe_repos_exits_promptly_on_shutdown_with_stalled_peer() {
        let knot = test_knot();
        let (addr, shutdown_tx, server_task) = spawn_test_server(Arc::clone(&knot)).await;

        // Open a WebSocket and intentionally stop reading from it so its TCP
        // receive window fills completely during replay.
        let repo = RepoDid::new("did:plc:stalledpeer").unwrap();
        let big_handle = "a".repeat(60_000);
        for i in 1..=256i64 {
            let rev = Tid::from_parts(1_700_000_000_000_000 + i as u64, 1).unwrap();
            let frame = identity_frame(0, repo.as_str(), &big_handle).unwrap();
            knot.service
                .firehose
                .deliver_public_frame(&repo, &rev, Bytes::from(frame))
                .await
                .unwrap();
        }

        let (_stalled_ws, resp) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);

        // Give the server a brief moment to block on a full TCP send buffer.
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown_tx.send(()).unwrap();

        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("serve hung waiting on stalled WebSocket peer during shutdown")
            .unwrap();
    }
}
