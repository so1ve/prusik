//! WebSocket handler for `com.atproto.sync.subscribeRepos` cursor replay and
//! live Firehose frame streaming.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::response::Response;
use bytes::Bytes;
use http::{Uri, header};
use prusik_core::{FirehoseReplayOutcome, parse_firehose_cursor, subscribe_replay_frames};
use prusik_ports::{FirehoseFrame, FirehoseReplay};
use prusik_protocol::xrpc::SUBSCRIBE_REPOS_WS_REQUIRED_MSG;
use prusik_types::WireError;
use tokio::sync::broadcast;
use tokio::time::{Interval, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use super::firehose::SqliteFirehoseHub;
use super::server::{AxumAppState, NativeKnot};
use crate::http_util::{finalized_wire_error_response, send_close_bounded, send_ws_bounded};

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
            &WireError::invalid_request(SUBSCRIBE_REPOS_WS_REQUIRED_MSG),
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

async fn send_close(socket: &mut WebSocket, code: u16, reason: impl Into<Utf8Bytes>) {
    send_close_bounded(
        socket,
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })),
    )
    .await;
}

async fn close_try_again(socket: &mut WebSocket, reason: impl Into<Utf8Bytes>) -> bool {
    send_close(socket, WS_CLOSE_TRY_AGAIN_LATER, reason).await;
    false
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
        *last_sent_seq = frame.seq;
        if !send_ws_bounded(socket, Message::Binary(frame.bytes), shutdown).await {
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
                return close_try_again(socket, Utf8Bytes::from_static("replay error")).await;
            }
        };

        let batch_len = next_batch.len();
        if batch_len == 0 {
            return true;
        }
        if check_eviction_gap && next_batch[0].seq > last_sent_seq.saturating_add(1) {
            return close_try_again(socket, Utf8Bytes::from_static("lagged past retention")).await;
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
                return close_try_again(socket, Utf8Bytes::from_static("replay unavailable")).await;
            }
        };

    match outcome {
        FirehoseReplayOutcome::FutureCursor(err_frame) => {
            if send_ws_bounded(socket, Message::Binary(err_frame), shutdown).await {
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
                && !send_ws_bounded(socket, Message::Binary(info), shutdown).await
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
    let (oldest, latest) = match tokio::try_join!(firehose.oldest_seq(), firehose.latest_seq()) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::warn!(error = %err, "firehose lag catch-up failed to query seq bounds");
            return close_try_again(socket, Utf8Bytes::from_static("replay unavailable")).await;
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

        return close_try_again(socket, format!("lagged by {skipped} frames")).await;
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
            recv = live_rx.recv() => match recv {
                Ok(frame) if frame.seq <= *last_sent_seq => {}
                Ok(frame) => {
                    *last_sent_seq = frame.seq;
                    if !send_ws_bounded(socket, Message::Binary(frame.bytes), shutdown).await {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    if !catch_up_after_lag(socket, firehose, shutdown, last_sent_seq, skipped).await {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => {
                    send_close(socket, WS_CLOSE_GOING_AWAY, Utf8Bytes::from_static("firehose closed")).await;
                    break;
                }
            },
            inbound = socket.recv() => match inbound {
                Some(Ok(Message::Text(text))) => {
                    if text.as_str() == "ping"
                        && !send_ws_bounded(socket, Message::Text(Utf8Bytes::from_static("pong")), shutdown).await
                    {
                        break;
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Binary(_))) => {}
            },
            _ = ping_interval.tick() => {
                if !send_ws_bounded(socket, Message::Ping(Bytes::new()), shutdown).await {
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
    use prusik_atproto::repo::{Ipld, decode_frame, identity_frame};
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
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let handle = tokio::spawn(async move {
            let _ = serve(listener, knot, task_shutdown.cancelled_owned()).await;
        });

        (addr, shutdown, handle)
    }

    async fn deliver(knot: &NativeKnot, repo: &RepoDid, idx: u64, handle: &str) -> i64 {
        let rev = Tid::from_parts(1_700_000_000_000_000 + idx, 1).unwrap();
        let frame = identity_frame(0, repo.as_str(), handle).unwrap();

        knot.service
            .firehose
            .deliver_public_frame(repo, &rev, Bytes::from(frame))
            .await
            .unwrap()
    }

    fn frame_seq(bytes: &[u8]) -> i64 {
        let Ipld::Map(body) = decode_frame(bytes).unwrap().body else {
            panic!("expected map body");
        };
        let Some(Ipld::Integer(seq)) = body.get("seq") else {
            panic!("expected integer seq");
        };

        i64::try_from(*seq).unwrap()
    }

    async fn next_seq(
        ws: &mut tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    ) -> i64 {
        let Some(Ok(WsMsg::Binary(bytes))) =
            tokio::time::timeout(Duration::from_secs(5), ws.next())
                .await
                .expect("ws frame timeout")
        else {
            panic!("expected binary firehose frame");
        };

        frame_seq(&bytes)
    }

    #[tokio::test]
    async fn ws_subscribe_repos_replays_stamps_live_seq_deduplicates_and_handles_future_cursor() {
        let knot = test_knot();
        let (addr, shutdown, server_task) = spawn_test_server(Arc::clone(&knot)).await;
        let repo = RepoDid::new("did:plc:wsrepo1").unwrap();

        assert_eq!(deliver(&knot, &repo, 1, "2026-01-01T00:00:01Z").await, 1);
        assert_eq!(deliver(&knot, &repo, 2, "2026-01-01T00:00:02Z").await, 2);

        let (mut ws, resp) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
        ))
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(next_seq(&mut ws).await, 1);
        assert_eq!(next_seq(&mut ws).await, 2);

        // Duplicate rev2 does not re-broadcast; rev3 emits live seq=3.
        assert_eq!(deliver(&knot, &repo, 2, "2026-01-01T00:00:02Z").await, 2);
        assert_eq!(deliver(&knot, &repo, 3, "2026-01-01T00:00:03Z").await, 3);
        assert_eq!(next_seq(&mut ws).await, 3);

        // RFC 6455 Ping -> single auto-Pong, text "ping" -> "pong".
        ws.send(WsMsg::Ping(Bytes::from_static(b"hi")))
            .await
            .unwrap();
        ws.send(WsMsg::Text("ping".into())).await.unwrap();
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Pong(p))) if p.as_ref() == b"hi"));
        assert!(matches!(ws.next().await, Some(Ok(WsMsg::Text(t))) if t.as_str() == "pong"));

        // FutureCursor emits op=-1 frame & closes 1008.
        let (mut ws_future, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=999"
        ))
        .await
        .unwrap();
        let Some(Ok(WsMsg::Binary(err_bytes))) = ws_future.next().await else {
            panic!("expected FutureCursor frame");
        };

        let err_decoded = decode_frame(&err_bytes).unwrap();
        assert_eq!(err_decoded.op, -1);
        assert!(matches!(
            err_decoded.body,
            Ipld::Map(m) if m.get("error") == Some(&Ipld::String("FutureCursor".into()))
        ));
        assert!(matches!(
            ws_future.next().await,
            Some(Ok(WsMsg::Close(Some(f)))) if f.code == CloseCode::Policy
        ));

        // Graceful shutdown closes active subscriber with 1001 Going Away.
        shutdown.cancel();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), ws.next()).await.expect("close timeout"),
            Some(Ok(WsMsg::Close(Some(cf)))) if cf.code == CloseCode::Away
        ));
        drop((ws, ws_future));
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("shutdown hung")
            .unwrap();
    }

    #[tokio::test]
    async fn ws_subscribe_repos_catches_up_after_broadcast_lag_without_spurious_1013() {
        let knot = test_knot();
        let (addr, shutdown, server_task) = spawn_test_server(Arc::clone(&knot)).await;
        let repo = RepoDid::new("did:plc:wslagcatchup").unwrap();

        let (mut ws, _) = tokio_tungstenite::connect_async(format!(
            "ws://{addr}/xrpc/com.atproto.sync.subscribeRepos?cursor=0"
        ))
        .await
        .unwrap();
        let total = 1_100i64;
        for i in 1..=total {
            assert_eq!(
                deliver(&knot, &repo, i as u64, "2026-01-01T00:00:00Z").await,
                i
            );
        }

        for expected in 1..=total {
            assert_eq!(next_seq(&mut ws).await, expected);
        }

        assert_eq!(
            deliver(&knot, &repo, (total + 1) as u64, "2026-01-01T00:00:01Z").await,
            total + 1
        );
        assert_eq!(next_seq(&mut ws).await, total + 1);

        drop(ws);
        shutdown.cancel();
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn ws_subscribe_repos_enforces_ws_cap_and_exits_on_stalled_peer_shutdown() {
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
        let (addr, shutdown, server_task) = spawn_test_server(Arc::clone(&knot)).await;
        let url = format!("ws://{addr}/xrpc/com.atproto.sync.subscribeRepos");

        let (ws1, resp1) = tokio_tungstenite::connect_async(&url).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::SWITCHING_PROTOCOLS);

        match tokio_tungstenite::connect_async(&url).await.unwrap_err() {
            tokio_tungstenite::tungstenite::Error::Http(r) => {
                assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert_eq!(
                    r.headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("1")
                );
            }
            other => panic!("expected 503, got {other:?}"),
        }

        drop(ws1);

        // Seed 256 large frames and connect a non-reading peer to fill TCP send
        // buffer.
        let repo = RepoDid::new("did:plc:stalledpeer").unwrap();
        let big_handle = "a".repeat(60_000);
        for i in 1..=256u64 {
            deliver(&knot, &repo, i, &big_handle).await;
        }

        let mut stalled = None;
        for _ in 0..20 {
            if let Ok((ws, _)) = tokio_tungstenite::connect_async(format!("{url}?cursor=0")).await {
                stalled = Some(ws);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        let _stalled = stalled.expect("WS permit should release after close");
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown.cancel();

        tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("serve hung waiting on stalled WebSocket peer during shutdown")
            .unwrap();
    }
}
