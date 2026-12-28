//! Axum HTTP and `com.atproto.sync.subscribeRepos` WebSocket server adapter
//! over [`KnotService`].

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, Uri, header};
use prusik_atproto::K256Signer;
use prusik_core::{
    CoreRequest, CoreResponse, CoreResult, FirehoseReplayOutcome, KnotConfig, KnotService,
    parse_firehose_cursor, stamp_frame_seq,
};
use prusik_git::{CompactionPolicy, pack_object_key, should_compact};
use prusik_ports::{Clock, FirehoseHub, ObjectStore, RegistryStore, RepoMetaStore};
use prusik_types::{Visibility, WireError};
use tokio::sync::{broadcast, watch};
use tokio::time::{Interval, MissedTickBehavior};
use tower_http::trace::TraceLayer;

use crate::compute_http::{ComputeServerState, compute_router};
use crate::{
    HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteFirehoseHub,
    SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
};

/// Default maximum HTTP request body size accepted by the Axum adapter (256
/// MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// Default periodic interval for background transactional outbox flushing.
pub const DEFAULT_OUTBOX_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Default periodic interval for background pack compaction and retired-pack GC
/// sweeps.
pub const DEFAULT_COMPACTION_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

const RETIRED_PACK_RETRY_BACKOFF_SECS: i64 = 60;

const WS_REPLAY_BATCH_SIZE: u32 = 1000;
const WS_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const WS_CLOSE_POLICY_VIOLATION: u16 = 1008;
const WS_CLOSE_GOING_AWAY: u16 = 1001;
const WS_CLOSE_TRY_AGAIN_LATER: u16 = 1013;

/// Concrete native [`KnotService`] instantiated with the SQLite, Apache
/// `object_store`, `reqwest`, OS entropy/clock, and `k256` signer adapters.
pub type NativeKnotService = KnotService<
    ObjectStoreAdapter,
    SqliteRepoMetaStore,
    SqliteRegistryStore,
    SqliteFirehoseHub,
    ReqwestHttpClient,
    SystemClock,
    OsEntropy,
    K256Signer,
>;

/// Bundled native knot runtime holding the [`NativeKnotService`] alongside
/// direct adapter handles needed by the Axum server (such as live Firehose
/// broadcast subscriptions and outbox flushing).
pub struct NativeKnot {
    pub service: Arc<NativeKnotService>,
    pub objects: Arc<ObjectStoreAdapter>,
    pub meta: Arc<SqliteRepoMetaStore>,
    pub registry: Arc<SqliteRegistryStore>,
    pub firehose: Arc<SqliteFirehoseHub>,
    pub http: Arc<ReqwestHttpClient>,
    pub signer: Arc<K256Signer>,
    pub max_body_bytes: usize,
    pub compute_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub compaction_interval: Duration,
}

impl NativeKnot {
    /// Opens a disk-backed native knot under `data_dir` with a caller-supplied
    /// [`ObjectStoreAdapter`] (local filesystem or S3/R2) and [`HttpLimits`].
    pub fn open(
        config: KnotConfig,
        data_dir: impl AsRef<Path>,
        objects: ObjectStoreAdapter,
        http_limits: HttpLimits,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let dir = data_dir.as_ref();
        let objects = Arc::new(objects);
        let meta = Arc::new(SqliteRepoMetaStore::open(dir)?);
        let registry = Arc::new(SqliteRegistryStore::open(dir)?);
        let firehose = Arc::new(SqliteFirehoseHub::open(dir)?);
        let http = Arc::new(ReqwestHttpClient::new(http_limits)?);
        let clock = Arc::new(SystemClock);
        let entropy = Arc::new(OsEntropy);
        let signer = Arc::new(signer);
        let compaction_policy = config.compaction_policy;
        let service = Arc::new(KnotService::new(
            config,
            Arc::clone(&objects),
            Arc::clone(&meta),
            Arc::clone(&registry),
            Arc::clone(&firehose),
            Arc::clone(&http),
            clock,
            entropy,
            Arc::clone(&signer),
        )?);
        Ok(Self {
            service,
            objects,
            meta,
            registry,
            firehose,
            http,
            signer,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            compute_secret: None,
            compaction_policy,
            compaction_interval: DEFAULT_COMPACTION_SWEEP_INTERVAL,
        })
    }

    /// Opens a disk-backed native knot using local filesystem object storage at
    /// `<data_dir>/objects`.
    pub fn open_local(
        config: KnotConfig,
        data_dir: impl AsRef<Path>,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let dir = data_dir.as_ref();
        let objects = ObjectStoreAdapter::local_fs(dir.join("objects"))?;
        Self::open(config, dir, objects, HttpLimits::default(), signer)
    }

    /// Builds an ephemeral in-memory native knot for fast end-to-end tests.
    pub fn in_memory(config: KnotConfig, signer: K256Signer) -> CoreResult<Self> {
        let objects = Arc::new(ObjectStoreAdapter::in_memory());
        let meta = Arc::new(SqliteRepoMetaStore::in_memory());
        let registry = Arc::new(SqliteRegistryStore::in_memory()?);
        let firehose = Arc::new(SqliteFirehoseHub::in_memory()?);
        let http = Arc::new(ReqwestHttpClient::new(HttpLimits::default())?);
        let clock = Arc::new(SystemClock);
        let entropy = Arc::new(OsEntropy);
        let signer = Arc::new(signer);
        let compaction_policy = config.compaction_policy;
        let service = Arc::new(KnotService::new(
            config,
            Arc::clone(&objects),
            Arc::clone(&meta),
            Arc::clone(&registry),
            Arc::clone(&firehose),
            Arc::clone(&http),
            clock,
            entropy,
            Arc::clone(&signer),
        )?);
        Ok(Self {
            service,
            objects,
            meta,
            registry,
            firehose,
            http,
            signer,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            compute_secret: None,
            compaction_policy,
            compaction_interval: DEFAULT_COMPACTION_SWEEP_INTERVAL,
        })
    }

    /// Overrides the maximum HTTP request body size accepted by [`router`].
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Configures the Bearer shared secret enabling `/_internal/compute/*`
    /// endpoints (`None` disables them with HTTP `404`).
    pub fn with_compute_secret(mut self, secret: Option<String>) -> Self {
        self.compute_secret = secret.filter(|s| !s.is_empty());
        self
    }

    /// Configures the compaction policy used by background sweeps and internal
    /// compute compaction.
    pub fn with_compaction_policy(mut self, policy: CompactionPolicy) -> Self {
        self.compaction_policy = policy;
        self
    }

    /// Configures the periodic background compaction & retired-pack GC sweep
    /// interval.
    pub fn with_compaction_interval(mut self, interval: Duration) -> Self {
        self.compaction_interval = interval;
        self
    }

    /// Constructs the [`ComputeServerState`] shared by `/_internal/compute/*`
    /// routes and background compaction sweeps.
    pub fn compute_state(&self) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&self.meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&self.registry) as Arc<dyn RegistryStore>,
            http: Arc::clone(&self.http) as Arc<dyn prusik_ports::HttpClient>,
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: self.compute_secret.clone(),
            compaction_policy: self.compaction_policy,
            inline_pack_threshold_bytes: self.service.config().inline_pack_threshold_bytes,
            max_body_bytes: self.max_body_bytes,
        })
    }

    /// Deletes expired `PackState::Retiring` packs across all hosted
    /// repositories from object storage and SQLite metadata.
    ///
    /// Returns the total number of retired pack rows permanently removed.
    pub async fn sweep_retired_packs(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        let mut cursor: Option<String> = None;
        let mut total_deleted = 0usize;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "retired pack GC failed to list repositories");
                    break;
                }
            };
            for repo in page.repos {
                let expired = match self.meta.expired_retiring_packs(&repo.did, now_secs).await {
                    Ok(packs) => packs,
                    Err(err) => {
                        tracing::warn!(
                            repo = %repo.did,
                            error = %err,
                            "retired pack GC failed to query expired packs"
                        );
                        continue;
                    }
                };
                if expired.is_empty() {
                    continue;
                }
                let pack_ids: Vec<String> = expired.iter().map(|p| p.pack_id.clone()).collect();
                let remote_keys: Vec<String> = expired
                    .iter()
                    .filter(|p| p.inline_bytes.is_none())
                    .map(|p| pack_object_key(&repo.did, &p.pack_id))
                    .collect();

                if !remote_keys.is_empty()
                    && let Err(err) = self.objects.delete_batch(&remote_keys).await
                {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "retired pack GC failed to delete objects; backing off"
                    );
                    let _ = self
                        .meta
                        .defer_retiring_packs(
                            &repo.did,
                            pack_ids,
                            now_secs.saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS),
                        )
                        .await;
                    continue;
                }

                match self.meta.delete_retired_packs(&repo.did, pack_ids).await {
                    Ok(deleted) => total_deleted += deleted,
                    Err(err) => {
                        tracing::warn!(
                            repo = %repo.did,
                            error = %err,
                            "retired pack GC failed to delete SQLite pack rows"
                        );
                    }
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        total_deleted
    }

    /// Runs due scheduled compactions and L0 threshold-triggered compactions
    /// across all hosted repositories.
    ///
    /// Returns the number of repositories compacted.
    pub async fn sweep_compactions(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        let mut cursor: Option<String> = None;
        let mut compacted_repos = 0usize;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "compaction sweep failed to list repositories");
                    break;
                }
            };
            for repo in page.repos {
                let due = self
                    .meta
                    .take_due_compaction(&repo.did, now_secs)
                    .await
                    .unwrap_or(false);
                let needs_compact = if due {
                    true
                } else {
                    match self.meta.list_packs(&repo.did).await {
                        Ok(packs) => should_compact(&packs, &self.compaction_policy),
                        Err(_) => false,
                    }
                };
                if !needs_compact {
                    continue;
                }
                match self.service.run_compaction(&repo.did).await {
                    Ok(summary) => {
                        if summary.new_pack_id.is_some() {
                            compacted_repos += 1;
                            tracing::info!(
                                repo = %repo.did,
                                packs_merged = summary.packs_merged,
                                objects_kept = summary.objects_kept,
                                objects_pruned = summary.objects_pruned,
                                "compacted repository packfiles"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            repo = %repo.did,
                            error = %err,
                            "background pack compaction failed"
                        );
                    }
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        compacted_repos
    }

    /// Flushes any pending public outbox frames across all hosted public
    /// repositories.
    ///
    /// Returns the total number of outbox entries delivered across all
    /// repositories.
    pub async fn flush_all_outboxes(&self) -> usize {
        let mut cursor: Option<String> = None;
        let mut total = 0usize;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "outbox sweep failed to list repositories");
                    break;
                }
            };
            for repo in page.repos {
                if repo.visibility != Visibility::Public {
                    continue;
                }
                match self.service.flush_outbox(&repo.did).await {
                    Ok(delivered) => total += delivered,
                    Err(err) => {
                        tracing::warn!(
                            repo = %repo.did,
                            error = %err,
                            "outbox flush failed for repository"
                        );
                    }
                }
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        total
    }
}

/// Builds the Axum [`Router`] exposing `GET
/// /xrpc/com.atproto.sync.subscribeRepos` over WebSocket, internal compute
/// offload routes (`/_internal/compute/*`), and delegating all other HTTP
/// routes to [`KnotService::handle_http`].
pub fn router(knot: Arc<NativeKnot>) -> Router {
    let compute = compute_router(knot.compute_state());
    Router::new()
        .route(
            "/xrpc/com.atproto.sync.subscribeRepos",
            get(handle_subscribe_repos).fallback(handle_http_fallback),
        )
        .fallback(handle_http_fallback)
        .with_state(knot)
        .merge(compute)
        .layer(TraceLayer::new_for_http())
}

/// Serves `knot` on `listener` until `shutdown` resolves, running a lightweight
/// periodic background outbox flusher that exits cleanly on shutdown.
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    knot: Arc<NativeKnot>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with_outbox_interval(listener, knot, DEFAULT_OUTBOX_FLUSH_INTERVAL, shutdown).await
}

/// Variant of [`serve`] with a configurable background outbox flush interval.
pub async fn serve_with_outbox_interval<F>(
    listener: tokio::net::TcpListener,
    knot: Arc<NativeKnot>,
    outbox_interval: Duration,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let mut bg_shutdown_rx = shutdown_tx.subscribe();
    let mut compact_shutdown_rx = shutdown_tx.subscribe();

    let signal_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });

    let bg_knot = Arc::clone(&knot);
    let flush_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(outbox_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Skip immediate zero-delay tick so startup isn't slowed unnecessarily.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let delivered = bg_knot.flush_all_outboxes().await;
                    if delivered > 0 {
                        tracing::debug!(delivered, "flushed pending public outbox frames");
                    }
                }
                _ = bg_shutdown_rx.changed() => {
                    if *bg_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let compact_knot = Arc::clone(&knot);
    let compact_interval = compact_knot.compaction_interval.max(Duration::from_secs(1));
    let compact_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(compact_interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let compacted = compact_knot.sweep_compactions().await;
                    let deleted = compact_knot.sweep_retired_packs().await;
                    if compacted > 0 || deleted > 0 {
                        tracing::debug!(compacted, deleted, "completed pack maintenance sweep");
                    }
                }
                _ = compact_shutdown_rx.changed() => {
                    if *compact_shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let app = router(knot);
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;

    signal_task.abort();
    let _ = flush_task.await;
    let _ = compact_task.await;
    serve_res
}

fn core_response_to_axum(resp: CoreResponse) -> Response {
    let mut builder = Response::builder().status(resp.status);
    if let Some(headers) = builder.headers_mut() {
        *headers = resp.headers;
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn wire_error_axum(err: &WireError, had_auth: bool) -> Response {
    let mut resp = CoreResponse::wire_error(err);
    resp.headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    if had_auth {
        resp.headers
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    core_response_to_axum(resp)
}

async fn handle_http_fallback(State(knot): State<Arc<NativeKnot>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let had_auth = parts.headers.contains_key(header::AUTHORIZATION);
    let body_bytes = match axum::body::to_bytes(body, knot.max_body_bytes).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::debug!(error = %err, limit = knot.max_body_bytes, "request body rejected");
            return wire_error_axum(
                &WireError::request_too_large(format!(
                    "request body exceeds limit of {} bytes",
                    knot.max_body_bytes
                )),
                had_auth,
            );
        }
    };

    let core_req = CoreRequest {
        method: parts.method,
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        headers: parts.headers,
        body: body_bytes,
    };
    let core_resp = knot.service.handle_http(core_req).await;
    core_response_to_axum(core_resp)
}

fn extract_cursor_param(uri: &Uri) -> Option<String> {
    let raw = uri.query()?;
    url::form_urlencoded::parse(raw.as_bytes())
        .find(|(k, _)| k == "cursor")
        .map(|(_, v)| v.into_owned())
}

async fn handle_subscribe_repos(
    State(knot): State<Arc<NativeKnot>>,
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

    // Subscribe BEFORE upgrading/replaying so no frame committed during replay
    // is lost across the replay-to-live boundary.
    let live_rx = knot.firehose.subscribe();
    ws.on_upgrade(move |socket| handle_firehose_socket(socket, knot, cursor, live_rx))
}

async fn send_close(socket: &mut WebSocket, code: u16, reason: impl Into<Utf8Bytes>) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await;
}

async fn handle_firehose_socket(
    mut socket: WebSocket,
    knot: Arc<NativeKnot>,
    cursor: Option<i64>,
    mut live_rx: broadcast::Receiver<prusik_ports::FirehoseFrame>,
) {
    let mut last_sent_seq: i64 = cursor.unwrap_or(0);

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
                    last_sent_seq = frame.seq;
                    if socket.send(Message::Binary(frame.bytes)).await.is_err() {
                        return;
                    }
                }
                // Drain remaining retained history if more than one batch
                // existed.
                while batch_len == WS_REPLAY_BATCH_SIZE as usize {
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
    use prusik_atrepo::{Ipld, decode_frame, identity_frame};
    use prusik_types::{RepoDid, Tid};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tower::ServiceExt;
    use url::Url;

    use super::*;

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
    async fn axum_router_handles_http_xrpc_cors_and_body_limits() {
        let knot = test_knot();
        let app = router(Arc::clone(&knot));

        // GET /.well-known/did.json
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/did.json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let did_doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(did_doc["id"], "did:web:knot.example.test");

        // OPTIONS /xrpc/com.atproto.sync.subscribeRepos returns 204 CORS
        // preflight
        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::OPTIONS)
                    .uri("/xrpc/com.atproto.sync.subscribeRepos")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);

        // Malformed cursor on subscribeRepos returns 400 InvalidRequest
        // pre-upgrade
        let bad_cursor = app
            .oneshot(
                Request::builder()
                    .uri("/xrpc/com.atproto.sync.subscribeRepos?cursor=-5")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_cursor.status(), StatusCode::BAD_REQUEST);
        let err_body = axum::body::to_bytes(bad_cursor.into_body(), 16 * 1024)
            .await
            .unwrap();
        let err_json: serde_json::Value = serde_json::from_slice(&err_body).unwrap();
        assert_eq!(err_json["error"], "InvalidRequest");

        // Tight body limit rejects oversized request with 413 RequestTooLarge
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let tight = Arc::new(
            NativeKnot::in_memory(config, K256Signer::from_slice(&[8u8; 32]).unwrap())
                .unwrap()
                .with_max_body_bytes(8),
        );
        let too_big = router(tight)
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/xrpc/org.tangled.repo.createRepo")
                    .body(Body::from("0123456789abcdef"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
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
    async fn flush_all_outboxes_delivers_pending_public_frames_only() {
        use prusik_ports::{
            CommitHead, HostedRepo, OutboxEntry, RecordCommitTx, RepoMetaStore, SignedAtCommit,
        };
        use prusik_types::{
            AccountDid, BranchName, ContributionPolicy, ObjectFormat, RecordCid, RepoName, RepoRkey,
        };

        let knot = test_knot();
        let pub_did = RepoDid::new("did:plc:puboutbox").unwrap();
        let priv_did = RepoDid::new("did:plc:privoutbox").unwrap();

        let mk_hosted = |did: RepoDid, rkey: &str, visibility: Visibility| HostedRepo {
            did,
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new(rkey).unwrap(),
            name: RepoName::new(rkey).unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 100,
        };

        let pub_repo = mk_hosted(pub_did.clone(), "pubrepo", Visibility::Public);
        let priv_repo = mk_hosted(priv_did.clone(), "privrepo", Visibility::Private);

        for repo in [&pub_repo, &priv_repo] {
            knot.registry.register_repo(repo.clone()).await.unwrap();
            knot.meta.create_repo(repo.clone()).await.unwrap();
            let rev = Tid::from_parts(1_700_000_000_000_100, 1).unwrap();
            let dummy_cid = RecordCid::from_dag_cbor(b"commit");
            let frame = identity_frame(0, repo.did.as_str(), "2026-01-01T00:00:00Z").unwrap();
            knot.meta
                .commit_records(
                    &repo.did,
                    RecordCommitTx {
                        writes: vec![],
                        at_commit: SignedAtCommit {
                            head: CommitHead {
                                cid: dummy_cid,
                                rev,
                                data_cid: dummy_cid,
                            },
                            commit_bytes: Bytes::from_static(b"commit"),
                        },
                        outbox: Some(OutboxEntry {
                            repo_did: repo.did.clone(),
                            rev,
                            visibility: repo.visibility,
                            frame: Bytes::from(frame),
                            delivered: false,
                            attempts: 0,
                            next_retry_at_secs: 0,
                        }),
                    },
                )
                .await
                .unwrap();
        }

        assert_eq!(knot.flush_all_outboxes().await, 1);
        assert_eq!(knot.firehose.latest_seq().await.unwrap(), 1);
        assert!(
            knot.meta
                .outbox_pending(&pub_did, 10)
                .await
                .unwrap()
                .is_empty()
        );
        // Second flush is idempotent no-op
        assert_eq!(knot.flush_all_outboxes().await, 0);
    }
}
