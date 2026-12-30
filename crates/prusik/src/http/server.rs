//! Axum HTTP and `com.atproto.sync.subscribeRepos` WebSocket server adapter
//! over [`KnotService`].

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{Method, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_core::{
    CoreBody, CoreRequest, CoreResponse, CoreResult, KnotConfig, KnotPorts, KnotService,
    finalize_response,
};
use prusik_git::{pack_object_key, should_compact};
use prusik_ports::{
    Clock, Entropy, FirehoseHub, GitMetaReader, HostedRepo, HttpClient, ObjectStore, PortError,
    RegistryStore, RepoMetaStore, Signer,
};
use prusik_types::{RepoDid, Visibility, WireError};
use tokio::sync::{Semaphore, watch};
use tokio::time::MissedTickBehavior;
use tower_http::trace::TraceLayer;

use super::firehose_ws::handle_subscribe_repos;
use crate::compute::{ComputeServerState, compute_router};
use crate::{
    HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteFirehoseHub,
    SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
};

/// Default maximum HTTP request body size accepted on large-payload routes
/// (Git Smart HTTP, LFS object uploads, and ATProto blob uploads): 256 MiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// Maximum pre-route HTTP request body size accepted on ordinary JSON XRPC and
/// other non-upload routes: 4 MiB.
pub const DEFAULT_XRPC_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum inbound wall-clock duration for non-WebSocket HTTP requests
/// handled by [`router`].
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// Default maximum number of concurrent in-flight non-WebSocket HTTP requests
/// admitted by [`router`].
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 256;

/// Default periodic interval for background transactional outbox flushing.
pub const DEFAULT_OUTBOX_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Default periodic interval for background pack compaction and retired-pack GC
/// sweeps.
pub const DEFAULT_COMPACTION_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

const RETIRED_PACK_RETRY_BACKOFF_SECS: i64 = 60;

/// Bundled native knot runtime holding the concrete [`KnotService`] alongside
/// direct adapter handles needed by the Axum server (such as live Firehose
/// broadcast subscriptions, streaming object downloads, and outbox flushing).
pub struct NativeKnot {
    pub service: Arc<KnotService>,
    pub objects: Arc<ObjectStoreAdapter>,
    pub meta: Arc<SqliteRepoMetaStore>,
    pub registry: Arc<SqliteRegistryStore>,
    pub firehose: Arc<SqliteFirehoseHub>,
    pub http: Arc<dyn HttpClient>,
    pub signer: Arc<K256Signer>,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub compute_secret: Option<String>,
    pub compaction_interval: Duration,
}

impl NativeKnot {
    fn from_parts(
        config: KnotConfig,
        objects: ObjectStoreAdapter,
        meta: SqliteRepoMetaStore,
        registry: SqliteRegistryStore,
        firehose: SqliteFirehoseHub,
        http: Arc<dyn HttpClient>,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let objects = Arc::new(objects);
        let meta = Arc::new(meta);
        let registry = Arc::new(registry);
        let firehose = Arc::new(firehose);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let entropy: Arc<dyn Entropy> = Arc::new(OsEntropy);
        let signer = Arc::new(signer);
        let ports = KnotPorts {
            objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
            http: Arc::clone(&http),
            clock,
            entropy,
            signer: Arc::clone(&signer) as Arc<dyn Signer>,
        };
        let service = Arc::new(KnotService::new(config, ports)?);

        Ok(Self {
            service,
            objects,
            meta,
            registry,
            firehose,
            http,
            signer,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            compute_secret: None,
            compaction_interval: DEFAULT_COMPACTION_SWEEP_INTERVAL,
        })
    }

    /// Opens a disk-backed native knot under `data_dir` with caller-supplied
    /// [`ObjectStoreAdapter`] and [`HttpClient`] implementations.
    pub fn open_with_http(
        config: KnotConfig,
        data_dir: impl AsRef<Path>,
        objects: ObjectStoreAdapter,
        http: Arc<dyn HttpClient>,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let dir = data_dir.as_ref();
        Self::from_parts(
            config,
            objects,
            SqliteRepoMetaStore::open(dir)?,
            SqliteRegistryStore::open(dir)?,
            SqliteFirehoseHub::open(dir)?,
            http,
            signer,
        )
    }

    /// Opens a disk-backed native knot under `data_dir` with a caller-supplied
    /// [`ObjectStoreAdapter`] (local filesystem or S3/R2) and [`HttpLimits`].
    pub fn open(
        config: KnotConfig,
        data_dir: impl AsRef<Path>,
        objects: ObjectStoreAdapter,
        http_limits: HttpLimits,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let http: Arc<dyn HttpClient> = Arc::new(ReqwestHttpClient::new(http_limits)?);
        Self::open_with_http(config, data_dir, objects, http, signer)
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

    /// Builds an ephemeral in-memory native knot with an injected
    /// [`HttpClient`] for end-to-end tests using the real Axum server and
    /// Firehose WebSocket handler.
    pub fn in_memory_with_http(
        config: KnotConfig,
        http: Arc<dyn HttpClient>,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        Self::from_parts(
            config,
            ObjectStoreAdapter::in_memory(),
            SqliteRepoMetaStore::in_memory(),
            SqliteRegistryStore::in_memory()?,
            SqliteFirehoseHub::in_memory()?,
            http,
            signer,
        )
    }

    /// Builds an ephemeral in-memory native knot for fast end-to-end tests.
    pub fn in_memory(config: KnotConfig, signer: K256Signer) -> CoreResult<Self> {
        let http: Arc<dyn HttpClient> = Arc::new(ReqwestHttpClient::new(HttpLimits::default())?);
        Self::in_memory_with_http(config, http, signer)
    }

    /// Overrides the maximum HTTP request body size accepted by [`router`].
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Overrides the inbound wall-clock timeout applied to non-WebSocket HTTP
    /// requests handled by [`router`].
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides the maximum number of concurrent in-flight non-WebSocket HTTP
    /// requests admitted by [`router`] (clamped to at least `1`).
    pub fn with_max_concurrent_requests(mut self, max_concurrent_requests: usize) -> Self {
        self.max_concurrent_requests = max_concurrent_requests.max(1);
        self
    }

    /// Configures the Bearer shared secret enabling `/_internal/compute/*`
    /// endpoints (`None` disables them with HTTP `404`).
    pub fn with_compute_secret(mut self, secret: Option<String>) -> Self {
        self.compute_secret = secret.filter(|s| !s.is_empty());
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
        let cfg = self.service.config();
        Arc::new(ComputeServerState {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&self.meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::clone(&self.registry) as Arc<dyn RegistryStore>,
            http: Arc::clone(&self.http),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: self.compute_secret.clone(),
            compaction_policy: cfg.compaction_policy,
            inline_pack_threshold_bytes: cfg.inline_pack_threshold_bytes,
            max_body_bytes: self.max_body_bytes,
        })
    }

    async fn sweep_repos<F, Fut>(&self, task: &'static str, mut on_repo: F) -> (usize, bool)
    where
        F: FnMut(HostedRepo) -> Fut,
        Fut: Future<Output = usize>,
    {
        let mut cursor: Option<String> = None;
        let mut total = 0usize;
        let mut completed = true;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "{task} failed to list repositories");
                    completed = false;
                    break;
                }
            };
            for repo in page.repos {
                total += on_repo(repo).await;
            }
            let Some(next) = page.next_cursor else {
                break;
            };
            cursor = Some(next);
        }

        (total, completed)
    }

    async fn sweep_retired_packs_for_repo(
        &self,
        repo_did: &RepoDid,
        now_secs: i64,
        seen_gen: Option<u64>,
    ) -> usize {
        let expired = match self.meta.expired_retiring_packs(repo_did, now_secs).await {
            Ok(packs) => packs,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to query expired packs"
                );
                self.meta.mark_retired_packs_dirty(repo_did);
                return 0;
            }
        };

        let mut deleted = 0usize;
        if !expired.is_empty() {
            let pack_ids: Vec<String> = expired.iter().map(|p| p.pack_id.clone()).collect();
            let remote_keys: Vec<String> = expired
                .iter()
                .filter(|p| p.inline_bytes.is_none())
                .map(|p| pack_object_key(repo_did, &p.pack_id))
                .collect();

            if !remote_keys.is_empty()
                && let Err(err) = self.objects.delete_batch(&remote_keys).await
            {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "retired pack GC failed to delete objects; backing off"
                );
                let _ = self
                    .meta
                    .defer_retiring_packs(
                        repo_did,
                        pack_ids,
                        now_secs.saturating_add(RETIRED_PACK_RETRY_BACKOFF_SECS),
                    )
                    .await;
                self.meta.mark_retired_packs_dirty(repo_did);
                return 0;
            }

            match self.meta.delete_retired_packs(repo_did, pack_ids).await {
                Ok(n) => deleted = n,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "retired pack GC failed to delete SQLite pack rows"
                    );
                    self.meta.mark_retired_packs_dirty(repo_did);
                    return 0;
                }
            }
        }

        match self.meta.has_retiring_packs(repo_did).await {
            Ok(false) => {
                if let Some(gen_id) = seen_gen {
                    self.meta
                        .clear_retired_packs_dirty_if_unchanged(repo_did, gen_id);
                }
            }
            Ok(true) | Err(_) => self.meta.mark_retired_packs_dirty(repo_did),
        }

        deleted
    }

    /// Deletes expired `PackState::Retiring` packs across repositories with
    /// pending retired packs (performing a one-time full registry scan on disk
    /// startup, then touching only mutated/active repositories).
    ///
    /// Returns the total number of retired pack rows permanently removed.
    pub async fn sweep_retired_packs(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        if let Some(candidates) = self.meta.snapshot_dirty_retired_packs() {
            let mut total = 0usize;
            for (repo_did, seen_gen) in candidates {
                total += self
                    .sweep_retired_packs_for_repo(&repo_did, now_secs, Some(seen_gen))
                    .await;
            }
            return total;
        }

        let (total, completed) = self
            .sweep_repos("retired pack GC", |repo| async move {
                self.sweep_retired_packs_for_repo(&repo.did, now_secs, None)
                    .await
            })
            .await;
        if completed {
            self.meta.finish_initial_retired_packs_scan();
        }
        total
    }

    async fn sweep_compaction_for_repo(
        &self,
        repo_did: &RepoDid,
        now_secs: i64,
        seen_gen: Option<u64>,
    ) -> usize {
        let due = match self.meta.take_due_compaction(repo_did, now_secs).await {
            Ok(due) => due,
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "compaction sweep failed to check schedule"
                );
                self.meta.mark_compaction_dirty(repo_did);
                return 0;
            }
        };
        let needs_compact = if due {
            true
        } else {
            match self.meta.list_pack_headers(repo_did).await {
                Ok(packs) => should_compact(&packs, &self.service.config().compaction_policy),
                Err(PortError::NotFound(_)) => {
                    if let Some(gen_id) = seen_gen {
                        self.meta
                            .clear_compaction_dirty_if_unchanged(repo_did, gen_id);
                    }
                    return 0;
                }
                Err(err) => {
                    tracing::warn!(
                        repo = %repo_did,
                        error = %err,
                        "compaction sweep failed to list pack headers"
                    );
                    self.meta.mark_compaction_dirty(repo_did);
                    return 0;
                }
            }
        };
        if !needs_compact {
            match self.meta.has_scheduled_compaction(repo_did).await {
                Ok(false) => {
                    if let Some(gen_id) = seen_gen {
                        self.meta
                            .clear_compaction_dirty_if_unchanged(repo_did, gen_id);
                    }
                }
                Ok(true) | Err(_) => self.meta.mark_compaction_dirty(repo_did),
            }
            return 0;
        }

        match self.service.run_compaction(repo_did).await {
            Ok(summary) => {
                let still_scheduled = self
                    .meta
                    .has_scheduled_compaction(repo_did)
                    .await
                    .unwrap_or(true);
                if still_scheduled {
                    self.meta.mark_compaction_dirty(repo_did);
                } else if let Some(gen_id) = seen_gen {
                    self.meta
                        .clear_compaction_dirty_if_unchanged(repo_did, gen_id);
                }
                if summary.new_pack_id.is_some() {
                    tracing::info!(
                        repo = %repo_did,
                        packs_merged = summary.packs_merged,
                        objects_kept = summary.objects_kept,
                        objects_pruned = summary.objects_pruned,
                        "compacted repository packfiles"
                    );
                    1
                } else {
                    0
                }
            }
            Err(err) => {
                tracing::warn!(
                    repo = %repo_did,
                    error = %err,
                    "background pack compaction failed"
                );
                if due {
                    let _ = self
                        .meta
                        .schedule_compaction(repo_did, RETIRED_PACK_RETRY_BACKOFF_SECS as u64)
                        .await;
                }
                self.meta.mark_compaction_dirty(repo_did);
                0
            }
        }
    }

    /// Runs due scheduled compactions and L0 threshold-triggered compactions
    /// across repositories with pending/recent pack activity (performing a
    /// one-time full registry scan on disk startup, then avoiding unnecessary
    /// opens of idle untouched repositories).
    ///
    /// Returns the number of repositories compacted.
    pub async fn sweep_compactions(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        if let Some(candidates) = self.meta.snapshot_dirty_compaction() {
            let mut total = 0usize;
            for (repo_did, seen_gen) in candidates {
                total += self
                    .sweep_compaction_for_repo(&repo_did, now_secs, Some(seen_gen))
                    .await;
            }
            return total;
        }

        let (total, completed) = self
            .sweep_repos("compaction sweep", |repo| async move {
                self.sweep_compaction_for_repo(&repo.did, now_secs, None)
                    .await
            })
            .await;
        if completed {
            self.meta.finish_initial_compaction_scan();
        }
        total
    }

    async fn flush_repo_outbox(&self, repo: &RepoDid) -> usize {
        let pending = match self.meta.outbox_pending(repo, 256).await {
            Ok(entries) => entries,
            Err(err) => {
                tracing::warn!(
                    repo = %repo,
                    error = %err,
                    "outbox flush failed to load pending entries"
                );
                return 0;
            }
        };
        let mut delivered = 0usize;
        for entry in pending {
            if entry.delivered || entry.visibility != Visibility::Public {
                continue;
            }
            match self
                .service
                .firehose()
                .deliver_public_frame(&entry.repo_did, &entry.rev, entry.frame)
                .await
            {
                Ok(_) => {
                    if let Err(err) = self
                        .meta
                        .mark_outbox_delivered(&entry.repo_did, &entry.rev)
                        .await
                    {
                        tracing::warn!(
                            repo = %entry.repo_did,
                            rev = %entry.rev,
                            error = %err,
                            "outbox flush delivered frame but failed to remove outbox row"
                        );
                    } else {
                        delivered += 1;
                    }
                }
                Err(err) => {
                    let now = SystemClock.now_unix_seconds();
                    match self
                        .meta
                        .record_outbox_failure(&entry.repo_did, entry.rev, now)
                        .await
                    {
                        Ok(Some((attempts, next_retry_at))) => {
                            tracing::warn!(
                                repo = %entry.repo_did,
                                rev = %entry.rev,
                                attempts,
                                next_retry_at,
                                error = %err,
                                "outbox frame delivery failed; scheduled exponential backoff retry"
                            );
                        }
                        Ok(None) => {}
                        Err(backoff_err) => {
                            tracing::warn!(
                                repo = %entry.repo_did,
                                rev = %entry.rev,
                                error = %err,
                                backoff_error = %backoff_err,
                                "outbox frame delivery failed and backoff update failed"
                            );
                        }
                    }
                }
            }
        }

        delivered
    }

    async fn flush_outbox_for_repo(
        &self,
        repo_did: &RepoDid,
        check_visibility: bool,
        seen_gen: Option<u64>,
    ) -> usize {
        if check_visibility {
            match self.meta.get_repo(repo_did).await {
                Ok(Some(repo)) if repo.visibility == Visibility::Public => {}
                Ok(Some(_) | None) => {
                    if let Some(gen_id) = seen_gen {
                        self.meta.clear_outbox_dirty_if_unchanged(repo_did, gen_id);
                    }
                    return 0;
                }
                Err(_) => {
                    self.meta.mark_outbox_dirty(repo_did);
                    return 0;
                }
            }
        }

        let delivered = self.flush_repo_outbox(repo_did).await;
        match self.meta.has_pending_public_outbox(repo_did).await {
            Ok(false) => {
                if let Some(gen_id) = seen_gen {
                    self.meta.clear_outbox_dirty_if_unchanged(repo_did, gen_id);
                }
            }
            Ok(true) | Err(_) => self.meta.mark_outbox_dirty(repo_did),
        }

        delivered
    }

    /// Flushes any pending public outbox frames across hosted public
    /// repositories (performing a one-time full registry scan on disk startup,
    /// then touching only repositories with pending/recent public outboxes).
    ///
    /// Returns the total number of outbox entries delivered across all
    /// repositories.
    pub async fn flush_all_outboxes(&self) -> usize {
        if let Some(candidates) = self.meta.snapshot_dirty_outbox() {
            let mut total = 0usize;
            for (repo_did, seen_gen) in candidates {
                total += self
                    .flush_outbox_for_repo(&repo_did, true, Some(seen_gen))
                    .await;
            }
            return total;
        }

        let (total, completed) = self
            .sweep_repos("outbox sweep", |repo| async move {
                if repo.visibility != Visibility::Public {
                    return 0;
                }
                self.flush_outbox_for_repo(&repo.did, false, None).await
            })
            .await;
        if completed {
            self.meta.finish_initial_outbox_scan();
        }
        total
    }
}

#[derive(Clone)]
pub(super) struct AxumAppState {
    pub knot: Arc<NativeKnot>,
    pub shutdown_rx: Option<watch::Receiver<bool>>,
    pub in_flight: Arc<Semaphore>,
}

fn router_inner(knot: Arc<NativeKnot>, shutdown_rx: Option<watch::Receiver<bool>>) -> Router {
    let max_concurrent = knot.max_concurrent_requests.max(1);
    let compute = compute_router(knot.compute_state());
    let state = AxumAppState {
        knot,
        shutdown_rx,
        in_flight: Arc::new(Semaphore::new(max_concurrent)),
    };
    Router::new()
        .route(
            "/xrpc/com.atproto.sync.subscribeRepos",
            get(handle_subscribe_repos).fallback(handle_http_fallback),
        )
        .fallback(handle_http_fallback)
        .with_state(state.clone())
        .merge(compute)
        .layer(middleware::from_fn_with_state(state, inbound_request_guard))
        .layer(TraceLayer::new_for_http())
}

/// Builds the Axum [`Router`] exposing `GET
/// /xrpc/com.atproto.sync.subscribeRepos` over WebSocket, internal compute
/// offload routes (`/_internal/compute/*`), and delegating all other HTTP
/// routes to [`KnotService::handle_http`].
pub fn router(knot: Arc<NativeKnot>) -> Router {
    router_inner(knot, None)
}

/// Builds the Axum [`Router`] with a graceful-shutdown watch channel wired into
/// active `subscribeRepos` WebSocket handlers so idle sockets receive a clean
/// Close frame and terminate promptly on shutdown.
pub fn router_with_shutdown(knot: Arc<NativeKnot>, shutdown_rx: watch::Receiver<bool>) -> Router {
    router_inner(knot, Some(shutdown_rx))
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
    let ws_shutdown_rx = shutdown_tx.subscribe();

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

    let app = router_with_shutdown(knot, ws_shutdown_rx);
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

fn core_bytes_response_to_axum(resp: CoreResponse) -> Response {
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

async fn core_response_to_axum(
    resp: CoreResponse,
    objects: &ObjectStoreAdapter,
    had_auth: bool,
) -> Response {
    let CoreResponse {
        status,
        headers,
        body,
    } = resp;
    let axum_body = match body {
        CoreBody::Bytes(bytes) => Body::from(bytes),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => {
            let stream_res = match (offset, length) {
                (None, None) => objects.get_stream(&key).await,
                _ => objects.get_range_stream(&key, offset, length).await,
            };
            match stream_res {
                Ok(Some(stream)) => Body::from_stream(stream),
                Ok(None) => {
                    return wire_error_axum(
                        &WireError::not_found(format!("object {key} not found")),
                        had_auth,
                    );
                }
                Err(err) => {
                    return wire_error_axum(&WireError::from(err), had_auth);
                }
            }
        }
    };

    let mut builder = Response::builder().status(status);
    if let Some(resp_headers) = builder.headers_mut() {
        *resp_headers = headers;
    }
    builder
        .body(axum_body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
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

async fn inbound_request_guard(
    State(state): State<AxumAppState>,
    req: Request,
    next: Next,
) -> Response {
    if is_subscribe_repos_ws_upgrade(&req) {
        return next.run(req).await;
    }

    let had_auth = req.headers().contains_key(header::AUTHORIZATION);
    let Ok(_permit) = Arc::clone(&state.in_flight).try_acquire_owned() else {
        return wire_error_axum(
            &WireError::overloaded("server at maximum concurrent request capacity")
                .with_retry_after(1),
            had_auth,
        );
    };

    let timeout = state.knot.request_timeout;
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => wire_error_axum(
            &WireError::named(
                StatusCode::GATEWAY_TIMEOUT,
                "UpstreamUnavailable",
                format!("request timed out after {}s", timeout.as_secs()),
            ),
            had_auth,
        ),
    }
}

fn decode_percent_segment(seg: &str) -> Option<String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_large_body_route(method: &Method, path: &str) -> bool {
    if *method == Method::POST
        && matches!(
            path,
            "/xrpc/com.atproto.repo.uploadBlob" | "/xrpc/org.tangled.temp.server.uploadBlob"
        )
    {
        return true;
    }
    if !matches!(*method, Method::POST | Method::PUT) {
        return false;
    }

    let trimmed = path.trim_start_matches('/');
    let mut segments = Vec::new();
    for raw in trimmed.split('/') {
        let Some(decoded) = decode_percent_segment(raw) else {
            return false;
        };
        segments.push(decoded);
    }
    let segs: Vec<&str> = segments.iter().map(String::as_str).collect();

    match (method, segs.as_slice()) {
        (&Method::POST, [s1, "git-receive-pack" | "git-upload-pack"]) if !s1.is_empty() => true,
        (&Method::POST, [s1, s2, "git-receive-pack" | "git-upload-pack"])
            if !s1.is_empty() && !s2.is_empty() =>
        {
            true
        }
        (&Method::PUT, [s1, "info", "lfs", "objects", oid])
            if !s1.is_empty() && !oid.is_empty() && *oid != "batch" =>
        {
            true
        }
        (&Method::PUT, [s1, s2, "info", "lfs", "objects", oid])
            if !s1.is_empty() && !s2.is_empty() && !oid.is_empty() && *oid != "batch" =>
        {
            true
        }
        _ => false,
    }
}

fn body_limit_for_request(method: &Method, path: &str, max_body_bytes: usize) -> usize {
    if is_large_body_route(method, path) {
        max_body_bytes
    } else {
        max_body_bytes.min(DEFAULT_XRPC_MAX_BODY_BYTES)
    }
}

pub(super) fn wire_error_axum(err: &WireError, had_auth: bool) -> Response {
    core_bytes_response_to_axum(finalize_response(CoreResponse::wire_error(err), had_auth))
}

async fn handle_http_fallback(State(state): State<AxumAppState>, req: Request) -> Response {
    let knot = state.knot;
    let (parts, body) = req.into_parts();
    let had_auth = parts.headers.contains_key(header::AUTHORIZATION);
    let body_limit = body_limit_for_request(&parts.method, parts.uri.path(), knot.max_body_bytes);

    if parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| len > body_limit)
    {
        return wire_error_axum(
            &WireError::request_too_large(format!(
                "request body exceeds limit of {body_limit} bytes"
            )),
            had_auth,
        );
    }

    let body_bytes = match axum::body::to_bytes(body, body_limit).await {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::debug!(error = %err, limit = body_limit, "request body rejected");
            return wire_error_axum(
                &WireError::request_too_large(format!(
                    "request body exceeds limit of {body_limit} bytes"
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
    core_response_to_axum(core_resp, knot.objects.as_ref(), had_auth).await
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use prusik_atrepo::identity_frame;
    use prusik_ports::FirehoseHub;
    use prusik_types::{RepoDid, Tid};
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

    #[tokio::test]
    async fn axum_router_handles_http_xrpc_cors_and_body_limits() {
        let knot = test_knot();
        let app = router(Arc::clone(&knot));

        // GET /
        let home = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        assert_eq!(
            home.headers().get(header::CONTENT_TYPE).unwrap(),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            home.headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        let home_body = axum::body::to_bytes(home.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert_eq!(
            std::str::from_utf8(&home_body).unwrap(),
            concat!(
                "     │\n",
                "   ╭─┼─╮   prusik v0.1.0\n",
                "   │═╪═│   Tangled 1.0 Knot\n",
                "   │═╪═│\n",
                "   ╰─┼─╯   did:web:knot.example.test\n",
                "     │     https://tangled.org/so1ve.dev/prusik\n",
            )
        );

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

    #[tokio::test]
    async fn core_response_to_axum_streams_full_and_ranged_object_bodies() {
        use prusik_ports::PutOptions;

        let objects = ObjectStoreAdapter::in_memory();
        objects
            .put(
                "blobs/did:plc:r1/testblob",
                Bytes::from_static(b"0123456789abcdef"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        // Full object stream via ObjectStore::get_stream
        let full_resp = CoreResponse::object_range(
            StatusCode::OK,
            "application/octet-stream",
            "blobs/did:plc:r1/testblob".into(),
            None,
            None,
        );
        let axum_full = core_response_to_axum(full_resp, &objects, false).await;
        assert_eq!(axum_full.status(), StatusCode::OK);
        let full_bytes = axum::body::to_bytes(axum_full.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(full_bytes.as_ref(), b"0123456789abcdef");

        // Bounded byte range stream (e.g., HTTP 206 Partial Content for LFS)
        let range_resp = CoreResponse::object_range(
            StatusCode::PARTIAL_CONTENT,
            "application/octet-stream",
            "blobs/did:plc:r1/testblob".into(),
            Some(4),
            Some(6),
        );
        let axum_range = core_response_to_axum(range_resp, &objects, false).await;
        assert_eq!(axum_range.status(), StatusCode::PARTIAL_CONTENT);
        let range_bytes = axum::body::to_bytes(axum_range.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(range_bytes.as_ref(), b"456789");

        // TOCTOU missing object returns 404 with Cache-Control: no-store when
        // request had Authorization
        let missing_resp = CoreResponse::object_range(
            StatusCode::OK,
            "application/octet-stream",
            "blobs/did:plc:r1/missing".into(),
            None,
            None,
        );
        let axum_missing = core_response_to_axum(missing_resp, &objects, true).await;
        assert_eq!(axum_missing.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            axum_missing
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    #[tokio::test]
    async fn pre_route_body_cap_limits_xrpc_to_4mib_but_allows_large_git_lfs_and_blob_routes() {
        let knot = test_knot();
        let app = router(Arc::clone(&knot));
        let over_xrpc_cap = vec![b'a'; DEFAULT_XRPC_MAX_BODY_BYTES + 1];

        // Ordinary XRPC JSON POST exceeding 4 MiB is rejected with 413
        // RequestTooLarge before hitting core routing.
        let xrpc_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/xrpc/org.tangled.repo.createRepo")
                    .body(Body::from(over_xrpc_cap.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(xrpc_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // LFS JSON batch POST is also capped at 4 MiB.
        let lfs_batch_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/did:plc:abc/info/lfs/objects/batch")
                    .body(Body::from(over_xrpc_cap.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lfs_batch_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // Large-body upload routes (Git receive-pack / upload-pack, LFS object
        // PUT, and uploadBlob) allow payloads above 4 MiB up to max_body_bytes.
        for (method, uri) in [
            (Method::POST, "/did:plc:abc/git-receive-pack"),
            (Method::POST, "/did%3Aplc%3Aabc/git-receive-pack"),
            (Method::POST, "/owner/repo/git-upload-pack"),
            (
                Method::PUT,
                "/did:plc:abc/info/lfs/objects/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (Method::POST, "/xrpc/com.atproto.repo.uploadBlob"),
        ] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::from(over_xrpc_cap.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_ne!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "large-body route {uri} must not be rejected by 4 MiB XRPC cap"
            );
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "expected auth challenge from inner router for {uri}"
            );
        }
    }

    #[tokio::test]
    async fn inbound_request_guard_enforces_concurrency_limit_and_timeout() {
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let knot = Arc::new(
            NativeKnot::in_memory(config, K256Signer::from_slice(&[7u8; 32]).unwrap())
                .unwrap()
                .with_max_concurrent_requests(1)
                .with_request_timeout(Duration::from_millis(80)),
        );
        let state = AxumAppState {
            knot: Arc::clone(&knot),
            shutdown_rx: None,
            in_flight: Arc::new(Semaphore::new(knot.max_concurrent_requests)),
        };

        let gate = Arc::new(tokio::sync::Notify::new());
        let gate_for_route = Arc::clone(&gate);
        let app = Router::new()
            .route(
                "/slow",
                get(move || {
                    let notify = Arc::clone(&gate_for_route);
                    async move {
                        notify.notified().await;
                        StatusCode::OK
                    }
                }),
            )
            .layer(middleware::from_fn_with_state(state, inbound_request_guard));

        // 1. Saturate the 1-permit concurrency semaphore and verify a 2nd
        //    concurrent request immediately receives 503 Overloaded.
        let first_app = app.clone();
        let first_task = tokio::spawn(async move {
            first_app
                .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
                .await
                .unwrap()
        });
        tokio::time::sleep(Duration::from_millis(15)).await;

        let second_resp = app
            .clone()
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(second_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            second_resp
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
        let err_bytes = axum::body::to_bytes(second_resp.into_body(), 4096)
            .await
            .unwrap();
        let err_json: serde_json::Value = serde_json::from_slice(&err_bytes).unwrap();
        assert_eq!(err_json["error"], "Overloaded");

        // 2. First request is never unblocked, so it hits the 80 ms timeout and
        //    returns 504 Gateway Timeout with canonical UpstreamUnavailable.
        let first_resp = first_task.await.unwrap();
        assert_eq!(first_resp.status(), StatusCode::GATEWAY_TIMEOUT);
        let timeout_bytes = axum::body::to_bytes(first_resp.into_body(), 4096)
            .await
            .unwrap();
        let timeout_json: serde_json::Value = serde_json::from_slice(&timeout_bytes).unwrap();
        assert_eq!(timeout_json["error"], "UpstreamUnavailable");
    }

    #[tokio::test]
    async fn disk_sweepers_skip_idle_untouched_repos_after_initial_scan() {
        use prusik_types::{
            AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let signer = K256Signer::from_slice(&[5u8; 32]).unwrap();
        let knot = NativeKnot::open_local(config, dir.path(), signer).unwrap();

        for i in 1..=3 {
            let repo = HostedRepo {
                did: RepoDid::new(format!("did:plc:idlerepo{i}")).unwrap(),
                owner: AccountDid::new("did:plc:owner").unwrap(),
                rkey: RepoRkey::new(format!("repo{i}")).unwrap(),
                name: RepoName::new(format!("repo{i}")).unwrap(),
                object_format: ObjectFormat::Sha1,
                visibility: Visibility::Public,
                contribution_policy: ContributionPolicy::Anyone,
                default_branch: BranchName::new("main").unwrap(),
                description: None,
                created_at_secs: 100,
            };
            knot.registry.register_repo(repo.clone()).await.unwrap();
            knot.meta.create_repo(repo).await.unwrap();
        }

        // Re-open fresh against disk so connection pool starts at 0 open FDs.
        let mut config2 = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config2.plc_url = "local".to_owned();
        let objects2 = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        let meta2 = SqliteRepoMetaStore::open(dir.path())
            .unwrap()
            .with_max_open_repos(2);
        let knot2 = NativeKnot::from_parts(
            config2,
            objects2,
            meta2,
            SqliteRegistryStore::open(dir.path()).unwrap(),
            SqliteFirehoseHub::open(dir.path()).unwrap(),
            Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
            K256Signer::from_slice(&[5u8; 32]).unwrap(),
        )
        .unwrap();

        assert_eq!(knot2.meta.open_connection_count(), 0);
        // First sweep scans existing repos once while respecting
        // max_open_repos=2.
        assert_eq!(knot2.flush_all_outboxes().await, 0);
        assert_eq!(knot2.sweep_compactions().await, 0);
        assert_eq!(knot2.sweep_retired_packs().await, 0);
        assert!(knot2.meta.open_connection_count() <= 2);

        // Second sweep opens zero repos because no repo was mutated or pending.
        let opened_before = knot2.meta.open_connection_count();
        assert_eq!(knot2.flush_all_outboxes().await, 0);
        assert_eq!(knot2.sweep_compactions().await, 0);
        assert_eq!(knot2.sweep_retired_packs().await, 0);
        assert_eq!(knot2.meta.open_connection_count(), opened_before);
    }
}
