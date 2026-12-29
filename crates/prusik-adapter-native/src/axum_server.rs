//! Axum HTTP and `com.atproto.sync.subscribeRepos` WebSocket server adapter
//! over [`KnotService`].

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_core::{
    CoreRequest, CoreResponse, CoreResult, KnotConfig, KnotService, finalize_response,
};
use prusik_git::{CompactionPolicy, pack_object_key, should_compact};
use prusik_ports::{Clock, GitMetaReader, HostedRepo, ObjectStore, RegistryStore, RepoMetaStore};
use prusik_types::{Visibility, WireError};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tower_http::trace::TraceLayer;

use crate::compute_server::{ComputeServerState, compute_router};
use crate::firehose_ws::handle_subscribe_repos;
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
    fn from_parts(
        config: KnotConfig,
        objects: ObjectStoreAdapter,
        meta: SqliteRepoMetaStore,
        registry: SqliteRegistryStore,
        firehose: SqliteFirehoseHub,
        http_limits: HttpLimits,
        signer: K256Signer,
    ) -> CoreResult<Self> {
        let objects = Arc::new(objects);
        let meta = Arc::new(meta);
        let registry = Arc::new(registry);
        let firehose = Arc::new(firehose);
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
        Self::from_parts(
            config,
            objects,
            SqliteRepoMetaStore::open(dir)?,
            SqliteRegistryStore::open(dir)?,
            SqliteFirehoseHub::open(dir)?,
            http_limits,
            signer,
        )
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
        Self::from_parts(
            config,
            ObjectStoreAdapter::in_memory(),
            SqliteRepoMetaStore::in_memory(),
            SqliteRegistryStore::in_memory()?,
            SqliteFirehoseHub::in_memory()?,
            HttpLimits::default(),
            signer,
        )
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

    async fn sweep_repos<F, Fut>(&self, task: &'static str, mut on_repo: F) -> usize
    where
        F: FnMut(HostedRepo) -> Fut,
        Fut: Future<Output = usize>,
    {
        let mut cursor: Option<String> = None;
        let mut total = 0usize;
        loop {
            let page = match self.registry.list_repos(cursor.as_deref(), 200).await {
                Ok(page) => page,
                Err(err) => {
                    tracing::warn!(error = %err, "{task} failed to list repositories");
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

        total
    }

    /// Deletes expired `PackState::Retiring` packs across all hosted
    /// repositories from object storage and SQLite metadata.
    ///
    /// Returns the total number of retired pack rows permanently removed.
    pub async fn sweep_retired_packs(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        self.sweep_repos("retired pack GC", |repo| async move {
            let expired = match self.meta.expired_retiring_packs(&repo.did, now_secs).await {
                Ok(packs) => packs,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "retired pack GC failed to query expired packs"
                    );
                    return 0;
                }
            };
            if expired.is_empty() {
                return 0;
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
                return 0;
            }

            match self.meta.delete_retired_packs(&repo.did, pack_ids).await {
                Ok(deleted) => deleted,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "retired pack GC failed to delete SQLite pack rows"
                    );
                    0
                }
            }
        })
        .await
    }

    /// Runs due scheduled compactions and L0 threshold-triggered compactions
    /// across all hosted repositories.
    ///
    /// Returns the number of repositories compacted.
    pub async fn sweep_compactions(&self) -> usize {
        let now_secs = SystemClock.now_unix_seconds();
        self.sweep_repos("compaction sweep", |repo| async move {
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
                return 0;
            }
            match self.service.run_compaction(&repo.did).await {
                Ok(summary) if summary.new_pack_id.is_some() => {
                    tracing::info!(
                        repo = %repo.did,
                        packs_merged = summary.packs_merged,
                        objects_kept = summary.objects_kept,
                        objects_pruned = summary.objects_pruned,
                        "compacted repository packfiles"
                    );
                    1
                }
                Ok(_) => 0,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "background pack compaction failed"
                    );
                    0
                }
            }
        })
        .await
    }

    /// Flushes any pending public outbox frames across all hosted public
    /// repositories.
    ///
    /// Returns the total number of outbox entries delivered across all
    /// repositories.
    pub async fn flush_all_outboxes(&self) -> usize {
        self.sweep_repos("outbox sweep", |repo| async move {
            if repo.visibility != Visibility::Public {
                return 0;
            }
            match self.service.flush_outbox(&repo.did).await {
                Ok(delivered) => delivered,
                Err(err) => {
                    tracing::warn!(
                        repo = %repo.did,
                        error = %err,
                        "outbox flush failed for repository"
                    );
                    0
                }
            }
        })
        .await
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

pub(crate) fn wire_error_axum(err: &WireError, had_auth: bool) -> Response {
    core_response_to_axum(finalize_response(CoreResponse::wire_error(err), had_auth))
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
}
