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
    is_large_body_route,
};
use prusik_ports::{
    Entropy, FirehoseHub, HttpClient, ObjectStore, RegistryStore, RepoMetaStore, Signer,
};
use prusik_types::WireError;
use tokio::sync::Semaphore;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use super::firehose_ws::handle_subscribe_repos;
use crate::compute::{ComputeServerState, compute_router};
use crate::http_util::finalized_wire_error_response;
use crate::{
    HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteFirehoseHub,
    SqliteRegistryStore, SqliteRepoMetaStore,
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
        let clock = meta.clock();
        let objects = Arc::new(objects);
        let meta = Arc::new(meta);
        let registry = Arc::new(registry);
        let firehose = Arc::new(firehose);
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

    #[cfg(test)]
    pub(super) fn in_memory(config: KnotConfig, signer: K256Signer) -> CoreResult<Self> {
        let http: Arc<dyn HttpClient> = Arc::new(ReqwestHttpClient::new(HttpLimits::default())?);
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

    /// Configures the periodic background compaction & retired-pack GC sweep
    /// interval.
    pub fn with_compaction_interval(mut self, interval: Duration) -> Self {
        self.compaction_interval = interval;
        self
    }

    fn compute_state(&self) -> Arc<ComputeServerState> {
        let cfg = self.service.config();
        Arc::new(ComputeServerState {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            meta: Some(Arc::clone(&self.meta) as Arc<dyn RepoMetaStore>),
            registry: Some(Arc::clone(&self.registry) as Arc<dyn RegistryStore>),
            http: Arc::clone(&self.http),
            clock: Arc::clone(self.service.clock()),
            entropy: Arc::new(OsEntropy),
            shared_secret: self.compute_secret.clone(),
            compaction_policy: cfg.compaction_policy,
            max_body_bytes: self.max_body_bytes,
        })
    }
}

#[derive(Clone)]
pub(super) struct AxumAppState {
    pub knot: Arc<NativeKnot>,
    pub shutdown: CancellationToken,
    pub in_flight: Arc<Semaphore>,
}

fn router_inner(knot: Arc<NativeKnot>, shutdown: CancellationToken) -> Router {
    let max_concurrent = knot.max_concurrent_requests.max(1);
    let compute = compute_router(knot.compute_state());
    let state = AxumAppState {
        knot,
        shutdown,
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
    router_inner(knot, CancellationToken::new())
}

/// Serves `knot` on `listener` until `shutdown` resolves, running periodic
/// background outbox flushing, compaction, and retired-pack GC tasks that exit
/// cleanly on shutdown.
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    knot: Arc<NativeKnot>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let shutdown_token = CancellationToken::new();
    let signal_token = shutdown_token.clone();
    let signal_task = tokio::spawn(async move {
        shutdown.await;
        signal_token.cancel();
    });

    let bg_knot = Arc::clone(&knot);
    let flush_shutdown = shutdown_token.clone();
    let flush_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DEFAULT_OUTBOX_FLUSH_INTERVAL);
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
                () = flush_shutdown.cancelled() => break,
            }
        }
    });

    let compact_knot = Arc::clone(&knot);
    let compact_interval = compact_knot.compaction_interval.max(Duration::from_secs(1));
    let compact_shutdown = shutdown_token.clone();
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
                () = compact_shutdown.cancelled() => break,
            }
        }
    });

    let app = router_inner(knot, shutdown_token.clone());
    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_token.clone().cancelled_owned())
        .await;

    shutdown_token.cancel();
    signal_task.abort();
    let _ = flush_task.await;
    let _ = compact_task.await;
    serve_res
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
            let start = offset.unwrap_or(0);
            let end_exclusive = match length {
                Some(len) => match start.checked_add(len) {
                    Some(end) => Some(end),
                    None => {
                        return finalized_wire_error_response(
                            &WireError::invalid_request("byte range overflow"),
                            had_auth,
                        );
                    }
                },
                None => None,
            };
            match objects.get_range_stream(&key, start, end_exclusive).await {
                Ok(Some(stream)) => Body::from_stream(stream),
                Ok(None) => {
                    return finalized_wire_error_response(
                        &WireError::not_found(format!("object {key} not found")),
                        had_auth,
                    );
                }
                Err(err) => {
                    return finalized_wire_error_response(&WireError::from(err), had_auth);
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
        return finalized_wire_error_response(
            &WireError::overloaded("server at maximum concurrent request capacity")
                .with_retry_after(1),
            had_auth,
        );
    };

    let timeout = state.knot.request_timeout;
    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => finalized_wire_error_response(
            &WireError::named(
                StatusCode::GATEWAY_TIMEOUT,
                "UpstreamUnavailable",
                format!("request timed out after {}s", timeout.as_secs()),
            ),
            had_auth,
        ),
    }
}

fn body_limit_for_request(method: &Method, path: &str, max_body_bytes: usize) -> usize {
    if is_large_body_route(method, path) {
        max_body_bytes
    } else {
        max_body_bytes.min(DEFAULT_XRPC_MAX_BODY_BYTES)
    }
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
        return finalized_wire_error_response(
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
            return finalized_wire_error_response(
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
pub(super) fn test_knot() -> Arc<NativeKnot> {
    let mut config = KnotConfig::new(
        "knot.example.test",
        url::Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
    Arc::new(NativeKnot::in_memory(config, signer).unwrap())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use prusik_atrepo::identity_frame;
    use prusik_ports::{Clock, FirehoseReplay, HostedRepo};
    use prusik_types::{RepoDid, Tid, Visibility};
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use crate::SystemClock;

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
            CommitHead, OutboxEntry, RecordCommitTx, RepoMetaStore, SignedAtCommit,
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

        let lfs_verify_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/did:plc:abc/info/lfs/objects/verify")
                    .body(Body::from(over_xrpc_cap.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(lfs_verify_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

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
        let mut knot_inner =
            NativeKnot::in_memory(config, K256Signer::from_slice(&[7u8; 32]).unwrap()).unwrap();
        knot_inner.max_concurrent_requests = 1;
        knot_inner.request_timeout = Duration::from_millis(80);
        let knot = Arc::new(knot_inner);
        let state = AxumAppState {
            knot: Arc::clone(&knot),
            shutdown: CancellationToken::new(),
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
        let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        let knot =
            NativeKnot::open(config, dir.path(), objects, HttpLimits::default(), signer).unwrap();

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
        let meta2 = SqliteRepoMetaStore::open_with_max_repos(dir.path(), 2).unwrap();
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

    #[tokio::test]
    async fn sweep_compactions_cleans_due_lfs_orphans_without_pack_compaction() {
        use std::time::SystemTime;

        use bytes::Bytes;
        use prusik_core::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS};
        use prusik_ports::PutOptions;
        use prusik_types::{
            AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey,
            Sha256Digest,
        };

        let dir = tempfile::tempdir().unwrap();
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();
        let objects_dir = dir.path().join("objects");
        let objects = ObjectStoreAdapter::local_fs(&objects_dir).unwrap();
        let knot =
            NativeKnot::open(config, dir.path(), objects, HttpLimits::default(), signer).unwrap();

        let repo = HostedRepo {
            did: RepoDid::new("did:plc:lfssweeprepo001").unwrap(),
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new("lfs-sweep").unwrap(),
            name: RepoName::new("lfs-sweep").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 100,
        };
        knot.registry.register_repo(repo.clone()).await.unwrap();
        knot.meta.create_repo(repo.clone()).await.unwrap();

        // Complete initial scan while repo is clean so the next sweep exercises
        // scheduled due LFS sweeps rather than the startup scan.
        assert_eq!(knot.sweep_compactions().await, 0);

        // 1. Aged unverified blob on disk (not recorded in `lfs_objects`).
        let unverified_digest = Sha256Digest::hash(b"abandoned-unverified-lfs");
        let unverified_key = format!("lfs/{}/{}", repo.did.as_str(), unverified_digest.to_hex());
        knot.objects
            .put(
                &unverified_key,
                Bytes::from_static(b"abandoned-unverified-lfs"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let unverified_path = objects_dir.join(&unverified_key);
        let old_mtime =
            SystemTime::now() - Duration::from_secs(LFS_UNVERIFIED_GRACE_SECS as u64 + 120);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&unverified_path)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();

        // 2. Aged verified unreferenced LFS object (no Git refs reference it).
        let orphan_digest = Sha256Digest::hash(b"aged-unreferenced-lfs");
        let orphan_key = format!("lfs/{}/{}", repo.did.as_str(), orphan_digest.to_hex());
        knot.objects
            .put(
                &orphan_key,
                Bytes::from_static(b"aged-unreferenced-lfs"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        knot.meta
            .record_lfs_object(&repo.did, &orphan_digest, 21)
            .await
            .unwrap();
        let db_path = dir
            .path()
            .join("repos")
            .join("did_plc_lfssweeprepo001.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let old_ts = SystemClock.now_unix_seconds() - LFS_GC_GRACE_SECS - 120;
            conn.execute(
                "UPDATE lfs_objects SET created_at = ?1 WHERE oid = ?2",
                rusqlite::params![old_ts, orphan_digest.to_hex()],
            )
            .unwrap();
        }

        // Mark both LFS sweeps due now (simulating grace expiry) and verify
        // `sweep_compactions` cleans both without compacting any packs.
        knot.meta.schedule_lfs_unverified(&repo.did, 0);
        knot.meta.schedule_lfs_unreferenced(&repo.did, 0);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&unverified_key).await.unwrap().is_none());
        assert!(knot.objects.head(&orphan_key).await.unwrap().is_none());
        assert!(
            knot.meta
                .list_lfs_objects(&repo.did)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn delayed_unverified_lfs_upload_reschedules_exact_next_due_at_and_deletes_after_grace() {
        use std::time::UNIX_EPOCH;

        use prusik_core::lfs::{DEFAULT_PRESIGN_EXPIRES_SECS, LFS_UNVERIFIED_GRACE_SECS};
        use prusik_ports::PutOptions;
        use prusik_testutil::ManualClock;
        use prusik_types::{
            AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoName, RepoRkey,
            Sha256Digest,
        };

        let t0: i64 = 1_700_000_000;
        let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
        let dir = tempfile::tempdir().unwrap();
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let objects_dir = dir.path().join("objects");
        let objects = ObjectStoreAdapter::local_fs(&objects_dir).unwrap();
        let meta = SqliteRepoMetaStore::open(dir.path())
            .unwrap()
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
        let knot = NativeKnot::from_parts(
            config,
            objects,
            meta,
            SqliteRegistryStore::open(dir.path()).unwrap(),
            SqliteFirehoseHub::open(dir.path()).unwrap(),
            Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
            K256Signer::from_slice(&[9u8; 32]).unwrap(),
        )
        .unwrap();

        let repo = HostedRepo {
            did: RepoDid::new("did:plc:lfsdelayedupload01").unwrap(),
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new("lfs-delayed").unwrap(),
            name: RepoName::new("lfs-delayed").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: t0,
        };
        knot.registry.register_repo(repo.clone()).await.unwrap();
        knot.meta.create_repo(repo.clone()).await.unwrap();

        // Finish initial startup scan before LFS activity.
        assert_eq!(knot.sweep_compactions().await, 0);

        // Batch #1 miss at t0 schedules initial sweep at t0 + 3600 + 900.
        let near_end_digest = Sha256Digest::hash(b"uploaded-near-end-of-presign-window");
        let delayed_digest = Sha256Digest::hash(b"uploaded-later-after-earlier-batch");
        assert!(
            knot.meta
                .lookup_lfs_objects(&repo.did, &[near_end_digest])
                .await
                .unwrap()
                .is_empty()
        );
        let first_due = t0 + LFS_UNVERIFIED_GRACE_SECS + DEFAULT_PRESIGN_EXPIRES_SECS as i64;
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (Some(first_due), None)
        );

        // Upload #1 finishes at t0 + 800s (within the 15-min presign window).
        let near_end_key = format!("lfs/{}/{}", repo.did.as_str(), near_end_digest.to_hex());
        knot.objects
            .put(
                &near_end_key,
                Bytes::from_static(b"uploaded-near-end-of-presign-window"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(objects_dir.join(&near_end_key))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs((t0 + 800) as u64))
            .unwrap();

        // Batch #2 miss at t0 + 600s keeps the earlier `first_due` schedule,
        // while Upload #2 lands at t0 + 1200s (under grace at `first_due`).
        clock.advance_secs(600);
        assert!(
            knot.meta
                .lookup_lfs_objects(&repo.did, &[delayed_digest])
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (Some(first_due), None)
        );
        let delayed_key = format!("lfs/{}/{}", repo.did.as_str(), delayed_digest.to_hex());
        knot.objects
            .put(
                &delayed_key,
                Bytes::from_static(b"uploaded-later-after-earlier-batch"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        let delayed_mtime = t0 + 1_200;
        std::fs::OpenOptions::new()
            .write(true)
            .open(objects_dir.join(&delayed_key))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(delayed_mtime as u64))
            .unwrap();

        // First due sweep at `t0 + 4500`: deletes Upload #1 immediately, skips
        // Upload #2 (still 300s under 1h grace), and reschedules exact
        // `next_due_at = delayed_mtime + 3600`.
        clock.advance_secs((first_due - (t0 + 600)) as u64);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&near_end_key).await.unwrap().is_none());
        assert!(knot.objects.head(&delayed_key).await.unwrap().is_some());
        let expected_next_due = delayed_mtime + LFS_UNVERIFIED_GRACE_SECS;
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (Some(expected_next_due), None)
        );

        // One second before Upload #2's grace expires: still preserved and
        // still scheduled.
        clock.advance_secs((expected_next_due - first_due - 1) as u64);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&delayed_key).await.unwrap().is_some());
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (Some(expected_next_due), None)
        );

        // At exact `expected_next_due`: second sweep deletes Upload #2 and
        // clears the schedule.
        clock.advance_secs(1);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&delayed_key).await.unwrap().is_none());
        assert_eq!(knot.meta.lfs_sweep_schedule(&repo.did), (None, None));
    }

    #[tokio::test]
    async fn ref_delete_after_lfs_record_preserves_24h_unreferenced_gc_sweep() {
        use prusik_core::lfs::LFS_GC_GRACE_SECS;
        use prusik_ports::{PushCommitTx, PutOptions, RefUpdate};
        use prusik_testutil::ManualClock;
        use prusik_types::{
            AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RefName, RefTransition,
            RepoName, RepoRkey, Sha256Digest,
        };

        let t0: i64 = 1_700_000_000;
        let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
        let dir = tempfile::tempdir().unwrap();
        let mut config = KnotConfig::new(
            "knot.example.test",
            Url::parse("http://knot.example.test").unwrap(),
        );
        config.plc_url = "local".to_owned();
        let objects = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        let meta = SqliteRepoMetaStore::open(dir.path())
            .unwrap()
            .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
        let knot = NativeKnot::from_parts(
            config,
            objects,
            meta,
            SqliteRegistryStore::open(dir.path()).unwrap(),
            SqliteFirehoseHub::open(dir.path()).unwrap(),
            Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
            K256Signer::from_slice(&[9u8; 32]).unwrap(),
        )
        .unwrap();

        let repo = HostedRepo {
            did: RepoDid::new("did:plc:lfsrefdeleterepo01").unwrap(),
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new("lfs-refdelete").unwrap(),
            name: RepoName::new("lfs-refdelete").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: t0,
        };
        knot.registry.register_repo(repo.clone()).await.unwrap();
        knot.meta.create_repo(repo.clone()).await.unwrap();

        let ref_feature = RefName::new("refs/heads/feature").unwrap();
        let ref_other = RefName::new("refs/heads/other").unwrap();
        let dummy_oid = Oid::from_hex(&"a".repeat(40)).unwrap();
        knot.meta
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![
                        RefUpdate {
                            name: ref_feature.clone(),
                            transition: RefTransition::Create { new: dummy_oid },
                        },
                        RefUpdate {
                            name: ref_other.clone(),
                            transition: RefTransition::Create { new: dummy_oid },
                        },
                    ],
                    new_default_branch: None,
                    pack: None,
                    objects: vec![],
                    commits: vec![],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        // Finish initial startup scan while repo has no LFS objects.
        assert_eq!(knot.sweep_compactions().await, 0);

        // At t=0: record a verified LFS object -> schedules unreferenced GC at
        // t0 + 86400s.
        let payload = b"verified-lfs-object-before-ref-delete";
        let orphan_digest = Sha256Digest::hash(payload);
        let orphan_key = format!("lfs/{}/{}", repo.did.as_str(), orphan_digest.to_hex());
        knot.objects
            .put(
                &orphan_key,
                Bytes::from_static(payload),
                PutOptions::default(),
            )
            .await
            .unwrap();
        knot.meta
            .record_lfs_object(&repo.did, &orphan_digest, payload.len() as u64)
            .await
            .unwrap();
        let expected_due = t0 + LFS_GC_GRACE_SECS;
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (None, Some(expected_due))
        );

        // At t=20s: ref deletion overwrites `unreferenced_at` with 0 via
        // `set_earlier_due`.
        clock.advance_secs(20);
        knot.meta
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: ref_feature,
                        transition: RefTransition::Delete { old: dummy_oid },
                    }],
                    new_default_branch: None,
                    pack: None,
                    objects: vec![],
                    commits: vec![],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(knot.meta.lfs_sweep_schedule(&repo.did), (None, Some(0)));

        // At t=60s: early sweep runs `sweep_unreferenced_lfs` while object is
        // <24h old; object is kept and `t0 + 86400s` MUST be rescheduled.
        clock.advance_secs(40);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&orphan_key).await.unwrap().is_some());
        assert_eq!(
            knot.meta.list_lfs_objects(&repo.did).await.unwrap().len(),
            1
        );
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (None, Some(expected_due))
        );

        // At t=120s: deleting a second ref AND triggering `run_compaction` on
        // the same tick must ALSO preserve `t0 + 86400s` instead of wiping it.
        clock.advance_secs(60);
        knot.meta
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: ref_other,
                        transition: RefTransition::Delete { old: dummy_oid },
                    }],
                    new_default_branch: None,
                    pack: None,
                    objects: vec![],
                    commits: vec![],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();
        knot.meta.schedule_compaction(&repo.did, 0).await.unwrap();
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&orphan_key).await.unwrap().is_some());
        assert_eq!(
            knot.meta.list_lfs_objects(&repo.did).await.unwrap().len(),
            1
        );
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (None, Some(expected_due))
        );

        // One second before 24h grace expires: object is still preserved.
        clock.advance_secs((expected_due - (t0 + 120) - 1) as u64);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&orphan_key).await.unwrap().is_some());
        assert_eq!(
            knot.meta.lfs_sweep_schedule(&repo.did),
            (None, Some(expected_due))
        );

        // At exact `t0 + 86400s`: scheduled sweep deletes the unreferenced
        // object from both object storage and SQLite, and clears the schedule.
        clock.advance_secs(1);
        assert_eq!(knot.sweep_compactions().await, 0);
        assert!(knot.objects.head(&orphan_key).await.unwrap().is_none());
        assert!(
            knot.meta
                .list_lfs_objects(&repo.did)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(knot.meta.lfs_sweep_schedule(&repo.did), (None, None));
    }
}
