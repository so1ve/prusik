//! Axum HTTP and `com.atproto.sync.subscribeRepos` WebSocket server adapter
//! over [`KnotService`].

use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Router, middleware};
use http::{Method, StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_core::transport::is_large_body_route;
use prusik_core::{
    CoreBody, CoreRequest, CoreResponse, CoreResult, KnotConfig, KnotPorts, KnotService,
};
use prusik_ports::{
    Entropy, FirehoseHub, FirehoseReplay, HttpClient, ObjectStore, RegistryStore, RepoMetaStore,
    Signer,
};
use prusik_types::WireError;
use tokio::sync::Semaphore;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tower_http::trace::TraceLayer;

use super::firehose_ws::handle_subscribe_repos;
use crate::bootstrap::run_until_shutdown;
use crate::http_util::{
    BoundedBodyError, GuardMode, InboundRequestGuard, finalized_wire_error_response,
    inbound_request_guard, read_bounded_body,
};
use crate::{
    HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient, SqliteFirehoseHub,
    SqliteRegistryStore, SqliteRegistryTransport, SqliteRepoMetaStore, SqliteRepoTransport,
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

/// Default maximum number of concurrent `subscribeRepos` WebSocket subscribers
/// admitted by [`router`].
const DEFAULT_MAX_CONCURRENT_WS: usize = 256;

/// Default periodic interval for background transactional outbox flushing.
const DEFAULT_OUTBOX_FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// Default periodic interval for background pack compaction and retired-pack GC
/// sweeps.
pub const DEFAULT_COMPACTION_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Bundled native knot runtime wrapping [`KnotService`] alongside native
/// runtime settings and internal SQLite maintenance/firehose-replay handles.
pub struct NativeKnot {
    pub service: Arc<KnotService>,
    pub(super) maintenance_meta: Arc<SqliteRepoMetaStore>,
    pub(super) firehose_hub: Arc<SqliteFirehoseHub>,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub max_concurrent_requests: usize,
    pub max_concurrent_ws: usize,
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
        let maintenance_meta = Arc::new(meta);
        let firehose_hub = Arc::new(firehose);
        let ports = KnotPorts {
            objects: Arc::new(objects) as Arc<dyn ObjectStore>,
            meta: Arc::clone(&maintenance_meta) as Arc<dyn RepoMetaStore>,
            registry: Arc::new(registry) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&firehose_hub) as Arc<dyn FirehoseHub>,
            http,
            clock,
            entropy: Arc::new(OsEntropy) as Arc<dyn Entropy>,
            signer: Arc::new(signer) as Arc<dyn Signer>,
        };
        let service = Arc::new(KnotService::new(config, ports)?);

        Ok(Self {
            service,
            maintenance_meta,
            firehose_hub,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_concurrent_ws: DEFAULT_MAX_CONCURRENT_WS,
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
            SqliteRepoTransport::open(dir)?,
            SqliteRegistryTransport::open(dir)?,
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
            SqliteRepoTransport::in_memory(),
            SqliteRegistryTransport::in_memory()?,
            SqliteFirehoseHub::in_memory()?,
            http,
            signer,
        )
    }

    /// Returns the read/replay interface of this knot's native SQLite Firehose
    /// log.
    pub fn firehose_replay(&self) -> &dyn FirehoseReplay {
        self.firehose_hub.as_ref()
    }

    /// Overrides the maximum HTTP request body size accepted by [`router`].
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Overrides the inbound per-request wall-clock timeout enforced by
    /// [`router`].
    pub fn with_request_timeout(mut self, request_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self
    }

    /// Overrides the maximum concurrent in-flight non-WebSocket HTTP requests
    /// admitted by [`router`].
    pub fn with_max_concurrent_requests(mut self, max_concurrent_requests: usize) -> Self {
        self.max_concurrent_requests = max_concurrent_requests.max(1);
        self
    }

    /// Overrides the maximum concurrent `subscribeRepos` WebSocket subscribers
    /// admitted by [`router`].
    pub fn with_max_concurrent_ws(mut self, max_concurrent_ws: usize) -> Self {
        self.max_concurrent_ws = max_concurrent_ws.max(1);
        self
    }

    /// Configures the periodic background compaction & retired-pack GC sweep
    /// interval.
    pub fn with_compaction_interval(mut self, interval: Duration) -> Self {
        self.compaction_interval = interval;
        self
    }
}

#[derive(Clone)]
pub(super) struct AxumAppState {
    pub knot: Arc<NativeKnot>,
    pub shutdown: CancellationToken,
    pub ws_connections: Arc<Semaphore>,
}

fn router_inner(knot: Arc<NativeKnot>, shutdown: CancellationToken) -> Router {
    let guard = InboundRequestGuard::new(
        knot.max_concurrent_requests,
        knot.request_timeout,
        GuardMode::PublicKnot,
    );
    let ws_connections = Arc::new(Semaphore::new(knot.max_concurrent_ws.max(1)));
    let state = AxumAppState {
        knot,
        shutdown,
        ws_connections,
    };

    Router::new()
        .route(
            "/xrpc/com.atproto.sync.subscribeRepos",
            get(handle_subscribe_repos)
                .connect(handle_subscribe_repos)
                .fallback(handle_http_fallback),
        )
        .fallback(handle_http_fallback)
        .with_state(state)
        .layer(middleware::from_fn_with_state(guard, inbound_request_guard))
        .layer(TraceLayer::new_for_http())
}

/// Builds the Axum [`Router`] exposing `GET
/// /xrpc/com.atproto.sync.subscribeRepos` over WebSocket and delegating all
/// other HTTP routes to [`KnotService::handle_http`].
pub fn router(knot: Arc<NativeKnot>) -> Router {
    router_inner(knot, CancellationToken::new())
}

fn spawn_periodic_task<F, Fut>(
    knot: Arc<NativeKnot>,
    interval: Duration,
    shutdown: CancellationToken,
    mut on_tick: F,
) -> tokio::task::JoinHandle<()>
where
    F: FnMut(Arc<NativeKnot>, CancellationToken) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Skip immediate zero-delay tick so startup isn't slowed unnecessarily.
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = ticker.tick() => on_tick(Arc::clone(&knot), shutdown.clone()).await,
                () = shutdown.cancelled() => break,
            }
        }
    })
}

/// Serves `knot` on `listener` until `shutdown` resolves, running best-effort
/// startup crawler notification and periodic background outbox flushing,
/// compaction, and retired-pack GC tasks that exit cleanly on shutdown.
pub async fn serve<F>(
    listener: tokio::net::TcpListener,
    knot: Arc<NativeKnot>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    run_until_shutdown(shutdown, move |shutdown_token| async move {
        let crawl_task = (!knot.service.config.crawlers.is_empty()).then(|| {
            let knot = Arc::clone(&knot);
            let token = shutdown_token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = knot.service.notify_crawlers() => {}
                    () = token.cancelled() => {}
                }
            })
        });

        let flush_task = spawn_periodic_task(
            Arc::clone(&knot),
            DEFAULT_OUTBOX_FLUSH_INTERVAL,
            shutdown_token.clone(),
            |knot, token| async move {
                let delivered = knot.flush_all_outboxes_until(&token).await;
                if delivered > 0 {
                    tracing::debug!(delivered, "flushed pending public outbox frames");
                }
            },
        );

        let compact_interval = knot.compaction_interval.max(Duration::from_secs(1));
        let compact_task = spawn_periodic_task(
            Arc::clone(&knot),
            compact_interval,
            shutdown_token.clone(),
            |knot, token| async move {
                let summary = knot.sweep_maintenance_until(&token).await;
                if summary.has_activity() {
                    tracing::debug!(
                        outbox_flushed = summary.outbox_flushed,
                        compacted = summary.repos_compacted,
                        retired_packs_deleted = summary.retired_packs_deleted,
                        lfs_unverified_deleted = summary.lfs_unverified_deleted,
                        lfs_unreferenced_deleted = summary.lfs_unreferenced_deleted,
                        "completed repository maintenance sweep"
                    );
                }
            },
        );

        let app = router_inner(knot, shutdown_token.clone());
        let serve_res = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_token.clone().cancelled_owned())
            .await;

        shutdown_token.cancel();
        if let Some(t) = crawl_task {
            let _ = t.await;
        }
        let _ = flush_task.await;
        let _ = compact_task.await;

        serve_res
    })
    .await
}

async fn core_response_to_axum(
    resp: CoreResponse,
    objects: &(impl ObjectStore + ?Sized),
    had_auth: bool,
    method: &Method,
) -> Response {
    let CoreResponse {
        status,
        mut headers,
        body,
    } = resp;
    let is_head = *method == Method::HEAD;
    let axum_body = match body {
        CoreBody::Bytes(bytes) => {
            if is_head {
                if !headers.contains_key(header::CONTENT_LENGTH)
                    && (!bytes.is_empty() || status == StatusCode::OK)
                {
                    headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from(bytes.len()));
                }
                Body::empty()
            } else {
                Body::from(bytes)
            }
        }
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => {
            if is_head {
                if !headers.contains_key(header::CONTENT_LENGTH)
                    && let Some(len) = length
                {
                    headers.insert(header::CONTENT_LENGTH, http::HeaderValue::from(len));
                }
                Body::empty()
            } else {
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
        }
        CoreBody::GitPackStream(spec) => {
            if is_head {
                Body::empty()
            } else {
                match objects.get_range_stream(&spec.key, 0, None).await {
                    Ok(Some(stream)) => {
                        Body::from_stream(prusik_core::frame_git_pack_stream(stream, spec.framing))
                    }
                    Ok(None) => {
                        return finalized_wire_error_response(
                            &WireError::not_found(format!("object {} not found", spec.key)),
                            had_auth,
                        );
                    }
                    Err(err) => {
                        return finalized_wire_error_response(&WireError::from(err), had_auth);
                    }
                }
            }
        }
        CoreBody::ComputeStream(_) => {
            return finalized_wire_error_response(
                &WireError::internal("unexpected compute stream response in native knot server"),
                had_auth,
            );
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

    let body_bytes = match read_bounded_body(&parts.headers, body, body_limit).await {
        Ok(bytes) => bytes,
        Err(BoundedBodyError::TooLarge { limit }) => {
            return finalized_wire_error_response(
                &WireError::request_too_large(format!(
                    "request body exceeds limit of {limit} bytes"
                )),
                had_auth,
            );
        }
        Err(BoundedBodyError::Read(err)) => {
            tracing::debug!(error = %err, "request body transport read failed");
            return finalized_wire_error_response(
                &WireError::invalid_request(format!("failed to read request body: {err}")),
                had_auth,
            );
        }
    };

    let method = parts.method;
    let core_req = CoreRequest {
        method: method.clone(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        headers: parts.headers,
        body: body_bytes,
    };
    let core_resp = knot.service.handle_http(core_req).await;

    core_response_to_axum(core_resp, knot.service.objects.as_ref(), had_auth, &method).await
}

#[cfg(test)]
pub(crate) fn test_knot() -> Arc<NativeKnot> {
    let mut config = KnotConfig::new(
        "knot.example.test",
        url::Url::parse("http://knot.example.test").unwrap(),
    );
    config.plc_url = "local".to_owned();
    let signer = K256Signer::from_slice(&[9u8; 32]).unwrap();

    Arc::new(NativeKnot::in_memory(config, signer).unwrap())
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
