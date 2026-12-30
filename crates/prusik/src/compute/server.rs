//! Thin Axum transport handlers for `/_internal/compute/*` delegating domain
//! execution to [`prusik_core::compute`].
//!
//! Powers split-compute topologies including Cloudflare Containers, Google
//! Cloud Run, AWS Lambda, and self-hosted dedicated compute workers.

use std::future::Future;
use std::str::FromStr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use prusik_core::KNOT_VERSION;
use prusik_core::compute::{
    ComputeContext, execute_compact, execute_ingest_pack, execute_receive_pack, execute_remote_sync,
};
use prusik_git::{CompactionPolicy, gunzip_bounded};
use prusik_ports::{
    Clock, CompactionRequest, Entropy, HeavyIngestRequest, HttpClient, ObjectStore, PortError,
    RegistryStore, RemoteSyncRequest, RepoMetaStore,
};
use prusik_types::{ObjectFormat, PackLimits, RepoDid, WireError, constant_time_eq};
use serde::Serialize;
use tower_http::trace::TraceLayer;

use crate::http_util::wire_error_response;
use crate::{HttpLimits, OsEntropy, ReqwestHttpClient, SystemClock};

const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 64 * 1024;

/// Header carrying the target repository DID on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_REPO_DID: &str = "x-prusik-repo-did";
/// Header carrying the repository Git object format (`sha1` or `sha256`) on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_OBJECT_FORMAT: &str = "x-prusik-object-format";
/// Optional header carrying the shared object-store key of a JSON-encoded
/// `RepoGitSnapshot` on `POST /_internal/compute/receive-pack`.
pub const HEADER_SNAPSHOT_KEY: &str = "x-prusik-snapshot-key";
/// Optional header carrying JSON-encoded [`PackLimits`] on
/// `POST /_internal/compute/receive-pack`.
pub const HEADER_LIMITS: &str = "x-prusik-limits";
/// Structured header carrying the violated byte limit on HTTP `413` responses.
pub const HEADER_SIZE_LIMIT: &str = "x-prusik-size-limit";

/// Shared state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Option<Arc<dyn RepoMetaStore>>,
    pub registry: Option<Arc<dyn RegistryStore>>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub max_body_bytes: usize,
}

impl ComputeServerState {
    /// Builds a stateless [`ComputeServerState`] for `prusik compute`
    /// deployments backed solely by `objects` (no knot signing key and no
    /// local SQLite databases).
    pub fn stateless(
        objects: Arc<dyn ObjectStore>,
        http_limits: HttpLimits,
        shared_secret: impl Into<String>,
        max_body_bytes: usize,
    ) -> Result<Self, PortError> {
        let shared_secret = shared_secret.into();
        if shared_secret.trim().is_empty() {
            return Err(PortError::InvalidInput(
                "compute mode requires a non-empty compute secret".to_owned(),
            ));
        }
        Ok(Self {
            objects,
            meta: None,
            registry: None,
            http: Arc::new(ReqwestHttpClient::new(http_limits)?),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: Some(shared_secret),
            compaction_policy: CompactionPolicy::default(),
            max_body_bytes,
        })
    }

    /// Builds the core [`ComputeContext`] passed into [`prusik_core::compute`]
    /// executors.
    pub fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects),
            meta: self.meta.as_ref().map(Arc::clone),
            registry: self.registry.as_ref().map(Arc::clone),
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            compaction_policy: self.compaction_policy,
            pack_limits: PackLimits::native_default(),
        }
    }
}

fn verify_compute_auth(headers: &HeaderMap, expected: Option<&str>) -> Result<(), Response> {
    let Some(secret) = expected.filter(|s| !s.is_empty()) else {
        return Err(wire_error_response(&WireError::not_found(
            "internal compute offload endpoints are disabled",
        )));
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    match provided {
        Some(token) if constant_time_eq(token.as_bytes(), secret.as_bytes()) => Ok(()),
        _ => Err(wire_error_response(&WireError::auth_required(
            "missing or invalid compute bearer token",
        ))),
    }
}

fn wire_error_with_size_limit(err: &WireError, size_limit: Option<u64>) -> Response {
    let mut resp = wire_error_response(err);
    if err.status() == StatusCode::PAYLOAD_TOO_LARGE
        && let Some(limit) = size_limit
    {
        resp.headers_mut().insert(
            HeaderName::from_static(HEADER_SIZE_LIMIT),
            HeaderValue::from(limit),
        );
    }
    resp
}

fn json_ok_response<T: Serialize>(value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
        Err(err) => wire_error_response(&WireError::internal(format!(
            "failed to serialize compute response: {err}"
        ))),
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    state: &ComputeServerState,
    req: Request,
) -> Result<T, Response> {
    let (parts, body) = req.into_parts();
    verify_compute_auth(&parts.headers, state.shared_secret.as_deref())?;
    let bytes = axum::body::to_bytes(body, state.max_body_bytes)
        .await
        .map_err(|_| {
            wire_error_with_size_limit(
                &WireError::request_too_large(format!(
                    "compute request body exceeds {} byte limit",
                    state.max_body_bytes
                )),
                Some(state.max_body_bytes as u64),
            )
        })?;

    serde_json::from_slice(&bytes)
        .map_err(|e| wire_error_response(&WireError::invalid_request(format!("invalid JSON: {e}"))))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

async fn handle_compute_health() -> Response {
    json_ok_response(&serde_json::json!({
        "version": format!("prusik {KNOT_VERSION}"),
        "mode": "compute",
    }))
}

/// Builds a standalone Axum [`Router`] exposing the `/_internal/compute/*`
/// endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/_internal/compute/ingest-pack", post(handle_ingest_pack))
        .route("/_internal/compute/receive-pack", post(handle_receive_pack))
        .route("/_internal/compute/compact", post(handle_compact))
        .route("/_internal/compute/remote-sync", post(handle_remote_sync))
        .with_state(state)
}

/// Builds an Axum [`Router`] for `prusik compute` deployments exposing ONLY
/// `GET /xrpc/_health` and `POST /_internal/compute/*` (no public knot routes
/// and no `subscribeRepos` WebSockets).
pub fn compute_service_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/xrpc/_health", get(handle_compute_health))
        .merge(compute_router(state))
        .layer(TraceLayer::new_for_http())
}

/// Serves `state` in stateless compute mode on `listener` until `shutdown`
/// resolves, mounting only `GET /xrpc/_health` and `POST /_internal/compute/*`
/// with no background outbox or compaction sweepers.
pub async fn serve_compute<F>(
    listener: tokio::net::TcpListener,
    state: Arc<ComputeServerState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = compute_service_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

async fn handle_ingest_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyIngestRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let limit = payload.limits.max_pack_bytes;
    match execute_ingest_pack(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_with_size_limit(&err.into_wire(), Some(limit)),
    }
}

async fn handle_receive_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(resp) = verify_compute_auth(&parts.headers, state.shared_secret.as_deref()) {
        return resp;
    }

    let Some(raw_repo_did) = header_str(&parts.headers, HEADER_REPO_DID) else {
        return wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_REPO_DID} header"
        )));
    };
    let repo_did = match RepoDid::new(raw_repo_did) {
        Ok(did) => did,
        Err(err) => {
            return wire_error_response(&WireError::invalid_request(format!(
                "invalid {HEADER_REPO_DID} header: {err}"
            )));
        }
    };

    let Some(raw_format) = header_str(&parts.headers, HEADER_OBJECT_FORMAT) else {
        return wire_error_response(&WireError::invalid_request(format!(
            "missing {HEADER_OBJECT_FORMAT} header"
        )));
    };
    let object_format = match ObjectFormat::from_str(raw_format) {
        Ok(fmt) => fmt,
        Err(err) => {
            return wire_error_response(&WireError::invalid_request(format!(
                "invalid {HEADER_OBJECT_FORMAT} header: {err}"
            )));
        }
    };

    let snapshot_key = header_str(&parts.headers, HEADER_SNAPSHOT_KEY).map(str::to_owned);

    let limits = match header_str(&parts.headers, HEADER_LIMITS) {
        Some(raw) => match serde_json::from_str::<PackLimits>(raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                return wire_error_response(&WireError::invalid_request(format!(
                    "invalid {HEADER_LIMITS} JSON header: {err}"
                )));
            }
        },
        None => PackLimits::native_default(),
    };

    let is_gzip = parts
        .headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|enc| enc.trim().eq_ignore_ascii_case("gzip"));

    let Ok(raw_bytes) = axum::body::to_bytes(body, state.max_body_bytes).await else {
        return wire_error_with_size_limit(
            &WireError::request_too_large(format!(
                "receive-pack body exceeds {} byte limit",
                state.max_body_bytes
            )),
            Some(state.max_body_bytes as u64),
        );
    };

    let decoded_body = if is_gzip {
        let max_decompressed = state.max_body_bytes.min(
            usize::try_from(
                limits
                    .max_pack_bytes
                    .saturating_add(RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES),
            )
            .unwrap_or(usize::MAX),
        );
        match gunzip_bounded(&raw_bytes, max_decompressed) {
            Ok(vec) => Bytes::from(vec),
            Err(err) => {
                return wire_error_with_size_limit(
                    &WireError::from(err),
                    Some(max_decompressed as u64),
                );
            }
        }
    } else {
        raw_bytes
    };

    match execute_receive_pack(
        &state.context(),
        repo_did,
        object_format,
        snapshot_key,
        limits,
        &decoded_body,
    )
    .await
    {
        Ok(result) => json_ok_response(&result),
        Err(err) => wire_error_with_size_limit(&err.into_wire(), Some(limits.max_pack_bytes)),
    }
}

async fn handle_compact(State(state): State<Arc<ComputeServerState>>, req: Request) -> Response {
    let payload: CompactionRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_compact(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: RemoteSyncRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let limit = payload.limits.max_pack_bytes;
    match execute_remote_sync(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_with_size_limit(&err.into_wire(), Some(limit)),
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::{ComputeOffload, HostedRepo, PortError, PutOptions};
    use prusik_testutil::git_fixtures::{compute_object_oid, make_commit, make_tree};
    use prusik_testutil::write_pack_from_objects;
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, RepoName, RepoRkey,
        Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use crate::{HttpComputeOffload, ObjectStoreAdapter, SqliteRegistryStore, SqliteRepoMetaStore};

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Some(Arc::new(SqliteRepoMetaStore::in_memory())),
            registry: Some(Arc::new(SqliteRegistryStore::in_memory().unwrap())),
            http: Arc::new(
                ReqwestHttpClient::new(HttpLimits {
                    block_private_addresses: false,
                    ..HttpLimits::default()
                })
                .unwrap(),
            ),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: secret.map(str::to_owned),
            compaction_policy: CompactionPolicy::default(),
            max_body_bytes: crate::DEFAULT_MAX_BODY_BYTES,
        })
    }

    #[tokio::test]
    async fn compute_endpoints_return_404_when_disabled_and_401_on_bad_auth() {
        let disabled = compute_router(test_compute_state(None));
        let resp = disabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer anything")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        let enabled = compute_router(test_compute_state(Some("s3cr3t-compute")));
        let no_auth = enabled
            .clone()
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_auth = enabled
            .oneshot(
                Request::builder()
                    .method(http::Method::POST)
                    .uri("/_internal/compute/compact")
                    .header(header::AUTHORIZATION, "Bearer wrong-token")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn stateless_compute_fails_fast_without_snapshot_and_reports_structured_size_limit() {
        let state = Arc::new(
            ComputeServerState::stateless(
                Arc::new(ObjectStoreAdapter::in_memory()),
                HttpLimits::default(),
                "stateless-secret",
                64,
            )
            .unwrap(),
        );
        assert!(state.meta.is_none());
        assert!(state.registry.is_none());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(state);
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = HttpComputeOffload::new(
            Url::parse(&format!("http://{addr}")).unwrap(),
            "stateless-secret",
        )
        .unwrap();

        // Missing snapshot_key on stateless compute fails fast with 400
        // InvalidInput.
        let missing_snap = client
            .run_compaction(CompactionRequest {
                repo_did: RepoDid::new("did:plc:nosnapshot").unwrap(),
                object_format: None,
                retire_grace_secs: None,
                snapshot_key: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(missing_snap, PortError::InvalidInput(_)),
            "expected InvalidInput, got {missing_snap:?}"
        );

        // Request body exceeding max_body_bytes=64 emits X-Prusik-Size-Limit:
        // 64 and HttpComputeOffload maps it structurally into
        // PortError::TooLarge { limit: 64 }.
        let oversized = client
            .run_compaction(CompactionRequest {
                repo_did: RepoDid::new("did:plc:oversizedreq1234567890").unwrap(),
                object_format: Some(ObjectFormat::Sha1),
                retire_grace_secs: Some(900),
                snapshot_key: Some(
                    "staging/snapshots/very-long-key-exceeding-64-bytes.json".into(),
                ),
            })
            .await
            .unwrap_err();
        assert_eq!(oversized, PortError::TooLarge { limit: 64 });

        server_task.abort();
    }

    #[tokio::test]
    async fn http_compute_offload_client_roundtrips_ingest_and_rejects_bad_auth() {
        let state = test_compute_state(Some("top-secret-key"));
        let repo = HostedRepo {
            did: RepoDid::new("did:plc:computerepo").unwrap(),
            owner: AccountDid::new("did:plc:alice").unwrap(),
            rkey: RepoRkey::new("demo").unwrap(),
            name: RepoName::new("demo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1_700_000_000,
        };
        state
            .meta
            .as_ref()
            .unwrap()
            .create_repo(repo.clone())
            .await
            .unwrap();
        state
            .registry
            .as_ref()
            .unwrap()
            .register_repo(repo.clone())
            .await
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = Url::parse(&format!("http://{addr}")).unwrap();
        let client = HttpComputeOffload::new(base_url, "top-secret-key").unwrap();
        assert!(!format!("{client:?}").contains("top-secret-key"));

        let fmt = ObjectFormat::Sha1;
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial compute commit\n");
        let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
        let (pack_bytes, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
            ],
        );
        let staging_key = "staging/packs/test-ingest.pack".to_owned();
        state
            .objects
            .put(&staging_key, pack_bytes, PutOptions::default())
            .await
            .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: fmt,
                staging_key: Some(staging_key),
                ref_commands: Vec::new(),
                limits: PackLimits::native_default(),
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 3);
        assert_eq!(summary.objects.len(), 3);
        assert_eq!(summary.commits.len(), 1);
        assert_eq!(summary.commits[0].oid, commit_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        let bad_client =
            HttpComputeOffload::new(Url::parse(&format!("http://{addr}")).unwrap(), "wrong")
                .unwrap();
        let err = bad_client
            .run_compaction(CompactionRequest {
                repo_did: repo.did.clone(),
                object_format: None,
                retire_grace_secs: None,
                snapshot_key: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, PortError::Unauthorized(_)));

        let http_client = reqwest::Client::new();
        let unauth_rp = http_client
            .post(format!("http://{addr}/_internal/compute/receive-pack"))
            .header(HEADER_REPO_DID, repo.did.as_str())
            .header(HEADER_OBJECT_FORMAT, "sha1")
            .body(Vec::new())
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_rp.status(), StatusCode::UNAUTHORIZED);

        server_task.abort();
    }
}
