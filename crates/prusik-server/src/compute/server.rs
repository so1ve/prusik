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
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_core::KNOT_VERSION;
use prusik_core::compute::{
    ComputeContext, execute_compact, execute_heavy_read, execute_ingest_pack, execute_receive_pack,
    execute_remote_sync,
};
use prusik_git::{CompactionPolicy, gunzip_bounded};
use prusik_ports::{
    Clock, CompactionRequest, Entropy, HeavyIngestRequest, HeavyReadRequest, HttpClient,
    ObjectStore, PortError, RegistryStore, RemoteSyncRequest, RepoMetaStore,
};
use prusik_types::{ObjectFormat, PackLimits, RepoDid, WireError, constant_time_eq};
use serde::Serialize;
use tower_http::trace::TraceLayer;

use crate::{
    HttpLimits, OsEntropy, ReqwestHttpClient, SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
};

const RECEIVE_PACK_PKT_HEADER_HEADROOM_BYTES: u64 = 64 * 1024;

/// Default inline pack size threshold (64 KiB) used when building
/// [`ComputeServerState`].
pub const DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES: u64 = 64 * 1024;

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

/// Shared state backing server-side `/_internal/compute/*` handlers.
#[derive(Clone)]
pub struct ComputeServerState {
    pub objects: Arc<dyn ObjectStore>,
    pub meta: Arc<dyn RepoMetaStore>,
    pub registry: Arc<dyn RegistryStore>,
    pub http: Arc<dyn HttpClient>,
    pub clock: Arc<dyn Clock>,
    pub entropy: Arc<dyn Entropy>,
    pub shared_secret: Option<String>,
    pub compaction_policy: CompactionPolicy,
    pub inline_pack_threshold_bytes: u64,
    pub max_body_bytes: usize,
}

impl ComputeServerState {
    /// Builds a stateless [`ComputeServerState`] for `--compute-only`
    /// deployments backed by `objects` and ephemeral in-memory metadata stores,
    /// without requiring a knot signing key or on-disk SQLite databases.
    pub fn stateless(
        objects: Arc<dyn ObjectStore>,
        http_limits: HttpLimits,
        shared_secret: impl Into<String>,
        max_body_bytes: usize,
    ) -> Result<Self, PortError> {
        let shared_secret = shared_secret.into();
        if shared_secret.trim().is_empty() {
            return Err(PortError::InvalidInput(
                "compute-only mode requires a non-empty compute secret".to_owned(),
            ));
        }
        Ok(Self {
            objects,
            meta: Arc::new(SqliteRepoMetaStore::in_memory()),
            registry: Arc::new(SqliteRegistryStore::in_memory()?),
            http: Arc::new(ReqwestHttpClient::new(http_limits)?),
            clock: Arc::new(SystemClock),
            entropy: Arc::new(OsEntropy),
            shared_secret: Some(shared_secret),
            compaction_policy: CompactionPolicy::default(),
            inline_pack_threshold_bytes: DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES,
            max_body_bytes,
        })
    }

    /// Builds the core [`ComputeContext`] passed into [`prusik_core::compute`]
    /// executors.
    pub fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects),
            meta: Arc::clone(&self.meta),
            registry: Arc::clone(&self.registry),
            http: Arc::clone(&self.http),
            clock: Arc::clone(&self.clock),
            entropy: Arc::clone(&self.entropy),
            compaction_policy: self.compaction_policy,
            inline_pack_threshold_bytes: self.inline_pack_threshold_bytes,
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

fn wire_error_response(err: &WireError) -> Response {
    let mut builder = Response::builder()
        .status(err.status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(secs) = err.retry_after_secs {
        builder = builder.header(header::RETRY_AFTER, secs);
    }

    builder
        .body(Body::from(err.to_json_bytes()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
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
            wire_error_response(&WireError::request_too_large(format!(
                "compute request body exceeds {} byte limit",
                state.max_body_bytes
            )))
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
        "version": format!("knot {KNOT_VERSION}"),
        "mode": "compute-only",
    }))
}

/// Builds a standalone Axum [`Router`] exposing the `/_internal/compute/*`
/// endpoints.
pub fn compute_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/_internal/compute/ingest-pack", post(handle_ingest_pack))
        .route("/_internal/compute/receive-pack", post(handle_receive_pack))
        .route("/_internal/compute/compact", post(handle_compact))
        .route("/_internal/compute/read", post(handle_heavy_read))
        .route("/_internal/compute/remote-sync", post(handle_remote_sync))
        .with_state(state)
}

/// Builds an Axum [`Router`] for `--compute-only` deployments exposing ONLY
/// `GET /xrpc/_health` and `POST /_internal/compute/*` (no public knot routes
/// and no `subscribeRepos` WebSockets).
pub fn compute_only_router(state: Arc<ComputeServerState>) -> Router {
    Router::new()
        .route("/xrpc/_health", get(handle_compute_health))
        .merge(compute_router(state))
        .layer(TraceLayer::new_for_http())
}

/// Serves `state` in `--compute-only` mode on `listener` until `shutdown`
/// resolves, mounting only `GET /xrpc/_health` and `POST /_internal/compute/*`
/// with no background outbox or compaction sweepers.
pub async fn serve_compute_only<F>(
    listener: tokio::net::TcpListener,
    state: Arc<ComputeServerState>,
    shutdown: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let app = compute_only_router(state);
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

/// Axum handler for `POST /_internal/compute/ingest-pack`.
pub async fn handle_ingest_pack(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyIngestRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_ingest_pack(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

/// Axum handler for `POST /_internal/compute/receive-pack`.
///
/// Accepts a raw (or `Content-Encoding: gzip`) Git Smart HTTP
/// `git-receive-pack` stream alongside `X-Prusik-Repo-Did`,
/// `X-Prusik-Object-Format`, optional `X-Prusik-Snapshot-Key`, and optional
/// `X-Prusik-Limits` headers.
pub async fn handle_receive_pack(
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
        return wire_error_response(&WireError::request_too_large(format!(
            "receive-pack body exceeds {} byte limit",
            state.max_body_bytes
        )));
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
            Err(err) => return wire_error_response(&WireError::from(err)),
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
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

/// Axum handler for `POST /_internal/compute/compact`.
pub async fn handle_compact(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: CompactionRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_compact(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

/// Axum handler for `POST /_internal/compute/read`.
pub async fn handle_heavy_read(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: HeavyReadRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_heavy_read(&state.context(), payload).await {
        Ok((content_type, bytes)) => {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            if let Ok(val) = HeaderValue::from_str(content_type) {
                resp.headers_mut().insert(header::CONTENT_TYPE, val);
            }

            resp
        }
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

/// Axum handler for `POST /_internal/compute/remote-sync`.
pub async fn handle_remote_sync(
    State(state): State<Arc<ComputeServerState>>,
    req: Request,
) -> Response {
    let payload: RemoteSyncRequest = match read_json_body(&state, req).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match execute_remote_sync(&state.context(), payload).await {
        Ok(summary) => json_ok_response(&summary),
        Err(err) => wire_error_response(&err.into_wire()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use prusik_git::{
        UploadPackRequest, V2FetchResponseOpts, advertise_upload_pack_v2, format_ls_refs_response,
        format_v2_fetch_response, parse_upload_pack_request, unpack_pack, write_pack_from_objects,
    };
    use prusik_ports::{
        ComputeOffload, HeavyReadKind, HostedRepo, PackMeta, PackState, PortError, PushCommitTx,
        RefSnapshot, RefUpdate, RemoteSyncAuth, RemoteSyncKind, RemoteSyncRequest,
    };
    use prusik_testutil::git_fixtures::{compute_object_oid, make_commit, make_tag, make_tree};
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, RefName,
        RefTransition, RepoName, RepoRkey, Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use crate::{HttpComputeOffload, ObjectStoreAdapter};

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Arc::new(SqliteRepoMetaStore::in_memory()),
            registry: Arc::new(SqliteRegistryStore::in_memory().unwrap()),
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
            inline_pack_threshold_bytes: DEFAULT_COMPUTE_INLINE_PACK_THRESHOLD_BYTES,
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
    async fn http_compute_offload_client_roundtrips_ingest_read_and_remote_sync() {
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
        state.meta.create_repo(repo.clone()).await.unwrap();
        state.registry.register_repo(repo.clone()).await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = compute_router(Arc::clone(&state));
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = Url::parse(&format!("http://{addr}")).unwrap();
        let client = HttpComputeOffload::new(base_url, "top-secret-key").unwrap();
        assert!(!format!("{client:?}").contains("top-secret-key"));

        // 1. Offloaded pack ingestion persists pack to shared ObjectStore and
        //    returns indexed objects + commits.
        let fmt = ObjectFormat::Sha1;
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(fmt, ObjectKind::Blob, blob);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(fmt, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "initial compute commit\n");
        let commit_oid = compute_object_oid(fmt, ObjectKind::Commit, &commit);
        let tag = make_tag(
            commit_oid,
            ObjectKind::Commit,
            "v1.0",
            Some(("Alice", "alice@example.com", 1_700_000_050, "+0000")),
            "release v1.0\n",
        );
        let tag_oid = compute_object_oid(fmt, ObjectKind::Tag, &tag);
        let (pack_bytes, _) = write_pack_from_objects(
            fmt,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
                (ObjectKind::Tag, &tag),
            ],
        )
        .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: fmt,
                staging_key: None,
                pack_bytes: Some(pack_bytes.clone()),
                ref_commands: Vec::new(),
                limits: PackLimits::native_default(),
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 4);
        assert_eq!(summary.objects.len(), 4);
        assert_eq!(summary.commits.len(), 1);
        assert_eq!(summary.commits[0].oid, commit_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        // Commit ingested pack into repo meta so `run_heavy_read` resolves it.
        state
            .meta
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: commit_oid },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: summary.pack_id.clone(),
                        level: 0,
                        byte_size: summary.byte_size,
                        object_count: summary.object_count,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_700_000_000,
                    }),
                    objects: summary.objects.clone(),
                    commits: summary.commits.clone(),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        // 2. `run_heavy_read` streams a valid gzipped archive and packfile.
        let archive_stream = client
            .run_heavy_read(HeavyReadRequest {
                repo_did: repo.did.clone(),
                object_format: fmt,
                kind: HeavyReadKind::Archive {
                    commit: commit_oid,
                    format: "tar.gz".to_owned(),
                    prefix: Some("demo/".to_owned()),
                },
                max_response_bytes: Some(1024 * 1024),
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        let archive_bytes =
            prusik_ports::object_store::collect_bounded(archive_stream, 1024 * 1024)
                .await
                .unwrap();
        assert!(archive_bytes.starts_with(&[0x1f, 0x8b]));

        let upload_stream = client
            .run_heavy_read(HeavyReadRequest {
                repo_did: repo.did.clone(),
                object_format: fmt,
                kind: HeavyReadKind::UploadPack {
                    wants: vec![commit_oid],
                    haves: Vec::new(),
                    filter: None,
                    deepen: None,
                },
                max_response_bytes: Some(1024 * 1024),
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        let fetched_pack = prusik_ports::object_store::collect_bounded(upload_stream, 1024 * 1024)
            .await
            .unwrap();
        let unpacked_read = unpack_pack(&fetched_pack, fmt, PackLimits::native_default()).unwrap();
        assert!(unpacked_read.iter().any(|o| o.oid == blob_oid));

        // 3. `run_remote_sync` fetches from a real local Git Smart HTTP v2
        //    server, forwards Bearer auth, indexes commits/objects, and
        //    persists the pack into the shared ObjectStore.
        let mut remote_refs = BTreeMap::new();
        remote_refs.insert(RefName::new("refs/heads/main").unwrap(), commit_oid);
        remote_refs.insert(RefName::new("refs/tags/v1.0").unwrap(), tag_oid);
        let mut peeled = BTreeMap::new();
        peeled.insert(RefName::new("refs/tags/v1.0").unwrap(), commit_oid);
        let remote_snapshot = Arc::new(RefSnapshot {
            default_branch: BranchName::new("main").unwrap(),
            refs: remote_refs,
        });
        let remote_peeled = Arc::new(peeled);
        let remote_pack = pack_bytes;
        let seen_auth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));

        let seen_auth_info = Arc::clone(&seen_auth);
        let seen_auth_up = Arc::clone(&seen_auth);
        let snap_up = Arc::clone(&remote_snapshot);
        let peeled_up = Arc::clone(&remote_peeled);
        let origin_app = Router::new()
            .route(
                "/origin.git/info/refs",
                get(move |headers: HeaderMap| {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen_auth_info.lock().unwrap().push(auth);
                    let body = advertise_upload_pack_v2(fmt, None);
                    async move { (StatusCode::OK, body) }
                }),
            )
            .route(
                "/origin.git/git-upload-pack",
                post(move |headers: HeaderMap, body: Bytes| {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen_auth_up.lock().unwrap().push(auth);
                    let req = parse_upload_pack_request(&body, fmt).unwrap();
                    let resp = match req {
                        UploadPackRequest::V2LsRefs(ls) => {
                            format_ls_refs_response(&ls, &snap_up, &peeled_up)
                        }
                        UploadPackRequest::V2Fetch(_) => {
                            format_v2_fetch_response(&V2FetchResponseOpts::default(), &remote_pack)
                        }
                        UploadPackRequest::V2ObjectInfo(_) | UploadPackRequest::V1(_) => {
                            panic!("expected protocol v2 ls-refs or fetch")
                        }
                    };
                    async move { (StatusCode::OK, resp) }
                }),
            );
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let _ = axum::serve(origin_listener, origin_app).await;
        });

        let sync_repo_did = RepoDid::new("did:plc:remotesyncrepo").unwrap();
        let sync_summary = client
            .run_remote_sync(RemoteSyncRequest {
                repo_did: sync_repo_did,
                source_url: format!("http://{origin_addr}/origin.git"),
                kind: RemoteSyncKind::Import,
                object_format: Some(fmt),
                auth: RemoteSyncAuth::Bearer {
                    token: "remote-sync-secret".to_owned(),
                },
                ref_prefixes: Vec::new(),
                limits: PackLimits::native_default(),
            })
            .await
            .unwrap();
        assert_eq!(sync_summary.object_format, fmt);
        assert_eq!(
            sync_summary.default_branch,
            Some(BranchName::new("main").unwrap())
        );
        assert_eq!(
            sync_summary
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&commit_oid)
        );
        assert_eq!(
            sync_summary
                .refs
                .get(&RefName::new("refs/tags/v1.0").unwrap()),
            Some(&tag_oid)
        );
        let synced_pack = sync_summary.pack.expect("remote sync produced pack");
        assert_eq!(synced_pack.object_count, 4);
        assert_eq!(synced_pack.commits.len(), 1);
        assert_eq!(synced_pack.commits[0].oid, commit_oid);
        let synced_key = synced_pack
            .pack_key
            .as_deref()
            .expect("pack_key persisted in ObjectStore");
        let stored_pack = state
            .objects
            .get(synced_key)
            .await
            .unwrap()
            .expect("synced pack exists in shared ObjectStore");
        let unpacked_sync = unpack_pack(&stored_pack, fmt, PackLimits::native_default()).unwrap();
        assert_eq!(unpacked_sync.len(), 4);
        assert!(unpacked_sync.iter().any(|o| o.oid == blob_oid));
        assert!(unpacked_sync.iter().any(|o| o.oid == commit_oid));
        assert!(unpacked_sync.iter().any(|o| o.oid == tag_oid));
        {
            let auth_headers = seen_auth.lock().unwrap();
            assert!(!auth_headers.is_empty());
            assert!(
                auth_headers
                    .iter()
                    .all(|h| h.as_deref() == Some("Bearer remote-sync-secret"))
            );
        }

        // 4. Bad client secret is rejected with PortError::Unauthorized and
        //    unauthenticated `/_internal/compute/receive-pack` returns 401.
        let bad_client =
            HttpComputeOffload::new(Url::parse(&format!("http://{addr}")).unwrap(), "wrong")
                .unwrap();
        let err = bad_client
            .run_compaction(CompactionRequest {
                repo_did: repo.did.clone(),
                object_format: None,
                extra_roots: Vec::new(),
                inline_threshold_bytes: None,
                retire_grace_secs: None,
                git_snapshot: None,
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

        origin_task.abort();
        server_task.abort();
    }
}
