//! Thin Axum transport handlers for `/_internal/compute/*` delegating domain
//! execution to [`prusik_core::compute`].
//!
//! Powers split-compute topologies including Cloudflare Containers, Google
//! Cloud Run, AWS Lambda, and self-hosted dedicated compute workers.

use std::str::FromStr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_core::compute::{
    ComputeContext, execute_compact, execute_heavy_read, execute_ingest_pack, execute_receive_pack,
    execute_remote_sync,
};
use prusik_git::{CompactionPolicy, gunzip_bounded};
use prusik_ports::{
    Clock, CompactionRequest, Entropy, HeavyIngestRequest, HeavyReadRequest, HttpClient,
    ObjectStore, RegistryStore, RemoteSyncRequest, RepoMetaStore,
};
use prusik_types::{ObjectFormat, PackLimits, RepoDid, WireError, constant_time_eq};
use serde::Serialize;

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
    use prusik_git::{compute_object_oid, write_pack_from_objects};
    use prusik_ports::{ComputeOffload, HostedRepo, PortError};
    use prusik_types::{
        AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, RepoName, RepoRkey,
        Visibility,
    };
    use tokio::net::TcpListener;
    use tower::ServiceExt;
    use url::Url;

    use super::*;
    use crate::{
        HttpComputeOffload, HttpLimits, ObjectStoreAdapter, OsEntropy, ReqwestHttpClient,
        SqliteRegistryStore, SqliteRepoMetaStore, SystemClock,
    };

    fn test_compute_state(secret: Option<&str>) -> Arc<ComputeServerState> {
        Arc::new(ComputeServerState {
            objects: Arc::new(ObjectStoreAdapter::in_memory()),
            meta: Arc::new(SqliteRepoMetaStore::in_memory()),
            registry: Arc::new(SqliteRegistryStore::in_memory().unwrap()),
            http: Arc::new(ReqwestHttpClient::new(HttpLimits::default()).unwrap()),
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
    async fn http_compute_offload_client_roundtrips_ingest_and_read() {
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

        // Build a valid single-blob pack and offload ingestion.
        let blob = b"hello offloaded compute!\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob);
        let (pack_bytes, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, blob.as_slice())])
                .unwrap();

        let summary = client
            .ingest_heavy_pack(HeavyIngestRequest {
                repo_did: repo.did.clone(),
                object_format: ObjectFormat::Sha1,
                staging_key: None,
                pack_bytes: Some(pack_bytes),
                ref_commands: Vec::new(),
                limits: PackLimits::native_default(),
                git_snapshot: None,
                snapshot_key: None,
            })
            .await
            .unwrap();
        assert_eq!(summary.object_count, 1);
        assert_eq!(summary.objects.len(), 1);
        assert_eq!(summary.objects[0].oid, blob_oid);
        let stored_key = summary.pack_key.as_deref().unwrap();
        assert!(state.objects.head(stored_key).await.unwrap().is_some());

        // Bad client secret is rejected with PortError::Unauthorized.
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

        // `/_internal/compute/receive-pack` rejects unauthenticated calls.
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
