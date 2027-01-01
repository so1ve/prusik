//! Backend abstraction (`SshBackend`) shared between embedded `prusik serve`
//! (`InProcessSshBackend`) and standalone `prusik ssh-gateway`
//! (`HttpSshBackend`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik_atproto::{AtprotoError, IdentityCache, ResolvedIdentity, SshPublicKey};
use prusik_core::{
    CoreRequest, KnotService, ResolvedCoreBody, resolve_core_body, resolve_ssh_repo_access,
};
use prusik_ports::{ByteStream, Clock, HttpClient, PortError, portable_async_trait};
use prusik_protocol::ssh::{
    SSH_REPO_ACCESS_ENDPOINT, SSH_REPO_ACCESS_TOKEN_TTL_SECS, SSH_TRANSFER_TOKEN_TTL_SECS,
    SshGatewayClaims, SshRepoAccessQuery, SshRepoAccessResponse, sign_ssh_gateway_token,
};
use prusik_protocol::xrpc::encode_query_str;
use prusik_types::AccountDid;
use url::Url;

use crate::SshError;
use crate::identity::{IdentityKeyResolver, OwnerClaim};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(120);
const REPO_ACCESS_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_REPO_ACCESS_BODY_BYTES: usize = 1024 * 1024;

/// Errors returned by internal [`SshBackendOps`] operations.
#[derive(Debug, thiserror::Error)]
pub enum SshBackendError {
    #[error(transparent)]
    Identity(#[from] AtprotoError),
    #[error(transparent)]
    Port(#[from] PortError),
    #[error("upstream HTTP transport error: {0}")]
    Http(String),
    #[error("upstream returned unexpected HTTP {status}: {message}")]
    UpstreamStatus { status: u16, message: String },
    #[error("request or response body exceeds {limit} byte limit")]
    BodyTooLarge { limit: usize },
    #[error("failed to decode upstream response: {0}")]
    Decode(String),
}

/// Request or response body carried across [`SshBackend`], supporting both
/// eager bytes and chunked async streaming for large pushes and LFS objects.
pub enum BackendHttpBody {
    Bytes(Bytes),
    Stream(ByteStream),
}

impl fmt::Debug for BackendHttpBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bytes(bytes) => f
                .debug_tuple("BackendHttpBody::Bytes")
                .field(&bytes.len())
                .finish(),
            Self::Stream(_) => f.write_str("BackendHttpBody::Stream(..)"),
        }
    }
}

impl BackendHttpBody {
    pub fn empty() -> Self {
        Self::Bytes(Bytes::new())
    }

    /// Collects the body into contiguous [`Bytes`], rejecting payloads larger
    /// than `max_bytes`.
    pub async fn into_bytes(self, max_bytes: usize) -> Result<Bytes, SshBackendError> {
        match self {
            Self::Bytes(bytes) => {
                if bytes.len() > max_bytes {
                    return Err(SshBackendError::BodyTooLarge { limit: max_bytes });
                }

                Ok(bytes)
            }
            Self::Stream(mut stream) => {
                let mut buf = Vec::new();
                while let Some(chunk) = stream.next().await {
                    let chunk = chunk?;
                    if buf.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(SshBackendError::BodyTooLarge { limit: max_bytes });
                    }
                    buf.extend_from_slice(&chunk);
                }

                Ok(Bytes::from(buf))
            }
        }
    }

    /// Converts the body into a [`ByteStream`].
    pub fn into_stream(self) -> ByteStream {
        match self {
            Self::Bytes(bytes) => {
                if bytes.is_empty() {
                    Box::pin(futures::stream::empty())
                } else {
                    Box::pin(futures::stream::once(async move { Ok(bytes) }))
                }
            }
            Self::Stream(stream) => stream,
        }
    }
}

/// Outbound Git Smart HTTP / Git LFS request executed against the Knot backend.
#[derive(Debug)]
pub struct BackendHttpRequest {
    pub method: Method,
    /// Absolute path and optional query string starting with `/` (e.g.
    /// `"/did:plc:abc/info/refs?service=git-upload-pack"`).
    pub path_and_query: String,
    pub headers: HeaderMap,
    pub body: BackendHttpBody,
}

impl BackendHttpRequest {
    pub fn new(method: Method, path_and_query: impl Into<String>, body: BackendHttpBody) -> Self {
        Self {
            method,
            path_and_query: path_and_query.into(),
            headers: HeaderMap::new(),
            body,
        }
    }

    pub fn get(path_and_query: impl Into<String>) -> Self {
        Self::new(Method::GET, path_and_query, BackendHttpBody::empty())
    }

    pub fn post(path_and_query: impl Into<String>, body: BackendHttpBody) -> Self {
        Self::new(Method::POST, path_and_query, body)
    }

    /// Sets an HTTP header with a validated [`HeaderValue`].
    pub fn with_header(mut self, name: http::HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Sets an HTTP header from a compile-time static ASCII string.
    ///
    /// Panics if `value` is not a valid HTTP header value.
    pub fn with_static_header(mut self, name: http::HeaderName, value: &'static str) -> Self {
        self.headers.insert(name, HeaderValue::from_static(value));
        self
    }
}

/// Direct external HTTP request used by `git-lfs-transfer` for presigned
/// S3/R2 object `PUT`/`GET` actions (never carries `PrusikSsh` auth).
#[derive(Debug)]
pub struct ExternalHttpRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: BackendHttpBody,
}

/// HTTP response returned by [`SshBackend::git_http_request`] or
/// [`SshBackend::external_http_request`].
#[derive(Debug)]
pub struct BackendHttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: BackendHttpBody,
}

impl BackendHttpResponse {
    pub fn header_str(&self, name: &http::HeaderName) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// Opaque SSH backend handle passed to [`crate::serve`], constructed from
/// [`InProcessSshBackend`] or [`HttpSshBackend`].
#[derive(Clone)]
pub struct SshBackend(Arc<dyn SshBackendOps>);

impl SshBackend {
    pub(crate) fn into_ops(self) -> Arc<dyn SshBackendOps> {
        self.0
    }

    #[cfg(test)]
    pub fn from_ops(ops: Arc<dyn SshBackendOps>) -> Self {
        Self(ops)
    }
}

impl From<InProcessSshBackend> for SshBackend {
    fn from(backend: InProcessSshBackend) -> Self {
        Self(Arc::new(backend))
    }
}

impl From<HttpSshBackend> for SshBackend {
    fn from(backend: HttpSshBackend) -> Self {
        Self(Arc::new(backend))
    }
}

/// Internal backend abstraction shared by embedded `prusik serve` and
/// standalone `prusik ssh-gateway`.
#[portable_async_trait]
pub trait SshBackendOps: Send + Sync + 'static {
    /// Public knot hostname shown in SSH greetings and diagnostics.
    fn knot_hostname(&self) -> &str;

    /// Optional per-request direct upload body limit enforced before spooling
    /// non-presigned LFS uploads.
    fn max_direct_upload_bytes(&self) -> Option<u64> {
        None
    }

    /// Resolves an ATProto DID or handle and returns its cached (30s TTL)
    /// authentication-capable PDS SSH public keys.
    async fn resolve_identity_and_keys(
        &self,
        claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError>;

    /// Resolves a DID document from cache (used for shell greetings).
    async fn resolve_identity_by_did(
        &self,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, SshBackendError>;

    /// Looks up repository visibility, owner, and active non-blocked
    /// collaborators for `git@` offered-key authorization.
    async fn repo_access(
        &self,
        seg1: &str,
        seg2: Option<&str>,
    ) -> Result<Option<SshRepoAccessResponse>, SshBackendError>;

    /// Executes a Git Smart HTTP or Git LFS transfer request against the knot,
    /// authenticating as `actor` when `Some`.
    async fn git_http_request(
        &self,
        actor: Option<&AccountDid>,
        req: BackendHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError>;

    /// Executes an external HTTP request (e.g. direct presigned R2/S3 LFS
    /// `PUT`/`GET`) without attaching any knot gateway credentials.
    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError>;
}

fn build_streaming_reqwest_client() -> Result<reqwest::Client, SshError> {
    reqwest::Client::builder()
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .read_timeout(UPSTREAM_READ_TIMEOUT)
        .no_gzip()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| SshError::InvalidConfig(format!("failed to build HTTP client: {err}")))
}

async fn execute_reqwest(
    client: &reqwest::Client,
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: BackendHttpBody,
    timeout: Option<Duration>,
) -> Result<BackendHttpResponse, SshBackendError> {
    let mut builder = client.request(method.clone(), url).headers(headers);
    if let Some(timeout) = timeout {
        builder = builder.timeout(timeout);
    }

    builder = match body {
        BackendHttpBody::Bytes(bytes) => {
            if bytes.is_empty() && !matches!(method, Method::POST | Method::PUT) {
                builder
            } else {
                builder.body(bytes)
            }
        }
        BackendHttpBody::Stream(stream) => builder.body(reqwest::Body::wrap_stream(stream)),
    };

    let resp = builder
        .send()
        .await
        .map_err(|err| SshBackendError::Http(err.to_string()))?;
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let resp_stream = resp
        .bytes_stream()
        .map_err(|err| PortError::Unavailable(err.to_string()));

    Ok(BackendHttpResponse {
        status,
        headers: resp_headers,
        body: BackendHttpBody::Stream(Box::pin(resp_stream)),
    })
}

/// In-process [`SshBackend`] embedded inside `prusik serve`, dispatching
/// directly to [`KnotService`] and its [`prusik_ports::ObjectStore`].
pub struct InProcessSshBackend {
    service: Arc<KnotService>,
    resolver: IdentityKeyResolver,
    external_client: reqwest::Client,
    max_body_bytes: usize,
}

impl InProcessSshBackend {
    pub fn new(service: Arc<KnotService>, max_body_bytes: usize) -> Result<Self, SshError> {
        let resolver = IdentityKeyResolver::new(
            Arc::clone(&service.identities),
            Arc::clone(&service.http),
            Arc::clone(&service.clock),
        );
        let external_client = build_streaming_reqwest_client()?;

        Ok(Self {
            service,
            resolver,
            external_client,
            max_body_bytes: max_body_bytes.max(1024),
        })
    }
}

#[portable_async_trait]
impl SshBackendOps for InProcessSshBackend {
    fn knot_hostname(&self) -> &str {
        &self.service.config.hostname
    }

    fn max_direct_upload_bytes(&self) -> Option<u64> {
        Some(self.max_body_bytes as u64)
    }

    async fn resolve_identity_and_keys(
        &self,
        claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError> {
        Ok(self.resolver.resolve_identity_and_keys(claim).await?)
    }

    async fn resolve_identity_by_did(
        &self,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, SshBackendError> {
        Ok(self.resolver.resolve_identity_by_did(did).await?)
    }

    async fn repo_access(
        &self,
        seg1: &str,
        seg2: Option<&str>,
    ) -> Result<Option<SshRepoAccessResponse>, SshBackendError> {
        resolve_ssh_repo_access(&self.service, seg1, seg2)
            .await
            .map_err(|err| SshBackendError::UpstreamStatus {
                status: err.status().as_u16(),
                message: err.message().to_owned(),
            })
    }

    async fn git_http_request(
        &self,
        actor: Option<&AccountDid>,
        req: BackendHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        let body_bytes = req.body.into_bytes(self.max_body_bytes).await?;
        let mut core_req =
            CoreRequest::from_path_and_query(req.method, &req.path_and_query, body_bytes);
        core_req.headers = req.headers;

        let resp = self.service.handle_ssh_transfer(actor, core_req).await;
        let is_object_range = matches!(resp.body, prusik_core::CoreBody::ObjectRange { .. });
        let body = match resolve_core_body(
            resp.body,
            self.service.objects.as_ref(),
            "unexpected compute stream response in native SSH backend",
        )
        .await
        {
            Ok(ResolvedCoreBody::Bytes(bytes)) => BackendHttpBody::Bytes(bytes),
            Ok(ResolvedCoreBody::Stream(stream)) => BackendHttpBody::Stream(stream),
            Err(err) if is_object_range && err.status() == StatusCode::NOT_FOUND => {
                return Ok(BackendHttpResponse {
                    status: StatusCode::NOT_FOUND,
                    headers: HeaderMap::new(),
                    body: BackendHttpBody::empty(),
                });
            }
            Err(err) => {
                return Err(SshBackendError::UpstreamStatus {
                    status: err.status().as_u16(),
                    message: err.message().to_owned(),
                });
            }
        };

        Ok(BackendHttpResponse {
            status: resp.status,
            headers: resp.headers,
            body,
        })
    }

    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        execute_reqwest(
            &self.external_client,
            req.method,
            req.url,
            req.headers,
            req.body,
            None,
        )
        .await
    }
}

/// Remote HTTPS [`SshBackend`] used by stateless `prusik ssh-gateway`, signing
/// internal `Authorization: PrusikSsh ...` HMAC-SHA256 tokens and streaming
/// Git/LFS bodies directly to the upstream Knot (Cloudflare Worker /
/// `prusik serve`).
pub struct HttpSshBackend {
    upstream_url: Url,
    knot_hostname: String,
    gateway_secret: String,
    client: reqwest::Client,
    resolver: IdentityKeyResolver,
    clock: Arc<dyn Clock>,
}

impl HttpSshBackend {
    /// Creates an [`HttpSshBackend`] pointing at `upstream_url`, using
    /// `plc_url`, `identity_http`, and `clock` for ATProto identity and PDS SSH
    /// key resolution.
    pub fn new(
        upstream_url: Url,
        gateway_secret: impl Into<String>,
        plc_url: Url,
        identity_http: Arc<dyn HttpClient>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SshError> {
        if !matches!(upstream_url.scheme(), "http" | "https") || !upstream_url.has_host() {
            return Err(SshError::InvalidConfig(format!(
                "upstream URL must be http:// or https:// with a host, got {upstream_url}"
            )));
        }

        let gateway_secret = gateway_secret.into();
        if gateway_secret.trim().is_empty() {
            return Err(SshError::InvalidConfig(
                "SSH gateway secret must not be empty".to_owned(),
            ));
        }

        let knot_hostname = upstream_url.host_str().unwrap_or("knot").to_owned();
        let identities = Arc::new(IdentityCache::new(plc_url, Arc::clone(&clock)));
        let resolver = IdentityKeyResolver::new(identities, identity_http, Arc::clone(&clock));
        let client = build_streaming_reqwest_client()?;

        Ok(Self {
            upstream_url,
            knot_hostname,
            gateway_secret,
            client,
            resolver,
            clock,
        })
    }

    fn build_upstream_url(&self, path_and_query: &str) -> Url {
        let (path, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };

        let mut url = self.upstream_url.clone();
        let base_path = url.path().trim_end_matches('/');
        let rel_path = path.trim_start_matches('/');
        url.set_path(&format!("{base_path}/{rel_path}"));
        url.set_query(query);
        url.set_fragment(None);

        url
    }
}

#[portable_async_trait]
impl SshBackendOps for HttpSshBackend {
    fn knot_hostname(&self) -> &str {
        &self.knot_hostname
    }

    async fn resolve_identity_and_keys(
        &self,
        claim: &OwnerClaim,
    ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError> {
        Ok(self.resolver.resolve_identity_and_keys(claim).await?)
    }

    async fn resolve_identity_by_did(
        &self,
        did: &AccountDid,
    ) -> Result<ResolvedIdentity, SshBackendError> {
        Ok(self.resolver.resolve_identity_by_did(did).await?)
    }

    async fn repo_access(
        &self,
        seg1: &str,
        seg2: Option<&str>,
    ) -> Result<Option<SshRepoAccessResponse>, SshBackendError> {
        let query = encode_query_str(&SshRepoAccessQuery {
            seg1: seg1.to_owned(),
            seg2: seg2.map(str::to_owned),
        });
        let url = self.build_upstream_url(&format!("{SSH_REPO_ACCESS_ENDPOINT}?{query}"));

        let exp = self
            .clock
            .now_unix_seconds()
            .saturating_add(SSH_REPO_ACCESS_TOKEN_TTL_SECS);
        let auth =
            sign_ssh_gateway_token(&self.gateway_secret, &SshGatewayClaims::RepoAccess { exp });

        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&auth)
                .map_err(|err| SshBackendError::Http(format!("invalid gateway token: {err}")))?,
        );

        let resp = execute_reqwest(
            &self.client,
            Method::GET,
            url,
            headers,
            BackendHttpBody::empty(),
            Some(REPO_ACCESS_TIMEOUT),
        )
        .await?;

        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let bytes = resp.body.into_bytes(MAX_REPO_ACCESS_BODY_BYTES).await?;
        if !resp.status.is_success() {
            return Err(SshBackendError::UpstreamStatus {
                status: resp.status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }

        let parsed: SshRepoAccessResponse = serde_json::from_slice(&bytes)
            .map_err(|err| SshBackendError::Decode(err.to_string()))?;

        Ok(Some(parsed))
    }

    async fn git_http_request(
        &self,
        actor: Option<&AccountDid>,
        req: BackendHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        let url = self.build_upstream_url(&req.path_and_query);
        let mut headers = req.headers;
        headers.remove(header::AUTHORIZATION);
        headers.remove(header::HOST);

        if let Some(sub) = actor {
            let exp = self
                .clock
                .now_unix_seconds()
                .saturating_add(SSH_TRANSFER_TOKEN_TTL_SECS);
            let token = sign_ssh_gateway_token(
                &self.gateway_secret,
                &SshGatewayClaims::Transfer {
                    sub: sub.clone(),
                    exp,
                },
            );
            let val = HeaderValue::from_str(&token)
                .map_err(|err| SshBackendError::Http(format!("invalid gateway token: {err}")))?;
            headers.insert(header::AUTHORIZATION, val);
        }

        execute_reqwest(&self.client, req.method, url, headers, req.body, None).await
    }

    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        execute_reqwest(
            &self.client,
            req.method,
            req.url,
            req.headers,
            req.body,
            None,
        )
        .await
    }
}

#[cfg(test)]
pub mod test_support {
    use std::future::Future;
    use std::pin::Pin;

    use super::*;

    type HttpHandler = Box<
        dyn Fn(
                Option<AccountDid>,
                BackendHttpRequest,
            )
                -> Pin<Box<dyn Future<Output = Result<BackendHttpResponse, SshBackendError>> + Send>>
            + Send
            + Sync,
    >;

    pub struct StubSshBackend {
        pub repo_access: Option<SshRepoAccessResponse>,
        pub on_git_http: HttpHandler,
    }

    #[portable_async_trait]
    impl SshBackendOps for StubSshBackend {
        fn knot_hostname(&self) -> &'static str {
            "stub.test"
        }

        async fn resolve_identity_and_keys(
            &self,
            _claim: &OwnerClaim,
        ) -> Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError> {
            unreachable!()
        }

        async fn resolve_identity_by_did(
            &self,
            _did: &AccountDid,
        ) -> Result<ResolvedIdentity, SshBackendError> {
            unreachable!()
        }

        async fn repo_access(
            &self,
            _seg1: &str,
            _seg2: Option<&str>,
        ) -> Result<Option<SshRepoAccessResponse>, SshBackendError> {
            Ok(self.repo_access.clone())
        }

        async fn git_http_request(
            &self,
            actor: Option<&AccountDid>,
            req: BackendHttpRequest,
        ) -> Result<BackendHttpResponse, SshBackendError> {
            (self.on_git_http)(actor.cloned(), req).await
        }

        async fn external_http_request(
            &self,
            _req: ExternalHttpRequest,
        ) -> Result<BackendHttpResponse, SshBackendError> {
            unreachable!()
        }
    }
}

#[cfg(test)]
mod tests {
    use prusik_atproto::K256Signer;
    use prusik_core::{KnotConfig, KnotPorts};
    use prusik_git::{
        DEFAULT_INLINE_PACK_THRESHOLD_BYTES, V2FetchResponseOpts, format_v2_fetch_response,
        pack_object_key, write_delim, write_flush, write_str,
    };
    use prusik_ports::{
        FirehoseHub, HostedRepo, ObjectStore, PackIndex, PackMeta, PackState, PushCommitTx,
        PushPack, PutOptions, RefUpdate, RegistryStore, RepoMetaStore,
    };
    use prusik_testutil::git_fixtures::{compute_object_oid, make_commit, make_tree};
    use prusik_testutil::{
        ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
        write_pack_from_objects,
    };
    use prusik_types::{
        BranchName, ContributionPolicy, ObjectFormat, ObjectKind, RefName, RefTransition, RepoDid,
        RepoName, RepoRkey, Sha256Digest, Tid, UnixSeconds, Visibility,
    };

    use super::*;

    struct NoopFirehose;

    #[portable_async_trait]
    impl FirehoseHub for NoopFirehose {
        async fn deliver_public_frame(
            &self,
            _repo: &RepoDid,
            _rev: &Tid,
            _frame_bytes: Bytes,
        ) -> Result<i64, PortError> {
            Ok(1)
        }
    }

    async fn test_in_process_backend(
        seed: u64,
        repo_did: &str,
    ) -> (
        InProcessSshBackend,
        Arc<MemObjectStore>,
        Arc<MemRepoMetaStore>,
        RepoDid,
    ) {
        let objects = Arc::new(MemObjectStore::new());
        let meta = Arc::new(MemRepoMetaStore::default());
        let registry = Arc::new(MemRegistry::default());
        let repo_did = RepoDid::new(repo_did).unwrap();

        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner: AccountDid::new("did:plc:alice1234567890").unwrap(),
            rkey: RepoRkey::new("demo").unwrap(),
            name: RepoName::new("demo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::default(),
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: UnixSeconds(1_700_000_000),
        };
        meta.add_repo(hosted.clone());
        registry.register_repo(hosted).await.unwrap();

        let service = Arc::new(
            KnotService::new(
                KnotConfig::new("knot.test", Url::parse("https://knot.test").unwrap()),
                KnotPorts {
                    objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
                    meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                    registry,
                    firehose: Arc::new(NoopFirehose),
                    http: Arc::new(MockHttpClient::new()),
                    clock: Arc::new(ManualClock::new(1_700_000_000_000_000)),
                    entropy: Arc::new(SeededEntropy::new(seed)),
                    signer: Arc::new(K256Signer::from_slice(&[seed as u8 + 6; 32]).unwrap()),
                },
            )
            .unwrap(),
        );
        let backend = InProcessSshBackend::new(service, 1024 * 1024).unwrap();

        (backend, objects, meta, repo_did)
    }

    #[tokio::test]
    async fn in_process_backend_streams_object_ranges_and_maps_missing_to_404() {
        let (backend, objects, meta, repo_did) =
            test_in_process_backend(1, "did:plc:repo12345678901").await;

        let payload = b"0123456789abcdef";
        let digest = Sha256Digest::hash(payload);
        let obj_key = format!("lfs/{repo_did}/{}", digest.to_hex());
        objects
            .put(&obj_key, Bytes::from_static(payload), PutOptions::default())
            .await
            .unwrap();
        meta.record_lfs_object(&repo_did, digest, payload.len() as u64)
            .await
            .unwrap();

        let path = format!("/{repo_did}/info/lfs/objects/{}", digest.to_hex());
        for (range, expected_status, expected_body) in [
            (None, StatusCode::OK, &payload[..]),
            (
                Some("bytes=4-9"),
                StatusCode::PARTIAL_CONTENT,
                &b"456789"[..],
            ),
            (
                Some("bytes=10-"),
                StatusCode::PARTIAL_CONTENT,
                &b"abcdef"[..],
            ),
        ] {
            let mut req = BackendHttpRequest::get(&path);
            if let Some(r) = range {
                req = req.with_static_header(header::RANGE, r);
            }

            let resp = backend.git_http_request(None, req).await.unwrap();
            assert_eq!(resp.status, expected_status);
            assert!(matches!(resp.body, BackendHttpBody::Stream(_)));
            assert_eq!(
                resp.body.into_bytes(1024).await.unwrap().as_ref(),
                expected_body
            );
        }

        objects.delete_batch(&[obj_key]).await.unwrap();
        assert_eq!(
            backend
                .git_http_request(None, BackendHttpRequest::get(&path))
                .await
                .unwrap()
                .status,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn in_process_backend_streams_clean_git_pack_stream_and_maps_missing_to_404() {
        let (backend, objects, meta, repo_did) =
            test_in_process_backend(2, "did:plc:repopack123456789").await;

        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut blob = vec![0u8; 72 * 1024];
        for b in &mut blob {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xff) as u8;
        }

        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &blob);
        let tree = make_tree(&[("100644", "big.bin", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_700_000_000, "clean pack commit\n");
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let (raw_pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob.as_slice()),
                (ObjectKind::Tree, &tree),
                (ObjectKind::Commit, &commit),
            ],
        );
        assert!(raw_pack.len() as u64 > DEFAULT_INLINE_PACK_THRESHOLD_BYTES);

        let pack_id = "l1-clean-ssh".to_owned();
        let pack_key = pack_object_key(&repo_did, &pack_id);
        objects
            .put(&pack_key, raw_pack.clone(), PutOptions::default())
            .await
            .unwrap();
        meta.commit_push(
            &repo_did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: commit_oid },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id,
                        level: 1,
                        byte_size: raw_pack.len() as u64,
                        object_count: 3,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: UnixSeconds(1_700_000_000),
                        clean: true,
                    },
                    index: PackIndex::Inline {
                        objects: Vec::new(),
                        commits: Vec::new(),
                    },
                }),
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();

        let mut req_body = Vec::new();
        write_str(&mut req_body, "command=fetch\n").unwrap();
        write_delim(&mut req_body);
        write_str(&mut req_body, "ofs-delta\n").unwrap();
        write_str(&mut req_body, &format!("want {commit_oid}\n")).unwrap();
        write_str(&mut req_body, "done\n").unwrap();
        write_flush(&mut req_body);

        let mk_req = || {
            BackendHttpRequest::post(
                format!("/{repo_did}/git-upload-pack"),
                BackendHttpBody::Bytes(Bytes::from(req_body.clone())),
            )
            .with_static_header(
                header::CONTENT_TYPE,
                "application/x-git-upload-pack-request",
            )
            .with_static_header(http::HeaderName::from_static("git-protocol"), "version=2")
        };

        let resp = backend.git_http_request(None, mk_req()).await.unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert!(matches!(resp.body, BackendHttpBody::Stream(_)));
        let wire = resp.body.into_bytes(1024 * 1024).await.unwrap();
        assert_eq!(
            wire.as_ref(),
            format_v2_fetch_response(&V2FetchResponseOpts::default(), &raw_pack).as_slice()
        );

        objects.delete_batch(&[pack_key]).await.unwrap();
        assert!(matches!(
            backend.git_http_request(None, mk_req()).await.unwrap_err(),
            SshBackendError::UpstreamStatus { status: 404, .. }
        ));
    }

    #[test]
    fn http_ssh_backend_validates_upstream_url_and_secret() {
        let http: Arc<dyn HttpClient> = Arc::new(MockHttpClient::new());
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::new(1_700_000_000_000_000));
        let plc = Url::parse("https://plc.directory").unwrap();

        assert!(matches!(
            HttpSshBackend::new(
                Url::parse("ftp://knot.test").unwrap(),
                "secret",
                plc.clone(),
                Arc::clone(&http),
                Arc::clone(&clock)
            ),
            Err(SshError::InvalidConfig(_))
        ));
        assert!(matches!(
            HttpSshBackend::new(
                Url::parse("https://knot.test").unwrap(),
                "   ",
                plc.clone(),
                Arc::clone(&http),
                Arc::clone(&clock)
            ),
            Err(SshError::InvalidConfig(_))
        ));

        let ok = HttpSshBackend::new(
            Url::parse("https://knot.test").unwrap(),
            "secret",
            plc,
            http,
            clock,
        )
        .unwrap();

        assert_eq!(ok.knot_hostname(), "knot.test");
    }
}
