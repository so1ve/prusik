//! Backend abstraction (`SshBackend`) shared between embedded `prusik serve`
//! (`InProcessSshBackend`) and standalone `prusik ssh-gateway`
//! (`HttpSshBackend`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik_atproto::{AtprotoError, IdentityCache, ResolvedIdentity, SshPublicKey};
use prusik_core::domain::compute::{compute_context, execute_archive, execute_upload_pack};
use prusik_core::transport::format_xrpc_archive_response;
use prusik_core::transport::ssh_gateway::resolve_ssh_repo_access;
use prusik_core::transport::transfer::format_git_upload_archive_response;
use prusik_core::{ComputeStreamSpec, CoreBody, CoreRequest, CoreResponse, KnotService};
use prusik_ports::{ByteStream, Clock, HttpClient, PortError, portable_async_trait};
use prusik_protocol::ssh::{
    SSH_REPO_ACCESS_TOKEN_TTL_SECS, SSH_TRANSFER_TOKEN_TTL_SECS, SshGatewayClaims,
    SshRepoAccessResponse, sign_ssh_gateway_token,
};
use prusik_reads::{ArchiveFormat, GetArchiveParams};
use prusik_types::{AccountDid, PackLimits, Visibility, WireError};
use url::Url;

use crate::identity::{IdentityKeyResolver, OwnerClaim};

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Errors returned by [`SshBackend`] operations.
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
    #[error("invalid SSH backend configuration: {0}")]
    InvalidConfig(String),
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
    pub fn get(path_and_query: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path_and_query: path_and_query.into(),
            headers: HeaderMap::new(),
            body: BackendHttpBody::empty(),
        }
    }

    pub fn post(path_and_query: impl Into<String>, body: BackendHttpBody) -> Self {
        Self {
            method: Method::POST,
            path_and_query: path_and_query.into(),
            headers: HeaderMap::new(),
            body,
        }
    }

    pub fn put(path_and_query: impl Into<String>, body: BackendHttpBody) -> Self {
        Self {
            method: Method::PUT,
            path_and_query: path_and_query.into(),
            headers: HeaderMap::new(),
            body,
        }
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

/// Backend abstraction shared by embedded `prusik serve` and standalone
/// `prusik ssh-gateway`.
#[portable_async_trait]
pub trait SshBackend: Send + Sync + 'static {
    /// Public knot hostname shown in SSH greetings and diagnostics.
    fn knot_hostname(&self) -> &str;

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

fn build_streaming_reqwest_client() -> Result<reqwest::Client, SshBackendError> {
    reqwest::Client::builder()
        .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| {
            SshBackendError::InvalidConfig(format!("failed to build HTTP client: {err}"))
        })
}

async fn execute_reqwest(
    client: &reqwest::Client,
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: BackendHttpBody,
) -> Result<BackendHttpResponse, SshBackendError> {
    let mut builder = client.request(method.clone(), url).headers(headers);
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
    pub fn new(service: Arc<KnotService>, max_body_bytes: usize) -> Result<Self, SshBackendError> {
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
impl SshBackend for InProcessSshBackend {
    fn knot_hostname(&self) -> &str {
        &self.service.config.hostname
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
        let body = match resp.body {
            CoreBody::Bytes(bytes) => BackendHttpBody::Bytes(bytes),
            CoreBody::ObjectRange {
                key,
                offset,
                length,
            } => {
                let start = offset.unwrap_or(0);
                let end_exclusive = length.map(|len| start.saturating_add(len));
                match self
                    .service
                    .objects
                    .get_range_stream(&key, start, end_exclusive)
                    .await?
                {
                    Some(stream) => BackendHttpBody::Stream(stream),
                    None => {
                        return Ok(BackendHttpResponse {
                            status: StatusCode::NOT_FOUND,
                            headers: HeaderMap::new(),
                            body: BackendHttpBody::empty(),
                        });
                    }
                }
            }
            CoreBody::ComputeStream(spec) => {
                let snapshot_key = spec.snapshot_key().to_owned();
                let mut ctx = compute_context(&self.service);
                ctx.pack_limits = PackLimits::native_default();
                let computed = match *spec {
                    ComputeStreamSpec::UploadPack {
                        repo_did,
                        object_format,
                        snapshot_key: snap,
                        request_body_b64,
                    } => {
                        let req_bytes = BASE64_STANDARD
                            .decode(&request_body_b64)
                            .map_err(|err| SshBackendError::Decode(err.to_string()))?;
                        execute_upload_pack(&ctx, repo_did, object_format, Some(snap), &req_bytes)
                            .await
                            .map(|reply| BackendHttpResponse {
                                status: resp.status,
                                headers: resp.headers,
                                body: BackendHttpBody::Bytes(reply),
                            })
                    }
                    ComputeStreamSpec::Archive {
                        repo_did,
                        object_format,
                        snapshot_key: snap,
                        refspec,
                        prefix,
                        format,
                        git_wire,
                        visibility,
                        service_url,
                        if_none_match,
                        if_range,
                        range,
                    } => {
                        let parsed_fmt = if git_wire {
                            ArchiveFormat::parse_git(&format)
                        } else {
                            ArchiveFormat::parse_xrpc(&format)
                        };
                        match parsed_fmt {
                            Ok(fmt) => execute_archive(
                                &ctx,
                                repo_did.clone(),
                                object_format,
                                Some(snap),
                                GetArchiveParams {
                                    refspec,
                                    prefix,
                                    format: fmt,
                                    max_archive_bytes: None,
                                },
                            )
                            .await
                            .map(|archive| {
                                let core_resp = if git_wire {
                                    format_git_upload_archive_response(&archive.bytes)
                                } else {
                                    let mut synthetic_headers = HeaderMap::new();
                                    if let Some(val) = if_none_match.as_deref()
                                        && let Ok(hv) = HeaderValue::from_str(val)
                                    {
                                        synthetic_headers.insert(header::IF_NONE_MATCH, hv);
                                    }
                                    if let Some(val) = if_range.as_deref()
                                        && let Ok(hv) = HeaderValue::from_str(val)
                                    {
                                        synthetic_headers.insert(header::IF_RANGE, hv);
                                    }
                                    if let Some(val) = range.as_deref()
                                        && let Ok(hv) = HeaderValue::from_str(val)
                                    {
                                        synthetic_headers.insert(header::RANGE, hv);
                                    }
                                    let synthetic_req = CoreRequest {
                                        method: Method::GET,
                                        path: "/xrpc/org.tangled.git.getArchive".to_owned(),
                                        query: None,
                                        headers: synthetic_headers,
                                        body: Bytes::new(),
                                    };
                                    format_xrpc_archive_response(
                                        &synthetic_req,
                                        &repo_did,
                                        visibility.unwrap_or(Visibility::Private),
                                        service_url.as_deref().unwrap_or(""),
                                        archive,
                                    )
                                };
                                BackendHttpResponse {
                                    status: core_resp.status,
                                    headers: core_resp.headers,
                                    body: BackendHttpBody::Bytes(
                                        core_resp.body.into_bytes().unwrap_or_default(),
                                    ),
                                }
                            }),
                            Err(err) => Err(WireError::from(err)),
                        }
                    }
                };
                if let Err(del_err) = self
                    .service
                    .objects
                    .delete_batch(std::slice::from_ref(&snapshot_key))
                    .await
                {
                    tracing::warn!(
                        snapshot_key = %snapshot_key,
                        error = %del_err,
                        "failed to clean up staged compute snapshot after in-process SSH transfer"
                    );
                }
                return match computed {
                    Ok(response) => Ok(response),
                    Err(err) => {
                        let wire = CoreResponse::wire_error(&err);
                        Ok(BackendHttpResponse {
                            status: wire.status,
                            headers: wire.headers,
                            body: BackendHttpBody::Bytes(
                                wire.body.into_bytes().unwrap_or_default(),
                            ),
                        })
                    }
                };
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
    ) -> Result<Self, SshBackendError> {
        if !matches!(upstream_url.scheme(), "http" | "https") || !upstream_url.has_host() {
            return Err(SshBackendError::InvalidConfig(format!(
                "upstream URL must be http:// or https:// with a host, got {upstream_url}"
            )));
        }
        let gateway_secret = gateway_secret.into();
        if gateway_secret.trim().is_empty() {
            return Err(SshBackendError::InvalidConfig(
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

    fn build_upstream_url(&self, path_and_query: &str) -> Result<Url, SshBackendError> {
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

        Ok(url)
    }
}

#[portable_async_trait]
impl SshBackend for HttpSshBackend {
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
        let mut url = self.build_upstream_url("/_internal/ssh/repo-access")?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("seg1", seg1);
            if let Some(seg2) = seg2 {
                pairs.append_pair("seg2", seg2);
            }
        }

        let exp = self
            .clock
            .now_unix_seconds()
            .saturating_add(SSH_REPO_ACCESS_TOKEN_TTL_SECS);
        let auth =
            sign_ssh_gateway_token(&self.gateway_secret, &SshGatewayClaims::RepoAccess { exp });

        let resp = self
            .client
            .get(url)
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|err| SshBackendError::Http(err.to_string()))?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|err| SshBackendError::Http(err.to_string()))?;
        if !status.is_success() {
            return Err(SshBackendError::UpstreamStatus {
                status: status.as_u16(),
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
        let url = self.build_upstream_url(&req.path_and_query)?;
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
                .map_err(|err| SshBackendError::InvalidConfig(err.to_string()))?;
            headers.insert(header::AUTHORIZATION, val);
        }

        execute_reqwest(&self.client, req.method, url, headers, req.body).await
    }

    async fn external_http_request(
        &self,
        req: ExternalHttpRequest,
    ) -> Result<BackendHttpResponse, SshBackendError> {
        execute_reqwest(&self.client, req.method, req.url, req.headers, req.body).await
    }
}

#[cfg(test)]
mod tests {
    use prusik_atproto::K256Signer;
    use prusik_core::{KnotConfig, KnotPorts};
    use prusik_ports::{
        FirehoseHub, HostedRepo, ObjectStore, PutOptions, RegistryStore, RepoMetaStore,
    };
    use prusik_testutil::{
        ManualClock, MemObjectStore, MemRegistry, MemRepoMetaStore, MockHttpClient, SeededEntropy,
    };
    use prusik_types::{
        BranchName, ContributionPolicy, ObjectFormat, RepoDid, RepoName, RepoRkey, Sha256Digest,
        Tid, Visibility,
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

    #[tokio::test]
    async fn in_process_backend_streams_object_ranges_and_maps_missing_to_404() {
        let objects = Arc::new(MemObjectStore::new());
        let meta = Arc::new(MemRepoMetaStore::new());
        let registry = Arc::new(MemRegistry::new());
        let http = Arc::new(MockHttpClient::new());
        let clock = Arc::new(ManualClock::new(1_700_000_000_000_000));
        let entropy = Arc::new(SeededEntropy::new(1));
        let signer = Arc::new(K256Signer::from_slice(&[7u8; 32]).unwrap());

        let owner = AccountDid::new("did:plc:alice1234567890").unwrap();
        let repo_did = RepoDid::new("did:plc:repo12345678901").unwrap();
        let hosted = HostedRepo {
            did: repo_did.clone(),
            owner,
            rkey: RepoRkey::new("demo").unwrap(),
            name: RepoName::new("demo").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::default(),
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1_700_000_000,
        };
        meta.add_repo(hosted.clone());
        registry.register_repo(hosted).await.unwrap();

        let payload = b"0123456789abcdef";
        let digest = Sha256Digest::hash(payload);
        let oid = digest.to_hex();
        let obj_key = format!("lfs/{repo_did}/{oid}");
        objects
            .put(&obj_key, Bytes::from_static(payload), PutOptions::default())
            .await
            .unwrap();
        meta.record_lfs_object(&repo_did, &digest, payload.len() as u64)
            .await
            .unwrap();

        let service = Arc::new(
            KnotService::new(
                KnotConfig::new("knot.test", Url::parse("https://knot.test").unwrap()),
                KnotPorts {
                    objects: Arc::clone(&objects) as Arc<dyn ObjectStore>,
                    meta: Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
                    registry,
                    firehose: Arc::new(NoopFirehose),
                    http,
                    clock,
                    entropy,
                    signer,
                },
            )
            .unwrap(),
        );
        let backend = InProcessSshBackend::new(service, 1024 * 1024).unwrap();
        let path = format!("/{repo_did}/info/lfs/objects/{oid}");

        // Full GET streams entire payload.
        let full = backend
            .git_http_request(None, BackendHttpRequest::get(&path))
            .await
            .unwrap();
        assert_eq!(full.status, StatusCode::OK);
        assert!(matches!(full.body, BackendHttpBody::Stream(_)));
        assert_eq!(full.body.into_bytes(1024).await.unwrap().as_ref(), payload);

        // Bounded byte range returns 206 Partial Content stream.
        let partial = backend
            .git_http_request(
                None,
                BackendHttpRequest::get(&path).with_static_header(header::RANGE, "bytes=4-9"),
            )
            .await
            .unwrap();
        assert_eq!(partial.status, StatusCode::PARTIAL_CONTENT);
        assert!(matches!(partial.body, BackendHttpBody::Stream(_)));
        assert_eq!(
            partial.body.into_bytes(1024).await.unwrap().as_ref(),
            b"456789"
        );

        // Open-ended byte range streams suffix without buffering entire object.
        let suffix = backend
            .git_http_request(
                None,
                BackendHttpRequest::get(&path)
                    .with_header(header::RANGE, HeaderValue::from_static("bytes=10-")),
            )
            .await
            .unwrap();
        assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
        assert!(matches!(suffix.body, BackendHttpBody::Stream(_)));
        assert_eq!(
            suffix.body.into_bytes(1024).await.unwrap().as_ref(),
            b"abcdef"
        );

        // Missing backing object in store maps cleanly to 404.
        objects.delete_batch(&[obj_key]).await.unwrap();
        let missing = backend
            .git_http_request(None, BackendHttpRequest::get(&path))
            .await
            .unwrap();
        assert_eq!(missing.status, StatusCode::NOT_FOUND);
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
                Arc::clone(&clock),
            ),
            Err(SshBackendError::InvalidConfig(_))
        ));
        assert!(matches!(
            HttpSshBackend::new(
                Url::parse("https://knot.test").unwrap(),
                "   ",
                plc.clone(),
                Arc::clone(&http),
                Arc::clone(&clock),
            ),
            Err(SshBackendError::InvalidConfig(_))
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
