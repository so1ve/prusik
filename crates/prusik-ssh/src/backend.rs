//! Backend abstraction (`SshBackend`) shared between embedded `prusik-server`
//! (`InProcessSshBackend`) and standalone `prusik-ssh-gateway`
//! (`HttpSshBackend`).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use prusik_atproto::{AtprotoError, IdentityCache, ResolvedIdentity, SshPublicKey};
use prusik_core::ssh_auth::{
    SSH_REPO_ACCESS_TOKEN_TTL_SECS, SSH_TRANSFER_TOKEN_TTL_SECS, SshGatewayClaims,
    SshRepoAccessResponse, sign_ssh_gateway_token,
};
use prusik_core::{CoreBody, CoreRequest, KnotService};
use prusik_ports::{BoxFuture, ByteStream, Clock, HttpClient, PortError};
use prusik_types::AccountDid;
use url::Url;

use crate::identity::{AtprotoHttpClient, IdentityKeyResolver, OwnerClaim, SystemClock};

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

    pub fn with_header(mut self, name: http::HeaderName, value: &str) -> Self {
        if let Ok(val) = HeaderValue::from_str(value) {
            self.headers.insert(name, val);
        }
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

/// Backend abstraction shared by embedded `prusik-server` and standalone
/// `prusik-ssh-gateway`.
pub trait SshBackend: Send + Sync + 'static {
    /// Public knot hostname shown in SSH greetings and diagnostics.
    fn knot_hostname(&self) -> &str;

    /// Resolves an ATProto DID or handle and returns its cached (30s TTL)
    /// authentication-capable PDS SSH public keys.
    fn resolve_identity_and_keys<'a>(
        &'a self,
        claim: &'a OwnerClaim,
    ) -> BoxFuture<'a, Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError>>;

    /// Resolves a DID document from cache (used for shell greetings).
    fn resolve_identity_by_did<'a>(
        &'a self,
        did: &'a AccountDid,
    ) -> BoxFuture<'a, Result<ResolvedIdentity, SshBackendError>>;

    /// Looks up repository visibility, owner, and active non-blocked
    /// collaborators for `git@` offered-key authorization.
    fn repo_access<'a>(
        &'a self,
        seg1: &'a str,
        seg2: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<SshRepoAccessResponse>, SshBackendError>>;

    /// Executes a Git Smart HTTP or Git LFS transfer request against the knot,
    /// authenticating as `actor` when `Some`.
    fn git_http_request<'a>(
        &'a self,
        actor: Option<&'a AccountDid>,
        req: BackendHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>>;

    /// Executes an external HTTP request (e.g. direct presigned R2/S3 LFS
    /// `PUT`/`GET`) without attaching any knot gateway credentials.
    fn external_http_request<'a>(
        &'a self,
        req: ExternalHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>>;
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

/// In-process [`SshBackend`] embedded inside `prusik-server`, dispatching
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
            service.identities_arc(),
            Arc::clone(service.http()),
            Arc::clone(service.clock()),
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

impl SshBackend for InProcessSshBackend {
    fn knot_hostname(&self) -> &str {
        &self.service.config().hostname
    }

    fn resolve_identity_and_keys<'a>(
        &'a self,
        claim: &'a OwnerClaim,
    ) -> BoxFuture<'a, Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError>> {
        Box::pin(async move { Ok(self.resolver.resolve_identity_and_keys(claim).await?) })
    }

    fn resolve_identity_by_did<'a>(
        &'a self,
        did: &'a AccountDid,
    ) -> BoxFuture<'a, Result<ResolvedIdentity, SshBackendError>> {
        Box::pin(async move { Ok(self.resolver.resolve_identity_by_did(did).await?) })
    }

    fn repo_access<'a>(
        &'a self,
        seg1: &'a str,
        seg2: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<SshRepoAccessResponse>, SshBackendError>> {
        Box::pin(async move {
            self.service
                .resolve_ssh_repo_access(seg1, seg2)
                .await
                .map_err(|err| SshBackendError::UpstreamStatus {
                    status: err.status.as_u16(),
                    message: err.message.clone(),
                })
        })
    }

    fn git_http_request<'a>(
        &'a self,
        actor: Option<&'a AccountDid>,
        req: BackendHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>> {
        Box::pin(async move {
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
                } => match (offset, length) {
                    (None, None) => match self.service.objects().get_stream(&key).await? {
                        Some(stream) => BackendHttpBody::Stream(stream),
                        None => {
                            return Ok(BackendHttpResponse {
                                status: StatusCode::NOT_FOUND,
                                headers: HeaderMap::new(),
                                body: BackendHttpBody::empty(),
                            });
                        }
                    },
                    (Some(start), Some(len)) => {
                        match self
                            .service
                            .objects()
                            .get_range(&key, start..start.saturating_add(len))
                            .await
                        {
                            Ok(bytes) => BackendHttpBody::Bytes(bytes),
                            Err(PortError::NotFound(_)) => {
                                return Ok(BackendHttpResponse {
                                    status: StatusCode::NOT_FOUND,
                                    headers: HeaderMap::new(),
                                    body: BackendHttpBody::empty(),
                                });
                            }
                            Err(err) => return Err(SshBackendError::Port(err)),
                        }
                    }
                    _ => match self.service.objects().get(&key).await? {
                        Some(bytes) => {
                            let start = usize::try_from(offset.unwrap_or(0))
                                .unwrap_or(bytes.len())
                                .min(bytes.len());
                            let end = match length {
                                Some(len) => start
                                    .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
                                    .min(bytes.len()),
                                None => bytes.len(),
                            };
                            BackendHttpBody::Bytes(bytes.slice(start..end))
                        }
                        None => {
                            return Ok(BackendHttpResponse {
                                status: StatusCode::NOT_FOUND,
                                headers: HeaderMap::new(),
                                body: BackendHttpBody::empty(),
                            });
                        }
                    },
                },
            };

            Ok(BackendHttpResponse {
                status: resp.status,
                headers: resp.headers,
                body,
            })
        })
    }

    fn external_http_request<'a>(
        &'a self,
        req: ExternalHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>> {
        Box::pin(async move {
            execute_reqwest(
                &self.external_client,
                req.method,
                req.url,
                req.headers,
                req.body,
            )
            .await
        })
    }
}

/// Remote HTTPS [`SshBackend`] used by stateless `prusik-ssh-gateway`, signing
/// internal `Authorization: PrusikSsh ...` HMAC-SHA256 tokens and streaming
/// Git/LFS bodies directly to the upstream Knot (Cloudflare Worker /
/// `prusik-server`).
pub struct HttpSshBackend {
    upstream_url: Url,
    knot_hostname: String,
    gateway_secret: String,
    upstream_client: reqwest::Client,
    external_client: reqwest::Client,
    resolver: IdentityKeyResolver,
    clock: Arc<dyn Clock>,
}

impl HttpSshBackend {
    /// Creates an [`HttpSshBackend`] using the default SSRF-guarded
    /// [`AtprotoHttpClient`] and [`SystemClock`] for ATProto identity & PDS SSH
    /// key resolution.
    pub fn new(
        upstream_url: Url,
        gateway_secret: impl Into<String>,
        plc_url: Url,
    ) -> Result<Self, SshBackendError> {
        let identity_http: Arc<dyn HttpClient> = Arc::new(AtprotoHttpClient::new()?);
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        Self::with_identity_ports(upstream_url, gateway_secret, plc_url, identity_http, clock)
    }

    /// Creates an [`HttpSshBackend`] with custom [`HttpClient`] and [`Clock`]
    /// for ATProto identity resolution (useful in tests and custom networks).
    pub fn with_identity_ports(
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
        let upstream_client = build_streaming_reqwest_client()?;
        let external_client = build_streaming_reqwest_client()?;

        Ok(Self {
            upstream_url,
            knot_hostname,
            gateway_secret,
            upstream_client,
            external_client,
            resolver,
            clock,
        })
    }

    /// Overrides the hostname advertised in SSH greetings.
    pub fn with_knot_hostname(mut self, hostname: impl Into<String>) -> Self {
        self.knot_hostname = hostname.into();
        self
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

impl SshBackend for HttpSshBackend {
    fn knot_hostname(&self) -> &str {
        &self.knot_hostname
    }

    fn resolve_identity_and_keys<'a>(
        &'a self,
        claim: &'a OwnerClaim,
    ) -> BoxFuture<'a, Result<(ResolvedIdentity, Vec<SshPublicKey>), SshBackendError>> {
        Box::pin(async move { Ok(self.resolver.resolve_identity_and_keys(claim).await?) })
    }

    fn resolve_identity_by_did<'a>(
        &'a self,
        did: &'a AccountDid,
    ) -> BoxFuture<'a, Result<ResolvedIdentity, SshBackendError>> {
        Box::pin(async move { Ok(self.resolver.resolve_identity_by_did(did).await?) })
    }

    fn repo_access<'a>(
        &'a self,
        seg1: &'a str,
        seg2: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<SshRepoAccessResponse>, SshBackendError>> {
        Box::pin(async move {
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
                .upstream_client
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
        })
    }

    fn git_http_request<'a>(
        &'a self,
        actor: Option<&'a AccountDid>,
        req: BackendHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>> {
        Box::pin(async move {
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

            execute_reqwest(&self.upstream_client, req.method, url, headers, req.body).await
        })
    }

    fn external_http_request<'a>(
        &'a self,
        req: ExternalHttpRequest,
    ) -> BoxFuture<'a, Result<BackendHttpResponse, SshBackendError>> {
        Box::pin(async move {
            execute_reqwest(
                &self.external_client,
                req.method,
                req.url,
                req.headers,
                req.body,
            )
            .await
        })
    }
}
