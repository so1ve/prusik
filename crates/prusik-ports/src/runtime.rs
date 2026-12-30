use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use prusik_types::{RepoDid, ServiceDid};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{MaybeSend, PortError, portable_async_trait};

/// Outbound HTTP request dispatched through [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
    /// Optional override for the maximum HTTP response body size in bytes.
    /// When `None`, the [`HttpClient`] implementation enforces its default cap
    /// (typically 16 MiB).
    pub max_response_bytes: Option<u64>,
}

impl HttpRequest {
    pub fn get(url: Url) -> Self {
        Self {
            method: Method::GET,
            url,
            headers: HeaderMap::new(),
            body: None,
            max_response_bytes: None,
        }
    }

    pub fn post(url: Url, body: Bytes) -> Self {
        Self {
            method: Method::POST,
            url,
            headers: HeaderMap::new(),
            body: Some(body),
            max_response_bytes: None,
        }
    }

    pub const fn with_max_response_bytes(mut self, limit: u64) -> Self {
        self.max_response_bytes = Some(limit);
        self
    }
}

/// Outbound HTTP response returned by [`HttpClient`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Outbound HTTP client port (Cloudflare `fetch` in WASM; SSRF-guarded
/// `reqwest` on native).
#[portable_async_trait]
pub trait HttpClient: MaybeSend + 'static {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, PortError>;
}

/// Structured private-space notify webhook job enqueued for asynchronous retry
/// when initial best-effort delivery fails transiently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyRetryJob {
    pub audience: ServiceDid,
    pub url: String,
    pub lxm: String,
    pub body_json: String,
    pub repo_did: RepoDid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
}

/// Asynchronous retry queue for failed private-space notify webhooks
/// (Cloudflare Queues on Workers; optional background queue on native).
#[portable_async_trait]
pub trait NotifyRetryQueue: MaybeSend + 'static {
    async fn enqueue(&self, job: NotifyRetryJob) -> Result<(), PortError>;
}

/// Wall-clock time source.
pub trait Clock: MaybeSend + 'static {
    fn now_unix_micros(&self) -> u64;

    fn now_unix_seconds(&self) -> i64 {
        (self.now_unix_micros() / 1_000_000) as i64
    }
}

/// Cryptographic randomness source.
pub trait Entropy: MaybeSend + 'static {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError>;
}

/// secp256k1 ECDSA signing port used for ATProto repository commits and PLC
/// operations.
pub trait Signer: MaybeSend + 'static {
    /// Signs `message` (hashing with SHA-256) and returns the canonical low-S
    /// 64-byte compact `R || S` ECDSA signature.
    fn sign_secp256k1(&self, message: &[u8]) -> Result<[u8; 64], PortError>;

    /// Returns the 33-byte compressed SEC1 secp256k1 public key.
    fn public_key_compressed(&self) -> [u8; 33];
}
