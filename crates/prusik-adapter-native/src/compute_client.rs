//! HTTP client implementation of [`ComputeOffload`] targeting an internal
//! compute service exposing `/_internal/compute/*`.

use std::fmt;
use std::time::Duration;

use futures::TryStreamExt;
use http::StatusCode;
use prusik_ports::{
    BoxFuture, ByteStream, CompactionRequest, CompactionSummary, ComputeOffload,
    HeavyIngestRequest, HeavyReadRequest, PortError, PreparedPackSummary, RemoteSyncRequest,
    RemoteSyncSummary,
};
use serde::Serialize;
use url::Url;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(300);

/// HTTP client implementation of [`ComputeOffload`] targeting an internal
/// compute service exposing `/_internal/compute/*`.
#[derive(Clone)]
pub struct HttpComputeOffload {
    base_url: Url,
    shared_secret: String,
    client: reqwest::Client,
}

impl fmt::Debug for HttpComputeOffload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpComputeOffload")
            .field("base_url", &self.base_url.as_str())
            .field("shared_secret", &"<redacted>")
            .finish()
    }
}

impl HttpComputeOffload {
    /// Creates a new [`HttpComputeOffload`] client targeting `base_url` with
    /// Bearer `shared_secret`.
    pub fn new(base_url: Url, shared_secret: impl Into<String>) -> Result<Self, PortError> {
        if !matches!(base_url.scheme(), "http" | "https") {
            return Err(PortError::InvalidInput(format!(
                "compute offload URL must use http or https scheme, got {:?}",
                base_url.scheme()
            )));
        }
        let shared_secret = shared_secret.into();
        if shared_secret.is_empty() {
            return Err(PortError::InvalidInput(
                "compute offload shared secret must not be empty".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| {
                PortError::Internal(format!("failed to build compute reqwest client: {e}"))
            })?;

        Ok(Self {
            base_url,
            shared_secret,
            client,
        })
    }

    fn endpoint(&self, suffix: &str) -> Url {
        let mut url = self.base_url.clone();
        url.set_query(None);
        url.set_fragment(None);
        let trimmed = url.path().trim_end_matches('/');
        url.set_path(&format!("{trimmed}/{suffix}"));

        url
    }

    async fn post_json<Req, Resp>(&self, suffix: &str, payload: &Req) -> Result<Resp, PortError>
    where
        Req: Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let url = self.endpoint(suffix);
        let resp = self
            .client
            .post(url)
            .bearer_auth(&self.shared_secret)
            .json(payload)
            .send()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        if !status.is_success() {
            return Err(map_compute_http_status(status, &bytes));
        }

        serde_json::from_slice(&bytes)
            .map_err(|e| PortError::Internal(format!("invalid compute response JSON: {e}")))
    }
}

impl ComputeOffload for HttpComputeOffload {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/ingest-pack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/compact", &req).await })
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async move {
            let url = self.endpoint("_internal/compute/read");
            let max_bytes = req.max_response_bytes;
            let resp = self
                .client
                .post(url)
                .bearer_auth(&self.shared_secret)
                .json(&req)
                .send()
                .await
                .map_err(|e| map_compute_reqwest_err(&e))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.bytes().await.unwrap_or_default();
                return Err(map_compute_http_status(status, &body));
            }
            if let Some(limit) = max_bytes
                && resp.content_length().is_some_and(|len| len > limit)
            {
                return Err(PortError::TooLarge { limit });
            }

            let mut received = 0u64;
            let stream = resp
                .bytes_stream()
                .map_err(|e| map_compute_reqwest_err(&e))
                .and_then(move |chunk| {
                    let check = if let Some(limit) = max_bytes {
                        received = received.saturating_add(chunk.len() as u64);
                        if received > limit {
                            Err(PortError::TooLarge { limit })
                        } else {
                            Ok(chunk)
                        }
                    } else {
                        Ok(chunk)
                    };
                    futures::future::ready(check)
                });

            Ok(Box::pin(stream) as ByteStream)
        })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.post_json("_internal/compute/remote-sync", &req).await })
    }
}

fn map_compute_reqwest_err(err: &reqwest::Error) -> PortError {
    if err.is_timeout() {
        PortError::Timeout(err.to_string())
    } else {
        PortError::Unavailable(err.to_string())
    }
}

fn map_compute_http_status(status: StatusCode, body: &[u8]) -> PortError {
    let preview: String = String::from_utf8_lossy(body)
        .trim()
        .chars()
        .take(256)
        .collect();
    let msg = if preview.is_empty() {
        format!("compute endpoint returned HTTP {status}")
    } else {
        format!("compute endpoint returned HTTP {status}: {preview}")
    };

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::Unauthorized(msg),
        StatusCode::NOT_FOUND => PortError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => PortError::InvalidInput(msg),
        StatusCode::CONFLICT => PortError::CasConflict(msg),
        StatusCode::PAYLOAD_TOO_LARGE => PortError::QuotaExceeded(msg),
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            PortError::Unavailable(msg)
        }
        _ => PortError::Internal(msg),
    }
}
