//! HTTP client implementation of [`ComputeOffload`] targeting an internal
//! compute service exposing `/_internal/compute/*`.

use std::fmt;
use std::time::Duration;

use http::StatusCode;
use prusik_ports::{
    BoxFuture, CompactionRequest, CompactionSummary, ComputeOffload, HeavyIngestRequest, PortError,
    PreparedPackSummary, RemoteSyncRequest, RemoteSyncSummary,
};
use serde::{Deserialize, Serialize};
use url::Url;

use super::server::HEADER_SIZE_LIMIT;
use crate::http_util::{join_url_path_and_query, validate_http_base_url};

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
        validate_http_base_url(&base_url, "compute offload URL")
            .map_err(PortError::InvalidInput)?;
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
        join_url_path_and_query(&self.base_url, suffix)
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
        let size_limit = resp
            .headers()
            .get(HEADER_SIZE_LIMIT)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok());
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| map_compute_reqwest_err(&e))?;
        if !status.is_success() {
            return Err(map_compute_http_status(status, size_limit, &bytes));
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

#[derive(Deserialize)]
struct ComputeErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

fn parse_compute_error_body(status: StatusCode, body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<ComputeErrorBody>(body) {
        let err = parsed
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let msg = parsed
            .message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match (err, msg) {
            (Some(e), Some(m)) => return format!("{e}: {m}"),
            (None, Some(m)) => return m.to_owned(),
            (Some(e), None) => return e.to_owned(),
            (None, None) => {}
        }
    }

    let preview: String = String::from_utf8_lossy(body)
        .trim()
        .chars()
        .take(256)
        .collect();
    if preview.is_empty() {
        format!("compute endpoint returned HTTP {status}")
    } else {
        format!("compute endpoint returned HTTP {status}: {preview}")
    }
}

fn map_compute_http_status(status: StatusCode, size_limit: Option<u64>, body: &[u8]) -> PortError {
    let msg = parse_compute_error_body(status, body);

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::Unauthorized(msg),
        StatusCode::NOT_FOUND => PortError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => PortError::InvalidInput(msg),
        StatusCode::CONFLICT => PortError::CasConflict(msg),
        StatusCode::PAYLOAD_TOO_LARGE => PortError::TooLarge {
            limit: size_limit.unwrap_or(0),
        },
        StatusCode::INSUFFICIENT_STORAGE => PortError::QuotaExceeded(msg),
        StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT => {
            PortError::Unavailable(msg)
        }
        _ => PortError::Internal(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_client_rejects_invalid_urls_and_maps_structured_errors() {
        assert!(matches!(
            HttpComputeOffload::new(Url::parse("ftp://example.com").unwrap(), "secret"),
            Err(PortError::InvalidInput(_))
        ));
        assert!(matches!(
            HttpComputeOffload::new(Url::parse("http://127.0.0.1:8080").unwrap(), ""),
            Err(PortError::InvalidInput(_))
        ));

        let too_large = map_compute_http_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            Some(1_048_576),
            br#"{"error":"RequestTooLarge","message":"body too big"}"#,
        );
        assert_eq!(too_large, PortError::TooLarge { limit: 1_048_576 });

        let too_large_no_header = map_compute_http_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            None,
            br#"{"error":"RequestTooLarge","message":"body too big"}"#,
        );
        assert_eq!(too_large_no_header, PortError::TooLarge { limit: 0 });

        let quota = map_compute_http_status(
            StatusCode::INSUFFICIENT_STORAGE,
            None,
            br#"{"error":"QuotaExceeded","message":"repository storage quota exceeded"}"#,
        );
        assert_eq!(
            quota,
            PortError::QuotaExceeded("QuotaExceeded: repository storage quota exceeded".into())
        );

        let conflict = map_compute_http_status(
            StatusCode::CONFLICT,
            None,
            br#"{"error":"Conflict","message":"ref moved"}"#,
        );
        assert_eq!(
            conflict,
            PortError::CasConflict("Conflict: ref moved".into())
        );

        let plain = map_compute_http_status(StatusCode::SERVICE_UNAVAILABLE, None, b"overloaded");
        assert_eq!(
            plain,
            PortError::Unavailable(
                "compute endpoint returned HTTP 503 Service Unavailable: overloaded".into()
            )
        );
    }
}
