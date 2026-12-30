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
use serde::{Deserialize, Serialize};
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

#[derive(Deserialize)]
struct ComputeErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

fn extract_byte_limit(msg: &str) -> Option<u64> {
    for marker in ["exceeds limit of ", "exceeds "] {
        if let Some(rest) = msg.split_once(marker).map(|(_, tail)| tail) {
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(limit) = digits.parse::<u64>() {
                return Some(limit);
            }
        }
    }
    None
}

fn parse_compute_error_body(status: StatusCode, body: &[u8]) -> (String, Option<u64>) {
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
        let formatted = match (err, msg) {
            (Some(e), Some(m)) => Some(format!("{e}: {m}")),
            (None, Some(m)) => Some(m.to_owned()),
            (Some(e), None) => Some(e.to_owned()),
            (None, None) => None,
        };
        if let Some(text) = formatted {
            let limit = parsed.limit.or_else(|| extract_byte_limit(&text));
            return (text, limit);
        }
    }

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
    let limit = extract_byte_limit(&msg);

    (msg, limit)
}

fn map_compute_http_status(status: StatusCode, body: &[u8]) -> PortError {
    let (msg, parsed_limit) = parse_compute_error_body(status, body);

    match status {
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => PortError::Unauthorized(msg),
        StatusCode::NOT_FOUND => PortError::NotFound(msg),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => PortError::InvalidInput(msg),
        StatusCode::CONFLICT => PortError::CasConflict(msg),
        StatusCode::PAYLOAD_TOO_LARGE => PortError::TooLarge {
            limit: parsed_limit.unwrap_or(0),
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
    fn map_compute_http_status_maps_413_507_and_preserves_json_errors() {
        let too_large = map_compute_http_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            br#"{"error":"RequestTooLarge","message":"compute request body exceeds 1048576 byte limit"}"#,
        );
        assert_eq!(too_large, PortError::TooLarge { limit: 1_048_576 });

        let too_large_explicit = map_compute_http_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            br#"{"error":"RequestTooLarge","message":"too big","limit":4096}"#,
        );
        assert_eq!(too_large_explicit, PortError::TooLarge { limit: 4096 });

        let too_large_no_limit = map_compute_http_status(
            StatusCode::PAYLOAD_TOO_LARGE,
            br#"{"error":"ArchiveTooLarge","message":"archive exceeded cap"}"#,
        );
        assert_eq!(too_large_no_limit, PortError::TooLarge { limit: 0 });

        let quota = map_compute_http_status(
            StatusCode::INSUFFICIENT_STORAGE,
            br#"{"error":"QuotaExceeded","message":"repository storage quota exceeded"}"#,
        );
        assert_eq!(
            quota,
            PortError::QuotaExceeded("QuotaExceeded: repository storage quota exceeded".into())
        );

        let conflict = map_compute_http_status(
            StatusCode::CONFLICT,
            br#"{"error":"Conflict","message":"ref moved"}"#,
        );
        assert_eq!(
            conflict,
            PortError::CasConflict("Conflict: ref moved".into())
        );

        let plain = map_compute_http_status(StatusCode::SERVICE_UNAVAILABLE, b"overloaded");
        assert_eq!(
            plain,
            PortError::Unavailable(
                "compute endpoint returned HTTP 503 Service Unavailable: overloaded".into()
            )
        );
    }
}
