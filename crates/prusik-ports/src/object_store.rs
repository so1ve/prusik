use std::ops::Range;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{ByteStream, MaybeSend, PortError, portable_async_trait};

/// Metadata returned for an object in blob/object storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
    pub content_type: Option<String>,
    pub last_modified_secs: Option<i64>,
}

/// Write options passed to [`ObjectStore::put`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PutOptions {
    pub content_type: Option<String>,
    pub cache_control: Option<String>,
    pub if_not_exists: bool,
}

/// Paginated prefix listing result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPage {
    pub objects: Vec<ObjectMeta>,
    pub next_cursor: Option<String>,
}

/// HTTP verb for a presigned object transfer URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum PresignMethod {
    Get,
    Put,
}

/// Parameters for generating a direct client upload/download URL (e.g., for Git
/// LFS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignRequest {
    pub method: PresignMethod,
    pub key: String,
    pub expires_secs: u64,
    pub content_type: Option<String>,
    /// Exact byte length of the object to upload.
    ///
    /// Cryptographically bound into `X-Amz-SignedHeaders` where the presigner
    /// supports it (R2 SigV4) without duplicating `Content-Length` in the
    /// returned [`PresignedUrl::headers`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_length: Option<u64>,
    /// Base64-encoded raw 32-byte SHA-256 digest of the object to upload.
    ///
    /// Binds `x-amz-checksum-sha256` into the presigned request signature and
    /// returns it in [`PresignedUrl::headers`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_sha256_b64: Option<String>,
    /// When `true`, requires that the target object does not already exist.
    ///
    /// Binds `if-none-match: *` into the presigned request signature and
    /// returns it in [`PresignedUrl::headers`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub if_none_match_star: bool,
}

/// Presigned direct-transfer URL and required headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignedUrl {
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub expires_at_secs: i64,
}

/// Unified asynchronous object storage port (Cloudflare R2, S3, GCS, local
/// filesystem).
#[portable_async_trait]
pub trait ObjectStore: MaybeSend + 'static {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError>;

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError>;

    async fn get_stream(&self, key: &str) -> Result<Option<ByteStream>, PortError> {
        let Some(bytes) = self.get(key).await? else {
            return Ok(None);
        };
        let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));
        Ok(Some(stream))
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError>;

    /// Streams a byte range `[start, end_exclusive)` (or `[start, EOF)` when
    /// `end_exclusive` is `None`) from the stored object, returning `Ok(None)`
    /// if the object does not exist.
    async fn get_range_stream(
        &self,
        key: &str,
        start: u64,
        end_exclusive: Option<u64>,
    ) -> Result<Option<ByteStream>, PortError> {
        let range = match end_exclusive {
            None if start == 0 => return self.get_stream(key).await,
            Some(end) if end < start => {
                return Err(PortError::InvalidInput(format!(
                    "invalid byte range {start}..{end}"
                )));
            }
            Some(end) if end == start => {
                return Ok(self
                    .head(key)
                    .await?
                    .map(|_| Box::pin(futures::stream::empty()) as ByteStream));
            }
            Some(end) => start..end,
            None => {
                let Some(meta) = self.head(key).await? else {
                    return Ok(None);
                };
                if start >= meta.size {
                    return Ok(Some(Box::pin(futures::stream::empty()) as ByteStream));
                }
                start..meta.size
            }
        };
        match self.get_range(key, range).await {
            Ok(bytes) => {
                let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));
                Ok(Some(stream))
            }
            Err(PortError::NotFound(_)) => Ok(None),
            Err(err) => Err(err),
        }
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError>;

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError>;

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError>;

    async fn presign(&self, _req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presign_request_serde_defaults_and_roundtrip() {
        let minimal: PresignRequest = serde_json::from_value(serde_json::json!({
            "method": "GET",
            "key": "lfs/did:plc:repo/deadbeef",
            "expires_secs": 300,
            "content_type": null
        }))
        .unwrap();
        assert_eq!(minimal.content_length, None);
        assert_eq!(minimal.checksum_sha256_b64, None);
        assert!(!minimal.if_none_match_star);

        let minimal_json = serde_json::to_value(&minimal).unwrap();
        assert_eq!(
            minimal_json,
            serde_json::json!({
                "method": "GET",
                "key": "lfs/did:plc:repo/deadbeef",
                "expires_secs": 300,
                "content_type": null
            })
        );

        let upload = PresignRequest {
            method: PresignMethod::Put,
            key: "lfs/did:plc:repo/deadbeef".to_owned(),
            expires_secs: 600,
            content_type: Some("application/octet-stream".to_owned()),
            content_length: Some(4096),
            checksum_sha256_b64: Some("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_owned()),
            if_none_match_star: true,
        };
        let upload_json = serde_json::to_value(&upload).unwrap();
        assert_eq!(
            upload_json,
            serde_json::json!({
                "method": "PUT",
                "key": "lfs/did:plc:repo/deadbeef",
                "expires_secs": 600,
                "content_type": "application/octet-stream",
                "content_length": 4096,
                "checksum_sha256_b64": "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
                "if_none_match_star": true
            })
        );
        let decoded: PresignRequest = serde_json::from_value(upload_json).unwrap();
        assert_eq!(decoded, upload);
    }
}
