use std::ops::Range;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{BoxFuture, ByteStream, MaybeSend, PortError};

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
pub trait ObjectStore: MaybeSend + 'static {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>>;

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>>;

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        Box::pin(async move {
            let Some(bytes) = self.get(key).await? else {
                return Ok(None);
            };
            let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));
            Ok(Some(stream))
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>>;

    /// Streams a byte range `[start, end_exclusive)` (or `[start, EOF)` when
    /// `end_exclusive` is `None`) from the stored object, returning `Ok(None)`
    /// if the object does not exist.
    fn get_range_stream<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_exclusive: Option<u64>,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        Box::pin(async move {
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
                    let stream: ByteStream =
                        Box::pin(futures::stream::once(async move { Ok(bytes) }));
                    Ok(Some(stream))
                }
                Err(PortError::NotFound(_)) => Ok(None),
                Err(err) => Err(err),
            }
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>>;

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>>;

    fn presign<'a>(
        &'a self,
        _req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        Box::pin(async { Ok(None) })
    }
}
