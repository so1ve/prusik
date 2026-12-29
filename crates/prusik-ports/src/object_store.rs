use std::ops::Range;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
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

/// Write options passed to [`ObjectStore::put`] and
/// [`ObjectStore::put_stream`].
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
    pub content_length: Option<u64>,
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

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    fn put_stream<'a>(
        &'a self,
        key: &'a str,
        stream: ByteStream,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let chunks: Vec<Bytes> = stream.try_collect().await?;
            let total: usize = chunks.iter().map(Bytes::len).sum();
            let mut buf = Vec::with_capacity(total);
            for chunk in chunks {
                buf.extend_from_slice(&chunk);
            }
            self.put(key, Bytes::from(buf), opts).await
        })
    }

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

/// Drains a [`ByteStream`] into a single contiguous [`Bytes`] buffer up to
/// `max_bytes`.
pub async fn collect_bounded(mut stream: ByteStream, max_bytes: u64) -> Result<Bytes, PortError> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let new_len = (out.len() as u64).saturating_add(chunk.len() as u64);
        if new_len > max_bytes {
            return Err(PortError::TooLarge { limit: max_bytes });
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_bounded_concatenates_chunks_and_enforces_limit() {
        futures::executor::block_on(async {
            let chunks: ByteStream = Box::pin(futures::stream::iter([
                Ok(Bytes::from_static(b"hello ")),
                Ok(Bytes::from_static(b"prusik")),
            ]));
            let full = collect_bounded(chunks, 12).await.unwrap();
            assert_eq!(full.as_ref(), b"hello prusik");

            let overflow: ByteStream = Box::pin(futures::stream::iter([
                Ok(Bytes::from_static(b"hello ")),
                Ok(Bytes::from_static(b"prusik")),
            ]));
            let err = collect_bounded(overflow, 5).await.unwrap_err();
            assert_eq!(err, PortError::TooLarge { limit: 5 });
        });
    }
}
