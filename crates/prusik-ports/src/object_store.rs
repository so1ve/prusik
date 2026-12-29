use std::ops::Range;
use std::sync::Arc;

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

impl<T: ObjectStore + ?Sized> ObjectStore for Arc<T> {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        (**self).head(key)
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        (**self).get(key)
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        (**self).get_stream(key)
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        (**self).get_range(key, range)
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).put(key, body, opts)
    }

    fn put_stream<'a>(
        &'a self,
        key: &'a str,
        stream: ByteStream,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).put_stream(key, stream, opts)
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).delete_batch(keys)
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        (**self).list(prefix, cursor, limit)
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        (**self).presign(req)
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
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;

    struct MemObjectStore(Mutex<BTreeMap<String, Bytes>>);

    impl ObjectStore for MemObjectStore {
        fn head<'a>(
            &'a self,
            key: &'a str,
        ) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
            let meta = self.0.lock().unwrap().get(key).map(|b| ObjectMeta {
                key: key.to_owned(),
                size: b.len() as u64,
                etag: None,
                content_type: None,
                last_modified_secs: None,
            });
            Box::pin(async move { Ok(meta) })
        }

        fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
            let val = self.0.lock().unwrap().get(key).cloned();
            Box::pin(async move { Ok(val) })
        }

        fn get_range<'a>(
            &'a self,
            key: &'a str,
            range: Range<u64>,
        ) -> BoxFuture<'a, Result<Bytes, PortError>> {
            let res = self
                .0
                .lock()
                .unwrap()
                .get(key)
                .map(|b| b.slice(range.start as usize..range.end as usize))
                .ok_or_else(|| PortError::NotFound(key.to_owned()));
            Box::pin(async move { res })
        }

        fn put<'a>(
            &'a self,
            key: &'a str,
            body: Bytes,
            _opts: PutOptions,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            self.0.lock().unwrap().insert(key.to_owned(), body);
            Box::pin(async { Ok(()) })
        }

        fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
            let mut map = self.0.lock().unwrap();
            for key in keys {
                map.remove(key);
            }
            Box::pin(async { Ok(()) })
        }

        fn list<'a>(
            &'a self,
            prefix: &'a str,
            _cursor: Option<&'a str>,
            limit: u32,
        ) -> BoxFuture<'a, Result<ListPage, PortError>> {
            let objects = self
                .0
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .take(limit as usize)
                .map(|(k, v)| ObjectMeta {
                    key: k.clone(),
                    size: v.len() as u64,
                    etag: None,
                    content_type: None,
                    last_modified_secs: None,
                })
                .collect();
            Box::pin(async move {
                Ok(ListPage {
                    objects,
                    next_cursor: None,
                })
            })
        }
    }

    #[test]
    fn default_stream_helpers_and_collect_bounded_work_via_arc_dyn() {
        let store: Arc<dyn ObjectStore> = Arc::new(MemObjectStore(Mutex::new(BTreeMap::new())));
        futures::executor::block_on(async move {
            let chunks: ByteStream = Box::pin(futures::stream::iter([
                Ok(Bytes::from_static(b"hello ")),
                Ok(Bytes::from_static(b"prusik")),
            ]));
            store
                .put_stream("packs/a.pack", chunks, PutOptions::default())
                .await
                .unwrap();

            let slice = store.get_range("packs/a.pack", 6..12).await.unwrap();
            assert_eq!(slice.as_ref(), b"prusik");

            let stream = store.get_stream("packs/a.pack").await.unwrap().unwrap();
            let full = collect_bounded(stream, 64).await.unwrap();
            assert_eq!(full.as_ref(), b"hello prusik");

            let stream2 = store.get_stream("packs/a.pack").await.unwrap().unwrap();
            let err = collect_bounded(stream2, 5).await.unwrap_err();
            assert_eq!(err, PortError::TooLarge { limit: 5 });

            assert!(
                store
                    .presign(PresignRequest {
                        method: PresignMethod::Get,
                        key: "packs/a.pack".into(),
                        expires_secs: 60,
                        content_type: None,
                        content_length: None,
                    })
                    .await
                    .unwrap()
                    .is_none()
            );
        });
    }
}
