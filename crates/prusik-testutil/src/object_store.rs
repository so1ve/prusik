use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use futures::StreamExt;
use prusik_ports::{
    BoxFuture, ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignRequest,
    PresignedUrl, PutOptions,
};

type Presigner =
    Box<dyn Fn(PresignRequest) -> Result<Option<PresignedUrl>, PortError> + Send + Sync>;

struct StoredObject {
    bytes: Bytes,
    content_type: Option<String>,
    last_modified_secs: Option<i64>,
}

/// Real in-memory [`ObjectStore`] implementation for tests across the
/// workspace.
pub struct MemObjectStore {
    items: Mutex<BTreeMap<String, StoredObject>>,
    gets: AtomicUsize,
    range_reads: AtomicUsize,
    default_last_modified: Option<i64>,
    put_error: Option<PortError>,
    presigner: Option<Presigner>,
}

impl Default for MemObjectStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemObjectStore {
    pub fn new() -> Self {
        Self {
            items: Mutex::new(BTreeMap::new()),
            gets: AtomicUsize::new(0),
            range_reads: AtomicUsize::new(0),
            default_last_modified: Some(1_700_000_000),
            put_error: None,
            presigner: None,
        }
    }

    #[must_use]
    pub fn with_presigner(
        mut self,
        presigner: impl Fn(PresignRequest) -> Result<Option<PresignedUrl>, PortError>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.presigner = Some(Box::new(presigner));
        self
    }

    #[must_use]
    pub fn with_put_error(mut self, err: PortError) -> Self {
        self.put_error = Some(err);
        self
    }

    pub fn insert(&self, key: impl Into<String>, body: impl Into<Bytes>) {
        self.insert_with_last_modified(key, body, self.default_last_modified);
    }

    pub fn insert_with_last_modified(
        &self,
        key: impl Into<String>,
        body: impl Into<Bytes>,
        last_modified_secs: Option<i64>,
    ) {
        self.items.lock().unwrap().insert(
            key.into(),
            StoredObject {
                bytes: body.into(),
                content_type: Some("application/octet-stream".to_owned()),
                last_modified_secs,
            },
        );
    }

    pub fn contains(&self, key: &str) -> bool {
        self.items.lock().unwrap().contains_key(key)
    }

    pub fn get_sync(&self, key: &str) -> Option<Bytes> {
        self.items.lock().unwrap().get(key).map(|i| i.bytes.clone())
    }

    pub fn get_count(&self) -> usize {
        self.gets.load(Ordering::SeqCst)
    }

    pub fn range_read_count(&self) -> usize {
        self.range_reads.load(Ordering::SeqCst)
    }

    pub fn reset_counts(&self) {
        self.gets.store(0, Ordering::SeqCst);
        self.range_reads.store(0, Ordering::SeqCst);
    }
}

impl ObjectStore for MemObjectStore {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        let meta = self.items.lock().unwrap().get(key).map(|item| ObjectMeta {
            key: key.to_owned(),
            size: item.bytes.len() as u64,
            etag: None,
            content_type: item.content_type.clone(),
            last_modified_secs: item.last_modified_secs,
        });
        Box::pin(async move { Ok(meta) })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        let val = self.items.lock().unwrap().get(key).map(|i| i.bytes.clone());
        Box::pin(async move { Ok(val) })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        self.range_reads.fetch_add(1, Ordering::SeqCst);
        let res = self
            .items
            .lock()
            .unwrap()
            .get(key)
            .ok_or_else(|| PortError::NotFound(key.to_owned()))
            .and_then(|item| {
                let start = range.start as usize;
                let end = range.end as usize;
                if end > item.bytes.len() || start > end {
                    Err(PortError::InvalidInput(format!(
                        "range {start}..{end} out of bounds for len {}",
                        item.bytes.len()
                    )))
                } else {
                    Ok(item.bytes.slice(start..end))
                }
            });
        Box::pin(async move { res })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if let Some(err) = self.put_error.clone() {
            return Box::pin(async move { Err(err) });
        }
        let mut map = self.items.lock().unwrap();
        let res = if opts.if_not_exists && map.contains_key(key) {
            Err(PortError::AlreadyExists(key.to_owned()))
        } else {
            map.insert(
                key.to_owned(),
                StoredObject {
                    bytes: body,
                    content_type: opts
                        .content_type
                        .or_else(|| Some("application/octet-stream".to_owned())),
                    last_modified_secs: self.default_last_modified,
                },
            );
            Ok(())
        };
        Box::pin(async move { res })
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        let mut map = self.items.lock().unwrap();
        for key in keys {
            map.remove(key);
        }
        Box::pin(async { Ok(()) })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        let limit_usize = limit.max(1) as usize;
        let mut objects: Vec<ObjectMeta> = self
            .items
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix) && cursor.is_none_or(|c| k.as_str() > c))
            .take(limit_usize + 1)
            .map(|(k, v)| ObjectMeta {
                key: k.clone(),
                size: v.bytes.len() as u64,
                etag: None,
                content_type: v.content_type.clone(),
                last_modified_secs: v.last_modified_secs,
            })
            .collect();
        let has_more = objects.len() > limit_usize;
        if has_more {
            objects.truncate(limit_usize);
        }
        let next_cursor = if has_more {
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        Box::pin(async move {
            Ok(ListPage {
                objects,
                next_cursor,
            })
        })
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        let res = match &self.presigner {
            Some(f) => f(req),
            None => Ok(None),
        };
        Box::pin(async move { res })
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
    use std::sync::Arc;

    use prusik_ports::PresignMethod;

    use super::*;

    #[test]
    fn collect_bounded_concatenates_chunks_and_enforces_limit() {
        futures::executor::block_on(async {
            let chunks: ByteStream = Box::pin(futures::stream::iter([
                Ok(Bytes::from_static(b"hello ")),
                Ok(Bytes::from_static(b"world")),
            ]));
            let body = collect_bounded(chunks, 11).await.unwrap();
            assert_eq!(body.as_ref(), b"hello world");

            let chunks_over: ByteStream = Box::pin(futures::stream::iter([
                Ok(Bytes::from_static(b"hello ")),
                Ok(Bytes::from_static(b"world")),
            ]));
            let err = collect_bounded(chunks_over, 10).await.unwrap_err();
            assert!(matches!(err, PortError::TooLarge { limit: 10 }));
        });
    }

    #[test]
    fn list_preserves_last_modified_and_presign_forwards_request() {
        futures::executor::block_on(async {
            let captured = Arc::new(Mutex::new(None));
            let captured_clone = Arc::clone(&captured);
            let store = MemObjectStore::new().with_presigner(move |req| {
                *captured_clone.lock().unwrap() = Some(req);
                Ok(None)
            });

            store.insert_with_last_modified("lfs/repo/a", b"aaa".as_slice(), Some(1_700_000_123));
            store.insert_with_last_modified("lfs/repo/b", b"bb".as_slice(), None);

            let page = store.list("lfs/repo/", None, 10).await.unwrap();
            assert_eq!(page.objects.len(), 2);
            assert_eq!(page.objects[0].key, "lfs/repo/a");
            assert_eq!(page.objects[0].last_modified_secs, Some(1_700_000_123));
            assert_eq!(page.objects[1].key, "lfs/repo/b");
            assert_eq!(page.objects[1].last_modified_secs, None);

            let req = PresignRequest {
                method: PresignMethod::Put,
                key: "lfs/repo/c".to_owned(),
                expires_secs: 900,
                content_type: Some("application/octet-stream".to_owned()),
                content_length: Some(512),
                checksum_sha256_b64: Some("abc123==".to_owned()),
                if_none_match_star: true,
            };
            assert_eq!(store.presign(req.clone()).await.unwrap(), None);
            assert_eq!(captured.lock().unwrap().as_ref(), Some(&req));
        });
    }
}
