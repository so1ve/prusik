use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use prusik_ports::{
    ListPage, ObjectMeta, ObjectStore, PortError, PresignRequest, PresignedUrl, PutOptions,
    portable_async_trait,
};
use prusik_types::UnixSeconds;

const DEFAULT_LAST_MODIFIED: Option<UnixSeconds> = Some(UnixSeconds::new(1_700_000_000));

type Presigner =
    Box<dyn Fn(PresignRequest) -> Result<Option<PresignedUrl>, PortError> + Send + Sync>;

/// In-memory [`ObjectStore`] implementation for tests across the workspace.
#[derive(Default)]
pub struct MemObjectStore {
    items: Mutex<BTreeMap<String, (Bytes, Option<UnixSeconds>)>>,
    gets: AtomicUsize,
    range_reads: AtomicUsize,
    presigner: Option<Presigner>,
}

impl MemObjectStore {
    pub fn new() -> Self {
        Self::default()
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

    pub fn insert(&self, key: impl Into<String>, body: impl Into<Bytes>) {
        self.insert_with_last_modified(key, body, DEFAULT_LAST_MODIFIED);
    }

    pub fn insert_with_last_modified(
        &self,
        key: impl Into<String>,
        body: impl Into<Bytes>,
        last_modified_secs: Option<UnixSeconds>,
    ) {
        self.items
            .lock()
            .unwrap()
            .insert(key.into(), (body.into(), last_modified_secs));
    }

    pub fn contains(&self, key: &str) -> bool {
        self.items.lock().unwrap().contains_key(key)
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

#[portable_async_trait]
impl ObjectStore for MemObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        Ok(self
            .items
            .lock()
            .unwrap()
            .get(key)
            .map(|(bytes, lm)| ObjectMeta {
                key: key.to_owned(),
                size: bytes.len() as u64,
                last_modified_secs: *lm,
            }))
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        self.gets.fetch_add(1, Ordering::SeqCst);
        Ok(self.items.lock().unwrap().get(key).map(|(b, _)| b.clone()))
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        self.range_reads.fetch_add(1, Ordering::SeqCst);

        self.items
            .lock()
            .unwrap()
            .get(key)
            .ok_or_else(|| PortError::NotFound(key.to_owned()))
            .and_then(|(bytes, _)| {
                let (start, end) = (range.start as usize, range.end as usize);

                if end > bytes.len() || start > end {
                    Err(PortError::InvalidInput(format!(
                        "range {start}..{end} out of bounds for len {}",
                        bytes.len()
                    )))
                } else {
                    Ok(bytes.slice(start..end))
                }
            })
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        let mut map = self.items.lock().unwrap();
        if opts.if_not_exists && map.contains_key(key) {
            return Err(PortError::AlreadyExists(key.to_owned()));
        }

        map.insert(key.to_owned(), (body, DEFAULT_LAST_MODIFIED));

        Ok(())
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        let mut map = self.items.lock().unwrap();
        for key in keys {
            map.remove(key);
        }

        Ok(())
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        let lim = limit.max(1) as usize;
        let mut objects: Vec<ObjectMeta> = self
            .items
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix) && cursor.is_none_or(|c| k.as_str() > c))
            .take(lim + 1)
            .map(|(k, (b, lm))| ObjectMeta {
                key: k.clone(),
                size: b.len() as u64,
                last_modified_secs: *lm,
            })
            .collect();

        let has_more = objects.len() > lim;
        if has_more {
            objects.truncate(lim);
        }

        let next_cursor = has_more
            .then(|| objects.last().map(|o| o.key.clone()))
            .flatten();

        Ok(ListPage {
            objects,
            next_cursor,
        })
    }

    async fn presign(&self, req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        match &self.presigner {
            Some(f) => f(req),
            None => Ok(None),
        }
    }
}
