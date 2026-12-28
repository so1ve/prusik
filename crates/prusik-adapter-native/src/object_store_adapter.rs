use std::ops::Range;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path as StorePath;
use object_store::signer::Signer as ObjectSigner;
use object_store::{Attribute, Attributes, PutMode, PutOptions as OsPutOptions, PutPayload};
use prusik_ports::{
    BoxFuture, ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignMethod,
    PresignRequest, PresignedUrl, PutOptions,
};

/// Configuration for S3- or Cloudflare R2-compatible object storage.
#[derive(Debug, Clone)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    pub endpoint: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub allow_http: bool,
}

/// [`prusik_ports::ObjectStore`] implementation backed by Apache
/// `object_store`.
#[derive(Clone)]
pub struct ObjectStoreAdapter {
    inner: Arc<dyn object_store::ObjectStore>,
    signer: Option<Arc<dyn ObjectSigner>>,
    supports_attributes: bool,
}

impl ObjectStoreAdapter {
    /// Creates an in-memory object store (ideal for tests and ephemeral runs).
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(InMemory::new()),
            signer: None,
            supports_attributes: true,
        }
    }

    /// Creates a local-filesystem-backed object store rooted at `root`,
    /// creating the directory if it does not already exist.
    pub fn local_fs(root: impl AsRef<FsPath>) -> Result<Self, PortError> {
        let root = root.as_ref();
        std::fs::create_dir_all(root).map_err(|e| {
            PortError::Internal(format!(
                "failed to create object store directory {}: {e}",
                root.display()
            ))
        })?;
        let fs = LocalFileSystem::new_with_prefix(root).map_err(map_os_error)?;
        Ok(Self {
            inner: Arc::new(fs),
            signer: None,
            supports_attributes: false,
        })
    }

    /// Creates an S3/R2-compatible object store with presigned URL support
    /// enabled.
    pub fn s3(cfg: &S3Config) -> Result<Self, PortError> {
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&cfg.bucket)
            .with_region(&cfg.region)
            .with_allow_http(cfg.allow_http);
        if let Some(endpoint) = &cfg.endpoint {
            builder = builder.with_endpoint(endpoint);
        }
        if let Some(key_id) = &cfg.access_key_id {
            builder = builder.with_access_key_id(key_id);
        }
        if let Some(secret) = &cfg.secret_access_key {
            builder = builder.with_secret_access_key(secret);
        }
        let s3 = Arc::new(builder.build().map_err(map_os_error)?);
        let inner: Arc<dyn object_store::ObjectStore> = Arc::clone(&s3) as _;
        let signer: Arc<dyn ObjectSigner> = s3;
        Ok(Self {
            inner,
            signer: Some(signer),
            supports_attributes: true,
        })
    }
}

fn parse_path(key: &str) -> Result<StorePath, PortError> {
    StorePath::parse(key)
        .map_err(|e| PortError::InvalidInput(format!("invalid object key {key:?}: {e}")))
}

fn map_os_error(err: object_store::Error) -> PortError {
    match err {
        object_store::Error::NotFound { path, .. } => PortError::NotFound(path),
        object_store::Error::AlreadyExists { path, .. } => PortError::AlreadyExists(path),
        object_store::Error::Precondition { source, .. } => {
            PortError::CasConflict(source.to_string())
        }
        object_store::Error::InvalidPath { source } => PortError::InvalidInput(source.to_string()),
        object_store::Error::NotSupported { source } => PortError::Unsupported(source.to_string()),
        object_store::Error::NotImplemented => {
            PortError::Unsupported("object store operation not implemented".into())
        }
        object_store::Error::PermissionDenied { source, .. }
        | object_store::Error::Unauthenticated { source, .. } => {
            PortError::Unauthorized(source.to_string())
        }
        other => PortError::Unavailable(other.to_string()),
    }
}

fn to_object_meta(meta: object_store::ObjectMeta) -> ObjectMeta {
    ObjectMeta {
        key: meta.location.to_string(),
        size: meta.size,
        etag: meta.e_tag,
        content_type: None,
        last_modified_secs: Some(meta.last_modified.timestamp()),
    }
}

impl ObjectStore for ObjectStoreAdapter {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let path = parse_path(key)?;
            match inner.head(&path).await {
                Ok(meta) => Ok(Some(to_object_meta(meta))),
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(err) => Err(map_os_error(err)),
            }
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let path = parse_path(key)?;
            match inner.get(&path).await {
                Ok(result) => result.bytes().await.map(Some).map_err(map_os_error),
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(err) => Err(map_os_error(err)),
            }
        })
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let path = parse_path(key)?;
            match inner.get(&path).await {
                Ok(result) => {
                    let stream: ByteStream = Box::pin(result.into_stream().map_err(map_os_error));
                    Ok(Some(stream))
                }
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(err) => Err(map_os_error(err)),
            }
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if range.start > range.end {
                return Err(PortError::InvalidInput(format!(
                    "invalid byte range {}..{}",
                    range.start, range.end
                )));
            }
            let path = parse_path(key)?;
            if range.start == range.end {
                inner.head(&path).await.map_err(map_os_error)?;
                return Ok(Bytes::new());
            }
            inner.get_range(&path, range).await.map_err(map_os_error)
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let inner = Arc::clone(&self.inner);
        let supports_attributes = self.supports_attributes;
        Box::pin(async move {
            let path = parse_path(key)?;
            let mut attrs = Attributes::new();
            if supports_attributes {
                if let Some(ct) = opts.content_type {
                    attrs.insert(Attribute::ContentType, ct.into());
                }
                if let Some(cc) = opts.cache_control {
                    attrs.insert(Attribute::CacheControl, cc.into());
                }
            }
            let mode = if opts.if_not_exists {
                PutMode::Create
            } else {
                PutMode::Overwrite
            };
            let os_opts = OsPutOptions {
                mode,
                attributes: attrs,
                ..OsPutOptions::default()
            };
            inner
                .put_opts(&path, PutPayload::from_bytes(body), os_opts)
                .await
                .map(|_| ())
                .map_err(map_os_error)
        })
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            for key in keys {
                let path = parse_path(key)?;
                match inner.delete(&path).await {
                    Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
                    Err(err) => return Err(map_os_error(err)),
                }
            }
            Ok(())
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if limit == 0 {
                return Ok(ListPage {
                    objects: Vec::new(),
                    next_cursor: None,
                });
            }
            let clean_prefix = prefix.trim_start_matches('/');
            let list_dir = if clean_prefix.is_empty() {
                None
            } else if let Some(dir) = clean_prefix.strip_suffix('/') {
                let dir = dir.trim_end_matches('/');
                if dir.is_empty() {
                    None
                } else {
                    Some(parse_path(dir)?)
                }
            } else if let Some((dir, _)) = clean_prefix.rsplit_once('/') {
                let dir = dir.trim_end_matches('/');
                if dir.is_empty() {
                    None
                } else {
                    Some(parse_path(dir)?)
                }
            } else {
                None
            };
            let mut stream = inner.list(list_dir.as_ref());
            let mut all = Vec::new();
            while let Some(item) = stream.next().await {
                let meta = to_object_meta(item.map_err(map_os_error)?);
                if !clean_prefix.is_empty() && !meta.key.starts_with(clean_prefix) {
                    continue;
                }
                if cursor.is_some_and(|c| meta.key.as_str() <= c) {
                    continue;
                }
                all.push(meta);
            }
            all.sort_by(|a, b| a.key.cmp(&b.key));
            let limit = limit as usize;
            let has_more = all.len() > limit;
            if has_more {
                all.truncate(limit);
            }
            let next_cursor = if has_more {
                all.last().map(|m| m.key.clone())
            } else {
                None
            };
            Ok(ListPage {
                objects: all,
                next_cursor,
            })
        })
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        let signer = self.signer.clone();
        Box::pin(async move {
            let Some(signer) = signer else {
                return Ok(None);
            };
            let path = parse_path(&req.key)?;
            let method = match req.method {
                PresignMethod::Get => http::Method::GET,
                PresignMethod::Put => http::Method::PUT,
            };
            let expires = Duration::from_secs(req.expires_secs);
            let url = signer
                .signed_url(method, &path, expires)
                .await
                .map_err(map_os_error)?;
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut headers = Vec::new();
            if let Some(ct) = req.content_type {
                headers.push(("content-type".to_owned(), ct));
            }
            Ok(Some(PresignedUrl {
                url,
                headers,
                expires_at_secs: now_secs.saturating_add(req.expires_secs as i64),
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::object_store::collect_bounded;

    use super::*;

    async fn exercise_store(store: &ObjectStoreAdapter) {
        assert!(store.head("packs/missing.pack").await.unwrap().is_none());
        assert!(store.get("packs/missing.pack").await.unwrap().is_none());

        store
            .put(
                "packs/a.pack",
                Bytes::from_static(b"0123456789abcdef"),
                PutOptions {
                    content_type: Some("application/octet-stream".into()),
                    cache_control: Some("public, max-age=31536000, immutable".into()),
                    if_not_exists: true,
                },
            )
            .await
            .unwrap();

        // if_not_exists rejects duplicate write
        assert!(matches!(
            store
                .put(
                    "packs/a.pack",
                    Bytes::from_static(b"overwrite"),
                    PutOptions {
                        if_not_exists: true,
                        ..PutOptions::default()
                    },
                )
                .await,
            Err(PortError::AlreadyExists(_))
        ));

        store
            .put(
                "packs/b.pack",
                Bytes::from_static(b"bbb"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        store
            .put(
                "packs/c.pack",
                Bytes::from_static(b"ccc"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        store
            .put(
                "packs_other/x.pack",
                Bytes::from_static(b"xxx"),
                PutOptions::default(),
            )
            .await
            .unwrap();
        store
            .put(
                "lfs/other",
                Bytes::from_static(b"zzz"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let range = store.get_range("packs/a.pack", 4..10).await.unwrap();
        assert_eq!(range.as_ref(), b"456789");

        let stream = store.get_stream("packs/a.pack").await.unwrap().unwrap();
        assert_eq!(
            collect_bounded(stream, 64).await.unwrap().as_ref(),
            b"0123456789abcdef"
        );

        // Partial filename prefix works and does not treat "packs/a" as a
        // directory
        let partial = store.list("packs/a", None, 10).await.unwrap();
        assert_eq!(partial.objects.len(), 1);
        assert_eq!(partial.objects[0].key, "packs/a.pack");

        // Paginated prefix listing excludes sibling prefix "packs_other/"
        let p1 = store.list("packs/", None, 2).await.unwrap();
        assert_eq!(p1.objects.len(), 2);
        assert_eq!(p1.objects[0].key, "packs/a.pack");
        assert_eq!(p1.objects[1].key, "packs/b.pack");
        assert_eq!(p1.next_cursor.as_deref(), Some("packs/b.pack"));

        let p2 = store
            .list("packs/", p1.next_cursor.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(p2.objects.len(), 1);
        assert_eq!(p2.objects[0].key, "packs/c.pack");
        assert_eq!(p2.next_cursor, None);

        // Local/InMemory presign returns None so LFS uses knot fallback
        assert!(
            store
                .presign(PresignRequest {
                    method: PresignMethod::Put,
                    key: "lfs/obj".into(),
                    expires_secs: 60,
                    content_type: None,
                    content_length: None,
                })
                .await
                .unwrap()
                .is_none()
        );

        // Idempotent batch delete
        store
            .delete_batch(&["packs/a.pack".into(), "packs/does-not-exist".into()])
            .await
            .unwrap();
        assert!(store.head("packs/a.pack").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn in_memory_and_local_fs_object_stores_pass_contract() {
        let mem = ObjectStoreAdapter::in_memory();
        exercise_store(&mem).await;

        let dir = tempfile::tempdir().unwrap();
        let fs = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        exercise_store(&fs).await;
    }
}
