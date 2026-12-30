use std::ops::Range;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::memory::InMemory;
use object_store::path::Path as StorePath;
use object_store::signer::{SignedUrlOptions, Signer as ObjectSigner};
use object_store::{
    Attribute, Attributes, GetOptions, GetRange, ObjectStoreExt, PutMode,
    PutOptions as OsPutOptions, PutPayload,
};
use prusik_ports::{
    BoxFuture, ByteStream, Clock, ListPage, ObjectMeta, ObjectStore, PortError, PresignMethod,
    PresignRequest, PresignedUrl, PutOptions,
};

use crate::SystemClock;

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
    ordered_listing: bool,
}

impl ObjectStoreAdapter {
    /// Creates an in-memory object store (ideal for tests and ephemeral runs).
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(InMemory::new()),
            signer: None,
            supports_attributes: true,
            ordered_listing: true,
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
            ordered_listing: false,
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
            ordered_listing: true,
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
        object_store::Error::NotImplemented { .. } => {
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

async fn collect_list_stream(
    mut stream: futures::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>,
    clean_prefix: &str,
    cursor: Option<&str>,
    stop_after: Option<usize>,
) -> object_store::Result<Vec<ObjectMeta>> {
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        let meta = to_object_meta(item?);
        if !clean_prefix.is_empty() && !meta.key.starts_with(clean_prefix) {
            if stop_after.is_some() && meta.key.as_str() > clean_prefix {
                break;
            }
            continue;
        }
        if cursor.is_some_and(|c| meta.key.as_str() <= c) {
            continue;
        }
        out.push(meta);
        if stop_after.is_some_and(|cap| out.len() >= cap) {
            break;
        }
    }

    Ok(out)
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

    fn get_range_stream<'a>(
        &'a self,
        key: &'a str,
        start: u64,
        end_exclusive: Option<u64>,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let range = match end_exclusive {
                None if start == 0 => return self.get_stream(key).await,
                Some(end) if end < start => {
                    return Err(PortError::InvalidInput(format!(
                        "invalid byte range {start}..{end}"
                    )));
                }
                Some(end) if end == start => {
                    let path = parse_path(key)?;
                    return match inner.head(&path).await {
                        Ok(_) => Ok(Some(Box::pin(futures::stream::empty()) as ByteStream)),
                        Err(object_store::Error::NotFound { .. }) => Ok(None),
                        Err(err) => Err(map_os_error(err)),
                    };
                }
                Some(end) => GetRange::Bounded(start..end),
                None => GetRange::Offset(start),
            };
            let path = parse_path(key)?;
            let opts = GetOptions {
                range: Some(range),
                ..GetOptions::default()
            };
            match inner.get_opts(&path, opts).await {
                Ok(result) => {
                    let stream: ByteStream = Box::pin(result.into_stream().map_err(map_os_error));
                    Ok(Some(stream))
                }
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(err) => Err(map_os_error(err)),
            }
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
        let ordered_listing = self.ordered_listing;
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

            let limit_usize = limit as usize;
            let offset_path = cursor.and_then(|c| StorePath::parse(c).ok());
            let mut objects = if let Some(offset) = offset_path.as_ref() {
                match collect_list_stream(
                    inner.list_with_offset(list_dir.as_ref(), offset),
                    clean_prefix,
                    cursor,
                    ordered_listing.then_some(limit_usize + 1),
                )
                .await
                {
                    Ok(items) => items,
                    Err(
                        object_store::Error::NotSupported { .. }
                        | object_store::Error::NotImplemented { .. },
                    ) => collect_list_stream(
                        inner.list(list_dir.as_ref()),
                        clean_prefix,
                        cursor,
                        ordered_listing.then_some(limit_usize + 1),
                    )
                    .await
                    .map_err(map_os_error)?,
                    Err(err) => return Err(map_os_error(err)),
                }
            } else {
                collect_list_stream(
                    inner.list(list_dir.as_ref()),
                    clean_prefix,
                    cursor,
                    ordered_listing.then_some(limit_usize + 1),
                )
                .await
                .map_err(map_os_error)?
            };

            if !ordered_listing {
                objects.sort_by(|a, b| a.key.cmp(&b.key));
            }
            let has_more = objects.len() > limit_usize;
            if has_more {
                objects.truncate(limit_usize);
            }
            let next_cursor = if has_more {
                objects.last().map(|m| m.key.clone())
            } else {
                None
            };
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
            let mut opts = SignedUrlOptions::default();
            let mut headers = Vec::new();
            if let Some(ct) = req.content_type {
                let header_val = http::HeaderValue::from_str(&ct).map_err(|e| {
                    PortError::InvalidInput(format!("invalid presign content-type {ct:?}: {e}"))
                })?;
                opts = opts.with_signed_header(http::header::CONTENT_TYPE, header_val);
                headers.push(("Content-Type".to_owned(), ct));
            }
            if let Some(checksum) = req.checksum_sha256_b64 {
                let header_val = http::HeaderValue::from_str(&checksum).map_err(|e| {
                    PortError::InvalidInput(format!(
                        "invalid presign x-amz-checksum-sha256 {checksum:?}: {e}"
                    ))
                })?;
                opts = opts.with_signed_header(
                    http::header::HeaderName::from_static("x-amz-checksum-sha256"),
                    header_val,
                );
                headers.push(("x-amz-checksum-sha256".to_owned(), checksum));
            }
            if req.if_none_match_star {
                opts = opts.with_signed_header(
                    http::header::IF_NONE_MATCH,
                    http::HeaderValue::from_static("*"),
                );
                headers.push(("If-None-Match".to_owned(), "*".to_owned()));
            }
            // Note: `object_store 0.14.3` forbids `content-length` in
            // `SignedUrlOptions::with_signed_header`
            // (`RESERVED_SIGNED_HEADERS`); `x-amz-checksum-sha256` already
            // cryptographically binds exact body content and length on S3/R2.
            let url = if headers.is_empty() {
                signer
                    .signed_url(method, &path, expires)
                    .await
                    .map_err(map_os_error)?
            } else {
                signer
                    .signed_url_opts(method, &path, expires, &opts)
                    .await
                    .map_err(map_os_error)?
            };
            let now_secs = SystemClock.now_unix_seconds();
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
    use prusik_testutil::collect_bounded;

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

        let bounded_stream = store
            .get_range_stream("packs/a.pack", 4, Some(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            collect_bounded(bounded_stream, 64).await.unwrap().as_ref(),
            b"456789"
        );

        let offset_stream = store
            .get_range_stream("packs/a.pack", 10, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            collect_bounded(offset_stream, 64).await.unwrap().as_ref(),
            b"abcdef"
        );

        let zero_stream = store
            .get_range_stream("packs/a.pack", 4, Some(4))
            .await
            .unwrap()
            .unwrap();
        assert!(collect_bounded(zero_stream, 64).await.unwrap().is_empty());

        assert!(
            store
                .get_range_stream("packs/missing.pack", 0, Some(4))
                .await
                .unwrap()
                .is_none()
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
                    checksum_sha256_b64: None,
                    if_none_match_star: false,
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

        // Multi-page prefix pagination via list_with_offset returns every key
        // in strict lexicographic order without duplicates or omissions.
        for i in 0..25u32 {
            store
                .put(
                    &format!("paged/item-{i:02}.bin"),
                    Bytes::from_static(b"v"),
                    PutOptions::default(),
                )
                .await
                .unwrap();
        }
        store
            .put(
                "paged_sibling/z.bin",
                Bytes::from_static(b"z"),
                PutOptions::default(),
            )
            .await
            .unwrap();

        let mut collected = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let page = store.list("paged/", cursor.as_deref(), 6).await.unwrap();
            collected.extend(page.objects.into_iter().map(|m| m.key));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        let expected: Vec<String> = (0..25u32)
            .map(|i| format!("paged/item-{i:02}.bin"))
            .collect();
        assert_eq!(collected, expected);
    }

    #[tokio::test]
    async fn in_memory_and_local_fs_object_stores_pass_contract() {
        let mem = ObjectStoreAdapter::in_memory();
        exercise_store(&mem).await;

        let dir = tempfile::tempdir().unwrap();
        let fs = ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap();
        exercise_store(&fs).await;
    }

    #[tokio::test]
    async fn s3_presign_binds_hardened_upload_headers_and_keeps_get_minimal() {
        let s3 = ObjectStoreAdapter::s3(&S3Config {
            bucket: "prusik-test-bucket".into(),
            region: "auto".into(),
            endpoint: Some("https://r2.example.invalid".into()),
            access_key_id: Some("AKIAIOSFODNN7EXAMPLE".into()),
            secret_access_key: Some("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            allow_http: false,
        })
        .unwrap();

        let checksum_b64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        let signed = s3
            .presign(PresignRequest {
                method: PresignMethod::Put,
                key: "lfs/did:plc:r1/obj".into(),
                expires_secs: 300,
                content_type: Some("application/octet-stream".into()),
                content_length: Some(4096),
                checksum_sha256_b64: Some(checksum_b64.into()),
                if_none_match_star: true,
            })
            .await
            .unwrap()
            .expect("S3 adapter returns presigned URL");
        assert_eq!(
            signed.headers,
            vec![
                (
                    "Content-Type".to_owned(),
                    "application/octet-stream".to_owned()
                ),
                ("x-amz-checksum-sha256".to_owned(), checksum_b64.to_owned()),
                ("If-None-Match".to_owned(), "*".to_owned()),
            ]
        );
        let signed_headers = signed
            .url
            .query_pairs()
            .find(|(k, _)| k == "X-Amz-SignedHeaders")
            .map(|(_, v)| v.into_owned())
            .expect("X-Amz-SignedHeaders present");
        let signed_set: Vec<&str> = signed_headers.split(';').collect();
        for expected in [
            "host",
            "content-type",
            "if-none-match",
            "x-amz-checksum-sha256",
        ] {
            assert!(
                signed_set.contains(&expected),
                "expected {expected} in X-Amz-SignedHeaders, got {signed_headers}"
            );
        }
        assert!(
            !signed_set.contains(&"content-length"),
            "object_store forbids content-length in X-Amz-SignedHeaders, got {signed_headers}"
        );

        let signed_get = s3
            .presign(PresignRequest {
                method: PresignMethod::Get,
                key: "lfs/did:plc:r1/obj".into(),
                expires_secs: 300,
                content_type: None,
                content_length: None,
                checksum_sha256_b64: None,
                if_none_match_star: false,
            })
            .await
            .unwrap()
            .expect("S3 adapter returns presigned GET URL");
        assert!(signed_get.headers.is_empty());
        let get_signed_headers = signed_get
            .url
            .query_pairs()
            .find(|(k, _)| k == "X-Amz-SignedHeaders")
            .map(|(_, v)| v.into_owned())
            .expect("X-Amz-SignedHeaders present");
        assert_eq!(get_signed_headers, "host");
    }
}
