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
    ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignMethod, PresignRequest,
    PresignedUrl, PutOptions, portable_async_trait,
};
use prusik_types::UnixSeconds;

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
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(InMemory::new()),
            signer: None,
            supports_attributes: true,
            ordered_listing: true,
        }
    }

    pub fn local_fs(root: impl AsRef<FsPath>) -> Result<Self, PortError> {
        let root = root.as_ref();
        std::fs::create_dir_all(root).map_err(|e| {
            PortError::Internal(format!(
                "failed to create object store directory {}: {e}",
                root.display()
            ))
        })?;

        Ok(Self {
            inner: Arc::new(LocalFileSystem::new_with_prefix(root).map_err(map_os_error)?),
            signer: None,
            supports_attributes: false,
            ordered_listing: false,
        })
    }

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
        let inner: Arc<dyn object_store::ObjectStore> =
            Arc::clone(&s3) as Arc<dyn object_store::ObjectStore>;

        Ok(Self {
            inner,
            signer: Some(s3),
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

fn to_object_meta(meta: &object_store::ObjectMeta) -> ObjectMeta {
    ObjectMeta {
        key: meta.location.to_string(),
        size: meta.size,
        last_modified_secs: Some(UnixSeconds::new(meta.last_modified.timestamp())),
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
        let meta = to_object_meta(&item?);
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

fn add_signed_header(
    opts: SignedUrlOptions,
    headers: &mut Vec<(String, String)>,
    name: http::header::HeaderName,
    wire_name: &str,
    value: String,
) -> Result<SignedUrlOptions, PortError> {
    let hv = http::HeaderValue::from_str(&value).map_err(|e| {
        PortError::InvalidInput(format!("invalid presign {wire_name} {value:?}: {e}"))
    })?;
    headers.push((wire_name.to_owned(), value));

    Ok(opts.with_signed_header(name, hv))
}

#[portable_async_trait]
impl ObjectStore for ObjectStoreAdapter {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        match self.inner.head(&parse_path(key)?).await {
            Ok(meta) => Ok(Some(to_object_meta(&meta))),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(err) => Err(map_os_error(err)),
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        match self.inner.get(&parse_path(key)?).await {
            Ok(result) => result.bytes().await.map(Some).map_err(map_os_error),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(err) => Err(map_os_error(err)),
        }
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        if range.start > range.end {
            return Err(PortError::InvalidInput(format!(
                "invalid byte range {}..{}",
                range.start, range.end
            )));
        }

        let path = parse_path(key)?;
        if range.start == range.end {
            self.inner.head(&path).await.map_err(map_os_error)?;
            return Ok(Bytes::new());
        }

        self.inner
            .get_range(&path, range)
            .await
            .map_err(map_os_error)
    }

    async fn get_range_stream(
        &self,
        key: &str,
        start: u64,
        end_exclusive: Option<u64>,
    ) -> Result<Option<ByteStream>, PortError> {
        if let Some(end) = end_exclusive
            && end < start
        {
            return Err(PortError::InvalidInput(format!(
                "invalid byte range {start}..{end}"
            )));
        }

        let path = parse_path(key)?;
        if end_exclusive == Some(start) {
            return match self.inner.head(&path).await {
                Ok(_) => Ok(Some(Box::pin(futures::stream::empty()) as ByteStream)),
                Err(object_store::Error::NotFound { .. }) => Ok(None),
                Err(err) => Err(map_os_error(err)),
            };
        }

        let range = match end_exclusive {
            None if start == 0 => None,
            Some(end) => Some(GetRange::Bounded(start..end)),
            None => Some(GetRange::Offset(start)),
        };
        let opts = GetOptions {
            range,
            ..GetOptions::default()
        };

        match self.inner.get_opts(&path, opts).await {
            Ok(res) => Ok(Some(Box::pin(res.into_stream().map_err(map_os_error)))),
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(err) => Err(map_os_error(err)),
        }
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        let path = parse_path(key)?;
        let mut attributes = Attributes::new();
        if self.supports_attributes {
            if let Some(ct) = opts.content_type {
                attributes.insert(Attribute::ContentType, ct.into());
            }
            if let Some(cc) = opts.cache_control {
                attributes.insert(Attribute::CacheControl, cc.into());
            }
        }

        let os_opts = OsPutOptions {
            mode: if opts.if_not_exists {
                PutMode::Create
            } else {
                PutMode::Overwrite
            },
            attributes,
            ..OsPutOptions::default()
        };

        self.inner
            .put_opts(&path, PutPayload::from_bytes(body), os_opts)
            .await
            .map(|_| ())
            .map_err(map_os_error)
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        if keys.is_empty() {
            return Ok(());
        }

        let paths: Vec<object_store::Result<StorePath>> = keys
            .iter()
            .map(|k| parse_path(k).map(Ok))
            .collect::<Result<_, _>>()?;
        let mut results = self
            .inner
            .delete_stream(futures::stream::iter(paths).boxed());

        while let Some(res) = results.next().await {
            match res {
                Ok(_) | Err(object_store::Error::NotFound { .. }) => {}
                Err(err) => return Err(map_os_error(err)),
            }
        }

        Ok(())
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        if limit == 0 {
            return Ok(ListPage::default());
        }

        let clean = prefix.trim_start_matches('/');
        let dir = clean
            .rsplit_once('/')
            .map(|(d, _)| d.trim_end_matches('/'))
            .filter(|d| !d.is_empty())
            .map(parse_path)
            .transpose()?;

        let lim = limit as usize;
        let stop = self.ordered_listing.then_some(lim + 1);
        let mut objects = match cursor.and_then(|c| StorePath::parse(c).ok()) {
            Some(off) => match collect_list_stream(
                self.inner.list_with_offset(dir.as_ref(), &off),
                clean,
                cursor,
                stop,
            )
            .await
            {
                Ok(items) => items,
                Err(
                    object_store::Error::NotSupported { .. }
                    | object_store::Error::NotImplemented { .. },
                ) => collect_list_stream(self.inner.list(dir.as_ref()), clean, cursor, stop)
                    .await
                    .map_err(map_os_error)?,
                Err(err) => return Err(map_os_error(err)),
            },
            None => collect_list_stream(self.inner.list(dir.as_ref()), clean, cursor, stop)
                .await
                .map_err(map_os_error)?,
        };

        if !self.ordered_listing {
            objects.sort_by(|a, b| a.key.cmp(&b.key));
        }

        let has_more = objects.len() > lim;
        if has_more {
            objects.truncate(lim);
        }

        let next_cursor = has_more
            .then(|| objects.last().map(|m| m.key.clone()))
            .flatten();

        Ok(ListPage {
            objects,
            next_cursor,
        })
    }

    async fn presign(&self, req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        let Some(signer) = self.signer.as_ref() else {
            return Ok(None);
        };

        let path = parse_path(&req.key)?;
        let method = match req.method {
            PresignMethod::Get => http::Method::GET,
            PresignMethod::Put => http::Method::PUT,
        };
        let expires = Duration::from_secs(req.expires_secs);
        let (mut opts, mut headers) = (SignedUrlOptions::default(), Vec::new());

        if let Some(ct) = req.content_type {
            opts = add_signed_header(
                opts,
                &mut headers,
                http::header::CONTENT_TYPE,
                "Content-Type",
                ct,
            )?;
        }

        if let Some(checksum) = req.checksum_sha256_b64 {
            opts = add_signed_header(
                opts,
                &mut headers,
                http::header::HeaderName::from_static("x-amz-checksum-sha256"),
                "x-amz-checksum-sha256",
                checksum,
            )?;
        }

        if req.if_none_match_star {
            opts = add_signed_header(
                opts,
                &mut headers,
                http::header::IF_NONE_MATCH,
                "If-None-Match",
                "*".into(),
            )?;
        }

        // `object_store` forbids `content-length` in `with_signed_header`;
        // `x-amz-checksum-sha256` already binds exact body content and length.
        let url = if headers.is_empty() {
            signer.signed_url(method, &path, expires).await
        } else {
            signer.signed_url_opts(method, &path, expires, &opts).await
        }
        .map_err(map_os_error)?;

        Ok(Some(PresignedUrl { url, headers }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn drain(mut s: ByteStream) -> Bytes {
        let mut out = Vec::new();
        while let Some(chunk) = s.next().await {
            out.extend_from_slice(&chunk.unwrap());
        }

        Bytes::from(out)
    }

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

        assert!(matches!(
            store
                .put(
                    "packs/a.pack",
                    Bytes::from_static(b"x"),
                    PutOptions {
                        if_not_exists: true,
                        ..PutOptions::default()
                    }
                )
                .await,
            Err(PortError::AlreadyExists(_))
        ));

        for (k, v) in [
            ("packs/b.pack", &b"bbb"[..]),
            ("packs/c.pack", b"ccc"),
            ("packs_other/x.pack", b"xxx"),
        ] {
            store
                .put(k, Bytes::copy_from_slice(v), PutOptions::default())
                .await
                .unwrap();
        }

        // Range & stream reads (full, bounded, offset, zero-length, missing).
        assert_eq!(
            store
                .get_range("packs/a.pack", 4..10)
                .await
                .unwrap()
                .as_ref(),
            b"456789"
        );

        for (start, end, exp) in [
            (0, None, &b"0123456789abcdef"[..]),
            (4, Some(10), b"456789"),
            (10, None, b"abcdef"),
            (4, Some(4), b""),
        ] {
            let s = store
                .get_range_stream("packs/a.pack", start, end)
                .await
                .unwrap()
                .unwrap();

            assert_eq!(drain(s).await.as_ref(), exp);
        }

        assert!(
            store
                .get_range_stream("packs/missing.pack", 0, Some(4))
                .await
                .unwrap()
                .is_none()
        );

        // Partial filename prefix + sibling-excluding paginated listing.
        assert_eq!(
            store.list("packs/a", None, 10).await.unwrap().objects.len(),
            1
        );

        let p1 = store.list("packs/", None, 2).await.unwrap();
        assert_eq!(
            p1.objects
                .iter()
                .map(|m| m.key.as_str())
                .collect::<Vec<_>>(),
            vec!["packs/a.pack", "packs/b.pack"]
        );

        let p2 = store
            .list("packs/", p1.next_cursor.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(
            p2.objects
                .iter()
                .map(|m| m.key.as_str())
                .collect::<Vec<_>>(),
            vec!["packs/c.pack"]
        );
        assert_eq!(p2.next_cursor, None);

        // Local/InMemory presign returns None; delete_batch is idempotent &
        // rejects traversal.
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

        store.delete_batch(&[]).await.unwrap();
        store
            .delete_batch(&[
                "packs/a.pack".into(),
                "packs/missing".into(),
                "packs/b.pack".into(),
            ])
            .await
            .unwrap();

        assert!(
            store.head("packs/a.pack").await.unwrap().is_none()
                && store.head("packs/c.pack").await.unwrap().is_some()
        );
        assert!(matches!(
            store.delete_batch(&["../escape".into()]).await,
            Err(PortError::InvalidInput(_))
        ));

        // Multi-page prefix pagination via list_with_offset.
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

        let (mut got, mut cursor) = (Vec::new(), None);
        loop {
            let page = store.list("paged/", cursor.as_deref(), 6).await.unwrap();
            got.extend(page.objects.into_iter().map(|m| m.key));
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }

        assert_eq!(
            got,
            (0..25u32)
                .map(|i| format!("paged/item-{i:02}.bin"))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn in_memory_and_local_fs_object_stores_pass_contract() {
        exercise_store(&ObjectStoreAdapter::in_memory()).await;

        let dir = tempfile::tempdir().unwrap();
        exercise_store(&ObjectStoreAdapter::local_fs(dir.path().join("objects")).unwrap()).await;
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

        let checksum = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
        let put = s3
            .presign(PresignRequest {
                method: PresignMethod::Put,
                key: "lfs/did:plc:r1/obj".into(),
                expires_secs: 300,
                content_type: Some("application/octet-stream".into()),
                content_length: Some(4096),
                checksum_sha256_b64: Some(checksum.into()),
                if_none_match_star: true,
            })
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            put.headers,
            vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("x-amz-checksum-sha256".into(), checksum.into()),
                ("If-None-Match".into(), "*".into()),
            ]
        );

        let signed: Vec<String> = put
            .url
            .query_pairs()
            .find(|(k, _)| k == "X-Amz-SignedHeaders")
            .unwrap()
            .1
            .split(';')
            .map(str::to_owned)
            .collect();

        for h in [
            "host",
            "content-type",
            "if-none-match",
            "x-amz-checksum-sha256",
        ] {
            assert!(signed.iter().any(|s| s == h));
        }

        assert!(!signed.iter().any(|s| s == "content-length"));

        let get = s3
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
            .unwrap();

        assert!(get.headers.is_empty());
        assert_eq!(
            get.url
                .query_pairs()
                .find(|(k, _)| k == "X-Amz-SignedHeaders")
                .unwrap()
                .1,
            "host"
        );
    }
}
