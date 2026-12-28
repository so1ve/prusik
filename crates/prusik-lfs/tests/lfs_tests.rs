use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use prusik_lfs::{
    BATCH_MEDIA_TYPE, BatchOperation, HashAlgo, IMMUTABLE_CACHE_CONTROL, LfsConfig, LfsError,
    LfsOid, MAX_BATCH_BODY_BYTES, MAX_BATCH_OBJECTS, PRIVATE_CACHE_CONTROL, TransferAdapter,
    etag_matches, get_object, handle_batch, if_range_allows, lfs_object_key, parse_batch_request,
    parse_single_byte_range, put_object,
};
use prusik_ports::{
    BoxFuture, ByteStream, ListPage, ObjectMeta, ObjectStore, PortError, PresignMethod,
    PresignRequest, PresignedUrl, PutOptions,
};
use prusik_types::{RepoDid, Sha256Digest, Visibility};
use serde_json::{Value, json};
use url::Url;

// ── In-memory ObjectStore test double with configurable presign/quota modes
// ───

#[derive(Clone, Copy)]
enum PresignMode {
    Disabled,
    Unsupported,
    Enabled,
}

struct StoredItem {
    bytes: Bytes,
    last_modified_secs: Option<i64>,
}

struct MockObjectStore {
    items: Mutex<BTreeMap<String, StoredItem>>,
    presign_mode: PresignMode,
    fail_quota: bool,
}

impl MockObjectStore {
    fn new(presign_mode: PresignMode) -> Self {
        Self {
            items: Mutex::new(BTreeMap::new()),
            presign_mode,
            fail_quota: false,
        }
    }

    fn insert(
        &self,
        key: impl Into<String>,
        bytes: impl Into<Bytes>,
        last_modified_secs: Option<i64>,
    ) {
        self.items.lock().unwrap().insert(
            key.into(),
            StoredItem {
                bytes: bytes.into(),
                last_modified_secs,
            },
        );
    }

    fn contains(&self, key: &str) -> bool {
        self.items.lock().unwrap().contains_key(key)
    }

    fn get_sync(&self, key: &str) -> Option<Bytes> {
        self.items.lock().unwrap().get(key).map(|i| i.bytes.clone())
    }
}

impl ObjectStore for MockObjectStore {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        let meta = self.items.lock().unwrap().get(key).map(|item| ObjectMeta {
            key: key.to_owned(),
            size: item.bytes.len() as u64,
            etag: None,
            content_type: Some("application/octet-stream".into()),
            last_modified_secs: item.last_modified_secs,
        });
        Box::pin(async move { Ok(meta) })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let val = self.items.lock().unwrap().get(key).map(|i| i.bytes.clone());
        Box::pin(async move { Ok(val) })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        let res = self
            .items
            .lock()
            .unwrap()
            .get(key)
            .map(|i| i.bytes.slice(range.start as usize..range.end as usize))
            .ok_or_else(|| PortError::NotFound(key.to_owned()));
        Box::pin(async move { res })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        if self.fail_quota {
            return Box::pin(async { Err(PortError::QuotaExceeded("disk full".into())) });
        }
        let mut map = self.items.lock().unwrap();
        if opts.if_not_exists && map.contains_key(key) {
            return Box::pin(async move { Err(PortError::AlreadyExists(key.to_owned())) });
        }
        map.insert(
            key.to_owned(),
            StoredItem {
                bytes: body,
                last_modified_secs: Some(1_700_000_000),
            },
        );
        Box::pin(async { Ok(()) })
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
        _cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        let objects = self
            .items
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .take(limit as usize)
            .map(|(k, v)| ObjectMeta {
                key: k.clone(),
                size: v.bytes.len() as u64,
                etag: None,
                content_type: None,
                last_modified_secs: v.last_modified_secs,
            })
            .collect();
        Box::pin(async move {
            Ok(ListPage {
                objects,
                next_cursor: None,
            })
        })
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        match self.presign_mode {
            PresignMode::Disabled => Box::pin(async { Ok(None) }),
            PresignMode::Unsupported => {
                Box::pin(async { Err(PortError::Unsupported("no presigner".into())) })
            }
            PresignMode::Enabled => {
                let verb = match req.method {
                    PresignMethod::Get => "get",
                    PresignMethod::Put => "put",
                };
                let url = Url::parse(&format!(
                    "https://r2.example.com/{}?X-Amz-Signature=sig&op={verb}",
                    req.key
                ))
                .unwrap();
                let mut headers = Vec::new();
                if let Some(ct) = req.content_type {
                    headers.push(("Content-Type".into(), ct));
                }
                Box::pin(async move {
                    Ok(Some(PresignedUrl {
                        url,
                        headers,
                        expires_at_secs: 1_700_003_600,
                    }))
                })
            }
        }
    }
}

fn repo_did() -> RepoDid {
    RepoDid::new("did:plc:squid").unwrap()
}

fn oid_of(data: &[u8]) -> LfsOid {
    LfsOid::from_digest(Sha256Digest::hash(data))
}

fn stream_of(chunks: Vec<&'static [u8]>) -> ByteStream {
    Box::pin(futures::stream::iter(
        chunks.into_iter().map(|c| Ok(Bytes::from_static(c))),
    ))
}

fn config() -> LfsConfig {
    LfsConfig::new(Url::parse("https://knot.example.com").unwrap())
}

// ── 1. Batch request validation
// ───────────────────────────────────────────────

#[test]
fn batch_request_validation_enforces_limits_transfers_hash_algo_and_oids() {
    let oid = oid_of(b"payload");

    // Valid request with default hash_algo and basic transfer
    let body = serde_json::to_vec(&json!({
        "operation": "download",
        "transfers": ["ssh", "basic"],
        "objects": [{ "oid": oid.as_str(), "size": 7 }]
    }))
    .unwrap();
    let req = parse_batch_request(&body).unwrap();
    assert_eq!(req.operation, BatchOperation::Download);
    assert_eq!(req.objects.len(), 1);

    // Unsupported transfer -> 422
    let err = parse_batch_request(
        &serde_json::to_vec(&json!({
            "operation": "upload",
            "transfers": ["ssh", "tus"],
            "objects": [{ "oid": oid.as_str(), "size": 7 }]
        }))
        .unwrap(),
    )
    .unwrap_err();
    assert_eq!(err, LfsError::UnsupportedTransfer);
    assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err.content_type(), BATCH_MEDIA_TYPE);
    let err_json: Value = serde_json::from_slice(&err.to_json_bytes()).unwrap();
    assert!(err_json["message"].as_str().unwrap().contains("basic"));

    // Unsupported hash_algo -> 409 Conflict
    let err = parse_batch_request(
        &serde_json::to_vec(&json!({
            "operation": "download",
            "hash_algo": "sha1",
            "objects": [{ "oid": oid.as_str(), "size": 7 }]
        }))
        .unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::CONFLICT);

    // > 1000 objects -> 422
    let too_many: Vec<Value> = (0..=MAX_BATCH_OBJECTS)
        .map(|_| json!({ "oid": oid.as_str(), "size": 7 }))
        .collect();
    let err = parse_batch_request(
        &serde_json::to_vec(&json!({
            "operation": "download",
            "objects": too_many
        }))
        .unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // > 1 MiB body -> 413
    let huge = vec![b' '; MAX_BATCH_BODY_BYTES + 1];
    let err = parse_batch_request(&huge).unwrap_err();
    assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Invalid OIDs rejected with 422
    for bad_oid in [
        "",
        "abc123",
        &"A".repeat(64), // uppercase rejected
        &"g".repeat(64), // non-hex rejected
        &"a".repeat(63), // too short
        &"a".repeat(65), // too long
        "../../../../../../etc/passwd000000000000000000000000000000000000",
    ] {
        let body = serde_json::to_vec(&json!({
            "operation": "download",
            "objects": [{ "oid": bad_oid, "size": 1 }]
        }))
        .unwrap();
        let err = parse_batch_request(&body).unwrap_err();
        assert_eq!(
            err.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad oid {bad_oid:?}"
        );
    }
}

// ── 2. Batch planner: presigned vs knot-hosted fallback authenticated
// semantics ─

#[test]
fn batch_planner_presigned_vs_fallback_authenticated_semantics() {
    block_on(async {
        let present_bytes = b"already-present-object";
        let present_oid = oid_of(present_bytes);
        let missing_oid = oid_of(b"brand-new-object");
        let cfg = config();

        // A. Presigned R2/S3 ObjectStore
        let presign_store = Arc::new(MockObjectStore::new(PresignMode::Enabled));
        presign_store.insert(
            lfs_object_key(&repo_did(), &present_oid),
            &present_bytes[..],
            Some(1_700_000_000),
        );

        let upload_body = serde_json::to_vec(&json!({
            "operation": "upload",
            "objects": [
                { "oid": present_oid.as_str(), "size": present_bytes.len() },
                { "oid": missing_oid.as_str(), "size": 16 }
            ]
        }))
        .unwrap();
        let resp = handle_batch(
            &cfg,
            presign_store.as_ref(),
            &repo_did(),
            "did:plc:squid",
            Visibility::Public,
            &upload_body,
        )
        .await
        .unwrap();
        assert_eq!(resp.transfer, TransferAdapter::Basic);
        assert_eq!(resp.hash_algo, Some(HashAlgo::Sha256));

        // Present object: authenticated=true, actions omitted
        let present_obj = &resp.objects[0];
        assert_eq!(present_obj.authenticated, Some(true));
        assert!(present_obj.actions.is_none());
        assert!(present_obj.error.is_none());

        // Missing object on presigned store: authenticated=true + presigned PUT
        // href + header
        let missing_obj = &resp.objects[1];
        assert_eq!(missing_obj.authenticated, Some(true));
        let upload_action = missing_obj
            .actions
            .as_ref()
            .unwrap()
            .upload
            .as_ref()
            .unwrap();
        assert!(
            upload_action
                .href
                .as_str()
                .starts_with("https://r2.example.com/lfs/did:plc:squid/")
        );
        assert_eq!(
            upload_action
                .header
                .as_ref()
                .unwrap()
                .get("Content-Type")
                .map(String::as_str),
            Some("application/octet-stream")
        );
        assert_eq!(upload_action.expires_in, Some(cfg.presign_expires_secs));

        // Download on presigned store
        let dl_body = serde_json::to_vec(&json!({
            "operation": "download",
            "objects": [
                { "oid": present_oid.as_str(), "size": present_bytes.len() },
                { "oid": missing_oid.as_str(), "size": 16 }
            ]
        }))
        .unwrap();
        let dl_resp = handle_batch(
            &cfg,
            presign_store.as_ref(),
            &repo_did(),
            "did:plc:squid",
            Visibility::Private,
            &dl_body,
        )
        .await
        .unwrap();
        assert_eq!(dl_resp.objects[0].authenticated, Some(true));
        assert!(
            dl_resp.objects[0]
                .actions
                .as_ref()
                .unwrap()
                .download
                .as_ref()
                .unwrap()
                .href
                .as_str()
                .starts_with("https://r2.example.com/")
        );
        assert!(dl_resp.objects[1].actions.is_none());
        assert_eq!(dl_resp.objects[1].error.as_ref().unwrap().code, 404);

        // B. Fallback store (presign returns Unsupported or None)
        for mode in [PresignMode::Disabled, PresignMode::Unsupported] {
            let fallback_store = Arc::new(MockObjectStore::new(mode));
            fallback_store.insert(
                lfs_object_key(&repo_did(), &present_oid),
                &present_bytes[..],
                Some(1_700_000_000),
            );

            let resp = handle_batch(
                &cfg,
                fallback_store.as_ref(),
                &repo_did(),
                "/did:plc:owner/anemone/",
                Visibility::Public,
                &upload_body,
            )
            .await
            .unwrap();

            // Present object keeps authenticated=true and omits actions
            assert_eq!(resp.objects[0].authenticated, Some(true));
            assert!(resp.objects[0].actions.is_none());

            // Missing upload object MUST OMIT `authenticated` so git-lfs
            // re-sends Authorization!
            assert_eq!(resp.objects[1].authenticated, None);
            let serialized = serde_json::to_value(&resp).unwrap();
            assert!(
                serialized["objects"][1].get("authenticated").is_none(),
                "fallback knot-hosted upload MUST omit `authenticated` in wire JSON"
            );
            assert_eq!(
                serialized["objects"][1]["actions"]["upload"]["href"],
                format!(
                    "https://knot.example.com/did:plc:owner/anemone/info/lfs/objects/{missing_oid}"
                )
            );

            // Download fallback: public -> authenticated: true; private ->
            // authenticated omitted
            let pub_dl = handle_batch(
                &cfg,
                fallback_store.as_ref(),
                &repo_did(),
                "did:plc:squid",
                Visibility::Public,
                &dl_body,
            )
            .await
            .unwrap();
            assert_eq!(pub_dl.objects[0].authenticated, Some(true));

            let priv_dl = handle_batch(
                &cfg,
                fallback_store.as_ref(),
                &repo_did(),
                "did:plc:squid",
                Visibility::Private,
                &dl_body,
            )
            .await
            .unwrap();
            assert_eq!(priv_dl.objects[0].authenticated, None);
        }

        // Oversized upload object gets per-object 413 error in batch
        let mut small_cfg = config();
        small_cfg.max_object_bytes = 10;
        let store = Arc::new(MockObjectStore::new(PresignMode::Disabled));
        let resp = handle_batch(
            &small_cfg,
            store.as_ref(),
            &repo_did(),
            "did:plc:squid",
            Visibility::Public,
            &serde_json::to_vec(&json!({
                "operation": "upload",
                "objects": [{ "oid": missing_oid.as_str(), "size": 11 }]
            }))
            .unwrap(),
        )
        .await
        .unwrap();
        assert!(resp.objects[0].actions.is_none());
        assert_eq!(resp.objects[0].error.as_ref().unwrap().code, 413);
    });
}

// ── 3. Direct GET: ETag, If-None-Match, Range, If-Range, Cache-Control
// ────────

#[test]
fn direct_get_supports_etag_if_none_match_range_if_range_and_visibility_cache() {
    block_on(async {
        let data = b"0123456789ab"; // 12 bytes
        let oid = oid_of(data);
        let modified = 1_700_000_000i64;
        let store = Arc::new(MockObjectStore::new(PresignMode::Disabled));
        store.insert(lfs_object_key(&repo_did(), &oid), &data[..], Some(modified));

        // Malformed OID -> 404
        let err = get_object(
            store.as_ref(),
            &repo_did(),
            "not-an-oid",
            Visibility::Public,
            &HeaderMap::new(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.status(), StatusCode::NOT_FOUND);

        // Full GET (public) -> 200 OK + immutable cache + ETag
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &HeaderMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(
            res.headers.get(header::CACHE_CONTROL).unwrap(),
            IMMUTABLE_CACHE_CONTROL
        );
        assert_eq!(res.headers.get(header::ETAG).unwrap(), oid.etag().as_str());
        assert_eq!(res.headers.get(header::CONTENT_LENGTH).unwrap(), "12");
        assert_eq!(res.body.collect().await.unwrap().as_ref(), data);

        // Full GET (private) -> private, no-store cache
        let priv_res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Private,
            &HeaderMap::new(),
        )
        .await
        .unwrap();
        assert_eq!(
            priv_res.headers.get(header::CACHE_CONTROL).unwrap(),
            PRIVATE_CACHE_CONTROL
        );

        // If-None-Match (exact, weak, list, wildcard) -> 304 Not Modified
        let etag = oid.etag();
        for inm in [
            etag.clone(),
            format!("W/{etag}"),
            format!("\"other\", {etag}"),
            "*".to_owned(),
        ] {
            let mut h = HeaderMap::new();
            h.insert(header::IF_NONE_MATCH, HeaderValue::from_str(&inm).unwrap());
            assert!(etag_matches(&h, &etag));
            let res = get_object(
                store.as_ref(),
                &repo_did(),
                oid.as_str(),
                Visibility::Public,
                &h,
            )
            .await
            .unwrap();
            assert_eq!(res.status, StatusCode::NOT_MODIFIED);
            assert!(res.body.collect().await.unwrap().is_empty());
        }

        // Single byte Range -> 206 Partial Content
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=2-5"));
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            res.headers.get(header::CONTENT_RANGE).unwrap(),
            "bytes 2-5/12"
        );
        assert_eq!(res.headers.get(header::CONTENT_LENGTH).unwrap(), "4");
        assert_eq!(res.body.collect().await.unwrap().as_ref(), b"2345");

        // Suffix Range bytes=-4 -> last 4 bytes
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=-4"));
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            res.headers.get(header::CONTENT_RANGE).unwrap(),
            "bytes 8-11/12"
        );
        assert_eq!(res.body.collect().await.unwrap().as_ref(), b"89ab");

        // Unsatisfiable Range -> 416 with Content-Range: bytes */12
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=20-25"));
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            res.headers.get(header::CONTENT_RANGE).unwrap(),
            "bytes */12"
        );

        // If-Range with matching strong ETag -> 206
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
        h.insert(header::IF_RANGE, HeaderValue::from_str(&etag).unwrap());
        assert!(if_range_allows(&h, &etag, Some(modified)));
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT);

        // If-Range with weak ETag MUST NOT match -> serves full 200 OK
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=0-3"));
        h.insert(
            header::IF_RANGE,
            HeaderValue::from_str(&format!("W/{etag}")).unwrap(),
        );
        assert!(!if_range_allows(&h, &etag, Some(modified)));
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.body.collect().await.unwrap().as_ref(), data);

        // If-Range with matching HTTP-date -> 206; mismatched date -> 200
        let http_date = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(modified as u64),
        );
        let mut h = HeaderMap::new();
        h.insert(header::RANGE, HeaderValue::from_static("bytes=0-1"));
        h.insert(header::IF_RANGE, HeaderValue::from_str(&http_date).unwrap());
        let res = get_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            Visibility::Public,
            &h,
        )
        .await
        .unwrap();
        assert_eq!(res.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(res.body.collect().await.unwrap().as_ref(), b"01");

        // Edge cases of range parser
        assert_eq!(
            parse_single_byte_range("bytes=0-99", 5).unwrap(),
            Some(0..5)
        );
        assert_eq!(parse_single_byte_range("bytes=0-1, 3-4", 5).unwrap(), None);
        assert!(parse_single_byte_range("bytes=3-1", 5).is_err());
        assert!(parse_single_byte_range("bytes=-0", 5).is_err());
    });
}

// ── 4. Direct PUT: Content-Length (411), max size (413), streaming SHA-256
// (422) ─

#[test]
fn direct_put_enforces_content_length_max_size_and_streaming_sha256() {
    block_on(async {
        let store = Arc::new(MockObjectStore::new(PresignMode::Disabled));
        let payload = b"hello git lfs streaming world";
        let oid = oid_of(payload);
        let key = lfs_object_key(&repo_did(), &oid);

        // Missing Content-Length -> 411 Length Required
        let err = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &HeaderMap::new(),
            stream_of(vec![payload]),
            1024,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::LENGTH_REQUIRED);
        assert!(!store.contains(&key));

        // Exceeds max_object_bytes -> 413 Payload Too Large
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(payload.len()));
        let err = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![payload]),
            10,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!store.contains(&key));

        // Size mismatch (body shorter than declared Content-Length) -> 422
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(payload.len() + 5));
        let err = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![b"hello ", b"git lfs streaming world"]),
            1024,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!store.contains(&key));

        // SHA-256 mismatch -> 422 and nothing persisted
        let wrong_body = b"hello git lfs corrupted world";
        assert_eq!(wrong_body.len(), payload.len());
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(wrong_body.len()));
        let err = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![b"hello git lfs ", b"corrupted world"]),
            1024,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(matches!(err, LfsError::HashMismatch { .. }));
        assert!(!store.contains(&key));

        // Valid multi-chunk streaming upload -> 200 OK & stored
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(payload.len()));
        let out = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![b"hello ", b"git lfs ", b"streaming world"]),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(out.oid, oid);
        assert_eq!(out.size, payload.len() as u64);
        assert!(!out.already_existed);
        assert_eq!(store.get_sync(&key).unwrap().as_ref(), payload);

        // Re-uploading exact same content is idempotent
        let out2 = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![payload]),
            1024,
        )
        .await
        .unwrap();
        assert!(out2.already_existed);

        // Conflicting duplicate Content-Length headers -> 411 Length Required
        let mut dup = HeaderMap::new();
        dup.append(header::CONTENT_LENGTH, HeaderValue::from(payload.len()));
        dup.append(header::CONTENT_LENGTH, HeaderValue::from(payload.len() + 1));
        let err = put_object(
            store.as_ref(),
            &repo_did(),
            oid.as_str(),
            &dup,
            stream_of(vec![payload]),
            1024,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::LENGTH_REQUIRED);

        // Storage QuotaExceeded maps to 507 Insufficient Storage
        let full_store = MockObjectStore {
            items: Mutex::new(BTreeMap::new()),
            presign_mode: PresignMode::Disabled,
            fail_quota: true,
        };
        let err = put_object(
            &full_store,
            &repo_did(),
            oid.as_str(),
            &h,
            stream_of(vec![payload]),
            1024,
        )
        .await
        .unwrap_err();
        assert_eq!(err.status(), StatusCode::INSUFFICIENT_STORAGE);
    });
}
