use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderValue, StatusCode, header};
use prusik_ports::{ObjectStore, PutOptions, RepoMetaStore, StoredBlobMeta};
use prusik_protocol::format_attachment_content_disposition;
use prusik_types::{BlobCid, ObjectFormat, Oid, RepoDid};
use serde_json::json;
use url::Url;

use crate::social::blob_object_key;
use crate::social::blobs::BLOB_CSP;
use crate::tests::harness::{Harness, body_bytes, build_two_commit_pack, json_body};
use crate::{CoreBody, CoreRequest};

#[test]
fn rfc5987_content_disposition_edge_cases() {
    assert_eq!(
        format_attachment_content_disposition("readme.txt"),
        "attachment; filename=\"readme.txt\""
    );
    assert_eq!(
        format_attachment_content_disposition("my report (1).pdf"),
        "attachment; filename=\"my report (1).pdf\""
    );
    assert_eq!(
        format_attachment_content_disposition("说明.txt"),
        "attachment; filename=\"__.txt\"; filename*=UTF-8''%E8%AF%B4%E6%98%8E.txt"
    );
    assert_eq!(
        format_attachment_content_disposition("中文"),
        "attachment; filename=\"download\"; filename*=UTF-8''%E4%B8%AD%E6%96%87"
    );
    assert_eq!(
        format_attachment_content_disposition("a\"b\\c.txt"),
        "attachment; filename=\"a_b_c.txt\"; filename*=UTF-8''a%22b%5Cc.txt"
    );
    assert_eq!(
        format_attachment_content_disposition(""),
        "attachment; filename=\"download\"; filename*=UTF-8''"
    );

    for sample in [
        "readme.txt",
        "说明.txt",
        "中文",
        "a\"b\\c.txt",
        "line\nbreak.txt",
        "",
    ] {
        let disp = format_attachment_content_disposition(sample);
        assert!(
            HeaderValue::from_str(&disp).is_ok(),
            "Content-Disposition must always be a valid HeaderValue: {disp}"
        );
    }
}

#[test]
fn xrpc_head_and_if_match_preconditions_on_git_and_sync_endpoints() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("head-precond", false, "hp-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &repo_did_str,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "hp-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(b"head-precond-png-body");
        let blob_cid = BlobCid::from_bytes(&png);
        let blob_key = blob_object_key(&repo_did, blob_cid);
        h.objects
            .put(&blob_key, Bytes::from(png.clone()), PutOptions::default())
            .await
            .unwrap();

        // 1. org.tangled.git.getBlob: HEAD + If-Match 412 + 304 + wildcard.
        let blob_q = format!("repo={repo_did_str}&ref=main&path=README.md");
        let git_blob_get = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.git.getBlob").with_query(&blob_q))
            .await;
        assert_eq!(git_blob_get.status, StatusCode::OK);
        let git_blob_len = body_bytes(&git_blob_get).len().to_string();
        let git_blob_etag = git_blob_get.header_str(&header::ETAG).unwrap().to_owned();
        assert_eq!(
            git_blob_get.header_str(&header::CONTENT_LENGTH),
            Some(git_blob_len.as_str())
        );

        let git_blob_head = h
            .service
            .handle_http(CoreRequest::head("/xrpc/org.tangled.git.getBlob").with_query(&blob_q))
            .await;
        assert_eq!(git_blob_head.status, StatusCode::OK);
        assert_eq!(
            git_blob_head.header_str(&header::CONTENT_LENGTH),
            Some(git_blob_len.as_str())
        );
        assert_eq!(
            git_blob_head.header_str(&header::ETAG),
            Some(git_blob_etag.as_str())
        );
        assert!(body_bytes(&git_blob_head).is_empty());

        let git_blob_head_304 = h
            .service
            .handle_http(
                CoreRequest::head("/xrpc/org.tangled.git.getBlob")
                    .with_query(&blob_q)
                    .with_header(header::IF_NONE_MATCH, &git_blob_etag),
            )
            .await;
        assert_eq!(git_blob_head_304.status, StatusCode::NOT_MODIFIED);
        assert!(
            git_blob_head_304
                .header_str(&header::CONTENT_LENGTH)
                .is_none()
        );
        assert!(body_bytes(&git_blob_head_304).is_empty());

        let weak_git_etag = format!("W/{git_blob_etag}");
        for bad_im in ["\"mismatch\"", weak_git_etag.as_str()] {
            let precond = h
                .service
                .handle_http(
                    CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                        .with_query(&blob_q)
                        .with_header(header::IF_MATCH, bad_im)
                        .with_header(header::IF_NONE_MATCH, &git_blob_etag),
                )
                .await;
            assert_eq!(precond.status, StatusCode::PRECONDITION_FAILED);
            assert_eq!(
                precond.header_str(&header::ETAG),
                Some(git_blob_etag.as_str())
            );
            assert_eq!(precond.header_str(&header::CACHE_CONTROL), Some("no-cache"));
            assert!(body_bytes(&precond).is_empty());
        }
        let git_blob_match = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(&blob_q)
                    .with_header(header::IF_MATCH, &git_blob_etag),
            )
            .await;
        assert_eq!(git_blob_match.status, StatusCode::OK);

        // 2. com.atproto.sync.getBlob: HEAD (full & range) + If-Match 412.
        let sync_q = format!("did={repo_did_str}&cid={blob_cid}");
        let sync_head = h
            .service
            .handle_http(CoreRequest::head("/xrpc/com.atproto.sync.getBlob").with_query(&sync_q))
            .await;
        assert_eq!(sync_head.status, StatusCode::OK);
        assert_eq!(
            sync_head.header_str(&header::CONTENT_LENGTH),
            Some(png.len().to_string().as_str())
        );
        assert_eq!(
            sync_head.header_str(&header::CONTENT_TYPE),
            Some("image/png")
        );
        let sync_etag = sync_head.header_str(&header::ETAG).unwrap().to_owned();
        assert!(body_bytes(&sync_head).is_empty());

        let sync_head_range = h
            .service
            .handle_http(
                CoreRequest::head("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&sync_q)
                    .with_header(header::RANGE, "bytes=0-7"),
            )
            .await;
        assert_eq!(sync_head_range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            sync_head_range.header_str(&header::CONTENT_LENGTH),
            Some("8")
        );
        assert_eq!(
            sync_head_range.header_str(&header::CONTENT_RANGE),
            Some(format!("bytes 0-7/{}", png.len()).as_str())
        );
        assert!(body_bytes(&sync_head_range).is_empty());

        let sync_412 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&sync_q)
                    .with_header(header::IF_MATCH, "\"not-matching\""),
            )
            .await;
        assert_eq!(sync_412.status, StatusCode::PRECONDITION_FAILED);
        assert_eq!(sync_412.header_str(&header::ETAG), Some(sync_etag.as_str()));
        assert_eq!(
            sync_412.header_str(&header::CACHE_CONTROL),
            Some("no-cache")
        );
        assert!(body_bytes(&sync_412).is_empty());

        // 3. org.tangled.git.getTree: HEAD + If-Match 412.
        let tree_q = format!("repo={repo_did_str}&ref=main");
        let tree_get = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.git.getTree").with_query(&tree_q))
            .await;
        assert_eq!(tree_get.status, StatusCode::OK);
        let tree_len = body_bytes(&tree_get).len().to_string();
        let tree_etag = tree_get.header_str(&header::ETAG).unwrap().to_owned();

        let tree_head = h
            .service
            .handle_http(CoreRequest::head("/xrpc/org.tangled.git.getTree").with_query(&tree_q))
            .await;
        assert_eq!(tree_head.status, StatusCode::OK);
        assert_eq!(
            tree_head.header_str(&header::CONTENT_LENGTH),
            Some(tree_len.as_str())
        );
        assert_eq!(
            tree_head.header_str(&header::ETAG),
            Some(tree_etag.as_str())
        );
        assert!(body_bytes(&tree_head).is_empty());

        let tree_412 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(&tree_q)
                    .with_header(header::IF_MATCH, "\"wrong-tree\""),
            )
            .await;
        assert_eq!(tree_412.status, StatusCode::PRECONDITION_FAILED);
        assert_eq!(tree_412.header_str(&header::ETAG), Some(tree_etag.as_str()));

        // 4. org.tangled.git.getArchive: HEAD (full & range) + If-Match 412.
        let arch_q = format!("repo={repo_did_str}&ref=main&prefix=demo");
        let arch_get = h
            .service
            .handle_http(CoreRequest::get("/xrpc/org.tangled.git.getArchive").with_query(&arch_q))
            .await;
        assert_eq!(arch_get.status, StatusCode::OK);
        let arch_len = body_bytes(&arch_get).len().to_string();
        let arch_etag = arch_get.header_str(&header::ETAG).unwrap().to_owned();

        let arch_head = h
            .service
            .handle_http(CoreRequest::head("/xrpc/org.tangled.git.getArchive").with_query(&arch_q))
            .await;
        assert_eq!(arch_head.status, StatusCode::OK);
        assert_eq!(
            arch_head.header_str(&header::CONTENT_LENGTH),
            Some(arch_len.as_str())
        );
        assert_eq!(
            arch_head.header_str(&header::ETAG),
            Some(arch_etag.as_str())
        );
        assert!(arch_head.header_str(&header::LINK).is_some());
        assert!(body_bytes(&arch_head).is_empty());

        let arch_head_range = h
            .service
            .handle_http(
                CoreRequest::head("/xrpc/org.tangled.git.getArchive")
                    .with_query(&arch_q)
                    .with_header(header::RANGE, "bytes=0-3"),
            )
            .await;
        assert_eq!(arch_head_range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            arch_head_range.header_str(&header::CONTENT_LENGTH),
            Some("4")
        );
        assert!(body_bytes(&arch_head_range).is_empty());

        let arch_412 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(&arch_q)
                    .with_header(header::IF_MATCH, format!("W/{arch_etag}").as_str()),
            )
            .await;
        assert_eq!(arch_412.status, StatusCode::PRECONDITION_FAILED);
        assert_eq!(arch_412.header_str(&header::ETAG), Some(arch_etag.as_str()));
        assert!(arch_412.header_str(&header::LINK).is_some());
        assert!(body_bytes(&arch_412).is_empty());

        // 5. HEAD on missing blob returns 404 with empty body.
        let head_404 = h
            .service
            .handle_http(
                CoreRequest::head("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={repo_did_str}&ref=main&path=missing.txt")),
            )
            .await;
        assert_eq!(head_404.status, StatusCode::NOT_FOUND);
        assert!(body_bytes(&head_404).is_empty());
    });
}

#[test]
fn sync_get_blob_ranges_if_range_cache_control_and_magic_mime_only() {
    block_on(async {
        let h = Harness::new();
        let pub_did_str = h.create_repo("blob-pub", false, "bp-create").await;
        let pub_did = RepoDid::new(&pub_did_str).unwrap();
        let priv_did_str = h.create_repo("blob-priv", true, "bpr-create").await;
        let priv_did = RepoDid::new(&priv_did_str).unwrap();

        // 1. Spoofed DB mime_type ("text/javascript") must be ignored on
        //    download -> served as application/octet-stream.
        let js_payload = b"console.log('spoofed');".to_vec();
        let js_cid = BlobCid::from_bytes(&js_payload);
        let js_key = blob_object_key(&pub_did, js_cid);
        h.objects
            .put(
                &js_key,
                Bytes::from(js_payload.clone()),
                PutOptions::default(),
            )
            .await
            .unwrap();
        h.meta
            .register_blob(
                &pub_did,
                StoredBlobMeta {
                    cid: js_cid,
                    mime_type: "text/javascript".to_owned(),
                    size: js_payload.len() as u64,
                    rev: None,
                    created_at_secs: prusik_types::UnixSeconds::new(h.now_secs),
                },
            )
            .await
            .unwrap();

        let js_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={pub_did_str}&cid={js_cid}")),
            )
            .await;
        assert_eq!(js_resp.status, StatusCode::OK);
        assert_eq!(
            js_resp.header_str(&header::CONTENT_TYPE),
            Some("application/octet-stream")
        );
        assert_eq!(js_resp.header_str(&header::CACHE_CONTROL), Some("no-cache"));
        assert_eq!(
            js_resp.header_str(&header::X_CONTENT_TYPE_OPTIONS),
            Some("nosniff")
        );
        assert_eq!(
            js_resp.header_str(&header::CONTENT_SECURITY_POLICY),
            Some(BLOB_CSP)
        );
        let expected_js_etag = format!("\"{}\"", js_cid.digest().to_hex());
        assert_eq!(
            js_resp.header_str(&header::ETAG),
            Some(expected_js_etag.as_str())
        );

        // 2. PNG magic bytes (even with spoofed DB mime) -> image/png.
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(b"0123456789abcdef");
        let png_cid = BlobCid::from_bytes(&png);
        let png_key = blob_object_key(&pub_did, png_cid);
        h.objects
            .put(&png_key, Bytes::from(png.clone()), PutOptions::default())
            .await
            .unwrap();
        h.meta
            .register_blob(
                &pub_did,
                StoredBlobMeta {
                    cid: png_cid,
                    mime_type: "text/javascript".to_owned(),
                    size: png.len() as u64,
                    rev: None,
                    created_at_secs: prusik_types::UnixSeconds::new(h.now_secs),
                },
            )
            .await
            .unwrap();

        let png_q = format!("did={pub_did_str}&cid={png_cid}");
        let png_etag = format!("\"{}\"", png_cid.digest().to_hex());
        let png_resp = h
            .service
            .handle_http(CoreRequest::get("/xrpc/com.atproto.sync.getBlob").with_query(&png_q))
            .await;
        assert_eq!(png_resp.status, StatusCode::OK);
        assert_eq!(
            png_resp.header_str(&header::CONTENT_TYPE),
            Some("image/png")
        );
        assert_eq!(png_resp.header_str(&header::ETAG), Some(png_etag.as_str()));
        assert_eq!(
            png_resp.header_str(&header::CACHE_CONTROL),
            Some("no-cache")
        );
        assert_eq!(png_resp.header_str(&header::ACCEPT_RANGES), Some("bytes"));

        // 3. MP4 magic bytes -> video/mp4.
        let mut mp4 = Vec::new();
        mp4.extend_from_slice(&24u32.to_be_bytes());
        mp4.extend_from_slice(b"ftypisom");
        mp4.extend_from_slice(&0u32.to_be_bytes());
        mp4.extend_from_slice(b"isommp42");
        let mp4_cid = BlobCid::from_bytes(&mp4);
        let mp4_key = blob_object_key(&pub_did, mp4_cid);
        h.objects
            .put(&mp4_key, Bytes::from(mp4), PutOptions::default())
            .await
            .unwrap();
        let mp4_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={pub_did_str}&cid={mp4_cid}")),
            )
            .await;
        assert_eq!(mp4_resp.status, StatusCode::OK);
        assert_eq!(
            mp4_resp.header_str(&header::CONTENT_TYPE),
            Some("video/mp4")
        );

        // 4. 206 Partial Content (explicit & suffix), 416, If-Range, 304, 412.
        let partial = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&png_q)
                    .with_header(header::RANGE, "bytes=8-11"),
            )
            .await;
        assert_eq!(partial.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.header_str(&header::CONTENT_LENGTH), Some("4"));
        assert_eq!(
            partial.header_str(&header::CONTENT_RANGE),
            Some(format!("bytes 8-11/{}", png.len()).as_str())
        );
        assert_eq!(
            partial.body,
            CoreBody::ObjectRange {
                key: png_key.clone(),
                offset: Some(8),
                length: Some(4),
            }
        );
        assert_eq!(h.resolve_body(&partial.body).await.as_ref(), b"0123");
        assert_eq!(
            partial.header_str(&header::X_CONTENT_TYPE_OPTIONS),
            Some("nosniff")
        );
        assert_eq!(
            partial.header_str(&header::CONTENT_SECURITY_POLICY),
            Some(BLOB_CSP)
        );

        let suffix = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&png_q)
                    .with_header(header::RANGE, "bytes=-4"),
            )
            .await;
        assert_eq!(suffix.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(h.resolve_body(&suffix.body).await.as_ref(), b"cdef");

        let unsat = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&png_q)
                    .with_header(header::RANGE, "bytes=999-1000"),
            )
            .await;
        assert_eq!(unsat.status, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            unsat.header_str(&header::CONTENT_RANGE),
            Some(format!("bytes */{}", png.len()).as_str())
        );

        // If-Range: strong matching ETag -> 206; mismatched or weak -> 200.
        let if_range_ok = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&png_q)
                    .with_header(header::RANGE, "bytes=0-3")
                    .with_header(header::IF_RANGE, &png_etag),
            )
            .await;
        assert_eq!(if_range_ok.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(if_range_ok.header_str(&header::CONTENT_LENGTH), Some("4"));

        let weak_png_etag = format!("W/{png_etag}");
        for bad_ir in ["\"stale\"", weak_png_etag.as_str()] {
            let full_fallback = h
                .service
                .handle_http(
                    CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                        .with_query(&png_q)
                        .with_header(header::RANGE, "bytes=0-3")
                        .with_header(header::IF_RANGE, bad_ir),
                )
                .await;
            assert_eq!(full_fallback.status, StatusCode::OK);
            assert_eq!(
                full_fallback.header_str(&header::CONTENT_LENGTH),
                Some(png.len().to_string().as_str())
            );
        }

        // If-None-Match -> 304.
        let not_mod = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(&png_q)
                    .with_header(header::IF_NONE_MATCH, &png_etag),
            )
            .await;
        assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);
        assert_eq!(not_mod.header_str(&header::ETAG), Some(png_etag.as_str()));
        assert_eq!(not_mod.header_str(&header::CACHE_CONTROL), Some("no-cache"));
        assert!(body_bytes(&not_mod).is_empty());

        // 5. Private repo sync.getBlob -> Cache-Control: no-store.
        let priv_key = blob_object_key(&priv_did, png_cid);
        h.objects
            .put(&priv_key, Bytes::from(png), PutOptions::default())
            .await
            .unwrap();
        let priv_resp = h
            .get_xrpc_authed(
                "com.atproto.sync.getBlob",
                Some(&format!("did={priv_did_str}&cid={png_cid}")),
                &h.alice_signer,
                &h.alice,
                &priv_did_str,
                "priv-blob-get",
            )
            .await;
        assert_eq!(priv_resp.status, StatusCode::OK);
        assert_eq!(
            priv_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
        assert_eq!(
            priv_resp.header_str(&header::CONTENT_TYPE),
            Some("image/png")
        );
    });
}

#[test]
fn mint_link_chinese_filename_rfc5987_and_invalid_token_security_headers() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("link-zh-priv", true, "lz-priv-cr").await;
        let pub_did = h.create_repo("link-zh-pub", false, "lz-pub-cr").await;

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        for (did, jti) in [(&priv_did, "lz-push-priv"), (&pub_did, "lz-push-pub")] {
            assert_eq!(
                h.push_pack(
                    did,
                    Oid::null(ObjectFormat::Sha1),
                    c2,
                    "refs/heads/main",
                    &pack,
                    jti,
                )
                .await
                .status,
                StatusCode::OK
            );
        }

        // 1. Mixed Chinese + ASCII extension filename -> RFC 5987 header.
        let ml_zh = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": priv_did,
                    "method": "org.tangled.git.getBlob",
                    "params": {
                        "repo": priv_did,
                        "ref": "main",
                        "path": "README.md",
                    },
                    "download": "使用说明.txt",
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "lz-mint-1",
            )
            .await;
        assert_eq!(ml_zh.status, StatusCode::OK);
        let url_zh = Url::parse(json_body(&ml_zh)["url"].as_str().unwrap()).unwrap();

        let resp_zh = h
            .service
            .handle_http(CoreRequest::get(url_zh.path()).with_query(url_zh.query().unwrap()))
            .await;
        assert_eq!(resp_zh.status, StatusCode::OK);
        assert_eq!(
            resp_zh.header_str(&header::CONTENT_DISPOSITION),
            Some(
                "attachment; filename=\"____.txt\"; \
                 filename*=UTF-8''%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E.txt"
            )
        );
        assert_eq!(resp_zh.header_str(&header::CACHE_CONTROL), Some("no-store"));
        assert_eq!(
            resp_zh.header_str(&header::REFERRER_POLICY),
            Some("no-referrer")
        );
        assert_eq!(
            resp_zh.header_str(&header::X_CONTENT_TYPE_OPTIONS),
            Some("nosniff")
        );

        // HEAD on minted link preserves RFC 5987 Content-Disposition and
        // security headers with empty body.
        let head_zh = h
            .service
            .handle_http(CoreRequest::head(url_zh.path()).with_query(url_zh.query().unwrap()))
            .await;
        assert_eq!(head_zh.status, StatusCode::OK);
        assert_eq!(
            head_zh.header_str(&header::CONTENT_DISPOSITION),
            resp_zh.header_str(&header::CONTENT_DISPOSITION)
        );
        assert_eq!(
            head_zh.header_str(&header::CONTENT_LENGTH),
            resp_zh.header_str(&header::CONTENT_LENGTH)
        );
        assert!(body_bytes(&head_zh).is_empty());

        // 2. Pure Chinese filename falls back ASCII filename to "download".
        let ml_pure = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": priv_did,
                    "method": "org.tangled.git.getBlob",
                    "params": {
                        "repo": priv_did,
                        "ref": "main",
                        "path": "README.md",
                    },
                    "download": "秘密",
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "lz-mint-2",
            )
            .await;
        assert_eq!(ml_pure.status, StatusCode::OK);
        let url_pure = Url::parse(json_body(&ml_pure)["url"].as_str().unwrap()).unwrap();
        let resp_pure = h
            .service
            .handle_http(CoreRequest::get(url_pure.path()).with_query(url_pure.query().unwrap()))
            .await;
        assert_eq!(resp_pure.status, StatusCode::OK);
        assert_eq!(
            resp_pure.header_str(&header::CONTENT_DISPOSITION),
            Some("attachment; filename=\"download\"; filename*=UTF-8''%E7%A7%98%E5%AF%86")
        );

        // 3. Invalid ?token= MUST ALWAYS attach the 3 security headers across
        //    404, 400, unknown NSID, and public-repo 200 degradation!
        let cases = [
            (
                CoreRequest::get("/xrpc/org.tangled.git.getBlob").with_query(format!(
                    "repo={priv_did}&ref=main&path=README.md&token=bogus"
                )),
                StatusCode::NOT_FOUND,
            ),
            (
                CoreRequest::get("/xrpc/org.tangled.git.getBlob").with_query("token=bogus"),
                StatusCode::BAD_REQUEST,
            ),
            (
                CoreRequest::get("/xrpc/org.tangled.unknownMethod").with_query("token=bogus"),
                StatusCode::NOT_FOUND,
            ),
            (
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={pub_did}&ref=main&token=bogus")),
                StatusCode::OK,
            ),
        ];
        for (req, expected_status) in cases {
            let resp = h.service.handle_http(req).await;
            assert_eq!(resp.status, expected_status);
            assert_eq!(resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
            assert_eq!(
                resp.header_str(&header::REFERRER_POLICY),
                Some("no-referrer")
            );
            assert_eq!(
                resp.header_str(&header::X_CONTENT_TYPE_OPTIONS),
                Some("nosniff")
            );
            assert!(resp.header_str(&header::CONTENT_DISPOSITION).is_none());
        }
    });
}

#[test]
fn public_git_json_xrpc_reads_return_etag_short_cache_control_304_and_412() {
    block_on(async {
        let h = Harness::new();
        let pub_did = h.create_repo("json-reads-pub", false, "jrp-cr").await;
        let priv_did = h.create_repo("json-reads-priv", true, "jrpr-cr").await;

        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_eq!(
            h.push_pack(
                &pub_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "jrp-push-main",
            )
            .await
            .status,
            StatusCode::OK
        );
        // Add a lightweight tag so listTags / getTag return real entries too.
        assert_eq!(
            h.push_pack(
                &pub_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/tags/v1.0",
                &[],
                "jrp-push-tag",
            )
            .await
            .status,
            StatusCode::OK
        );
        assert_eq!(
            h.push_pack(
                &priv_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "jrpr-push-main",
            )
            .await
            .status,
            StatusCode::OK
        );

        let mutable_endpoints = [
            (
                "org.tangled.git.getTree",
                format!("repo={pub_did}&ref=main"),
            ),
            ("org.tangled.git.getTree", format!("repo={pub_did}")),
            (
                "org.tangled.git.getTree",
                format!("repo={pub_did}&ref=v1.0"),
            ),
            (
                "org.tangled.git.listCommits",
                format!("repo={pub_did}&ref=main"),
            ),
            ("org.tangled.git.listBranches", format!("repo={pub_did}")),
            (
                "org.tangled.git.getBranch",
                format!("repo={pub_did}&name=main"),
            ),
            ("org.tangled.git.listTags", format!("repo={pub_did}")),
            ("org.tangled.git.getTag", format!("repo={pub_did}&tag=v1.0")),
            (
                "org.tangled.git.getEntry",
                format!("repo={pub_did}&ref=main&path=README.md"),
            ),
            (
                "org.tangled.git.getBlame",
                format!("repo={pub_did}&ref=main&path=README.md"),
            ),
            (
                "org.tangled.git.getDiff",
                format!("repo={pub_did}&base={c1}&head=main"),
            ),
            (
                "org.tangled.git.getDiff",
                format!("repo={pub_did}&base=v1.0&head={c2}"),
            ),
            (
                "org.tangled.git.listLanguages",
                format!("repo={pub_did}&ref=main"),
            ),
            ("org.tangled.git.listRefs", format!("repo={pub_did}")),
        ];

        for (nsid, query) in &mutable_endpoints {
            let path = format!("/xrpc/{nsid}");
            let ok = h
                .service
                .handle_http(CoreRequest::get(&path).with_query(query))
                .await;
            assert_eq!(
                ok.status,
                StatusCode::OK,
                "{nsid} ({query}) should return 200"
            );
            assert_eq!(
                ok.header_str(&header::CACHE_CONTROL),
                Some("public, max-age=15, stale-while-revalidate=60"),
                "{nsid} ({query}) public mutable Cache-Control"
            );
            let etag = ok
                .header_str(&header::ETAG)
                .unwrap_or_else(|| panic!("{nsid} missing ETag"))
                .to_owned();
            assert!(etag.starts_with('"') && etag.ends_with('"'));
            assert_eq!(
                ok.header_str(&header::CONTENT_LENGTH),
                Some(body_bytes(&ok).len().to_string().as_str())
            );

            let not_mod = h
                .service
                .handle_http(
                    CoreRequest::get(&path)
                        .with_query(query)
                        .with_header(header::IF_NONE_MATCH, &etag),
                )
                .await;
            assert_eq!(
                not_mod.status,
                StatusCode::NOT_MODIFIED,
                "{nsid} matching If-None-Match -> 304"
            );
            assert_eq!(not_mod.header_str(&header::ETAG), Some(etag.as_str()));
            assert!(body_bytes(&not_mod).is_empty());

            let precond = h
                .service
                .handle_http(
                    CoreRequest::get(&path)
                        .with_query(query)
                        .with_header(header::IF_MATCH, "\"mismatch\""),
                )
                .await;
            assert_eq!(
                precond.status,
                StatusCode::PRECONDITION_FAILED,
                "{nsid} mismatched If-Match -> 412"
            );
            assert_eq!(precond.header_str(&header::ETAG), Some(etag.as_str()));
            assert!(body_bytes(&precond).is_empty());
        }

        // Exact commit OIDs on public JSON Git read endpoints emit long-lived
        // immutable Cache-Control (and preserve it across 304 / 412).
        let immutable_endpoints = [
            (
                "org.tangled.git.getTree",
                format!("repo={pub_did}&ref={c2}"),
            ),
            (
                "org.tangled.git.listCommits",
                format!("repo={pub_did}&ref={c2}"),
            ),
            (
                "org.tangled.git.getEntry",
                format!("repo={pub_did}&ref={c2}&path=README.md"),
            ),
            (
                "org.tangled.git.getBlame",
                format!("repo={pub_did}&ref={c2}&path=README.md"),
            ),
            (
                "org.tangled.git.getDiff",
                format!("repo={pub_did}&base={c1}&head={c2}"),
            ),
            (
                "org.tangled.git.getDiff",
                format!("repo={pub_did}&base={c2}~1&head={c2}"),
            ),
            (
                "org.tangled.git.listLanguages",
                format!("repo={pub_did}&ref={c2}"),
            ),
        ];

        for (nsid, query) in &immutable_endpoints {
            let path = format!("/xrpc/{nsid}");
            let ok = h
                .service
                .handle_http(CoreRequest::get(&path).with_query(query))
                .await;
            assert_eq!(
                ok.status,
                StatusCode::OK,
                "{nsid} ({query}) should return 200"
            );
            assert_eq!(
                ok.header_str(&header::CACHE_CONTROL),
                Some("public, max-age=31536000, immutable"),
                "{nsid} ({query}) public immutable Cache-Control"
            );
            let etag = ok.header_str(&header::ETAG).unwrap().to_owned();

            let not_mod = h
                .service
                .handle_http(
                    CoreRequest::get(&path)
                        .with_query(query)
                        .with_header(header::IF_NONE_MATCH, &etag),
                )
                .await;
            assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);
            assert_eq!(
                not_mod.header_str(&header::CACHE_CONTROL),
                Some("public, max-age=31536000, immutable")
            );
        }

        // getBlob and getArchive keep `no-cache` on Public even for exact OIDs.
        let blob_oid_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={pub_did}&ref={c2}&path=README.md")),
            )
            .await;
        assert_eq!(blob_oid_resp.status, StatusCode::OK);
        assert_eq!(
            blob_oid_resp.header_str(&header::CACHE_CONTROL),
            Some("no-cache")
        );
        let arch_oid_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getArchive")
                    .with_query(format!("repo={pub_did}&ref={c2}&prefix=demo")),
            )
            .await;
        assert_eq!(arch_oid_resp.status, StatusCode::OK);
        assert_eq!(
            arch_oid_resp.header_str(&header::CACHE_CONTROL),
            Some("no-cache")
        );

        // Authenticated public request with exact commit OID MUST NOT emit
        // immutable (`finalize_response` forces `no-store`).
        let authed_pub_tree = h
            .get_xrpc_authed(
                "org.tangled.git.getTree",
                Some(&format!("repo={pub_did}&ref={c2}")),
                &h.alice_signer,
                &h.alice,
                &pub_did,
                "jrp-authed-imm",
            )
            .await;
        assert_eq!(authed_pub_tree.status, StatusCode::OK);
        assert_eq!(
            authed_pub_tree.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        // Public request carrying `?token=` (valid minted link or invalid
        // token) with exact commit OID MUST NOT emit immutable (`no-store`).
        let pub_link = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": pub_did,
                    "method": "org.tangled.git.getTree",
                    "params": {
                        "repo": pub_did,
                        "ref": c2.to_hex(),
                    },
                }),
                &h.alice_signer,
                &h.alice,
                &pub_did,
                "jrp-mint-imm",
            )
            .await;
        assert_eq!(pub_link.status, StatusCode::OK);
        let pub_link_url = Url::parse(json_body(&pub_link)["url"].as_str().unwrap()).unwrap();
        let pub_link_resp = h
            .service
            .handle_http(
                CoreRequest::get(pub_link_url.path()).with_query(pub_link_url.query().unwrap()),
            )
            .await;
        assert_eq!(pub_link_resp.status, StatusCode::OK);
        assert_eq!(
            pub_link_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        let bogus_tok_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={pub_did}&ref={c2}&token=bogus")),
            )
            .await;
        assert_eq!(bogus_tok_resp.status, StatusCode::OK);
        assert_eq!(
            bogus_tok_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        // Authenticated private repo JSON Git reads never serve public or
        // immutable Cache-Control (even for exact commit OIDs) and still
        // support ETag / 304 / 412.
        let priv_tree = h
            .get_xrpc_authed(
                "org.tangled.git.getTree",
                Some(&format!("repo={priv_did}&ref={c2}")),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "jrpr-tree-1",
            )
            .await;
        assert_eq!(priv_tree.status, StatusCode::OK);
        assert_eq!(
            priv_tree.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
        let priv_etag = priv_tree.header_str(&header::ETAG).unwrap().to_owned();

        let priv_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.getTree",
            "jrpr-tree-2",
        );
        let priv_304 = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did}&ref={c2}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {priv_tok}"))
                    .with_header(header::IF_NONE_MATCH, &priv_etag),
            )
            .await;
        assert_eq!(priv_304.status, StatusCode::NOT_MODIFIED);
        assert_eq!(
            priv_304.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        // Private repo accessed via minted `?token=` with exact commit OID
        // also emits `no-store`.
        let priv_link = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": priv_did,
                    "method": "org.tangled.git.getTree",
                    "params": {
                        "repo": priv_did,
                        "ref": c2.to_hex(),
                    },
                }),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "jrpr-mint-imm",
            )
            .await;
        assert_eq!(priv_link.status, StatusCode::OK);
        let priv_link_url = Url::parse(json_body(&priv_link)["url"].as_str().unwrap()).unwrap();
        let priv_link_resp = h
            .service
            .handle_http(
                CoreRequest::get(priv_link_url.path()).with_query(priv_link_url.query().unwrap()),
            )
            .await;
        assert_eq!(priv_link_resp.status, StatusCode::OK);
        assert_eq!(
            priv_link_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        // Public repo catalog & record reads emit short-lived public caching,
        // while private record reads stay `no-store`.
        for (path, query) in [
            ("/xrpc/com.atproto.sync.listRepos", String::new()),
            (
                "/xrpc/com.atproto.repo.getRecord",
                format!("repo={pub_did}&collection=org.tangled.repo.manifest&rkey=self"),
            ),
            (
                "/xrpc/com.atproto.repo.listRecords",
                format!("repo={pub_did}&collection=org.tangled.repo.manifest"),
            ),
        ] {
            let req = if query.is_empty() {
                CoreRequest::get(path)
            } else {
                CoreRequest::get(path).with_query(&query)
            };
            let resp = h.service.handle_http(req).await;
            assert_eq!(resp.status, StatusCode::OK, "{path} should return 200");
            assert_eq!(
                resp.header_str(&header::CACHE_CONTROL),
                Some("public, max-age=15, stale-while-revalidate=60"),
                "{path} public Cache-Control"
            );
        }

        let priv_manifest = h
            .get_xrpc_authed(
                "com.atproto.repo.getRecord",
                Some(&format!(
                    "repo={priv_did}&collection=org.tangled.repo.manifest&rkey=self"
                )),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "jrpr-manifest-1",
            )
            .await;
        assert_eq!(priv_manifest.status, StatusCode::OK);
        assert_eq!(
            priv_manifest.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
    });
}
