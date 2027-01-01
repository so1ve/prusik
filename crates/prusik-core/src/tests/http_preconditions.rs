use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_ports::{ObjectStore, PutOptions, RepoMetaStore, StoredBlobMeta};
use prusik_types::{BlobCid, ObjectFormat, Oid, RepoDid, UnixSeconds};
use serde_json::json;
use url::Url;

use super::harness::*;
use crate::CoreBody;
use crate::social::blob_object_key;
use crate::social::blobs::BLOB_CSP;

#[test]
fn xrpc_head_and_if_match_preconditions_on_git_and_sync_endpoints() {
    block_on(async {
        let h = Harness::new();
        let did_str = h.create_repo("head-precond", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&did_str, c2, &pack).await);

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(b"head-precond-png-body");
        let blob_cid = BlobCid::from_bytes(&png);
        let key = blob_object_key(&repo_did, blob_cid);
        h.objects
            .put(&key, Bytes::from(png.clone()), PutOptions::default())
            .await
            .unwrap();

        let endpoints = [
            (
                "/xrpc/org.tangled.git.getBlob",
                format!("repo={did_str}&ref=main&path=README.md"),
                None,
                false,
                false,
            ),
            (
                "/xrpc/com.atproto.sync.getBlob",
                format!("did={did_str}&cid={blob_cid}"),
                Some(("bytes=0-7", "8", Some(format!("bytes 0-7/{}", png.len())))),
                false,
                false,
            ),
            (
                "/xrpc/org.tangled.git.getTree",
                format!("repo={did_str}&ref=main"),
                None,
                false,
                false,
            ),
            (
                "/xrpc/org.tangled.git.getArchive",
                format!("repo={did_str}&ref=main&prefix=demo"),
                Some(("bytes=0-3", "4", None)),
                true,
                true,
            ),
        ];

        for (path, q, range_case, has_link, weak_im) in endpoints {
            let get = h.get(path, Some(&q)).await;
            assert_ok(&get);

            let len = get.header_str(&header::CONTENT_LENGTH).unwrap().to_owned();
            let etag = get.header_str(&header::ETAG).unwrap().to_owned();

            let head = h.head_hdrs(path, Some(&q), &[]).await;
            assert_ok(&head);
            assert_hdr(&head, header::CONTENT_LENGTH, Some(&len));
            assert_hdr(&head, header::ETAG, Some(&etag));
            assert!(body_bytes(&head).is_empty());

            if has_link {
                assert!(head.header_str(&header::LINK).is_some());
            }

            let h304 = h
                .head_hdrs(path, Some(&q), &[(header::IF_NONE_MATCH, &etag)])
                .await;
            assert_status(&h304, StatusCode::NOT_MODIFIED);
            assert_hdr(&h304, header::CONTENT_LENGTH, None);
            assert!(body_bytes(&h304).is_empty());

            let bad_im = if weak_im {
                format!("W/{etag}")
            } else {
                "\"mismatch\"".to_owned()
            };

            let pre = h
                .get_hdrs(
                    path,
                    Some(&q),
                    &[(header::IF_MATCH, &bad_im), (header::IF_NONE_MATCH, &etag)],
                )
                .await;
            assert_status(&pre, StatusCode::PRECONDITION_FAILED);
            assert_hdr(&pre, header::ETAG, Some(&etag));
            assert!(body_bytes(&pre).is_empty());

            if has_link {
                assert!(pre.header_str(&header::LINK).is_some());
            }

            assert_ok(
                &h.get_hdrs(path, Some(&q), &[(header::IF_MATCH, &etag)])
                    .await,
            );

            if let Some((range, exp_len, cr)) = range_case {
                let hr = h.head_hdrs(path, Some(&q), &[(header::RANGE, range)]).await;
                assert_status(&hr, StatusCode::PARTIAL_CONTENT);
                assert_hdr(&hr, header::CONTENT_LENGTH, Some(exp_len));
                assert!(body_bytes(&hr).is_empty());
                if let Some(cr) = cr {
                    assert_hdr(&hr, header::CONTENT_RANGE, Some(&cr));
                }
            }
        }

        // Weak ETag on git.getBlob If-Match also fails 412; HEAD on missing
        // returns 404 empty body.
        let bq = format!("repo={did_str}&ref=main&path=README.md");
        let etag = h
            .get("/xrpc/org.tangled.git.getBlob", Some(&bq))
            .await
            .header_str(&header::ETAG)
            .unwrap()
            .to_owned();
        let weak_412 = h
            .get_hdrs(
                "/xrpc/org.tangled.git.getBlob",
                Some(&bq),
                &[(header::IF_MATCH, &format!("W/{etag}"))],
            )
            .await;
        assert_status(&weak_412, StatusCode::PRECONDITION_FAILED);
        assert_hdr(&weak_412, header::CACHE_CONTROL, Some("no-cache"));

        let mq = format!("repo={did_str}&ref=main&path=missing.txt");
        let h404 = h
            .head_hdrs("/xrpc/org.tangled.git.getBlob", Some(&mq), &[])
            .await;
        assert_status(&h404, StatusCode::NOT_FOUND);
        assert!(body_bytes(&h404).is_empty());
    });
}

#[test]
fn sync_get_blob_ranges_if_range_cache_control_and_magic_mime_only() {
    block_on(async {
        let h = Harness::new();
        let pub_str = h.create_repo("blob-pub", false).await;
        let pub_did = RepoDid::new(&pub_str).unwrap();
        let priv_str = h.create_repo("blob-priv", true).await;
        let priv_did = RepoDid::new(&priv_str).unwrap();

        let put_blob = |did: &RepoDid, bytes: &[u8], mime: Option<&str>| {
            let cid = BlobCid::from_bytes(bytes);
            let key = blob_object_key(did, cid);
            let bytes = Bytes::copy_from_slice(bytes);
            let did = did.clone();
            let reg = mime.map(str::to_owned);
            let h = &h;

            async move {
                h.objects
                    .put(&key, bytes.clone(), PutOptions::default())
                    .await
                    .unwrap();

                if let Some(mime_type) = reg {
                    let meta = StoredBlobMeta {
                        cid,
                        mime_type,
                        size: bytes.len() as u64,
                        rev: None,
                        created_at_secs: UnixSeconds::new(h.now_secs),
                    };
                    h.meta.register_blob(&did, meta).await.unwrap();
                }

                (cid, key)
            }
        };

        // 1. Magic-byte MIME sniffing only (spoofed DB mime ignored;
        //    unregistered PNG/MP4 sniffed).
        let (js_cid, _) = put_blob(
            &pub_did,
            b"console.log('spoofed');",
            Some("text/javascript"),
        )
        .await;
        let js_r = h
            .get(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&format!("did={pub_str}&cid={js_cid}")),
            )
            .await;
        assert_ok(&js_r);
        assert_hdr(
            &js_r,
            header::CONTENT_TYPE,
            Some("application/octet-stream"),
        );
        assert_hdr(&js_r, header::CACHE_CONTROL, Some("no-cache"));
        assert_hdr(&js_r, header::X_CONTENT_TYPE_OPTIONS, Some("nosniff"));
        assert_hdr(&js_r, header::CONTENT_SECURITY_POLICY, Some(BLOB_CSP));
        assert_hdr(
            &js_r,
            header::ETAG,
            Some(&format!("\"{}\"", js_cid.digest().to_hex())),
        );

        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(b"0123456789abcdef");
        let (png_cid, png_key) = put_blob(&pub_did, &png, Some("text/javascript")).await;
        let png_q = format!("did={pub_str}&cid={png_cid}");
        let png_etag = format!("\"{}\"", png_cid.digest().to_hex());
        let png_r = h.get("/xrpc/com.atproto.sync.getBlob", Some(&png_q)).await;
        assert_ok(&png_r);
        assert_hdr(&png_r, header::CONTENT_TYPE, Some("image/png"));
        assert_hdr(&png_r, header::ETAG, Some(&png_etag));
        assert_hdr(&png_r, header::ACCEPT_RANGES, Some("bytes"));

        let mut unreg_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        unreg_png.resize(1024, 0x42);
        let (unreg_cid, unreg_key) = put_blob(&pub_did, &unreg_png, None).await;
        let unreg_r = h
            .get(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&format!("did={pub_str}&cid={unreg_cid}")),
            )
            .await;
        assert_ok(&unreg_r);
        assert_hdr(&unreg_r, header::CONTENT_TYPE, Some("image/png"));
        assert_hdr(&unreg_r, header::CONTENT_LENGTH, Some("1024"));
        assert_eq!(
            unreg_r.body,
            CoreBody::ObjectRange {
                key: unreg_key,
                offset: None,
                length: None
            }
        );

        let mut mp4 = 24u32.to_be_bytes().to_vec();
        mp4.extend_from_slice(b"ftypisom\0\0\0\0isommp42");
        let (mp4_cid, _) = put_blob(&pub_did, &mp4, None).await;
        let mp4_r = h
            .get(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&format!("did={pub_str}&cid={mp4_cid}")),
            )
            .await;
        assert_hdr(&mp4_r, header::CONTENT_TYPE, Some("video/mp4"));

        // 2. 206 explicit & suffix, 416 unsat, If-Range (strong match vs
        //    mismatch/weak), 304.
        let part = h
            .get_hdrs(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&png_q),
                &[(header::RANGE, "bytes=8-11")],
            )
            .await;
        assert_status(&part, StatusCode::PARTIAL_CONTENT);
        assert_hdr(&part, header::CONTENT_LENGTH, Some("4"));
        assert_hdr(
            &part,
            header::CONTENT_RANGE,
            Some(&format!("bytes 8-11/{}", png.len())),
        );
        assert_hdr(&part, header::X_CONTENT_TYPE_OPTIONS, Some("nosniff"));
        assert_hdr(&part, header::CONTENT_SECURITY_POLICY, Some(BLOB_CSP));
        assert_eq!(
            part.body,
            CoreBody::ObjectRange {
                key: png_key,
                offset: Some(8),
                length: Some(4)
            }
        );
        assert_eq!(h.resolve_body(&part.body).await.as_ref(), b"0123");

        let suf = h
            .get_hdrs(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&png_q),
                &[(header::RANGE, "bytes=-4")],
            )
            .await;
        assert_status(&suf, StatusCode::PARTIAL_CONTENT);
        assert_eq!(h.resolve_body(&suf.body).await.as_ref(), b"cdef");

        let unsat = h
            .get_hdrs(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&png_q),
                &[(header::RANGE, "bytes=999-1000")],
            )
            .await;
        assert_status(&unsat, StatusCode::RANGE_NOT_SATISFIABLE);
        assert_hdr(
            &unsat,
            header::CONTENT_RANGE,
            Some(&format!("bytes */{}", png.len())),
        );

        let weak = format!("W/{png_etag}");
        for (ir, expected) in [
            (png_etag.as_str(), StatusCode::PARTIAL_CONTENT),
            ("\"stale\"", StatusCode::OK),
            (weak.as_str(), StatusCode::OK),
        ] {
            let r = h
                .get_hdrs(
                    "/xrpc/com.atproto.sync.getBlob",
                    Some(&png_q),
                    &[(header::RANGE, "bytes=0-3"), (header::IF_RANGE, ir)],
                )
                .await;
            assert_status(&r, expected);
        }

        let nm = h
            .get_hdrs(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&png_q),
                &[(header::IF_NONE_MATCH, &png_etag)],
            )
            .await;
        assert_status(&nm, StatusCode::NOT_MODIFIED);
        assert_hdr(&nm, header::CACHE_CONTROL, Some("no-cache"));
        assert!(body_bytes(&nm).is_empty());

        // 3. Private repo -> Cache-Control: no-store.
        let _ = put_blob(&priv_did, &png, None).await;
        let priv_r = h
            .alice_get(
                &priv_str,
                "com.atproto.sync.getBlob",
                Some(&format!("did={priv_str}&cid={png_cid}")),
            )
            .await;

        assert_ok(&priv_r);
        assert_hdr(&priv_r, header::CACHE_CONTROL, Some("no-store"));
        assert_hdr(&priv_r, header::CONTENT_TYPE, Some("image/png"));
    });
}

#[test]
fn mint_link_chinese_filename_rfc5987_and_invalid_token_security_headers() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("link-zh-priv", true).await;
        let pub_did = h.create_repo("link-zh-pub", false).await;
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&priv_did, c2, &pack).await);
        assert_ok(&h.push_main(&pub_did, c2, &pack).await);

        for (dl, exp_cd) in [
            (
                "使用说明.txt",
                "attachment; filename=\"____.txt\"; filename*=UTF-8''%E4%BD%BF%E7%94%A8%E8%AF%B4%E6%98%8E.txt",
            ),
            (
                "秘密",
                "attachment; filename=\"download\"; filename*=UTF-8''%E7%A7%98%E5%AF%86",
            ),
        ] {
            let req = json!({ "repo": priv_did, "method": "org.tangled.git.getBlob", "params": { "repo": priv_did, "ref": "main", "path": "README.md" }, "download": dl });
            let ml = ok_json(
                &h.alice_post(&priv_did, "org.tangled.repo.mintLink", &req)
                    .await,
            );
            let url = Url::parse(ml["url"].as_str().unwrap()).unwrap();
            let get = h.get(url.path(), url.query()).await;
            assert_ok(&get);
            assert_hdr(&get, header::CONTENT_DISPOSITION, Some(exp_cd));
            assert_link_sec_hdrs(&get);

            let head = h.head_hdrs(url.path(), url.query(), &[]).await;
            assert_ok(&head);
            assert_hdr(&head, header::CONTENT_DISPOSITION, Some(exp_cd));
            assert_hdr(
                &head,
                header::CONTENT_LENGTH,
                get.header_str(&header::CONTENT_LENGTH),
            );
            assert!(body_bytes(&head).is_empty());
        }

        // Invalid ?token= ALWAYS attaches the 3 security headers without
        // Content-Disposition.
        let cases = [
            (
                "/xrpc/org.tangled.git.getBlob",
                format!("repo={priv_did}&ref=main&path=README.md&token=bogus"),
                StatusCode::NOT_FOUND,
            ),
            (
                "/xrpc/org.tangled.git.getBlob",
                "token=bogus".to_owned(),
                StatusCode::BAD_REQUEST,
            ),
            (
                "/xrpc/org.tangled.unknownMethod",
                "token=bogus".to_owned(),
                StatusCode::NOT_FOUND,
            ),
            (
                "/xrpc/org.tangled.git.getTree",
                format!("repo={pub_did}&ref=main&token=bogus"),
                StatusCode::OK,
            ),
        ];

        for (path, q, expected) in cases {
            let r = h.get(path, Some(&q)).await;
            assert_status(&r, expected);
            assert_link_sec_hdrs(&r);
            assert_hdr(&r, header::CONTENT_DISPOSITION, None);
        }
    });
}

#[test]
fn public_git_json_xrpc_reads_return_etag_short_cache_control_304_and_412() {
    block_on(async {
        let h = Harness::new();
        let pub_did = h.create_repo("json-reads-pub", false).await;
        let priv_did = h.create_repo("json-reads-priv", true).await;
        let (c1, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&pub_did, c2, &pack).await);
        assert_ok(
            &h.push_pack(
                &pub_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/tags/v1.0",
                &[],
            )
            .await,
        );
        assert_ok(&h.push_main(&priv_did, c2, &pack).await);

        let short_cc = "public, max-age=15, stale-while-revalidate=60";
        let imm_cc = "public, max-age=31536000, immutable";

        let mutable = [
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

        for (nsid, q) in mutable {
            let path = format!("/xrpc/{nsid}");
            let ok = h.get(&path, Some(&q)).await;
            let etag = ok.header_str(&header::ETAG).unwrap().to_owned();
            assert_ok(&ok);
            assert_hdr(&ok, header::CACHE_CONTROL, Some(short_cc));
            assert_hdr(
                &ok,
                header::CONTENT_LENGTH,
                Some(&body_bytes(&ok).len().to_string()),
            );
            assert!(etag.starts_with('"') && etag.ends_with('"'));

            let nm = h
                .get_hdrs(&path, Some(&q), &[(header::IF_NONE_MATCH, &etag)])
                .await;
            assert_status(&nm, StatusCode::NOT_MODIFIED);
            assert_hdr(&nm, header::ETAG, Some(&etag));
            assert!(body_bytes(&nm).is_empty());

            let pre = h
                .get_hdrs(&path, Some(&q), &[(header::IF_MATCH, "\"mismatch\"")])
                .await;
            assert_status(&pre, StatusCode::PRECONDITION_FAILED);
            assert_hdr(&pre, header::ETAG, Some(&etag));
            assert!(body_bytes(&pre).is_empty());
        }

        // Exact OIDs emit immutable Cache-Control (preserved on 304).
        let immutable = [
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

        for (nsid, q) in immutable {
            let path = format!("/xrpc/{nsid}");
            let ok = h.get(&path, Some(&q)).await;
            let etag = ok.header_str(&header::ETAG).unwrap().to_owned();
            assert_ok(&ok);
            assert_hdr(&ok, header::CACHE_CONTROL, Some(imm_cc));

            let nm = h
                .get_hdrs(&path, Some(&q), &[(header::IF_NONE_MATCH, &etag)])
                .await;
            assert_status(&nm, StatusCode::NOT_MODIFIED);
            assert_hdr(&nm, header::CACHE_CONTROL, Some(imm_cc));
        }

        // getBlob & getArchive keep `no-cache` even for exact OIDs.
        for (path, q) in [
            (
                "/xrpc/org.tangled.git.getBlob",
                format!("repo={pub_did}&ref={c2}&path=README.md"),
            ),
            (
                "/xrpc/org.tangled.git.getArchive",
                format!("repo={pub_did}&ref={c2}&prefix=demo"),
            ),
        ] {
            assert_hdr(
                &h.get(path, Some(&q)).await,
                header::CACHE_CONTROL,
                Some("no-cache"),
            );
        }

        // Authenticated, minted-link, bogus-token, and private reads NEVER emit
        // public/immutable -> `no-store`.
        let pub_q = format!("repo={pub_did}&ref={c2}");
        assert_hdr(
            &h.alice_get(&pub_did, "org.tangled.git.getTree", Some(&pub_q))
                .await,
            header::CACHE_CONTROL,
            Some("no-store"),
        );
        assert_hdr(
            &h.get(
                "/xrpc/org.tangled.git.getTree",
                Some(&format!("{pub_q}&token=bogus")),
            )
            .await,
            header::CACHE_CONTROL,
            Some("no-store"),
        );

        for did in [&pub_did, &priv_did] {
            let req = json!({ "repo": did, "method": "org.tangled.git.getTree", "params": { "repo": did, "ref": c2.to_hex() } });
            let ml = ok_json(&h.alice_post(did, "org.tangled.repo.mintLink", &req).await);
            let url = Url::parse(ml["url"].as_str().unwrap()).unwrap();
            assert_hdr(
                &h.get(url.path(), url.query()).await,
                header::CACHE_CONTROL,
                Some("no-store"),
            );
        }

        let priv_q = format!("repo={priv_did}&ref={c2}");
        let priv_tree = h
            .alice_get(&priv_did, "org.tangled.git.getTree", Some(&priv_q))
            .await;
        let priv_etag = priv_tree.header_str(&header::ETAG).unwrap().to_owned();
        let auth = h.bearer(h.alice(), &priv_did, "org.tangled.git.getTree");

        let priv_304 = h
            .get_hdrs(
                "/xrpc/org.tangled.git.getTree",
                Some(&priv_q),
                &[
                    (header::AUTHORIZATION, &auth),
                    (header::IF_NONE_MATCH, &priv_etag),
                ],
            )
            .await;
        assert_hdr(&priv_tree, header::CACHE_CONTROL, Some("no-store"));
        assert_status(&priv_304, StatusCode::NOT_MODIFIED);
        assert_hdr(&priv_304, header::CACHE_CONTROL, Some("no-store"));

        // Public catalog & record reads emit short-lived public caching;
        // private record reads stay `no-store`.
        let pub_rec = format!("repo={pub_did}&collection=org.tangled.repo.manifest&rkey=self");
        let pub_list = format!("repo={pub_did}&collection=org.tangled.repo.manifest");

        for (path, q) in [
            ("/xrpc/com.atproto.sync.listRepos", None),
            ("/xrpc/com.atproto.repo.getRecord", Some(pub_rec.as_str())),
            (
                "/xrpc/com.atproto.repo.listRecords",
                Some(pub_list.as_str()),
            ),
        ] {
            assert_hdr(&h.get(path, q).await, header::CACHE_CONTROL, Some(short_cc));
        }

        let priv_rec = format!("repo={priv_did}&collection=org.tangled.repo.manifest&rkey=self");

        assert_hdr(
            &h.alice_get(&priv_did, "com.atproto.repo.getRecord", Some(&priv_rec))
                .await,
            header::CACHE_CONTROL,
            Some("no-store"),
        );
    });
}
