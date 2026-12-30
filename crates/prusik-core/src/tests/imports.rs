use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode};
use prusik_git::{write_flush, write_str};
use prusik_ports::{HttpResponse, RegistryStore, RepoMetaStore};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoDid};
use serde_json::json;

use super::harness::*;
use crate::CoreRequest;

fn install_mock_git_v2_remote(
    http: &MockHttp,
    host: &'static str,
    format: ObjectFormat,
    commit_oid: Oid,
    pack: Bytes,
    fail_flag: Arc<AtomicBool>,
) {
    let format_str = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    http.set_handler(move |req| {
        if req.url.host_str() != Some(host) {
            return None;
        }
        if fail_flag.load(Ordering::SeqCst) {
            return Some(Ok(HttpResponse {
                status: StatusCode::BAD_GATEWAY,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"upstream down"),
            }));
        }
        if req.url.path().ends_with("/info/refs") {
            let mut body = Vec::new();
            write_str(&mut body, "# service=git-upload-pack\n").unwrap();
            write_flush(&mut body);
            write_str(&mut body, "version 2\n").unwrap();
            write_str(&mut body, "ls-refs=unborn\n").unwrap();
            write_str(&mut body, "fetch=shallow\n").unwrap();
            write_str(&mut body, &format!("object-format={format_str}\n")).unwrap();
            write_flush(&mut body);
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        if req.url.path().ends_with("/git-upload-pack") {
            let req_str = String::from_utf8_lossy(req.body.as_ref().unwrap());
            let mut body = Vec::new();
            if req_str.contains("command=ls-refs") {
                write_str(
                    &mut body,
                    &format!("{commit_oid} HEAD symref-target:refs/heads/main\n"),
                )
                .unwrap();
                write_str(&mut body, &format!("{commit_oid} refs/heads/main\n")).unwrap();
                write_flush(&mut body);
            } else {
                write_str(&mut body, "packfile\n").unwrap();
                prusik_git::write_band_chunks(&mut body, prusik_git::SidebandChannel::Data, &pack);
                write_flush(&mut body);
            }
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        None
    });
}

#[test]
fn m3_local_fork_external_import_retry_and_import_status() {
    block_on(async {
        let h = Harness::new();
        let knot_id = h.service.knot_id().as_str().to_owned();

        let readme = b"hello from upstream\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, readme);
        let tree = make_tree(&[("100644", "README.md", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = make_commit(tree_oid, &[], 1_780_000_000, "initial\n");
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, readme.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        );

        // 1. Seed local public repo and fork it via `sourceTangled`
        let src_did = h.create_repo("upstream", false, "fk-src").await;
        assert_eq!(
            h.push_pack(
                &src_did,
                Oid::null(ObjectFormat::Sha1),
                commit_oid,
                "refs/heads/main",
                "report-status",
                &pack,
                "fk-push",
            )
            .await
            .status,
            StatusCode::OK
        );

        let fork_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "my-fork",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": src_did,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "fk-bob",
            )
            .await;
        assert_eq!(
            fork_resp.status,
            StatusCode::OK,
            "body: {:?}",
            fork_resp.body
        );
        let fork_did = json_body(&fork_resp)["did"].as_str().unwrap().to_owned();

        let status_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={fork_did}")),
            )
            .await;
        assert_eq!(status_resp.status, StatusCode::OK);
        assert_eq!(json_body(&status_resp)["status"], "present");

        let blob_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork_did}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob_resp), readme);

        // 2. Private local fork into public -> 400 InvalidRequest
        let priv_src = h.create_repo("priv-src", true, "fk-priv-src").await;
        assert_eq!(
            h.post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "leaked-fork",
                    "private": false,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": priv_src,
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "fk-priv-bad",
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );

        // 3. External source validation: reject query/fragment, ':' in Basic
        //    user, creds into public
        for (idx, bad_uri, priv_flag) in [
            ("1", "https://git.example.com/org/repo.git?foo=1", false),
            ("2", "https://git.example.com/org/repo.git#frag", false),
            (
                "3",
                "https://user%3Acolon:pass@git.example.com/org/repo.git",
                true,
            ),
            ("4", "https://user:pass@git.example.com/org/repo.git", false),
        ] {
            let resp = h
                .post_xrpc_authed(
                    "org.tangled.repo.createRepo",
                    &json!({
                        "name": format!("bad-ext-{idx}"),
                        "private": priv_flag,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": bad_uri,
                        }
                    }),
                    &h.alice_signer,
                    &h.alice,
                    &knot_id,
                    &format!("ext-bad-{idx}"),
                )
                .await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST, "uri {bad_uri}");
        }

        // 4. Mock external Smart HTTP v2 remote: fail first, then retryImport!
        let fail_remote = Arc::new(AtomicBool::new(true));
        install_mock_git_v2_remote(
            &h.http,
            "git.remote.example",
            ObjectFormat::Sha1,
            commit_oid,
            pack,
            Arc::clone(&fail_remote),
        );

        let imp1 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mirrored",
                    "private": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://gituser:secretpass@git.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ext-imp-1",
            )
            .await;
        assert_eq!(imp1.status, StatusCode::OK);
        let imp_did = json_body(&imp1)["did"].as_str().unwrap().to_owned();

        let st_failed = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
                &h.alice_signer,
                &h.alice,
                &imp_did,
                "st-1",
            )
            .await;
        assert_eq!(st_failed.status, StatusCode::OK);
        let st_val = json_body(&st_failed);
        assert_eq!(st_val["status"], "failed");
        assert!(st_val["reason"].as_str().is_some());
        let persisted = h
            .meta
            .get_import_state(&RepoDid::new(&imp_did).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!persisted.source_url.contains("secretpass"));

        fail_remote.store(false, Ordering::SeqCst);
        let retried = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mirrored",
                    "private": true,
                    "retryImport": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://gituser:freshpass@git.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ext-imp-retry",
            )
            .await;
        assert_eq!(retried.status, StatusCode::OK);

        let st_ok = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={imp_did}")),
                &h.alice_signer,
                &h.alice,
                &imp_did,
                "st-2",
            )
            .await;
        assert_eq!(json_body(&st_ok)["status"], "present");
    });
}

#[test]
fn m3_sha256_external_import_local_fork_and_format_mismatch() {
    block_on(async {
        let h = Harness::new();
        let knot_id = h.service.knot_id().as_str().to_owned();
        assert_eq!(h.service.config().default_object_format, ObjectFormat::Sha1);

        let (_, c2_sha256, pack_sha256) = build_two_commit_pack(ObjectFormat::Sha256);
        let fail_remote = Arc::new(AtomicBool::new(false));
        install_mock_git_v2_remote(
            &h.http,
            "sha256.remote.example",
            ObjectFormat::Sha256,
            c2_sha256,
            pack_sha256,
            Arc::clone(&fail_remote),
        );

        let imp256 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "sha256-imported",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-imp256",
            )
            .await;
        assert_eq!(imp256.status, StatusCode::OK, "body: {:?}", imp256.body);
        let imp256_did_str = json_body(&imp256)["did"].as_str().unwrap().to_owned();
        let imp256_did = RepoDid::new(&imp256_did_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&imp256_did)
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let imp256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={imp256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(imp256_blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&imp256_blob), b"# prusik\nhello tangled\n");

        // Local-fork the SHA-256 repo on the default SHA-1 knot -> inherits
        // ObjectFormat::Sha256!
        let fork256 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "sha256-forked",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": imp256_did_str,
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "audit3-fork256",
            )
            .await;
        assert_eq!(fork256.status, StatusCode::OK, "body: {:?}", fork256.body);
        let fork256_did_str = json_body(&fork256)["did"].as_str().unwrap().to_owned();
        assert_eq!(
            h.registry
                .get_repo(&RepoDid::new(&fork256_did_str).unwrap())
                .await
                .unwrap()
                .unwrap()
                .object_format,
            ObjectFormat::Sha256
        );
        let fork256_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getBlob")
                    .with_query(format!("repo={fork256_did_str}&ref=main&path=README.md")),
            )
            .await;
        assert_eq!(fork256_blob.status, StatusCode::OK);
        assert_eq!(body_bytes(&fork256_blob), b"# prusik\nhello tangled\n");

        // Format mismatch on retryImport fails cleanly without corrupting a
        // SHA-1 destination repo.
        fail_remote.store(true, Ordering::SeqCst);
        let mm1 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mismatch-target",
                    "private": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://u:p@sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-mm-1",
            )
            .await;
        assert_eq!(mm1.status, StatusCode::OK);
        let mm_did = json_body(&mm1)["did"].as_str().unwrap().to_owned();

        fail_remote.store(false, Ordering::SeqCst);
        let mm2 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "mismatch-target",
                    "private": true,
                    "retryImport": true,
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://u:p@sha256.remote.example/org/repo.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "audit3-mm-2",
            )
            .await;
        assert_eq!(mm2.status, StatusCode::OK);

        let mm_st = h
            .get_xrpc_authed(
                "org.tangled.repo.getImportStatus",
                Some(&format!("repo={mm_did}")),
                &h.alice_signer,
                &h.alice,
                &mm_did,
                "audit3-mm-st",
            )
            .await;
        let mm_val = json_body(&mm_st);
        assert_eq!(mm_val["status"], "failed");
        assert!(
            mm_val["reason"]
                .as_str()
                .unwrap()
                .contains("does not match")
        );
    });
}
