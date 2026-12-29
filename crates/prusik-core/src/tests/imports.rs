use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_git::{write_flush, write_pack_from_objects, write_str};
use prusik_ports::{HttpResponse, RegistryStore, RepoMetaStore};
use prusik_types::{ObjectFormat, ObjectKind, Oid, RepoDid, UnixSeconds};
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;

#[test]
fn m3_local_fork_external_import_retry_and_import_status() {
    block_on(async {
        let h = Harness::new();

        // Build a commit + pack for local fork and mock external remote server
        let readme = b"hello from upstream\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, readme);
        let mut tree = Vec::new();
        tree.extend_from_slice(b"100644 README.md\0");
        tree.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
        let commit = format!(
            "tree {tree_oid}\nauthor Alice <a@example.com> 1780000000 +0000\ncommitter Alice <a@example.com> 1780000000 +0000\n\ninitial\n"
        )
        .into_bytes();
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, readme.as_slice()),
                (ObjectKind::Tree, tree.as_slice()),
                (ObjectKind::Commit, commit.as_slice()),
            ],
        )
        .unwrap();

        // 1. Seed a local public repo and fork it via `sourceTangled`
        let src_did = h.create_repo("upstream", false, "fk-src").await;
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                commit_oid
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &src_did,
            "org.tangled.git.receivePack",
            "fk-push",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(format!("/{src_did}/git-receive-pack"), push_body)
                        .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        let fork_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "fk-bob",
        );
        let fork_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "my-fork",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceTangled",
                            "did": src_did,
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {fork_tok}")),
            )
            .await;
        assert_eq!(
            fork_resp.status,
            StatusCode::OK,
            "body: {:?}",
            fork_resp.body
        );
        let fork_did = serde_json::from_slice::<Value>(body_bytes(&fork_resp)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Forked repo has README.md & import status = "present"
        let status_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={fork_did}")),
            )
            .await;
        assert_eq!(status_resp.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&status_resp)).unwrap()["status"],
            "present"
        );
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
        let bad_priv_fork = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "fk-priv-bad",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.createRepo",
                        serde_json::to_vec(&json!({
                            "name": "leaked-fork",
                            "private": false,
                            "source": {
                                "$type": "org.tangled.repo.defs#sourceTangled",
                                "did": priv_src,
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {bad_priv_fork}")),
                )
                .await
                .status,
            StatusCode::BAD_REQUEST
        );

        // 3. External source validation: reject query/fragment, reject ':' in
        //    Basic user, reject creds into public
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
            let tok = h.jwt(
                &h.alice_signer,
                &h.alice,
                h.service.knot_id().as_str(),
                "org.tangled.repo.createRepo",
                &format!("ext-bad-{idx}"),
            );
            let resp = h
                .service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.createRepo",
                        serde_json::to_vec(&json!({
                            "name": format!("bad-ext-{idx}"),
                            "private": priv_flag,
                            "source": {
                                "$type": "org.tangled.repo.defs#sourceExternal",
                                "uri": bad_uri,
                            }
                        }))
                        .unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
                )
                .await;
            assert_eq!(
                resp.status,
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_uri}"
            );
        }

        // 4. Mock external Smart HTTP v2 remote: fail first, then retryImport
        //    succeeds!
        let fail_remote = Arc::new(AtomicBool::new(true));
        let fail_flag = Arc::clone(&fail_remote);
        let remote_pack = pack.clone();
        h.http.set_custom(move |req| {
            if req.url.host_str() != Some("git.remote.example") {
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
                write_str(&mut body, "object-format=sha1\n").unwrap();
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
                    prusik_git::write_band_chunks(
                        &mut body,
                        prusik_git::SidebandChannel::Data,
                        &remote_pack,
                    );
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

        let imp_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "ext-imp-1",
        );
        let imp1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mirrored",
                        "private": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://gituser:secretpass@git.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {imp_tok1}")),
            )
            .await;
        assert_eq!(imp1.status, StatusCode::OK);
        let imp_did = serde_json::from_slice::<Value>(body_bytes(&imp1)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Owner sees status="failed" with reason; userinfo must NOT be
        // persisted in ImportState
        let st_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &imp_did,
            "org.tangled.repo.getImportStatus",
            "st-1",
        );
        let st_failed = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={imp_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {st_tok}")),
            )
            .await;
        assert_eq!(st_failed.status, StatusCode::OK);
        let st_val: Value = serde_json::from_slice(body_bytes(&st_failed)).unwrap();
        assert_eq!(st_val["status"], "failed");
        assert!(st_val["reason"].as_str().is_some());
        let persisted_state = h
            .meta
            .get_import_state(&RepoDid::new(&imp_did).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert!(!persisted_state.source_url.contains("secretpass"));

        // Now bring mock remote online and replay via `retryImport: true`
        fail_remote.store(false, Ordering::SeqCst);
        let retry_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "ext-imp-retry",
        );
        let retried = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mirrored",
                        "private": true,
                        "retryImport": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://gituser:freshpass@git.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {retry_tok}")),
            )
            .await;
        assert_eq!(retried.status, StatusCode::OK);

        let st_ok = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={imp_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {st_tok}")),
            )
            .await;
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&st_ok)).unwrap()["status"],
            "present"
        );
    });
}

#[test]
fn m3_audit_reservation_survives_did_fetch_error_and_sha256_fork_import() {
    block_on(async {
        // Part A: Transient DID fetch failure or wrong DID key MUST NOT destroy
        // the caller's reservation.
        let h = Harness::new();
        let reserved_did = "did:plc:resretry1234567890abcdef";
        let reserved_typed = RepoDid::new(reserved_did).unwrap();

        let res_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "audit3-rk",
        );
        assert_eq!(
            h.service
                .handle_http(
                    CoreRequest::post(
                        "/xrpc/org.tangled.repo.reserveKey",
                        serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                    )
                    .with_header(header::AUTHORIZATION, &format!("Bearer {res_tok}")),
                )
                .await
                .status,
            StatusCode::OK
        );

        // Attempt 1: DID document not yet resolvable (transient PLC outage) ->
        // 400 InvalidRequest, reservation preserved!
        let cr_fail1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-1",
        );
        let r1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_fail1}")),
            )
            .await;
        assert_eq!(r1.status, StatusCode::BAD_REQUEST);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some(),
            "transient DID fetch failure must NOT consume the reservation"
        );

        // Attempt 2: DID doc resolves with wrong key -> 400, reservation STILL
        // preserved!
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.bob_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let cr_fail2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-2",
        );
        let r2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_fail2}")),
            )
            .await;
        assert_eq!(r2.status, StatusCode::BAD_REQUEST);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some(),
            "DID key mismatch must NOT consume the reservation"
        );

        // Attempt 3: Fix DID doc to match knot key & PDS -> retry succeeds &
        // consumes reservation!
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let cr_ok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-cr-3",
        );
        let r3 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "retry-reserved",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {cr_ok}")),
            )
            .await;
        assert_eq!(r3.status, StatusCode::OK, "body: {:?}", r3.body);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_none()
        );

        // Part B: SHA-256 external import AND SHA-256 local fork on a default
        // SHA-1 knot preserve `ObjectFormat::Sha256` end-to-end!
        assert_eq!(h.service.config().default_object_format, ObjectFormat::Sha1);
        let (_, c2_sha256, pack_sha256) = build_two_commit_pack(ObjectFormat::Sha256);
        let fail_sha256_remote = Arc::new(AtomicBool::new(false));
        let fail_flag = Arc::clone(&fail_sha256_remote);
        let remote_pack = pack_sha256.clone();
        h.http.set_custom(move |req| {
            if req.url.host_str() != Some("sha256.remote.example") {
                return None;
            }
            if fail_flag.load(Ordering::SeqCst) {
                return Some(Ok(HttpResponse {
                    status: StatusCode::BAD_GATEWAY,
                    headers: HeaderMap::new(),
                    body: Bytes::from_static(b"offline"),
                }));
            }
            if req.url.path().ends_with("/info/refs") {
                let mut body = Vec::new();
                write_str(&mut body, "# service=git-upload-pack\n").unwrap();
                write_flush(&mut body);
                write_str(&mut body, "version 2\n").unwrap();
                write_str(&mut body, "ls-refs=unborn\n").unwrap();
                write_str(&mut body, "fetch=shallow\n").unwrap();
                write_str(&mut body, "object-format=sha256\n").unwrap();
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
                        &format!("{c2_sha256} HEAD symref-target:refs/heads/main\n"),
                    )
                    .unwrap();
                    write_str(&mut body, &format!("{c2_sha256} refs/heads/main\n")).unwrap();
                    write_flush(&mut body);
                } else {
                    write_str(&mut body, "packfile\n").unwrap();
                    prusik_git::write_band_chunks(
                        &mut body,
                        prusik_git::SidebandChannel::Data,
                        &remote_pack,
                    );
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

        let imp256_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-imp256",
        );
        let imp256 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "sha256-imported",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {imp256_tok}")),
            )
            .await;
        assert_eq!(imp256.status, StatusCode::OK, "body: {:?}", imp256.body);
        let imp256_did_str = serde_json::from_slice::<Value>(body_bytes(&imp256)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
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

        // Now local-fork the SHA-256 repo on the SAME default-SHA-1 knot ->
        // inherits ObjectFormat::Sha256 and reads back cleanly!
        let fork256_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-fork256",
        );
        let fork256 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "sha256-forked",
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceTangled",
                            "did": imp256_did_str,
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {fork256_tok}")),
            )
            .await;
        assert_eq!(fork256.status, StatusCode::OK, "body: {:?}", fork256.body);
        let fork256_did_str = serde_json::from_slice::<Value>(body_bytes(&fork256)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();
        let fork256_did = RepoDid::new(&fork256_did_str).unwrap();
        assert_eq!(
            h.registry
                .get_repo(&fork256_did)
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
        fail_sha256_remote.store(true, Ordering::SeqCst);
        let mm_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-mm-1",
        );
        let mm1 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mismatch-target",
                        "private": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://u:p@sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mm_tok1}")),
            )
            .await;
        assert_eq!(mm1.status, StatusCode::OK);
        let mm_did = serde_json::from_slice::<Value>(body_bytes(&mm1)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        fail_sha256_remote.store(false, Ordering::SeqCst);
        let mm_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "audit3-mm-2",
        );
        let mm2 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "mismatch-target",
                        "private": true,
                        "retryImport": true,
                        "source": {
                            "$type": "org.tangled.repo.defs#sourceExternal",
                            "uri": "https://u:p@sha256.remote.example/org/repo.git",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mm_tok2}")),
            )
            .await;
        assert_eq!(mm2.status, StatusCode::OK);
        let mm_st_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &mm_did,
            "org.tangled.repo.getImportStatus",
            "audit3-mm-st",
        );
        let mm_st = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.getImportStatus")
                    .with_query(format!("repo={mm_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {mm_st_tok}")),
            )
            .await;
        let mm_val: Value = serde_json::from_slice(body_bytes(&mm_st)).unwrap();
        assert_eq!(mm_val["status"], "failed");
        assert!(
            mm_val["reason"]
                .as_str()
                .unwrap()
                .contains("does not match")
        );
    });
}
