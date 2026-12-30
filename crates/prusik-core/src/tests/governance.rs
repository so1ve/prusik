use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_ports::{RegistryStore, RepoMetaStore};
use prusik_types::{
    AdmissionPolicy, ObjectFormat, ObjectKind, Oid, RecordRkey, RepoDid, StorageQuota, UnixSeconds,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;

use super::harness::*;
use crate::CoreRequest;

#[test]
fn reserve_key_survives_did_fetch_errors_and_creates_repo() {
    block_on(async {
        let h = Harness::new();
        let reserved_did = "did:plc:reservedrepo1234567890ab";
        let reserved_typed = RepoDid::new(reserved_did).unwrap();

        // Creating with explicit DID before reserving -> 400
        // ReservationNotFound
        let r0 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "prealloc", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "cr-no-res",
            )
            .await;
        assert_eq!(r0.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&r0)["error"], "ReservationNotFound");

        // Alice reserves key -> 200 { repo, key }
        let res_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.reserveKey",
                &json!({ "repo": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "rk-1",
            )
            .await;
        assert_eq!(res_resp.status, StatusCode::OK, "body: {:?}", res_resp.body);
        let res_val = json_body(&res_resp);
        assert_eq!(res_val["repo"], reserved_did);
        assert_eq!(res_val["key"], h.knot_signer.multikey());

        // Bob trying to reserve same DID -> 409 Conflict
        let bob_conflict = h
            .post_xrpc_authed(
                "org.tangled.repo.reserveKey",
                &json!({ "repo": reserved_did }),
                &h.bob_signer,
                &h.bob,
                h.service.knot_id.as_str(),
                "rk-bob",
            )
            .await;
        assert_eq!(bob_conflict.status, StatusCode::CONFLICT);

        // Attempt 1: DID doc not yet resolvable -> 400, reservation preserved!
        let r1 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "prealloc", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "cr-did-missing",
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

        // Attempt 2: DID doc has wrong key -> 400, reservation STILL preserved!
        h.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.bob_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let r2 = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "prealloc", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "cr-did-wrong-key",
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

        // Attempt 3: Fix DID doc to match knot signing key & PDS -> succeeds
        // and consumes reservation!
        h.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );
        let created = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "prealloc", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "cr-ok-res",
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "body: {:?}", created.body);
        assert_eq!(json_body(&created)["did"], reserved_did);
        assert!(
            h.registry
                .get_reservation(&reserved_typed, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn mint_token_with_fragment_and_mint_link_read_access() {
    block_on(async {
        let h = Harness::new();
        let spindle_did = "did:web:spindle.example.com";

        let created = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "minted",
                    "private": true,
                    "spindle": spindle_did,
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "mt-cr",
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let repo_did = json_body(&created)["did"].as_str().unwrap().to_owned();

        let blob_bytes = b"secret-file-body\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob_bytes);
        let tree_bytes = make_tree(&[("100644", "secret.txt", blob_oid)]);
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree_bytes);
        let commit_bytes = make_commit(tree_oid, &[], 1_780_000_000, "init\n");
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit_bytes);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob_bytes.as_slice()),
                (ObjectKind::Tree, tree_bytes.as_slice()),
                (ObjectKind::Commit, commit_bytes.as_slice()),
            ],
        );
        let push_resp = h
            .push_pack(
                &repo_did,
                Oid::null(ObjectFormat::Sha1),
                commit_oid,
                "refs/heads/main",
                &pack,
                "mt-push",
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // 1. mintToken with `#fragment` audience targeting repo spindle
        let minted = h
            .post_xrpc_authed(
                "org.tangled.repo.mintToken",
                &json!({
                    "repo": repo_did,
                    "aud": format!("{spindle_did}#ci"),
                    "lxm": "org.tangled.ci.getPipeline",
                    "exp": h.now_secs + 300,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "mt-1",
            )
            .await;
        assert_eq!(minted.status, StatusCode::OK, "body: {:?}", minted.body);
        let token_str = json_body(&minted)["token"].as_str().unwrap().to_owned();
        let parsed = prusik_atproto::parse_service_jwt(&token_str).unwrap();
        assert_eq!(parsed.claims.iss.as_str(), repo_did);
        assert_eq!(parsed.claims.aud_raw, format!("{spindle_did}#ci"));
        assert_eq!(parsed.claims.aud_did, spindle_did);
        assert_eq!(parsed.claims.exp, h.now_secs + 60); // clamped to 60s max

        let bad_spindle = h
            .post_xrpc_authed(
                "org.tangled.repo.mintToken",
                &json!({
                    "repo": repo_did,
                    "aud": "did:web:evil.example.com#ci",
                    "lxm": "org.tangled.ci.getPipeline",
                    "exp": h.now_secs + 30,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "mt-2",
            )
            .await;
        assert_eq!(bad_spindle.status, StatusCode::FORBIDDEN);

        // 2. mintLink for private getBlob + download filename
        let ml_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": repo_did,
                    "method": "org.tangled.git.getBlob",
                    "params": {
                        "repo": repo_did,
                        "ref": "main",
                        "path": "secret.txt",
                    },
                    "download": "secret.txt",
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "ml-1",
            )
            .await;
        assert_eq!(ml_resp.status, StatusCode::OK, "body: {:?}", ml_resp.body);
        let link_url = Url::parse(json_body(&ml_resp)["url"].as_str().unwrap()).unwrap();

        let blob_resp = h
            .service
            .handle_http(CoreRequest::get(link_url.path()).with_query(link_url.query().unwrap()))
            .await;
        assert_eq!(blob_resp.status, StatusCode::OK);
        assert_eq!(body_bytes(&blob_resp), blob_bytes);
        assert_eq!(
            blob_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
        assert_eq!(
            blob_resp.header_str(&header::REFERRER_POLICY),
            Some("no-referrer")
        );
        assert_eq!(
            blob_resp.header_str(&header::CONTENT_DISPOSITION),
            Some("attachment; filename=\"secret.txt\"")
        );

        let tampered_query = link_url.query().unwrap().replace("secret.txt", "other.txt");
        let tampered_resp = h
            .service
            .handle_http(CoreRequest::get(link_url.path()).with_query(tampered_query))
            .await;
        assert_eq!(tampered_resp.status, StatusCode::NOT_FOUND);

        // 3. mintLink for `org.tangled.git.uploadPack` -> Basic x-access-token
        let git_ml = h
            .post_xrpc_authed(
                "org.tangled.repo.mintLink",
                &json!({
                    "repo": repo_did,
                    "method": "org.tangled.git.uploadPack",
                    "params": {},
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "ml-git",
            )
            .await;
        assert_eq!(git_ml.status, StatusCode::OK);
        let git_url = Url::parse(json_body(&git_ml)["url"].as_str().unwrap()).unwrap();
        assert_eq!(git_url.username(), "x-access-token");
        let git_link_token = git_url.password().unwrap();
        let info_refs = h
            .service
            .handle_http(
                CoreRequest::get(format!("/{repo_did}/info/refs"))
                    .with_query("service=git-upload-pack")
                    .with_header(
                        header::AUTHORIZATION,
                        &basic_header("x-access-token", git_link_token),
                    ),
            )
            .await;
        assert_eq!(info_refs.status, StatusCode::OK);
    });
}

#[test]
fn invites_members_blocklist_and_closed_admission() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("s3cr3t-admin".to_owned());
        });

        let knot_id = h.service.knot_id.as_str().to_owned();

        // Under Closed admission, non-member Bob cannot createRepo -> 403
        let denied = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "bobs-repo" }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "closed-bob-1",
            )
            .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);

        // Wrong Basic admin secret -> 401; valid admin secret -> invite code
        let bad_inv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.createInviteCode",
                    b"{}".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &basic_header("admin", "wrong")),
            )
            .await;
        assert_eq!(bad_inv.status, StatusCode::UNAUTHORIZED);

        let ok_inv = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.createInviteCode",
                    b"{}".to_vec(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "s3cr3t-admin"),
                ),
            )
            .await;
        assert_eq!(ok_inv.status, StatusCode::OK);
        let inv_val = json_body(&ok_inv);
        let code = inv_val["code"].as_str().unwrap().to_owned();
        assert_eq!(code.len(), 32);
        assert!(inv_val["url"].as_str().unwrap().ends_with(&code));

        // Bogus invite code -> 400 InviteNotFound
        let bad_red = h
            .post_xrpc_authed(
                "org.tangled.temp.server.redeemInviteCode",
                &json!({ "code": "0000" }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "red-bad",
            )
            .await;
        assert_eq!(bad_red.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&bad_red)["error"], "InviteNotFound");

        // Bob redeems valid code -> 200 {}, single-use so second attempt -> 400
        let red_ok = h
            .post_xrpc_authed(
                "org.tangled.temp.server.redeemInviteCode",
                &json!({ "code": code }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "red-ok-1",
            )
            .await;
        assert_eq!(red_ok.status, StatusCode::OK);

        let red_spent = h
            .post_xrpc_authed(
                "org.tangled.temp.server.redeemInviteCode",
                &json!({ "code": code }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "red-ok-2",
            )
            .await;
        assert_eq!(red_spent.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&red_spent)["error"], "InviteNotFound");

        // Bob is now a member and can createRepo!
        let bob_created = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "bobs-repo" }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "closed-bob-2",
            )
            .await;
        assert_eq!(bob_created.status, StatusCode::OK);

        // Alice creates a repo and adds Bob as collaborator
        let alice_repo = h.create_repo("team-repo", false, "team-cr").await;
        h.add_collaborator(&alice_repo, &h.bob, "add-bob-collab")
            .await;

        // Granting admin as member -> 400 InvalidGrant; banning admin -> 403
        let grant_adm = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": knot_id,
                    "collection": "org.tangled.knot.member",
                    "rkey": h.alice.as_str(),
                    "record": {}
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "grant-adm",
            )
            .await;
        assert_eq!(grant_adm.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&grant_adm)["error"], "InvalidGrant");

        let ban_adm = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": knot_id,
                    "collection": "org.tangled.knot.block",
                    "rkey": h.alice.as_str(),
                    "record": {}
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ban-adm",
            )
            .await;
        assert_eq!(ban_adm.status, StatusCode::FORBIDDEN);

        // Admin bans Bob -> cascades collaborator removal and blocks Bob
        let ban_bob = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": knot_id,
                    "collection": "org.tangled.knot.block",
                    "rkey": h.bob.as_str(),
                    "record": { "reason": "abuse" }
                }),
                &h.alice_signer,
                &h.alice,
                &knot_id,
                "ban-bob",
            )
            .await;
        assert_eq!(ban_bob.status, StatusCode::OK);

        assert!(
            h.meta
                .record(
                    &RepoDid::new(&alice_repo).unwrap(),
                    &prusik_social::collaborator_collection(),
                    &RecordRkey::new(h.bob.as_str()).unwrap()
                )
                .await
                .unwrap()
                .is_none()
        );

        let blocked_cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "blocked-repo" }),
                &h.bob_signer,
                &h.bob,
                &knot_id,
                "closed-bob-3",
            )
            .await;
        assert_eq!(blocked_cr.status, StatusCode::FORBIDDEN);
        assert_eq!(json_body(&blocked_cr)["error"], "Blocked");
    });
}

#[test]
fn storage_quota_enforced_across_push_lfs_and_blobs() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(256),
                max_owner_bytes: Some(512),
            };
        });
        let repo_did = h.create_repo("quota-repo", false, "q-cr").await;

        // 1. Small blob upload (20 bytes) succeeds; oversized blob (300 bytes)
        //    -> 507 QuotaExceeded
        let blob_tok1 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "q-blob-1",
        );
        let ok_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", vec![b'a'; 20])
                    .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok1}"))
                    .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(ok_blob.status, StatusCode::OK);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 20);

        let blob_tok2 = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "q-blob-2",
        );
        let over_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", vec![b'b'; 300])
                    .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok2}"))
                    .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(over_blob.status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(json_body(&over_blob)["error"], "QuotaExceeded");

        // 2. Small LFS PUT (100 bytes) succeeds; 200-byte LFS PUT exceeds 256
        //    and returns LFS JSON `507 InsufficientStorage`!
        let lfs_small = vec![b'x'; 100];
        let lfs_small_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_small));
        let lfs_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.git.receivePack",
            "q-lfs",
        );
        let lfs_ok = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{lfs_small_oid}"),
                    lfs_small,
                )
                .with_header(header::CONTENT_LENGTH, "100")
                .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(lfs_ok.status, StatusCode::OK);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 120);

        let lfs_big = vec![b'y'; 200];
        let lfs_big_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_big));
        let lfs_over = h
            .service
            .handle_http(
                CoreRequest::put(
                    format!("/{repo_did}/info/lfs/objects/{lfs_big_oid}"),
                    lfs_big,
                )
                .with_header(header::CONTENT_LENGTH, "200")
                .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(lfs_over.status, StatusCode::INSUFFICIENT_STORAGE);
        assert_eq!(
            lfs_over.header_str(&header::CONTENT_TYPE),
            Some(prusik_protocol::lfs::BATCH_MEDIA_TYPE)
        );
        assert!(json_body(&lfs_over)["message"].as_str().is_some());

        // 3. Oversized git-receive-pack (> remaining quota) -> 507
        let mut big_blob = vec![0u8; 300];
        prusik_ports::Entropy::fill_bytes(&SeededEntropy::new(42), &mut big_blob).unwrap();
        let big_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let (pack, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, &big_blob)]);
        let push_over = h
            .push_pack(
                &repo_did,
                Oid::null(ObjectFormat::Sha1),
                big_oid,
                "refs/heads/main",
                &pack,
                "q-push",
            )
            .await;
        assert_eq!(push_over.status, StatusCode::INSUFFICIENT_STORAGE);
    });
}

#[test]
fn invite_redirect_redirects_valid_codes_and_rejects_invalid_paths() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("s3cr3t-admin".to_owned());
        });

        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.createInviteCode",
                    b"{}".to_vec(),
                )
                .with_header(
                    header::AUTHORIZATION,
                    &basic_header("admin", "s3cr3t-admin"),
                ),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let inv_val = json_body(&created);
        let code = inv_val["code"].as_str().unwrap().to_owned();
        let invite_url = Url::parse(inv_val["url"].as_str().unwrap()).unwrap();
        assert_eq!(invite_url.path(), format!("/invite/{code}"));

        // Valid codes (minted, mixed ASCII, 128-char boundary) redirect
        // cleanly.
        let max_len_code = "a".repeat(128);
        for valid in [code.as_str(), "AbC-123_xyz", max_len_code.as_str()] {
            let resp = h
                .service
                .handle_http(CoreRequest::get(format!("/invite/{valid}")))
                .await;
            assert_eq!(resp.status, StatusCode::FOUND);
            assert_eq!(
                resp.header_str(&header::LOCATION),
                Some(
                    format!("https://tangled.org/invite?knot=knot.example.com&code={valid}")
                        .as_str()
                )
            );
            assert_eq!(resp.header_str(&header::CACHE_CONTROL), Some("no-store"));
        }

        // Invalid / oversized / injection codes return 400 InvalidRequest.
        let too_long = format!("/invite/{}", "a".repeat(129));
        for bad_path in [
            too_long.as_str(),
            "/invite/..",
            "/invite/bad.code",
            "/invite/bad!code",
            "/invite/bad%0d%0a",
            "/invite/bad%2Fcode",
            "/invite/bad\r\nX-Injected: 1",
        ] {
            let resp = h.service.handle_http(CoreRequest::get(bad_path)).await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST, "path {bad_path:?}");
            assert_eq!(json_body(&resp)["error"], "InvalidRequest");
        }

        // Empty, nested, or non-GET paths return 404 NotFound.
        for missing_path in ["/invite", "/invite/", "/invite/a/b", "/invite/abc/"] {
            let resp = h.service.handle_http(CoreRequest::get(missing_path)).await;
            assert_eq!(resp.status, StatusCode::NOT_FOUND);
        }
        let post_resp = h
            .service
            .handle_http(CoreRequest::post(format!("/invite/{code}"), Vec::new()))
            .await;
        assert_eq!(post_resp.status, StatusCode::NOT_FOUND);
    });
}

#[test]
fn create_repo_rollback_on_meta_or_initial_commit_failure_does_not_tombstone_reserved_did() {
    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let reserved_did = "did:plc:rollbackrepo1234567890ab";
        let reserved_typed = RepoDid::new(reserved_did).unwrap();

        // Reserve key & publish matching DID document.
        let res_resp = h
            .post_xrpc_authed(
                "org.tangled.repo.reserveKey",
                &json!({ "repo": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "rb-rk",
            )
            .await;
        assert_eq!(res_resp.status, StatusCode::OK);
        h.register_actor_with_pds(
            reserved_did,
            "rollback.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // 1. Failure inside `meta.create_repo` rolls back via `unregister_repo`
        //    (no tombstone!) and restores the reservation.
        fault_meta.set_fail_create_repo(true);
        let r_meta_fail = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "rollback-proj", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "rb-cr-meta-fail",
            )
            .await;
        assert_eq!(r_meta_fail.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            h.registry
                .get_repo(&reserved_typed)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !h.registry.is_deleted(&reserved_typed).await.unwrap(),
            "failed meta.create_repo must NOT tombstone the repo DID"
        );
        fault_meta.set_fail_create_repo(false);

        // 2. Failure inside initial `commit_records_and_notify` rolls back BOTH
        //    `meta.delete_repo` and `registry.unregister_repo` (no tombstone!).
        fault_meta.set_fail_commit_records(true);
        let r_commit_fail = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "rollback-proj", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "rb-cr-commit-fail",
            )
            .await;
        assert_eq!(r_commit_fail.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(h.meta.get_repo(&reserved_typed).await.unwrap().is_none());
        assert!(
            h.registry
                .get_repo(&reserved_typed)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !h.registry.is_deleted(&reserved_typed).await.unwrap(),
            "failed initial commit_records_and_notify must NOT tombstone the repo DID"
        );
        fault_meta.set_fail_commit_records(false);

        // 3. Retry with the exact same reserved DID now succeeds cleanly!
        let r_ok = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({ "name": "rollback-proj", "did": reserved_did }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "rb-cr-ok",
            )
            .await;
        assert_eq!(r_ok.status, StatusCode::OK, "body: {:?}", r_ok.body);
        assert_eq!(json_body(&r_ok)["did"], reserved_did);
        assert!(
            h.registry
                .get_repo(&reserved_typed)
                .await
                .unwrap()
                .is_some()
        );
        assert!(h.meta.get_repo(&reserved_typed).await.unwrap().is_some());
    });
}
