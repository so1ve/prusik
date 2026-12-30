use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_git::{write_flush, write_pack_from_objects, write_str};
use prusik_ports::{RegistryStore, RepoMetaStore, SeededEntropy};
use prusik_types::{
    AdmissionPolicy, ObjectFormat, ObjectKind, Oid, RecordRkey, RepoDid, StorageQuota, UnixSeconds,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use super::harness::*;
use crate::CoreRequest;

#[test]
fn m3_reserve_key_and_create_repo_with_reserved_did() {
    block_on(async {
        let h = Harness::new();
        let reserved_did = "did:plc:reservedrepo1234567890ab";

        // Creating with explicit DID before reserving -> 400
        // ReservationNotFound
        let create_no_res = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "cr-no-res",
        );
        let r0 = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "prealloc",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_no_res}")),
            )
            .await;
        assert_eq!(r0.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&r0)).unwrap()["error"],
            "ReservationNotFound"
        );

        // Alice reserves key -> 200 { repo, key }
        let res_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "rk-1",
        );
        let res_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.reserveKey",
                    serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {res_tok}")),
            )
            .await;
        assert_eq!(res_resp.status, StatusCode::OK, "body: {:?}", res_resp.body);
        let res_val: Value = serde_json::from_slice(body_bytes(&res_resp)).unwrap();
        assert_eq!(res_val["repo"], reserved_did);
        assert_eq!(res_val["key"], h.knot_signer.multikey());

        // Bob trying to reserve same DID -> 409 Conflict
        let bob_res_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.reserveKey",
            "rk-bob",
        );
        let bob_conflict = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.reserveKey",
                    serde_json::to_vec(&json!({ "repo": reserved_did })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_res_tok}")),
            )
            .await;
        assert_eq!(bob_conflict.status, StatusCode::CONFLICT);

        // Register DID doc for `reserved_did` pointing to THIS knot's signing
        // key & PDS endpoint
        h.http.register_actor_with_pds(
            reserved_did,
            "reserved.example.com",
            &h.knot_signer,
            "https://knot.example.com",
            Some("https://knot.example.com"),
        );

        // Alice calls createRepo with `did: reserved_did` -> 200 OK & consumes
        // reservation
        let create_ok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "cr-ok-res",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "prealloc",
                        "did": reserved_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_ok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "body: {:?}", created.body);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&created)).unwrap()["did"],
            reserved_did
        );
        assert!(
            h.registry
                .get_reservation(
                    &RepoDid::new(reserved_did).unwrap(),
                    UnixSeconds::new(h.now_secs)
                )
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn m3_mint_token_with_fragment_and_mint_link_read_access() {
    block_on(async {
        let h = Harness::new();
        let spindle_did = "did:web:spindle.example.com";

        // Create private repo with configured spindle
        let create_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "mt-cr",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({
                        "name": "minted",
                        "private": true,
                        "spindle": spindle_did,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let repo_did = serde_json::from_slice::<Value>(body_bytes(&created)).unwrap()["did"]
            .as_str()
            .unwrap()
            .to_owned();

        // Push a commit so we can test getBlob & git-upload-pack links
        let blob_bytes = b"secret-file-body\n";
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, blob_bytes);
        let mut tree_bytes = Vec::new();
        tree_bytes.extend_from_slice(b"100644 secret.txt\0");
        tree_bytes.extend_from_slice(blob_oid.as_bytes());
        let tree_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree_bytes);
        let commit_bytes = format!(
            "tree {tree_oid}\nauthor Alice <a@example.com> 1780000000 +0000\ncommitter Alice <a@example.com> 1780000000 +0000\n\ninit\n"
        )
        .into_bytes();
        let commit_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit_bytes);
        let (pack, _) = write_pack_from_objects(
            ObjectFormat::Sha1,
            &[
                (ObjectKind::Blob, blob_bytes.as_slice()),
                (ObjectKind::Tree, tree_bytes.as_slice()),
                (ObjectKind::Commit, commit_bytes.as_slice()),
            ],
        )
        .unwrap();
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
            &repo_did,
            "org.tangled.git.receivePack",
            "mt-push",
        );
        let push_resp = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {push_tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);

        // 1. mintToken with `#fragment` audience targeting repo spindle
        let mint_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintToken",
            "mt-1",
        );
        let minted = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintToken",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "aud": format!("{spindle_did}#ci"),
                        "lxm": "org.tangled.ci.getPipeline",
                        "exp": h.now_secs + 300,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mint_tok}")),
            )
            .await;
        assert_eq!(minted.status, StatusCode::OK, "body: {:?}", minted.body);
        let token_str = serde_json::from_slice::<Value>(body_bytes(&minted)).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let parsed = prusik_atproto::parse_service_jwt(&token_str).unwrap();
        assert_eq!(parsed.claims.iss.as_str(), repo_did);
        assert_eq!(parsed.claims.aud_raw, format!("{spindle_did}#ci"));
        assert_eq!(parsed.claims.aud_did, spindle_did);
        assert_eq!(parsed.claims.aud_fragment.as_deref(), Some("ci"));
        assert_eq!(parsed.claims.exp, h.now_secs + 60); // clamped to 60s max

        // Wrong spindle rejected with 403
        let mint_bad = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintToken",
            "mt-2",
        );
        let bad_spindle = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintToken",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "aud": "did:web:evil.example.com#ci",
                        "lxm": "org.tangled.ci.getPipeline",
                        "exp": h.now_secs + 30,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {mint_bad}")),
            )
            .await;
        assert_eq!(bad_spindle.status, StatusCode::FORBIDDEN);

        // 2. mintLink for private getBlob + download filename
        let ml_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintLink",
            "ml-1",
        );
        let ml_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintLink",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "method": "org.tangled.git.getBlob",
                        "params": {
                            "repo": repo_did,
                            "ref": "main",
                            "path": "secret.txt",
                        },
                        "download": "secret.txt",
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ml_tok}")),
            )
            .await;
        assert_eq!(ml_resp.status, StatusCode::OK, "body: {:?}", ml_resp.body);
        let link_url = Url::parse(
            serde_json::from_slice::<Value>(body_bytes(&ml_resp)).unwrap()["url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();

        // Anonymous GET using minted link URL succeeds on PRIVATE repo with
        // required security headers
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

        // Tampered query param degrades link to anonymous -> 404 RepoNotFound
        let tampered_query = link_url.query().unwrap().replace("secret.txt", "other.txt");
        let tampered_resp = h
            .service
            .handle_http(CoreRequest::get(link_url.path()).with_query(tampered_query))
            .await;
        assert_eq!(tampered_resp.status, StatusCode::NOT_FOUND);

        // 3. mintLink for `org.tangled.git.uploadPack` -> Basic x-access-token
        //    works on private info/refs
        let git_ml_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "org.tangled.repo.mintLink",
            "ml-git",
        );
        let git_ml = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.mintLink",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "method": "org.tangled.git.uploadPack",
                        "params": {},
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {git_ml_tok}")),
            )
            .await;
        assert_eq!(git_ml.status, StatusCode::OK);
        let git_url = Url::parse(
            serde_json::from_slice::<Value>(body_bytes(&git_ml)).unwrap()["url"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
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
fn m3_invites_members_blocklist_and_closed_admission() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("s3cr3t-admin".to_owned());
        });

        // Under Closed admission, non-member Bob cannot createRepo -> 403
        let bob_cr1 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-1",
        );
        let denied = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "bobs-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr1}")),
            )
            .await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN);

        // Wrong Basic admin secret -> 401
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

        // Valid HTTP Basic admin creates invite code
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
        let inv_val: Value = serde_json::from_slice(body_bytes(&ok_inv)).unwrap();
        let code = inv_val["code"].as_str().unwrap().to_owned();
        assert_eq!(code.len(), 32);
        assert!(inv_val["url"].as_str().unwrap().ends_with(&code));

        // Bogus invite code -> 400 InviteNotFound
        let bob_red_bad = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-bad",
        );
        let bad_red = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": "0000" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_bad}")),
            )
            .await;
        assert_eq!(bad_red.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&bad_red)).unwrap()["error"],
            "InviteNotFound"
        );

        // Bob redeems valid code -> 200 {}, single-use so second attempt -> 400
        // InviteNotFound
        let bob_red_1 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-ok-1",
        );
        let red_ok = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": code })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_1}")),
            )
            .await;
        assert_eq!(red_ok.status, StatusCode::OK);

        let bob_red_2 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.temp.server.redeemInviteCode",
            "red-ok-2",
        );
        let red_spent = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.temp.server.redeemInviteCode",
                    serde_json::to_vec(&json!({ "code": code })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_red_2}")),
            )
            .await;
        assert_eq!(red_spent.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&red_spent)).unwrap()["error"],
            "InviteNotFound"
        );

        // Bob is now a member and can createRepo!
        let bob_cr2 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-2",
        );
        let bob_created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "bobs-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr2}")),
            )
            .await;
        assert_eq!(bob_created.status, StatusCode::OK);

        // Alice creates a repo and adds Bob as collaborator
        let alice_repo = h.create_repo("team-repo", false, "team-cr").await;
        let add_collab_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &alice_repo,
            "com.atproto.repo.createRecord",
            "add-bob-collab",
        );
        let add_collab = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": alice_repo,
                        "collection": "org.tangled.graph.collaborator",
                        "rkey": h.bob.as_str(),
                        "record": {
                            "$type": "org.tangled.graph.collaborator",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {add_collab_tok}")),
            )
            .await;
        assert_eq!(add_collab.status, StatusCode::OK);

        // Granting admin as member -> 400 InvalidGrant; banning admin -> 403
        // Forbidden
        let grant_adm_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "grant-adm",
        );
        let grant_adm = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.member",
                        "rkey": h.alice.as_str(),
                        "record": {}
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {grant_adm_tok}")),
            )
            .await;
        assert_eq!(grant_adm.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&grant_adm)).unwrap()["error"],
            "InvalidGrant"
        );

        let ban_adm_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "ban-adm",
        );
        let ban_adm = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.block",
                        "rkey": h.alice.as_str(),
                        "record": {}
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ban_adm_tok}")),
            )
            .await;
        assert_eq!(ban_adm.status, StatusCode::FORBIDDEN);

        // Admin bans Bob -> cascades collaborator removal and blocks Bob's
        // actions
        let ban_bob_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            h.service.knot_id().as_str(),
            "com.atproto.repo.createRecord",
            "ban-bob",
        );
        let ban_bob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": h.service.knot_id().as_str(),
                        "collection": "org.tangled.knot.block",
                        "rkey": h.bob.as_str(),
                        "record": { "reason": "abuse" }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ban_bob_tok}")),
            )
            .await;
        assert_eq!(ban_bob.status, StatusCode::OK);

        // Collaborator record was cascaded/deleted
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

        // Blocked Bob cannot createRepo -> 403 Blocked
        let bob_cr3 = h.jwt(
            &h.bob_signer,
            &h.bob,
            h.service.knot_id().as_str(),
            "org.tangled.repo.createRepo",
            "closed-bob-3",
        );
        let blocked_cr = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/org.tangled.repo.createRepo",
                    serde_json::to_vec(&json!({ "name": "blocked-repo" })).unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_cr3}")),
            )
            .await;
        assert_eq!(blocked_cr.status, StatusCode::FORBIDDEN);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&blocked_cr)).unwrap()["error"],
            "Blocked"
        );
    });
}

#[test]
fn m3_storage_quota_enforced_across_push_lfs_and_blobs() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.storage_quota = StorageQuota {
                max_repo_bytes: Some(256),
                max_owner_bytes: Some(512),
            };
        });
        let repo_did = h.create_repo("quota-repo", false, "q-cr").await;

        // 1. Small blob upload (20 bytes) succeeds & syncs repo storage bytes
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

        // 2. Oversized blob (300 bytes > 256 limit) -> 507 QuotaExceeded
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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&over_blob)).unwrap()["error"],
            "QuotaExceeded"
        );

        // 3. Small LFS PUT (100 bytes) succeeds & records lfs_objects; 200-byte
        //    LFS PUT exceeds 256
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

        // 4. Oversized git-receive-pack (> remaining quota) -> 507
        //    QuotaExceeded
        let mut big_blob = vec![0u8; 300];
        prusik_ports::Entropy::fill_bytes(&SeededEntropy::new(42), &mut big_blob).unwrap();
        let big_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let (pack, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, &big_blob)]).unwrap();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!(
                "{} {} refs/heads/main\0report-status\n",
                Oid::null_sha1(),
                big_oid
            ),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let push_over = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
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

        // 1. Invite URL returned by `createInviteCode` works directly against
        //    `GET /invite/<code>`.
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
        let inv_val: Value = serde_json::from_slice(body_bytes(&created)).unwrap();
        let code = inv_val["code"].as_str().unwrap();
        let invite_url = Url::parse(inv_val["url"].as_str().unwrap()).unwrap();
        assert_eq!(invite_url.path(), format!("/invite/{code}"));

        let redir = h
            .service
            .handle_http(CoreRequest::get(invite_url.path()))
            .await;
        assert_eq!(redir.status, StatusCode::FOUND);
        assert_eq!(
            redir.header_str(&header::LOCATION),
            Some(format!("https://tangled.org/invite?knot=knot.example.com&code={code}").as_str())
        );
        assert_eq!(redir.header_str(&header::CACHE_CONTROL), Some("no-store"));

        // 2. Valid ASCII alphanumeric + `-` / `_` codes up to 128 chars
        //    redirect cleanly.
        let mixed_code = "AbC-123_xyz";
        let mixed_resp = h
            .service
            .handle_http(CoreRequest::get(format!("/invite/{mixed_code}")))
            .await;
        assert_eq!(mixed_resp.status, StatusCode::FOUND);
        assert_eq!(
            mixed_resp.header_str(&header::LOCATION),
            Some("https://tangled.org/invite?knot=knot.example.com&code=AbC-123_xyz")
        );
        assert_eq!(
            mixed_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        let max_len_code = "a".repeat(128);
        let max_resp = h
            .service
            .handle_http(CoreRequest::get(format!("/invite/{max_len_code}")))
            .await;
        assert_eq!(max_resp.status, StatusCode::FOUND);
        assert_eq!(
            max_resp.header_str(&header::LOCATION),
            Some(
                format!("https://tangled.org/invite?knot=knot.example.com&code={max_len_code}")
                    .as_str()
            )
        );
        assert_eq!(
            max_resp.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );

        // 3. Invalid / oversized / injection codes return 400 InvalidRequest.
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
            assert_eq!(
                resp.status,
                StatusCode::BAD_REQUEST,
                "expected 400 for {bad_path:?}"
            );
            assert_eq!(
                serde_json::from_slice::<Value>(body_bytes(&resp)).unwrap()["error"],
                "InvalidRequest",
                "expected InvalidRequest for {bad_path:?}"
            );
        }

        // 4. Empty or nested paths return 404 NotFound.
        for missing_path in ["/invite", "/invite/", "/invite/a/b", "/invite/abc/"] {
            let resp = h.service.handle_http(CoreRequest::get(missing_path)).await;
            assert_eq!(
                resp.status,
                StatusCode::NOT_FOUND,
                "expected 404 for {missing_path:?}"
            );
        }

        // 5. Non-GET method on `/invite/<code>` does not redirect.
        let post_resp = h
            .service
            .handle_http(CoreRequest::post(format!("/invite/{code}"), Vec::new()))
            .await;
        assert_eq!(post_resp.status, StatusCode::NOT_FOUND);
    });
}
