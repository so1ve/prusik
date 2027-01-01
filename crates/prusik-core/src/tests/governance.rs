use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_ports::{RegistryStore, RepoMetaStore};
use prusik_types::{
    AdmissionPolicy, ObjectFormat, ObjectKind, RecordRkey, RepoDid, StorageQuota, UnixSeconds,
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
        let reserved = "did:plc:reservedrepo1234567890ab";
        let reserved_did = RepoDid::new(reserved).unwrap();
        let create_body = json!({ "name": "prealloc", "did": reserved });
        let reserve_body = json!({ "repo": reserved });

        let r0 = h
            .alice_post(h.knot(), "org.tangled.repo.createRepo", &create_body)
            .await;
        assert_err(&r0, StatusCode::BAD_REQUEST, "ReservationNotFound");

        let res = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.reserveKey", &reserve_body)
                .await,
        );
        assert_eq!(res["repo"], reserved);
        assert_eq!(res["key"], h.knot_signer.multikey());
        assert_status(
            &h.bob_post(h.knot(), "org.tangled.repo.reserveKey", &reserve_body)
                .await,
            StatusCode::CONFLICT,
        );

        // Missing DID doc and wrong key both fail 400 WITHOUT consuming
        // reservation.
        assert_status(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &create_body)
                .await,
            StatusCode::BAD_REQUEST,
        );
        assert!(
            h.registry
                .get_reservation(&reserved_did, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some()
        );

        let knot_url = "https://knot.example.com";
        h.register_actor_with_pds(
            reserved,
            "reserved.example.com",
            &h.bob_signer,
            knot_url,
            Some(knot_url),
        );
        assert_status(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &create_body)
                .await,
            StatusCode::BAD_REQUEST,
        );
        assert!(
            h.registry
                .get_reservation(&reserved_did, UnixSeconds::new(h.now_secs))
                .await
                .unwrap()
                .is_some()
        );

        // Matching DID doc succeeds and consumes reservation.
        h.register_actor_with_pds(
            reserved,
            "reserved.example.com",
            &h.knot_signer,
            knot_url,
            Some(knot_url),
        );

        let created = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &create_body)
                .await,
        );

        assert_eq!(created["did"], reserved);
        assert!(
            h.registry
                .get_reservation(&reserved_did, UnixSeconds::new(h.now_secs))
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
        let create = json!({ "name": "minted", "private": true, "spindle": spindle_did });
        let repo_did = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &create)
                .await,
        )["did"]
            .as_str()
            .unwrap()
            .to_owned();

        let (c_oid, pack) = make_single_file_commit("secret.txt", b"secret-file-body\n", "init");
        assert_ok(&h.push_main(&repo_did, c_oid, &pack).await);

        // 1. mintToken with `#fragment` clamps exp to 60s; rejects foreign
        //    spindle.
        let tok_req = json!({ "repo": repo_did, "aud": format!("{spindle_did}#ci"), "lxm": "org.tangled.ci.getPipeline", "exp": h.now_secs + 300 });
        let minted = ok_json(
            &h.alice_post(&repo_did, "org.tangled.repo.mintToken", &tok_req)
                .await,
        );
        let parsed = prusik_atproto::parse_service_jwt(minted["token"].as_str().unwrap()).unwrap();
        assert_eq!(parsed.claims.iss.as_str(), repo_did);
        assert_eq!(parsed.claims.aud_raw, format!("{spindle_did}#ci"));
        assert_eq!(parsed.claims.aud_did.as_str(), spindle_did);
        assert_eq!(parsed.claims.exp, h.now_secs + 60);

        let evil_req = json!({ "repo": repo_did, "aud": "did:web:evil.example.com#ci", "lxm": "org.tangled.ci.getPipeline", "exp": h.now_secs + 30 });
        assert_status(
            &h.alice_post(&repo_did, "org.tangled.repo.mintToken", &evil_req)
                .await,
            StatusCode::FORBIDDEN,
        );

        // 2. mintLink rejects non-linkable method & uploadPack with params.
        for bad in [
            json!({ "repo": repo_did, "method": "org.tangled.repo.createRepo", "params": {} }),
            json!({ "repo": repo_did, "method": "org.tangled.git.uploadPack", "params": { "k": "v" } }),
        ] {
            assert_status(
                &h.alice_post(&repo_did, "org.tangled.repo.mintLink", &bad)
                    .await,
                StatusCode::BAD_REQUEST,
            );
        }

        // 3. mintLink for private getBlob works with reversed query order,
        //    enforces headers, rejects tampering.
        let ml_req = json!({ "repo": repo_did, "method": "org.tangled.git.getBlob", "params": { "repo": repo_did, "ref": "main", "path": "secret.txt" }, "download": "secret.txt" });
        let ml = ok_json(
            &h.alice_post(&repo_did, "org.tangled.repo.mintLink", &ml_req)
                .await,
        );
        let url = Url::parse(ml["url"].as_str().unwrap()).unwrap();
        let token = url
            .query_pairs()
            .find(|(k, _)| k == "token")
            .unwrap()
            .1
            .into_owned();
        let reversed_q = format!("path=secret.txt&token={token}&ref=main&repo={repo_did}");
        let blob = h.get(url.path(), Some(&reversed_q)).await;
        assert_ok(&blob);
        assert_eq!(body_bytes(&blob), b"secret-file-body\n");
        assert_link_sec_hdrs(&blob);
        assert_hdr(
            &blob,
            header::CONTENT_DISPOSITION,
            Some("attachment; filename=\"secret.txt\""),
        );

        let tampered_q = url.query().unwrap().replace("secret.txt", "other.txt");
        assert_status(
            &h.get(url.path(), Some(&tampered_q)).await,
            StatusCode::NOT_FOUND,
        );

        // 4. mintLink for git.uploadPack -> Basic x-access-token works for Git,
        //    rejected on LFS.
        let git_req =
            json!({ "repo": repo_did, "method": "org.tangled.git.uploadPack", "params": {} });
        let git_ml = ok_json(
            &h.alice_post(&repo_did, "org.tangled.repo.mintLink", &git_req)
                .await,
        );
        let git_url = Url::parse(git_ml["url"].as_str().unwrap()).unwrap();
        assert_eq!(git_url.username(), "x-access-token");

        let auth = basic_header("x-access-token", git_url.password().unwrap());
        assert_ok(
            &h.get_hdrs(
                &format!("/{repo_did}/info/refs"),
                Some("service=git-upload-pack"),
                &[(header::AUTHORIZATION, &auth)],
            )
            .await,
        );

        let oid = prusik_types::lowercase_hex(&Sha256::digest(b"any"));
        assert_status(
            &h.get_hdrs(
                &format!("/{repo_did}/info/lfs/objects/{oid}"),
                None,
                &[(header::AUTHORIZATION, &auth)],
            )
            .await,
            StatusCode::UNAUTHORIZED,
        );
    });
}

#[test]
fn invites_members_blocklist_closed_admission_and_redirect() {
    block_on(async {
        let h = Harness::with_config(|cfg| {
            cfg.admission = AdmissionPolicy::Closed;
            cfg.admin_secret = Some("s3cr3t-admin".to_owned());
        });

        let bob_repo = json!({ "name": "bobs-repo" });
        assert_status(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &bob_repo)
                .await,
            StatusCode::FORBIDDEN,
        );

        let bad_adm = basic_header("admin", "wrong");
        assert_status(
            &h.post_raw(
                "/xrpc/org.tangled.temp.server.createInviteCode",
                &b"{}"[..],
                Some(&bad_adm),
            )
            .await,
            StatusCode::UNAUTHORIZED,
        );

        let adm = basic_header("admin", "s3cr3t-admin");
        let inv_val = ok_json(
            &h.post_raw(
                "/xrpc/org.tangled.temp.server.createInviteCode",
                &b"{}"[..],
                Some(&adm),
            )
            .await,
        );
        let code = inv_val["code"].as_str().unwrap().to_owned();
        assert_eq!(code.len(), 32);
        assert_eq!(
            Url::parse(inv_val["url"].as_str().unwrap()).unwrap().path(),
            format!("/invite/{code}")
        );

        // /invite/{code} redirect validation.
        let max_code = "a".repeat(128);
        for valid in [code.as_str(), "AbC-123_xyz", max_code.as_str()] {
            let r = h.get(format!("/invite/{valid}"), None).await;
            assert_status(&r, StatusCode::FOUND);
            let loc = format!("https://tangled.org/invite?knot=knot.example.com&code={valid}");
            assert_hdr(&r, header::LOCATION, Some(&loc));
            assert_hdr(&r, header::CACHE_CONTROL, Some("no-store"));
        }

        let too_long = format!("/invite/{}", "a".repeat(129));

        for bad in [
            too_long.as_str(),
            "/invite/..",
            "/invite/bad.code",
            "/invite/bad!code",
            "/invite/bad%0d%0a",
            "/invite/bad%2Fcode",
            "/invite/bad\r\nX-Injected: 1",
        ] {
            assert_err(
                &h.get(bad, None).await,
                StatusCode::BAD_REQUEST,
                "InvalidRequest",
            );
        }

        for missing in ["/invite", "/invite/", "/invite/a/b", "/invite/abc/"] {
            assert_status(&h.get(missing, None).await, StatusCode::NOT_FOUND);
        }

        assert_status(
            &h.post_raw(&format!("/invite/{code}"), Vec::new(), None)
                .await,
            StatusCode::NOT_FOUND,
        );

        // Redeem invite: bogus -> 400, valid -> 200, reuse -> 400; Bob can now
        // createRepo.
        let redeem = |c: &str| {
            let (h, body) = (&h, json!({ "code": c }));

            async move {
                h.bob_post(h.knot(), "org.tangled.temp.server.redeemInviteCode", &body)
                    .await
            }
        };
        assert_err(
            &redeem("0000").await,
            StatusCode::BAD_REQUEST,
            "InviteNotFound",
        );
        assert_ok(&redeem(&code).await);
        assert_err(
            &redeem(&code).await,
            StatusCode::BAD_REQUEST,
            "InviteNotFound",
        );
        assert_ok(
            &h.bob_post(h.knot(), "org.tangled.repo.createRepo", &bob_repo)
                .await,
        );

        // Admin governance: cannot grant/ban admin; banning Bob cascades
        // collaborator removal and blocks Bob.
        let alice_repo = h.create_repo("team-repo", false).await;
        h.add_collaborator(&alice_repo, &h.bob).await;

        let rec = |col: &str, rkey: &str, body: serde_json::Value| json!({ "repo": h.knot(), "collection": col, "rkey": rkey, "record": body });
        let grant_adm = h
            .alice_post(
                h.knot(),
                "com.atproto.repo.createRecord",
                &rec("org.tangled.knot.member", h.alice.as_str(), json!({})),
            )
            .await;
        assert_err(&grant_adm, StatusCode::BAD_REQUEST, "InvalidGrant");

        let ban_adm = h
            .alice_post(
                h.knot(),
                "com.atproto.repo.createRecord",
                &rec("org.tangled.knot.block", h.alice.as_str(), json!({})),
            )
            .await;
        assert_status(&ban_adm, StatusCode::FORBIDDEN);

        let ban_bob = h
            .alice_post(
                h.knot(),
                "com.atproto.repo.createRecord",
                &rec(
                    "org.tangled.knot.block",
                    h.bob.as_str(),
                    json!({ "reason": "abuse" }),
                ),
            )
            .await;
        assert_ok(&ban_bob);

        let bob_rk = RecordRkey::new(h.bob.as_str()).unwrap();
        let alice_did = RepoDid::new(&alice_repo).unwrap();
        assert!(
            h.meta
                .record(
                    &alice_did,
                    &crate::social::collaborator_collection(),
                    &bob_rk
                )
                .await
                .unwrap()
                .is_none()
        );

        let blocked = h
            .bob_post(
                h.knot(),
                "org.tangled.repo.createRepo",
                &json!({ "name": "blocked-repo" }),
            )
            .await;

        assert_err(&blocked, StatusCode::FORBIDDEN, "Blocked");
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
        let repo_did = h.create_repo("quota-repo", false).await;

        let upload = |bytes: Vec<u8>| async {
            let auth = h.bearer(h.alice(), &repo_did, "com.atproto.repo.uploadBlob");

            h.req(
                Method::POST,
                "/xrpc/com.atproto.repo.uploadBlob",
                None,
                &[
                    (header::AUTHORIZATION, &auth),
                    (header::CONTENT_TYPE, "text/plain"),
                ],
                bytes,
            )
            .await
        };
        assert_ok(&upload(vec![b'a'; 20]).await);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 20);
        assert_err(
            &upload(vec![b'b'; 300]).await,
            StatusCode::INSUFFICIENT_STORAGE,
            "QuotaExceeded",
        );

        let rw = h.bearer(h.alice(), &repo_did, "org.tangled.git.receivePack");
        let lfs_small = vec![b'x'; 100];
        let small_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_small));
        let put_small = CoreRequest::put(
            format!("/{repo_did}/info/lfs/objects/{small_oid}"),
            lfs_small,
        )
        .with_header(header::CONTENT_LENGTH, "100")
        .with_header(header::AUTHORIZATION, &rw);
        assert_ok(&h.send(put_small).await);
        assert_eq!(h.registry.owner_storage_bytes(&h.alice).await.unwrap(), 120);

        let lfs_big = vec![b'y'; 200];
        let big_oid = prusik_types::lowercase_hex(&Sha256::digest(&lfs_big));
        let put_big = CoreRequest::put(format!("/{repo_did}/info/lfs/objects/{big_oid}"), lfs_big)
            .with_header(header::CONTENT_LENGTH, "200")
            .with_header(header::AUTHORIZATION, &rw);
        let lfs_over = h.send(put_big).await;
        assert_status(&lfs_over, StatusCode::INSUFFICIENT_STORAGE);
        assert_hdr(
            &lfs_over,
            header::CONTENT_TYPE,
            Some(prusik_protocol::lfs::BATCH_MEDIA_TYPE),
        );

        let big_blob = pseudo_random_bytes(42, 300);
        let blob_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, &big_blob);
        let (pack, _) =
            write_pack_from_objects(ObjectFormat::Sha1, &[(ObjectKind::Blob, &big_blob)]);

        assert_status(
            &h.push_main(&repo_did, blob_oid, &pack).await,
            StatusCode::INSUFFICIENT_STORAGE,
        );
    });
}

#[test]
fn create_repo_rollback_on_meta_or_initial_commit_failure_does_not_tombstone_reserved_did() {
    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let reserved = "did:plc:rollbackrepo1234567890ab";
        let reserved_did = RepoDid::new(reserved).unwrap();
        let payload = json!({ "name": "rollback-proj", "did": reserved });

        assert_ok(
            &h.alice_post(
                h.knot(),
                "org.tangled.repo.reserveKey",
                &json!({ "repo": reserved }),
            )
            .await,
        );

        let knot_url = "https://knot.example.com";
        h.register_actor_with_pds(
            reserved,
            "rollback.example.com",
            &h.knot_signer,
            knot_url,
            Some(knot_url),
        );

        fault_meta.set_fail_create_repo(true);
        assert_status(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &payload)
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
        );
        assert!(
            h.registry.get_repo(&reserved_did).await.unwrap().is_none()
                && !h.registry.is_deleted(&reserved_did).await.unwrap()
        );

        fault_meta.set_fail_create_repo(false);

        fault_meta.set_fail_commit_records(true);
        assert_status(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &payload)
                .await,
            StatusCode::SERVICE_UNAVAILABLE,
        );
        assert!(h.meta.get_repo(&reserved_did).await.unwrap().is_none());
        assert!(
            h.registry.get_repo(&reserved_did).await.unwrap().is_none()
                && !h.registry.is_deleted(&reserved_did).await.unwrap()
        );

        fault_meta.set_fail_commit_records(false);

        let ok = ok_json(
            &h.alice_post(h.knot(), "org.tangled.repo.createRepo", &payload)
                .await,
        );

        assert_eq!(ok["did"], reserved);
        assert!(h.registry.get_repo(&reserved_did).await.unwrap().is_some());
    });
}
