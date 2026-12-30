use std::sync::atomic::Ordering;

use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_types::AccountDid;
use serde_json::{Value, json};

use super::harness::*;
use crate::CoreRequest;

#[test]
fn configured_knot_admin_moderates_non_owned_repo_and_uploads_blobs() {
    block_on(async {
        let mut h = Harness::new();

        // Register Carol as an additional knot admin (neither owner nor
        // collaborator on Alice's repo).
        let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();
        let carol = AccountDid::new("did:plc:caroladmin1234567890abcd").unwrap();
        h.http
            .register_actor(carol.as_str(), "carol.example.com", &carol_signer);
        h.service.config.admins.push(carol.clone());

        // Alice creates a repo and Bob opens a ticket on it
        let repo_did = h.create_repo("admin-mod", false, "adm-create").await;
        let bob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "adm-bob-ticket",
        );
        let created = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Bob's ticket",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let created_json: Value = serde_json::from_slice(body_bytes(&created)).unwrap();
        let ticket_cid = created_json["cid"].as_str().unwrap().to_owned();
        let ticket_rkey = created_json["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        // Carol (knot admin, non-owner, non-collaborator) triages Bob's ticket
        // (assigns + closes)
        let carol_put_tok = h.jwt(
            &carol_signer,
            &carol,
            &repo_did,
            "com.atproto.repo.putRecord",
            "adm-carol-put",
        );
        let carol_put = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": ticket_cid,
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Bob's ticket",
                            "state": "closed",
                            "assignees": [h.alice.as_str()],
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_put_tok}")),
            )
            .await;
        assert_eq!(
            carol_put.status,
            StatusCode::OK,
            "knot admin must be able to moderate non-owned repo tickets: {:?}",
            carol_put.body
        );
        let closed_cid = serde_json::from_slice::<Value>(body_bytes(&carol_put)).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        // Carol erases Bob's ticket -> 200 OK
        let carol_del_tok = h.jwt(
            &carol_signer,
            &carol,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "adm-carol-del",
        );
        let carol_del = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": closed_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_del_tok}")),
            )
            .await;
        assert_eq!(carol_del.status, StatusCode::OK);

        // Carol uploads a blob to Alice's PRIVATE repo -> 200 OK
        let priv_did = h.create_repo("admin-priv", true, "adm-priv-create").await;
        let carol_blob_tok = h.jwt(
            &carol_signer,
            &carol,
            &priv_did,
            "com.atproto.repo.uploadBlob",
            "adm-carol-blob",
        );
        let carol_blob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.uploadBlob",
                    b"admin-blob-content".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {carol_blob_tok}"))
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(
            carol_blob.status,
            StatusCode::OK,
            "knot admin must be allowed to upload blobs to private repos"
        );
    });
}

#[test]
fn transient_registry_blocklist_and_member_errors_fail_closed_on_social_writes() {
    block_on(async {
        let h = Harness::new();
        let repo_did = h
            .create_repo("fail-closed-social", false, "fc-create")
            .await;

        let post_ticket = |jti: &str, title: &str| {
            let tok = h.jwt(
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "com.atproto.repo.createRecord",
                jti,
            );
            CoreRequest::post(
                "/xrpc/com.atproto.repo.createRecord",
                serde_json::to_vec(&json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": title,
                    }
                }))
                .unwrap(),
            )
            .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"))
        };

        // 1. Transient is_blocked failure on call #1 (ensure_not_blocked) ->
        //    5xx, no record created.
        h.registry.is_blocked_calls.store(0, Ordering::SeqCst);
        *h.registry.fail_is_blocked_from_call.lock().unwrap() = Some(1);
        let resp1 = h
            .service
            .handle_http(post_ticket("fc-1", "Blocked call 1"))
            .await;
        assert!(
            resp1.status.is_server_error(),
            "expected 5xx on first is_blocked failure, got {}",
            resp1.status
        );

        // 2. Transient is_blocked failure ONLY on call #2 (inside
        //    resolve_social_standing after ensure_not_blocked succeeded!) ->
        //    must fail closed with 5xx instead of letting actor write.
        h.registry.is_blocked_calls.store(0, Ordering::SeqCst);
        *h.registry.fail_is_blocked_from_call.lock().unwrap() = Some(2);
        let resp2 = h
            .service
            .handle_http(post_ticket("fc-2", "Blocked call 2"))
            .await;
        assert!(
            resp2.status.is_server_error(),
            "expected 5xx when resolve_social_standing is_blocked fails, got {}",
            resp2.status
        );
        assert_eq!(
            h.registry.is_blocked_calls.load(Ordering::SeqCst),
            2,
            "must reach resolve_social_standing's is_blocked check"
        );
        *h.registry.fail_is_blocked_from_call.lock().unwrap() = None;

        // 3. Transient is_member failure inside resolve_social_standing -> 5xx.
        h.registry.fail_is_member.store(true, Ordering::SeqCst);
        let resp3 = h
            .service
            .handle_http(post_ticket("fc-3", "Member check failed"))
            .await;
        assert!(
            resp3.status.is_server_error(),
            "expected 5xx when resolve_social_standing is_member fails, got {}",
            resp3.status
        );
        h.registry.fail_is_member.store(false, Ordering::SeqCst);

        // Verify zero tickets were written during the transient outages.
        let list = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket"
                )),
            )
            .await;
        assert_eq!(list.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&list)).unwrap()["records"]
                .as_array()
                .unwrap()
                .len(),
            0,
            "no records may be written when registry standing checks fail"
        );

        // 4. Once registry recovers, the write succeeds cleanly.
        let ok = h
            .service
            .handle_http(post_ticket("fc-4", "Recovered ticket"))
            .await;
        assert_eq!(ok.status, StatusCode::OK);
    });
}

#[test]
fn list_record_versions_tracks_edits_tombstones_pagination_legacy_fallback_and_get_blocks() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("version-chain", false, "vc-create").await;
        let repo_did = prusik_types::RepoDid::new(&repo_did_str).unwrap();
        let manifest_uri = format!("at://{repo_did_str}/org.tangled.repo.manifest/self");
        let encoded_manifest_uri = percent_encoding::utf8_percent_encode(
            &manifest_uri,
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();

        // 1. Freshly created repo already has v1 of
        //    `org.tangled.repo.manifest/self`.
        let v1_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&limit=500&cursor=0")),
            )
            .await;
        assert_eq!(v1_resp.status, StatusCode::OK);
        let v1_json: Value = serde_json::from_slice(body_bytes(&v1_resp)).unwrap();
        assert_eq!(v1_json["uri"], manifest_uri);
        assert_eq!(v1_json["total"], 1);
        assert!(v1_json.get("cursor").is_none());
        let v1_cid = v1_json["versions"][0]["cid"].as_str().unwrap().to_owned();
        assert_eq!(v1_json["versions"][0]["editor"], h.alice.as_str());
        assert_eq!(
            v1_json["versions"][0]["changeId"].as_str().unwrap().len(),
            40
        );

        // 2. Edit manifest -> returns `x-tngl-change` matching newest version's
        //    `changeId`.
        let put_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "com.atproto.repo.putRecord",
            "vc-put-manifest-1",
        );
        let put_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did_str,
                        "collection": "org.tangled.repo.manifest",
                        "rkey": "self",
                        "swapRecord": v1_cid,
                        "record": {
                            "$type": "org.tangled.repo.manifest",
                            "declaration": {
                                "$type": "org.tangled.repo.manifest#declaration",
                                "owner": h.alice.as_str(),
                                "name": "version-chain",
                            },
                            "description": "Updated description",
                            "topics": ["tangled", "knot"],
                            "contributionPolicy": "anyone",
                            "visibility": "public",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {put_tok}")),
            )
            .await;
        assert_eq!(put_resp.status, StatusCode::OK, "body: {:?}", put_resp.body);
        let put_json: Value = serde_json::from_slice(body_bytes(&put_resp)).unwrap();
        let v2_cid = put_json["cid"].as_str().unwrap().to_owned();
        let v2_change = put_json["x-tngl-change"].as_str().unwrap().to_owned();
        assert_ne!(v1_cid, v2_cid);

        // Idempotent no-op put omits `x-tngl-change` and does not append a
        // version.
        let noop_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "com.atproto.repo.putRecord",
            "vc-put-manifest-noop",
        );
        let noop_resp = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did_str,
                        "collection": "org.tangled.repo.manifest",
                        "rkey": "self",
                        "swapRecord": v2_cid,
                        "record": {
                            "$type": "org.tangled.repo.manifest",
                            "declaration": {
                                "$type": "org.tangled.repo.manifest#declaration",
                                "owner": h.alice.as_str(),
                                "name": "version-chain",
                            },
                            "description": "Updated description",
                            "topics": ["tangled", "knot"],
                            "contributionPolicy": "anyone",
                            "visibility": "public",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {noop_tok}")),
            )
            .await;
        assert_eq!(noop_resp.status, StatusCode::OK);
        let noop_json: Value = serde_json::from_slice(body_bytes(&noop_resp)).unwrap();
        assert!(noop_json.get("x-tngl-change").is_none());

        // Check asc (default), desc, and pagination (limit=1).
        let asc_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&limit=1&cursor=0")),
            )
            .await;
        assert_eq!(asc_resp.status, StatusCode::OK);
        let asc_json: Value = serde_json::from_slice(body_bytes(&asc_resp)).unwrap();
        assert_eq!(asc_json["total"], 2);
        assert_eq!(asc_json["cursor"], "1");
        assert_eq!(asc_json["versions"][0]["cid"], v1_cid);

        let desc_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&order=desc&limit=1")),
            )
            .await;
        assert_eq!(desc_resp.status, StatusCode::OK);
        let desc_json: Value = serde_json::from_slice(body_bytes(&desc_resp)).unwrap();
        assert_eq!(desc_json["versions"][0]["cid"], v2_cid);
        assert_eq!(desc_json["versions"][0]["changeId"], v2_change);

        // 3. Historical manifest v1 block is still servable via
        //    `com.atproto.sync.getBlocks`.
        let blocks_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlocks")
                    .with_query(format!("did={repo_did_str}&cids={v1_cid}&cids={v2_cid}")),
            )
            .await;
        assert_eq!(blocks_resp.status, StatusCode::OK);
        let decoded = prusik_atrepo::decode_car(body_bytes(&blocks_resp)).unwrap();
        let v1_parsed: prusik_atrepo::Cid = v1_cid.parse().unwrap();
        let v2_parsed: prusik_atrepo::Cid = v2_cid.parse().unwrap();
        assert!(decoded.blocks.iter().any(|(c, _)| c == &v1_parsed));
        assert!(decoded.blocks.iter().any(|(c, _)| c == &v2_parsed));

        // 4. Ticket create -> edit -> erase (tombstone omits `cid` in version
        //    list).
        let t_create_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did_str,
            "com.atproto.repo.createRecord",
            "vc-t-create",
        );
        let t_create = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did_str,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "v1",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {t_create_tok}")),
            )
            .await;
        assert_eq!(t_create.status, StatusCode::OK);
        let tc_json: Value = serde_json::from_slice(body_bytes(&t_create)).unwrap();
        let t_uri = tc_json["uri"].as_str().unwrap().to_owned();
        let t_rkey = t_uri.rsplit('/').next().unwrap().to_owned();
        let t_v1 = tc_json["cid"].as_str().unwrap().to_owned();

        let t_del_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "com.atproto.repo.deleteRecord",
            "vc-t-del",
        );
        let t_del = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did_str,
                        "collection": "org.tangled.track.ticket",
                        "rkey": t_rkey,
                        "swapRecord": t_v1,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {t_del_tok}")),
            )
            .await;
        assert_eq!(t_del.status, StatusCode::OK);
        let td_json: Value = serde_json::from_slice(body_bytes(&t_del)).unwrap();
        let del_change = td_json["x-tngl-change"].as_str().unwrap().to_owned();

        let encoded_t_uri =
            percent_encoding::utf8_percent_encode(&t_uri, percent_encoding::NON_ALPHANUMERIC)
                .to_string();
        let t_vers = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_t_uri}")),
            )
            .await;
        assert_eq!(t_vers.status, StatusCode::OK);
        let tv_json: Value = serde_json::from_slice(body_bytes(&t_vers)).unwrap();
        assert_eq!(tv_json["total"], 2);
        assert_eq!(tv_json["versions"][0]["cid"], t_v1);
        assert_eq!(tv_json["versions"][0]["editor"], h.bob.as_str());
        assert!(tv_json["versions"][1].get("cid").is_none());
        assert_eq!(tv_json["versions"][1]["editor"], h.alice.as_str());
        assert_eq!(tv_json["versions"][1]["changeId"], del_change);

        // 5. Validation errors & 404 masking.
        let bad_col = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri=at://{repo_did_str}/org.tangled.git.refs/self")),
            )
            .await;
        assert_eq!(bad_col.status, StatusCode::BAD_REQUEST);

        let bad_order = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&order=sideways")),
            )
            .await;
        assert_eq!(bad_order.status, StatusCode::BAD_REQUEST);

        let missing_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions").with_query(format!(
                    "uri=at://{repo_did_str}/org.tangled.track.ticket/nonexistent"
                )),
            )
            .await;
        assert_eq!(missing_rec.status, StatusCode::NOT_FOUND);

        // Private repo hides existence from anonymous callers (404).
        let priv_did_str = h.create_repo("version-priv", true, "vc-priv").await;
        let priv_anon = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions").with_query(format!(
                    "uri=at://{priv_did_str}/org.tangled.repo.manifest/self"
                )),
            )
            .await;
        assert_eq!(priv_anon.status, StatusCode::NOT_FOUND);

        // 6. Legacy pre-migration fallback: clearing `record_versions` for a
        //    live record still synthesizes 1 standing version from
        //    `at_records`.
        {
            let mut guard = h.meta.repos.lock().unwrap();
            guard.get_mut(&repo_did).unwrap().record_versions.clear();
        }
        let legacy_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&limit=500&cursor=0")),
            )
            .await;
        assert_eq!(legacy_resp.status, StatusCode::OK);
        let legacy_json: Value = serde_json::from_slice(body_bytes(&legacy_resp)).unwrap();
        assert_eq!(legacy_json["total"], 1);
        assert_eq!(legacy_json["versions"][0]["cid"], v2_cid);
        assert_eq!(legacy_json["versions"][0]["editor"], h.alice.as_str());
    });
}
