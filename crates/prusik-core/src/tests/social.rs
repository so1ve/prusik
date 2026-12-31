use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::K256Signer;
use prusik_types::{AccountDid, RepoDid};
use serde_json::json;

use super::harness::*;
use crate::CoreRequest;

#[test]
fn configured_knot_admin_moderates_non_owned_repo_and_uploads_blobs() {
    block_on(async {
        let carol_signer = K256Signer::from_slice(&[33u8; 32]).unwrap();
        let carol = AccountDid::new("did:plc:caroladmin1234567890abcd").unwrap();
        let carol_cfg = carol.clone();
        let h = Harness::with_config(move |cfg| {
            cfg.admins.push(carol_cfg);
        });
        h.register_actor(carol.as_str(), "carol.example.com", &carol_signer);

        let repo_did = h.create_repo("admin-mod", false, "adm-create").await;
        let created = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Bob's ticket",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "adm-bob-ticket",
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        let created_json = json_body(&created);
        let ticket_cid = created_json["cid"].as_str().unwrap().to_owned();
        let ticket_rkey = created_json["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        // Carol (knot admin, non-owner, non-collaborator) triages & erases
        // Bob's ticket.
        let carol_put = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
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
                }),
                &carol_signer,
                &carol,
                &repo_did,
                "adm-carol-put",
            )
            .await;
        assert_eq!(
            carol_put.status,
            StatusCode::OK,
            "body: {:?}",
            carol_put.body
        );
        let closed_cid = json_body(&carol_put)["cid"].as_str().unwrap().to_owned();

        let carol_del = h
            .post_xrpc_authed(
                "com.atproto.repo.deleteRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "rkey": ticket_rkey,
                    "swapRecord": closed_cid,
                }),
                &carol_signer,
                &carol,
                &repo_did,
                "adm-carol-del",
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

        // 1. Transient is_blocked failure -> 5xx, zero writes.
        h.registry.reset_is_blocked_calls();
        h.registry.set_fail_is_blocked_from_call(Some(1));
        let resp1 = h
            .service
            .handle_http(post_ticket("fc-1", "Blocked outage"))
            .await;
        assert!(resp1.status.is_server_error(), "got {}", resp1.status);
        h.registry.set_fail_is_blocked_from_call(None);

        // 2. Transient is_member failure -> 5xx, zero writes.
        h.registry.set_fail_is_member(true);
        let resp2 = h
            .service
            .handle_http(post_ticket("fc-2", "Member outage"))
            .await;
        assert!(resp2.status.is_server_error(), "got {}", resp2.status);
        h.registry.set_fail_is_member(false);

        let list = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket"
                )),
            )
            .await;
        assert!(json_body(&list)["records"].as_array().unwrap().is_empty());

        // 3. Once registry recovers, the write succeeds cleanly.
        let ok = h
            .service
            .handle_http(post_ticket("fc-3", "Recovered ticket"))
            .await;
        assert_eq!(ok.status, StatusCode::OK);
    });
}

#[test]
fn list_record_versions_tracks_edits_tombstones_pagination_and_validation() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("version-chain", false, "vc-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let manifest_uri = format!("at://{repo_did_str}/org.tangled.repo.manifest/self");
        let encoded_manifest_uri = percent_encoding::utf8_percent_encode(
            &manifest_uri,
            percent_encoding::NON_ALPHANUMERIC,
        )
        .to_string();

        // 1. Freshly created repo has v1 of `org.tangled.repo.manifest/self`.
        let v1_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&limit=500&cursor=0")),
            )
            .await;
        assert_eq!(v1_resp.status, StatusCode::OK);
        let v1_json = json_body(&v1_resp);
        assert_eq!(v1_json["uri"], manifest_uri);
        assert_eq!(v1_json["total"], 1);
        assert!(v1_json.get("cursor").is_none());
        let v1_cid = v1_json["versions"][0]["cid"].as_str().unwrap().to_owned();
        assert_eq!(v1_json["versions"][0]["editor"], h.alice.as_str());
        assert_eq!(
            v1_json["versions"][0]["changeId"].as_str().unwrap().len(),
            40
        );

        // 2. Edit manifest -> returns `x-tngl-change` matching newest version.
        let manifest_v2 = json!({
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
        });
        let put_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": "org.tangled.repo.manifest",
                    "rkey": "self",
                    "swapRecord": v1_cid,
                    "record": manifest_v2,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "vc-put-manifest-1",
            )
            .await;
        assert_eq!(put_resp.status, StatusCode::OK, "body: {:?}", put_resp.body);
        let put_json = json_body(&put_resp);
        let v2_cid = put_json["cid"].as_str().unwrap().to_owned();
        let v2_change = put_json["x-tngl-change"].as_str().unwrap().to_owned();
        assert_ne!(v1_cid, v2_cid);

        // Idempotent no-op put omits `x-tngl-change` and does not append.
        let noop_resp = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": "org.tangled.repo.manifest",
                    "rkey": "self",
                    "swapRecord": v2_cid,
                    "record": manifest_v2,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "vc-put-manifest-noop",
            )
            .await;
        assert_eq!(noop_resp.status, StatusCode::OK);
        assert!(json_body(&noop_resp).get("x-tngl-change").is_none());

        // Check asc (default), desc, and pagination (limit=1).
        let asc_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}&limit=1&cursor=0")),
            )
            .await;
        assert_eq!(asc_resp.status, StatusCode::OK);
        let asc_json = json_body(&asc_resp);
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
        let desc_json = json_body(&desc_resp);
        assert_eq!(desc_json["versions"][0]["cid"], v2_cid);
        assert_eq!(desc_json["versions"][0]["changeId"], v2_change);

        // 3. Historical manifest v1 block is servable via `sync.getBlocks`.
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

        // 4. Ticket create -> erase (tombstone omits `cid` in version list).
        let t_create = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "v1",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did_str,
                "vc-t-create",
            )
            .await;
        assert_eq!(t_create.status, StatusCode::OK);
        let tc_json = json_body(&t_create);
        let t_uri = tc_json["uri"].as_str().unwrap().to_owned();
        let t_rkey = t_uri.rsplit('/').next().unwrap().to_owned();
        let t_v1 = tc_json["cid"].as_str().unwrap().to_owned();

        let t_del = h
            .post_xrpc_authed(
                "com.atproto.repo.deleteRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": "org.tangled.track.ticket",
                    "rkey": t_rkey,
                    "swapRecord": t_v1,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "vc-t-del",
            )
            .await;
        assert_eq!(t_del.status, StatusCode::OK);
        let del_change = json_body(&t_del)["x-tngl-change"]
            .as_str()
            .unwrap()
            .to_owned();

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
        let tv_json = json_body(&t_vers);
        assert_eq!(tv_json["total"], 2);
        assert_eq!(tv_json["versions"][0]["cid"], t_v1);
        assert_eq!(tv_json["versions"][0]["editor"], h.bob.as_str());
        assert!(tv_json["versions"][1].get("cid").is_none());
        assert_eq!(tv_json["versions"][1]["editor"], h.alice.as_str());
        assert_eq!(tv_json["versions"][1]["changeId"], del_change);

        // 5. Validation errors (bad collection, bad order, negative limit) &
        //    404 masking.
        for bad_query in [
            format!("uri=at://{repo_did_str}/org.tangled.git.refs/self"),
            format!("uri={encoded_manifest_uri}&order=sideways"),
            format!("uri={encoded_manifest_uri}&limit=-5"),
        ] {
            let resp = h
                .service
                .handle_http(
                    CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                        .with_query(bad_query),
                )
                .await;
            assert_eq!(resp.status, StatusCode::BAD_REQUEST);
        }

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

        // Empty version history returns 404 directly (no read-time synthesis).
        h.meta.with_repo_state_mut(&repo_did, |s| {
            s.record_versions.clear();
        });
        let empty_resp = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.repo.listRecordVersions")
                    .with_query(format!("uri={encoded_manifest_uri}")),
            )
            .await;
        assert_eq!(empty_resp.status, StatusCode::NOT_FOUND);
    });
}

#[test]
fn ticket_create_retries_on_concurrent_invalid_swap_without_masking_explicit_swap_errors() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use prusik_ports::{PortError, SocialIndexEntry, StoredRecord};
    use prusik_social::{TICKET_COLLECTION, ticket_collection};
    use prusik_types::RecordBody;

    block_on(async {
        let (h, fault_meta) = Harness::with_fault_meta(|_| {});
        let repo_did_str = h.create_repo("ticket-retry", false, "tr-cr").await;

        let remaining_races = Arc::new(AtomicUsize::new(2));
        let remaining_clone = Arc::clone(&remaining_races);
        let alice = h.alice.clone();
        fault_meta.set_commit_records_hook(move |inner, repo, tx| {
            let write = tx.writes.first()?;
            if write.collection.as_str() != TICKET_COLLECTION {
                return None;
            }
            let prev = remaining_clone
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if prev.is_err() {
                return None;
            }

            // Simulate a winning concurrent writer inserting this exact numeric
            // rkey right before our commit lands.
            let body = RecordBody::from_cbor(&format!("racer-{}", write.rkey)).unwrap();
            let cid = body.cid();
            let key = (ticket_collection(), write.rkey.clone());
            inner.with_repo_state_mut(repo, |s| {
                s.records.insert(
                    key.clone(),
                    StoredRecord {
                        collection: ticket_collection(),
                        rkey: write.rkey.clone(),
                        cid,
                        body: Bytes::from(body.into_bytes()),
                    },
                );
                s.social.insert(
                    key,
                    SocialIndexEntry {
                        collection: ticket_collection(),
                        rkey: write.rkey.clone(),
                        author: alice.clone(),
                        parent: None,
                        erased: false,
                    },
                );
            });
            Some(PortError::InvalidSwap {
                uri: format!("at://{repo}/{TICKET_COLLECTION}/{}", write.rkey),
                current_cid: cid,
                message: "concurrent ticket insert".to_owned(),
            })
        });

        fault_meta.reset_commit_records_calls();
        let created = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": TICKET_COLLECTION,
                    "record": {
                        "$type": TICKET_COLLECTION,
                        "title": "Raced ticket",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did_str,
                "tr-race-ok",
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "body: {:?}", created.body);
        assert_eq!(fault_meta.commit_records_calls(), 3);
        let created_json = json_body(&created);
        assert!(
            created_json["uri"].as_str().unwrap().ends_with("/3"),
            "expected retry to allocate rkey 3, got {}",
            created_json["uri"]
        );

        // Exhausting all 3 retries (4 consecutive collisions) returns 409
        // InvalidSwap.
        remaining_races.store(10, Ordering::SeqCst);
        fault_meta.reset_commit_records_calls();
        let exhausted = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": TICKET_COLLECTION,
                    "record": {
                        "$type": TICKET_COLLECTION,
                        "title": "Exhausted race",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did_str,
                "tr-race-exhaust",
            )
            .await;
        assert_eq!(exhausted.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&exhausted)["error"], "InvalidSwap");
        assert_eq!(fault_meta.commit_records_calls(), 4);

        // putRecord with a stale swapRecord never retries and returns 409
        // InvalidSwap.
        remaining_races.store(0, Ordering::SeqCst);
        fault_meta.reset_commit_records_calls();
        let bad_cid = RecordBody::from_cbor(&"stale-cid")
            .unwrap()
            .cid()
            .to_string();
        let bad_put = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": TICKET_COLLECTION,
                    "rkey": "3",
                    "swapRecord": bad_cid,
                    "record": {
                        "$type": TICKET_COLLECTION,
                        "title": "Stale edit",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did_str,
                "tr-put-stale",
            )
            .await;
        assert_eq!(bad_put.status, StatusCode::CONFLICT);
        assert_eq!(json_body(&bad_put)["error"], "InvalidSwap");
        assert_eq!(fault_meta.commit_records_calls(), 0);
    });
}

#[test]
fn private_social_write_and_blob_upload_check_blocklist_only_once() {
    use prusik_social::TICKET_COLLECTION;

    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("single-block-chk", true, "sbc-cr").await;
        h.add_collaborator(&priv_did, &h.bob, "sbc-collab").await;

        // 1. createRecord on private repo calls registry.is_blocked at most
        //    once (call #2 is configured to fail).
        h.registry.reset_is_blocked_calls();
        h.registry.set_fail_is_blocked_from_call(Some(2));
        let created = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did,
                    "collection": TICKET_COLLECTION,
                    "record": {
                        "$type": TICKET_COLLECTION,
                        "title": "Single blocklist check",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &priv_did,
                "sbc-ticket",
            )
            .await;
        assert_eq!(created.status, StatusCode::OK, "body: {:?}", created.body);

        // 2. uploadBlob on private repo also calls registry.is_blocked at most
        //    once.
        h.registry.reset_is_blocked_calls();
        h.registry.set_fail_is_blocked_from_call(Some(2));
        let upload_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "com.atproto.repo.uploadBlob",
            "sbc-blob",
        );
        let uploaded = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.uploadBlob",
                    b"\x89PNG\r\n\x1a\nfake-png-bytes".to_vec(),
                )
                .with_query(format!("repo={priv_did}"))
                .with_header(header::AUTHORIZATION, &format!("Bearer {upload_tok}"))
                .with_header(header::CONTENT_TYPE, "image/png"),
            )
            .await;
        assert_eq!(uploaded.status, StatusCode::OK, "body: {:?}", uploaded.body);
        h.registry.set_fail_is_blocked_from_call(None);
    });
}
