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
