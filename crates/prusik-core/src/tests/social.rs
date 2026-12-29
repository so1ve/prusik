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
        h.service
            .http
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
        let created_json: Value = serde_json::from_slice(&created.body).unwrap();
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
        let closed_cid = serde_json::from_slice::<Value>(&carol_put.body).unwrap()["cid"]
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
