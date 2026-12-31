use std::sync::atomic::Ordering;

use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atproto::repo::{decode_car, decode_frame};
use prusik_ports::FirehoseReplay;
use prusik_types::{BlobCid, ObjectFormat, Oid};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use super::harness::*;
use crate::store::firehose::{
    FirehoseReplayOutcome, parse_firehose_cursor, subscribe_replay_frames,
};
use crate::{CoreBody, CoreRequest};

#[derive(Deserialize)]
struct FrameSeq {
    seq: i64,
}

#[test]
fn private_repo_never_leaks_to_firehose_listings_or_unauthenticated_reads() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("secret-proj", true, "priv-1").await;

        assert_eq!(
            h.firehose.count(),
            0,
            "private repo creation MUST NOT emit to public FirehoseHub"
        );

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let push = h
            .push_pack(
                &priv_did,
                Oid::null(ObjectFormat::Sha1),
                c2,
                "refs/heads/main",
                &pack,
                "priv-push-1",
            )
            .await;
        assert_eq!(push.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            0,
            "private repo push MUST NOT emit to public FirehoseHub"
        );

        let list = h
            .service
            .handle_http(CoreRequest::get("/xrpc/com.atproto.sync.listRepos"))
            .await;
        assert!(json_body(&list)["repos"].as_array().unwrap().is_empty());

        // Unauthenticated getTree -> 404 RepoNotFound; sync.getRepoStatus ->
        // 400 RepoNotFound
        let unauth_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did}")),
            )
            .await;
        assert_eq!(unauth_tree.status, StatusCode::NOT_FOUND);
        assert_eq!(json_body(&unauth_tree)["error"], "RepoNotFound");

        let unauth_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query(format!("did={priv_did}")),
            )
            .await;
        assert_eq!(unauth_sync.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&unauth_sync)["error"], "RepoNotFound");

        // Authenticated owner can read private repo with Cache-Control:
        // no-store
        let auth_tree = h
            .get_xrpc_authed(
                "org.tangled.git.getTree",
                Some(&format!("repo={priv_did}")),
                &h.alice_signer,
                &h.alice,
                &priv_did,
                "priv-read-1",
            )
            .await;
        assert_eq!(auth_tree.status, StatusCode::OK);
        assert_eq!(
            auth_tree.header_str(&header::CACHE_CONTROL),
            Some("no-store")
        );
    });
}

#[test]
fn firehose_replay_helper_handles_live_normal_outdated_and_future_cursors() {
    block_on(async {
        let h = Harness::new();
        let _ = h.create_repo("fh-repo", false, "fh-1").await;
        let latest = h.firehose.latest_seq().await.unwrap();
        assert!(latest >= 4);

        assert_eq!(parse_firehose_cursor(None).unwrap(), None);
        assert_eq!(parse_firehose_cursor(Some("3")).unwrap(), Some(3));
        assert!(parse_firehose_cursor(Some("-1")).is_err());
        assert!(parse_firehose_cursor(Some("abc")).is_err());

        assert_eq!(
            subscribe_replay_frames(h.firehose.as_ref(), None, 100)
                .await
                .unwrap(),
            FirehoseReplayOutcome::LiveOnly
        );

        let replay = subscribe_replay_frames(h.firehose.as_ref(), Some(1), 100)
            .await
            .unwrap();
        match replay {
            FirehoseReplayOutcome::Replay { info_frame, frames } => {
                assert!(info_frame.is_none());
                assert_eq!(frames.len() as i64, latest - 1);
                for frame in &frames {
                    let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(&frame.bytes);
                    let _header = IgnoredAny::deserialize(&mut de).unwrap();
                    let body = FrameSeq::deserialize(&mut de).unwrap();
                    de.end().unwrap();
                    assert_eq!(
                        body.seq, frame.seq,
                        "replayed frame CBOR body must carry stamped seq == frame.seq"
                    );
                }
            }
            other => panic!("expected normal Replay, got {other:?}"),
        }

        let future = subscribe_replay_frames(h.firehose.as_ref(), Some(latest + 10), 100)
            .await
            .unwrap();
        match future {
            FirehoseReplayOutcome::FutureCursor(bytes) => {
                let decoded = decode_frame(&bytes).unwrap();
                assert_eq!(decoded.op, -1);
            }
            other => panic!("expected FutureCursor, got {other:?}"),
        }

        *h.firehose.oldest_override.lock().unwrap() = Some(10);
        h.firehose.seq.store(20, Ordering::SeqCst);
        let outdated = subscribe_replay_frames(h.firehose.as_ref(), Some(2), 100)
            .await
            .unwrap();
        match outdated {
            FirehoseReplayOutcome::Replay { info_frame, .. } => {
                let decoded = decode_frame(&info_frame.expect("OutdatedCursor info")).unwrap();
                assert_eq!(decoded.event_type.as_deref(), Some("#info"));
            }
            other => panic!("expected Replay with OutdatedCursor, got {other:?}"),
        }
    });
}

#[test]
fn pds_reads_writes_invalid_swap_blobs_and_private_write_isolation() {
    block_on(async {
        let h = Harness::new();

        // describeRepo & getRepoStatus accept knot DID and knot hostname
        let knot_desc = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.describeRepo")
                    .with_query("repo=knot.example.com"),
            )
            .await;
        assert_eq!(knot_desc.status, StatusCode::OK);
        let knot_desc_json = json_body(&knot_desc);
        assert_eq!(knot_desc_json["did"], "did:web:knot.example.com");
        assert_eq!(knot_desc_json["handle"], "knot.example.com");

        let knot_status = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query("did=did:web:knot.example.com"),
            )
            .await;
        assert_eq!(knot_status.status, StatusCode::OK);
        assert_eq!(json_body(&knot_status)["active"], true);

        let repo_did = h.create_repo("pds-demo", false, "pds-create").await;

        let created = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Initial title",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "pds-t-1",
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

        // getRecord, missing RecordNotFound, sync.getLatestCommit,
        // sync.getRecord, sync.getBlocks
        let get_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket&rkey={ticket_rkey}"
                )),
            )
            .await;
        assert_eq!(get_rec.status, StatusCode::OK);
        assert_eq!(json_body(&get_rec)["cid"], ticket_cid);

        let missing_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket&rkey=9999"
                )),
            )
            .await;
        assert_eq!(missing_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&missing_rec)["error"], "RecordNotFound");

        let latest = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getLatestCommit")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(latest.status, StatusCode::OK);
        let head_cid = json_body(&latest)["cid"].as_str().unwrap().to_owned();

        let proof_car = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRecord").with_query(format!(
                    "did={repo_did}&collection=org.tangled.track.ticket&rkey={ticket_rkey}"
                )),
            )
            .await;
        assert_eq!(proof_car.status, StatusCode::OK);
        assert!(
            !decode_car(body_bytes(&proof_car))
                .unwrap()
                .blocks
                .is_empty()
        );

        let blocks_car = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlocks")
                    .with_query(format!("did={repo_did}&cids={head_cid},{ticket_cid}")),
            )
            .await;
        assert_eq!(blocks_car.status, StatusCode::OK);
        assert_eq!(decode_car(body_bytes(&blocks_car)).unwrap().blocks.len(), 2);

        // putRecord with wrong swapRecord -> 409 InvalidSwap; with right CID ->
        // 200 OK
        let bad_put = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "rkey": ticket_rkey,
                    "swapRecord": head_cid,
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Updated title",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "pds-put-bad",
            )
            .await;
        assert_eq!(bad_put.status, StatusCode::CONFLICT);
        let bad_put_json = json_body(&bad_put);
        assert_eq!(bad_put_json["error"], "InvalidSwap");
        assert_eq!(bad_put_json["cid"], ticket_cid);

        let ok_put = h
            .post_xrpc_authed(
                "com.atproto.repo.putRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "rkey": ticket_rkey,
                    "swapRecord": ticket_cid,
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Updated title",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "pds-put-ok",
            )
            .await;
        assert_eq!(ok_put.status, StatusCode::OK);
        let updated_cid = json_body(&ok_put)["cid"].as_str().unwrap().to_owned();

        // deleteRecord: non-moderator Bob -> 403 Forbidden; owner Alice -> 200
        let bob_del = h
            .post_xrpc_authed(
                "com.atproto.repo.deleteRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "rkey": ticket_rkey,
                    "swapRecord": updated_cid,
                }),
                &h.bob_signer,
                &h.bob,
                &repo_did,
                "pds-del-bob",
            )
            .await;
        assert_eq!(bob_del.status, StatusCode::FORBIDDEN);

        let del_rec = h
            .post_xrpc_authed(
                "com.atproto.repo.deleteRecord",
                &json!({
                    "repo": repo_did,
                    "collection": "org.tangled.track.ticket",
                    "rkey": ticket_rkey,
                    "swapRecord": updated_cid,
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did,
                "pds-del-ok",
            )
            .await;
        assert_eq!(del_rec.status, StatusCode::OK);

        // uploadBlob + listBlobs + getBlob + 404 BlobNotFound
        let blob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.uploadBlob",
            "pds-blob-1",
        );
        let up_blob = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.uploadBlob",
                    b"plain blob bytes".to_vec(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {blob_tok}"))
                .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(up_blob.status, StatusCode::OK);
        let blob_cid = json_body(&up_blob)["blob"]["ref"]["$link"]
            .as_str()
            .unwrap()
            .to_owned();

        let list_blobs = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.listBlobs")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(list_blobs.status, StatusCode::OK);
        assert_eq!(json_body(&list_blobs)["cids"][0], blob_cid);

        let got_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={blob_cid}")),
            )
            .await;
        assert_eq!(got_blob.status, StatusCode::OK);
        assert!(matches!(
            &got_blob.body,
            CoreBody::ObjectRange {
                offset: None,
                length: None,
                ..
            }
        ));
        assert_eq!(got_blob.header_str(&header::CONTENT_LENGTH), Some("16"));
        assert_eq!(
            got_blob.header_str(&header::CONTENT_TYPE),
            Some("application/octet-stream")
        );
        assert_eq!(
            got_blob.header_str(&header::CACHE_CONTROL),
            Some("no-cache")
        );
        assert_eq!(got_blob.header_str(&header::ACCEPT_RANGES), Some("bytes"));
        assert!(got_blob.header_str(&header::ETAG).is_some());
        assert_eq!(
            h.resolve_body(&got_blob.body).await.as_ref(),
            b"plain blob bytes"
        );

        let missing_cid = BlobCid::from_bytes(b"definitely-missing");
        let missing_blob = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getBlob")
                    .with_query(format!("did={repo_did}&cid={missing_cid}")),
            )
            .await;
        assert_eq!(missing_blob.status, StatusCode::NOT_FOUND);
        assert_eq!(json_body(&missing_blob)["error"], "BlobNotFound");

        // Private repo security: outsider Bob MUST NOT createRecord or
        // uploadBlob into Alice's private repo!
        let priv_did = h.create_repo("priv-social", true, "priv-soc-create").await;
        let bob_priv_rec = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": priv_did,
                    "collection": "org.tangled.track.ticket",
                    "record": {
                        "$type": "org.tangled.track.ticket",
                        "title": "Sneaky outsider ticket",
                    }
                }),
                &h.bob_signer,
                &h.bob,
                &priv_did,
                "bob-priv-rec",
            )
            .await;
        assert_eq!(bob_priv_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&bob_priv_rec)["error"], "RepoNotFound");

        let bob_priv_blob_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "com.atproto.repo.uploadBlob",
            "bob-priv-blob",
        );
        let bob_priv_blob = h
            .service
            .handle_http(
                CoreRequest::post("/xrpc/com.atproto.repo.uploadBlob", b"nope".to_vec())
                    .with_header(
                        header::AUTHORIZATION,
                        &format!("Bearer {bob_priv_blob_tok}"),
                    )
                    .with_header(header::CONTENT_TYPE, "text/plain"),
            )
            .await;
        assert_eq!(bob_priv_blob.status, StatusCode::BAD_REQUEST);
        assert_eq!(json_body(&bob_priv_blob)["error"], "RepoNotFound");
    });
}
