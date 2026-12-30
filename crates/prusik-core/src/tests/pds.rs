use std::sync::atomic::Ordering;

use bytes::Bytes;
use futures::executor::block_on;
use http::{StatusCode, header};
use prusik_atrepo::{Ipld, decode_car, decode_frame};
use prusik_git::{write_flush, write_str};
use prusik_ports::{FirehoseHub, OutboxEntry};
use prusik_types::{BlobCid, ObjectFormat, RepoDid, Visibility};
use serde_json::{Value, json};

use super::harness::*;
use crate::{CoreBody, CoreRequest, FirehoseReplayOutcome, parse_firehose_cursor};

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

        // Push to private repo -> still ZERO firehose frames!
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let null_oid = ObjectFormat::Sha1.null_oid();
        let mut push_body = Vec::new();
        write_str(
            &mut push_body,
            &format!("{null_oid} {c2} refs/heads/main\0report-status\n"),
        )
        .unwrap();
        write_flush(&mut push_body);
        push_body.extend_from_slice(&pack);
        let tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.receivePack",
            "priv-push-1",
        );
        let push = h
            .service
            .handle_http(
                CoreRequest::post(format!("/{priv_did}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await;
        assert_eq!(push.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            0,
            "private repo push MUST NOT emit to public FirehoseHub"
        );

        // Homepage returns minimal plain-text banner & sync.listRepos omits
        // private repo
        let home = h.service.handle_http(CoreRequest::get("/")).await;
        assert_eq!(home.status, StatusCode::OK);
        assert_eq!(
            home.header_str(&header::CONTENT_TYPE),
            Some("text/plain; charset=utf-8")
        );
        let home_body = std::str::from_utf8(body_bytes(&home)).unwrap();
        assert_eq!(
            home_body,
            concat!(
                "     │\n",
                "   ╭─┼─╮   prusik v0.1.0\n",
                "   │═╪═│   Tangled 1.0 Knot\n",
                "   │═╪═│\n",
                "   ╰─┼─╯   did:web:knot.example.com\n",
                "     │     https://tangled.org/so1ve.dev/prusik\n",
            )
        );
        assert!(!home_body.contains("secret-proj"));

        let list = h
            .service
            .handle_http(CoreRequest::get("/xrpc/com.atproto.sync.listRepos"))
            .await;
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&list)).unwrap()["repos"]
                .as_array()
                .unwrap()
                .len(),
            0
        );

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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&unauth_tree)).unwrap()["error"],
            "RepoNotFound"
        );

        let unauth_sync = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getRepoStatus")
                    .with_query(format!("did={priv_did}")),
            )
            .await;
        assert_eq!(unauth_sync.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&unauth_sync)).unwrap()["error"],
            "RepoNotFound"
        );

        // Authenticated owner can read private repo with Cache-Control:
        // no-store
        let read_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &priv_did,
            "org.tangled.git.getTree",
            "priv-read-1",
        );
        let auth_tree = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/org.tangled.git.getTree")
                    .with_query(format!("repo={priv_did}"))
                    .with_header(header::AUTHORIZATION, &format!("Bearer {read_tok}")),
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

        // Live only
        assert_eq!(
            h.service.subscribe_replay_frames(None, 100).await.unwrap(),
            FirehoseReplayOutcome::LiveOnly
        );

        // Normal replay — verify every replayed frame has its CBOR body["seq"]
        // stamped!
        let replay = h
            .service
            .subscribe_replay_frames(Some(1), 100)
            .await
            .unwrap();
        match replay {
            FirehoseReplayOutcome::Replay { info_frame, frames } => {
                assert!(info_frame.is_none());
                assert_eq!(frames.len() as i64, latest - 1);
                for frame in &frames {
                    let decoded = decode_frame(&frame.bytes).unwrap();
                    let Ipld::Map(body) = decoded.body else {
                        panic!("expected CBOR map body");
                    };
                    assert_eq!(
                        body.get("seq"),
                        Some(&Ipld::Integer(i128::from(frame.seq))),
                        "replayed frame CBOR body must carry stamped seq == frame.seq"
                    );
                }
            }
            other => panic!("expected normal Replay, got {other:?}"),
        }

        // FutureCursor -> op = -1 error frame
        let future = h
            .service
            .subscribe_replay_frames(Some(latest + 10), 100)
            .await
            .unwrap();
        match future {
            FirehoseReplayOutcome::FutureCursor(bytes) => {
                let decoded = decode_frame(&bytes).unwrap();
                assert_eq!(decoded.op, -1);
            }
            other => panic!("expected FutureCursor, got {other:?}"),
        }

        // OutdatedCursor -> leading #info frame
        *h.firehose.oldest_override.lock().unwrap() = Some(10);
        h.firehose.seq.store(20, Ordering::SeqCst);
        let outdated = h
            .service
            .subscribe_replay_frames(Some(2), 100)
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
fn pds_reads_writes_invalid_swap_private_write_isolation_and_flush_outbox() {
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
        let knot_desc_json: Value = serde_json::from_slice(body_bytes(&knot_desc)).unwrap();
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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&knot_status)).unwrap()["active"],
            true
        );

        let repo_did = h.create_repo("pds-demo", false, "pds-create").await;
        let did_typed = RepoDid::new(&repo_did).unwrap();

        // Simulate transient FirehoseHub outage during a ticket create, then
        // flush_outbox!
        let before_count = h.firehose.count();
        h.firehose.fail_delivery.store(true, Ordering::SeqCst);

        let create_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.createRecord",
            "pds-t-1",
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
                            "title": "Initial title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {create_tok}")),
            )
            .await;
        assert_eq!(created.status, StatusCode::OK);
        assert_eq!(
            h.firehose.count(),
            before_count,
            "outbox delivery failed transiently"
        );
        let created_json: Value = serde_json::from_slice(body_bytes(&created)).unwrap();
        let ticket_cid = created_json["cid"].as_str().unwrap().to_owned();
        let ticket_rkey = created_json["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        // Restore hub -> flush_outbox delivers pending public entry, never
        // touches private entries
        h.firehose.fail_delivery.store(false, Ordering::SeqCst);
        {
            let mut guard = h.meta.repos.lock().unwrap();
            let state = guard.get_mut(&did_typed).unwrap();
            state.outbox.push(OutboxEntry {
                repo_did: did_typed.clone(),
                rev: h.service.next_tid(),
                visibility: Visibility::Private,
                frame: Bytes::from_static(b"private-never-deliver"),
                delivered: false,
                attempts: 0,
                next_retry_at_secs: 0,
            });
        }
        let flushed = h.service.flush_outbox(&did_typed).await.unwrap();
        assert_eq!(flushed, 1, "only public outbox entry should be flushed");
        assert_eq!(h.firehose.count(), before_count + 1);
        {
            let guard = h.meta.repos.lock().unwrap();
            let priv_entry = guard
                .get(&did_typed)
                .unwrap()
                .outbox
                .iter()
                .find(|e| e.visibility == Visibility::Private)
                .unwrap();
            assert!(
                !priv_entry.delivered,
                "flush_outbox must never mark private outbox rows delivered"
            );
        }

        // getRecord, listRecords, describeRepo, sync.getLatestCommit,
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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&get_rec)).unwrap()["cid"],
            ticket_cid
        );

        let missing_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.getRecord").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket&rkey=9999"
                )),
            )
            .await;
        assert_eq!(missing_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&missing_rec)).unwrap()["error"],
            "RecordNotFound"
        );

        let list_rec = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.repo.listRecords").with_query(format!(
                    "repo={repo_did}&collection=org.tangled.track.ticket"
                )),
            )
            .await;
        assert_eq!(list_rec.status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&list_rec)).unwrap()["records"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let latest = h
            .service
            .handle_http(
                CoreRequest::get("/xrpc/com.atproto.sync.getLatestCommit")
                    .with_query(format!("did={repo_did}")),
            )
            .await;
        assert_eq!(latest.status, StatusCode::OK);
        let head_cid = serde_json::from_slice::<Value>(body_bytes(&latest)).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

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
        let bad_put_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.putRecord",
            "pds-put-bad",
        );
        let bad_put = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.putRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": head_cid,
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Updated title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bad_put_tok}")),
            )
            .await;
        assert_eq!(bad_put.status, StatusCode::CONFLICT);
        let bad_put_json: Value = serde_json::from_slice(body_bytes(&bad_put)).unwrap();
        assert_eq!(bad_put_json["error"], "InvalidSwap");
        assert_eq!(bad_put_json["cid"], ticket_cid);

        let ok_put_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.putRecord",
            "pds-put-ok",
        );
        let ok_put = h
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
                            "title": "Updated title",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {ok_put_tok}")),
            )
            .await;
        assert_eq!(ok_put.status, StatusCode::OK);
        let updated_cid = serde_json::from_slice::<Value>(body_bytes(&ok_put)).unwrap()["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        // deleteRecord: non-moderator Bob -> 403 Forbidden; owner Alice w/
        // swapRecord -> 200 {commit}
        let bob_del_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "pds-del-bob",
        );
        let bob_del = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": updated_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_del_tok}")),
            )
            .await;
        assert_eq!(bob_del.status, StatusCode::FORBIDDEN);

        let del_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did,
            "com.atproto.repo.deleteRecord",
            "pds-del-ok",
        );
        let del_rec = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.deleteRecord",
                    serde_json::to_vec(&json!({
                        "repo": repo_did,
                        "collection": "org.tangled.track.ticket",
                        "rkey": ticket_rkey,
                        "swapRecord": updated_cid,
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {del_tok}")),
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
        let blob_cid =
            serde_json::from_slice::<Value>(body_bytes(&up_blob)).unwrap()["blob"]["ref"]["$link"]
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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&list_blobs)).unwrap()["cids"][0],
            blob_cid
        );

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
            Some("text/plain")
        );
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
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&missing_blob)).unwrap()["error"],
            "BlobNotFound"
        );

        // Private repo security: outsider Bob MUST NOT be able to createRecord
        // or uploadBlob into Alice's private repo even though default
        // contributionPolicy is Anyone!
        let priv_did = h.create_repo("priv-social", true, "priv-soc-create").await;
        let bob_priv_rec_tok = h.jwt(
            &h.bob_signer,
            &h.bob,
            &priv_did,
            "com.atproto.repo.createRecord",
            "bob-priv-rec",
        );
        let bob_priv_rec = h
            .service
            .handle_http(
                CoreRequest::post(
                    "/xrpc/com.atproto.repo.createRecord",
                    serde_json::to_vec(&json!({
                        "repo": priv_did,
                        "collection": "org.tangled.track.ticket",
                        "record": {
                            "$type": "org.tangled.track.ticket",
                            "title": "Sneaky outsider ticket",
                        }
                    }))
                    .unwrap(),
                )
                .with_header(header::AUTHORIZATION, &format!("Bearer {bob_priv_rec_tok}")),
            )
            .await;
        assert_eq!(bob_priv_rec.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&bob_priv_rec)).unwrap()["error"],
            "RepoNotFound"
        );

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
                    ),
            )
            .await;
        assert_eq!(bob_priv_blob.status, StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_slice::<Value>(body_bytes(&bob_priv_blob)).unwrap()["error"],
            "RepoNotFound"
        );
    });
}
