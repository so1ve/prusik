use std::sync::atomic::Ordering;

use futures::executor::block_on;
use http::{Method, StatusCode, header};
use prusik_atproto::repo::{decode_car, decode_frame};
use prusik_ports::FirehoseReplay;
use prusik_types::{BlobCid, ObjectFormat};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::json;

use super::harness::*;
use crate::CoreBody;
use crate::store::firehose::{
    FirehoseReplayOutcome, parse_firehose_cursor, subscribe_replay_frames,
};

#[derive(Deserialize)]
struct FrameSeq {
    seq: i64,
}

#[test]
fn private_repo_never_leaks_to_firehose_listings_or_unauthenticated_reads() {
    block_on(async {
        let h = Harness::new();
        let priv_did = h.create_repo("secret-proj", true).await;
        assert_eq!(h.firehose.count(), 0);

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        assert_ok(&h.push_main(&priv_did, c2, &pack).await);
        assert_eq!(h.firehose.count(), 0);

        let list = ok_json(&h.get("/xrpc/com.atproto.sync.listRepos", None).await);
        assert!(list["repos"].as_array().unwrap().is_empty());

        let unauth_tree = h
            .get(
                "/xrpc/org.tangled.git.getTree",
                Some(&format!("repo={priv_did}")),
            )
            .await;
        assert_err(&unauth_tree, StatusCode::NOT_FOUND, "RepoNotFound");

        let unauth_sync = h
            .get(
                "/xrpc/com.atproto.sync.getRepoStatus",
                Some(&format!("did={priv_did}")),
            )
            .await;
        assert_err(&unauth_sync, StatusCode::BAD_REQUEST, "RepoNotFound");

        let auth_tree = h
            .alice_get(
                &priv_did,
                "org.tangled.git.getTree",
                Some(&format!("repo={priv_did}")),
            )
            .await;

        assert_ok(&auth_tree);
        assert_hdr(&auth_tree, header::CACHE_CONTROL, Some("no-store"));
    });
}

#[test]
fn firehose_replay_helper_handles_live_normal_outdated_and_future_cursors() {
    block_on(async {
        let h = Harness::new();
        let _ = h.create_repo("fh-repo", false).await;
        let latest = h.firehose.latest_seq().await.unwrap();
        assert!(latest >= 4);

        assert_eq!(parse_firehose_cursor(None).unwrap(), None);
        assert_eq!(parse_firehose_cursor(Some("3")).unwrap(), Some(3));
        assert!(
            parse_firehose_cursor(Some("-1")).is_err()
                && parse_firehose_cursor(Some("abc")).is_err()
        );

        assert_eq!(
            subscribe_replay_frames(h.firehose.as_ref(), None, 100)
                .await
                .unwrap(),
            FirehoseReplayOutcome::LiveOnly
        );

        let FirehoseReplayOutcome::Replay {
            info_frame: None,
            frames,
        } = subscribe_replay_frames(h.firehose.as_ref(), Some(1), 100)
            .await
            .unwrap()
        else {
            panic!("expected normal Replay");
        };

        assert_eq!(frames.len() as i64, latest - 1);

        for frame in &frames {
            let mut de = serde_ipld_dagcbor::de::Deserializer::from_slice(&frame.bytes);
            let _hdr = IgnoredAny::deserialize(&mut de).unwrap();
            let body = FrameSeq::deserialize(&mut de).unwrap();
            de.end().unwrap();
            assert_eq!(body.seq, frame.seq);
        }

        let FirehoseReplayOutcome::FutureCursor(bytes) =
            subscribe_replay_frames(h.firehose.as_ref(), Some(latest + 10), 100)
                .await
                .unwrap()
        else {
            panic!("expected FutureCursor");
        };

        assert_eq!(decode_frame(&bytes).unwrap().op, -1);

        *h.firehose.oldest_override.lock().unwrap() = Some(10);
        h.firehose.seq.store(20, Ordering::SeqCst);

        let FirehoseReplayOutcome::Replay {
            info_frame: Some(info),
            ..
        } = subscribe_replay_frames(h.firehose.as_ref(), Some(2), 100)
            .await
            .unwrap()
        else {
            panic!("expected Replay with OutdatedCursor");
        };

        assert_eq!(
            decode_frame(&info).unwrap().event_type.as_deref(),
            Some("#info")
        );
    });
}

#[test]
fn pds_reads_writes_invalid_swap_blobs_and_private_write_isolation() {
    block_on(async {
        let h = Harness::new();

        let kdesc = ok_json(
            &h.get(
                "/xrpc/com.atproto.repo.describeRepo",
                Some("repo=knot.example.com"),
            )
            .await,
        );
        assert_eq!(kdesc["did"], "did:web:knot.example.com");
        assert_eq!(kdesc["handle"], "knot.example.com");
        assert_eq!(
            ok_json(
                &h.get(
                    "/xrpc/com.atproto.sync.getRepoStatus",
                    Some("did=did:web:knot.example.com")
                )
                .await
            )["active"],
            true
        );

        let repo_did = h.create_repo("pds-demo", false).await;
        let cj = ok_json(&h.create_ticket(h.bob(), &repo_did, "Initial").await);
        let ticket_cid = cj["cid"].as_str().unwrap().to_owned();
        let rkey = cj["uri"]
            .as_str()
            .unwrap()
            .rsplit('/')
            .next()
            .unwrap()
            .to_owned();

        let rec_q = format!("repo={repo_did}&collection=org.tangled.track.ticket&rkey={rkey}");
        assert_eq!(
            ok_json(
                &h.get("/xrpc/com.atproto.repo.getRecord", Some(&rec_q))
                    .await
            )["cid"],
            ticket_cid
        );

        let miss_q = format!("repo={repo_did}&collection=org.tangled.track.ticket&rkey=9999");
        assert_err(
            &h.get("/xrpc/com.atproto.repo.getRecord", Some(&miss_q))
                .await,
            StatusCode::BAD_REQUEST,
            "RecordNotFound",
        );

        let head_cid = ok_json(
            &h.get(
                "/xrpc/com.atproto.sync.getLatestCommit",
                Some(&format!("did={repo_did}")),
            )
            .await,
        )["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        let proof_q = format!("did={repo_did}&collection=org.tangled.track.ticket&rkey={rkey}");
        assert!(
            !decode_car(body_bytes(
                &h.get("/xrpc/com.atproto.sync.getRecord", Some(&proof_q))
                    .await
            ))
            .unwrap()
            .blocks
            .is_empty()
        );

        let blk_q = format!("did={repo_did}&cids={head_cid},{ticket_cid}");
        assert_eq!(
            decode_car(body_bytes(
                &h.get("/xrpc/com.atproto.sync.getBlocks", Some(&blk_q))
                    .await
            ))
            .unwrap()
            .blocks
            .len(),
            2
        );

        // Wrong swapRecord -> 409 InvalidSwap; right CID -> 200; Bob delete ->
        // 403; Alice delete -> 200.
        let put_body = |swap: &str| json!({ "repo": repo_did, "collection": "org.tangled.track.ticket", "rkey": rkey, "swapRecord": swap, "record": { "$type": "org.tangled.track.ticket", "title": "Updated" } });
        let bad_put = h
            .bob_post(
                &repo_did,
                "com.atproto.repo.putRecord",
                &put_body(&head_cid),
            )
            .await;
        assert_err(&bad_put, StatusCode::CONFLICT, "InvalidSwap");
        assert_eq!(json_body(&bad_put)["cid"], ticket_cid);

        let updated_cid = ok_json(
            &h.bob_post(
                &repo_did,
                "com.atproto.repo.putRecord",
                &put_body(&ticket_cid),
            )
            .await,
        )["cid"]
            .as_str()
            .unwrap()
            .to_owned();

        let del_body = json!({ "repo": repo_did, "collection": "org.tangled.track.ticket", "rkey": rkey, "swapRecord": updated_cid });
        assert_status(
            &h.bob_post(&repo_did, "com.atproto.repo.deleteRecord", &del_body)
                .await,
            StatusCode::FORBIDDEN,
        );
        assert_ok(
            &h.alice_post(&repo_did, "com.atproto.repo.deleteRecord", &del_body)
                .await,
        );

        // uploadBlob + listBlobs + getBlob + BlobNotFound.
        let up_auth = h.bearer(h.bob(), &repo_did, "com.atproto.repo.uploadBlob");
        let up_hdrs = [
            (header::AUTHORIZATION, up_auth.as_str()),
            (header::CONTENT_TYPE, "text/plain"),
        ];

        let up_blob = ok_json(
            &h.req(
                Method::POST,
                "/xrpc/com.atproto.repo.uploadBlob",
                None,
                &up_hdrs,
                &b"plain blob bytes"[..],
            )
            .await,
        );

        let blob_cid = up_blob["blob"]["ref"]["$link"].as_str().unwrap().to_owned();
        assert_eq!(
            ok_json(
                &h.get(
                    "/xrpc/com.atproto.sync.listBlobs",
                    Some(&format!("did={repo_did}"))
                )
                .await
            )["cids"][0],
            blob_cid
        );

        let got = h
            .get(
                "/xrpc/com.atproto.sync.getBlob",
                Some(&format!("did={repo_did}&cid={blob_cid}")),
            )
            .await;
        assert_ok(&got);
        assert!(matches!(
            &got.body,
            CoreBody::ObjectRange {
                offset: None,
                length: None,
                ..
            }
        ));
        assert_hdr(&got, header::CONTENT_LENGTH, Some("16"));
        assert_hdr(&got, header::CONTENT_TYPE, Some("application/octet-stream"));
        assert_hdr(&got, header::CACHE_CONTROL, Some("no-cache"));
        assert_hdr(&got, header::ACCEPT_RANGES, Some("bytes"));
        assert_eq!(
            h.resolve_body(&got.body).await.as_ref(),
            b"plain blob bytes"
        );

        let miss_q = format!("did={repo_did}&cid={}", BlobCid::from_bytes(b"missing"));
        assert_err(
            &h.get("/xrpc/com.atproto.sync.getBlob", Some(&miss_q)).await,
            StatusCode::NOT_FOUND,
            "BlobNotFound",
        );

        // Private repo write isolation: outsider Bob rejected on createRecord &
        // uploadBlob with RepoNotFound.
        let priv_did = h.create_repo("priv-social", true).await;
        assert_err(
            &h.create_ticket(h.bob(), &priv_did, "Sneaky").await,
            StatusCode::BAD_REQUEST,
            "RepoNotFound",
        );

        let bob_auth = h.bearer(h.bob(), &priv_did, "com.atproto.repo.uploadBlob");
        let bob_hdrs = [
            (header::AUTHORIZATION, bob_auth.as_str()),
            (header::CONTENT_TYPE, "text/plain"),
        ];
        let bob_blob = h
            .req(
                Method::POST,
                "/xrpc/com.atproto.repo.uploadBlob",
                None,
                &bob_hdrs,
                &b"nope"[..],
            )
            .await;

        assert_err(&bob_blob, StatusCode::BAD_REQUEST, "RepoNotFound");
    });
}
