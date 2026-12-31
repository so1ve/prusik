use bytes::Bytes;
use prusik_atproto::repo::{Ipld, decode_frame, identity_frame, sync_frame};
use prusik_ports::PortError;
use prusik_types::{RepoDid, Tid, UnixSeconds};

use super::rpc::{DeliverPublicFrameReq, FirehoseBoundsReq, dispatch_firehose_rpc};
use super::{
    FIREHOSE_RETENTION_SECS, FirehoseBounds, MAX_SYNC_REPLAY_BYTES, MAX_SYNC_REPLAY_FRAMES,
    ReplayPlan, RetentionLimits,
};
use crate::firehose;
use crate::migrations::FIREHOSE_MIGRATIONS;
use crate::rpc_util::RpcMethod;
use crate::session::{SqlExt, apply_migrations};
use crate::test_support::{RusqliteSession, decode_err, decode_ok};

const NOW_SECS: i64 = 1_700_000_000;
const NOW: UnixSeconds = UnixSeconds::new(NOW_SECS);

fn setup_firehose() -> RusqliteSession {
    let session = RusqliteSession::in_memory(false);
    firehose::migrate_firehose(&session, NOW).unwrap();
    session
}

fn make_identity(did: &str) -> Bytes {
    Bytes::from(identity_frame(0, did, "2026-01-01T00:00:00Z").unwrap())
}

fn make_sized_sync(did: &str, rev: &str, payload_len: usize) -> Bytes {
    Bytes::from(sync_frame(0, did, rev, vec![0x42; payload_len], "2026-01-01T00:00:00Z").unwrap())
}

fn read_total_bytes(session: &RusqliteSession) -> i64 {
    session
        .fetch_one::<i64>("SELECT total_bytes FROM firehose_meta WHERE id = 1", &[])
        .unwrap()
}

fn sum_actual_bytes(session: &RusqliteSession) -> i64 {
    session
        .fetch_one::<i64>(
            "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM firehose_frames",
            &[],
        )
        .unwrap()
}

#[test]
fn idempotent_delivery_monotonic_seq_stamping_and_rpc_broadcast() {
    let session = setup_firehose();
    let repo = RepoDid::new("did:plc:fh0000000000000000000001").unwrap();
    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();

    assert_eq!(
        firehose::bounds(&session).unwrap(),
        FirehoseBounds {
            oldest_seq: None,
            latest_seq: 0,
        }
    );

    let raw1 = make_identity(repo.as_str());
    let req1 = DeliverPublicFrameReq {
        repo_did: repo.clone(),
        rev: rev1,
        frame: raw1,
    };
    let req1_json = serde_json::to_string(&req1).unwrap();
    assert!(req1_json.contains("\"frame_b64\""));
    let out1 = dispatch_firehose_rpc(&session, DeliverPublicFrameReq::METHOD, &req1_json, NOW);
    assert_eq!(decode_ok::<i64>(&out1.envelope_json), 1);
    let b1 = out1.broadcast.expect("new frame should emit broadcast");
    assert_eq!(b1.seq, 1);
    assert!(b1.is_new);

    // Verify CBOR body was stamped with seq = 1.
    let decoded = decode_frame(&b1.frame_bytes).unwrap();
    let Ipld::Map(body) = decoded.body else {
        panic!("expected CBOR map");
    };
    assert_eq!(body.get("seq"), Some(&Ipld::Integer(1)));
    let bytes_after_1 = read_total_bytes(&session);
    assert_eq!(bytes_after_1, b1.frame_bytes.len() as i64);

    // Idempotent duplicate returns seq 1, broadcast = None, and leaves
    // total_bytes untouched.
    let dup = dispatch_firehose_rpc(
        &session,
        DeliverPublicFrameReq::METHOD,
        &req1_json,
        UnixSeconds::new(NOW_SECS + 5),
    );
    assert_eq!(decode_ok::<i64>(&dup.envelope_json), 1);
    assert!(dup.broadcast.is_none());
    assert_eq!(read_total_bytes(&session), bytes_after_1);

    // Second distinct rev gets seq = 2.
    let d2 = firehose::deliver_public_frame(
        &session,
        &repo,
        &rev2,
        &make_identity(repo.as_str()),
        UnixSeconds::new(NOW_SECS + 10),
    )
    .unwrap();
    assert_eq!(d2.seq, 2);
    assert!(d2.is_new);
    assert_eq!(read_total_bytes(&session), sum_actual_bytes(&session));

    let b: FirehoseBounds = decode_ok(
        &dispatch_firehose_rpc(
            &session,
            FirehoseBoundsReq::METHOD,
            &serde_json::to_string(&FirehoseBoundsReq {}).unwrap(),
            NOW,
        )
        .envelope_json,
    );
    assert_eq!(
        b,
        FirehoseBounds {
            oldest_seq: Some(1),
            latest_seq: 2,
        }
    );

    let replayed = firehose::replay_frames(&session, 1, 10).unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].seq, 2);
    assert_eq!(replayed[0].bytes, d2.frame_bytes);

    // Dead RPC ops return Unsupported.
    assert!(matches!(
        decode_err(
            &dispatch_firehose_rpc(
                &session,
                "replayFrames",
                r#"{"after_seq":1,"limit":10}"#,
                NOW
            )
            .envelope_json
        ),
        PortError::Unsupported(_)
    ));
    assert!(matches!(
        decode_err(
            &dispatch_firehose_rpc(&session, "planSyncReplayWindow", "{}", NOW).envelope_json
        ),
        PortError::Unsupported(_)
    ));

    // Malformed CBOR frame fails cleanly with InvalidInput.
    let bad = dispatch_firehose_rpc(
        &session,
        DeliverPublicFrameReq::METHOD,
        &serde_json::to_string(&DeliverPublicFrameReq {
            repo_did: repo,
            rev: Tid::from_parts(1_700_000_000_000_003, 1).unwrap(),
            frame: Bytes::from_static(b"\xff\xfe"),
        })
        .unwrap(),
        NOW,
    );
    assert!(matches!(
        decode_err(&bad.envelope_json),
        PortError::InvalidInput(_)
    ));
}

#[test]
fn age_and_byte_budget_eviction_maintain_exact_total_bytes_and_never_drop_keep_seq() {
    let session = setup_firehose();
    let repo = RepoDid::new("did:plc:fhevict00000000000000001").unwrap();

    // 1. 72h age eviction: deliver frame 1 at t=0, frame 2 at t=72h+1 -> frame
    //    1 pruned.
    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
    let f1 = firehose::deliver_public_frame(
        &session,
        &repo,
        &rev1,
        &make_identity(repo.as_str()),
        UnixSeconds::new(1_000),
    )
    .unwrap();
    assert_eq!(f1.seq, 1);
    let f2 = firehose::deliver_public_frame(
        &session,
        &repo,
        &rev2,
        &make_identity(repo.as_str()),
        UnixSeconds::new(1_000 + FIREHOSE_RETENTION_SECS + 1),
    )
    .unwrap();
    assert_eq!(f2.seq, 2);
    assert_eq!(firehose::oldest_seq(&session).unwrap(), Some(2));
    assert_eq!(firehose::latest_seq(&session).unwrap(), 2);
    assert_eq!(read_total_bytes(&session), f2.frame_bytes.len() as i64);
    assert_eq!(read_total_bytes(&session), sum_actual_bytes(&session));

    // 2. Byte-budget eviction: cap to 1500 bytes, insert 5 frames of ~500 bytes
    //    each.
    let t_base = 1_000 + FIREHOSE_RETENTION_SECS + 10;
    let tight_limits = RetentionLimits {
        max_age_secs: FIREHOSE_RETENTION_SECS,
        max_retained_bytes: 1_500,
    };
    for i in 3u64..=7 {
        let rev = Tid::from_parts(1_700_000_000_000_000 + i, 1).unwrap();
        let frame = make_sized_sync(repo.as_str(), rev.as_str(), 450);
        firehose::deliver_public_frame_with_limits(
            &session,
            &repo,
            &rev,
            &frame,
            UnixSeconds::new(t_base + i as i64),
            tight_limits,
        )
        .unwrap();
        assert!(read_total_bytes(&session) <= 1_500);
        assert_eq!(read_total_bytes(&session), sum_actual_bytes(&session));
    }
    let bounds = firehose::bounds(&session).unwrap();
    assert_eq!(bounds.latest_seq, 7);
    assert!(bounds.oldest_seq.unwrap() >= 5);

    // 3. Single oversized keep_seq frame is NEVER deleted even if larger than
    //    max_retained_bytes.
    let rev8 = Tid::from_parts(1_700_000_000_000_008, 1).unwrap();
    let huge = make_sized_sync(repo.as_str(), rev8.as_str(), 2_000);
    let d8 = firehose::deliver_public_frame_with_limits(
        &session,
        &repo,
        &rev8,
        &huge,
        UnixSeconds::new(t_base + 20),
        tight_limits,
    )
    .unwrap();
    assert_eq!(d8.seq, 8);
    assert_eq!(firehose::oldest_seq(&session).unwrap(), Some(8));
    assert_eq!(read_total_bytes(&session), d8.frame_bytes.len() as i64);
    assert_eq!(read_total_bytes(&session), sum_actual_bytes(&session));
}

#[test]
fn v1_to_v2_migration_backfills_total_bytes() {
    let session = RusqliteSession::in_memory(false);
    apply_migrations(&session, &[FIREHOSE_MIGRATIONS[0]], NOW).unwrap();
    session.with_conn(|conn| {
        conn.execute(
            "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["did:plc:mig1", "3lubrptx57d10", &b"hello"[..], 1i64],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params!["did:plc:mig1", "3lubrptx57d20", &b"world!!"[..], NOW_SECS],
        )
        .unwrap();
        conn.execute("INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 2)", [])
            .unwrap();
    });

    firehose::migrate_firehose(&session, NOW).unwrap();
    assert_eq!(read_total_bytes(&session), 12);
}

#[test]
fn plan_sync_replay_window_covers_live_future_exact_outdated_and_truncation() {
    let session = setup_firehose();
    let repo = RepoDid::new("did:plc:fhplan000000000000000001").unwrap();

    // Deliver 5 frames (seqs 1..=5) then prune seq 1..=2 so retained window is
    // [3, 5].
    for i in 1u64..=5 {
        let rev = Tid::from_parts(1_700_000_000_000_000 + i, 1).unwrap();
        let frame = make_sized_sync(repo.as_str(), rev.as_str(), 100);
        firehose::deliver_public_frame(
            &session,
            &repo,
            &rev,
            &frame,
            UnixSeconds::new(NOW_SECS + i as i64),
        )
        .unwrap();
    }
    session.with_conn(|conn| {
        conn.execute("DELETE FROM firehose_frames WHERE seq <= 2", [])
            .unwrap();
    });

    // 1. Live (cursor = None)
    let live = firehose::plan_sync_replay_window(
        &session,
        None,
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .unwrap();
    assert_eq!(live, ReplayPlan::Live { latest_seq: 5 });

    // 2. FutureCursor (cursor = 6 > latest 5)
    let future = firehose::plan_sync_replay_window(
        &session,
        Some(6),
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .unwrap();
    let ReplayPlan::FutureCursor {
        latest_seq,
        error_frame,
    } = future
    else {
        panic!("expected FutureCursor");
    };
    assert_eq!(latest_seq, 5);
    let err_decoded = decode_frame(&error_frame).unwrap();
    assert_eq!(err_decoded.op, -1);

    // 3. Exact continuity (cursor = 2 == oldest - 1 -> no OutdatedCursor!)
    let exact = firehose::plan_sync_replay_window(
        &session,
        Some(2),
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .unwrap();
    assert_eq!(
        exact,
        ReplayPlan::Replay {
            after_seq: 2,
            info_frame: None,
            truncated: false,
        }
    );

    // 4. Caught up at latest (cursor = 5 -> no OutdatedCursor)
    let caught_up = firehose::plan_sync_replay_window(
        &session,
        Some(5),
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .unwrap();
    assert_eq!(
        caught_up,
        ReplayPlan::Replay {
            after_seq: 5,
            info_frame: None,
            truncated: false,
        }
    );

    // 5. Outdated by retention (cursor = 1 < oldest - 1 = 2 -> #info
    //    OutdatedCursor)
    let outdated = firehose::plan_sync_replay_window(
        &session,
        Some(1),
        MAX_SYNC_REPLAY_FRAMES,
        MAX_SYNC_REPLAY_BYTES,
    )
    .unwrap();
    let ReplayPlan::Replay {
        after_seq,
        info_frame,
        truncated,
    } = outdated
    else {
        panic!("expected Replay");
    };
    assert_eq!(after_seq, 1);
    assert!(!truncated);
    let info_decoded = decode_frame(&info_frame.expect("expected OutdatedCursor")).unwrap();
    assert_eq!(info_decoded.event_type.as_deref(), Some("#info"));

    // 6. Truncated by max_frames = 2 -> fast-forwards to after_seq = 3 (replays
    //    4, 5)
    let by_frames =
        firehose::plan_sync_replay_window(&session, Some(2), 2, MAX_SYNC_REPLAY_BYTES).unwrap();
    let ReplayPlan::Replay {
        after_seq,
        info_frame,
        truncated,
    } = by_frames
    else {
        panic!("expected truncated Replay");
    };
    assert_eq!(after_seq, 3);
    assert!(truncated);
    assert!(info_frame.is_some());

    // 7. Truncated by max_bytes (1 byte -> still includes newest single frame
    //    seq 5 -> after_seq = 4)
    let by_bytes = firehose::plan_sync_replay_window(&session, Some(2), 100, 1).unwrap();
    let ReplayPlan::Replay {
        after_seq,
        info_frame,
        truncated,
    } = by_bytes
    else {
        panic!("expected byte-truncated Replay");
    };
    assert_eq!(after_seq, 4);
    assert!(truncated);
    assert!(info_frame.is_some());

    // 8. Negative cursor rejected with InvalidInput
    assert!(matches!(
        firehose::plan_sync_replay_window(&session, Some(-1), 10, 1024),
        Err(PortError::InvalidInput(_))
    ));
}
