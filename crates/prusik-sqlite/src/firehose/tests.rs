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
    let s = RusqliteSession::in_memory(false);
    firehose::migrate_firehose(&s, NOW).unwrap();

    s
}

fn identity_bytes(did: &str) -> Bytes {
    Bytes::from(identity_frame(0, did, "2026-01-01T00:00:00Z").unwrap())
}

fn sync_bytes(did: &str, rev: &str, len: usize) -> Bytes {
    Bytes::from(sync_frame(0, did, rev, vec![0x42; len], "2026-01-01T00:00:00Z").unwrap())
}

fn read_total_bytes(s: &RusqliteSession) -> i64 {
    s.fetch_one::<i64>("SELECT total_bytes FROM firehose_meta WHERE id = 1", &[])
        .unwrap()
}

fn sum_actual_bytes(s: &RusqliteSession) -> i64 {
    s.fetch_one::<i64>(
        "SELECT COALESCE(SUM(LENGTH(bytes)), 0) FROM firehose_frames",
        &[],
    )
    .unwrap()
}

#[test]
fn idempotent_delivery_monotonic_seq_stamping_and_rpc_broadcast() {
    let s = setup_firehose();
    let repo = RepoDid::new("did:plc:fh0000000000000000000001").unwrap();
    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();

    assert_eq!(
        firehose::bounds(&s).unwrap(),
        FirehoseBounds {
            oldest_seq: None,
            latest_seq: 0
        }
    );

    let req1 = DeliverPublicFrameReq {
        repo_did: repo.clone(),
        rev: rev1,
        frame: identity_bytes(repo.as_str()),
    };
    let req1_json = serde_json::to_string(&req1).unwrap();
    assert!(req1_json.contains("\"frame_b64\""));

    let out1 = dispatch_firehose_rpc(&s, DeliverPublicFrameReq::METHOD, &req1_json, NOW);
    assert_eq!(decode_ok::<i64>(&out1.envelope_json), 1);

    let b1 = out1.broadcast.expect("new frame should emit broadcast");
    assert_eq!(b1.seq, 1);
    assert!(b1.is_new);

    let Ipld::Map(body) = decode_frame(&b1.frame_bytes).unwrap().body else {
        panic!("expected CBOR map");
    };
    assert_eq!(body.get("seq"), Some(&Ipld::Integer(1)));

    let bytes_after_1 = read_total_bytes(&s);
    assert_eq!(bytes_after_1, b1.frame_bytes.len() as i64);

    // Idempotent duplicate returns seq 1, broadcast = None, total_bytes
    // unchanged.
    let dup = dispatch_firehose_rpc(
        &s,
        DeliverPublicFrameReq::METHOD,
        &req1_json,
        UnixSeconds::new(NOW_SECS + 5),
    );
    assert_eq!(decode_ok::<i64>(&dup.envelope_json), 1);
    assert!(dup.broadcast.is_none());
    assert_eq!(read_total_bytes(&s), bytes_after_1);

    let d2 = firehose::deliver_public_frame(
        &s,
        &repo,
        &rev2,
        &identity_bytes(repo.as_str()),
        UnixSeconds::new(NOW_SECS + 10),
    )
    .unwrap();

    assert_eq!(d2.seq, 2);
    assert_eq!(read_total_bytes(&s), sum_actual_bytes(&s));

    let b: FirehoseBounds =
        decode_ok(&dispatch_firehose_rpc(&s, FirehoseBoundsReq::METHOD, "{}", NOW).envelope_json);
    assert_eq!(
        b,
        FirehoseBounds {
            oldest_seq: Some(1),
            latest_seq: 2
        }
    );

    let replayed = firehose::replay_frames(&s, 1, 10).unwrap();
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].bytes, d2.frame_bytes);

    for dead in ["replayFrames", "planSyncReplayWindow"] {
        assert!(matches!(
            decode_err(&dispatch_firehose_rpc(&s, dead, "{}", NOW).envelope_json),
            PortError::Unsupported(_)
        ));
    }

    let bad = dispatch_firehose_rpc(
        &s,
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
fn age_and_byte_budget_eviction_and_v1_to_v2_backfill() {
    let s = setup_firehose();
    let repo = RepoDid::new("did:plc:fhevict00000000000000001").unwrap();

    // 72h age eviction.
    let r1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let r2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
    firehose::deliver_public_frame(
        &s,
        &repo,
        &r1,
        &identity_bytes(repo.as_str()),
        UnixSeconds::new(1_000),
    )
    .unwrap();

    let f2 = firehose::deliver_public_frame(
        &s,
        &repo,
        &r2,
        &identity_bytes(repo.as_str()),
        UnixSeconds::new(1_000 + FIREHOSE_RETENTION_SECS + 1),
    )
    .unwrap();

    assert_eq!(
        firehose::bounds(&s).unwrap(),
        FirehoseBounds {
            oldest_seq: Some(2),
            latest_seq: 2
        }
    );
    assert_eq!(read_total_bytes(&s), f2.frame_bytes.len() as i64);

    // Byte-budget eviction + keep_seq protection for oversized single frame.
    let t_base = 1_000 + FIREHOSE_RETENTION_SECS + 10;
    let tight = RetentionLimits {
        max_age_secs: FIREHOSE_RETENTION_SECS,
        max_retained_bytes: 1_500,
    };

    for i in 3u64..=7 {
        let rev = Tid::from_parts(1_700_000_000_000_000 + i, 1).unwrap();
        firehose::deliver_public_frame_with_limits(
            &s,
            &repo,
            &rev,
            &sync_bytes(repo.as_str(), rev.as_str(), 450),
            UnixSeconds::new(t_base + i as i64),
            tight,
        )
        .unwrap();

        assert!(read_total_bytes(&s) <= 1_500);
        assert_eq!(read_total_bytes(&s), sum_actual_bytes(&s));
    }

    let rev8 = Tid::from_parts(1_700_000_000_000_008, 1).unwrap();
    let d8 = firehose::deliver_public_frame_with_limits(
        &s,
        &repo,
        &rev8,
        &sync_bytes(repo.as_str(), rev8.as_str(), 2_000),
        UnixSeconds::new(t_base + 20),
        tight,
    )
    .unwrap();

    assert_eq!(firehose::oldest_seq(&s).unwrap(), Some(8));
    assert_eq!(read_total_bytes(&s), d8.frame_bytes.len() as i64);

    // v1 -> v2 migration backfills total_bytes.
    let mig = RusqliteSession::in_memory(false);
    apply_migrations(&mig, &[FIREHOSE_MIGRATIONS[0]], NOW).unwrap();
    mig.with_conn(|c| {
        c.execute("INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)", rusqlite::params!["did:plc:mig1", "3lubrptx57d10", &b"hello"[..], 1i64]).unwrap();
        c.execute("INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)", rusqlite::params!["did:plc:mig1", "3lubrptx57d20", &b"world!!"[..], NOW_SECS]).unwrap();
        c.execute("INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 2)", []).unwrap();
    });

    firehose::migrate_firehose(&mig, NOW).unwrap();
    assert_eq!(read_total_bytes(&mig), 12);
}

#[test]
fn plan_sync_replay_window_covers_live_future_exact_outdated_and_truncation() {
    let s = setup_firehose();
    let repo = RepoDid::new("did:plc:fhplan000000000000000001").unwrap();

    for i in 1u64..=5 {
        let rev = Tid::from_parts(1_700_000_000_000_000 + i, 1).unwrap();
        firehose::deliver_public_frame(
            &s,
            &repo,
            &rev,
            &sync_bytes(repo.as_str(), rev.as_str(), 100),
            UnixSeconds::new(NOW_SECS + i as i64),
        )
        .unwrap();
    }

    s.with_conn(|c| {
        c.execute("DELETE FROM firehose_frames WHERE seq <= 2", [])
            .unwrap()
    });

    assert_eq!(
        firehose::plan_sync_replay_window(&s, None, MAX_SYNC_REPLAY_FRAMES, MAX_SYNC_REPLAY_BYTES)
            .unwrap(),
        ReplayPlan::Live { latest_seq: 5 }
    );

    // Future cursor (including i64::MAX boundary).
    for future_cursor in [6, i64::MAX] {
        let ReplayPlan::FutureCursor {
            latest_seq,
            error_frame,
        } = firehose::plan_sync_replay_window(
            &s,
            Some(future_cursor),
            MAX_SYNC_REPLAY_FRAMES,
            MAX_SYNC_REPLAY_BYTES,
        )
        .unwrap()
        else {
            panic!("expected FutureCursor for {future_cursor}");
        };

        assert_eq!(latest_seq, 5);
        assert_eq!(decode_frame(&error_frame).unwrap().op, -1);
    }

    // (cursor, max_frames, max_bytes) -> (after_seq, has_info, truncated)
    for (cursor, max_f, max_b, exp_after, exp_info, exp_trunc) in [
        (
            2,
            MAX_SYNC_REPLAY_FRAMES,
            MAX_SYNC_REPLAY_BYTES,
            2,
            false,
            false,
        ),
        (
            5,
            MAX_SYNC_REPLAY_FRAMES,
            MAX_SYNC_REPLAY_BYTES,
            5,
            false,
            false,
        ),
        (
            1,
            MAX_SYNC_REPLAY_FRAMES,
            MAX_SYNC_REPLAY_BYTES,
            1,
            true,
            false,
        ),
        (2, 2, MAX_SYNC_REPLAY_BYTES, 3, true, true),
        (2, 100, 1, 4, true, true),
    ] {
        let ReplayPlan::Replay {
            after_seq,
            info_frame,
            truncated,
        } = firehose::plan_sync_replay_window(&s, Some(cursor), max_f, max_b).unwrap()
        else {
            panic!("expected Replay for cursor={cursor}");
        };

        assert_eq!(
            (after_seq, info_frame.is_some(), truncated),
            (exp_after, exp_info, exp_trunc)
        );
        if let Some(frame) = info_frame {
            assert_eq!(
                decode_frame(&frame).unwrap().event_type.as_deref(),
                Some("#info")
            );
        }
    }

    assert!(matches!(
        firehose::plan_sync_replay_window(&s, Some(-1), 10, 1024),
        Err(PortError::InvalidInput(_))
    ));
}
