use std::sync::Arc;

use futures::executor::block_on;
use http::StatusCode;
use prusik_git::pack_object_key;
use prusik_ports::{
    Clock, ObjectStore, PackIndex, PackMeta, PackState, PresignedUrl, PushCommitTx, PushPack,
    PutOptions, RefUpdate, RepoMaintenanceState, RepoMetaStore,
};
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS};
use prusik_types::{ObjectFormat, RefName, RefTransition, RepoDid, Sha256Digest, UnixSeconds};
use serde_json::json;
use url::Url;

use super::harness::{
    CustomStores, FaultRepoTransport, Harness, MemObjects, MemRegistryTransport, MemRepoTransport,
    SpyObjectStore, build_two_commit_pack,
};
use crate::domain::maintenance::{
    MaintenanceTickOutcome, UNVERIFIED_LFS_INITIAL_DELAY_SECS, flush_repo_outbox,
    retry_backoff_secs, run_repo_maintenance_tick,
};

#[test]
fn retry_backoff_scales_exponentially_and_caps_at_one_hour() {
    assert_eq!(retry_backoff_secs(1), 30);
    assert_eq!(retry_backoff_secs(2), 60);
    assert_eq!(retry_backoff_secs(3), 120);
    assert_eq!(retry_backoff_secs(4), 240);
    assert_eq!(retry_backoff_secs(5), 480);
    assert_eq!(retry_backoff_secs(6), 960);
    assert_eq!(retry_backoff_secs(7), 1_920);
    assert_eq!(retry_backoff_secs(8), 3_600);
    assert_eq!(retry_backoff_secs(20), 3_600);
}

#[test]
fn maintenance_tick_flushes_outbox_with_exponential_backoff_and_recovery() {
    block_on(async {
        let h = Harness::new();
        let repo_did_str = h.create_repo("maint-outbox", false, "mo-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Fail firehose delivery on a public ticket write so the entry remains
        // pending in the transactional outbox.
        h.firehose.set_fail_deliver(true);
        let resp = h
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did_str,
                    "collection": crate::social::TICKET_COLLECTION,
                    "record": {
                        "$type": crate::social::TICKET_COLLECTION,
                        "title": "outbox retry test",
                    },
                }),
                &h.alice_signer,
                &h.alice,
                &repo_did_str,
                "mo-ticket",
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK);
        let before_count = h.firehose.count();

        // Tick #1 while firehose is still failing -> attempts=1, next retry at
        // now + 30s.
        let t0 = h.clock.now_unix_seconds();
        let tick1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(tick1.outbox_flushed, 0);
        assert_eq!(tick1.next_due_at, Some(UnixSeconds::new(t0 + 30)));

        // Calling flush_repo_outbox before +30s does not retry prematurely.
        h.clock.advance_secs(29);
        assert_eq!(flush_repo_outbox(&h.service, &repo_did).await.unwrap(), 0);

        // Tick #2 at +30s while still failing -> attempts=2, next retry at now
        // + 60s.
        h.clock.advance_secs(1);
        let t1 = h.clock.now_unix_seconds();
        let tick2 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(tick2.outbox_flushed, 0);
        assert_eq!(tick2.next_due_at, Some(UnixSeconds::new(t1 + 60)));

        // Firehose recovers at +60s -> entry flushes cleanly and repo becomes
        // idle.
        h.clock.advance_secs(60);
        h.firehose.set_fail_deliver(false);
        let tick3 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            tick3,
            MaintenanceTickOutcome {
                outbox_flushed: 1,
                compaction_ran: false,
                retired_packs_deleted: 0,
                lfs_unverified_deleted: 0,
                lfs_unreferenced_deleted: 0,
                next_due_at: None,
            }
        );
        assert_eq!(h.firehose.count(), before_count + 1);
    });
}

#[test]
fn maintenance_tick_runs_compaction_retries_with_backoff_resets_and_gcs_retired_packs() {
    block_on(async {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(prusik_testutil::ManualClock::new(
            (now_secs as u64) * 1_000_000,
        ));
        let raw_objects = Arc::new(MemObjects::new());
        let spy_objects = SpyObjectStore::new(Arc::clone(&raw_objects));
        let object_store = Arc::clone(&spy_objects) as Arc<dyn ObjectStore>;
        let meta = Arc::new(
            MemRepoTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&object_store))
                .into_store(),
        );
        let fault_meta = FaultRepoTransport::new(Arc::clone(&meta));
        let registry = Arc::new(
            MemRegistryTransport::with_clock(Arc::clone(&clock) as Arc<dyn Clock>).into_store(),
        );
        let h = Harness::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects: raw_objects,
                object_store,
                meta,
                meta_store: Arc::clone(&fault_meta) as Arc<dyn RepoMetaStore>,
                registry,
            },
            |cfg| {
                cfg.compaction_policy.retire_grace_secs = 600;
            },
        );

        let repo_did_str = h.create_repo("maint-compact", false, "mc-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // Push a pack stored as a remote R2 pack so retired-pack GC exercises
        // remote object deletion and backoff on object-store errors.
        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let ingested = prusik_git::ingest_pack(
            pack.clone(),
            "remote-l0",
            ObjectFormat::Sha1,
            h.service.config.pack_limits,
            None,
            &[c2],
        )
        .await
        .unwrap();
        let remote_l0_key = pack_object_key(&repo_did, "remote-l0");
        h.objects
            .put(&remote_l0_key, pack.clone(), PutOptions::default())
            .await
            .unwrap();
        h.meta
            .commit_push(
                &repo_did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: c2 },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "remote-l0".into(),
                            level: 0,
                            byte_size: pack.len() as u64,
                            object_count: ingested.object_count,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(h.now_secs),
                            clean: false,
                        },
                        index: PackIndex::Inline {
                            objects: ingested.objects,
                            commits: ingested.commits,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await
            .unwrap();

        // Schedule compaction due immediately and inject apply_compaction
        // failure.
        h.meta.schedule_compaction(&repo_did, 0).await.unwrap();
        fault_meta.set_fail_apply_compaction(true);

        let t0 = h.clock.now_unix_seconds();
        let fail_tick1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(!fail_tick1.compaction_ran);
        assert_eq!(fail_tick1.next_due_at, Some(UnixSeconds::new(t0 + 30)));
        let st1 = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(st1.compaction_retry_count, 1);
        assert_eq!(
            st1.compaction_next_retry_at,
            Some(UnixSeconds::new(t0 + 30))
        );

        // Advance 30s and fail again -> retry_count=2, backoff=60s.
        h.clock.advance_secs(30);
        let t1 = h.clock.now_unix_seconds();
        let fail_tick2 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(!fail_tick2.compaction_ran);
        assert_eq!(fail_tick2.next_due_at, Some(UnixSeconds::new(t1 + 60)));
        let st2 = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(st2.compaction_retry_count, 2);
        assert_eq!(
            st2.compaction_next_retry_at,
            Some(UnixSeconds::new(t1 + 60))
        );

        // Clear fault, advance 60s -> compaction succeeds, retry state resets,
        // and next_due_at points to retired pack's expiry (+600s).
        fault_meta.set_fail_apply_compaction(false);
        h.clock.advance_secs(60);
        let t2 = h.clock.now_unix_seconds();
        let ok_tick = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(ok_tick.compaction_ran);
        assert_eq!(ok_tick.retired_packs_deleted, 0);
        assert_eq!(ok_tick.next_due_at, Some(UnixSeconds::new(t2 + 600)));
        let st3 = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(st3.compaction_retry_count, 0);
        assert_eq!(st3.compaction_next_retry_at, None);

        // Advance 600s to retired-pack expiry; inject R2 delete failure ->
        // retired pack deferred with 30s exponential backoff and remote object
        // kept.
        h.clock.advance_secs(600);
        spy_objects.set_fail_deletes(true);
        let t3 = h.clock.now_unix_seconds();
        let gc_fail = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(gc_fail.retired_packs_deleted, 0);
        assert_eq!(gc_fail.next_due_at, Some(UnixSeconds::new(t3 + 30)));
        assert!(h.objects.contains(&remote_l0_key));
        let st4 = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(st4.retired_packs_retry_count, 1);
        assert_eq!(
            st4.retired_packs_next_retry_at,
            Some(UnixSeconds::new(t3 + 30))
        );

        // Clear object-store fault, advance 30s -> retired pack deleted from R2
        // and metadata, retry state resets, and repo returns to idle.
        spy_objects.set_fail_deletes(false);
        h.clock.advance_secs(30);
        let gc_ok = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(gc_ok.retired_packs_deleted, 1);
        assert_eq!(gc_ok.next_due_at, None);
        assert!(!h.objects.contains(&remote_l0_key));
        let st5 = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(st5.retired_packs_retry_count, 0);
        assert_eq!(st5.retired_packs_next_retry_at, None);
    });
}

#[test]
fn maintenance_tick_sweeps_due_unverified_and_unreferenced_lfs_and_presign_schedules_state() {
    block_on(async {
        let objects = Arc::new(MemObjects::new().with_presigner(|req| {
            Ok(Some(PresignedUrl {
                url: Url::parse(&format!("https://r2.example.test/{}", req.key)).unwrap(),
                headers: Vec::new(),
            }))
        }));
        let h = Harness::with_objects_and_config(Arc::clone(&objects), |_| {});
        let repo_did_str = h.create_repo("maint-lfs", false, "ml-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // 1. Minting a presigned LFS upload batch persists
        //    `lfs_unverified_due_at`.
        let fake_bytes = b"abandoned-presigned-upload".to_vec();
        let fake_digest = Sha256Digest::hash(&fake_bytes);
        let fake_oid = fake_digest.to_hex();
        let lfs_tok = h.jwt(
            &h.alice_signer,
            &h.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "ml-batch",
        );
        let batch_resp = h
            .service
            .handle_http(
                crate::CoreRequest::post(
                    format!("/{repo_did_str}/info/lfs/objects/batch"),
                    serde_json::to_vec(&json!({
                        "operation": "upload",
                        "transfers": ["basic"],
                        "objects": [{ "oid": fake_oid, "size": fake_bytes.len() }],
                    }))
                    .unwrap(),
                )
                .with_header(http::header::AUTHORIZATION, &format!("Bearer {lfs_tok}")),
            )
            .await;
        assert_eq!(batch_resp.status, StatusCode::OK);

        let expected_unverified_due =
            UnixSeconds::new(h.clock.now_unix_seconds() + UNVERIFIED_LFS_INITIAL_DELAY_SECS);
        let state = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(state.lfs_unverified_due_at, Some(expected_unverified_due));

        // Simulate client uploading the blob to R2 without calling `verify`,
        // plus an older verified unreferenced LFS object.
        let unverified_key = format!("lfs/{repo_did_str}/{fake_oid}");
        objects.insert_with_last_modified(
            &unverified_key,
            fake_bytes.clone(),
            Some(UnixSeconds::new(h.clock.now_unix_seconds())),
        );

        let orphan_bytes = b"verified-orphan-lfs".to_vec();
        let orphan_digest = Sha256Digest::hash(&orphan_bytes);
        let orphan_key = format!("lfs/{repo_did_str}/{}", orphan_digest.to_hex());
        objects.insert(&orphan_key, orphan_bytes.clone());
        h.meta
            .record_lfs_object(&repo_did, orphan_digest, orphan_bytes.len() as u64)
            .await
            .unwrap();

        let unref_due = UnixSeconds::new(h.clock.now_unix_seconds() + LFS_GC_GRACE_SECS);
        h.meta
            .put_maintenance_state(
                &repo_did,
                RepoMaintenanceState {
                    lfs_unverified_due_at: Some(expected_unverified_due),
                    lfs_unreferenced_due_at: Some(unref_due),
                    ..RepoMaintenanceState::default()
                },
            )
            .await
            .unwrap();

        // Advance to unverified due time (>= 1h grace) -> sweeps unverified
        // blob, leaves under-grace verified orphan intact with next_due_at =
        // unref_due.
        h.clock
            .advance_secs(UNVERIFIED_LFS_INITIAL_DELAY_SECS as u64);
        const { assert!(LFS_UNVERIFIED_GRACE_SECS <= UNVERIFIED_LFS_INITIAL_DELAY_SECS) };
        let tick1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(tick1.lfs_unverified_deleted, 1);
        assert_eq!(tick1.lfs_unreferenced_deleted, 0);
        assert_eq!(tick1.next_due_at, Some(unref_due));
        assert!(!objects.contains(&unverified_key));
        assert!(objects.contains(&orphan_key));

        // Advance to unreferenced grace expiry -> sweeps orphan LFS object and
        // returns to idle (`next_due_at: None`).
        let remaining = (unref_due.get() - h.clock.now_unix_seconds()) as u64;
        h.clock.advance_secs(remaining);
        let tick2 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(tick2.lfs_unverified_deleted, 0);
        assert_eq!(tick2.lfs_unreferenced_deleted, 1);
        assert_eq!(tick2.next_due_at, None);
        assert!(!objects.contains(&orphan_key));

        // Empty-pack compaction schedule resets stale retry counters cleanly.
        h.meta
            .put_maintenance_state(
                &repo_did,
                RepoMaintenanceState {
                    compaction_retry_count: 3,
                    compaction_next_retry_at: Some(UnixSeconds::new(h.clock.now_unix_seconds())),
                    ..RepoMaintenanceState::default()
                },
            )
            .await
            .unwrap();
        let tick3 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(!tick3.compaction_ran);
        assert_eq!(tick3.next_due_at, None);
        assert_eq!(
            h.meta.get_maintenance_state(&repo_did).await.unwrap(),
            RepoMaintenanceState::default()
        );
    });
}
