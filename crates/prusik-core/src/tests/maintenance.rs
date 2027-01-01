use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode};
use prusik_git::pack_object_key;
use prusik_ports::{
    Clock, GitMetaReader, HttpRequest, HttpResponse, ListReflogQuery, PresignedUrl, ReflogSource,
    RegistryStore, RepoMaintenanceState, RepoMetaStore, UNVERIFIED_LFS_INITIAL_DELAY_SECS,
};
use prusik_protocol::lfs::{LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS};
use prusik_protocol::xrpc::types::{
    DeletePullMirrorInput, GetPullMirrorParams, RestoreReflogInput, SetPullMirrorInput,
    SyncPullMirrorInput,
};
use prusik_types::{
    BranchName, ObjectFormat, ObjectKind, Oid, RefName, RepoDid, Sha256Digest, UnixSeconds,
};
use serde_json::json;
use url::Url;

use super::harness::*;
use crate::domain::git_transfer::{
    GitInfoRefsService, ReceivePackOutcome, advertise_info_refs, execute_receive_pack,
};
use crate::domain::maintenance::{
    MaintenanceTickOutcome, flush_repo_outbox, retry_backoff_secs, run_repo_maintenance_tick,
};
use crate::domain::mirror::{
    delete_pull_mirror, get_pull_mirror, set_pull_mirror, sync_pull_mirror,
};
use crate::domain::reflog::restore_reflog;
use crate::domain::repo::{authorize_receive_pack_probe, delete_branch, set_default_branch};

#[test]
fn retry_backoff_scales_exponentially_and_caps_at_one_hour() {
    for (attempt, expected) in [
        (1, 30),
        (2, 60),
        (3, 120),
        (4, 240),
        (5, 480),
        (6, 960),
        (7, 1_920),
        (8, 3_600),
        (20, 3_600),
    ] {
        assert_eq!(retry_backoff_secs(attempt), expected);
    }
}

#[test]
fn maintenance_tick_flushes_outbox_with_exponential_backoff_and_recovery() {
    block_on(async {
        let h = Harness::new();
        let did_str = h.create_repo("maint-outbox", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();

        h.firehose.set_fail_deliver(true);
        h.alice_ticket(&did_str, "outbox retry").await;
        let before = h.firehose.count();

        let t0 = h.clock.now_unix_seconds();
        let tick1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            (tick1.outbox_flushed, tick1.next_due_at),
            (0, Some(UnixSeconds::new(t0 + 30)))
        );

        h.clock.advance_secs(29);
        assert_eq!(flush_repo_outbox(&h.service, &repo_did).await.unwrap(), 0);

        h.clock.advance_secs(1);
        let t1 = h.clock.now_unix_seconds();
        let tick2 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            (tick2.outbox_flushed, tick2.next_due_at),
            (0, Some(UnixSeconds::new(t1 + 60)))
        );

        h.clock.advance_secs(60);
        h.firehose.set_fail_deliver(false);

        let tick3 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            tick3,
            MaintenanceTickOutcome {
                outbox_flushed: 1,
                ..Default::default()
            }
        );
        assert_eq!(h.firehose.count(), before + 1);
    });
}

#[test]
fn maintenance_tick_runs_compaction_retries_with_backoff_resets_and_gcs_retired_packs() {
    block_on(async {
        let (h, spy_objects, fault_meta) =
            Harness::with_spies(Arc::new(MemObjects::new()), |cfg| {
                cfg.compaction_policy.retire_grace_secs = 600;
            });
        let repo_did = RepoDid::new(&h.create_repo("maint-compact", false).await).unwrap();

        let (_, c2, pack) = build_two_commit_pack(ObjectFormat::Sha1);
        let remote_key = pack_object_key(&repo_did, "remote-l0");

        h.seed_pack(&repo_did, "remote-l0", "refs/heads/main", c2, pack, false)
            .await;

        h.meta.schedule_compaction(&repo_did, 0).await.unwrap();
        fault_meta.set_fail_apply_compaction(true);

        for (step, cnt, delay) in [(0u64, 1u32, 30i64), (30, 2, 60)] {
            h.clock.advance_secs(step);
            let due = Some(UnixSeconds::new(h.clock.now_unix_seconds() + delay));
            let tick = run_repo_maintenance_tick(&h.service, &repo_did)
                .await
                .unwrap();
            assert!(!tick.compaction_ran && tick.next_due_at == due);

            let st = h.meta.get_maintenance_state(&repo_did).await.unwrap();
            assert_eq!(
                (st.compaction_retry_count, st.compaction_next_retry_at),
                (cnt, due)
            );
        }

        // Compaction succeeds -> retry resets, next_due_at = retired pack
        // expiry (+600s).
        fault_meta.set_fail_apply_compaction(false);
        h.clock.advance_secs(60);

        let t2 = h.clock.now_unix_seconds();
        let ok = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(
            ok.compaction_ran
                && ok.retired_packs_deleted == 0
                && ok.next_due_at == Some(UnixSeconds::new(t2 + 600))
        );

        let st = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(
            (st.compaction_retry_count, st.compaction_next_retry_at),
            (0, None)
        );

        // Retired-pack GC failure backs off 30s & preserves R2 object; recovery
        // deletes & idles.
        h.clock.advance_secs(600);
        spy_objects.set_fail_deletes(true);

        let t3 = h.clock.now_unix_seconds();
        let gc_fail = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(
            gc_fail.retired_packs_deleted == 0
                && gc_fail.next_due_at == Some(UnixSeconds::new(t3 + 30))
        );
        assert!(h.objects.contains(&remote_key));

        let st = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(
            (st.retired_packs_retry_count, st.retired_packs_next_retry_at),
            (1, Some(UnixSeconds::new(t3 + 30)))
        );

        spy_objects.set_fail_deletes(false);
        h.clock.advance_secs(30);

        let gc_ok = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(
            gc_ok.retired_packs_deleted == 1
                && gc_ok.next_due_at.is_none()
                && !h.objects.contains(&remote_key)
        );

        let st = h.meta.get_maintenance_state(&repo_did).await.unwrap();
        assert_eq!(
            (st.retired_packs_retry_count, st.retired_packs_next_retry_at),
            (0, None)
        );
    });
}

#[test]
fn maintenance_tick_sweeps_due_unverified_and_unreferenced_lfs_and_presign_schedules_state() {
    block_on(async {
        let objects = Arc::new(MemObjects::new().with_presigner(|req| {
            let url = Url::parse(&format!("https://r2.example.test/{}", req.key)).unwrap();

            Ok(Some(PresignedUrl {
                url,
                headers: Vec::new(),
            }))
        }));
        let h = Harness::with_objects_and_config(Arc::clone(&objects), |_| {});
        let did_str = h.create_repo("maint-lfs", false).await;
        let repo_did = RepoDid::new(&did_str).unwrap();

        let fake = b"abandoned-presigned-upload".to_vec();
        let fake_oid = Sha256Digest::hash(&fake).to_hex();
        let rw = h.bearer(h.alice(), &did_str, "org.tangled.git.receivePack");
        let batch = serde_json::to_vec(&json!({ "operation": "upload", "transfers": ["basic"], "objects": [{ "oid": fake_oid, "size": fake.len() }] })).unwrap();
        assert_ok(
            &h.post_raw(
                &format!("/{did_str}/info/lfs/objects/batch"),
                batch,
                Some(&rw),
            )
            .await,
        );

        let now = h.clock.now_unix_seconds();
        let unv_due = UnixSeconds::new(now + UNVERIFIED_LFS_INITIAL_DELAY_SECS);
        assert_eq!(
            h.meta
                .get_maintenance_state(&repo_did)
                .await
                .unwrap()
                .lfs_unverified_due_at,
            Some(unv_due)
        );

        let unv_key = format!("lfs/{did_str}/{fake_oid}");
        objects.insert_with_last_modified(&unv_key, fake, Some(UnixSeconds::new(now)));

        let orphan = b"verified-orphan-lfs".to_vec();
        let orphan_d = Sha256Digest::hash(&orphan);
        let orphan_key = format!("lfs/{did_str}/{}", orphan_d.to_hex());
        objects.insert(&orphan_key, orphan.clone());
        h.meta
            .record_lfs_object(&repo_did, orphan_d, orphan.len() as u64)
            .await
            .unwrap();

        let unref_due = UnixSeconds::new(now + LFS_GC_GRACE_SECS);
        let state = RepoMaintenanceState {
            lfs_unverified_due_at: Some(unv_due),
            lfs_unreferenced_due_at: Some(unref_due),
            ..Default::default()
        };
        h.meta
            .put_maintenance_state(&repo_did, state)
            .await
            .unwrap();

        const { assert!(LFS_UNVERIFIED_GRACE_SECS <= UNVERIFIED_LFS_INITIAL_DELAY_SECS) };
        h.clock
            .advance_secs(UNVERIFIED_LFS_INITIAL_DELAY_SECS as u64);

        let t1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            (
                t1.lfs_unverified_deleted,
                t1.lfs_unreferenced_deleted,
                t1.next_due_at
            ),
            (1, 0, Some(unref_due))
        );
        assert!(!objects.contains(&unv_key) && objects.contains(&orphan_key));

        h.clock
            .advance_secs((unref_due.get() - h.clock.now_unix_seconds()) as u64);

        let t2 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(
            (
                t2.lfs_unverified_deleted,
                t2.lfs_unreferenced_deleted,
                t2.next_due_at
            ),
            (0, 1, None)
        );
        assert!(!objects.contains(&orphan_key));

        // Empty-pack compaction schedule resets stale retry counters cleanly.
        let stale = RepoMaintenanceState {
            compaction_retry_count: 3,
            compaction_next_retry_at: Some(UnixSeconds::new(h.clock.now_unix_seconds())),
            ..Default::default()
        };
        h.meta
            .put_maintenance_state(&repo_did, stale)
            .await
            .unwrap();

        let t3 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(!t3.compaction_ran && t3.next_due_at.is_none());
        assert_eq!(
            h.meta.get_maintenance_state(&repo_did).await.unwrap(),
            RepoMaintenanceState::default()
        );
    });
}

#[test]
fn maintenance_tick_runs_scheduled_pull_mirror_backoff_and_enforces_read_only_guard() {
    block_on(async {
        let h = Harness::new();
        let repo_did = RepoDid::new(&h.create_repo("mirrored", false).await).unwrap();
        let hosted = h.registry.get_repo(&repo_did).await.unwrap().unwrap();

        let mk_commit = |content: &[u8], msg: &str, parents: &[Oid]| {
            let b = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, content);
            let t = make_tree(&[("100644", "README.md", b)]);
            let t_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &t);
            let c = make_commit(t_oid, parents, 1_700_000_050, msg);
            let c_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &c);
            let objs = [
                (ObjectKind::Blob, content),
                (ObjectKind::Tree, t.as_slice()),
                (ObjectKind::Commit, c.as_slice()),
            ];
            let (pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);

            (c_oid, pack)
        };

        let (c1, pack1) = mk_commit(b"hello v1\n", "v1\n", &[]);
        let (c2, pack2) = mk_commit(b"hello v2\n", "v2\n", &[c1]);

        let fail = Arc::new(AtomicBool::new(false));
        let phase = Arc::new(AtomicUsize::new(0));
        let uploads = Arc::new(AtomicUsize::new(0));
        let (fc, pc, uc, p1, p2) = (
            Arc::clone(&fail),
            Arc::clone(&phase),
            Arc::clone(&uploads),
            pack1.clone(),
            pack2.clone(),
        );

        h.http.set_handler(move |req: &HttpRequest| {
            if !req.url.as_str().starts_with("https://upstream.example/org/repo") {
                return None;
            }

            if fc.load(Ordering::SeqCst) {
                return Some(Ok(HttpResponse { status: StatusCode::SERVICE_UNAVAILABLE, headers: HeaderMap::new(), body: Bytes::from_static(b"down") }));
            }

            let ph = pc.load(Ordering::SeqCst);
            let body = if req.url.path().ends_with("/info/refs") {
                let mut b = Vec::new();
                prusik_git::write_str(&mut b, "# service=git-upload-pack\n").unwrap();
                prusik_git::write_flush(&mut b);

                if ph == 0 {
                    prusik_git::write_str(&mut b, &format!("{c1} refs/heads/main\0side-band-64k ofs-delta symref=HEAD:refs/heads/main\n")).unwrap();
                    prusik_git::write_str(&mut b, &format!("{c1} refs/heads/feat\n")).unwrap();
                } else {
                    prusik_git::write_str(&mut b, &format!("{c2} refs/heads/trunk\0side-band-64k ofs-delta symref=HEAD:refs/heads/trunk\n")).unwrap();
                }

                prusik_git::write_flush(&mut b);

                b
            } else if req.url.path().ends_with("/git-upload-pack") {
                uc.fetch_add(1, Ordering::SeqCst);
                let pack = if ph == 0 { &p1 } else { &p2 };
                let mut b = Vec::new();
                prusik_git::write_str(&mut b, "NAK\n").unwrap();
                let mut framed = Vec::with_capacity(pack.len() + 1);
                framed.push(1);
                framed.extend_from_slice(pack);
                prusik_git::write_data(&mut b, &framed).unwrap();
                prusik_git::write_flush(&mut b);

                b
            } else {
                return Some(Ok(HttpResponse { status: StatusCode::NOT_FOUND, headers: HeaderMap::new(), body: Bytes::new() }));
            };

            Some(Ok(HttpResponse { status: StatusCode::OK, headers: HeaderMap::new(), body: Bytes::from(body) }))
        });

        let set_in = SetPullMirrorInput {
            repo: repo_did.clone(),
            remote_url: "https://git:secret-pat@upstream.example/org/repo".into(),
            interval_secs: Some(300),
            bearer_token: None,
            username: None,
            password: None,
            emit_push_event: Some(false),
            sync_now: Some(false),
        };

        let set_out = set_pull_mirror(&h.service, set_in).await.unwrap();
        assert_eq!(
            set_out.mirror.remote_url,
            "https://upstream.example/org/repo"
        );
        assert_eq!(set_out.mirror.auth_scheme, "basic");
        assert!(set_out.sync.is_none());

        // Strict read-only guard blocks all 6 write paths while mirror is
        // active.
        assert_eq!(
            advertise_info_refs(&h.service, &hosted, GitInfoRefsService::ReceivePack, None)
                .await
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert!(
            matches!(execute_receive_pack(&h.service, &hosted, &h.alice, Bytes::new()).await, ReceivePackOutcome::WireError(e) if e.status() == StatusCode::FORBIDDEN)
        );
        assert_eq!(
            authorize_receive_pack_probe(&h.service, &hosted, &h.alice)
                .await
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            set_default_branch(
                &h.service,
                &h.alice,
                &hosted,
                &BranchName::new("dev").unwrap()
            )
            .await
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            delete_branch(
                &h.service,
                &h.alice,
                &hosted,
                &BranchName::new("feat").unwrap()
            )
            .await
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );

        let restore_in = RestoreReflogInput {
            repo: repo_did.clone(),
            ref_name: RefName::new("refs/heads/main").unwrap(),
            target_oid: c1.to_hex(),
        };
        assert_eq!(
            restore_reflog(&h.service, &h.alice, restore_in)
                .await
                .unwrap_err()
                .status(),
            StatusCode::FORBIDDEN
        );

        // Initial due sync + reflog + no-op re-sync.
        let t0 = h.clock.now_unix_seconds();
        let tick1 = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(tick1.mirror_synced && tick1.next_due_at == Some(UnixSeconds::new(t0 + 300)));
        assert_eq!(uploads.load(Ordering::SeqCst), 1);

        let refs = h.meta.list_refs(&repo_did).await.unwrap();
        assert_eq!(
            refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
            Some(&c1)
        );
        assert_eq!(
            refs.refs.get(&RefName::new("refs/heads/feat").unwrap()),
            Some(&c1)
        );

        let rq = ListReflogQuery {
            ref_name: None,
            limit: 10,
            before_id: None,
        };
        let reflog = h.meta.list_reflog(&repo_did, rq).await.unwrap();
        assert!(
            reflog.len() == 2
                && reflog
                    .iter()
                    .all(|e| e.source == ReflogSource::MirrorSync && e.actor.is_none())
        );

        let noop = sync_pull_mirror(
            &h.service,
            SyncPullMirrorInput {
                repo: repo_did.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            (
                noop.refs_updated,
                noop.objects_fetched,
                uploads.load(Ordering::SeqCst)
            ),
            (0, 0, 1)
        );

        // Transient outage -> 30s backoff; recovery in phase 1 switches default
        // branch to `trunk` & deletes old refs.
        h.clock.advance_secs(300);
        fail.store(true, Ordering::SeqCst);

        let t_fail = h.clock.now_unix_seconds();
        let ft = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(!ft.mirror_synced && ft.next_due_at == Some(UnixSeconds::new(t_fail + 30)));

        let st = get_pull_mirror(
            &h.service,
            GetPullMirrorParams {
                repo: repo_did.clone(),
            },
        )
        .await
        .unwrap()
        .mirror
        .unwrap();
        assert_eq!(
            (st.last_status.as_deref(), st.consecutive_failures),
            (Some("failed"), 1)
        );

        fail.store(false, Ordering::SeqCst);
        phase.store(1, Ordering::SeqCst);
        h.clock.advance_secs(30);

        let t_rec = h.clock.now_unix_seconds();
        let rt = run_repo_maintenance_tick(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(rt.mirror_synced && rt.next_due_at == Some(UnixSeconds::new(t_rec + 300)));

        let ra = h.meta.list_refs(&repo_did).await.unwrap();
        assert_eq!(ra.default_branch.as_str(), "trunk");
        assert_eq!(
            ra.refs.get(&RefName::new("refs/heads/trunk").unwrap()),
            Some(&c2)
        );
        assert!(
            !ra.refs
                .contains_key(&RefName::new("refs/heads/main").unwrap())
        );

        let reg_after = h.registry.get_repo(&repo_did).await.unwrap().unwrap();
        assert_eq!(reg_after.default_branch.as_str(), "trunk");

        // Removing mirror clears schedule & restores writability.
        assert!(
            delete_pull_mirror(
                &h.service,
                DeletePullMirrorInput {
                    repo: repo_did.clone()
                }
            )
            .await
            .unwrap()
            .removed
        );
        assert_eq!(
            h.meta.next_maintenance_due_at(&repo_did).await.unwrap(),
            None
        );
        assert!(
            advertise_info_refs(
                &h.service,
                &reg_after,
                GitInfoRefsService::ReceivePack,
                None
            )
            .await
            .is_ok()
        );
    });
}
