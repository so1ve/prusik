use std::path::PathBuf;

use bytes::Bytes;
use prusik_ports::{
    CommitRow, CompactionIndex, CompactionSwapTx, GitMetaReader, HostedRepo, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PushCommitTx, PushPack, RefUpdate,
    RepoMaintenanceState, RepoMetaStore,
};
use prusik_sqlite::migrations::REPO_MIGRATIONS;
use prusik_sqlite::repo::lifecycle;
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, ObjectKind, Oid, RefName,
    RefTransition, RepoDid, RepoName, RepoRkey, UnixSeconds, Visibility,
};

use super::SqliteRepoTransport;
use super::pool::{canonical_repo_filename, sanitize_did};
use crate::storage::sqlite_util::open_sqlite;

fn sample_repo(did: &str) -> HostedRepo {
    HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new("did:plc:owner").unwrap(),
        rkey: RepoRkey::new("prusik").unwrap(),
        name: RepoName::new("prusik").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: Some("test repo".into()),
        created_at_secs: UnixSeconds::new(1_700_000_000),
    }
}

fn ref_push(ref_name: &RefName, transition: RefTransition, pack: Option<PushPack>) -> PushCommitTx {
    PushCommitTx {
        ref_updates: vec![RefUpdate {
            name: ref_name.clone(),
            transition,
        }],
        new_default_branch: None,
        pack,
        record_writes: vec![],
        at_commit: None,
        outbox: None,
        reflog: None,
    }
}

#[tokio::test]
async fn concurrent_push_cas_allows_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:concurrentrepo");
    store.create_repo(repo.clone()).await.unwrap();

    let ref_main = RefName::new("refs/heads/main").unwrap();
    let (oid_init, oid_a, oid_b) = (
        Oid::from_hex(&"1".repeat(40)).unwrap(),
        Oid::from_hex(&"a".repeat(40)).unwrap(),
        Oid::from_hex(&"b".repeat(40)).unwrap(),
    );

    let init_pack = PushPack {
        meta: PackMeta {
            pack_id: "inline:1".into(),
            level: 0,
            byte_size: 16,
            object_count: 1,
            inline_bytes: Some(Bytes::from_static(b"PACK\0\0\0\x02")),
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(100),
            clean: false,
        },
        index: PackIndex::Inline {
            objects: vec![PackLocation {
                oid: oid_init,
                kind: ObjectKind::Commit,
                pack_id: "inline:1".into(),
                pack_offset: 12,
                compressed_len: 4,
                uncompressed_len: 10,
                delta_base: None,
            }],
            commits: vec![CommitRow {
                oid: oid_init,
                tree_oid: Oid::from_hex(&"2".repeat(40)).unwrap(),
                parents: vec![],
                author_time: 100,
                committer_time: 100,
                author_line: "Ray <ray@example.com>".into(),
                summary: "initial".into(),
            }],
        },
    };

    store
        .commit_push(
            &repo.did,
            ref_push(
                &ref_main,
                RefTransition::Create { new: oid_init },
                Some(init_pack),
            ),
        )
        .await
        .unwrap();

    let (r1, r2) = tokio::join!(
        store.commit_push(
            &repo.did,
            ref_push(
                &ref_main,
                RefTransition::Advance {
                    old: oid_init,
                    new: oid_a
                },
                None
            )
        ),
        store.commit_push(
            &repo.did,
            ref_push(
                &ref_main,
                RefTransition::Advance {
                    old: oid_init,
                    new: oid_b
                },
                None
            )
        ),
    );

    assert_eq!(
        [r1.is_ok(), r2.is_ok()]
            .into_iter()
            .filter(|&ok| ok)
            .count(),
        1
    );
    assert!(matches!(
        r1.err().or_else(|| r2.err()).unwrap(),
        PortError::CasConflict(_)
    ));

    let winner = store.list_refs(&repo.did).await.unwrap().refs[&ref_main];
    assert!(winner == oid_a || winner == oid_b);
    assert_eq!(
        store.list_packs(&repo.did).await.unwrap()[0]
            .inline_bytes
            .as_deref(),
        Some(&b"PACK\0\0\0\x02"[..])
    );
    assert_eq!(
        store
            .lookup_objects(&repo.did, &[oid_init], 0)
            .await
            .unwrap()[0]
            .pack_id,
        "inline:1"
    );
}

#[tokio::test]
async fn disk_reopen_delete_wal_cleanup_and_staged_index_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:disklifecycle01");
    store.create_repo(repo.clone()).await.unwrap();

    let dummy_pack = PackMeta {
        pack_id: "staged-1".into(),
        level: 0,
        byte_size: 16,
        object_count: 1,
        inline_bytes: None,
        state: PackState::Active,
        created_at_secs: UnixSeconds::new(200),
        clean: false,
    };

    assert!(matches!(
        store.stage_git_snapshot(&repo.did, "snap.gz", true).await,
        Err(PortError::Unsupported(_))
    ));
    assert!(matches!(
        store
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: dummy_pack.clone(),
                        index: PackIndex::Staged {
                            index_key: "k".into()
                        }
                    }),
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                }
            )
            .await,
        Err(PortError::Unsupported(_))
    ));
    assert!(matches!(
        store
            .apply_compaction(
                &repo.did,
                CompactionSwapTx {
                    new_pack: dummy_pack,
                    objects: CompactionIndex::Staged {
                        index_key: "k".into()
                    },
                    retire_pack_ids: vec![],
                    retiring_at: UnixSeconds::new(1_700_001_000),
                    expected_refs_digest: None,
                }
            )
            .await,
        Err(PortError::Unsupported(_))
    ));

    let db_path = dir
        .path()
        .join("repos")
        .join(canonical_repo_filename(&repo.did));

    assert!(db_path.exists());
    drop(store);

    let fresh = SqliteRepoTransport::open(dir.path()).unwrap();
    assert_eq!(
        fresh.get_repo(&repo.did).await.unwrap().unwrap().name,
        repo.name
    );

    fresh.delete_repo(&repo.did).await.unwrap();
    assert!(fresh.get_repo(&repo.did).await.unwrap().is_none());

    for suffix in ["", "-wal", "-shm"] {
        assert!(!PathBuf::from(format!("{}{suffix}", db_path.display())).exists());
    }
}

#[tokio::test]
async fn lru_connection_pool_evicts_idle_repos_and_reopens_cleanly_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open_with_max_repos(dir.path(), 2).unwrap();
    let repos: Vec<HostedRepo> = (1..=4)
        .map(|i| sample_repo(&format!("did:plc:lrurepo{i}")))
        .collect();

    for repo in &repos {
        store.create_repo(repo.clone()).await.unwrap();
        assert!(store.open_connection_count() <= 2);
    }

    assert_eq!(store.open_connection_count(), 2);

    for repo in &repos {
        assert_eq!(
            store.get_repo(&repo.did).await.unwrap().unwrap().did,
            repo.did
        );
        assert!(store.open_connection_count() <= 2);
    }
}

#[tokio::test]
async fn concurrent_cold_disk_opens_share_single_pooled_connection() {
    let dir = tempfile::tempdir().unwrap();
    let repo = sample_repo("did:plc:coldopenrace");
    SqliteRepoTransport::open(dir.path())
        .unwrap()
        .create_repo(repo.clone())
        .await
        .unwrap();

    let fresh = SqliteRepoTransport::open(dir.path()).unwrap();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (s, did) = (fresh.clone(), repo.did.clone());
            tokio::spawn(async move { s.get_repo(&did).await.unwrap().unwrap().name })
        })
        .collect();

    for h in handles {
        assert_eq!(h.await.unwrap().as_str(), "prusik");
    }

    assert_eq!(fresh.open_connection_count(), 1);
}

#[tokio::test]
async fn delete_repo_concurrent_with_cold_get_or_open_never_resurrects_deleted_repo() {
    let dir = tempfile::tempdir().unwrap();
    for iter in 0..24u32 {
        let repo = sample_repo(&format!("did:plc:delrace{iter:02}"));
        SqliteRepoTransport::open(dir.path())
            .unwrap()
            .create_repo(repo.clone())
            .await
            .unwrap();

        let store = SqliteRepoTransport::open(dir.path()).unwrap();
        let readers: Vec<_> = (0..6)
            .map(|_| {
                let (s, did) = (store.clone(), repo.did.clone());

                tokio::spawn(async move {
                    let _ = s.get_repo(&did).await;
                })
            })
            .collect();

        let deleter = {
            let (s, did) = (store.clone(), repo.did.clone());
            tokio::spawn(async move { s.delete_repo(&did).await.unwrap() })
        };

        deleter.await.unwrap();
        for r in readers {
            r.await.unwrap();
        }

        assert_eq!(store.open_connection_count(), 0);
        assert!(store.get_repo(&repo.did).await.unwrap().is_none());
        assert!(
            !dir.path()
                .join("repos")
                .join(canonical_repo_filename(&repo.did))
                .exists()
        );
    }
}

#[tokio::test]
async fn injective_repo_filenames_avoid_did_web_collisions_handle_long_dids_and_legacy_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    assert_eq!(
        canonical_repo_filename(&RepoDid::new("did:plc:abc123def456").unwrap()),
        "did_plc_abc123def456.sqlite"
    );

    for (left_raw, right_raw) in [
        ("did:web:a:b", "did:web:a_b"),
        ("did:web:h%3a8080", "did:web:h_3A8080"),
    ] {
        let mut left = sample_repo(left_raw);
        left.name = RepoName::new("left-repo").unwrap();
        let mut right = sample_repo(right_raw);
        right.name = RepoName::new("right-repo").unwrap();

        assert_eq!(sanitize_did(&left.did), sanitize_did(&right.did));
        assert_ne!(
            canonical_repo_filename(&left.did),
            canonical_repo_filename(&right.did)
        );

        store.create_repo(left.clone()).await.unwrap();
        store.create_repo(right.clone()).await.unwrap();
        store.delete_repo(&left.did).await.unwrap();

        assert!(store.get_repo(&left.did).await.unwrap().is_none());
        assert_eq!(
            store.get_repo(&right.did).await.unwrap().unwrap().name,
            right.name
        );
    }

    let long_repo = sample_repo(&format!("did:web:example.com:{}", "a".repeat(260)));
    assert!(canonical_repo_filename(&long_repo.did).len() < 100);

    store.create_repo(long_repo.clone()).await.unwrap();
    drop(store);

    let reopened = SqliteRepoTransport::open(dir.path()).unwrap();
    assert_eq!(
        reopened
            .get_repo(&long_repo.did)
            .await
            .unwrap()
            .unwrap()
            .did,
        long_repo.did
    );

    let legacy_repo = sample_repo("did:web:legacy.example.com");
    let legacy_path = dir
        .path()
        .join("repos")
        .join(format!("{}.sqlite", sanitize_did(&legacy_repo.did)));
    {
        let conn = open_sqlite(Some(&legacy_path), REPO_MIGRATIONS, true).unwrap();
        lifecycle::create_repo(&prusik_sqlite::RusqliteSession::new(&conn), &legacy_repo).unwrap();
    }

    assert_eq!(
        reopened
            .get_repo(&legacy_repo.did)
            .await
            .unwrap()
            .unwrap()
            .did,
        legacy_repo.did
    );

    reopened.delete_repo(&legacy_repo.did).await.unwrap();
    assert!(!legacy_path.exists());
}

#[tokio::test]
async fn dirty_repo_tracking_marks_on_pending_maintenance_and_quiesces_when_idle() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:m2maint0000001");
    store.create_repo(repo.clone()).await.unwrap();

    // Setting a pending maintenance timer marks the repo dirty; draining clears
    // it.
    let state = RepoMaintenanceState {
        compaction_retry_count: 1,
        compaction_next_retry_at: Some(UnixSeconds::new(2_000)),
        ..RepoMaintenanceState::default()
    };

    store
        .put_maintenance_state(&repo.did, state.clone())
        .await
        .unwrap();

    assert_eq!(store.get_maintenance_state(&repo.did).await.unwrap(), state);
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);
    assert!(store.take_dirty_repos().is_empty());

    // Scheduling compaction marks dirty; clearing all timers + polling leaves
    // it quiescent.
    store.schedule_compaction(&repo.did, 0).await.unwrap();
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);

    let future = UnixSeconds::new(4_000_000_000);
    assert!(store.take_due_compaction(&repo.did, future).await.unwrap());
    let _ = store.take_dirty_repos();

    store
        .put_maintenance_state(&repo.did, RepoMaintenanceState::default())
        .await
        .unwrap();

    assert_eq!(
        store.next_maintenance_due_at(&repo.did).await.unwrap(),
        None
    );
    assert!(store.take_dirty_repos().is_empty());
    assert!(!store.take_due_compaction(&repo.did, future).await.unwrap());
    assert!(store.take_dirty_repos().is_empty());
}
