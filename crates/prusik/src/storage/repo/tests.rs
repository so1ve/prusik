use std::path::PathBuf;

use bytes::Bytes;
use prusik_ports::{
    CommitRow, CompactionIndex, CompactionSwapTx, GitMetaReader, HostedRepo, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PushCommitTx, PushPack, RefUpdate, RepoMetaStore,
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

#[tokio::test]
async fn concurrent_push_cas_allows_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:concurrentrepo");
    store.create_repo(repo.clone()).await.unwrap();

    let ref_main = RefName::new("refs/heads/main").unwrap();
    let oid_init = Oid::from_hex(&"1".repeat(40)).unwrap();
    let oid_a = Oid::from_hex(&"a".repeat(40)).unwrap();
    let oid_b = Oid::from_hex(&"b".repeat(40)).unwrap();

    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_main.clone(),
                    transition: RefTransition::Create { new: oid_init },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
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
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();

    let (res1, res2) = tokio::join!(
        store.commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_main.clone(),
                    transition: RefTransition::Advance {
                        old: oid_init,
                        new: oid_a,
                    },
                }],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        ),
        store.commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_main.clone(),
                    transition: RefTransition::Advance {
                        old: oid_init,
                        new: oid_b,
                    },
                }],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        ),
    );

    let wins = [res1.is_ok(), res2.is_ok()]
        .into_iter()
        .filter(|ok| *ok)
        .count();
    assert_eq!(wins, 1, "exactly one concurrent CAS push must win");
    let loser = if res1.is_err() {
        res1.unwrap_err()
    } else {
        res2.unwrap_err()
    };
    assert!(matches!(loser, PortError::CasConflict(_)));

    let snap = store.list_refs(&repo.did).await.unwrap();
    let winner_oid = snap.refs[&ref_main];
    assert!(winner_oid == oid_a || winner_oid == oid_b);

    let packs = store.list_packs(&repo.did).await.unwrap();
    assert_eq!(packs.len(), 1);
    assert_eq!(
        packs[0].inline_bytes.as_deref(),
        Some(&b"PACK\0\0\0\x02"[..])
    );
    let locs = store
        .lookup_objects(&repo.did, &[oid_init], 0)
        .await
        .unwrap();
    assert_eq!(locs.len(), 1);
    assert_eq!(locs[0].pack_id, "inline:1");
}

#[tokio::test]
async fn disk_reopen_delete_wal_cleanup_and_staged_index_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:disklifecycle01");
    store.create_repo(repo.clone()).await.unwrap();

    // Native SQLite store rejects snapshot staging and unresolved staged pack
    // indexes with `Unsupported`.
    assert!(matches!(
        store
            .stage_git_snapshot(&repo.did, "staging/snapshots/unused.ndjson.gz", true)
            .await,
        Err(PortError::Unsupported(_))
    ));
    assert!(matches!(
        store
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: Vec::new(),
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "staged-1".into(),
                            level: 0,
                            byte_size: 16,
                            object_count: 1,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(200),
                            clean: false,
                        },
                        index: PackIndex::Staged {
                            index_key: "staging/indexes/staged-1.ndjson".into(),
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await,
        Err(PortError::Unsupported(_))
    ));
    assert!(matches!(
        store
            .apply_compaction(
                &repo.did,
                CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-staged".into(),
                        level: 1,
                        byte_size: 16,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: UnixSeconds::new(200),
                        clean: false,
                    },
                    objects: CompactionIndex::Staged {
                        index_key: "staging/indexes/l1-staged.ndjson".into(),
                    },
                    retire_pack_ids: Vec::new(),
                    retiring_at: UnixSeconds::new(1_700_001_000),
                    expected_refs_digest: None,
                },
            )
            .await,
        Err(PortError::Unsupported(_))
    ));

    // Reopen from disk preserves metadata; delete removes `.sqlite`, `-wal`,
    // and `-shm` cleanly.
    let db_path = dir
        .path()
        .join("repos")
        .join(canonical_repo_filename(&repo.did));
    assert!(db_path.exists());
    drop(store);

    let fresh = SqliteRepoTransport::open(dir.path()).unwrap();
    let loaded = fresh.get_repo(&repo.did).await.unwrap().unwrap();
    assert_eq!(loaded.name, repo.name);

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
        assert!(
            store.open_connection_count() <= 2,
            "open connections must stay bounded at max_open_repos=2, got {}",
            store.open_connection_count()
        );
    }
    assert_eq!(store.open_connection_count(), 2);

    for repo in &repos {
        let loaded = store.get_repo(&repo.did).await.unwrap().unwrap();
        assert_eq!(loaded.did, repo.did);
        assert_eq!(loaded.name, repo.name);
        assert!(store.open_connection_count() <= 2);
    }
    assert_eq!(store.open_connection_count(), 2);
}

#[tokio::test]
async fn concurrent_cold_disk_opens_share_single_pooled_connection() {
    let dir = tempfile::tempdir().unwrap();
    let repo = sample_repo("did:plc:coldopenrace");
    {
        let writer = SqliteRepoTransport::open(dir.path()).unwrap();
        writer.create_repo(repo.clone()).await.unwrap();
    }

    let fresh = SqliteRepoTransport::open(dir.path()).unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let s = fresh.clone();
        let did = repo.did.clone();
        handles.push(tokio::spawn(async move {
            s.get_repo(&did).await.unwrap().unwrap().name
        }));
    }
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
        {
            let writer = SqliteRepoTransport::open(dir.path()).unwrap();
            writer.create_repo(repo.clone()).await.unwrap();
        }

        // Fresh store has an empty pool so readers perform cold disk opens
        // concurrently with `delete_repo`.
        let store = SqliteRepoTransport::open(dir.path()).unwrap();
        let mut readers = Vec::new();
        for _ in 0..6 {
            let s = store.clone();
            let did = repo.did.clone();
            readers.push(tokio::spawn(async move {
                let _ = s.get_repo(&did).await;
            }));
        }
        let deleter = {
            let s = store.clone();
            let did = repo.did.clone();
            tokio::spawn(async move { s.delete_repo(&did).await.unwrap() })
        };

        deleter.await.unwrap();
        for r in readers {
            r.await.unwrap();
        }

        // Once deletion finishes, the repo must never remain cached or
        // resurrected on disk.
        assert_eq!(store.open_connection_count(), 0);
        assert!(store.get_repo(&repo.did).await.unwrap().is_none());
        let db_path = dir
            .path()
            .join("repos")
            .join(canonical_repo_filename(&repo.did));
        assert!(
            !db_path.exists(),
            "iter {iter}: deleted repo file resurrected on disk"
        );
    }
}

#[tokio::test]
async fn injective_repo_filenames_avoid_did_web_collisions_handle_long_dids_and_legacy_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoTransport::open(dir.path()).unwrap();

    // 1. PLC DID <= 200 chars uses direct `did_plc_<msid>.sqlite`.
    let plc_did = RepoDid::new("did:plc:abc123def456").unwrap();
    assert_eq!(
        canonical_repo_filename(&plc_did),
        "did_plc_abc123def456.sqlite"
    );

    // 2. Colliding `sanitize_did` pairs (`did:web:a:b` vs `did:web:a_b` and
    //    `did:web:h%3A8080` vs `did:web:h_3A8080`) map to distinct files and
    //    never overwrite each other.
    let pairs = [
        ("did:web:a:b", "did:web:a_b"),
        ("did:web:h%3a8080", "did:web:h_3a8080"),
    ];
    for (left_raw, right_raw) in pairs {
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

        assert_eq!(
            store.get_repo(&left.did).await.unwrap().unwrap().name,
            left.name
        );
        assert_eq!(
            store.get_repo(&right.did).await.unwrap().unwrap().name,
            right.name
        );

        // Deleting `left` must leave `right` completely intact.
        store.delete_repo(&left.did).await.unwrap();
        assert!(store.get_repo(&left.did).await.unwrap().is_none());
        assert_eq!(
            store.get_repo(&right.did).await.unwrap().unwrap().name,
            right.name
        );
    }

    // 3. >250-char valid DID avoids `ENAMETOOLONG` and persists cleanly.
    let long_did = format!("did:web:example.com:{}", "a".repeat(260));
    let long_repo = sample_repo(&long_did);
    assert!(long_repo.did.as_str().len() > 250);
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

    // 4. Legacy `sanitize_did` `.sqlite` file already on disk is opened
    //    transparently and cleaned up by `delete_repo`.
    let legacy_repo = sample_repo("did:web:legacy.example.com");
    let legacy_path = dir
        .path()
        .join("repos")
        .join(format!("{}.sqlite", sanitize_did(&legacy_repo.did)));
    {
        let conn = open_sqlite(Some(&legacy_path), REPO_MIGRATIONS, true).unwrap();
        let session = prusik_sqlite::RusqliteSession::new(&conn);
        lifecycle::create_repo(&session, &legacy_repo).unwrap();
    }
    assert!(legacy_path.exists());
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
async fn m2_maintenance_store_methods_and_dirty_repo_tracking() {
    use prusik_ports::{
        CommitHead, OutboxEntry, RecordCommitTx, RepoMaintenanceState, SignedAtCommit,
    };
    use prusik_types::{RecordCid, Tid};

    let store = SqliteRepoTransport::in_memory();
    let repo = sample_repo("did:plc:m2maint0000001");
    store.create_repo(repo.clone()).await.unwrap();

    // Fresh repo has default maintenance state and no scheduled work.
    assert_eq!(
        store.get_maintenance_state(&repo.did).await.unwrap(),
        RepoMaintenanceState::default()
    );
    assert_eq!(
        store.next_maintenance_due_at(&repo.did).await.unwrap(),
        None
    );

    // Put/get maintenance state marks repo dirty and advances next_due_at.
    let state = RepoMaintenanceState {
        compaction_retry_count: 1,
        compaction_next_retry_at: Some(UnixSeconds::new(2_000)),
        lfs_unverified_due_at: Some(UnixSeconds::new(3_000)),
        lfs_unreferenced_due_at: None,
        retired_packs_retry_count: 0,
        retired_packs_next_retry_at: None,
    };
    store
        .put_maintenance_state(&repo.did, state.clone())
        .await
        .unwrap();
    assert_eq!(store.get_maintenance_state(&repo.did).await.unwrap(), state);
    assert_eq!(
        store.next_maintenance_due_at(&repo.did).await.unwrap(),
        Some(UnixSeconds::new(2_000))
    );
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);
    assert!(store.take_dirty_repos().is_empty());

    // Outbox listing & failure backoff.
    let rev = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let dummy_cid = RecordCid::from_dag_cbor(b"commit");
    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![],
                at_commit: SignedAtCommit {
                    head: CommitHead {
                        cid: dummy_cid,
                        rev,
                        data_cid: dummy_cid,
                    },
                    commit_bytes: Bytes::from_static(b"commit"),
                },
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev,
                    visibility: Visibility::Public,
                    frame: Bytes::from_static(b"frame"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: UnixSeconds::new(100),
                }),
            },
        )
        .await
        .unwrap();
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);
    let pending = store
        .list_pending_outbox(&repo.did, UnixSeconds::new(100), 10)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    store
        .record_outbox_failure(&repo.did, rev, UnixSeconds::new(500))
        .await
        .unwrap();
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);
    assert!(
        store
            .list_pending_outbox(&repo.did, UnixSeconds::new(499), 10)
            .await
            .unwrap()
            .is_empty()
    );
    let retried = store
        .list_pending_outbox(&repo.did, UnixSeconds::new(500), 10)
        .await
        .unwrap();
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].attempts, 1);
    store.mark_outbox_delivered(&repo.did, rev).await.unwrap();

    // Compaction scheduling & atomic take.
    store.schedule_compaction(&repo.did, 0).await.unwrap();
    assert_eq!(store.take_dirty_repos(), vec![repo.did.clone()]);
    let future = UnixSeconds::new(4_000_000_000);
    assert!(store.take_due_compaction(&repo.did, future).await.unwrap());
    assert!(!store.take_due_compaction(&repo.did, future).await.unwrap());

    // Retiring packs query, defer, and delete.
    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "ret-1".into(),
                        level: 0,
                        byte_size: 10,
                        object_count: 0,
                        inline_bytes: None,
                        state: PackState::Retiring {
                            retiring_at_secs: UnixSeconds::new(100),
                        },
                        created_at_secs: UnixSeconds::new(50),
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![],
                        commits: vec![],
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
        )
        .await
        .unwrap();
    let expired = store
        .expired_retiring_packs(&repo.did, UnixSeconds::new(100), Some(10))
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    store
        .defer_retiring_packs(&repo.did, &["ret-1".to_owned()], UnixSeconds::new(400))
        .await
        .unwrap();
    assert!(
        store
            .expired_retiring_packs(&repo.did, UnixSeconds::new(399), None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store
            .delete_retired_packs(&repo.did, &["ret-1".to_owned()])
            .await
            .unwrap(),
        1
    );

    // Clearing the remaining maintenance timers leaves the repo idle so
    // subsequent maintenance polls do not spuriously re-mark it dirty.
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
