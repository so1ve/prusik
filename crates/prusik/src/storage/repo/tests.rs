use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use prusik_atproto::K256Signer;
use prusik_atrepo::{Cid, Ipld, commit_records, decode_car, encode, read_tree};
use prusik_ports::{
    Clock, CommitGraphQuery, CommitHead, CommitRow, CompactionIndex, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HostedRepo, ImportState, OutboxEntry, PackIndex, PackLocation,
    PackMeta, PackState, PortError, PushCommitTx, PushPack, RecordCommitTx, RecordWrite,
    RecordWriteKind, RefUpdate, RepoMetaStore, SignedAtCommit, SocialRecordMeta, SpaceLease,
    StoredBlobMeta, SwapCondition,
};
use prusik_testutil::ManualClock;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition,
    RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, Sha256Digest, Tid, UnixSeconds, Visibility,
};

use super::SqliteRepoMetaStore;
use super::store::sanitize_did;
use crate::SystemClock;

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
        created_at_secs: 1_700_000_000,
    }
}

#[tokio::test]
async fn concurrent_push_cas_allows_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:concurrentrepo");
    store.create_repo(repo.clone()).await.unwrap();

    let ref_main = RefName::new("refs/heads/main").unwrap();
    let oid_init = Oid::from_hex(&"1".repeat(40)).unwrap();
    let oid_a = Oid::from_hex(&"a".repeat(40)).unwrap();
    let oid_b = Oid::from_hex(&"b".repeat(40)).unwrap();

    // Seed initial branch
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
                        created_at_secs: 100,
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
            },
        )
        .await
        .unwrap();

    // Race two concurrent advances from oid_init -> oid_a and oid_init ->
    // oid_b
    let s1 = store.clone();
    let s2 = store.clone();
    let d1 = repo.did.clone();
    let d2 = repo.did.clone();
    let r1 = ref_main.clone();
    let r2 = ref_main.clone();

    let (res1, res2) = tokio::join!(
        s1.commit_push(
            &d1,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: r1,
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
            },
        ),
        s2.commit_push(
            &d2,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: r2,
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

    // Verify pack inline bytes & object lookup persisted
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
async fn commit_records_swap_cas_and_export_car_full_and_non_inclusion_proof() {
    let store = SqliteRepoMetaStore::in_memory();
    let repo = sample_repo("did:plc:carrepo");
    store.create_repo(repo.clone()).await.unwrap();

    let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
    let col = RecordCollection::new("org.tangled.track.ticket").unwrap();
    let rkey1 = RecordRkey::new("3lubrptx57d10").unwrap();
    let rkey2 = RecordRkey::new("3lubrptx57d20").unwrap();

    let body1 = encode(&Ipld::String("first".into())).unwrap();
    let cid1 = RecordCid::from_dag_cbor(&body1);
    let body2 = encode(&Ipld::String("second".into())).unwrap();
    let cid2 = RecordCid::from_dag_cbor(&body2);

    let mut records_map = BTreeMap::new();
    records_map.insert(format!("{col}/{rkey1}"), cid1.cid());
    records_map.insert(format!("{col}/{rkey2}"), cid2.cid());

    let rev1 = Tid::from_parts(1_700_000_000_000_000, 1).unwrap();
    let committed = commit_records(
        repo.did.as_str(),
        rev1.as_str(),
        &records_map,
        &[(&cid1.cid(), &body1), (&cid2.cid(), &body2)],
        &signer,
    )
    .unwrap();

    let at_commit = SignedAtCommit {
        head: CommitHead {
            cid: committed.commit.record_cid,
            rev: rev1,
            data_cid: RecordCid::new(committed.data).unwrap(),
        },
        commit_bytes: Bytes::from(committed.commit.bytes.clone()),
    };

    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![
                    RecordWrite {
                        collection: col.clone(),
                        rkey: rkey1.clone(),
                        swap: SwapCondition::MustNotExist,
                        kind: RecordWriteKind::Put {
                            cid: cid1,
                            body: Bytes::from(body1.clone()),
                        },
                        social: Some(SocialRecordMeta {
                            author: repo.owner.clone(),
                            parent: None,
                            erased: false,
                        }),
                        version: None,
                    },
                    RecordWrite {
                        collection: col.clone(),
                        rkey: rkey2.clone(),
                        swap: SwapCondition::MustNotExist,
                        kind: RecordWriteKind::Put {
                            cid: cid2,
                            body: Bytes::from(body2.clone()),
                        },
                        social: Some(SocialRecordMeta {
                            author: repo.owner.clone(),
                            parent: None,
                            erased: false,
                        }),
                        version: None,
                    },
                ],
                at_commit: at_commit.clone(),
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev: rev1,
                    visibility: Visibility::Public,
                    frame: Bytes::from_static(b"frame1"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: 0,
                }),
            },
        )
        .await
        .unwrap();

    // Stale swapRecord returns InvalidSwap with current CID
    let stale_err = store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![RecordWrite {
                    collection: col.clone(),
                    rkey: rkey1.clone(),
                    swap: SwapCondition::Matches(cid2),
                    kind: RecordWriteKind::Put {
                        cid: cid2,
                        body: Bytes::from(body2.clone()),
                    },
                    social: None,
                    version: None,
                }],
                at_commit,
                outbox: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        stale_err,
        PortError::InvalidSwap { current_cid, .. } if current_cid == cid1
    ));

    // Full CAR export decodes cleanly to the exact MST
    let full_car = store.export_car(&repo.did, None).await.unwrap().unwrap();
    let decoded_full = decode_car(&full_car).unwrap();
    assert_eq!(decoded_full.roots, vec![committed.commit.cid()]);
    let full_blocks: BTreeMap<Cid, Vec<u8>> = decoded_full.blocks.into_iter().collect();
    assert_eq!(
        read_tree(committed.data, &full_blocks).unwrap(),
        records_map
    );

    // Single-record non-inclusion CAR export succeeds and excludes unrelated
    // record bodies
    let proof_car = store
        .export_car(&repo.did, Some("org.tangled.track.ticket/3lubrptx57d15"))
        .await
        .unwrap()
        .unwrap();
    let decoded_proof = decode_car(&proof_car).unwrap();
    assert_eq!(decoded_proof.roots, vec![committed.commit.cid()]);
    assert!(
        !decoded_proof.blocks.iter().any(|(c, _)| *c == cid1.cid()),
        "non-inclusion proof must not bundle unrelated record bodies"
    );

    // Outbox pending -> mark delivered
    let pending = store.outbox_pending(&repo.did, 10).await.unwrap();
    assert_eq!(pending.len(), 1);
    store.mark_outbox_delivered(&repo.did, &rev1).await.unwrap();
    assert!(
        store
            .outbox_pending(&repo.did, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Blob listing with since TID filter
    let b1 = BlobCid::from_bytes(b"blob-1");
    let b2 = BlobCid::from_bytes(b"blob-2");
    let rev2 = Tid::from_parts(1_700_000_001_000_000, 1).unwrap();
    store
        .register_blob(
            &repo.did,
            StoredBlobMeta {
                cid: b1,
                mime_type: "image/png".into(),
                size: 6,
                rev: Some(rev1),
                created_at_secs: 100,
            },
        )
        .await
        .unwrap();
    store
        .register_blob(
            &repo.did,
            StoredBlobMeta {
                cid: b2,
                mime_type: "image/png".into(),
                size: 6,
                rev: Some(rev2),
                created_at_secs: 101,
            },
        )
        .await
        .unwrap();
    let since_page = store
        .list_blobs(&repo.did, Some(&rev1), None, 10)
        .await
        .unwrap();
    assert_eq!(since_page.cids, vec![b2]);

    // JTI single-use admission
    assert!(
        store
            .admit_jti(&repo.did, &repo.owner, "jti-1", u64::MAX / 2)
            .await
            .unwrap()
    );
    assert!(
        !store
            .admit_jti(&repo.did, &repo.owner, "jti-1", u64::MAX / 2)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn commit_graph_social_standing_private_ops_pack_retirement_and_disk_reload() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let mut repo = sample_repo("did:plc:graphrepo");
    repo.visibility = Visibility::Private;
    store.create_repo(repo.clone()).await.unwrap();

    let c1 = Oid::from_hex(&"1".repeat(40)).unwrap();
    let c2 = Oid::from_hex(&"2".repeat(40)).unwrap();
    let c3 = Oid::from_hex(&"3".repeat(40)).unwrap();
    let tree = Oid::from_hex(&"9".repeat(40)).unwrap();

    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
    let rev3 = Tid::from_parts(1_700_000_000_000_003, 1).unwrap();

    let signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
    let collab = AccountDid::new("did:plc:collab").unwrap();
    let stranger = AccountDid::new("did:plc:stranger").unwrap();
    let collab_col = RecordCollection::new("org.tangled.graph.collaborator").unwrap();
    let collab_rkey = RecordRkey::new(collab.as_str()).unwrap();
    let collab_body = encode(&Ipld::String("grant".into())).unwrap();
    let collab_cid = RecordCid::from_dag_cbor(&collab_body);

    let mut map = BTreeMap::new();
    map.insert(format!("{collab_col}/{collab_rkey}"), collab_cid.cid());
    let committed = commit_records(
        repo.did.as_str(),
        rev1.as_str(),
        &map,
        &[(&collab_cid.cid(), &collab_body)],
        &signer,
    )
    .unwrap();
    let signed_commit = SignedAtCommit {
        head: CommitHead {
            cid: committed.commit.record_cid,
            rev: rev1,
            data_cid: RecordCid::new(committed.data).unwrap(),
        },
        commit_bytes: Bytes::from(committed.commit.bytes.clone()),
    };

    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c3 },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "packs/p1.pack".into(),
                        level: 0,
                        byte_size: 128,
                        object_count: 3,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 100,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![],
                        commits: vec![
                            CommitRow {
                                oid: c1,
                                tree_oid: tree,
                                parents: vec![],
                                author_time: 100,
                                committer_time: 100,
                                author_line: "Ray <ray@example.com>".into(),
                                summary: "c1".into(),
                            },
                            CommitRow {
                                oid: c2,
                                tree_oid: tree,
                                parents: vec![c1],
                                author_time: 200,
                                committer_time: 200,
                                author_line: "Ray <ray@example.com>".into(),
                                summary: "c2".into(),
                            },
                            CommitRow {
                                oid: c3,
                                tree_oid: tree,
                                parents: vec![c2],
                                author_time: 300,
                                committer_time: 300,
                                author_line: "Ray <ray@example.com>".into(),
                                summary: "c3".into(),
                            },
                        ],
                    },
                }),
                record_writes: vec![RecordWrite {
                    collection: collab_col.clone(),
                    rkey: collab_rkey.clone(),
                    swap: SwapCondition::MustNotExist,
                    kind: RecordWriteKind::Put {
                        cid: collab_cid,
                        body: Bytes::from(collab_body),
                    },
                    social: None,
                    version: None,
                }],
                at_commit: Some(signed_commit.clone()),
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev: rev1,
                    visibility: Visibility::Private,
                    frame: Bytes::from_static(b"priv-1"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: 0,
                }),
            },
        )
        .await
        .unwrap();

    // Commit-graph query with tip and exclusive cursor pagination
    let page1 = store
        .query_commits(
            &repo.did,
            CommitGraphQuery {
                tip: Some(c3),
                cursor: None,
                limit: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(page1.commits.len(), 2);
    assert_eq!(page1.commits[0].oid, c3);
    assert_eq!(page1.commits[1].oid, c2);
    assert_eq!(page1.next_cursor, Some(c2));

    let page2 = store
        .query_commits(
            &repo.did,
            CommitGraphQuery {
                tip: Some(c3),
                cursor: page1.next_cursor,
                limit: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(page2.commits.len(), 1);
    assert_eq!(page2.commits[0].oid, c1);
    assert_eq!(page2.next_cursor, None);

    // Social standing distinguishes owner, collaborator, and stranger
    assert_eq!(
        store
            .social_standing(&repo.did, &repo.owner)
            .await
            .unwrap()
            .role,
        RepoRole::Owner
    );
    assert_eq!(
        store
            .social_standing(&repo.did, &collab)
            .await
            .unwrap()
            .role,
        RepoRole::Collaborator
    );
    assert_eq!(
        store
            .social_standing(&repo.did, &stranger)
            .await
            .unwrap()
            .role,
        RepoRole::Stranger
    );

    // Append two more private ops and verify cursor pagination
    for (rev, payload) in [(rev2, &b"priv-2"[..]), (rev3, &b"priv-3"[..])] {
        store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![],
                    at_commit: signed_commit.clone(),
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev,
                        visibility: Visibility::Private,
                        frame: Bytes::copy_from_slice(payload),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();
    }
    let ops1 = store.list_private_ops(&repo.did, None, 2).await.unwrap();
    assert_eq!(ops1.ops.len(), 2);
    assert_eq!(ops1.next_cursor, Some(rev2));
    let ops2 = store
        .list_private_ops(&repo.did, ops1.next_cursor.as_ref(), 2)
        .await
        .unwrap();
    assert_eq!(ops2.ops.len(), 1);
    assert_eq!(ops2.ops[0].rev, rev3);
    assert_eq!(ops2.next_cursor, None);

    // Append a public outbox entry after older private ops to verify
    // outbox_pending excludes private ops and never head-of-line starves
    // public entries.
    let rev4 = Tid::from_parts(1_700_000_000_000_004, 1).unwrap();
    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![],
                at_commit: signed_commit.clone(),
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev: rev4,
                    visibility: Visibility::Public,
                    frame: Bytes::from_static(b"pub-after-priv"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: 0,
                }),
            },
        )
        .await
        .unwrap();
    let pending_pub = store.outbox_pending(&repo.did, 1).await.unwrap();
    assert_eq!(pending_pub.len(), 1);
    assert_eq!(pending_pub[0].rev, rev4);
    assert_eq!(pending_pub[0].visibility, Visibility::Public);

    // Schedule compaction
    store.schedule_compaction(&repo.did, 300).await.unwrap();

    // Fresh disk handle reads persisted head without duplicating or corrupting
    // the WAL-backed DB, and delete_repo removes the SQLite file cleanly.
    let fresh = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let reloaded_head = fresh.head(&repo.did).await.unwrap().unwrap();
    assert_eq!(reloaded_head.head.cid, signed_commit.head.cid);

    let db_path = dir
        .path()
        .join("repos")
        .join(format!("{}.sqlite", sanitize_did(&repo.did)));
    assert!(db_path.exists());
    store.delete_repo(&repo.did).await.unwrap();
    fresh.delete_repo(&repo.did).await.unwrap();
    assert!(!db_path.exists());
    assert!(fresh.get_repo(&repo.did).await.unwrap().is_none());
    assert!(fresh.head(&repo.did).await.unwrap().is_none());
    assert!(!db_path.exists());
}

#[tokio::test]
async fn leases_import_handover_lfs_storage_and_atomic_compaction() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:m3repo");
    store.create_repo(repo.clone()).await.unwrap();

    // 1. Space leases: caller-supplied lease_version persistence + expiry
    //    revocation (version counter is owned by `knot_lease_version` in
    //    registry).
    let idx1 = ServiceDid::new("did:web:indexer1.example.com").unwrap();
    let idx2 = ServiceDid::new("did:web:indexer2.example.com").unwrap();
    let l1 = store
        .upsert_lease(
            &repo.did,
            SpaceLease {
                indexer: idx1.clone(),
                expires_at: UnixSeconds::new(1_700_000_500),
                lease_seconds: 500,
                lease_version: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(l1.lease_version, 10);

    let l2 = store
        .upsert_lease(
            &repo.did,
            SpaceLease {
                indexer: idx2.clone(),
                expires_at: UnixSeconds::new(1_700_005_000),
                lease_seconds: 5_000,
                lease_version: 11,
            },
        )
        .await
        .unwrap();
    assert_eq!(l2.lease_version, 11);
    assert_eq!(store.list_leases(&repo.did).await.unwrap().len(), 2);

    let revoked = store
        .revoke_expired_leases(&repo.did, UnixSeconds::new(1_700_001_000))
        .await
        .unwrap();
    assert_eq!(revoked, 1);
    let remaining = store.list_leases(&repo.did).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].indexer, idx2);

    let l2_renewed = store
        .upsert_lease(
            &repo.did,
            SpaceLease {
                indexer: idx2.clone(),
                expires_at: UnixSeconds::new(1_700_009_000),
                lease_seconds: 8_000,
                lease_version: 12,
            },
        )
        .await
        .unwrap();
    assert_eq!(l2_renewed.lease_version, 12);

    // 2. Import state & handover state persistence.
    assert!(store.get_import_state(&repo.did).await.unwrap().is_none());
    let imp = ImportState {
        source_url: "https://git.example.com/org/repo.git".into(),
        status: ImportStatusKind::Fetching,
        message: Some("cloning".into()),
        updated_at: UnixSeconds::new(1_700_000_100),
    };
    store
        .put_import_state(&repo.did, imp.clone())
        .await
        .unwrap();
    assert_eq!(store.get_import_state(&repo.did).await.unwrap(), Some(imp));

    assert!(store.get_handover(&repo.did).await.unwrap().is_none());
    let ho = HandoverRecord {
        target_knot: KnotId::new("did:web:foster.example.com").unwrap(),
        target_url: "https://foster.example.com".into(),
        phase: HandoverPhase::Pending,
        updated_at: UnixSeconds::new(1_700_000_200),
    };
    store.put_handover(&repo.did, ho.clone()).await.unwrap();
    assert_eq!(store.get_handover(&repo.did).await.unwrap(), Some(ho));

    // 3. Storage usage: active packs + ATProto blobs + LFS objects.
    let oid_keep = Oid::from_hex(&"a".repeat(40)).unwrap();
    let oid_orphan = Oid::from_hex(&"b".repeat(40)).unwrap();
    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: oid_keep },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "l0-a".into(),
                        level: 0,
                        byte_size: 1_000,
                        object_count: 2,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 100,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![
                            PackLocation {
                                oid: oid_keep,
                                kind: ObjectKind::Blob,
                                pack_id: "l0-a".into(),
                                pack_offset: 12,
                                compressed_len: 50,
                                uncompressed_len: 100,
                                delta_base: None,
                            },
                            PackLocation {
                                oid: oid_orphan,
                                kind: ObjectKind::Blob,
                                pack_id: "l0-a".into(),
                                pack_offset: 62,
                                compressed_len: 50,
                                uncompressed_len: 100,
                                delta_base: None,
                            },
                        ],
                        commits: Vec::new(),
                    },
                }),
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    let blob_cid = BlobCid::from_bytes(b"atproto-blob");
    store
        .register_blob(
            &repo.did,
            StoredBlobMeta {
                cid: blob_cid,
                mime_type: "application/octet-stream".into(),
                size: 250,
                rev: None,
                created_at_secs: 100,
            },
        )
        .await
        .unwrap();
    let lfs_oid = Sha256Digest::from_hex(&"1".repeat(64)).unwrap();
    store
        .record_lfs_object(&repo.did, &lfs_oid, 4_000)
        .await
        .unwrap();
    let usage = store.storage_usage(&repo.did).await.unwrap();
    assert_eq!(usage.pack_bytes, 1_000);
    assert_eq!(usage.blob_bytes, 250);
    assert_eq!(usage.lfs_bytes, 4_000);
    assert_eq!(usage.total_bytes(), 5_250);

    // 4. Atomic compaction swap + due schedule + retired pack GC helpers.
    store.schedule_compaction(&repo.did, 0).await.unwrap();
    assert!(
        store
            .take_due_compaction(&repo.did, SystemClock.now_unix_seconds() + 10)
            .await
            .unwrap()
    );
    assert!(
        !store
            .take_due_compaction(&repo.did, SystemClock.now_unix_seconds() + 10)
            .await
            .unwrap()
    );

    store
        .apply_compaction(
            &repo.did,
            CompactionSwapTx {
                new_pack: PackMeta {
                    pack_id: "l1-compacted".into(),
                    level: 1,
                    byte_size: 400,
                    object_count: 1,
                    inline_bytes: Some(Bytes::from_static(b"PACK-L1")),
                    state: PackState::Active,
                    created_at_secs: 200,
                    clean: false,
                },
                objects: CompactionIndex::Inline {
                    objects: vec![PackLocation {
                        oid: oid_keep,
                        kind: ObjectKind::Blob,
                        pack_id: "l1-compacted".into(),
                        pack_offset: 12,
                        compressed_len: 40,
                        uncompressed_len: 100,
                        delta_base: None,
                    }],
                },
                retire_pack_ids: vec!["l0-a".into()],
                retiring_at: UnixSeconds::new(1_700_000_900),
            },
        )
        .await
        .unwrap();

    // Storage usage now reflects only active L1 pack (400), not retired L0.
    assert_eq!(
        store.storage_usage(&repo.did).await.unwrap().pack_bytes,
        400
    );
    let locs = store
        .lookup_objects(&repo.did, &[oid_keep, oid_orphan], 0)
        .await
        .unwrap();
    assert_eq!(locs.len(), 1);
    assert_eq!(locs[0].oid, oid_keep);
    assert_eq!(locs[0].pack_id, "l1-compacted");

    // Expired retired pack discovery + permanent deletion.
    assert!(
        store
            .expired_retiring_packs(&repo.did, 1_700_000_899)
            .await
            .unwrap()
            .is_empty()
    );
    let expired = store
        .expired_retiring_packs(&repo.did, 1_700_000_900)
        .await
        .unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].pack_id, "l0-a");
    assert_eq!(
        store
            .delete_retired_packs(&repo.did, vec!["l0-a".into()])
            .await
            .unwrap(),
        1
    );
    assert_eq!(store.list_packs(&repo.did).await.unwrap().len(), 1);

    // Native SQLite store inherits default Unsupported for snapshot staging and
    // rejects unresolved staged pack indexes.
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
                            created_at_secs: 200,
                            clean: false,
                        },
                        index: PackIndex::Staged {
                            index_key: "staging/indexes/staged-1.ndjson".into(),
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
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
                        created_at_secs: 200,
                        clean: false,
                    },
                    objects: CompactionIndex::Staged {
                        index_key: "staging/indexes/l1-staged.ndjson".into(),
                    },
                    retire_pack_ids: Vec::new(),
                    retiring_at: UnixSeconds::new(1_700_001_000),
                },
            )
            .await,
        Err(PortError::Unsupported(_))
    ));
}

#[test]
fn map_sql_distinguishes_unique_and_pk_from_other_constraints() {
    use rusqlite::Connection;

    use crate::storage::sqlite_util::map_sql;

    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE sample (id INTEGER PRIMARY KEY, val TEXT NOT NULL CHECK (val != 'bad'));",
    )
    .unwrap();
    conn.execute("INSERT INTO sample (id, val) VALUES (1, 'ok')", [])
        .unwrap();

    let pk_err = conn
        .execute("INSERT INTO sample (id, val) VALUES (1, 'dup')", [])
        .unwrap_err();
    assert!(matches!(map_sql(pk_err), PortError::AlreadyExists(_)));

    let not_null_err = conn
        .execute("INSERT INTO sample (id, val) VALUES (2, NULL)", [])
        .unwrap_err();
    assert!(matches!(map_sql(not_null_err), PortError::Internal(_)));

    let check_err = conn
        .execute("INSERT INTO sample (id, val) VALUES (3, 'bad')", [])
        .unwrap_err();
    assert!(matches!(map_sql(check_err), PortError::Internal(_)));
}

#[tokio::test]
async fn outbox_deletes_delivered_public_rows_backs_off_retries_and_prunes_private_window() {
    use prusik_sqlite::repo::atproto::EXPORT_FRAME_WINDOW;
    use rusqlite::{Connection, params};

    let t0: i64 = 1_700_000_000;
    let clock = Arc::new(ManualClock::new((t0 as u64) * 1_000_000));
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path())
        .unwrap()
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let repo = sample_repo("did:plc:outboxbehavior");
    store.create_repo(repo.clone()).await.unwrap();

    let dummy_cid = RecordCid::from_dag_cbor(b"commit");
    let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
    let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
    let mk_commit = |rev: Tid| SignedAtCommit {
        head: CommitHead {
            cid: dummy_cid,
            rev,
            data_cid: dummy_cid,
        },
        commit_bytes: Bytes::from_static(b"commit"),
    };

    for rev in [rev1, rev2] {
        store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: Vec::new(),
                    at_commit: mk_commit(rev),
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev,
                        visibility: Visibility::Public,
                        frame: Bytes::from_static(b"car-blob-payload"),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();
    }

    // 1. Exponential backoff on delivery failure filters outbox_pending by
    //    `next_retry_at <= now` and caps at 3,600s.
    let now = clock.now_unix_seconds();
    let (a1, next1) = store
        .record_outbox_failure(&repo.did, rev1, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a1, 1);
    assert_eq!(next1, now + 2);

    // rev1 is deferred into the future so outbox_pending only returns rev2.
    let pending_now = store.outbox_pending(&repo.did, 10).await.unwrap();
    assert_eq!(pending_now.len(), 1);
    assert_eq!(pending_now[0].rev, rev2);

    // Further failures back off 4s, 8s, ..., capped at 3600s.
    let (a2, next2) = store
        .record_outbox_failure(&repo.did, rev1, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(a2, 2);
    assert_eq!(next2, now + 4);

    let mut last_next = next2;
    for _ in 0..12 {
        let (_, next_at) = store
            .record_outbox_failure(&repo.did, rev1, now)
            .await
            .unwrap()
            .unwrap();
        last_next = next_at;
    }
    assert_eq!(last_next, now + 3_600);

    // Once the store clock reaches `next_retry_at`, rev1 becomes eligible
    // again.
    clock.advance_secs(3_599);
    let before = store.outbox_pending(&repo.did, 10).await.unwrap();
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].rev, rev2);

    clock.advance_secs(1);
    let at_due = store.outbox_pending(&repo.did, 10).await.unwrap();
    assert_eq!(at_due.len(), 2);
    assert_eq!(at_due[0].rev, rev1);
    assert_eq!(at_due[0].attempts, 14);
    assert_eq!(at_due[1].rev, rev2);

    let repo_db_path = dir
        .path()
        .join("repos")
        .join(format!("{}.sqlite", sanitize_did(&repo.did)));

    // 2. `mark_outbox_delivered` physically DELETES delivered public rows.
    store.mark_outbox_delivered(&repo.did, &rev1).await.unwrap();
    store.mark_outbox_delivered(&repo.did, &rev2).await.unwrap();
    {
        let conn = Connection::open(&repo_db_path).unwrap();
        let remaining_pub: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM outbox WHERE visibility = 'public'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            remaining_pub, 0,
            "delivered public outbox rows must be physically deleted"
        );
    }

    // 3. Private outbox rows exceeding `EXPORT_FRAME_WINDOW` (5,000) are pruned
    //    to the newest 5,000 entries.
    let overflow = 5usize;
    let total_seed = EXPORT_FRAME_WINDOW + overflow;
    let base_micros: u64 = 1_700_001_000_000_000;
    {
        let mut conn = Connection::open(&repo_db_path).unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) \
                     VALUES (?1, 'private', ?2, 0, 0, 0, 100)",
                )
                .unwrap();
            for i in 0..(total_seed - 1) {
                let tid = Tid::from_parts(base_micros + i as u64, 1).unwrap();
                stmt.execute(params![tid.as_str(), b"p".as_slice()])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    // Committing one more private op triggers pruning down to
    // EXPORT_FRAME_WINDOW.
    let newest_priv = Tid::from_parts(base_micros + (total_seed - 1) as u64, 1).unwrap();
    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: Vec::new(),
                at_commit: mk_commit(newest_priv),
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev: newest_priv,
                    visibility: Visibility::Private,
                    frame: Bytes::from_static(b"newest"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: 0,
                }),
            },
        )
        .await
        .unwrap();

    let expected_oldest = Tid::from_parts(base_micros + overflow as u64, 1).unwrap();
    {
        let conn = Connection::open(&repo_db_path).unwrap();
        let (priv_count, min_rev, max_rev): (i64, String, String) = conn
            .query_row(
                "SELECT COUNT(*), MIN(rev), MAX(rev) FROM outbox WHERE visibility = 'private'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(priv_count as usize, EXPORT_FRAME_WINDOW);
        assert_eq!(min_rev, expected_oldest.as_str());
        assert_eq!(max_rev, newest_priv.as_str());
    }
}

#[tokio::test]
async fn lru_connection_pool_evicts_idle_repos_and_reopens_cleanly_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open_with_max_repos(dir.path(), 2).unwrap();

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

    // Re-reading evicted earlier repos seamlessly re-opens from disk with
    // intact metadata while maintaining the LRU cap.
    for repo in &repos {
        let loaded = store.get_repo(&repo.did).await.unwrap().unwrap();
        assert_eq!(loaded.did, repo.did);
        assert_eq!(loaded.name, repo.name);
        assert!(store.open_connection_count() <= 2);
    }
    assert_eq!(store.open_connection_count(), 2);
}

#[tokio::test]
async fn list_record_cids_and_list_pack_headers_omit_payload_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:fastmeta");
    store.create_repo(repo.clone()).await.unwrap();

    // Missing repo returns empty Vec for list_record_cids.
    let missing = RepoDid::new("did:plc:doesnotexist").unwrap();
    assert!(store.list_record_cids(&missing).await.unwrap().is_empty());

    let col_a = RecordCollection::new("org.tangled.repo.issue").unwrap();
    let col_b = RecordCollection::new("org.tangled.repo.pull").unwrap();
    let rk_1 = RecordRkey::new("3k2a111111111").unwrap();
    let rk_2 = RecordRkey::new("3k2a222222222").unwrap();
    let body_1 = Bytes::from(vec![0xAB; 4096]);
    let body_2 = Bytes::from(vec![0xCD; 8192]);
    let cid_1 = RecordCid::from_dag_cbor(&body_1);
    let cid_2 = RecordCid::from_dag_cbor(&body_2);
    let head_cid = RecordCid::from_dag_cbor(b"commit-head");
    let rev = Tid::from_parts(1_700_000_000_123_456, 1).unwrap();

    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![
                    RecordWrite {
                        collection: col_b.clone(),
                        rkey: rk_2.clone(),
                        swap: SwapCondition::MustNotExist,
                        kind: RecordWriteKind::Put {
                            cid: cid_2,
                            body: body_2,
                        },
                        social: None,
                        version: None,
                    },
                    RecordWrite {
                        collection: col_a.clone(),
                        rkey: rk_1.clone(),
                        swap: SwapCondition::MustNotExist,
                        kind: RecordWriteKind::Put {
                            cid: cid_1,
                            body: body_1,
                        },
                        social: None,
                        version: None,
                    },
                ],
                at_commit: SignedAtCommit {
                    head: CommitHead {
                        cid: head_cid,
                        rev,
                        data_cid: head_cid,
                    },
                    commit_bytes: Bytes::from_static(b"commit-head"),
                },
                outbox: None,
            },
        )
        .await
        .unwrap();

    let cids = store.list_record_cids(&repo.did).await.unwrap();
    assert_eq!(cids.len(), 2);
    assert_eq!(cids[0].collection, col_a);
    assert_eq!(cids[0].rkey, rk_1);
    assert_eq!(cids[0].cid, cid_1);
    assert_eq!(cids[1].collection, col_b);
    assert_eq!(cids[1].rkey, rk_2);
    assert_eq!(cids[1].cid, cid_2);

    // Seed both an inline pack (with inline_bytes) and a remote retiring pack.
    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: Vec::new(),
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "inline-pack-1".into(),
                        level: 0,
                        byte_size: 128,
                        object_count: 3,
                        inline_bytes: Some(Bytes::from(vec![0x55; 128])),
                        state: PackState::Active,
                        created_at_secs: 100,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: Vec::new(),
                        commits: Vec::new(),
                    },
                }),
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();
    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: Vec::new(),
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "remote-pack-2".into(),
                        level: 1,
                        byte_size: 2048,
                        object_count: 10,
                        inline_bytes: None,
                        state: PackState::Retiring {
                            retiring_at_secs: 999,
                        },
                        created_at_secs: 200,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: Vec::new(),
                        commits: Vec::new(),
                    },
                }),
                record_writes: Vec::new(),
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    let full_packs = store.list_packs(&repo.did).await.unwrap();
    assert_eq!(full_packs.len(), 2);
    assert!(full_packs[0].inline_bytes.is_some());

    let headers = store.list_pack_headers(&repo.did).await.unwrap();
    assert_eq!(headers.len(), 2);
    assert_eq!(headers[0].pack_id, "inline-pack-1");
    assert_eq!(headers[0].level, 0);
    assert_eq!(headers[0].byte_size, 128);
    assert_eq!(headers[0].object_count, 3);
    assert_eq!(headers[0].state, PackState::Active);
    assert_eq!(headers[0].created_at_secs, 100);
    assert!(
        headers[0].inline_bytes.is_none(),
        "list_pack_headers must omit inline_bytes"
    );

    assert_eq!(headers[1].pack_id, "remote-pack-2");
    assert_eq!(headers[1].level, 1);
    assert_eq!(headers[1].byte_size, 2048);
    assert_eq!(headers[1].object_count, 10);
    assert_eq!(
        headers[1].state,
        PackState::Retiring {
            retiring_at_secs: 999
        }
    );
    assert_eq!(headers[1].created_at_secs, 200);
    assert!(headers[1].inline_bytes.is_none());
}

#[tokio::test]
async fn repo_live_v1_to_v2_migration_and_rollback_safety() {
    use prusik_sqlite::migrations::REPO_MIGRATIONS;
    use prusik_sqlite::session::apply_migrations;

    use crate::storage::sqlite_util::RusqliteSession;

    let dir = tempfile::tempdir().unwrap();
    let repo = sample_repo("did:plc:livev1tov2repo");
    let repos_dir = dir.path().join("repos");
    std::fs::create_dir_all(&repos_dir).unwrap();
    let db_path = repos_dir.join(format!("{}.sqlite", sanitize_did(&repo.did)));

    // 1. Seed a real v1 repo database (`0001_init.sql` only) containing an
    //    existing repo row and a git ref.
    let oid = Oid::from_hex(&"c".repeat(40)).unwrap();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let now = SystemClock.now_unix_seconds();
        apply_migrations(&RusqliteSession::new(&conn), &[REPO_MIGRATIONS[0]], now).unwrap();
        conn.execute(
            "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) \
             VALUES (1, ?1, ?2, ?3, ?4, 'sha1', 'public', 'anyone', 'main', 'v1 repo', 1700000000)",
            rusqlite::params![
                repo.did.as_str(),
                repo.owner.as_str(),
                repo.rkey.as_str(),
                repo.name.as_str(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO git_refs (name, oid, updated_at) VALUES ('refs/heads/main', ?1, 1700000000)",
            rusqlite::params![oid.as_bytes()],
        )
        .unwrap();
    }

    // Opening via `SqliteRepoMetaStore::open` upgrades v1 -> v2 cleanly in
    // place, preserving existing data and enabling `record_versions`.
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let loaded = store.get_repo(&repo.did).await.unwrap().unwrap();
    assert_eq!(loaded.did, repo.did);
    assert_eq!(loaded.description.as_deref(), Some("v1 repo"));
    assert_eq!(
        store
            .list_refs(&repo.did)
            .await
            .unwrap()
            .refs
            .get(&RefName::new("refs/heads/main").unwrap()),
        Some(&oid)
    );

    // Write and query `record_versions` + `historical_record_blocks` on the
    // upgraded database.
    let col = RecordCollection::new("org.tangled.repo.manifest").unwrap();
    let rkey = RecordRkey::self_key();
    let body_v1 = Bytes::from_static(b"migrated-v1-body");
    let cid_v1 = RecordCid::from_dag_cbor(&body_v1);
    let head_cid = RecordCid::from_dag_cbor(b"commit-head");
    let rev = Tid::from_parts(1_700_000_200_000_000, 1).unwrap();
    store
        .commit_records(
            &repo.did,
            RecordCommitTx {
                writes: vec![RecordWrite {
                    collection: col.clone(),
                    rkey: rkey.clone(),
                    swap: SwapCondition::Any,
                    kind: RecordWriteKind::Put {
                        cid: cid_v1,
                        body: body_v1.clone(),
                    },
                    social: None,
                    version: Some(prusik_ports::RecordVersionWrite {
                        change_id: "1111111111111111111111111111111111111111".into(),
                        editor: repo.owner.clone(),
                        created_at: "2026-12-30T10:00:00Z".into(),
                    }),
                }],
                at_commit: SignedAtCommit {
                    head: CommitHead {
                        cid: head_cid,
                        rev,
                        data_cid: head_cid,
                    },
                    commit_bytes: Bytes::from_static(b"head"),
                },
                outbox: None,
            },
        )
        .await
        .unwrap();

    let page = store
        .list_record_versions(
            &repo.did,
            prusik_ports::ListRecordVersionsQuery {
                collection: col,
                rkey,
                limit: 10,
                offset: 0,
                newest_first: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.versions[0].cid, Some(cid_v1));
    let blocks = store
        .historical_record_blocks(&repo.did, &[cid_v1])
        .await
        .unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].body, body_v1);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let versions: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT version FROM _schema_migrations ORDER BY version ASC")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(versions, vec![1, 2, 3]);

    // 2. `apply_migrations` skips already-applied versions and rolls back a
    //    failing migration atomically.
    let upgrade_conn = rusqlite::Connection::open_in_memory().unwrap();
    let upgrade_session = RusqliteSession::new(&upgrade_conn);
    let now = SystemClock.now_unix_seconds();
    apply_migrations(
        &upgrade_session,
        &[(1, "CREATE TABLE items (id INTEGER PRIMARY KEY);")],
        now,
    )
    .unwrap();
    upgrade_conn
        .execute("INSERT INTO items (id) VALUES (42)", [])
        .unwrap();

    apply_migrations(
        &upgrade_session,
        &[
            (1, "THIS SQL MUST NOT EXECUTE;"),
            (
                2,
                "ALTER TABLE items ADD COLUMN label TEXT NOT NULL DEFAULT 'v2';",
            ),
        ],
        now,
    )
    .unwrap();
    let label: String = upgrade_conn
        .query_row("SELECT label FROM items WHERE id = 42", [], |r| r.get(0))
        .unwrap();
    assert_eq!(label, "v2");

    let err = apply_migrations(
        &upgrade_session,
        &[
            (1, "THIS SQL MUST NOT EXECUTE;"),
            (2, "THIS SQL MUST NOT EXECUTE;"),
            (
                3,
                "CREATE TABLE partial_table (id INTEGER); INVALID SYNTAX HERE;",
            ),
        ],
        now,
    );
    assert!(err.is_err());

    let applied_versions: Vec<i64> = {
        let mut stmt = upgrade_conn
            .prepare("SELECT version FROM _schema_migrations ORDER BY version ASC")
            .unwrap();
        stmt.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(applied_versions, vec![1, 2]);
    let partial_exists: bool = upgrade_conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'partial_table')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        !partial_exists,
        "failed migration must roll back atomically"
    );
}

#[tokio::test]
async fn sqlite_prefetch_commit_graph_and_lookup_objects() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:sqlitebatch0000000001");
    store.create_repo(repo.clone()).await.unwrap();

    let oid_n = |n: u8| Oid::from_bytes(&[n; 20]).unwrap();
    let tree_oid = oid_n(0xaa);
    let commits: Vec<CommitRow> = (1..=5u8)
        .map(|i| CommitRow {
            oid: oid_n(i),
            tree_oid,
            parents: if i == 1 { vec![] } else { vec![oid_n(i - 1)] },
            author_time: 1_700_000_000 + i64::from(i) * 10,
            committer_time: 1_700_000_000 + i64::from(i) * 10,
            author_line: "Alice <alice@example.test>".into(),
            summary: format!("commit {i}"),
        })
        .collect();

    // 3-hop delta chain: 0x33 -> 0x32 -> 0x31 -> 0x30 (base)
    let objects = vec![
        PackLocation {
            oid: oid_n(0x30),
            kind: ObjectKind::Blob,
            pack_id: "p1".into(),
            pack_offset: 12,
            compressed_len: 20,
            uncompressed_len: 30,
            delta_base: None,
        },
        PackLocation {
            oid: oid_n(0x31),
            kind: ObjectKind::Blob,
            pack_id: "p1".into(),
            pack_offset: 32,
            compressed_len: 16,
            uncompressed_len: 34,
            delta_base: Some(oid_n(0x30)),
        },
        PackLocation {
            oid: oid_n(0x32),
            kind: ObjectKind::Blob,
            pack_id: "p1".into(),
            pack_offset: 48,
            compressed_len: 16,
            uncompressed_len: 38,
            delta_base: Some(oid_n(0x31)),
        },
        PackLocation {
            oid: oid_n(0x33),
            kind: ObjectKind::Blob,
            pack_id: "p1".into(),
            pack_offset: 64,
            compressed_len: 16,
            uncompressed_len: 42,
            delta_base: Some(oid_n(0x32)),
        },
    ];

    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: oid_n(5) },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "p1".into(),
                        level: 0,
                        byte_size: 256,
                        object_count: 4,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_700_000_100,
                        clean: false,
                    },
                    index: PackIndex::Inline { objects, commits },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // 1. `prefetch_commit_graph` walks the full chain and honors `stop_at` and
    //    `limit`.
    let full = store
        .prefetch_commit_graph(&repo.did, &[oid_n(5)], &[], 100)
        .await
        .unwrap();
    let full_oids: Vec<Oid> = full.into_iter().map(|c| c.oid).collect();
    assert_eq!(
        full_oids,
        vec![oid_n(5), oid_n(4), oid_n(3), oid_n(2), oid_n(1)]
    );

    let stopped = store
        .prefetch_commit_graph(&repo.did, &[oid_n(5)], &[oid_n(3)], 100)
        .await
        .unwrap();
    let stopped_oids: Vec<Oid> = stopped.into_iter().map(|c| c.oid).collect();
    assert_eq!(stopped_oids, vec![oid_n(5), oid_n(4), oid_n(3)]);

    let capped = store
        .prefetch_commit_graph(&repo.did, &[oid_n(5)], &[], 2)
        .await
        .unwrap();
    assert_eq!(capped.len(), 2);

    // 2. `lookup_objects` batches via `json_each` + `unhex`, follows transitive
    //    `delta_base` chains, honors `max_delta_depth`, and ignores missing
    //    OIDs.
    let direct = store
        .lookup_objects(&repo.did, &[oid_n(0x33), oid_n(0x30), oid_n(0xff)], 0)
        .await
        .unwrap();
    let mut direct_oids: Vec<Oid> = direct.into_iter().map(|l| l.oid).collect();
    direct_oids.sort_unstable();
    assert_eq!(direct_oids, vec![oid_n(0x30), oid_n(0x33)]);

    let chain = store
        .lookup_objects(&repo.did, &[oid_n(0x33), oid_n(0xff)], 10)
        .await
        .unwrap();
    let mut chain_oids: Vec<Oid> = chain.into_iter().map(|l| l.oid).collect();
    chain_oids.sort_unstable();
    assert_eq!(
        chain_oids,
        vec![oid_n(0x30), oid_n(0x31), oid_n(0x32), oid_n(0x33)]
    );

    let depth_capped = store
        .lookup_objects(&repo.did, &[oid_n(0x33)], 1)
        .await
        .unwrap();
    let mut capped_oids: Vec<Oid> = depth_capped.into_iter().map(|l| l.oid).collect();
    capped_oids.sort_unstable();
    assert_eq!(capped_oids, vec![oid_n(0x32), oid_n(0x33)]);

    // 2b. `commit_push` upgrades an existing delta row when a full object
    //     arrives, but never downgrades an existing full object to a delta.
    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "p2-full".into(),
                        level: 0,
                        byte_size: 128,
                        object_count: 2,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_700_000_110,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![
                            // Full object supersedes prior delta row for 0x31:
                            PackLocation {
                                oid: oid_n(0x31),
                                kind: ObjectKind::Blob,
                                pack_id: "p2-full".into(),
                                pack_offset: 12,
                                compressed_len: 30,
                                uncompressed_len: 34,
                                delta_base: None,
                            },
                            // Delta row must NOT overwrite existing full row
                            // for 0x30:
                            PackLocation {
                                oid: oid_n(0x30),
                                kind: ObjectKind::Blob,
                                pack_id: "p2-full".into(),
                                pack_offset: 42,
                                compressed_len: 10,
                                uncompressed_len: 30,
                                delta_base: Some(oid_n(0x31)),
                            },
                        ],
                        commits: vec![],
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();
    let upgraded = store
        .lookup_objects(&repo.did, &[oid_n(0x30), oid_n(0x31)], 0)
        .await
        .unwrap();
    let loc_30 = upgraded.iter().find(|l| l.oid == oid_n(0x30)).unwrap();
    let loc_31 = upgraded.iter().find(|l| l.oid == oid_n(0x31)).unwrap();
    assert_eq!(loc_30.pack_id, "p1");
    assert_eq!(loc_30.delta_base, None);
    assert_eq!(loc_31.pack_id, "p2-full");
    assert_eq!(loc_31.delta_base, None);

    // 3. `list_record_versions` + `historical_record_blocks` on native SQLite.
    let col = RecordCollection::new("org.tangled.repo.manifest").unwrap();
    let rkey = RecordRkey::self_key();
    let body_v1 = Bytes::from_static(b"cbor-v1");
    let body_v2 = Bytes::from_static(b"cbor-v2");
    let cid_v1 = RecordCid::from_dag_cbor(&body_v1);
    let cid_v2 = RecordCid::from_dag_cbor(&body_v2);
    let head_cid = RecordCid::from_dag_cbor(b"commit-head");
    let commit_rev1 = Tid::from_parts(1_700_000_200_000_000, 1).unwrap();
    let commit_rev2 = Tid::from_parts(1_700_000_201_000_000, 1).unwrap();
    let commit_rev3 = Tid::from_parts(1_700_000_202_000_000, 1).unwrap();

    for (rev, kind, cid_opt, change_id, ts) in [
        (
            commit_rev1,
            RecordWriteKind::Put {
                cid: cid_v1,
                body: body_v1.clone(),
            },
            Some(cid_v1),
            "1111111111111111111111111111111111111111",
            "2026-12-30T10:00:00Z",
        ),
        (
            commit_rev2,
            RecordWriteKind::Put {
                cid: cid_v2,
                body: body_v2.clone(),
            },
            Some(cid_v2),
            "2222222222222222222222222222222222222222",
            "2026-12-30T10:01:00Z",
        ),
        (
            commit_rev3,
            RecordWriteKind::Delete,
            None,
            "3333333333333333333333333333333333333333",
            "2026-12-30T10:02:00Z",
        ),
    ] {
        let _ = cid_opt;
        store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![RecordWrite {
                        collection: col.clone(),
                        rkey: rkey.clone(),
                        swap: SwapCondition::Any,
                        kind,
                        social: None,
                        version: Some(prusik_ports::RecordVersionWrite {
                            change_id: change_id.into(),
                            editor: repo.owner.clone(),
                            created_at: ts.into(),
                        }),
                    }],
                    at_commit: SignedAtCommit {
                        head: CommitHead {
                            cid: head_cid,
                            rev,
                            data_cid: head_cid,
                        },
                        commit_bytes: Bytes::from_static(b"head"),
                    },
                    outbox: None,
                },
            )
            .await
            .unwrap();
    }

    let page_asc = store
        .list_record_versions(
            &repo.did,
            prusik_ports::ListRecordVersionsQuery {
                collection: col.clone(),
                rkey: rkey.clone(),
                limit: 2,
                offset: 0,
                newest_first: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(page_asc.total, 3);
    assert_eq!(page_asc.versions.len(), 2);
    assert_eq!(page_asc.versions[0].cid, Some(cid_v1));
    assert_eq!(page_asc.versions[1].cid, Some(cid_v2));

    let page_desc = store
        .list_record_versions(
            &repo.did,
            prusik_ports::ListRecordVersionsQuery {
                collection: col,
                rkey,
                limit: 1,
                offset: 0,
                newest_first: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(page_desc.total, 3);
    assert_eq!(page_desc.versions[0].cid, None);
    assert_eq!(
        page_desc.versions[0].change_id,
        "3333333333333333333333333333333333333333"
    );

    let blocks = store
        .historical_record_blocks(&repo.did, &[cid_v1, cid_v2])
        .await
        .unwrap();
    assert_eq!(blocks.len(), 2);
    assert!(blocks.iter().any(|b| b.cid == cid_v1 && b.body == body_v1));
    assert!(blocks.iter().any(|b| b.cid == cid_v2 && b.body == body_v2));
}

#[tokio::test]
async fn sqlite_lfs_objects_lookup_list_delete_and_large_batch() {
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
    let repo = sample_repo("did:plc:sqlitelfs000000000001");
    let missing_repo = RepoDid::new("did:plc:sqlitelfsmissing0001").unwrap();
    store.create_repo(repo.clone()).await.unwrap();

    // Empty table and empty input slices return clean empty results.
    assert!(store.list_lfs_objects(&repo.did).await.unwrap().is_empty());
    assert!(
        store
            .lookup_lfs_objects(&repo.did, &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.delete_lfs_objects(&repo.did, &[]).await.unwrap(), 0);

    // Record 150 distinct LFS objects (> 100 to exercise SQLite `json_each`
    // batching).
    let oids: Vec<Sha256Digest> = (0..150u32)
        .map(|i| Sha256Digest::hash(format!("lfs-payload-{i:04}").as_bytes()))
        .collect();
    let mut expected_total_bytes = 0u64;
    for (idx, oid) in oids.iter().enumerate() {
        let size = 1_000 + idx as u64;
        expected_total_bytes += size;
        store.record_lfs_object(&repo.did, oid, size).await.unwrap();
    }
    assert_eq!(
        store.storage_usage(&repo.did).await.unwrap().lfs_bytes,
        expected_total_bytes
    );

    // Partial hit + duplicate OIDs in `lookup_lfs_objects`.
    let missing_oid = Sha256Digest::hash(b"not-recorded-in-sqlite");
    let partial = store
        .lookup_lfs_objects(&repo.did, &[oids[0], missing_oid, oids[0], oids[149]])
        .await
        .unwrap();
    assert_eq!(partial.len(), 2);
    assert_eq!(partial.get(&oids[0]), Some(&1_000));
    assert_eq!(partial.get(&oids[149]), Some(&1_149));

    // Full >100 OID lookup via single `json_each` query returns every object.
    let mut bulk_query = oids.clone();
    bulk_query.push(missing_oid);
    let bulk_found = store
        .lookup_lfs_objects(&repo.did, &bulk_query)
        .await
        .unwrap();
    assert_eq!(bulk_found.len(), 150);
    for (idx, oid) in oids.iter().enumerate() {
        assert_eq!(bulk_found.get(oid), Some(&(1_000 + idx as u64)));
    }

    // Verify `list_lfs_objects` orders by `created_at ASC, oid ASC` by giving
    // `oids[5]` an earlier timestamp and `oids[6]` a later timestamp directly
    // in SQLite.
    let db_path = dir
        .path()
        .join("repos")
        .join(format!("{}.sqlite", sanitize_did(&repo.did)));
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE lfs_objects SET created_at = 100 WHERE oid = ?1",
            rusqlite::params![oids[5].to_hex()],
        )
        .unwrap();
        conn.execute(
            "UPDATE lfs_objects SET created_at = 9_999_999_999 WHERE oid = ?1",
            rusqlite::params![oids[6].to_hex()],
        )
        .unwrap();
    }
    let listed = store.list_lfs_objects(&repo.did).await.unwrap();
    assert_eq!(listed.len(), 150);
    assert_eq!(listed[0].oid, oids[5]);
    assert_eq!(listed[0].size, 1_005);
    assert_eq!(listed[0].created_at, UnixSeconds::new(100));
    assert_eq!(listed[149].oid, oids[6]);
    assert_eq!(listed[149].size, 1_006);
    assert_eq!(listed[149].created_at, UnixSeconds::new(9_999_999_999));
    for pair in listed.windows(2) {
        let a = (pair[0].created_at.get(), pair[0].oid.to_hex());
        let b = (pair[1].created_at.get(), pair[1].oid.to_hex());
        assert!(a < b, "expected created_at ASC, oid ASC: {a:?} vs {b:?}");
    }

    // Delete 120 OIDs (plus duplicates and a missing OID) via single
    // `json_each` DELETE.
    let mut to_delete: Vec<Sha256Digest> = oids[..120].to_vec();
    to_delete.push(oids[0]);
    to_delete.push(missing_oid);
    let deleted = store
        .delete_lfs_objects(&repo.did, &to_delete)
        .await
        .unwrap();
    assert_eq!(deleted, 120);

    let remaining = store.list_lfs_objects(&repo.did).await.unwrap();
    assert_eq!(remaining.len(), 30);
    let expected_remaining_bytes: u64 = (120..150u64).map(|i| 1_000 + i).sum();
    assert_eq!(
        store.storage_usage(&repo.did).await.unwrap().lfs_bytes,
        expected_remaining_bytes
    );

    // Deleting the same OIDs again is idempotent and returns 0.
    assert_eq!(
        store
            .delete_lfs_objects(&repo.did, &oids[..10])
            .await
            .unwrap(),
        0
    );

    // Missing repo returns `PortError::NotFound` for all LFS methods.
    assert!(matches!(
        store.lookup_lfs_objects(&missing_repo, &[oids[0]]).await,
        Err(PortError::NotFound(_))
    ));
    assert!(matches!(
        store.lookup_lfs_objects(&missing_repo, &[]).await,
        Err(PortError::NotFound(_))
    ));
    assert!(matches!(
        store.list_lfs_objects(&missing_repo).await,
        Err(PortError::NotFound(_))
    ));
    assert!(matches!(
        store.delete_lfs_objects(&missing_repo, &[oids[0]]).await,
        Err(PortError::NotFound(_))
    ));
}

#[tokio::test]
async fn max_numeric_social_rkey_filters_numeric_range_and_retains_erased_rows() {
    let store = SqliteRepoMetaStore::in_memory();
    let repo = sample_repo("did:plc:socialmaxrkey");
    store.create_repo(repo.clone()).await.unwrap();

    let ticket_col = RecordCollection::new("org.tangled.track.ticket").unwrap();
    let comment_col = RecordCollection::new("org.tangled.track.comment").unwrap();
    let missing_repo = RepoDid::new("did:plc:missingrkeyrepo").unwrap();

    // Empty collection and missing repo both return 0.
    assert_eq!(
        store
            .max_numeric_social_rkey(&repo.did, &ticket_col)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .max_numeric_social_rkey(&missing_repo, &ticket_col)
            .await
            .unwrap(),
        0
    );

    let mk_write = |col: &RecordCollection, rkey: &str, erased: bool| {
        let body = encode(&Ipld::String(rkey.into())).unwrap();
        let cid = RecordCid::from_dag_cbor(&body);
        RecordWrite {
            collection: col.clone(),
            rkey: RecordRkey::new(rkey).unwrap(),
            swap: SwapCondition::Any,
            kind: RecordWriteKind::Put {
                cid,
                body: Bytes::from(body),
            },
            social: Some(SocialRecordMeta {
                author: repo.owner.clone(),
                parent: None,
                erased,
            }),
            version: None,
        }
    };

    let commit_with_writes = |writes: Vec<RecordWrite>, ts: u64| {
        let rev = Tid::from_parts(ts, 1).unwrap();
        let dummy = RecordCid::from_dag_cbor(format!("head-{ts}").as_bytes());
        RecordCommitTx {
            writes,
            at_commit: SignedAtCommit {
                head: CommitHead {
                    cid: dummy,
                    rev,
                    data_cid: dummy,
                },
                commit_bytes: Bytes::from_static(b"c"),
            },
            outbox: None,
        }
    };

    store
        .commit_records(
            &repo.did,
            commit_with_writes(
                vec![
                    mk_write(&ticket_col, "0", false),
                    mk_write(&ticket_col, "2", false),
                    mk_write(&ticket_col, "10", false),
                    mk_write(&ticket_col, "15", true), // soft-erased row still counts!
                    mk_write(&ticket_col, "3lubrptx57d10", false), // non-numeric TID ignored
                    mk_write(&ticket_col, "99abc", false), // mixed alphanumeric ignored
                    mk_write(&ticket_col, "4294967296", false), // > u32::MAX ignored
                    mk_write(&comment_col, "999", false), // other collection ignored
                ],
                1_700_000_000_000_001,
            ),
        )
        .await
        .unwrap();

    // Numeric order (15 > 10 > 2), not lexicographic ("2" > "15"), and includes
    // erased=true.
    assert_eq!(
        store
            .max_numeric_social_rkey(&repo.did, &ticket_col)
            .await
            .unwrap(),
        15
    );
    assert_eq!(
        store
            .max_numeric_social_rkey(&repo.did, &comment_col)
            .await
            .unwrap(),
        999
    );

    // Exact u32::MAX (4294967295) is included.
    store
        .commit_records(
            &repo.did,
            commit_with_writes(
                vec![mk_write(&ticket_col, "4294967295", false)],
                1_700_000_000_000_002,
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .max_numeric_social_rkey(&repo.did, &ticket_col)
            .await
            .unwrap(),
        u32::MAX
    );
}

#[tokio::test]
async fn concurrent_cold_disk_opens_share_single_pooled_connection() {
    let dir = tempfile::tempdir().unwrap();
    let repo = sample_repo("did:plc:coldopenrace");
    {
        let writer = SqliteRepoMetaStore::open(dir.path()).unwrap();
        writer.create_repo(repo.clone()).await.unwrap();
    }

    let fresh = SqliteRepoMetaStore::open(dir.path()).unwrap();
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
async fn count_reachable_commits_handles_linear_diamond_batch_missing_tip_and_missing_repo() {
    let store = SqliteRepoMetaStore::in_memory();
    let repo = sample_repo("did:plc:countcommits0001");
    let missing_repo = RepoDid::new("did:plc:countcommitsmiss").unwrap();
    store.create_repo(repo.clone()).await.unwrap();

    let oid_u32 = |n: u32| -> Oid {
        let mut raw = [0u8; 20];
        raw[16..20].copy_from_slice(&n.to_be_bytes());
        Oid::from_bytes(&raw).unwrap()
    };
    let tree = oid_u32(0xffff_ffff);
    let mk_commit = |n: u32, parents: Vec<Oid>| CommitRow {
        oid: oid_u32(n),
        tree_oid: tree,
        parents,
        author_time: 1_700_000_000 + i64::from(n),
        committer_time: 1_700_000_000 + i64::from(n),
        author_line: "Ray <ray@example.com>".into(),
        summary: format!("commit {n}"),
    };

    // 1. Linear history: c1 <- c2 <- c3.
    let c1 = oid_u32(1);
    let c2 = oid_u32(2);
    let c3 = oid_u32(3);

    // 2. Diamond merge DAG rooted at c3: c3 <- left, c3 <- right, (left, right)
    //    <- merge.
    let left = oid_u32(4);
    let right = oid_u32(5);
    let merge = oid_u32(6);

    // 3. Unrelated orphan branch that must not be counted from `merge`.
    let unrelated = oid_u32(7);

    // 4. Wide octopus merge with 300 distinct parents (> 256 batch size) to
    //    exercise multi-batch `json_each` + `unhex` traversal.
    let mut commits = vec![
        mk_commit(1, vec![]),
        mk_commit(2, vec![c1]),
        mk_commit(3, vec![c2]),
        mk_commit(4, vec![c3]),
        mk_commit(5, vec![c3]),
        mk_commit(6, vec![left, right]),
        mk_commit(7, vec![]),
    ];
    let mut wide_parents = Vec::with_capacity(300);
    for i in 100..400u32 {
        wide_parents.push(oid_u32(i));
        commits.push(mk_commit(i, vec![c1]));
    }
    let wide_merge = oid_u32(500);
    commits.push(mk_commit(500, wide_parents));

    store
        .commit_push(
            &repo.did,
            PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: merge },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "p-count".into(),
                        level: 0,
                        byte_size: 1024,
                        object_count: commits.len() as u64,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 1_700_000_000,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![],
                        commits,
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
            },
        )
        .await
        .unwrap();

    // Linear counts.
    assert_eq!(
        store.count_reachable_commits(&repo.did, c1).await.unwrap(),
        1
    );
    assert_eq!(
        store.count_reachable_commits(&repo.did, c2).await.unwrap(),
        2
    );
    assert_eq!(
        store.count_reachable_commits(&repo.did, c3).await.unwrap(),
        3
    );

    // Diamond merge counts each ancestor once and excludes `unrelated`.
    assert_eq!(
        store
            .count_reachable_commits(&repo.did, merge)
            .await
            .unwrap(),
        6
    );
    assert_eq!(
        store
            .count_reachable_commits(&repo.did, unrelated)
            .await
            .unwrap(),
        1
    );

    // Multi-batch (>256) merge counts wide_merge + 300 parents + shared c1 =
    // 302.
    assert_eq!(
        store
            .count_reachable_commits(&repo.did, wide_merge)
            .await
            .unwrap(),
        302
    );

    // Absent tip returns 0.
    assert_eq!(
        store
            .count_reachable_commits(&repo.did, oid_u32(9_999))
            .await
            .unwrap(),
        0
    );

    // Missing repository returns PortError::NotFound.
    assert!(matches!(
        store.count_reachable_commits(&missing_repo, c1).await,
        Err(PortError::NotFound(_))
    ));
}
