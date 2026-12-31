use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_atproto::repo::{self as atrepo, Ipld, decode_car, encode};
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, CompactionIndex,
    CompactionSwapTx, GitMetaReader, HandoverRecord, HistoricalRecordBlock, HostedRepo,
    ImportState, LFS_GC_GRACE_SECS, ListRecordVersionsQuery, ListRecordsQuery, OutboxEntry,
    PackIndex, PackLocation, PackMeta, PackState, PortError, PrivateOpsPage, PushCommitTx,
    PushPack, RecordCidEntry, RecordCommitTx, RecordVersionWrite, RecordVersionsPage, RecordWrite,
    RecordWriteKind, RefSnapshot, RefUpdate, RepoGitSnapshot, RepoMaintenanceState, RepoMetaStore,
    RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta,
    StoredLfsObject, StoredRecord, SwapCondition, UNVERIFIED_LFS_INITIAL_DELAY_SECS,
    decode_git_snapshot_ndjson_gz, encode_staged_pack_index_ndjson, portable_async_trait,
    refs_snapshot_digest,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition,
    RepoDid, RepoRole, ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};
use serde_json::json;

use super::rpc::{
    BlobCidReq, CreateRepoReq, DeferRetiringPacksReq, DeleteRetiredPacksReq,
    ExpiredRetiringPacksReq, ExportCarReq, FailedImportInfo, GetMaintenanceStateReq, GetRepoReq,
    ListPendingOutboxReq, LookupObjectsReq, MissingRepoPolicy, NextMaintenanceDueAtReq,
    OptB64Bytes, RecordOutboxFailureReq, RepoOp, RepoOpTransport, RepoRpcOutcome, RepoStoreClient,
    RevReq, StageGitSnapshotReq, StagedRpcPlan, TakeDueCompactionReq, dispatch_repo_rpc,
    prepare_staged_repo_rpc, run_repo_op,
};
use super::{atproto, commit_graph, git, lfs, lifecycle, maintenance, schema, snapshot};
use crate::migrations::REPO_MIGRATIONS;
use crate::rpc_util::RpcMethod;
use crate::rusqlite_session::{RusqliteSession as ConnSession, open_sqlite};
use crate::session::{MAX_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession, apply_migrations};
use crate::test_support::{
    RusqliteSession, block_on, decode_err, decode_ok, sample_repo, sha1_oid,
};

const NOW_SECS: i64 = 1_700_000_000;
const NOW: UnixSeconds = UnixSeconds::new(NOW_SECS);
const NOW_MICROS: u64 = 1_700_000_000_000_000;

fn setup_repo() -> (RusqliteSession, HostedRepo) {
    let session = RusqliteSession::in_memory(true);
    schema::migrate_repo(&session, NOW).unwrap();
    schema::init_staged_index_tables(&session).unwrap();
    let repo = sample_repo(
        "did:plc:repo00000000000000000001",
        "did:plc:owner0000000000000000001",
        "prusik",
        "prusik",
    );
    let req = CreateRepoReq(repo.clone());
    let outcome = dispatch_repo_rpc(
        &session,
        CreateRepoReq::METHOD,
        &serde_json::to_string(&req).unwrap(),
        NOW,
        NOW_MICROS,
        None,
    );
    decode_ok::<()>(&outcome.envelope_json);
    assert_eq!(outcome.next_alarm_at_secs, None);
    assert!(!outcome.clear_alarm);
    assert!(outcome.failed_import.is_none());
    (session, repo)
}

fn cbor_record(label: &str) -> (RecordCid, Bytes) {
    let mut map = std::collections::BTreeMap::new();
    map.insert(
        "$type".to_owned(),
        Ipld::String("org.tangled.test".to_owned()),
    );
    map.insert("label".to_owned(), Ipld::String(label.to_owned()));
    let raw = encode(&Ipld::Map(map)).unwrap();
    let cid = RecordCid::from_dag_cbor(&raw);
    (cid, Bytes::from(raw))
}

fn signed_commit_for(repo_did: &RepoDid, rev: Tid, records: &[StoredRecord]) -> SignedAtCommit {
    let tree_entries: std::collections::BTreeMap<String, atrepo::Cid> = records
        .iter()
        .map(|r| (format!("{}/{}", r.collection, r.rkey), r.cid.cid()))
        .collect();
    let mst_tree = atrepo::build(&tree_entries).unwrap();
    let data_cid = RecordCid::new(mst_tree.root).unwrap();

    let mut commit_map = std::collections::BTreeMap::new();
    commit_map.insert("did".to_owned(), Ipld::String(repo_did.as_str().to_owned()));
    commit_map.insert("version".to_owned(), Ipld::Integer(3));
    commit_map.insert("data".to_owned(), Ipld::Link(mst_tree.root));
    commit_map.insert("rev".to_owned(), Ipld::String(rev.as_str().to_owned()));
    commit_map.insert("prev".to_owned(), Ipld::Null);
    commit_map.insert("sig".to_owned(), Ipld::Bytes(vec![0u8; 64]));
    let commit_bytes = encode(&Ipld::Map(commit_map)).unwrap();
    let commit_cid = RecordCid::from_dag_cbor(&commit_bytes);

    SignedAtCommit {
        head: CommitHead {
            cid: commit_cid,
            rev,
            data_cid,
        },
        commit_bytes: Bytes::from(commit_bytes),
    }
}

fn rpc_call(
    session: &RusqliteSession,
    method: &str,
    payload: &impl serde::Serialize,
    stage_id: Option<&str>,
) -> RepoRpcOutcome {
    dispatch_repo_rpc(
        session,
        method,
        &serde_json::to_string(payload).unwrap(),
        NOW,
        NOW_MICROS,
        stage_id,
    )
}

fn rpc_typed<M: RpcMethod>(session: &RusqliteSession, req: &M) -> (M::Response, RepoRpcOutcome) {
    let outcome = rpc_call(session, M::METHOD, req, None);
    let val = decode_ok::<M::Response>(&outcome.envelope_json);
    (val, outcome)
}

#[test]
fn lifecycle_import_handover_storage_and_delete_repo_rpcs() {
    let (session, repo) = setup_repo();

    // Duplicate createRepo rejected with AlreadyExists.
    let dup = rpc_call(&session, "createRepo", &repo, None);
    assert!(matches!(
        decode_err(&dup.envelope_json),
        PortError::AlreadyExists(_)
    ));

    // getRepo & updateRepo (including explicit description clear vs preserve).
    let got: Option<HostedRepo> =
        decode_ok(&rpc_call(&session, "getRepo", &json!({}), None).envelope_json);
    assert_eq!(got.as_ref(), Some(&repo));

    let patch = RepoPatch {
        visibility: Some(Visibility::Private),
        contribution_policy: Some(ContributionPolicy::Collaborators),
        description: Some(None),
        ..RepoPatch::default()
    };
    let updated: HostedRepo =
        decode_ok(&rpc_call(&session, "updateRepo", &patch, None).envelope_json);
    assert_eq!(updated.visibility, Visibility::Private);
    assert_eq!(
        updated.contribution_policy,
        ContributionPolicy::Collaborators
    );
    assert_eq!(updated.description, None);

    // putImportState reports failed_import ONLY when status == Failed.
    let fetching = ImportState {
        source_url: "https://example.test/src.git".to_owned(),
        status: ImportStatusKind::Fetching,
        message: None,
        updated_at: UnixSeconds::new(NOW_SECS),
    };
    let out_fetch = rpc_call(&session, "putImportState", &fetching, None);
    decode_ok::<()>(&out_fetch.envelope_json);
    assert!(out_fetch.failed_import.is_none());

    let failed = ImportState {
        source_url: "https://example.test/src.git".to_owned(),
        status: ImportStatusKind::Failed,
        message: Some("upstream 500".to_owned()),
        updated_at: UnixSeconds::new(NOW_SECS + 5),
    };
    let out_fail = rpc_call(&session, "putImportState", &failed, None);
    decode_ok::<()>(&out_fail.envelope_json);
    assert_eq!(
        out_fail.failed_import,
        Some(FailedImportInfo {
            repo_did: repo.did.clone(),
            source_url: "https://example.test/src.git".to_owned(),
            message: Some("upstream 500".to_owned()),
        })
    );
    let loaded_import: Option<ImportState> =
        decode_ok(&rpc_call(&session, "getImportState", &json!({}), None).envelope_json);
    assert_eq!(loaded_import, Some(failed));

    // Handover round-trip.
    let handover = HandoverRecord {
        target_knot: KnotId::from_hostname("knot2.example.test").unwrap(),
        target_url: "https://knot2.example.test".to_owned(),
        phase: HandoverPhase::Acked,
        updated_at: UnixSeconds::new(NOW_SECS + 10),
    };
    decode_ok::<()>(&rpc_call(&session, "putHandover", &handover, None).envelope_json);
    let loaded_handover: Option<HandoverRecord> =
        decode_ok(&rpc_call(&session, "getHandover", &json!({}), None).envelope_json);
    assert_eq!(loaded_handover, Some(handover));

    // Persisted maintenance state is also wiped by deleteRepo.
    let (_, put_m) = rpc_typed(
        &session,
        &RepoMaintenanceState {
            compaction_retry_count: 2,
            compaction_next_retry_at: Some(UnixSeconds::new(NOW_SECS + 60)),
            ..RepoMaintenanceState::default()
        },
    );
    assert_eq!(
        put_m.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 60))
    );

    // deleteRepo clears all user tables (including repo_maintenance_state)
    // while preserving _schema_migrations, and sets clear_alarm = true.
    let del = rpc_call(&session, "deleteRepo", &json!({}), None);
    decode_ok::<()>(&del.envelope_json);
    assert!(del.clear_alarm);
    assert_eq!(del.next_alarm_at_secs, None);
    assert_eq!(schema::load_repo_meta(&session).unwrap(), None);
    assert_eq!(lifecycle::get_import_state(&session).unwrap(), None);
    assert_eq!(lifecycle::get_handover(&session).unwrap(), None);
    assert_eq!(
        maintenance::get_maintenance_state(&session).unwrap(),
        RepoMaintenanceState::default()
    );
    let mig_count: i64 = session
        .fetch_one("SELECT COUNT(*) FROM _schema_migrations", &[])
        .unwrap();
    assert_eq!(mig_count, REPO_MIGRATIONS.len() as i64);

    // Empty braced RpcMethod structs serialize to "{}" and StageGitSnapshotReq
    // exposes its typed method name.
    assert_eq!(serde_json::to_string(&GetRepoReq {}).unwrap(), "{}");
    assert_eq!(StageGitSnapshotReq::METHOD, "stageGitSnapshot");

    // Unknown RPC method returns Unsupported.
    let unknown = rpc_call(&session, "noSuchMethod", &json!({}), None);
    assert!(matches!(
        decode_err(&unknown.envelope_json),
        PortError::Unsupported(_)
    ));
}

#[test]
fn inline_push_respects_100_param_cap_delta_upgrade_lookup_and_empty_inline_bytes() {
    let (session, repo) = setup_repo();
    let tree_oid = sha1_oid(0xaa, 1);

    // 150 objects and 150 commits (> 100 SQL bind-parameter cap -> chunked into
    // 14x7=98).
    let objects: Vec<PackLocation> = (0u32..150)
        .map(|i| PackLocation {
            oid: sha1_oid(0x10, i),
            kind: ObjectKind::Blob,
            pack_id: "pack-l0-a".to_owned(),
            pack_offset: 12 + u64::from(i) * 20,
            compressed_len: 16,
            uncompressed_len: 12,
            // 3-hop delta chain: 3 -> 2 -> 1 -> 0
            delta_base: (1..=3).contains(&i).then(|| sha1_oid(0x10, i - 1)),
        })
        .collect();
    let commits: Vec<CommitRow> = (0u32..150)
        .map(|i| CommitRow {
            oid: sha1_oid(0x20, i),
            tree_oid,
            parents: if i == 0 {
                vec![]
            } else {
                vec![sha1_oid(0x20, i - 1)]
            },
            author_time: 1_700_000_000 + i64::from(i),
            committer_time: 1_700_000_000 + i64::from(i),
            author_line: "Alice <alice@example.test>".to_owned(),
            summary: format!("commit {i}"),
        })
        .collect();

    let tip = sha1_oid(0x20, 149);
    let rev = Tid::from_parts(NOW_MICROS, 1).unwrap();
    let tx = PushCommitTx {
        ref_updates: vec![RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Create { new: tip },
        }],
        new_default_branch: Some(BranchName::new("trunk").unwrap()),
        pack: Some(PushPack {
            meta: PackMeta {
                pack_id: "pack-l0-a".to_owned(),
                level: 0,
                byte_size: 4096,
                object_count: 150,
                inline_bytes: Some(Bytes::new()), // empty blob preserved!
                state: PackState::Active,
                created_at_secs: NOW,
                clean: false,
            },
            index: PackIndex::Inline {
                objects: objects.clone(),
                commits,
            },
        }),
        record_writes: vec![],
        at_commit: None,
        outbox: Some(OutboxEntry {
            repo_did: repo.did.clone(),
            rev,
            visibility: Visibility::Public,
            frame: Bytes::from_static(b"frame"),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: NOW,
        }),
        reflog: None,
    };

    let res = rpc_call(&session, "commitPush", &tx, None);
    decode_ok::<()>(&res.envelope_json);
    assert_eq!(res.next_alarm_at_secs, Some(NOW));
    assert!(!res.clear_alarm);

    // listRefs reflects created ref and updated default_branch.
    let refs: RefSnapshot =
        decode_ok(&rpc_call(&session, "listRefs", &json!({}), None).envelope_json);
    assert_eq!(refs.default_branch.as_str(), "trunk");
    assert_eq!(
        refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
        Some(&tip)
    );

    // listPacks preserves empty inline_bytes; listPackHeaders omits it.
    let packs: Vec<PackMeta> =
        decode_ok(&rpc_call(&session, "listPacks", &json!({}), None).envelope_json);
    assert_eq!(packs.len(), 1);
    assert_eq!(packs[0].inline_bytes, Some(Bytes::new()));
    let headers: Vec<PackMeta> =
        decode_ok(&rpc_call(&session, "listPackHeaders", &json!({}), None).envelope_json);
    assert_eq!(headers[0].inline_bytes, None);

    // lookupObjects handles 150+ OIDs via json_each & resolves transitive
    // deltas.
    let mut query_oids: Vec<Oid> = objects.iter().map(|o| o.oid).collect();
    query_oids.push(sha1_oid(0xff, 999));
    let direct: Vec<PackLocation> = decode_ok(
        &rpc_call(
            &session,
            "lookupObjects",
            &LookupObjectsReq {
                oids: query_oids,
                max_delta_depth: 0,
            },
            None,
        )
        .envelope_json,
    );
    assert_eq!(direct.len(), 150);

    let full_chain: Vec<PackLocation> = decode_ok(
        &rpc_call(
            &session,
            "lookupObjects",
            &json!({ "oids": [sha1_oid(0x10, 3)], "max_delta_depth": 10 }),
            None,
        )
        .envelope_json,
    );
    let chain_oids: HashSet<Oid> = full_chain.iter().map(|o| o.oid).collect();
    assert_eq!(
        chain_oids,
        HashSet::from([
            sha1_oid(0x10, 0),
            sha1_oid(0x10, 1),
            sha1_oid(0x10, 2),
            sha1_oid(0x10, 3)
        ])
    );

    let capped: Vec<PackLocation> = decode_ok(
        &rpc_call(
            &session,
            "lookupObjects",
            &json!({ "oids": [sha1_oid(0x10, 3)], "max_delta_depth": 1 }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(capped.len(), 2);

    // Full object upgrades existing delta; delta never overwrites full object.
    let upgrade_tx = PushCommitTx {
        ref_updates: vec![],
        new_default_branch: None,
        pack: Some(PushPack {
            meta: PackMeta {
                pack_id: "pack-l0-b".to_owned(),
                level: 0,
                byte_size: 128,
                object_count: 2,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: UnixSeconds::new(NOW_SECS + 1),
                clean: false,
            },
            index: PackIndex::Inline {
                objects: vec![
                    // Upgrade delta oid(1) to full
                    PackLocation {
                        oid: sha1_oid(0x10, 1),
                        kind: ObjectKind::Blob,
                        pack_id: "pack-l0-b".to_owned(),
                        pack_offset: 12,
                        compressed_len: 20,
                        uncompressed_len: 12,
                        delta_base: None,
                    },
                    // Attempt to replace full oid(0) with delta -> must keep
                    // full!
                    PackLocation {
                        oid: sha1_oid(0x10, 0),
                        kind: ObjectKind::Blob,
                        pack_id: "pack-l0-b".to_owned(),
                        pack_offset: 32,
                        compressed_len: 8,
                        uncompressed_len: 12,
                        delta_base: Some(sha1_oid(0x10, 1)),
                    },
                ],
                commits: vec![],
            },
        }),
        record_writes: vec![],
        at_commit: None,
        outbox: None,
        reflog: None,
    };
    decode_ok::<()>(&rpc_call(&session, "commitPush", &upgrade_tx, None).envelope_json);

    let looked = git::lookup_objects(&session, &[sha1_oid(0x10, 0), sha1_oid(0x10, 1)], 0).unwrap();
    let by_oid: HashMap<Oid, PackLocation> = looked.into_iter().map(|l| (l.oid, l)).collect();
    assert_eq!(by_oid[&sha1_oid(0x10, 0)].pack_id, "pack-l0-a");
    assert_eq!(by_oid[&sha1_oid(0x10, 0)].delta_base, None);
    assert_eq!(by_oid[&sha1_oid(0x10, 1)].pack_id, "pack-l0-b");
    assert_eq!(by_oid[&sha1_oid(0x10, 1)].delta_base, None);
}

#[test]
fn staged_index_preflight_atomic_merge_cas_rollback_and_compaction() {
    let (session, _repo) = setup_repo();
    let tree = sha1_oid(0xaa, 1);
    let c1 = sha1_oid(0x30, 1);
    let c2 = sha1_oid(0x30, 2);

    // Stage 30 objects and 30 commits (>14 and >12 batch boundaries).
    let staged_objects: Vec<PackLocation> = (0u32..30)
        .map(|i| PackLocation {
            oid: if i == 0 { c1 } else { sha1_oid(0x31, i) },
            kind: if i == 0 {
                ObjectKind::Commit
            } else {
                ObjectKind::Blob
            },
            pack_id: "ignored-in-stage".to_owned(),
            pack_offset: 12 + u64::from(i) * 10,
            compressed_len: 10,
            uncompressed_len: 10,
            delta_base: None,
        })
        .collect();
    let staged_commits: Vec<CommitRow> = (0u32..30)
        .map(|i| CommitRow {
            oid: if i == 0 { c1 } else { sha1_oid(0x32, i) },
            tree_oid: tree,
            parents: vec![],
            author_time: NOW_SECS + i64::from(i),
            committer_time: NOW_SECS + i64::from(i),
            author_line: "A <a@test>".to_owned(),
            summary: format!("staged-{i}"),
        })
        .collect();

    let stage_id = "stage-push-1";
    git::insert_staged_objects(&session, stage_id, &staged_objects, false).unwrap();
    git::insert_staged_commits(&session, stage_id, &staged_commits).unwrap();

    let staged_push = PushCommitTx {
        ref_updates: vec![RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Create { new: c1 },
        }],
        new_default_branch: None,
        pack: Some(PushPack {
            meta: PackMeta {
                pack_id: "pack-staged-l0".to_owned(),
                level: 0,
                byte_size: 2048,
                object_count: 30,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: NOW,
                clean: false,
            },
            index: PackIndex::Staged {
                index_key: "staging/idx-1.ndjson".to_owned(),
            },
        }),
        record_writes: vec![],
        at_commit: None,
        outbox: None,
        reflog: None,
    };
    let staged_payload = serde_json::to_string(&staged_push).unwrap();

    // Unresolved staged push without stage_id fails with Unsupported.
    let no_stage = dispatch_repo_rpc(
        &session,
        "commitPush",
        &staged_payload,
        NOW,
        NOW_MICROS,
        None,
    );
    assert!(matches!(
        decode_err(&no_stage.envelope_json),
        PortError::Unsupported(_)
    ));

    // Preflight validates repo + CAS and returns the staged index key.
    assert_eq!(
        prepare_staged_repo_rpc(&session, "commitPush", &staged_payload).unwrap(),
        StagedRpcPlan::Staged {
            index_key: "staging/idx-1.ndjson".to_owned(),
        }
    );
    assert_eq!(
        prepare_staged_repo_rpc(&session, "getRepo", "{}").unwrap(),
        StagedRpcPlan::Direct
    );

    // Atomic staged merge commits refs, pack, objects, commits, and cleans
    // staging tables.
    let ok_merge = dispatch_repo_rpc(
        &session,
        "commitPush",
        &staged_payload,
        NOW,
        NOW_MICROS,
        Some(stage_id),
    );
    decode_ok::<()>(&ok_merge.envelope_json);

    let remaining_staged_objs: i64 = session
        .fetch_one("SELECT COUNT(*) FROM _staged_git_objects", &[])
        .unwrap();
    let remaining_staged_commits: i64 = session
        .fetch_one("SELECT COUNT(*) FROM _staged_git_commits", &[])
        .unwrap();
    assert_eq!(remaining_staged_objs, 0);
    assert_eq!(remaining_staged_commits, 0);

    let found = git::lookup_objects(&session, &[c1, sha1_oid(0x31, 29)], 0).unwrap();
    assert_eq!(found.len(), 2);
    assert!(found.iter().all(|loc| loc.pack_id == "pack-staged-l0"));

    // Preflight rejects stale CAS before streaming; commitPush also rolls back
    // on CAS conflict.
    let conflict_push = PushCommitTx {
        ref_updates: vec![RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Advance { old: c2, new: c1 },
        }],
        ..staged_push
    };
    let conflict_payload = serde_json::to_string(&conflict_push).unwrap();
    assert!(matches!(
        prepare_staged_repo_rpc(&session, "commitPush", &conflict_payload),
        Err(PortError::CasConflict(_))
    ));

    let bad_stage = "stage-conflict";
    git::insert_staged_objects(&session, bad_stage, &staged_objects[..1], false).unwrap();
    let conflict_out = dispatch_repo_rpc(
        &session,
        "commitPush",
        &conflict_payload,
        NOW,
        NOW_MICROS,
        Some(bad_stage),
    );
    assert!(matches!(
        decode_err(&conflict_out.envelope_json),
        PortError::CasConflict(_)
    ));
    // Cleanup staged rows explicitly after aborted push.
    schema::clear_staged_index(&session, bad_stage).unwrap();
    let refs = git::list_refs(&session).unwrap();
    assert_eq!(refs.refs[&RefName::new("refs/heads/main").unwrap()], c1);

    // Staged compaction replaces surviving object `c1`, prunes unreachable
    // blobs/commits, and retires `pack-staged-l0`.
    let compact_stage = "stage-compact-1";
    let surviving = vec![PackLocation {
        oid: c1,
        kind: ObjectKind::Commit,
        pack_id: "pack-l1".to_owned(),
        pack_offset: 12,
        compressed_len: 10,
        uncompressed_len: 10,
        delta_base: None,
    }];
    git::insert_staged_objects(&session, compact_stage, &surviving, true).unwrap();

    let swap_tx = CompactionSwapTx {
        new_pack: PackMeta {
            pack_id: "pack-l1".to_owned(),
            level: 1,
            byte_size: 512,
            object_count: 1,
            inline_bytes: None,
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(NOW_SECS + 10),
            clean: false,
        },
        objects: CompactionIndex::Staged {
            index_key: "staging/compact-1.ndjson".to_owned(),
        },
        retire_pack_ids: vec!["pack-staged-l0".to_owned()],
        retiring_at: UnixSeconds::new(NOW_SECS + 300),
        expected_refs_digest: None,
    };
    let compact_out = rpc_call(&session, "applyCompaction", &swap_tx, Some(compact_stage));
    decode_ok::<()>(&compact_out.envelope_json);
    assert_eq!(
        compact_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 300))
    );

    // Surviving commit points to pack-l1; unreachable blobs and commits pruned.
    let post_objs = git::lookup_objects(&session, &[c1, sha1_oid(0x31, 1)], 0).unwrap();
    assert_eq!(post_objs.len(), 1);
    assert_eq!(post_objs[0].pack_id, "pack-l1");
    let commit_cnt: i64 = session
        .fetch_one("SELECT COUNT(*) FROM git_commits", &[])
        .unwrap();
    assert_eq!(commit_cnt, 1);

    // storageUsage counts only active packs (512 B), not retiring pack (2048
    // B).
    let usage: StorageUsage =
        decode_ok(&rpc_call(&session, "storageUsage", &json!({}), None).envelope_json);
    assert_eq!(usage.pack_bytes, 512);
}

#[test]
fn deep_diamond_dag_count_reachable_and_batched_query_commits() {
    let (session, _repo) = setup_repo();
    let tree = sha1_oid(0x02, 0);

    // Build a 310-commit DAG: root + 100 diamond merges (left, right sharing
    // timestamp, merge) + 9 tail plus 5 unreachable commits on another branch.
    let root = sha1_oid(0x01, 0);
    let mut commits = vec![CommitRow {
        oid: root,
        tree_oid: tree,
        parents: vec![],
        author_time: 100,
        committer_time: 100,
        author_line: "A <a@test>".to_owned(),
        summary: "root".to_owned(),
    }];
    let mut expected_order = Vec::new();
    let mut prev = root;
    let mut time = 100i64;

    for i in 1u32..=100 {
        time += 10;
        let left = sha1_oid(0x03, i);
        let right = sha1_oid(0x04, i);
        commits.push(CommitRow {
            oid: left,
            tree_oid: tree,
            parents: vec![prev],
            author_time: time,
            committer_time: time,
            author_line: "A <a@test>".to_owned(),
            summary: format!("left-{i}"),
        });
        commits.push(CommitRow {
            oid: right,
            tree_oid: tree,
            parents: vec![prev],
            author_time: time,
            committer_time: time,
            author_line: "A <a@test>".to_owned(),
            summary: format!("right-{i}"),
        });
        time += 10;
        let merge = sha1_oid(0x05, i);
        // Merge lists [left, right]; equal committer_time must yield left
        // before right (arrival ASC).
        commits.push(CommitRow {
            oid: merge,
            tree_oid: tree,
            parents: vec![left, right],
            author_time: time,
            committer_time: time,
            author_line: "A <a@test>".to_owned(),
            summary: format!("merge-{i}"),
        });
        expected_order.push(right);
        expected_order.push(left);
        expected_order.push(merge);
        prev = merge;
    }
    for i in 1u32..=9 {
        time += 10;
        let tail = sha1_oid(0x06, i);
        commits.push(CommitRow {
            oid: tail,
            tree_oid: tree,
            parents: vec![prev],
            author_time: time,
            committer_time: time,
            author_line: "A <a@test>".to_owned(),
            summary: format!("tail-{i}"),
        });
        expected_order.push(tail);
        prev = tail;
    }
    let tip = prev;
    expected_order.reverse();
    expected_order.push(root);
    assert_eq!(expected_order.len(), 310);

    // 5 unreachable commits
    for i in 1u32..=5 {
        commits.push(CommitRow {
            oid: sha1_oid(0x09, i),
            tree_oid: tree,
            parents: if i == 1 {
                vec![]
            } else {
                vec![sha1_oid(0x09, i - 1)]
            },
            author_time: 999_000 + i64::from(i),
            committer_time: 999_000 + i64::from(i),
            author_line: "B <b@test>".to_owned(),
            summary: format!("orphan-{i}"),
        });
    }

    let push = PushCommitTx {
        ref_updates: vec![RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Create { new: tip },
        }],
        new_default_branch: None,
        pack: Some(PushPack {
            meta: PackMeta {
                pack_id: "pack-dag".to_owned(),
                level: 0,
                byte_size: 8192,
                object_count: 315,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: NOW,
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
        reflog: None,
    };
    decode_ok::<()>(&rpc_call(&session, "commitPush", &push, None).envelope_json);

    // >256 batched count_reachable_commits
    let reachable: u64 = decode_ok(
        &rpc_call(
            &session,
            "countReachableCommits",
            &json!({ "tip": tip }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(reachable, 310);
    assert_eq!(
        commit_graph::count_reachable_commits(&session, sha1_oid(0x09, 5)).unwrap(),
        5
    );
    assert_eq!(
        commit_graph::count_reachable_commits(&session, sha1_oid(0xff, 0)).unwrap(),
        0
    );

    // Paginate all 310 commits via batched query_commits(tip) in slices of 37.
    let mut walked = Vec::new();
    let mut cursor = None;
    loop {
        let page: CommitGraphPage = decode_ok(
            &rpc_call(
                &session,
                "queryCommits",
                &CommitGraphQuery {
                    tip: Some(tip),
                    cursor,
                    limit: 37,
                },
                None,
            )
            .envelope_json,
        );
        walked.extend(page.commits.iter().map(|c| c.oid));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(walked, expected_order);

    // query_commits(tip=None) keyset pagination includes orphan commits ordered
    // by (committer_time DESC, oid ASC).
    let all_p1: CommitGraphPage = decode_ok(
        &rpc_call(
            &session,
            "queryCommits",
            &CommitGraphQuery {
                tip: None,
                cursor: None,
                limit: 3,
            },
            None,
        )
        .envelope_json,
    );
    assert_eq!(
        all_p1.commits.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 5), sha1_oid(0x09, 4), sha1_oid(0x09, 3)]
    );
    assert_eq!(all_p1.next_cursor, Some(sha1_oid(0x09, 3)));

    let all_p2 = commit_graph::query_commits(
        &session,
        &CommitGraphQuery {
            tip: None,
            cursor: all_p1.next_cursor,
            limit: 3,
        },
    )
    .unwrap();
    assert_eq!(
        all_p2.commits.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 2), sha1_oid(0x09, 1), tip]
    );

    // Missing cursor with tip=None yields empty page.
    let missing = commit_graph::query_commits(
        &session,
        &CommitGraphQuery {
            tip: None,
            cursor: Some(sha1_oid(0xff, 1)),
            limit: 5,
        },
    )
    .unwrap();
    assert!(missing.commits.is_empty());
    assert_eq!(missing.next_cursor, None);

    // prefetchCommitGraph respects stop_at and limit.
    let prefetched: Vec<CommitRow> = decode_ok(
        &rpc_call(
            &session,
            "prefetchCommitGraph",
            &json!({
                "starts": [sha1_oid(0x09, 5)],
                "stop_at": [sha1_oid(0x09, 3)],
                "limit": 10
            }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(
        prefetched.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 5), sha1_oid(0x09, 4), sha1_oid(0x09, 3)]
    );
}

#[test]
fn atproto_records_versions_export_car_blobs_social_spaces_jti_and_private_ops() {
    let (session, repo) = setup_repo();
    let ticket_col = RecordCollection::new("org.tangled.track.ticket").unwrap();
    let collab_col = RecordCollection::new("org.tangled.graph.collaborator").unwrap();
    let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
    let collab_did = AccountDid::new("did:plc:collab000000000000000001").unwrap();
    let stranger = AccountDid::new("did:plc:stranger0000000000000001").unwrap();

    let (cid1, body1) = cbor_record("ticket-1-v1");
    let (cid1_v2, body1_v2) = cbor_record("ticket-1-v2");
    let (cid2, body2) = cbor_record("ticket-42");
    let (cid_c, body_c) = cbor_record("collab");

    let rev1 = Tid::from_parts(NOW_MICROS, 1).unwrap();
    let initial_records = vec![
        StoredRecord {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            cid: cid1,
            body: body1.clone(),
        },
        StoredRecord {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("42").unwrap(),
            cid: cid2,
            body: body2.clone(),
        },
        StoredRecord {
            collection: collab_col.clone(),
            rkey: RecordRkey::new(collab_did.as_str()).unwrap(),
            cid: cid_c,
            body: body_c.clone(),
        },
    ];
    let commit1 = signed_commit_for(&repo.did, rev1, &initial_records);

    let tx1 = RecordCommitTx {
        writes: vec![
            RecordWrite {
                collection: ticket_col.clone(),
                rkey: RecordRkey::new("1").unwrap(),
                swap: SwapCondition::MustNotExist,
                kind: RecordWriteKind::Put {
                    cid: cid1,
                    body: body1.clone(),
                },
                social: Some(prusik_ports::SocialRecordMeta {
                    author: alice.clone(),
                    parent: None,
                    erased: false,
                }),
                version: Some(RecordVersionWrite {
                    change_id: "chg-1".to_owned(),
                    editor: alice.clone(),
                    created_at: "2026-01-01T00:00:00Z".to_owned(),
                }),
            },
            RecordWrite {
                collection: ticket_col.clone(),
                rkey: RecordRkey::new("42").unwrap(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put {
                    cid: cid2,
                    body: body2,
                },
                social: Some(prusik_ports::SocialRecordMeta {
                    author: alice.clone(),
                    parent: Some("1".to_owned()),
                    erased: true,
                }),
                version: None,
            },
            RecordWrite {
                collection: collab_col.clone(),
                rkey: RecordRkey::new(collab_did.as_str()).unwrap(),
                swap: SwapCondition::MustNotExist,
                kind: RecordWriteKind::Put {
                    cid: cid_c,
                    body: body_c,
                },
                social: None,
                version: None,
            },
        ],
        at_commit: commit1.clone(),
        outbox: Some(OutboxEntry {
            repo_did: repo.did.clone(),
            rev: rev1,
            visibility: Visibility::Public,
            frame: Bytes::from_static(b"pub-1"),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: NOW,
        }),
    };
    let out1 = rpc_call(&session, "commitRecords", &tx1, None);
    decode_ok::<()>(&out1.envelope_json);
    assert_eq!(out1.next_alarm_at_secs, Some(NOW));

    // Swap mismatch yields InvalidSwap with current_cid.
    let bad_swap = RecordCommitTx {
        writes: vec![RecordWrite {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            swap: SwapCondition::Matches { cid: cid2 },
            kind: RecordWriteKind::Delete,
            social: None,
            version: None,
        }],
        at_commit: commit1.clone(),
        outbox: None,
    };
    let err = decode_err(&rpc_call(&session, "commitRecords", &bad_swap, None).envelope_json);
    assert!(matches!(err, PortError::InvalidSwap { current_cid, .. } if current_cid == cid1));

    // Deliver public outbox so the next private-only commit sees no pending
    // alarm.
    let (_, delivered_out) = rpc_typed(&session, &RevReq { rev: rev1 });
    assert_eq!(delivered_out.next_alarm_at_secs, None);

    // Update record 1 with matching swapRecord + record version v2 + private
    // outbox op.
    let rev2 = Tid::from_parts(NOW_MICROS + 1, 1).unwrap();
    let updated_records = vec![
        StoredRecord {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            cid: cid1_v2,
            body: body1_v2.clone(),
        },
        initial_records[1].clone(),
        initial_records[2].clone(),
    ];
    let commit2 = signed_commit_for(&repo.did, rev2, &updated_records);
    let tx2 = RecordCommitTx {
        writes: vec![RecordWrite {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            swap: SwapCondition::Matches { cid: cid1 },
            kind: RecordWriteKind::Put {
                cid: cid1_v2,
                body: body1_v2,
            },
            social: None,
            version: Some(RecordVersionWrite {
                change_id: "chg-2".to_owned(),
                editor: collab_did.clone(),
                created_at: "2026-01-01T00:01:00Z".to_owned(),
            }),
        }],
        at_commit: commit2.clone(),
        outbox: Some(OutboxEntry {
            repo_did: repo.did.clone(),
            rev: rev2,
            visibility: Visibility::Private,
            frame: Bytes::from_static(b"priv-op-1"),
            delivered: false,
            attempts: 0,
            next_retry_at_secs: UnixSeconds::new(0),
        }),
    };
    let out2 = rpc_call(&session, "commitRecords", &tx2, None);
    decode_ok::<()>(&out2.envelope_json);
    assert_eq!(out2.next_alarm_at_secs, None);

    // Record reads, listings, versions, historical blocks, collections, head.
    let rec: Option<StoredRecord> = decode_ok(
        &rpc_call(
            &session,
            "getRecord",
            &json!({ "collection": ticket_col, "rkey": "1" }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(rec.unwrap().cid, cid1_v2);

    let desc: Vec<StoredRecord> = decode_ok(
        &rpc_call(
            &session,
            "listRecords",
            &ListRecordsQuery {
                collection: ticket_col.clone(),
                limit: 10,
                cursor: None,
                reverse: false,
            },
            None,
        )
        .envelope_json,
    );
    assert_eq!(
        desc.iter().map(|r| r.rkey.as_str()).collect::<Vec<_>>(),
        vec!["42", "1"]
    );

    let cids: Vec<RecordCidEntry> =
        decode_ok(&rpc_call(&session, "listRecordCids", &json!({}), None).envelope_json);
    assert_eq!(cids.len(), 3);

    let versions: RecordVersionsPage = decode_ok(
        &rpc_call(
            &session,
            "listRecordVersions",
            &ListRecordVersionsQuery {
                collection: ticket_col.clone(),
                rkey: RecordRkey::new("1").unwrap(),
                limit: 10,
                offset: 0,
                newest_first: true,
            },
            None,
        )
        .envelope_json,
    );
    assert_eq!(versions.total, 2);
    assert_eq!(versions.versions[0].change_id, "chg-2");
    assert_eq!(versions.versions[1].change_id, "chg-1");

    let hist: Vec<HistoricalRecordBlock> = decode_ok(
        &rpc_call(
            &session,
            "historicalRecordBlocks",
            &json!({ "cids": [cid1, cid1, cid1_v2] }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(hist.len(), 2);
    assert!(hist.iter().any(|b| b.cid == cid1 && b.body == body1));

    let cols: Vec<RecordCollection> =
        decode_ok(&rpc_call(&session, "collections", &json!({}), None).envelope_json);
    assert_eq!(cols, vec![collab_col, ticket_col.clone()]);

    let head: Option<SignedAtCommit> =
        decode_ok(&rpc_call(&session, "head", &json!({}), None).envelope_json);
    assert_eq!(head, Some(commit2.clone()));

    // exportCar calls prusik_atproto::repo::export_repo_car directly and yields
    // valid CAR v1.
    let car_b64: Option<String> = decode_ok(
        &rpc_call(&session, "exportCar", &json!({ "path_filter": null }), None).envelope_json,
    );
    let car_bytes = BASE64_STANDARD.decode(car_b64.unwrap()).unwrap();
    let decoded_car = decode_car(&car_bytes).unwrap();
    assert_eq!(decoded_car.roots, vec![commit2.head.cid.cid()]);
    assert!(decoded_car.blocks.iter().any(|(c, _)| *c == cid1_v2.cid()));

    let filtered_car = atproto::export_car(&session, Some("org.tangled.track.ticket/1"))
        .unwrap()
        .unwrap();
    let decoded_filtered = decode_car(&filtered_car).unwrap();
    assert!(
        decoded_filtered
            .blocks
            .iter()
            .any(|(c, _)| *c == cid1_v2.cid())
    );
    assert!(
        !decoded_filtered
            .blocks
            .iter()
            .any(|(c, _)| *c == cid2.cid())
    );

    // Social standing, entries, and max_numeric_social_rkey (includes erased
    // row 42!).
    let st_owner: SocialStanding = decode_ok(
        &rpc_call(
            &session,
            "socialStanding",
            &json!({ "actor": repo.owner }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(st_owner.role, RepoRole::Owner);
    let st_collab: SocialStanding = decode_ok(
        &rpc_call(
            &session,
            "socialStanding",
            &json!({ "actor": collab_did }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(st_collab.role, RepoRole::Collaborator);
    let st_stranger: SocialStanding = decode_ok(
        &rpc_call(
            &session,
            "socialStanding",
            &json!({ "actor": stranger }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(st_stranger.role, RepoRole::Stranger);

    let entry: Option<SocialIndexEntry> = decode_ok(
        &rpc_call(
            &session,
            "getSocialEntry",
            &json!({ "collection": ticket_col, "rkey": "42" }),
            None,
        )
        .envelope_json,
    );
    assert!(entry.unwrap().erased);
    let entries: Vec<SocialIndexEntry> = decode_ok(
        &rpc_call(
            &session,
            "listSocialEntries",
            &json!({ "collection": ticket_col }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(entries.len(), 2);
    let max_num: u32 = decode_ok(
        &rpc_call(
            &session,
            "maxNumericSocialRkey",
            &json!({ "collection": ticket_col }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(max_num, 42);

    // Blobs
    let blob1 = BlobCid::from_bytes(b"blob-one");
    let blob2 = BlobCid::from_bytes(b"blob-two");
    for (cid, rev, sz) in [(blob1, rev1, 8u64), (blob2, rev2, 16u64)] {
        decode_ok::<()>(
            &rpc_call(
                &session,
                "registerBlob",
                &StoredBlobMeta {
                    cid,
                    mime_type: "application/octet-stream".to_owned(),
                    size: sz,
                    rev: Some(rev),
                    created_at_secs: NOW,
                },
                None,
            )
            .envelope_json,
        );
    }
    let meta1: Option<StoredBlobMeta> = decode_ok(
        &rpc_call(&session, "getBlobMeta", &BlobCidReq { cid: blob1 }, None).envelope_json,
    );
    assert_eq!(meta1.unwrap().size, 8);
    let page: BlobListPage = decode_ok(
        &rpc_call(
            &session,
            "listBlobs",
            &json!({ "since": rev1, "cursor": null, "limit": 10 }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(page.cids, vec![blob2]);
    assert_eq!(page.next_cursor, None);

    // JTI admission & expiry
    let first: bool = decode_ok(
        &rpc_call(
            &session,
            "admitJti",
            &json!({ "issuer": alice, "jti": "j-1", "expires_micros": NOW_MICROS + 1000 }),
            None,
        )
        .envelope_json,
    );
    assert!(first);
    let replay: bool = decode_ok(
        &rpc_call(
            &session,
            "admitJti",
            &json!({ "issuer": alice, "jti": "j-1", "expires_micros": NOW_MICROS + 1000 }),
            None,
        )
        .envelope_json,
    );
    assert!(!replay);
    let after_expiry: bool = decode_ok(
        &dispatch_repo_rpc(
            &session,
            "admitJti",
            &serde_json::to_string(&json!({
                "issuer": alice,
                "jti": "j-1",
                "expires_micros": NOW_MICROS + 5000
            }))
            .unwrap(),
            UnixSeconds::new(NOW_SECS + 10),
            NOW_MICROS + 2000,
            None,
        )
        .envelope_json,
    );
    assert!(after_expiry);

    // Private ops & leases
    let priv_ops: PrivateOpsPage = decode_ok(
        &rpc_call(
            &session,
            "listPrivateOps",
            &json!({ "since": null, "limit": 10 }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(priv_ops.ops.len(), 1);
    assert_eq!(priv_ops.ops[0].rev, rev2);

    let indexer = ServiceDid::new("did:web:indexer.example.test").unwrap();
    let lease = SpaceLease {
        indexer: indexer.clone(),
        expires_at: UnixSeconds::new(NOW_SECS + 60),
        lease_seconds: 60,
        lease_version: 3,
    };
    let saved_lease: SpaceLease =
        decode_ok(&rpc_call(&session, "upsertLease", &lease, None).envelope_json);
    assert_eq!(saved_lease, lease);
    let leases: Vec<SpaceLease> =
        decode_ok(&rpc_call(&session, "listLeases", &json!({}), None).envelope_json);
    assert_eq!(leases, vec![lease]);
    let revoked: u64 = decode_ok(
        &rpc_call(
            &session,
            "revokeExpiredLeases",
            &json!({ "now": NOW_SECS + 60 }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(revoked, 1);
    assert!(
        decode_ok::<Vec<SpaceLease>>(
            &rpc_call(&session, "listLeases", &json!({}), None).envelope_json
        )
        .is_empty()
    );
}

#[test]
fn lfs_schedules_and_all_unified_maintenance_rpcs() {
    let (session, repo) = setup_repo();
    let oid1 = Sha256Digest::hash(b"lfs-1");
    let oid2 = Sha256Digest::hash(b"lfs-2");

    // Initially no LFS objects, default maintenance state, and no pending
    // alarms.
    assert!(!lfs::has_lfs_objects(&session).unwrap());
    let (init_state, _) = rpc_typed(&session, &GetMaintenanceStateReq {});
    assert_eq!(init_state, RepoMaintenanceState::default());
    let (init_due, _) = rpc_typed(&session, &NextMaintenanceDueAtReq {});
    assert_eq!(init_due, None);

    // recordLfsObject persists lfs_unreferenced_due_at = now + 24h and returns
    // next_alarm_at_secs.
    let expected_unreferenced = UnixSeconds::new(NOW_SECS + LFS_GC_GRACE_SECS);
    let rec = rpc_call(
        &session,
        "recordLfsObject",
        &json!({ "oid": oid1, "size": 1024 }),
        None,
    );
    decode_ok::<()>(&rec.envelope_json);
    assert_eq!(rec.next_alarm_at_secs, Some(expected_unreferenced));
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unreferenced_due_at,
        Some(expected_unreferenced)
    );
    assert!(lfs::has_lfs_objects(&session).unwrap());

    // lookupLfsObjects hit -> no unverified schedule; miss -> schedules
    // lfs_unverified_due_at = now + UNVERIFIED_LFS_INITIAL_DELAY_SECS (earlier
    // than 24h unreferenced grace!).
    let hit = rpc_call(
        &session,
        "lookupLfsObjects",
        &json!({ "oids": [oid1] }),
        None,
    );
    let found: HashMap<Sha256Digest, u64> = decode_ok(&hit.envelope_json);
    assert_eq!(found.get(&oid1), Some(&1024));
    assert_eq!(hit.next_alarm_at_secs, None);
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unverified_due_at,
        None
    );

    let expected_unverified = UnixSeconds::new(NOW_SECS + UNVERIFIED_LFS_INITIAL_DELAY_SECS);
    let miss = rpc_call(
        &session,
        "lookupLfsObjects",
        &json!({ "oids": [oid1, oid2] }),
        None,
    );
    decode_ok::<HashMap<Sha256Digest, u64>>(&miss.envelope_json);
    assert_eq!(miss.next_alarm_at_secs, Some(expected_unverified));
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unverified_due_at,
        Some(expected_unverified)
    );

    // Folding schedule helpers preserve earlier timestamps and advance backward
    // when an earlier due_at is provided.
    maintenance::schedule_lfs_unverified_due(
        &session,
        UnixSeconds::new(expected_unverified.get() + 500),
    )
    .unwrap();
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unverified_due_at,
        Some(expected_unverified)
    );
    maintenance::schedule_lfs_unverified_due(
        &session,
        UnixSeconds::new(expected_unverified.get() - 100),
    )
    .unwrap();
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unverified_due_at,
        Some(UnixSeconds::new(expected_unverified.get() - 100))
    );

    // listLfsObjects & deleteLfsObjects
    let listed: Vec<StoredLfsObject> =
        decode_ok(&rpc_call(&session, "listLfsObjects", &json!({}), None).envelope_json);
    assert_eq!(listed.len(), 1);

    // Ref delete on a repo WITH LFS objects folds lfs_unreferenced_due_at to
    // NOW (0 delay) and returns next_alarm_at_secs = Some(NOW).
    let ref_main = RefName::new("refs/heads/main").unwrap();
    let tip = sha1_oid(0x44, 1);
    decode_ok::<()>(
        &rpc_call(
            &session,
            "commitPush",
            &PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: ref_main.clone(),
                    transition: RefTransition::Create { new: tip },
                }],
                new_default_branch: None,
                pack: None,
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
            None,
        )
        .envelope_json,
    );
    let del_ref_out = rpc_call(
        &session,
        "commitPush",
        &PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: ref_main,
                transition: RefTransition::Delete { old: tip },
            }],
            new_default_branch: None,
            pack: None,
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    );
    decode_ok::<()>(&del_ref_out.envelope_json);
    assert_eq!(del_ref_out.next_alarm_at_secs, Some(NOW));
    assert_eq!(
        maintenance::get_maintenance_state(&session)
            .unwrap()
            .lfs_unreferenced_due_at,
        Some(NOW)
    );

    // Clear LFS timers via putMaintenanceState and delete LFS row.
    rpc_typed(&session, &RepoMaintenanceState::default());
    let deleted_lfs: u64 = decode_ok(
        &rpc_call(
            &session,
            "deleteLfsObjects",
            &json!({ "oids": [oid1] }),
            None,
        )
        .envelope_json,
    );
    assert_eq!(deleted_lfs, 1);

    // Repo metadata loads through canonical repoRpc("getRepo").
    let meta: Option<HostedRepo> =
        decode_ok(&rpc_call(&session, "getRepo", &json!({}), None).envelope_json);
    assert_eq!(meta.unwrap().did, repo.did);

    let rev = Tid::from_parts(NOW_MICROS, 7).unwrap();
    decode_ok::<()>(
        &rpc_call(
            &session,
            "commitPush",
            &PushCommitTx {
                ref_updates: vec![],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "retiring-1".to_owned(),
                        level: 0,
                        byte_size: 100,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Retiring {
                            retiring_at_secs: UnixSeconds::new(NOW_SECS + 50),
                        },
                        created_at_secs: NOW,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![PackLocation {
                            oid: sha1_oid(0x77, 1),
                            kind: ObjectKind::Blob,
                            pack_id: "retiring-1".to_owned(),
                            pack_offset: 12,
                            compressed_len: 10,
                            uncompressed_len: 10,
                            delta_base: None,
                        }],
                        commits: vec![],
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: Some(OutboxEntry {
                    repo_did: repo.did.clone(),
                    rev,
                    visibility: Visibility::Public,
                    frame: Bytes::from_static(b"outbox-frame"),
                    delivered: false,
                    attempts: 0,
                    next_retry_at_secs: UnixSeconds::new(NOW_SECS + 10),
                }),
                reflog: None,
            },
            None,
        )
        .envelope_json,
    );
    let sched = rpc_call(
        &session,
        "scheduleCompaction",
        &json!({ "delay_secs": 30 }),
        None,
    );
    decode_ok::<()>(&sched.envelope_json);
    assert_eq!(
        sched.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 10))
    );

    // Earliest alarm is outbox at NOW_SECS + 10 (vs compaction +30, retiring
    // pack +50), unless a repo_maintenance_state timer is even earlier (+5).
    let (due_before_state, _) = rpc_typed(&session, &NextMaintenanceDueAtReq {});
    assert_eq!(due_before_state, Some(UnixSeconds::new(NOW_SECS + 10)));

    let custom_state = RepoMaintenanceState {
        compaction_retry_count: 1,
        compaction_next_retry_at: Some(UnixSeconds::new(NOW_SECS + 25)),
        lfs_unverified_due_at: None,
        lfs_unreferenced_due_at: None,
        retired_packs_retry_count: 3,
        retired_packs_next_retry_at: Some(UnixSeconds::new(NOW_SECS + 5)),
    };
    let (_, put_out) = rpc_typed(&session, &custom_state);
    assert_eq!(
        put_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 5))
    );
    let (roundtrip_state, _) = rpc_typed(&session, &GetMaintenanceStateReq {});
    assert_eq!(roundtrip_state, custom_state);
    rpc_typed(&session, &RepoMaintenanceState::default());

    // Outbox pending + explicit failure backoff + delivered via unified
    // repoRpc.
    let (pending, _) = rpc_typed(
        &session,
        &ListPendingOutboxReq {
            now: UnixSeconds::new(NOW_SECS + 10),
            limit: 10,
        },
    );
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].rev, rev);
    assert_eq!(pending[0].attempts, 0);

    let (_, fail_out) = rpc_typed(
        &session,
        &RecordOutboxFailureReq {
            rev,
            next_retry_at: UnixSeconds::new(NOW_SECS + 12),
        },
    );
    assert_eq!(
        fail_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 12))
    );
    assert!(
        !maintenance::list_pending_outbox(&session, &repo.did, UnixSeconds::new(NOW_SECS + 12), 10)
            .unwrap()
            .is_empty()
    );

    let (retried, _) = rpc_typed(
        &session,
        &ListPendingOutboxReq {
            now: UnixSeconds::new(NOW_SECS + 12),
            limit: 10,
        },
    );
    assert_eq!(retried.len(), 1);
    assert_eq!(retried[0].attempts, 1);

    let (_, delivered_out) = rpc_typed(&session, &RevReq { rev });
    assert_eq!(
        delivered_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 30))
    );
    assert!(
        maintenance::list_pending_outbox(&session, &repo.did, UnixSeconds::new(NOW_SECS + 100), 10)
            .unwrap()
            .is_empty()
    );

    // Compaction due check & atomic take.
    assert!(
        !rpc_typed(
            &session,
            &TakeDueCompactionReq {
                now: UnixSeconds::new(NOW_SECS + 29),
            }
        )
        .0
    );
    let (taken, take_out) = rpc_typed(
        &session,
        &TakeDueCompactionReq {
            now: UnixSeconds::new(NOW_SECS + 30),
        },
    );
    assert!(taken);
    assert_eq!(
        take_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 50))
    );
    assert!(
        !rpc_typed(
            &session,
            &TakeDueCompactionReq {
                now: UnixSeconds::new(NOW_SECS + 31),
            }
        )
        .0
    );

    // Retiring packs: expired (both limited and unlimited LIMIT -1), defer,
    // then delete (also cleans git_objects).
    let (exp_lim, _) = rpc_typed(
        &session,
        &ExpiredRetiringPacksReq {
            now: UnixSeconds::new(NOW_SECS + 50),
            limit: Some(10),
        },
    );
    assert_eq!(exp_lim.len(), 1);
    assert_eq!(exp_lim[0].pack_id, "retiring-1");
    let (exp_all, _) = rpc_typed(
        &session,
        &ExpiredRetiringPacksReq {
            now: UnixSeconds::new(NOW_SECS + 50),
            limit: None,
        },
    );
    assert_eq!(exp_all, exp_lim);

    let pack_ids = vec!["retiring-1".to_owned()];
    // Empty pack_ids short-circuit cleanly without scheduling an alarm.
    let (_, empty_defer_out) = rpc_typed(
        &session,
        &DeferRetiringPacksReq {
            pack_ids: Vec::new(),
            new_retiring_at: UnixSeconds::new(NOW_SECS + 110),
        },
    );
    assert_eq!(empty_defer_out.next_alarm_at_secs, None);
    let (empty_deleted, empty_del_out) = rpc_typed(
        &session,
        &DeleteRetiredPacksReq {
            pack_ids: Vec::new(),
        },
    );
    assert_eq!(empty_deleted, 0);
    assert_eq!(empty_del_out.next_alarm_at_secs, None);

    let (_, defer_out) = rpc_typed(
        &session,
        &DeferRetiringPacksReq {
            pack_ids: pack_ids.clone(),
            new_retiring_at: UnixSeconds::new(NOW_SECS + 110),
        },
    );
    assert_eq!(
        defer_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 110))
    );
    assert_eq!(
        maintenance::next_maintenance_due_at(&session).unwrap(),
        Some(UnixSeconds::new(NOW_SECS + 110))
    );

    let (deleted_packs, del_packs_out) = rpc_typed(&session, &DeleteRetiredPacksReq { pack_ids });
    assert_eq!(deleted_packs, 1);
    assert_eq!(del_packs_out.next_alarm_at_secs, None);
    assert!(
        git::lookup_objects(&session, &[sha1_oid(0x77, 1)], 0)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        maintenance::next_maintenance_due_at(&session).unwrap(),
        None
    );
}

#[test]
fn migration_0003_pack_clean_backfill_rules() {
    let setup_v2 = |packs: &[(&str, &str, Option<&[u8]>)],
                    refs: &[&str],
                    import_status: Option<&str>|
     -> Vec<PackMeta> {
        let session = RusqliteSession::in_memory(true);
        apply_migrations(&session, &REPO_MIGRATIONS[..2], NOW).unwrap();
        let repo = sample_repo(
            "did:plc:repo00000000000000000099",
            "did:plc:owner0000000000000000001",
            "mig3",
            "mig3",
        );
        lifecycle::create_repo(&session, &repo).unwrap();

        let tip = sha1_oid(0x42, 1);
        for &ref_name in refs {
            session
                .exec(
                    "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                    &[
                        SqlParam::Text(ref_name),
                        SqlParam::Blob(tip.as_bytes()),
                        SqlParam::Int(NOW_SECS),
                    ],
                )
                .unwrap();
        }
        for (idx, &(pack_id, state, inline)) in packs.iter().enumerate() {
            let retiring_at = if state == "retiring" {
                Some(NOW_SECS + 900)
            } else {
                None
            };
            session
                .exec(
                    "INSERT INTO git_packs \
                     (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) \
                     VALUES (?, 0, 1024, 10, ?, ?, ?, ?)",
                    &[
                        SqlParam::Text(pack_id),
                        SqlParam::from(inline),
                        SqlParam::Text(state),
                        SqlParam::from(retiring_at),
                        SqlParam::Int(NOW_SECS + idx as i64),
                    ],
                )
                .unwrap();
        }
        if let Some(status) = import_status {
            session
                .exec(
                    "INSERT INTO import_state (id, source_url, status, message, updated_at) \
                     VALUES (1, 'https://example.test/repo.git', ?, NULL, ?)",
                    &[SqlParam::Text(status), SqlParam::Int(NOW_SECS)],
                )
                .unwrap();
        }

        schema::migrate_repo(&session, UnixSeconds::new(NOW_SECS + 10)).unwrap();
        let listed = git::list_packs(&session).unwrap();
        let headers = git::list_pack_headers(&session).unwrap();
        assert_eq!(
            listed
                .iter()
                .map(|p| (&p.pack_id, p.clean))
                .collect::<Vec<_>>(),
            headers
                .iter()
                .map(|p| (&p.pack_id, p.clean))
                .collect::<Vec<_>>()
        );
        listed
    };

    // Single active non-inline pack, only public refs, import_state = present
    // -> active pack backfilled to clean = true; retiring pack stays false.
    let clean_case = setup_v2(
        &[("p-active", "active", None), ("p-old", "retiring", None)],
        &["refs/heads/main", "refs/tags/v1.0"],
        Some("present"),
    );
    assert!(clean_case[0].clean);
    assert!(!clean_case[1].clean);

    // Inline active pack must never be backfilled to clean = true.
    let inline_case = setup_v2(
        &[("p-inline", "active", Some(b"PACK"))],
        &["refs/heads/main"],
        Some("present"),
    );
    assert!(!inline_case[0].clean);

    // Multiple active packs must remain clean = false.
    let multi_case = setup_v2(
        &[("p1", "active", None), ("p2", "active", None)],
        &["refs/heads/main"],
        Some("present"),
    );
    assert!(multi_case.iter().all(|p| !p.clean));

    // Any non-public ref prevents clean backfill.
    let non_public_ref_case = setup_v2(
        &[("p1", "active", None)],
        &["refs/heads/main", "refs/tngl/keep/pr-1"],
        Some("present"),
    );
    assert!(!non_public_ref_case[0].clean);

    // Without import_state = 'present', pack stays clean = false.
    let no_import_case = setup_v2(&[("p1", "active", None)], &["refs/heads/main"], None);
    assert!(!no_import_case[0].clean);

    let fetching_case = setup_v2(
        &[("p1", "active", None)],
        &["refs/heads/main"],
        Some("fetching"),
    );
    assert!(!fetching_case[0].clean);
}

#[test]
fn commit_push_pack_clean_invariants() {
    let c1 = sha1_oid(0x51, 1);
    let c2 = sha1_oid(0x51, 2);

    let make_pack = |pack_id: &str, inline: Option<Bytes>, clean: bool| PushPack {
        meta: PackMeta {
            pack_id: pack_id.to_owned(),
            level: 0,
            byte_size: 4096,
            object_count: 5,
            inline_bytes: inline,
            state: PackState::Active,
            created_at_secs: NOW,
            clean,
        },
        index: PackIndex::Inline {
            objects: vec![],
            commits: vec![],
        },
    };
    let push_tx = |ref_updates: Vec<RefUpdate>, pack: Option<PushPack>| PushCommitTx {
        ref_updates,
        new_default_branch: None,
        pack,
        record_writes: vec![],
        at_commit: None,
        outbox: None,
        reflog: None,
    };

    // 1. Initial clean remote import preserves clean = true; ref-only public
    //    Create keeps it clean; a second pack clears both packs to clean =
    //    false.
    let (session, _) = setup_repo();
    git::commit_push(
        &session,
        NOW,
        &push_tx(
            vec![
                RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c1 },
                },
                RefUpdate {
                    name: RefName::new("refs/tags/v1").unwrap(),
                    transition: RefTransition::Create { new: c1 },
                },
            ],
            Some(make_pack("p-import", None, true)),
        ),
        None,
    )
    .unwrap();
    assert!(git::list_packs(&session).unwrap()[0].clean);
    assert!(git::list_pack_headers(&session).unwrap()[0].clean);

    // Public Create without a new pack keeps the single pack clean.
    git::commit_push(
        &session,
        UnixSeconds::new(NOW_SECS + 1),
        &push_tx(
            vec![RefUpdate {
                name: RefName::new("refs/tags/v1.1").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            None,
        ),
        None,
    )
    .unwrap();
    assert!(git::list_pack_headers(&session).unwrap()[0].clean);

    // Pushing a second pack invalidates existing active pack and marks new pack
    // dirty.
    git::commit_push(
        &session,
        UnixSeconds::new(NOW_SECS + 2),
        &push_tx(
            vec![RefUpdate {
                name: RefName::new("refs/heads/feat").unwrap(),
                transition: RefTransition::Create { new: c2 },
            }],
            Some(make_pack("p-second", None, true)),
        ),
        None,
    )
    .unwrap();
    let packs = git::list_pack_headers(&session).unwrap();
    assert_eq!(packs.len(), 2);
    assert!(packs.iter().all(|p| !p.clean));

    // 2. Inline pack can never be persisted with clean = true.
    let (inline_session, _) = setup_repo();
    git::commit_push(
        &inline_session,
        NOW,
        &push_tx(
            vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            Some(make_pack(
                "p-inline",
                Some(Bytes::from_static(b"PACK")),
                true,
            )),
        ),
        None,
    )
    .unwrap();
    assert!(!git::list_packs(&inline_session).unwrap()[0].clean);
    assert!(!git::list_pack_headers(&inline_session).unwrap()[0].clean);

    // 3. Advance, Delete, and non-public ref updates each clear clean on active
    //    packs.
    for dirty_update in [
        RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Advance { old: c1, new: c2 },
        },
        RefUpdate {
            name: RefName::new("refs/heads/main").unwrap(),
            transition: RefTransition::Delete { old: c1 },
        },
        RefUpdate {
            name: RefName::new("refs/tngl/keep/pr-7").unwrap(),
            transition: RefTransition::Create { new: c1 },
        },
    ] {
        let (s, _) = setup_repo();
        git::commit_push(
            &s,
            NOW,
            &push_tx(
                vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c1 },
                }],
                Some(make_pack("p-clean", None, true)),
            ),
            None,
        )
        .unwrap();
        assert!(git::list_pack_headers(&s).unwrap()[0].clean);

        git::commit_push(
            &s,
            UnixSeconds::new(NOW_SECS + 1),
            &push_tx(vec![dirty_update], None),
            None,
        )
        .unwrap();
        assert!(!git::list_pack_headers(&s).unwrap()[0].clean);
    }

    // 4. Pre-existing non-public ref prevents a new pack from being marked
    //    clean.
    let (pre_non_public, _) = setup_repo();
    git::commit_push(
        &pre_non_public,
        NOW,
        &push_tx(
            vec![RefUpdate {
                name: RefName::new("refs/tngl/keep/pr-9").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            None,
        ),
        None,
    )
    .unwrap();
    git::commit_push(
        &pre_non_public,
        UnixSeconds::new(NOW_SECS + 1),
        &push_tx(
            vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            Some(make_pack("p-after-keep", None, true)),
        ),
        None,
    )
    .unwrap();
    assert!(!git::list_pack_headers(&pre_non_public).unwrap()[0].clean);
}

#[test]
fn apply_compaction_pack_clean_invariants() {
    let c1 = sha1_oid(0x61, 1);
    let c2 = sha1_oid(0x61, 2);

    let seed_push = |session: &RusqliteSession, pack_id: &str, ref_name: &str, oid: Oid| {
        git::commit_push(
            session,
            NOW,
            &PushCommitTx {
                ref_updates: vec![RefUpdate {
                    name: RefName::new(ref_name).unwrap(),
                    transition: RefTransition::Create { new: oid },
                }],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: pack_id.to_owned(),
                        level: 0,
                        byte_size: 1024,
                        object_count: 1,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: NOW,
                        clean: false,
                    },
                    index: PackIndex::Inline {
                        objects: vec![PackLocation {
                            oid,
                            kind: ObjectKind::Commit,
                            pack_id: pack_id.to_owned(),
                            pack_offset: 12,
                            compressed_len: 10,
                            uncompressed_len: 10,
                            delta_base: None,
                        }],
                        commits: vec![],
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
            None,
        )
        .unwrap();
    };

    let swap = |new_pack_id: &str, inline: Option<Bytes>, clean: bool, retire: Vec<String>| {
        CompactionSwapTx {
            new_pack: PackMeta {
                pack_id: new_pack_id.to_owned(),
                level: 1,
                byte_size: 512,
                object_count: 1,
                inline_bytes: inline,
                state: PackState::Active,
                created_at_secs: UnixSeconds::new(NOW_SECS + 10),
                clean,
            },
            objects: CompactionIndex::Inline {
                objects: vec![PackLocation {
                    oid: c1,
                    kind: ObjectKind::Commit,
                    pack_id: new_pack_id.to_owned(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 10,
                    delta_base: None,
                }],
            },
            retire_pack_ids: retire,
            retiring_at: UnixSeconds::new(NOW_SECS + 900),
            expected_refs_digest: None,
        }
    };

    // 1. Sole active remote L1 pack with only public refs preserves clean =
    //    true.
    let (s_clean, _) = setup_repo();
    seed_push(&s_clean, "l0-1", "refs/heads/main", c1);
    git::apply_compaction(
        &s_clean,
        &swap("l1-clean", None, true, vec!["l0-1".into()]),
        None,
    )
    .unwrap();
    let active_clean: Vec<PackMeta> = git::list_pack_headers(&s_clean)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_clean.len(), 1);
    assert_eq!(active_clean[0].pack_id, "l1-clean");
    assert!(active_clean[0].clean);

    // 2. Inline compacted pack is forced to clean = false by upsert_pack.
    let (s_inline, _) = setup_repo();
    seed_push(&s_inline, "l0-1", "refs/heads/main", c1);
    git::apply_compaction(
        &s_inline,
        &swap(
            "l1-inline",
            Some(Bytes::from_static(b"PACK")),
            true,
            vec!["l0-1".into()],
        ),
        None,
    )
    .unwrap();
    let active_inline: Vec<PackMeta> = git::list_pack_headers(&s_inline)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_inline.len(), 1);
    assert!(!active_inline[0].clean);

    // 3. Concurrent active pack not retired by compaction clears clean on all
    //    active packs.
    let (s_concurrent, _) = setup_repo();
    seed_push(&s_concurrent, "l0-1", "refs/heads/main", c1);
    seed_push(&s_concurrent, "l0-concurrent", "refs/heads/feat", c2);
    git::apply_compaction(
        &s_concurrent,
        &swap("l1-raced", None, true, vec!["l0-1".into()]),
        None,
    )
    .unwrap();
    let active_raced: Vec<PackMeta> = git::list_pack_headers(&s_concurrent)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_raced.len(), 2);
    assert!(active_raced.iter().all(|p| !p.clean));

    // 4. Non-public ref present at compaction commit time clears clean = false.
    let (s_keep, _) = setup_repo();
    seed_push(&s_keep, "l0-1", "refs/heads/main", c1);
    git::commit_push(
        &s_keep,
        UnixSeconds::new(NOW_SECS + 1),
        &PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/tngl/keep/pr-5").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            new_default_branch: None,
            pack: None,
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();
    git::apply_compaction(
        &s_keep,
        &swap("l1-keep", None, true, vec!["l0-1".into()]),
        None,
    )
    .unwrap();
    let active_keep: Vec<PackMeta> = git::list_pack_headers(&s_keep)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_keep.len(), 1);
    assert!(!active_keep[0].clean);
}

#[test]
fn apply_compaction_forces_clean_false_on_concurrent_ref_delete_or_force_push() {
    let c1 = sha1_oid(0x71, 1);
    let c2 = sha1_oid(0x71, 2);

    let seed_two_refs = || -> (RusqliteSession, String) {
        let (session, _) = setup_repo();
        git::commit_push(
            &session,
            NOW,
            &PushCommitTx {
                ref_updates: vec![
                    RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: c2 },
                    },
                    RefUpdate {
                        name: RefName::new("refs/heads/feat").unwrap(),
                        transition: RefTransition::Create { new: c1 },
                    },
                ],
                new_default_branch: None,
                pack: Some(PushPack {
                    meta: PackMeta {
                        pack_id: "l0-base".to_owned(),
                        level: 0,
                        byte_size: 1024,
                        object_count: 2,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: NOW,
                        clean: true,
                    },
                    index: PackIndex::Inline {
                        objects: vec![
                            PackLocation {
                                oid: c1,
                                kind: ObjectKind::Commit,
                                pack_id: "l0-base".to_owned(),
                                pack_offset: 12,
                                compressed_len: 10,
                                uncompressed_len: 10,
                                delta_base: None,
                            },
                            PackLocation {
                                oid: c2,
                                kind: ObjectKind::Commit,
                                pack_id: "l0-base".to_owned(),
                                pack_offset: 24,
                                compressed_len: 10,
                                uncompressed_len: 10,
                                delta_base: None,
                            },
                        ],
                        commits: vec![],
                    },
                }),
                record_writes: vec![],
                at_commit: None,
                outbox: None,
                reflog: None,
            },
            None,
        )
        .unwrap();

        let snap = git::list_refs(&session).unwrap();
        let digest = refs_snapshot_digest(snap.refs.iter().map(|(name, oid)| (name.as_str(), oid)));
        (session, digest)
    };

    let make_swap = |pack_id: &str, expected_digest: String| CompactionSwapTx {
        new_pack: PackMeta {
            pack_id: pack_id.to_owned(),
            level: 1,
            byte_size: 512,
            object_count: 2,
            inline_bytes: None,
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(NOW_SECS + 10),
            clean: true,
        },
        objects: CompactionIndex::Inline {
            objects: vec![
                PackLocation {
                    oid: c1,
                    kind: ObjectKind::Commit,
                    pack_id: pack_id.to_owned(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 10,
                    delta_base: None,
                },
                PackLocation {
                    oid: c2,
                    kind: ObjectKind::Commit,
                    pack_id: pack_id.to_owned(),
                    pack_offset: 24,
                    compressed_len: 10,
                    uncompressed_len: 10,
                    delta_base: None,
                },
            ],
        },
        retire_pack_ids: vec!["l0-base".to_owned()],
        retiring_at: UnixSeconds::new(NOW_SECS + 900),
        expected_refs_digest: Some(expected_digest),
    };

    // 1. Unchanged refs -> matching digest preserves clean = true.
    let (s_match, digest_match) = seed_two_refs();
    git::apply_compaction(&s_match, &make_swap("l1-match", digest_match), None).unwrap();
    let active_match: Vec<PackMeta> = git::list_pack_headers(&s_match)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_match.len(), 1);
    assert!(active_match[0].clean);

    // 2. Concurrent ref delete between snapshot and apply_compaction forces
    //    clean = false.
    let (s_del, digest_del) = seed_two_refs();
    git::commit_push(
        &s_del,
        UnixSeconds::new(NOW_SECS + 5),
        &PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/feat").unwrap(),
                transition: RefTransition::Delete { old: c1 },
            }],
            new_default_branch: None,
            pack: None,
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();
    git::apply_compaction(&s_del, &make_swap("l1-after-del", digest_del), None).unwrap();
    let active_del: Vec<PackMeta> = git::list_pack_headers(&s_del)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_del.len(), 1);
    assert!(!active_del[0].clean);

    // 3. Concurrent ref-only force-push rewind between snapshot and
    //    apply_compaction forces clean = false.
    let (s_rewind, digest_rewind) = seed_two_refs();
    git::commit_push(
        &s_rewind,
        UnixSeconds::new(NOW_SECS + 5),
        &PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Advance { old: c2, new: c1 },
            }],
            new_default_branch: None,
            pack: None,
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();
    git::apply_compaction(
        &s_rewind,
        &make_swap("l1-after-rewind", digest_rewind),
        None,
    )
    .unwrap();
    let active_rewind: Vec<PackMeta> = git::list_pack_headers(&s_rewind)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect();
    assert_eq!(active_rewind.len(), 1);
    assert!(!active_rewind[0].clean);
}

#[test]
fn lookup_objects_chunks_over_512_oids_and_resolves_deltas() {
    let (session, _) = setup_repo();
    let count = 600u32;
    let objects: Vec<PackLocation> = (0u32..count)
        .map(|i| PackLocation {
            oid: sha1_oid(0x88, i),
            kind: ObjectKind::Blob,
            pack_id: "pack-big".to_owned(),
            pack_offset: 12 + u64::from(i) * 20,
            compressed_len: 16,
            uncompressed_len: 12,
            delta_base: match i {
                599 => Some(sha1_oid(0x88, 550)),
                550 => Some(sha1_oid(0x88, 10)),
                _ => None,
            },
        })
        .collect();

    git::commit_push(
        &session,
        NOW,
        &PushCommitTx {
            ref_updates: vec![],
            new_default_branch: None,
            pack: Some(PushPack {
                meta: PackMeta {
                    pack_id: "pack-big".to_owned(),
                    level: 0,
                    byte_size: 16_384,
                    object_count: u64::from(count),
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: NOW,
                    clean: false,
                },
                index: PackIndex::Inline {
                    objects: objects.clone(),
                    commits: vec![],
                },
            }),
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();

    let mut query: Vec<Oid> = objects.iter().map(|o| o.oid).collect();
    for missing in 0u32..5 {
        query.push(sha1_oid(0xef, missing));
    }
    let found = git::lookup_objects(&session, &query, 0).unwrap();
    assert_eq!(found.len(), count as usize);
    let found_oids: HashSet<Oid> = found.iter().map(|o| o.oid).collect();
    let expected_oids: HashSet<Oid> = objects.iter().map(|o| o.oid).collect();
    assert_eq!(found_oids, expected_oids);

    let chain = git::lookup_objects(&session, &[sha1_oid(0x88, 599)], 4).unwrap();
    let chain_oids: HashSet<Oid> = chain.iter().map(|o| o.oid).collect();
    assert_eq!(
        chain_oids,
        HashSet::from([sha1_oid(0x88, 599), sha1_oid(0x88, 550), sha1_oid(0x88, 10)])
    );
}

#[test]
fn portable_sql_int_clamping_for_offset_and_compaction_delay() {
    let (session, repo) = setup_repo();

    // Huge delay_secs clamps scheduled_at to MAX_PORTABLE_SQL_INT instead of
    // violating safe-int bounds.
    git::schedule_compaction(&session, NOW, u64::MAX).unwrap();
    assert_eq!(
        maintenance::next_maintenance_due_at(&session).unwrap(),
        Some(UnixSeconds::new(MAX_PORTABLE_SQL_INT))
    );

    // Huge list_record_versions offset clamps cleanly without safe-int error.
    let col = RecordCollection::new("org.tangled.track.ticket").unwrap();
    let rkey = RecordRkey::new("1").unwrap();
    let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
    let (cid, body) = cbor_record("v1");
    let rev = Tid::from_parts(NOW_MICROS, 1).unwrap();
    let commit = signed_commit_for(
        &repo.did,
        rev,
        &[StoredRecord {
            collection: col.clone(),
            rkey: rkey.clone(),
            cid,
            body: body.clone(),
        }],
    );
    atproto::commit_records(
        &session,
        NOW,
        &RecordCommitTx {
            writes: vec![RecordWrite {
                collection: col.clone(),
                rkey: rkey.clone(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put { cid, body },
                social: None,
                version: Some(RecordVersionWrite {
                    change_id: "c-1".to_owned(),
                    editor: alice,
                    created_at: "2026-01-01T00:00:00Z".to_owned(),
                }),
            }],
            at_commit: commit,
            outbox: None,
        },
    )
    .unwrap();

    let page = atproto::list_record_versions(
        &session,
        &ListRecordVersionsQuery {
            collection: col,
            rkey,
            limit: 10,
            offset: usize::MAX,
            newest_first: true,
        },
    )
    .unwrap();
    assert_eq!(page.total, 1);
    assert!(page.versions.is_empty());
}

fn gzip_ndjson(raw: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw.as_bytes()).unwrap();
    enc.finish().unwrap()
}

#[test]
fn snapshot_export_round_trips_through_ports_decoder_with_pagination() {
    let (session, _repo) = setup_repo();
    let tree = sha1_oid(0xaa, 1);
    let c1 = sha1_oid(0xc0, 1);
    let c2 = sha1_oid(0xc0, 2);
    let c3 = sha1_oid(0xc0, 3);

    let pack_inline = PackMeta {
        pack_id: "pack-inline".to_owned(),
        level: 0,
        byte_size: 256,
        object_count: 5,
        inline_bytes: Some(Bytes::from_static(b"PACK\x00\x00\x00\x02")),
        state: PackState::Active,
        created_at_secs: NOW,
        clean: false,
    };
    let pack_retiring = PackMeta {
        pack_id: "pack-retiring".to_owned(),
        level: 0,
        byte_size: 512,
        object_count: 2,
        inline_bytes: None,
        state: PackState::Retiring {
            retiring_at_secs: UnixSeconds::new(NOW_SECS + 900),
        },
        created_at_secs: UnixSeconds::new(NOW_SECS + 1),
        clean: false,
    };

    let objects_a: Vec<PackLocation> = (0u32..5)
        .map(|i| PackLocation {
            oid: sha1_oid(0x91, i),
            kind: if i == 0 {
                ObjectKind::Commit
            } else {
                ObjectKind::Blob
            },
            pack_id: pack_inline.pack_id.clone(),
            pack_offset: 12 + u64::from(i) * 16,
            compressed_len: 14,
            uncompressed_len: 12,
            delta_base: (i == 4).then(|| sha1_oid(0x91, 3)),
        })
        .collect();
    let commits_a = vec![
        CommitRow {
            oid: c1,
            tree_oid: tree,
            parents: vec![],
            author_time: NOW_SECS,
            committer_time: NOW_SECS,
            author_line: "Alice \"A\" <a@example.test>".to_owned(),
            summary: "initial commit\twith \"quotes\" & unicode 🦀".to_owned(),
        },
        CommitRow {
            oid: c2,
            tree_oid: tree,
            parents: vec![c1],
            author_time: NOW_SECS + 10,
            committer_time: NOW_SECS + 10,
            author_line: "Bob <b@example.test>".to_owned(),
            summary: "second".to_owned(),
        },
        CommitRow {
            oid: c3,
            tree_oid: tree,
            parents: vec![c1, c2],
            author_time: NOW_SECS + 20,
            committer_time: NOW_SECS + 20,
            author_line: "Carol <c@example.test>".to_owned(),
            summary: "merge c1 + c2".to_owned(),
        },
    ];

    git::commit_push(
        &session,
        NOW,
        &PushCommitTx {
            ref_updates: vec![
                RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Create { new: c3 },
                },
                RefUpdate {
                    name: RefName::new("refs/tags/v1").unwrap(),
                    transition: RefTransition::Create { new: c1 },
                },
            ],
            new_default_branch: Some(BranchName::new("trunk").unwrap()),
            pack: Some(PushPack {
                meta: pack_inline.clone(),
                index: PackIndex::Inline {
                    objects: objects_a.clone(),
                    commits: commits_a.clone(),
                },
            }),
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();

    let objects_b = vec![
        PackLocation {
            oid: sha1_oid(0x92, 0),
            kind: ObjectKind::Tree,
            pack_id: pack_retiring.pack_id.clone(),
            pack_offset: 12,
            compressed_len: 20,
            uncompressed_len: 32,
            delta_base: None,
        },
        PackLocation {
            oid: sha1_oid(0x92, 1),
            kind: ObjectKind::Tag,
            pack_id: pack_retiring.pack_id.clone(),
            pack_offset: 32,
            compressed_len: 18,
            uncompressed_len: 24,
            delta_base: None,
        },
    ];
    git::commit_push(
        &session,
        UnixSeconds::new(NOW_SECS + 1),
        &PushCommitTx {
            ref_updates: vec![],
            new_default_branch: None,
            pack: Some(PushPack {
                meta: pack_retiring.clone(),
                index: PackIndex::Inline {
                    objects: objects_b.clone(),
                    commits: vec![],
                },
            }),
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        None,
    )
    .unwrap();

    // Stream full snapshot using small page size (limit = 2) to exercise rowid
    // keyset pagination across multiple pages.
    let mut full_ndjson = snapshot::encode_snapshot_header_ndjson(&session).unwrap();
    let mut obj_rowid = 0i64;
    let mut obj_pages = 0usize;
    loop {
        let page = snapshot::encode_snapshot_objects_page_ndjson(&session, obj_rowid, 2).unwrap();
        if page.count == 0 {
            assert!(page.ndjson.is_empty());
            assert_eq!(page.last_rowid, obj_rowid);
            break;
        }
        obj_pages += 1;
        full_ndjson.push_str(&page.ndjson);
        obj_rowid = page.last_rowid;
        if page.count < 2 {
            break;
        }
    }
    assert_eq!(obj_pages, 4); // 7 objects -> 2 + 2 + 2 + 1

    let mut commit_rowid = 0i64;
    let mut commit_pages = 0usize;
    loop {
        let page =
            snapshot::encode_snapshot_commits_page_ndjson(&session, commit_rowid, 2).unwrap();
        if page.count == 0 {
            break;
        }
        commit_pages += 1;
        full_ndjson.push_str(&page.ndjson);
        commit_rowid = page.last_rowid;
        if page.count < 2 {
            break;
        }
    }
    assert_eq!(commit_pages, 2); // 3 commits -> 2 + 1

    let decoded = decode_git_snapshot_ndjson_gz(&gzip_ndjson(&full_ndjson)).unwrap();
    let mut expected_objects = objects_a;
    expected_objects.extend(objects_b);
    let expected = RepoGitSnapshot {
        object_format: ObjectFormat::Sha1,
        default_branch: Some(BranchName::new("trunk").unwrap()),
        refs: [
            (RefName::new("refs/heads/main").unwrap(), c3),
            (RefName::new("refs/tags/v1").unwrap(), c1),
        ]
        .into_iter()
        .collect(),
        packs: vec![pack_inline, pack_retiring],
        objects: expected_objects,
        commits: commits_a,
    };
    assert_eq!(decoded, expected);

    // Header + objects only (include_commits = false) decodes with empty
    // commits.
    let mut no_commits_ndjson = snapshot::encode_snapshot_header_ndjson(&session).unwrap();
    let all_objs = snapshot::encode_snapshot_objects_page_ndjson(&session, 0, 100).unwrap();
    no_commits_ndjson.push_str(&all_objs.ndjson);
    let decoded_no_commits =
        decode_git_snapshot_ndjson_gz(&gzip_ndjson(&no_commits_ndjson)).unwrap();
    assert!(decoded_no_commits.commits.is_empty());
    assert_eq!(decoded_no_commits.objects.len(), 7);
}

#[test]
fn staged_index_chunk_ingest_round_trips_push_compaction_and_cleanup() {
    let (session, _repo) = setup_repo();
    let tree = sha1_oid(0xbb, 1);
    let c1 = sha1_oid(0xd0, 1);
    let c2 = sha1_oid(0xd0, 2);

    // Build 32 objects (>14 rows batch) + 20 commits (>12 rows batch),
    // including a delta object later upgraded to full in a second chunk.
    let mut objects: Vec<PackLocation> = (0u32..32)
        .map(|i| PackLocation {
            oid: if i == 0 { c1 } else { sha1_oid(0xd1, i) },
            kind: if i == 0 {
                ObjectKind::Commit
            } else {
                ObjectKind::Blob
            },
            pack_id: "ignored".to_owned(),
            pack_offset: 12 + u64::from(i) * 16,
            compressed_len: 14,
            uncompressed_len: 12,
            delta_base: (i == 5).then(|| sha1_oid(0xd1, 4)),
        })
        .collect();
    let commits: Vec<CommitRow> = (0u32..20)
        .map(|i| CommitRow {
            oid: if i == 0 { c1 } else { sha1_oid(0xd2, i) },
            tree_oid: tree,
            parents: if i == 0 { vec![] } else { vec![c1] },
            author_time: NOW_SECS + i64::from(i),
            committer_time: NOW_SECS + i64::from(i),
            author_line: "Dev <dev@example.test>".to_owned(),
            summary: format!("staged-chunk-{i}"),
        })
        .collect();

    let encoded = encode_staged_pack_index_ndjson(&objects, &commits).unwrap();
    let ndjson = std::str::from_utf8(&encoded).unwrap();
    let lines: Vec<&str> = ndjson.lines().collect();
    let (part1, part2) = lines.split_at(lines.len() / 2);
    let chunk1 = format!("{}\r\n\r\n", part1.join("\r\n"));
    let mut chunk2 = format!("{}\n", part2.join("\n"));
    // Append a full-object upgrade for oid(5) (previously delta).
    let upgrade_line = encode_staged_pack_index_ndjson(
        &[PackLocation {
            oid: sha1_oid(0xd1, 5),
            kind: ObjectKind::Blob,
            pack_id: "ignored".to_owned(),
            pack_offset: 999,
            compressed_len: 20,
            uncompressed_len: 12,
            delta_base: None,
        }],
        &[],
    )
    .unwrap();
    chunk2.push_str(std::str::from_utf8(&upgrade_line).unwrap());

    let push_stage = "stage-ndjson-push";
    let n1 = snapshot::ingest_staged_index_chunk(&session, push_stage, &chunk1).unwrap();
    let n2 = snapshot::ingest_staged_index_chunk(&session, push_stage, &chunk2).unwrap();
    assert_eq!(n1 + n2, 32 + 20 + 1);

    // Commit push referencing push_stage.
    git::commit_push(
        &session,
        NOW,
        &PushCommitTx {
            ref_updates: vec![RefUpdate {
                name: RefName::new("refs/heads/main").unwrap(),
                transition: RefTransition::Create { new: c1 },
            }],
            new_default_branch: None,
            pack: Some(PushPack {
                meta: PackMeta {
                    pack_id: "pack-ndjson-l0".to_owned(),
                    level: 0,
                    byte_size: 4096,
                    object_count: 32,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: NOW,
                    clean: false,
                },
                index: PackIndex::Staged {
                    index_key: "staging/indexes/push.ndjson".to_owned(),
                },
            }),
            record_writes: vec![],
            at_commit: None,
            outbox: None,
            reflog: None,
        },
        Some(push_stage),
    )
    .unwrap();

    // Upgraded object oid(5) is stored as full (delta_base = None) at offset
    // 999.
    let looked = git::lookup_objects(&session, &[c1, sha1_oid(0xd1, 5)], 0).unwrap();
    let by_oid: HashMap<Oid, PackLocation> = looked.into_iter().map(|l| (l.oid, l)).collect();
    assert_eq!(by_oid[&c1].pack_id, "pack-ndjson-l0");
    assert_eq!(by_oid[&sha1_oid(0xd1, 5)].delta_base, None);
    assert_eq!(by_oid[&sha1_oid(0xd1, 5)].pack_offset, 999);
    assert_eq!(
        commit_graph::count_reachable_commits(&session, c1).unwrap(),
        1
    );

    // Compact via ingest_staged_index_chunk + apply_compaction.
    let compact_stage = "stage-ndjson-compact";
    objects.truncate(1); // keep only c1
    let compact_ndjson = encode_staged_pack_index_ndjson(&objects, &[]).unwrap();
    let ingested = snapshot::ingest_staged_index_chunk(
        &session,
        compact_stage,
        std::str::from_utf8(&compact_ndjson).unwrap(),
    )
    .unwrap();
    assert_eq!(ingested, 1);

    git::apply_compaction(
        &session,
        &CompactionSwapTx {
            new_pack: PackMeta {
                pack_id: "pack-ndjson-l1".to_owned(),
                level: 1,
                byte_size: 512,
                object_count: 1,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: UnixSeconds::new(NOW_SECS + 5),
                clean: true,
            },
            objects: CompactionIndex::Staged {
                index_key: "staging/indexes/compact.ndjson".to_owned(),
            },
            retire_pack_ids: vec!["pack-ndjson-l0".to_owned()],
            retiring_at: UnixSeconds::new(NOW_SECS + 600),
            expected_refs_digest: None,
        },
        Some(compact_stage),
    )
    .unwrap();

    let post = git::lookup_objects(&session, &[c1, sha1_oid(0xd1, 5)], 0).unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0].pack_id, "pack-ndjson-l1");

    // cleanup_staged_index removes abandoned staged rows cleanly.
    let orphan_stage = "stage-abandoned";
    let orphan_ndjson = encode_staged_pack_index_ndjson(
        &[PackLocation {
            oid: c2,
            kind: ObjectKind::Commit,
            pack_id: "ignored".to_owned(),
            pack_offset: 12,
            compressed_len: 10,
            uncompressed_len: 10,
            delta_base: None,
        }],
        &[],
    )
    .unwrap();
    snapshot::ingest_staged_index_chunk(
        &session,
        orphan_stage,
        std::str::from_utf8(&orphan_ndjson).unwrap(),
    )
    .unwrap();
    snapshot::cleanup_staged_index(&session, orphan_stage).unwrap();
    let staged_cnt: i64 = session
        .fetch_one("SELECT COUNT(*) FROM _staged_git_objects", &[])
        .unwrap();
    assert_eq!(staged_cnt, 0);

    // Malformed staged lines reject cleanly with PortError::Corrupt.
    for bad in [
        r#"["x","bad"]"#,
        r#"["o","not-hex",1,12,10,10,null]"#,
        r#"["o","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",9,12,10,10,null]"#,
        r#"["o","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",1,12,10,10,null,"extra"]"#,
        r#"["c","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[],1,2,"a"]"#,
    ] {
        assert!(
            matches!(
                snapshot::ingest_staged_index_chunk(&session, "bad", bad),
                Err(PortError::Corrupt(_))
            ),
            "expected Corrupt for {bad}"
        );
    }
}

struct InMemRepoTransport {
    dbs: Mutex<HashMap<RepoDid, rusqlite::Connection>>,
    dirty: Mutex<HashSet<RepoDid>>,
}

impl InMemRepoTransport {
    fn new() -> Self {
        Self {
            dbs: Mutex::new(HashMap::new()),
            dirty: Mutex::new(HashSet::new()),
        }
    }
}

#[portable_async_trait]
impl RepoOpTransport for InMemRepoTransport {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        let mut dbs = self.dbs.lock().unwrap();
        match O::POLICY.missing_repo {
            MissingRepoPolicy::Delete => {
                dbs.remove(repo);
                self.dirty.lock().unwrap().remove(repo);
                return O::missing_repo_default().ok_or_else(|| {
                    PortError::Internal("delete op missing default response".to_owned())
                });
            }
            MissingRepoPolicy::Create => {
                if !dbs.contains_key(repo) {
                    let conn = open_sqlite(None, REPO_MIGRATIONS, true, NOW)?;
                    dbs.insert(repo.clone(), conn);
                }
            }
            MissingRepoPolicy::Default => {
                if !dbs.contains_key(repo) {
                    return O::missing_repo_default().ok_or_else(|| {
                        PortError::Internal("default op missing default response".to_owned())
                    });
                }
            }
            MissingRepoPolicy::Error => {
                if !dbs.contains_key(repo) {
                    return Err(PortError::NotFound(repo.as_str().to_owned()));
                }
            }
        }
        let conn = dbs
            .get(repo)
            .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
        let effect = run_repo_op(&ConnSession::new(conn), op, NOW, NOW_MICROS, None)?;
        if effect.schedule_alarm {
            self.dirty.lock().unwrap().insert(repo.clone());
        }
        Ok(effect.value)
    }
}

#[test]
fn repo_store_client_executes_ops_opt_b64_bytes_and_admit_jti_requires_meta() {
    // OptB64Bytes wire compatibility with Option<String>.
    assert_eq!(serde_json::to_string(&OptB64Bytes(None)).unwrap(), "null");
    let encoded = serde_json::to_string(&OptB64Bytes(Some(Bytes::from_static(b"car")))).unwrap();
    assert_eq!(encoded, "\"Y2Fy\"");
    assert_eq!(
        serde_json::from_str::<OptB64Bytes>(&encoded).unwrap(),
        OptB64Bytes(Some(Bytes::from_static(b"car")))
    );
    assert_eq!(
        serde_json::from_str::<OptB64Bytes>("null").unwrap(),
        OptB64Bytes(None)
    );

    // atproto::admit_jti rejects missing repo_meta inside its transaction.
    let empty_session = RusqliteSession::in_memory(true);
    schema::migrate_repo(&empty_session, NOW).unwrap();
    let issuer = AccountDid::new("did:plc:issuer000000000000000001").unwrap();
    assert!(matches!(
        atproto::admit_jti(
            &empty_session,
            &issuer,
            "jti-1",
            NOW_MICROS + 100,
            NOW_MICROS
        ),
        Err(PortError::NotFound(_))
    ));

    // RepoStoreClient over Arc<InMemRepoTransport> exercises CREATE, DEFAULT,
    // ERROR, DELETE, ExportCarReq (OptB64Bytes), LookupLfsObjectsReq alarm,
    // and default stage_git_snapshot.
    let transport = Arc::new(InMemRepoTransport::new());
    let client = RepoStoreClient::new(Arc::clone(&transport));
    let repo = sample_repo(
        "did:plc:clientrepo00000000000001",
        issuer.as_str(),
        "demo",
        "demo",
    );

    // Missing repo respects Default vs Error policies.
    assert_eq!(block_on(client.get_repo(&repo.did)).unwrap(), None);
    assert!(block_on(client.all_records(&repo.did)).unwrap().is_empty());
    assert_eq!(block_on(client.export_car(&repo.did, None)).unwrap(), None);
    assert!(matches!(
        block_on(client.list_refs(&repo.did)),
        Err(PortError::NotFound(_))
    ));

    // Create, commit a record, export CAR, verify LFS miss marks dirty.
    block_on(client.create_repo(repo.clone())).unwrap();
    assert_eq!(
        block_on(client.get_repo(&repo.did)).unwrap(),
        Some(repo.clone())
    );
    assert!(block_on(client.admit_jti(&repo.did, &issuer, "jti-1", NOW_MICROS + 1_000)).unwrap());
    assert!(!block_on(client.admit_jti(&repo.did, &issuer, "jti-1", NOW_MICROS + 1_000)).unwrap());

    let col = RecordCollection::new("org.tangled.test").unwrap();
    let rkey = RecordRkey::new("r1").unwrap();
    let (cid, body) = cbor_record("hello");
    let rev = Tid::from_parts(NOW_MICROS, 1).unwrap();
    let commit = signed_commit_for(
        &repo.did,
        rev,
        &[StoredRecord {
            collection: col.clone(),
            rkey: rkey.clone(),
            cid,
            body: body.clone(),
        }],
    );
    block_on(client.commit_records(
        &repo.did,
        RecordCommitTx {
            writes: vec![RecordWrite {
                collection: col,
                rkey,
                swap: SwapCondition::MustNotExist,
                kind: RecordWriteKind::Put { cid, body },
                social: None,
                version: None,
            }],
            at_commit: commit.clone(),
            outbox: None,
        },
    ))
    .unwrap();
    assert!(transport.dirty.lock().unwrap().remove(&repo.did));

    let car = block_on(client.export_car(&repo.did, None))
        .unwrap()
        .expect("expected CAR bytes");
    assert_eq!(decode_car(&car).unwrap().roots, vec![commit.head.cid.cid()]);

    // ExportCarReq typed RPC also returns OptB64Bytes directly.
    let (session, _) = setup_repo();
    let (empty_car, _) = rpc_typed(&session, &ExportCarReq { path_filter: None });
    assert_eq!(empty_car, OptB64Bytes(None));

    // Missing LFS object schedules unverified sweep and marks repo dirty.
    let missing_oid = Sha256Digest::hash(b"missing-lfs");
    let found = block_on(client.lookup_lfs_objects(&repo.did, &[missing_oid])).unwrap();
    assert!(found.is_empty());
    assert!(transport.dirty.lock().unwrap().contains(&repo.did));

    // Default stage_git_snapshot returns Unsupported.
    assert!(matches!(
        block_on(client.stage_git_snapshot(&repo.did, "snap-key", true)),
        Err(PortError::Unsupported(_))
    ));

    // Delete repo clears DB & dirty state cleanly and is idempotent.
    block_on(client.delete_repo(&repo.did)).unwrap();
    assert!(!transport.dirty.lock().unwrap().contains(&repo.did));
    assert_eq!(block_on(client.get_repo(&repo.did)).unwrap(), None);
    block_on(client.delete_repo(&repo.did)).unwrap();
}
