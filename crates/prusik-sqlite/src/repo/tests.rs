use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_atproto::repo::{self as atrepo, Ipld, decode_car, encode};
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow, CompactionIndex,
    CompactionSwapTx, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    LFS_GC_GRACE_SECS, ListRecordVersionsQuery, ListRecordsQuery, OutboxEntry, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PrivateOpsPage, PullMirrorState,
    PullMirrorSyncStatus, PushCommitTx, PushPack, RecordCidEntry, RecordCommitTx,
    RecordVersionWrite, RecordVersionsPage, RecordWrite, RecordWriteKind, RefSnapshot, RefUpdate,
    RemoteSyncAuth, RepoGitSnapshot, RepoMaintenanceState, RepoPatch, SignedAtCommit,
    SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
    SwapCondition, UNVERIFIED_LFS_INITIAL_DELAY_SECS, decode_git_snapshot_ndjson_gz,
    encode_staged_pack_index_ndjson, refs_snapshot_digest,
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
    ListPendingOutboxReq, LookupObjectsReq, NextMaintenanceDueAtReq, OptB64Bytes,
    RecordOutboxFailureReq, RepoRpcOutcome, RevReq, StageGitSnapshotReq, StagedRpcPlan,
    TakeDueCompactionReq, dispatch_repo_rpc, prepare_staged_repo_rpc,
};
use super::{atproto, commit_graph, git, lifecycle, maintenance, schema, snapshot};
use crate::migrations::REPO_MIGRATIONS;
use crate::rpc_util::RpcMethod;
use crate::session::{MAX_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlSession, apply_migrations};
use crate::test_support::{RusqliteSession, decode_err, decode_ok, sample_repo, sha1_oid};

const NOW_SECS: i64 = 1_700_000_000;
const NOW: UnixSeconds = UnixSeconds::new(NOW_SECS);
const NOW_MICROS: u64 = 1_700_000_000_000_000;

fn setup_repo() -> (RusqliteSession, HostedRepo) {
    let s = RusqliteSession::in_memory(true);
    schema::migrate_repo(&s, NOW).unwrap();
    schema::init_staged_index_tables(&s).unwrap();

    let repo = sample_repo(
        "did:plc:repo00000000000000000001",
        "did:plc:owner0000000000000000001",
        "prusik",
        "prusik",
    );
    let out = rpc_call(
        &s,
        CreateRepoReq::METHOD,
        &CreateRepoReq(repo.clone()),
        None,
    );
    decode_ok::<()>(&out.envelope_json);
    assert_eq!(out.next_alarm_at_secs, None);
    assert!(!out.clear_alarm);
    assert!(out.failed_import.is_none());

    (s, repo)
}

fn rpc_call(
    s: &RusqliteSession,
    method: &str,
    payload: &impl serde::Serialize,
    stage_id: Option<&str>,
) -> RepoRpcOutcome {
    dispatch_repo_rpc(
        s,
        method,
        &serde_json::to_string(payload).unwrap(),
        NOW,
        NOW_MICROS,
        stage_id,
    )
}

fn rpc_ok<T: serde::de::DeserializeOwned>(
    s: &RusqliteSession,
    method: &str,
    payload: &impl serde::Serialize,
) -> T {
    decode_ok(&rpc_call(s, method, payload, None).envelope_json)
}

fn rpc_typed<M: RpcMethod>(s: &RusqliteSession, req: &M) -> (M::Response, RepoRpcOutcome) {
    let out = rpc_call(s, M::METHOD, req, None);
    (decode_ok(&out.envelope_json), out)
}

fn mk_ref(name: &str, transition: RefTransition) -> RefUpdate {
    RefUpdate {
        name: RefName::new(name).unwrap(),
        transition,
    }
}

fn mk_pack_meta(id: &str, level: u8, byte_size: u64, object_count: u64) -> PackMeta {
    PackMeta {
        pack_id: id.to_owned(),
        level,
        byte_size,
        object_count,
        inline_bytes: None,
        state: PackState::Active,
        created_at_secs: NOW,
        clean: false,
    }
}

fn mk_loc(
    oid: Oid,
    kind: ObjectKind,
    pack_id: &str,
    offset: u64,
    delta_base: Option<Oid>,
) -> PackLocation {
    PackLocation {
        oid,
        kind,
        pack_id: pack_id.to_owned(),
        pack_offset: offset,
        compressed_len: 16,
        uncompressed_len: 12,
        delta_base,
    }
}

fn mk_commit(oid: Oid, tree_oid: Oid, parents: Vec<Oid>, time: i64, summary: &str) -> CommitRow {
    CommitRow {
        oid,
        tree_oid,
        parents,
        author_time: time,
        committer_time: time,
        author_line: "Alice <alice@example.test>".to_owned(),
        summary: summary.to_owned(),
    }
}

fn mk_push(ref_updates: Vec<RefUpdate>, pack: Option<PushPack>) -> PushCommitTx {
    PushCommitTx {
        ref_updates,
        new_default_branch: None,
        pack,
        record_writes: vec![],
        at_commit: None,
        outbox: None,
        reflog: None,
    }
}

fn mk_swap(
    pack_id: &str,
    objects: CompactionIndex,
    retire: Vec<&str>,
    clean: bool,
) -> CompactionSwapTx {
    let mut meta = mk_pack_meta(pack_id, 1, 512, 1);
    meta.created_at_secs = UnixSeconds::new(NOW_SECS + 10);
    meta.clean = clean;

    CompactionSwapTx {
        new_pack: meta,
        objects,
        retire_pack_ids: retire.into_iter().map(str::to_owned).collect(),
        retiring_at: UnixSeconds::new(NOW_SECS + 900),
        expected_refs_digest: None,
    }
}

fn cbor_record(label: &str) -> (RecordCid, Bytes) {
    let map = BTreeMap::from([
        (
            "$type".to_owned(),
            Ipld::String("org.tangled.test".to_owned()),
        ),
        ("label".to_owned(), Ipld::String(label.to_owned())),
    ]);
    let raw = encode(&Ipld::Map(map)).unwrap();

    (RecordCid::from_dag_cbor(&raw), Bytes::from(raw))
}

fn signed_commit_for(repo_did: &RepoDid, rev: Tid, records: &[StoredRecord]) -> SignedAtCommit {
    let entries: BTreeMap<String, atrepo::Cid> = records
        .iter()
        .map(|r| (format!("{}/{}", r.collection, r.rkey), r.cid.cid()))
        .collect();
    let mst = atrepo::build(&entries).unwrap();
    let commit_bytes = encode(&Ipld::Map(BTreeMap::from([
        ("did".to_owned(), Ipld::String(repo_did.as_str().to_owned())),
        ("version".to_owned(), Ipld::Integer(3)),
        ("data".to_owned(), Ipld::Link(mst.root)),
        ("rev".to_owned(), Ipld::String(rev.as_str().to_owned())),
        ("prev".to_owned(), Ipld::Null),
        ("sig".to_owned(), Ipld::Bytes(vec![0u8; 64])),
    ])))
    .unwrap();

    SignedAtCommit {
        head: CommitHead {
            cid: RecordCid::from_dag_cbor(&commit_bytes),
            rev,
            data_cid: RecordCid::new(mst.root).unwrap(),
        },
        commit_bytes: Bytes::from(commit_bytes),
    }
}

fn gzip_ndjson(raw: &str) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw.as_bytes()).unwrap();

    enc.finish().unwrap()
}

fn active_pack_headers(s: &RusqliteSession) -> Vec<PackMeta> {
    git::list_pack_headers(s)
        .unwrap()
        .into_iter()
        .filter(|p| p.state == PackState::Active)
        .collect()
}

#[test]
fn lifecycle_import_handover_pull_mirror_and_delete_repo_rpcs() {
    let (s, repo) = setup_repo();

    assert!(matches!(
        decode_err(&rpc_call(&s, "createRepo", &repo, None).envelope_json),
        PortError::AlreadyExists(_)
    ));
    assert_eq!(
        rpc_ok::<Option<HostedRepo>>(&s, "getRepo", &json!({})),
        Some(repo.clone())
    );

    let updated: HostedRepo = rpc_ok(
        &s,
        "updateRepo",
        &RepoPatch {
            visibility: Some(Visibility::Private),
            contribution_policy: Some(ContributionPolicy::Collaborators),
            description: Some(None),
            ..RepoPatch::default()
        },
    );
    assert_eq!(updated.visibility, Visibility::Private);
    assert_eq!(
        updated.contribution_policy,
        ContributionPolicy::Collaborators
    );
    assert_eq!(updated.description, None);

    // putImportState emits failed_import ONLY when status == Failed.
    let fetching = ImportState {
        source_url: "https://example.test/src.git".into(),
        status: ImportStatusKind::Fetching,
        message: None,
        updated_at: NOW,
    };

    let out_fetch = rpc_call(&s, "putImportState", &fetching, None);
    decode_ok::<()>(&out_fetch.envelope_json);
    assert!(out_fetch.failed_import.is_none());

    let failed = ImportState {
        status: ImportStatusKind::Failed,
        message: Some("upstream 500".into()),
        updated_at: UnixSeconds::new(NOW_SECS + 5),
        ..fetching
    };

    let out_fail = rpc_call(&s, "putImportState", &failed, None);
    decode_ok::<()>(&out_fail.envelope_json);
    assert_eq!(
        out_fail.failed_import,
        Some(FailedImportInfo {
            repo_did: repo.did,
            source_url: "https://example.test/src.git".into(),
            message: Some("upstream 500".into()),
        })
    );
    assert_eq!(
        rpc_ok::<Option<ImportState>>(&s, "getImportState", &json!({})),
        Some(failed)
    );

    // Handover & pull mirror CRUD + maintenance alarm integration.
    let handover = HandoverRecord {
        target_knot: KnotId::from_hostname("knot2.example.test").unwrap(),
        target_url: "https://knot2.example.test".into(),
        phase: HandoverPhase::Acked,
        updated_at: UnixSeconds::new(NOW_SECS + 10),
    };

    rpc_ok::<()>(&s, "putHandover", &handover);
    assert_eq!(
        rpc_ok::<Option<HandoverRecord>>(&s, "getHandover", &json!({})),
        Some(handover)
    );

    assert_eq!(
        rpc_ok::<Option<PullMirrorState>>(&s, "getPullMirror", &json!({})),
        None
    );
    assert!(!rpc_ok::<bool>(&s, "deletePullMirror", &json!({})));

    let mirror = PullMirrorState {
        remote_url: "https://github.com/example/repo.git".into(),
        auth: RemoteSyncAuth::Bearer {
            token: "tok-123".into(),
        },
        interval_secs: 600,
        emit_push_event: true,
        next_sync_at: UnixSeconds::new(NOW_SECS + 600),
        last_sync_at: Some(NOW),
        last_status: Some(PullMirrorSyncStatus::Ok),
        last_error: None,
        consecutive_failures: 0,
    };

    let put_mirror = rpc_call(&s, "putPullMirror", &mirror, None);
    decode_ok::<()>(&put_mirror.envelope_json);
    assert_eq!(
        put_mirror.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 600))
    );
    assert_eq!(
        rpc_ok::<Option<PullMirrorState>>(&s, "getPullMirror", &json!({})),
        Some(mirror.clone())
    );

    assert!(rpc_ok::<bool>(&s, "deletePullMirror", &json!({})));
    assert_eq!(maintenance::next_maintenance_due_at(&s).unwrap(), None);

    // Seed mirror & maintenance state then verify deleteRepo wipes all user
    // tables while keeping _schema_migrations and setting clear_alarm = true.
    rpc_ok::<()>(&s, "putPullMirror", &mirror);
    let (_, put_m) = rpc_typed(
        &s,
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

    let del = rpc_call(&s, "deleteRepo", &json!({}), None);
    decode_ok::<()>(&del.envelope_json);
    assert!(del.clear_alarm);
    assert_eq!(del.next_alarm_at_secs, None);
    assert_eq!(schema::load_repo_meta(&s).unwrap(), None);

    assert!(matches!(
        decode_err(&rpc_call(&s, "getPullMirror", &json!({}), None).envelope_json),
        PortError::NotFound(_)
    ));
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM repo_pull_mirror", &[])
            .unwrap(),
        0
    );
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM _schema_migrations", &[])
            .unwrap(),
        REPO_MIGRATIONS.len() as i64
    );

    assert_eq!(serde_json::to_string(&GetRepoReq {}).unwrap(), "{}");
    assert_eq!(StageGitSnapshotReq::METHOD, "stageGitSnapshot");
    assert!(matches!(
        decode_err(&rpc_call(&s, "noSuchMethod", &json!({}), None).envelope_json),
        PortError::Unsupported(_)
    ));
}

#[test]
fn inline_push_batching_over_512_lookup_delta_upgrade_and_empty_inline_bytes() {
    let (s, repo) = setup_repo();
    let tree = sha1_oid(0xaa, 1);

    // 600 objects (>100 SQL bind-param cap & >512 OBJECT_LOOKUP_BATCH_SIZE) +
    // 150 commits.
    let objects: Vec<PackLocation> = (0u32..600)
        .map(|i| {
            let delta = match i {
                1..=3 => Some(sha1_oid(0x10, i - 1)),
                599 => Some(sha1_oid(0x10, 550)),
                550 => Some(sha1_oid(0x10, 10)),
                _ => None,
            };

            mk_loc(
                sha1_oid(0x10, i),
                ObjectKind::Blob,
                "pack-l0-a",
                12 + u64::from(i) * 20,
                delta,
            )
        })
        .collect();

    let commits: Vec<CommitRow> = (0u32..150)
        .map(|i| {
            let parents = if i == 0 {
                vec![]
            } else {
                vec![sha1_oid(0x20, i - 1)]
            };

            mk_commit(
                sha1_oid(0x20, i),
                tree,
                parents,
                NOW_SECS + i64::from(i),
                &format!("c{i}"),
            )
        })
        .collect();

    let tip = sha1_oid(0x20, 149);
    let mut meta = mk_pack_meta("pack-l0-a", 0, 4096, 600);
    meta.inline_bytes = Some(Bytes::new()); // empty blob must be preserved

    let mut tx = mk_push(
        vec![mk_ref(
            "refs/heads/main",
            RefTransition::Create { new: tip },
        )],
        Some(PushPack {
            meta,
            index: PackIndex::Inline {
                objects: objects.clone(),
                commits,
            },
        }),
    );
    tx.new_default_branch = Some(BranchName::new("trunk").unwrap());
    tx.outbox = Some(OutboxEntry {
        repo_did: repo.did,
        rev: Tid::from_parts(NOW_MICROS, 1).unwrap(),
        visibility: Visibility::Public,
        frame: Bytes::from_static(b"frame"),
        delivered: false,
        attempts: 0,
        next_retry_at_secs: NOW,
    });

    let res = rpc_call(&s, "commitPush", &tx, None);
    decode_ok::<()>(&res.envelope_json);
    assert_eq!(res.next_alarm_at_secs, Some(NOW));

    let refs: RefSnapshot = rpc_ok(&s, "listRefs", &json!({}));
    assert_eq!(refs.default_branch.as_str(), "trunk");
    assert_eq!(
        refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
        Some(&tip)
    );

    assert_eq!(
        rpc_ok::<Vec<PackMeta>>(&s, "listPacks", &json!({}))[0].inline_bytes,
        Some(Bytes::new())
    );
    assert_eq!(
        rpc_ok::<Vec<PackMeta>>(&s, "listPackHeaders", &json!({}))[0].inline_bytes,
        None
    );

    // >512 OID lookup + transitive delta resolution (capped and uncapped).
    let mut query_oids: Vec<Oid> = objects.iter().map(|o| o.oid).collect();
    query_oids.push(sha1_oid(0xff, 999));

    let direct: Vec<PackLocation> = rpc_ok(
        &s,
        "lookupObjects",
        &LookupObjectsReq {
            oids: query_oids,
            max_delta_depth: 0,
        },
    );
    assert_eq!(direct.len(), 600);

    let chain_3: Vec<PackLocation> = rpc_ok(
        &s,
        "lookupObjects",
        &json!({ "oids": [sha1_oid(0x10, 3)], "max_delta_depth": 10 }),
    );
    assert_eq!(
        chain_3.iter().map(|o| o.oid).collect::<HashSet<_>>(),
        HashSet::from([
            sha1_oid(0x10, 0),
            sha1_oid(0x10, 1),
            sha1_oid(0x10, 2),
            sha1_oid(0x10, 3)
        ])
    );
    assert_eq!(
        rpc_ok::<Vec<PackLocation>>(
            &s,
            "lookupObjects",
            &json!({ "oids": [sha1_oid(0x10, 3)], "max_delta_depth": 1 })
        )
        .len(),
        2
    );

    let chain_big = git::lookup_objects(&s, &[sha1_oid(0x10, 599)], 4).unwrap();
    assert_eq!(
        chain_big.iter().map(|o| o.oid).collect::<HashSet<_>>(),
        HashSet::from([sha1_oid(0x10, 599), sha1_oid(0x10, 550), sha1_oid(0x10, 10)])
    );

    // Full upgrades existing delta; delta never overwrites full.
    let upgrade = mk_push(
        vec![],
        Some(PushPack {
            meta: mk_pack_meta("pack-l0-b", 0, 128, 2),
            index: PackIndex::Inline {
                objects: vec![
                    mk_loc(sha1_oid(0x10, 1), ObjectKind::Blob, "pack-l0-b", 12, None),
                    mk_loc(
                        sha1_oid(0x10, 0),
                        ObjectKind::Blob,
                        "pack-l0-b",
                        32,
                        Some(sha1_oid(0x10, 1)),
                    ),
                ],
                commits: vec![],
            },
        }),
    );
    rpc_ok::<()>(&s, "commitPush", &upgrade);

    let by_oid: HashMap<Oid, PackLocation> =
        git::lookup_objects(&s, &[sha1_oid(0x10, 0), sha1_oid(0x10, 1)], 0)
            .unwrap()
            .into_iter()
            .map(|l| (l.oid, l))
            .collect();

    assert_eq!(
        (
            by_oid[&sha1_oid(0x10, 0)].pack_id.as_str(),
            by_oid[&sha1_oid(0x10, 0)].delta_base
        ),
        ("pack-l0-a", None)
    );
    assert_eq!(
        (
            by_oid[&sha1_oid(0x10, 1)].pack_id.as_str(),
            by_oid[&sha1_oid(0x10, 1)].delta_base
        ),
        ("pack-l0-b", None)
    );
}

#[test]
fn staged_index_ndjson_preflight_merge_cas_rollback_compaction_and_cleanup() {
    let (s, _) = setup_repo();
    let tree = sha1_oid(0xbb, 1);
    let (c1, c2) = (sha1_oid(0xd0, 1), sha1_oid(0xd0, 2));

    let mut objects: Vec<PackLocation> = (0u32..32)
        .map(|i| {
            let (oid, kind) = if i == 0 {
                (c1, ObjectKind::Commit)
            } else {
                (sha1_oid(0xd1, i), ObjectKind::Blob)
            };

            mk_loc(
                oid,
                kind,
                "ignored",
                12 + u64::from(i) * 16,
                (i == 5).then(|| sha1_oid(0xd1, 4)),
            )
        })
        .collect();
    let commits: Vec<CommitRow> = (0u32..20)
        .map(|i| {
            let oid = if i == 0 { c1 } else { sha1_oid(0xd2, i) };
            let parents = if i == 0 { vec![] } else { vec![c1] };

            mk_commit(
                oid,
                tree,
                parents,
                NOW_SECS + i64::from(i),
                &format!("staged-{i}"),
            )
        })
        .collect();

    let encoded = encode_staged_pack_index_ndjson(&objects, &commits).unwrap();
    let lines: Vec<&str> = std::str::from_utf8(&encoded).unwrap().lines().collect();
    let (p1, p2) = lines.split_at(lines.len() / 2);
    let chunk1 = format!("{}\r\n\r\n", p1.join("\r\n"));
    let mut chunk2 = format!("{}\n", p2.join("\n"));

    let up = encode_staged_pack_index_ndjson(
        &[mk_loc(
            sha1_oid(0xd1, 5),
            ObjectKind::Blob,
            "ignored",
            999,
            None,
        )],
        &[],
    )
    .unwrap();
    chunk2.push_str(std::str::from_utf8(&up).unwrap());

    let push_stage = "stage-ndjson-push";
    assert_eq!(
        snapshot::ingest_staged_index_chunk(&s, push_stage, &chunk1).unwrap()
            + snapshot::ingest_staged_index_chunk(&s, push_stage, &chunk2).unwrap(),
        32 + 20 + 1
    );

    let staged_push = mk_push(
        vec![mk_ref("refs/heads/main", RefTransition::Create { new: c1 })],
        Some(PushPack {
            meta: mk_pack_meta("pack-staged-l0", 0, 2048, 32),
            index: PackIndex::Staged {
                index_key: "staging/idx-1.ndjson".into(),
            },
        }),
    );
    let payload = serde_json::to_string(&staged_push).unwrap();

    // Missing stage_id fails Unsupported; preflight classifies Staged vs
    // Direct.
    assert!(matches!(
        decode_err(
            &dispatch_repo_rpc(&s, "commitPush", &payload, NOW, NOW_MICROS, None).envelope_json
        ),
        PortError::Unsupported(_)
    ));
    assert_eq!(
        prepare_staged_repo_rpc(&s, "commitPush", &payload).unwrap(),
        StagedRpcPlan::Staged {
            index_key: "staging/idx-1.ndjson".into()
        }
    );
    assert_eq!(
        prepare_staged_repo_rpc(&s, "getRepo", "{}").unwrap(),
        StagedRpcPlan::Direct
    );

    decode_ok::<()>(
        &dispatch_repo_rpc(
            &s,
            "commitPush",
            &payload,
            NOW,
            NOW_MICROS,
            Some(push_stage),
        )
        .envelope_json,
    );
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM _staged_git_objects", &[])
            .unwrap(),
        0
    );
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM _staged_git_commits", &[])
            .unwrap(),
        0
    );

    let by_oid: HashMap<Oid, PackLocation> = git::lookup_objects(&s, &[c1, sha1_oid(0xd1, 5)], 0)
        .unwrap()
        .into_iter()
        .map(|l| (l.oid, l))
        .collect();

    assert_eq!(by_oid[&c1].pack_id, "pack-staged-l0");
    assert_eq!(
        (
            by_oid[&sha1_oid(0xd1, 5)].delta_base,
            by_oid[&sha1_oid(0xd1, 5)].pack_offset
        ),
        (None, 999)
    );

    // Stale CAS rejected at preflight AND cleans up staging on dispatch
    // rollback.
    let conflict = mk_push(
        vec![mk_ref(
            "refs/heads/main",
            RefTransition::Advance { old: c2, new: c1 },
        )],
        staged_push.pack,
    );
    let conflict_json = serde_json::to_string(&conflict).unwrap();

    assert!(matches!(
        prepare_staged_repo_rpc(&s, "commitPush", &conflict_json),
        Err(PortError::CasConflict(_))
    ));

    let bad_stage = "stage-conflict";
    snapshot::ingest_staged_index_chunk(&s, bad_stage, &chunk1).unwrap();
    assert!(matches!(
        decode_err(
            &dispatch_repo_rpc(
                &s,
                "commitPush",
                &conflict_json,
                NOW,
                NOW_MICROS,
                Some(bad_stage)
            )
            .envelope_json
        ),
        PortError::CasConflict(_)
    ));
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM _staged_git_objects", &[])
            .unwrap(),
        0
    );

    // Staged compaction replaces surviving object, prunes unreachable objects &
    // commits, and updates active storageUsage.
    let compact_stage = "stage-compact-1";
    objects.truncate(1);
    let compact_ndjson = encode_staged_pack_index_ndjson(&objects, &[]).unwrap();
    assert_eq!(
        snapshot::ingest_staged_index_chunk(
            &s,
            compact_stage,
            std::str::from_utf8(&compact_ndjson).unwrap()
        )
        .unwrap(),
        1
    );

    let swap = mk_swap(
        "pack-l1",
        CompactionIndex::Staged {
            index_key: "staging/compact-1.ndjson".into(),
        },
        vec!["pack-staged-l0"],
        true,
    );

    let compact_out = rpc_call(&s, "applyCompaction", &swap, Some(compact_stage));
    decode_ok::<()>(&compact_out.envelope_json);
    assert_eq!(
        compact_out.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 900))
    );

    let post = git::lookup_objects(&s, &[c1, sha1_oid(0xd1, 5)], 0).unwrap();
    assert_eq!(post.len(), 1);
    assert_eq!(post[0].pack_id, "pack-l1");
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM git_commits", &[])
            .unwrap(),
        1
    );
    assert_eq!(
        rpc_ok::<StorageUsage>(&s, "storageUsage", &json!({})).pack_bytes,
        512
    );

    // Explicit cleanup + malformed NDJSON rejection.
    snapshot::ingest_staged_index_chunk(
        &s,
        "orphan",
        std::str::from_utf8(&compact_ndjson).unwrap(),
    )
    .unwrap();
    snapshot::cleanup_staged_index(&s, "orphan").unwrap();
    assert_eq!(
        s.fetch_one::<i64>("SELECT COUNT(*) FROM _staged_git_objects", &[])
            .unwrap(),
        0
    );

    for bad in [
        r#"["x","bad"]"#,
        r#"["o","not-hex",1,12,10,10,null]"#,
        r#"["o","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",9,12,10,10,null]"#,
        r#"["o","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",1,12,10,10,null,"extra"]"#,
        r#"["c","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",[],1,2,"a"]"#,
    ] {
        assert!(matches!(
            snapshot::ingest_staged_index_chunk(&s, "bad", bad),
            Err(PortError::Corrupt(_))
        ));
    }
}

#[test]
fn deep_diamond_dag_count_reachable_and_batched_query_commits() {
    let (s, _) = setup_repo();
    let tree = sha1_oid(0x02, 0);
    let root = sha1_oid(0x01, 0);
    let mut commits = vec![mk_commit(root, tree, vec![], 100, "root")];
    let mut expected_order = Vec::new();
    let (mut prev, mut time) = (root, 100i64);

    for i in 1u32..=100 {
        time += 10;
        let (left, right) = (sha1_oid(0x03, i), sha1_oid(0x04, i));
        commits.push(mk_commit(left, tree, vec![prev], time, &format!("l-{i}")));
        commits.push(mk_commit(right, tree, vec![prev], time, &format!("r-{i}")));

        time += 10;
        let merge = sha1_oid(0x05, i);
        commits.push(mk_commit(
            merge,
            tree,
            vec![left, right],
            time,
            &format!("m-{i}"),
        ));
        expected_order.extend([right, left, merge]);
        prev = merge;
    }

    for i in 1u32..=9 {
        time += 10;
        let tail = sha1_oid(0x06, i);
        commits.push(mk_commit(tail, tree, vec![prev], time, &format!("t-{i}")));
        expected_order.push(tail);
        prev = tail;
    }

    let tip = prev;
    expected_order.reverse();
    expected_order.push(root);

    for i in 1u32..=5 {
        let parents = if i == 1 {
            vec![]
        } else {
            vec![sha1_oid(0x09, i - 1)]
        };
        commits.push(mk_commit(
            sha1_oid(0x09, i),
            tree,
            parents,
            999_000 + i64::from(i),
            &format!("o-{i}"),
        ));
    }

    let push = mk_push(
        vec![mk_ref(
            "refs/heads/main",
            RefTransition::Create { new: tip },
        )],
        Some(PushPack {
            meta: mk_pack_meta("pack-dag", 0, 8192, 315),
            index: PackIndex::Inline {
                objects: vec![],
                commits,
            },
        }),
    );
    rpc_ok::<()>(&s, "commitPush", &push);

    assert_eq!(
        rpc_ok::<u64>(&s, "countReachableCommits", &json!({ "tip": tip })),
        310
    );
    assert_eq!(
        commit_graph::count_reachable_commits(&s, sha1_oid(0x09, 5)).unwrap(),
        5
    );
    assert_eq!(
        commit_graph::count_reachable_commits(&s, sha1_oid(0xff, 0)).unwrap(),
        0
    );

    let (mut walked, mut cursor) = (Vec::new(), None);
    loop {
        let page: CommitGraphPage = rpc_ok(
            &s,
            "queryCommits",
            &CommitGraphQuery {
                tip: Some(tip),
                cursor,
                limit: 37,
            },
        );
        walked.extend(page.commits.iter().map(|c| c.oid));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }

    assert_eq!(walked, expected_order);

    let p1: CommitGraphPage = rpc_ok(
        &s,
        "queryCommits",
        &CommitGraphQuery {
            tip: None,
            cursor: None,
            limit: 3,
        },
    );
    assert_eq!(
        p1.commits.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 5), sha1_oid(0x09, 4), sha1_oid(0x09, 3)]
    );

    let p2 = commit_graph::query_commits(
        &s,
        &CommitGraphQuery {
            tip: None,
            cursor: p1.next_cursor,
            limit: 3,
        },
    )
    .unwrap();
    assert_eq!(
        p2.commits.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 2), sha1_oid(0x09, 1), tip]
    );

    assert!(
        commit_graph::query_commits(
            &s,
            &CommitGraphQuery {
                tip: None,
                cursor: Some(sha1_oid(0xff, 1)),
                limit: 5
            }
        )
        .unwrap()
        .commits
        .is_empty()
    );

    let prefetched: Vec<CommitRow> = rpc_ok(
        &s,
        "prefetchCommitGraph",
        &json!({ "starts": [sha1_oid(0x09, 5)], "stop_at": [sha1_oid(0x09, 3)], "limit": 10 }),
    );

    assert_eq!(
        prefetched.iter().map(|c| c.oid).collect::<Vec<_>>(),
        vec![sha1_oid(0x09, 5), sha1_oid(0x09, 4), sha1_oid(0x09, 3)]
    );
}

#[test]
fn atproto_records_versions_export_car_blobs_social_spaces_jti_and_private_ops() {
    let (s, repo) = setup_repo();
    let ticket_col = RecordCollection::new("org.tangled.track.ticket").unwrap();
    let collab_col = RecordCollection::new("org.tangled.graph.collaborator").unwrap();
    let alice = AccountDid::new("did:plc:alice0000000000000000001").unwrap();
    let collab = AccountDid::new("did:plc:collab000000000000000001").unwrap();
    let stranger = AccountDid::new("did:plc:stranger0000000000000001").unwrap();

    let ((cid1, body1), (cid1_v2, body1_v2), (cid2, body2), (cid_c, body_c)) = (
        cbor_record("ticket-1-v1"),
        cbor_record("ticket-1-v2"),
        cbor_record("ticket-42"),
        cbor_record("collab"),
    );

    let rev1 = Tid::from_parts(NOW_MICROS, 1).unwrap();
    let rec1 = StoredRecord {
        collection: ticket_col.clone(),
        rkey: RecordRkey::new("1").unwrap(),
        cid: cid1,
        body: body1.clone(),
    };
    let rec2 = StoredRecord {
        collection: ticket_col.clone(),
        rkey: RecordRkey::new("42").unwrap(),
        cid: cid2,
        body: body2.clone(),
    };
    let rec_c = StoredRecord {
        collection: collab_col.clone(),
        rkey: RecordRkey::new(collab.as_str()).unwrap(),
        cid: cid_c,
        body: body_c.clone(),
    };
    let commit1 = signed_commit_for(&repo.did, rev1, &[rec1, rec2.clone(), rec_c.clone()]);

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
                    change_id: "chg-1".into(),
                    editor: alice.clone(),
                    created_at: "2026-01-01T00:00:00Z".into(),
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
                    parent: Some("1".into()),
                    erased: true,
                }),
                version: None,
            },
            RecordWrite {
                collection: collab_col.clone(),
                rkey: RecordRkey::new(collab.as_str()).unwrap(),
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

    let out1 = rpc_call(&s, "commitRecords", &tx1, None);
    decode_ok::<()>(&out1.envelope_json);
    assert_eq!(out1.next_alarm_at_secs, Some(NOW));

    // Swap mismatch -> InvalidSwap with current_cid.
    let bad_swap = RecordCommitTx {
        writes: vec![RecordWrite {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            swap: SwapCondition::Matches { cid: cid2 },
            kind: RecordWriteKind::Delete,
            social: None,
            version: None,
        }],
        at_commit: commit1,
        outbox: None,
    };

    assert!(matches!(
        decode_err(&rpc_call(&s, "commitRecords", &bad_swap, None).envelope_json),
        PortError::InvalidSwap { current_cid, .. } if current_cid == cid1
    ));

    // Deliver public outbox, then commit v2 + private outbox op.
    assert_eq!(
        rpc_typed(&s, &RevReq { rev: rev1 }).1.next_alarm_at_secs,
        None
    );

    let rev2 = Tid::from_parts(NOW_MICROS + 1, 1).unwrap();
    let rec1_v2 = StoredRecord {
        collection: ticket_col.clone(),
        rkey: RecordRkey::new("1").unwrap(),
        cid: cid1_v2,
        body: body1_v2.clone(),
    };
    let commit2 = signed_commit_for(&repo.did, rev2, &[rec1_v2, rec2, rec_c]);

    let out2 = rpc_call(
        &s,
        "commitRecords",
        &RecordCommitTx {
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
                    change_id: "chg-2".into(),
                    editor: collab.clone(),
                    created_at: "2026-01-01T00:01:00Z".into(),
                }),
            }],
            at_commit: commit2.clone(),
            outbox: Some(OutboxEntry {
                repo_did: repo.did,
                rev: rev2,
                visibility: Visibility::Private,
                frame: Bytes::from_static(b"priv-op-1"),
                delivered: false,
                attempts: 0,
                next_retry_at_secs: UnixSeconds::new(0),
            }),
        },
        None,
    );
    decode_ok::<()>(&out2.envelope_json);
    assert_eq!(out2.next_alarm_at_secs, None);

    // Reads, versions (including huge offset clamping), historical blocks,
    // collections, head, CAR.
    assert_eq!(
        rpc_ok::<Option<StoredRecord>>(
            &s,
            "getRecord",
            &json!({ "collection": ticket_col, "rkey": "1" })
        )
        .unwrap()
        .cid,
        cid1_v2
    );

    let desc: Vec<StoredRecord> = rpc_ok(
        &s,
        "listRecords",
        &ListRecordsQuery {
            collection: ticket_col.clone(),
            limit: 10,
            cursor: None,
            reverse: false,
        },
    );
    assert_eq!(
        desc.iter().map(|r| r.rkey.as_str()).collect::<Vec<_>>(),
        vec!["42", "1"]
    );
    assert_eq!(
        rpc_ok::<Vec<RecordCidEntry>>(&s, "listRecordCids", &json!({})).len(),
        3
    );

    let versions: RecordVersionsPage = rpc_ok(
        &s,
        "listRecordVersions",
        &ListRecordVersionsQuery {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            limit: 10,
            offset: 0,
            newest_first: true,
        },
    );
    assert_eq!(
        (
            versions.total,
            versions.versions[0].change_id.as_str(),
            versions.versions[1].change_id.as_str()
        ),
        (2, "chg-2", "chg-1")
    );

    let huge_off = atproto::list_record_versions(
        &s,
        &ListRecordVersionsQuery {
            collection: ticket_col.clone(),
            rkey: RecordRkey::new("1").unwrap(),
            limit: 10,
            offset: usize::MAX,
            newest_first: true,
        },
    )
    .unwrap();
    assert_eq!((huge_off.total, huge_off.versions.len()), (2, 0));

    let hist: Vec<HistoricalRecordBlock> = rpc_ok(
        &s,
        "historicalRecordBlocks",
        &json!({ "cids": [cid1, cid1, cid1_v2] }),
    );
    assert_eq!(hist.len(), 2);
    assert!(hist.iter().any(|b| b.cid == cid1 && b.body == body1));
    assert_eq!(
        rpc_ok::<Vec<RecordCollection>>(&s, "collections", &json!({})),
        vec![collab_col, ticket_col.clone()]
    );
    assert_eq!(
        rpc_ok::<Option<SignedAtCommit>>(&s, "head", &json!({})),
        Some(commit2.clone())
    );

    let car_b64: Option<String> = rpc_ok(&s, "exportCar", &json!({ "path_filter": null }));
    let decoded_car = decode_car(&BASE64_STANDARD.decode(car_b64.unwrap()).unwrap()).unwrap();
    assert_eq!(decoded_car.roots, vec![commit2.head.cid.cid()]);
    assert!(decoded_car.blocks.iter().any(|(c, _)| *c == cid1_v2.cid()));

    let filtered = decode_car(
        &atproto::export_car(&s, Some("org.tangled.track.ticket/1"))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert!(
        filtered.blocks.iter().any(|(c, _)| *c == cid1_v2.cid())
            && !filtered.blocks.iter().any(|(c, _)| *c == cid2.cid())
    );

    // Social standing, entries & max_numeric_social_rkey (includes erased row
    // 42).
    for (actor, expected_role) in [
        (&repo.owner, RepoRole::Owner),
        (&collab, RepoRole::Collaborator),
        (&stranger, RepoRole::Stranger),
    ] {
        assert_eq!(
            rpc_ok::<SocialStanding>(&s, "socialStanding", &json!({ "actor": actor })).role,
            expected_role
        );
    }

    assert!(
        rpc_ok::<Option<SocialIndexEntry>>(
            &s,
            "getSocialEntry",
            &json!({ "collection": ticket_col, "rkey": "42" })
        )
        .unwrap()
        .erased
    );
    assert_eq!(
        rpc_ok::<Vec<SocialIndexEntry>>(
            &s,
            "listSocialEntries",
            &json!({ "collection": ticket_col })
        )
        .len(),
        2
    );
    assert_eq!(
        rpc_ok::<u32>(
            &s,
            "maxNumericSocialRkey",
            &json!({ "collection": ticket_col })
        ),
        42
    );

    // Blobs, JTI replay/expiry, private ops & leases.
    let (blob1, blob2) = (
        BlobCid::from_bytes(b"blob-one"),
        BlobCid::from_bytes(b"blob-two"),
    );

    for (cid, rev, size) in [(blob1, rev1, 8u64), (blob2, rev2, 16u64)] {
        rpc_ok::<()>(
            &s,
            "registerBlob",
            &StoredBlobMeta {
                cid,
                mime_type: "application/octet-stream".into(),
                size,
                rev: Some(rev),
                created_at_secs: NOW,
            },
        );
    }

    assert_eq!(
        rpc_ok::<Option<StoredBlobMeta>>(&s, "getBlobMeta", &BlobCidReq { cid: blob1 })
            .unwrap()
            .size,
        8
    );

    let bpage: BlobListPage = rpc_ok(
        &s,
        "listBlobs",
        &json!({ "since": rev1, "cursor": null, "limit": 10 }),
    );
    assert_eq!((bpage.cids, bpage.next_cursor), (vec![blob2], None));

    assert!(rpc_ok::<bool>(
        &s,
        "admitJti",
        &json!({ "issuer": alice, "jti": "j-1", "expires_micros": NOW_MICROS + 1000 })
    ));
    assert!(!rpc_ok::<bool>(
        &s,
        "admitJti",
        &json!({ "issuer": alice, "jti": "j-1", "expires_micros": NOW_MICROS + 1000 })
    ));

    let after_exp: bool = decode_ok(
        &dispatch_repo_rpc(
            &s,
            "admitJti",
            &serde_json::to_string(
                &json!({ "issuer": alice, "jti": "j-1", "expires_micros": NOW_MICROS + 5000 }),
            )
            .unwrap(),
            UnixSeconds::new(NOW_SECS + 10),
            NOW_MICROS + 2000,
            None,
        )
        .envelope_json,
    );
    assert!(after_exp);

    let priv_ops: PrivateOpsPage =
        rpc_ok(&s, "listPrivateOps", &json!({ "since": null, "limit": 10 }));
    assert_eq!((priv_ops.ops.len(), priv_ops.ops[0].rev), (1, rev2));

    let lease = SpaceLease {
        indexer: ServiceDid::new("did:web:indexer.example.test").unwrap(),
        expires_at: UnixSeconds::new(NOW_SECS + 60),
        lease_seconds: 60,
        lease_version: 3,
    };

    assert_eq!(rpc_ok::<SpaceLease>(&s, "upsertLease", &lease), lease);
    assert_eq!(
        rpc_ok::<Vec<SpaceLease>>(&s, "listLeases", &json!({})),
        vec![lease]
    );
    assert_eq!(
        rpc_ok::<u64>(&s, "revokeExpiredLeases", &json!({ "now": NOW_SECS + 60 })),
        1
    );
    assert!(rpc_ok::<Vec<SpaceLease>>(&s, "listLeases", &json!({})).is_empty());

    // OptB64Bytes wire codec & admit_jti on missing repo_meta.
    assert_eq!(serde_json::to_string(&OptB64Bytes(None)).unwrap(), "null");

    let enc = serde_json::to_string(&OptB64Bytes(Some(Bytes::from_static(b"car")))).unwrap();
    assert_eq!(enc, "\"Y2Fy\"");
    assert_eq!(
        serde_json::from_str::<OptB64Bytes>(&enc).unwrap(),
        OptB64Bytes(Some(Bytes::from_static(b"car")))
    );

    let (empty_s, _) = setup_repo();
    assert_eq!(
        rpc_typed(&empty_s, &ExportCarReq { path_filter: None }).0,
        OptB64Bytes(None)
    );

    let uninit = RusqliteSession::in_memory(true);
    schema::migrate_repo(&uninit, NOW).unwrap();

    assert!(matches!(
        atproto::admit_jti(&uninit, &alice, "j", NOW_MICROS + 10, NOW_MICROS),
        Err(PortError::NotFound(_))
    ));
}

#[test]
fn lfs_schedules_compaction_clamping_and_unified_maintenance_rpcs() {
    let (s, repo) = setup_repo();
    let (oid1, oid2) = (Sha256Digest::hash(b"lfs-1"), Sha256Digest::hash(b"lfs-2"));

    assert_eq!(
        rpc_typed(&s, &GetMaintenanceStateReq {}).0,
        RepoMaintenanceState::default()
    );
    assert_eq!(rpc_typed(&s, &NextMaintenanceDueAtReq {}).0, None);

    // recordLfsObject schedules unreferenced GC; lookupLfsObjects miss
    // schedules unverified sweep.
    let exp_unref = UnixSeconds::new(NOW_SECS + LFS_GC_GRACE_SECS);
    let rec = rpc_call(
        &s,
        "recordLfsObject",
        &json!({ "oid": oid1, "size": 1024 }),
        None,
    );

    decode_ok::<()>(&rec.envelope_json);
    assert_eq!(rec.next_alarm_at_secs, Some(exp_unref));

    let hit = rpc_call(&s, "lookupLfsObjects", &json!({ "oids": [oid1] }), None);

    assert_eq!(
        decode_ok::<HashMap<Sha256Digest, u64>>(&hit.envelope_json).get(&oid1),
        Some(&1024)
    );
    assert_eq!(hit.next_alarm_at_secs, None);

    let exp_unver = UnixSeconds::new(NOW_SECS + UNVERIFIED_LFS_INITIAL_DELAY_SECS);
    let miss = rpc_call(
        &s,
        "lookupLfsObjects",
        &json!({ "oids": [oid1, oid2] }),
        None,
    );

    decode_ok::<HashMap<Sha256Digest, u64>>(&miss.envelope_json);
    assert_eq!(miss.next_alarm_at_secs, Some(exp_unver));

    // Folding schedule helpers preserve earlier timestamps and pull forward
    // when earlier.
    maintenance::schedule_lfs_unverified_due(&s, UnixSeconds::new(exp_unver.get() + 500)).unwrap();
    assert_eq!(
        rpc_typed(&s, &GetMaintenanceStateReq {})
            .0
            .lfs_unverified_due_at,
        Some(exp_unver)
    );

    maintenance::schedule_lfs_unverified_due(&s, UnixSeconds::new(exp_unver.get() - 100)).unwrap();
    assert_eq!(
        rpc_typed(&s, &GetMaintenanceStateReq {})
            .0
            .lfs_unverified_due_at,
        Some(UnixSeconds::new(exp_unver.get() - 100))
    );

    assert_eq!(
        rpc_ok::<Vec<StoredLfsObject>>(&s, "listLfsObjects", &json!({})).len(),
        1
    );

    // Ref delete on repo with LFS objects pulls lfs_unreferenced_due_at forward
    // to NOW.
    let tip = sha1_oid(0x44, 1);
    rpc_ok::<()>(
        &s,
        "commitPush",
        &mk_push(
            vec![mk_ref(
                "refs/heads/main",
                RefTransition::Create { new: tip },
            )],
            None,
        ),
    );

    let del_ref = rpc_call(
        &s,
        "commitPush",
        &mk_push(
            vec![mk_ref(
                "refs/heads/main",
                RefTransition::Delete { old: tip },
            )],
            None,
        ),
        None,
    );
    decode_ok::<()>(&del_ref.envelope_json);
    assert_eq!(del_ref.next_alarm_at_secs, Some(NOW));

    rpc_typed(&s, &RepoMaintenanceState::default());
    assert_eq!(
        rpc_ok::<u64>(&s, "deleteLfsObjects", &json!({ "oids": [oid1] })),
        1
    );

    // Huge compaction delay clamps to MAX_PORTABLE_SQL_INT.
    git::schedule_compaction(&s, NOW, u64::MAX).unwrap();
    assert_eq!(
        maintenance::next_maintenance_due_at(&s).unwrap(),
        Some(UnixSeconds::new(MAX_PORTABLE_SQL_INT))
    );

    rpc_typed(
        &s,
        &TakeDueCompactionReq {
            now: UnixSeconds::new(MAX_PORTABLE_SQL_INT),
        },
    );

    // Outbox + compaction + retiring packs + maintenance state earliest-alarm
    // ordering.
    let rev = Tid::from_parts(NOW_MICROS, 7).unwrap();
    let mut ret_meta = mk_pack_meta("retiring-1", 0, 100, 1);
    ret_meta.state = PackState::Retiring {
        retiring_at_secs: UnixSeconds::new(NOW_SECS + 50),
    };

    let mut push = mk_push(
        vec![],
        Some(PushPack {
            meta: ret_meta,
            index: PackIndex::Inline {
                objects: vec![mk_loc(
                    sha1_oid(0x77, 1),
                    ObjectKind::Blob,
                    "retiring-1",
                    12,
                    None,
                )],
                commits: vec![],
            },
        }),
    );
    push.outbox = Some(OutboxEntry {
        repo_did: repo.did,
        rev,
        visibility: Visibility::Public,
        frame: Bytes::from_static(b"outbox-frame"),
        delivered: false,
        attempts: 0,
        next_retry_at_secs: UnixSeconds::new(NOW_SECS + 10),
    });

    rpc_ok::<()>(&s, "commitPush", &push);
    assert_eq!(
        rpc_call(&s, "scheduleCompaction", &json!({ "delay_secs": 30 }), None).next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 10))
    );

    let custom_state = RepoMaintenanceState {
        compaction_retry_count: 1,
        compaction_next_retry_at: Some(UnixSeconds::new(NOW_SECS + 25)),
        retired_packs_retry_count: 3,
        retired_packs_next_retry_at: Some(UnixSeconds::new(NOW_SECS + 5)),
        ..RepoMaintenanceState::default()
    };

    assert_eq!(
        rpc_typed(&s, &custom_state).1.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 5))
    );
    assert_eq!(rpc_typed(&s, &GetMaintenanceStateReq {}).0, custom_state);
    rpc_typed(&s, &RepoMaintenanceState::default());

    // Outbox retry & delivery.
    assert_eq!(
        rpc_typed(
            &s,
            &ListPendingOutboxReq {
                now: UnixSeconds::new(NOW_SECS + 10),
                limit: 10
            }
        )
        .0[0]
            .attempts,
        0
    );
    assert_eq!(
        rpc_typed(
            &s,
            &RecordOutboxFailureReq {
                rev,
                next_retry_at: UnixSeconds::new(NOW_SECS + 12)
            }
        )
        .1
        .next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 12))
    );
    assert_eq!(
        rpc_typed(
            &s,
            &ListPendingOutboxReq {
                now: UnixSeconds::new(NOW_SECS + 12),
                limit: 10
            }
        )
        .0[0]
            .attempts,
        1
    );
    assert_eq!(
        rpc_typed(&s, &RevReq { rev }).1.next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 30))
    );

    // Compaction atomic take.
    assert!(
        !rpc_typed(
            &s,
            &TakeDueCompactionReq {
                now: UnixSeconds::new(NOW_SECS + 29)
            }
        )
        .0
    );

    let (taken, take_out) = rpc_typed(
        &s,
        &TakeDueCompactionReq {
            now: UnixSeconds::new(NOW_SECS + 30),
        },
    );
    assert!(taken && take_out.next_alarm_at_secs == Some(UnixSeconds::new(NOW_SECS + 50)));

    assert!(
        !rpc_typed(
            &s,
            &TakeDueCompactionReq {
                now: UnixSeconds::new(NOW_SECS + 31)
            }
        )
        .0
    );

    // Retiring packs: expired (limited & unlimited), empty short-circuit,
    // defer, delete.
    let exp_lim = rpc_typed(
        &s,
        &ExpiredRetiringPacksReq {
            now: UnixSeconds::new(NOW_SECS + 50),
            limit: Some(10),
        },
    )
    .0;

    assert_eq!(exp_lim.len(), 1);
    assert_eq!(
        rpc_typed(
            &s,
            &ExpiredRetiringPacksReq {
                now: UnixSeconds::new(NOW_SECS + 50),
                limit: None
            }
        )
        .0,
        exp_lim
    );
    assert_eq!(
        rpc_typed(
            &s,
            &DeferRetiringPacksReq {
                pack_ids: vec![],
                new_retiring_at: UnixSeconds::new(NOW_SECS + 110)
            }
        )
        .1
        .next_alarm_at_secs,
        None
    );
    assert_eq!(
        rpc_typed(&s, &DeleteRetiredPacksReq { pack_ids: vec![] }),
        (
            0,
            RepoRpcOutcome {
                envelope_json: r#"{"ok":0}"#.into(),
                next_alarm_at_secs: None,
                clear_alarm: false,
                mutated_git: false,
                failed_import: None,
                unexpected_error: None
            }
        )
    );

    let ids = vec!["retiring-1".to_owned()];
    assert_eq!(
        rpc_typed(
            &s,
            &DeferRetiringPacksReq {
                pack_ids: ids.clone(),
                new_retiring_at: UnixSeconds::new(NOW_SECS + 110)
            }
        )
        .1
        .next_alarm_at_secs,
        Some(UnixSeconds::new(NOW_SECS + 110))
    );

    let (deleted, del_out) = rpc_typed(&s, &DeleteRetiredPacksReq { pack_ids: ids });
    assert_eq!((deleted, del_out.next_alarm_at_secs), (1, None));
    assert!(
        git::lookup_objects(&s, &[sha1_oid(0x77, 1)], 0)
            .unwrap()
            .is_empty()
    );
    assert_eq!(maintenance::next_maintenance_due_at(&s).unwrap(), None);
}

#[test]
fn pack_clean_backfill_push_compaction_and_refs_digest_invariants() {
    type BackfillCase<'a> = (
        &'a [(&'a str, &'a str, Option<&'a [u8]>)],
        &'a [&'a str],
        Option<&'a str>,
        &'a [bool],
    );

    // 1. Migration 0003 backfill table.
    let mig_cases: &[BackfillCase<'_>] = &[
        (
            &[("p-act", "active", None), ("p-old", "retiring", None)],
            &["refs/heads/main", "refs/tags/v1"],
            Some("present"),
            &[true, false],
        ),
        (
            &[("p-inl", "active", Some(b"PACK"))],
            &["refs/heads/main"],
            Some("present"),
            &[false],
        ),
        (
            &[("p1", "active", None), ("p2", "active", None)],
            &["refs/heads/main"],
            Some("present"),
            &[false, false],
        ),
        (
            &[("p1", "active", None)],
            &["refs/heads/main", "refs/tngl/keep/pr-1"],
            Some("present"),
            &[false],
        ),
        (
            &[("p1", "active", None)],
            &["refs/heads/main"],
            None,
            &[false],
        ),
        (
            &[("p1", "active", None)],
            &["refs/heads/main"],
            Some("fetching"),
            &[false],
        ),
    ];

    let tip = sha1_oid(0x42, 1);
    for &(packs, refs, import_status, expected) in mig_cases {
        let s = RusqliteSession::in_memory(true);
        apply_migrations(&s, &REPO_MIGRATIONS[..2], NOW).unwrap();
        lifecycle::create_repo(
            &s,
            &sample_repo(
                "did:plc:repo00000000000000000099",
                "did:plc:owner0000000000000000001",
                "m",
                "m",
            ),
        )
        .unwrap();

        for &r in refs {
            s.exec(
                "INSERT INTO git_refs VALUES (?, ?, ?)",
                &[
                    SqlParam::Text(r),
                    SqlParam::Blob(tip.as_bytes()),
                    SqlParam::Int(NOW_SECS),
                ],
            )
            .unwrap();
        }

        for (i, &(id, st, inl)) in packs.iter().enumerate() {
            let ret = (st == "retiring").then_some(NOW_SECS + 900);
            s.exec(
                "INSERT INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?, 0, 1024, 10, ?, ?, ?, ?)",
                &[SqlParam::Text(id), SqlParam::from(inl), SqlParam::Text(st), SqlParam::from(ret), SqlParam::Int(NOW_SECS + i as i64)],
            ).unwrap();
        }

        if let Some(st) = import_status {
            s.exec(
                "INSERT INTO import_state VALUES (1, 'https://example.test/r.git', ?, NULL, ?)",
                &[SqlParam::Text(st), SqlParam::Int(NOW_SECS)],
            )
            .unwrap();
        }

        schema::migrate_repo(&s, UnixSeconds::new(NOW_SECS + 10)).unwrap();

        let actual: Vec<bool> = git::list_pack_headers(&s)
            .unwrap()
            .into_iter()
            .map(|p| p.clean)
            .collect();
        assert_eq!(actual.as_slice(), expected);
    }

    // 2. commit_push clean invariants.
    let (c1, c2) = (sha1_oid(0x51, 1), sha1_oid(0x51, 2));
    let clean_pack = |id: &str, inline: Option<Bytes>| {
        let mut m = mk_pack_meta(id, 0, 4096, 5);
        m.inline_bytes = inline;
        m.clean = true;

        Some(PushPack {
            meta: m,
            index: PackIndex::Inline {
                objects: vec![],
                commits: vec![],
            },
        })
    };

    let (s, _) = setup_repo();
    git::commit_push(
        &s,
        NOW,
        &mk_push(
            vec![
                mk_ref("refs/heads/main", RefTransition::Create { new: c1 }),
                mk_ref("refs/tags/v1", RefTransition::Create { new: c1 }),
            ],
            clean_pack("p-imp", None),
        ),
        None,
    )
    .unwrap();
    assert!(active_pack_headers(&s)[0].clean);

    git::commit_push(
        &s,
        UnixSeconds::new(NOW_SECS + 1),
        &mk_push(
            vec![mk_ref("refs/tags/v1.1", RefTransition::Create { new: c1 })],
            None,
        ),
        None,
    )
    .unwrap();
    assert!(active_pack_headers(&s)[0].clean);

    git::commit_push(
        &s,
        UnixSeconds::new(NOW_SECS + 2),
        &mk_push(
            vec![mk_ref("refs/heads/feat", RefTransition::Create { new: c2 })],
            clean_pack("p-2", None),
        ),
        None,
    )
    .unwrap();
    assert!(active_pack_headers(&s).iter().all(|p| !p.clean));

    let (s_inl, _) = setup_repo();
    git::commit_push(
        &s_inl,
        NOW,
        &mk_push(
            vec![mk_ref("refs/heads/main", RefTransition::Create { new: c1 })],
            clean_pack("p-inl", Some(Bytes::from_static(b"PACK"))),
        ),
        None,
    )
    .unwrap();
    assert!(!active_pack_headers(&s_inl)[0].clean);

    for dirty in [
        mk_ref(
            "refs/heads/main",
            RefTransition::Advance { old: c1, new: c2 },
        ),
        mk_ref("refs/heads/main", RefTransition::Delete { old: c1 }),
        mk_ref("refs/tngl/keep/pr-7", RefTransition::Create { new: c1 }),
    ] {
        let (ds, _) = setup_repo();

        git::commit_push(
            &ds,
            NOW,
            &mk_push(
                vec![mk_ref("refs/heads/main", RefTransition::Create { new: c1 })],
                clean_pack("p", None),
            ),
            None,
        )
        .unwrap();
        git::commit_push(
            &ds,
            UnixSeconds::new(NOW_SECS + 1),
            &mk_push(vec![dirty], None),
            None,
        )
        .unwrap();

        assert!(!active_pack_headers(&ds)[0].clean);
    }

    let (s_pre, _) = setup_repo();
    git::commit_push(
        &s_pre,
        NOW,
        &mk_push(
            vec![mk_ref(
                "refs/tngl/keep/pr-9",
                RefTransition::Create { new: c1 },
            )],
            None,
        ),
        None,
    )
    .unwrap();
    git::commit_push(
        &s_pre,
        UnixSeconds::new(NOW_SECS + 1),
        &mk_push(
            vec![mk_ref("refs/heads/main", RefTransition::Create { new: c1 })],
            clean_pack("p", None),
        ),
        None,
    )
    .unwrap();
    assert!(!active_pack_headers(&s_pre)[0].clean);

    // 3. apply_compaction clean invariants & expected_refs_digest mismatch
    //    detection.
    let seed_two = || -> (RusqliteSession, String) {
        let (cs, _) = setup_repo();
        let mut m = mk_pack_meta("l0-base", 0, 1024, 2);
        m.clean = true;

        git::commit_push(
            &cs,
            NOW,
            &mk_push(
                vec![
                    mk_ref("refs/heads/main", RefTransition::Create { new: c2 }),
                    mk_ref("refs/heads/feat", RefTransition::Create { new: c1 }),
                ],
                Some(PushPack {
                    meta: m,
                    index: PackIndex::Inline {
                        objects: vec![
                            mk_loc(c1, ObjectKind::Commit, "l0-base", 12, None),
                            mk_loc(c2, ObjectKind::Commit, "l0-base", 24, None),
                        ],
                        commits: vec![],
                    },
                }),
            ),
            None,
        )
        .unwrap();

        let snap = git::list_refs(&cs).unwrap();
        let digest = refs_snapshot_digest(snap.refs.iter().map(|(n, o)| (n.as_str(), o)));

        (cs, digest)
    };

    // (extra_push_before_compact, inline_new_pack, use_digest, expected_clean)
    let compact_cases: &[(Option<PushCommitTx>, bool, bool, bool)] = &[
        (None, false, true, true),
        (None, true, false, false),
        (
            Some(mk_push(
                vec![mk_ref(
                    "refs/heads/raced",
                    RefTransition::Create { new: c2 },
                )],
                Some(PushPack {
                    meta: mk_pack_meta("l0-raced", 0, 64, 0),
                    index: PackIndex::Inline {
                        objects: vec![],
                        commits: vec![],
                    },
                }),
            )),
            false,
            false,
            false,
        ),
        (
            Some(mk_push(
                vec![mk_ref(
                    "refs/tngl/keep/pr-5",
                    RefTransition::Create { new: c1 },
                )],
                None,
            )),
            false,
            false,
            false,
        ),
        (
            Some(mk_push(
                vec![mk_ref("refs/heads/feat", RefTransition::Delete { old: c1 })],
                None,
            )),
            false,
            true,
            false,
        ),
        (
            Some(mk_push(
                vec![mk_ref(
                    "refs/heads/main",
                    RefTransition::Advance { old: c2, new: c1 },
                )],
                None,
            )),
            false,
            true,
            false,
        ),
    ];

    for (extra, inline_new, use_digest, expect_clean) in compact_cases {
        let (cs, digest) = seed_two();
        if let Some(tx) = extra {
            git::commit_push(&cs, UnixSeconds::new(NOW_SECS + 5), tx, None).unwrap();
        }

        let mut sw = mk_swap(
            "l1-out",
            CompactionIndex::Inline {
                objects: vec![
                    mk_loc(c1, ObjectKind::Commit, "l1-out", 12, None),
                    mk_loc(c2, ObjectKind::Commit, "l1-out", 24, None),
                ],
            },
            vec!["l0-base"],
            true,
        );
        if *inline_new {
            sw.new_pack.inline_bytes = Some(Bytes::from_static(b"PACK"));
        }
        if *use_digest {
            sw.expected_refs_digest = Some(digest);
        }

        git::apply_compaction(&cs, &sw, None).unwrap();
        let active = active_pack_headers(&cs);
        assert!(active.iter().all(|p| p.clean == *expect_clean));
    }
}

#[test]
fn snapshot_export_round_trips_through_ports_decoder_with_pagination() {
    let (s, _) = setup_repo();
    let tree = sha1_oid(0xaa, 1);
    let (c1, c2, c3) = (sha1_oid(0xc0, 1), sha1_oid(0xc0, 2), sha1_oid(0xc0, 3));

    let mut pack_inline = mk_pack_meta("pack-inline", 0, 256, 5);
    pack_inline.inline_bytes = Some(Bytes::from_static(b"PACK\x00\x00\x00\x02"));
    let mut pack_retiring = mk_pack_meta("pack-retiring", 0, 512, 2);
    pack_retiring.state = PackState::Retiring {
        retiring_at_secs: UnixSeconds::new(NOW_SECS + 900),
    };
    pack_retiring.created_at_secs = UnixSeconds::new(NOW_SECS + 1);

    let objects_a: Vec<PackLocation> = (0u32..5)
        .map(|i| {
            mk_loc(
                sha1_oid(0x91, i),
                if i == 0 {
                    ObjectKind::Commit
                } else {
                    ObjectKind::Blob
                },
                &pack_inline.pack_id,
                12 + u64::from(i) * 16,
                (i == 4).then(|| sha1_oid(0x91, 3)),
            )
        })
        .collect();
    let commits_a = vec![
        CommitRow {
            author_line: "Alice \"A\" <a@example.test>".into(),
            ..mk_commit(c1, tree, vec![], NOW_SECS, "init\t\"quotes\" 🦀")
        },
        mk_commit(c2, tree, vec![c1], NOW_SECS + 10, "second"),
        mk_commit(c3, tree, vec![c1, c2], NOW_SECS + 20, "merge"),
    ];

    let mut push_a = mk_push(
        vec![
            mk_ref("refs/heads/main", RefTransition::Create { new: c3 }),
            mk_ref("refs/tags/v1", RefTransition::Create { new: c1 }),
        ],
        Some(PushPack {
            meta: pack_inline.clone(),
            index: PackIndex::Inline {
                objects: objects_a.clone(),
                commits: commits_a.clone(),
            },
        }),
    );
    push_a.new_default_branch = Some(BranchName::new("trunk").unwrap());
    git::commit_push(&s, NOW, &push_a, None).unwrap();

    let objects_b = vec![
        mk_loc(
            sha1_oid(0x92, 0),
            ObjectKind::Tree,
            &pack_retiring.pack_id,
            12,
            None,
        ),
        mk_loc(
            sha1_oid(0x92, 1),
            ObjectKind::Tag,
            &pack_retiring.pack_id,
            32,
            None,
        ),
    ];

    git::commit_push(
        &s,
        UnixSeconds::new(NOW_SECS + 1),
        &mk_push(
            vec![],
            Some(PushPack {
                meta: pack_retiring.clone(),
                index: PackIndex::Inline {
                    objects: objects_b.clone(),
                    commits: vec![],
                },
            }),
        ),
        None,
    )
    .unwrap();

    let mut full = snapshot::encode_snapshot_header_ndjson(&s).unwrap();
    let mut drain =
        |fetch: fn(&RusqliteSession, i64, u32) -> Result<snapshot::SnapshotPage, PortError>| {
            let (mut rowid, mut pages) = (0i64, 0usize);
            loop {
                let p = fetch(&s, rowid, 2).unwrap();
                if p.count == 0 {
                    break;
                }

                pages += 1;
                full.push_str(&p.ndjson);
                rowid = p.last_rowid;
                if p.count < 2 {
                    break;
                }
            }

            pages
        };

    assert_eq!(drain(snapshot::encode_snapshot_objects_page_ndjson), 4);
    assert_eq!(drain(snapshot::encode_snapshot_commits_page_ndjson), 2);

    let mut expected_objs = objects_a;
    expected_objs.extend(objects_b);

    assert_eq!(
        decode_git_snapshot_ndjson_gz(&gzip_ndjson(&full)).unwrap(),
        RepoGitSnapshot {
            object_format: ObjectFormat::Sha1,
            default_branch: Some(BranchName::new("trunk").unwrap()),
            refs: BTreeMap::from([
                (RefName::new("refs/heads/main").unwrap(), c3),
                (RefName::new("refs/tags/v1").unwrap(), c1)
            ]),
            packs: vec![pack_inline, pack_retiring],
            objects: expected_objs,
            commits: commits_a,
        }
    );

    let mut no_commits = snapshot::encode_snapshot_header_ndjson(&s).unwrap();
    no_commits.push_str(
        &snapshot::encode_snapshot_objects_page_ndjson(&s, 0, 100)
            .unwrap()
            .ndjson,
    );

    let decoded_nc = decode_git_snapshot_ndjson_gz(&gzip_ndjson(&no_commits)).unwrap();
    assert!(decoded_nc.commits.is_empty() && decoded_nc.objects.len() == 7);
}
