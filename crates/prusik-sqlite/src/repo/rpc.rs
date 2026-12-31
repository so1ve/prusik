//! JSON RPC dispatchers for per-repository Durable Object operations and alarm
//! maintenance queries.

use std::borrow::Cow;

use prusik_ports::{
    CommitGraphQuery, CompactionSwapTx, HandoverRecord, HostedRepo, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, PackIndex, PackState, PortError, PushCommitTx,
    RecordCommitTx, RepoPatch, SpaceLease, StoredBlobMeta,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RefTransition, RepoDid,
    Sha256Digest, Tid, UnixSeconds, Visibility,
};
use serde::{Deserialize, Serialize};

use super::{atproto, git, lfs, lifecycle, maintenance, schema, social, spaces};
use crate::rpc_util::{encode_b64, encode_err, encode_ok, encode_result, parse_payload};
use crate::session::{JtiTable, SqlSession, admit_jti_in_table};

/// Default grace period (seconds) before sweeping newly recorded LFS objects
/// that are not referenced by any live Git ref.
pub const UNREFERENCED_LFS_GRACE_SECS: u64 = 24 * 3_600;

const DEFAULT_OUTBOX_ALARM_BATCH: u32 = 64;

/// Host alarm scheduling hints emitted alongside a `RepoDO` RPC response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoAlarmHints {
    pub schedule_next_alarm: bool,
    pub clear_alarms: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_unreferenced_lfs_delay_secs: Option<u64>,
    pub schedule_unverified_lfs: bool,
}

/// Metadata emitted when `putImportState` records `ImportStatusKind::Failed`,
/// allowing `RepoDO` to log `repo_import_failed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedImportInfo {
    pub repo_did: RepoDid,
    pub source_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Full outcome of dispatching a single `RepoDO` JSON RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRpcOutcome {
    pub envelope_json: String,
    pub alarm_hints: RepoAlarmHints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_import: Option<FailedImportInfo>,
}

impl RepoRpcOutcome {
    fn ok<T: Serialize>(
        value: &T,
        alarm_hints: RepoAlarmHints,
        failed_import: Option<FailedImportInfo>,
    ) -> Self {
        Self {
            envelope_json: encode_ok(value),
            alarm_hints,
            failed_import,
        }
    }

    fn err(err: &PortError) -> Self {
        Self {
            envelope_json: encode_err(err),
            alarm_hints: RepoAlarmHints::default(),
            failed_import: None,
        }
    }
}

/// Result returned by `dispatch_repo_alarm_rpc("recordOutboxFailure", ...)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxFailureInfo {
    pub attempts: u32,
    pub next_retry_at_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupObjectsReq<'a> {
    pub oids: Cow<'a, [Oid]>,
    #[serde(default)]
    pub max_delta_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchCommitGraphReq<'a> {
    pub starts: Cow<'a, [Oid]>,
    pub stop_at: Cow<'a, [Oid]>,
    pub limit: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TipReq {
    pub tip: Oid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleCompactionReq {
    pub delay_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordLfsObjectReq {
    pub oid: Sha256Digest,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LfsOidsReq<'a> {
    pub oids: Cow<'a, [Sha256Digest]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordKeyReq<'a> {
    pub collection: Cow<'a, RecordCollection>,
    pub rkey: Cow<'a, RecordRkey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRecordBlocksReq<'a> {
    pub cids: Cow<'a, [RecordCid]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportCarReq<'a> {
    #[serde(default)]
    pub path_filter: Option<Cow<'a, str>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobCidReq {
    pub cid: BlobCid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBlobsReq<'a> {
    #[serde(default)]
    pub since: Option<Tid>,
    #[serde(default)]
    pub cursor: Option<Cow<'a, str>>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmitJtiReq<'a> {
    pub issuer: Cow<'a, AccountDid>,
    pub jti: Cow<'a, str>,
    pub expires_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorReq<'a> {
    pub actor: Cow<'a, AccountDid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionReq<'a> {
    pub collection: Cow<'a, RecordCollection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPrivateOpsReq {
    #[serde(default)]
    pub since: Option<Tid>,
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevReq {
    pub rev: Tid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NowReq {
    pub now: UnixSeconds,
}

/// Validates a staged `commitPush` payload before streaming its out-of-band
/// pack index from object storage: verifies `repo_meta` exists and all ref CAS
/// preconditions hold, returning the target `pack_id`.
pub fn preflight_staged_push<S: SqlSession + ?Sized>(
    session: &S,
    payload_json: &str,
) -> Result<String, PortError> {
    let tx_req: PushCommitTx = parse_payload("commitPush", payload_json)?;
    let pack = tx_req.pack.as_ref().ok_or_else(|| {
        PortError::InvalidInput("preflight_staged_push requires a staged pack".to_owned())
    })?;
    if !matches!(pack.index, PackIndex::Staged { .. }) {
        return Err(PortError::InvalidInput(
            "preflight_staged_push requires PackIndex::Staged".to_owned(),
        ));
    }

    session.transaction(|tx| {
        schema::require_repo_meta(tx)?;
        git::verify_ref_updates_cas(tx, &tx_req.ref_updates)?;
        Ok(())
    })?;

    Ok(pack.meta.pack_id.clone())
}

/// Dispatches a `RepoDO` JSON RPC method against `session` and returns the
/// JSON-encoded `RpcEnvelope` alongside host alarm hints and failed-import
/// telemetry.
pub fn dispatch_repo_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
    now_micros: u64,
    stage_id: Option<&str>,
) -> RepoRpcOutcome {
    match dispatch_repo_rpc_inner(
        session,
        method,
        payload_json,
        now_secs,
        now_micros,
        stage_id,
    ) {
        Ok(outcome) => outcome,
        Err(err) => RepoRpcOutcome::err(&err),
    }
}

fn dispatch_repo_rpc_inner<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
    now_micros: u64,
    stage_id: Option<&str>,
) -> Result<RepoRpcOutcome, PortError> {
    let mut hints = RepoAlarmHints::default();

    match method {
        // Repository lifecycle, imports, handover & storage usage
        "createRepo" => {
            let repo: HostedRepo = parse_payload(method, payload_json)?;
            lifecycle::create_repo(session, &repo)?;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "getRepo" => {
            let repo = schema::load_repo_meta(session)?;
            Ok(RepoRpcOutcome::ok(&repo, hints, None))
        }
        "updateRepo" => {
            let patch: RepoPatch = parse_payload(method, payload_json)?;
            let updated = lifecycle::update_repo(session, patch)?;
            Ok(RepoRpcOutcome::ok(&updated, hints, None))
        }
        "deleteRepo" => {
            lifecycle::delete_repo(session)?;
            hints.clear_alarms = true;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "storageUsage" => {
            schema::require_repo_meta(session)?;
            let usage = lifecycle::storage_usage(session)?;
            Ok(RepoRpcOutcome::ok(&usage, hints, None))
        }
        "getImportState" => {
            schema::require_repo_meta(session)?;
            let state = lifecycle::get_import_state(session)?;
            Ok(RepoRpcOutcome::ok(&state, hints, None))
        }
        "putImportState" => {
            let state: ImportState = parse_payload(method, payload_json)?;
            let meta = schema::require_repo_meta(session)?;
            let is_failed = lifecycle::put_import_state(session, &state)?;
            let failed_import = if is_failed {
                Some(FailedImportInfo {
                    repo_did: meta.did,
                    source_url: state.source_url,
                    message: state.message,
                })
            } else {
                None
            };
            Ok(RepoRpcOutcome::ok(&(), hints, failed_import))
        }
        "getHandover" => {
            schema::require_repo_meta(session)?;
            let handover = lifecycle::get_handover(session)?;
            Ok(RepoRpcOutcome::ok(&handover, hints, None))
        }
        "putHandover" => {
            let record: HandoverRecord = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            lifecycle::put_handover(session, &record)?;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }

        // Git transport, objects, packs & compaction
        "commitPush" => {
            let tx_req: PushCommitTx = parse_payload(method, payload_json)?;
            git::commit_push(session, now_secs, &tx_req, stage_id)?;

            let has_pending_public_outbox = tx_req
                .outbox
                .as_ref()
                .is_some_and(|o| o.visibility == Visibility::Public && !o.delivered);
            let has_retiring_pack = tx_req
                .pack
                .as_ref()
                .is_some_and(|p| matches!(p.meta.state, PackState::Retiring { .. }));
            let has_deleted_ref = tx_req
                .ref_updates
                .iter()
                .any(|u| matches!(u.transition, RefTransition::Delete { .. }));
            let has_lfs_for_delete = has_deleted_ref && lfs::has_lfs_objects(session)?;

            if has_lfs_for_delete {
                hints.schedule_unreferenced_lfs_delay_secs = Some(0);
            }
            if has_pending_public_outbox || has_retiring_pack || has_lfs_for_delete {
                hints.schedule_next_alarm = true;
            }
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "listRefs" => {
            let refs = git::list_refs(session)?;
            Ok(RepoRpcOutcome::ok(&refs, hints, None))
        }
        "lookupObjects" => {
            let req: LookupObjectsReq<'static> = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let locs = git::lookup_objects(session, &req.oids, req.max_delta_depth)?;
            Ok(RepoRpcOutcome::ok(&locs, hints, None))
        }
        "listPacks" => {
            schema::require_repo_meta(session)?;
            let packs = git::list_packs(session)?;
            Ok(RepoRpcOutcome::ok(&packs, hints, None))
        }
        "listPackHeaders" => {
            schema::require_repo_meta(session)?;
            let packs = git::list_pack_headers(session)?;
            Ok(RepoRpcOutcome::ok(&packs, hints, None))
        }
        "prefetchCommitGraph" => {
            let req: PrefetchCommitGraphReq<'static> = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let rows = git::prefetch_commit_graph(session, &req.starts, &req.stop_at, req.limit)?;
            Ok(RepoRpcOutcome::ok(&rows, hints, None))
        }
        "queryCommits" => {
            let query: CommitGraphQuery = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let page = git::query_commits(session, &query)?;
            Ok(RepoRpcOutcome::ok(&page, hints, None))
        }
        "countReachableCommits" => {
            let req: TipReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let count = git::count_reachable_commits(session, req.tip)?;
            Ok(RepoRpcOutcome::ok(&count, hints, None))
        }
        "scheduleCompaction" => {
            let req: ScheduleCompactionReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            git::schedule_compaction(session, now_secs, req.delay_secs)?;
            hints.schedule_next_alarm = true;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "applyCompaction" => {
            let swap_tx: CompactionSwapTx = parse_payload(method, payload_json)?;
            git::apply_compaction(session, &swap_tx, stage_id)?;
            if !swap_tx.retire_pack_ids.is_empty()
                || matches!(swap_tx.new_pack.state, PackState::Retiring { .. })
            {
                hints.schedule_next_alarm = true;
            }
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }

        // Git LFS
        "recordLfsObject" => {
            let req: RecordLfsObjectReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            lfs::record_lfs_object(session, req.oid, req.size, now_secs)?;
            hints.schedule_unreferenced_lfs_delay_secs = Some(UNREFERENCED_LFS_GRACE_SECS);
            hints.schedule_next_alarm = true;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "lookupLfsObjects" => {
            let req: LfsOidsReq<'static> = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let found = lfs::lookup_lfs_objects(session, &req.oids)?;
            if req.oids.iter().any(|oid| !found.contains_key(oid)) {
                hints.schedule_unverified_lfs = true;
                hints.schedule_next_alarm = true;
            }
            Ok(RepoRpcOutcome::ok(&found, hints, None))
        }
        "listLfsObjects" => {
            schema::require_repo_meta(session)?;
            let objs = lfs::list_lfs_objects(session)?;
            Ok(RepoRpcOutcome::ok(&objs, hints, None))
        }
        "deleteLfsObjects" => {
            let req: LfsOidsReq<'static> = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let deleted = lfs::delete_lfs_objects(session, &req.oids)?;
            Ok(RepoRpcOutcome::ok(&deleted, hints, None))
        }

        // ATProto records, blobs, social, JTI & outbox
        "commitRecords" => {
            let tx_req: RecordCommitTx = parse_payload(method, payload_json)?;
            atproto::commit_records(session, now_secs, &tx_req)?;
            if tx_req
                .outbox
                .as_ref()
                .is_some_and(|o| o.visibility == Visibility::Public && !o.delivered)
            {
                hints.schedule_next_alarm = true;
            }
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "getRecord" => {
            let req: RecordKeyReq<'static> = parse_payload(method, payload_json)?;
            let rec = atproto::record(session, req.collection.into_owned(), req.rkey.into_owned())?;
            Ok(RepoRpcOutcome::ok(&rec, hints, None))
        }
        "listRecords" => {
            let query: ListRecordsQuery = parse_payload(method, payload_json)?;
            let recs = atproto::list_records(session, &query)?;
            Ok(RepoRpcOutcome::ok(&recs, hints, None))
        }
        "allRecords" => {
            let recs = atproto::load_all_records(session)?;
            Ok(RepoRpcOutcome::ok(&recs, hints, None))
        }
        "listRecordCids" => {
            let entries = atproto::list_record_cids(session)?;
            Ok(RepoRpcOutcome::ok(&entries, hints, None))
        }
        "listRecordVersions" => {
            let query: ListRecordVersionsQuery = parse_payload(method, payload_json)?;
            let page = atproto::list_record_versions(session, &query)?;
            Ok(RepoRpcOutcome::ok(&page, hints, None))
        }
        "historicalRecordBlocks" => {
            let req: HistoricalRecordBlocksReq<'static> = parse_payload(method, payload_json)?;
            let blocks = atproto::historical_record_blocks(session, &req.cids)?;
            Ok(RepoRpcOutcome::ok(&blocks, hints, None))
        }
        "collections" => {
            let cols = atproto::collections(session)?;
            Ok(RepoRpcOutcome::ok(&cols, hints, None))
        }
        "head" => {
            let head = atproto::load_head(session)?;
            Ok(RepoRpcOutcome::ok(&head, hints, None))
        }
        "exportCar" => {
            let req: ExportCarReq<'static> = parse_payload(method, payload_json)?;
            let car = atproto::export_car(session, req.path_filter.as_deref())?;
            let car_b64 = car.as_deref().map(encode_b64);
            Ok(RepoRpcOutcome::ok(&car_b64, hints, None))
        }
        "registerBlob" => {
            let blob: StoredBlobMeta = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            atproto::register_blob(session, &blob)?;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }
        "getBlobMeta" => {
            let req: BlobCidReq = parse_payload(method, payload_json)?;
            let meta = atproto::get_blob_meta(session, req.cid)?;
            Ok(RepoRpcOutcome::ok(&meta, hints, None))
        }
        "listBlobs" => {
            let req: ListBlobsReq<'static> = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let page = atproto::list_blobs(session, req.since, req.cursor.as_deref(), req.limit)?;
            Ok(RepoRpcOutcome::ok(&page, hints, None))
        }
        "admitJti" => {
            let req: AdmitJtiReq<'static> = parse_payload(method, payload_json)?;
            let admitted = session.transaction(|tx| {
                schema::require_repo_meta(tx)?;
                admit_jti_in_table(
                    tx,
                    JtiTable::Repo,
                    &req.issuer,
                    &req.jti,
                    req.expires_micros,
                    now_micros,
                )
            })?;
            Ok(RepoRpcOutcome::ok(&admitted, hints, None))
        }
        "socialStanding" => {
            let req: ActorReq<'static> = parse_payload(method, payload_json)?;
            let standing = social::social_standing(session, &req.actor)?;
            Ok(RepoRpcOutcome::ok(&standing, hints, None))
        }
        "getSocialEntry" => {
            let req: RecordKeyReq<'static> = parse_payload(method, payload_json)?;
            let entry = social::get_social_entry(
                session,
                req.collection.into_owned(),
                req.rkey.into_owned(),
            )?;
            Ok(RepoRpcOutcome::ok(&entry, hints, None))
        }
        "listSocialEntries" => {
            let req: CollectionReq<'static> = parse_payload(method, payload_json)?;
            let entries = social::list_social_entries(session, &req.collection)?;
            Ok(RepoRpcOutcome::ok(&entries, hints, None))
        }
        "maxNumericSocialRkey" => {
            let req: CollectionReq<'static> = parse_payload(method, payload_json)?;
            let max_rkey = social::max_numeric_social_rkey(session, &req.collection)?;
            Ok(RepoRpcOutcome::ok(&max_rkey, hints, None))
        }
        "listPrivateOps" => {
            let req: ListPrivateOpsReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let page = atproto::list_private_ops(session, req.since, req.limit)?;
            Ok(RepoRpcOutcome::ok(&page, hints, None))
        }
        "markOutboxDelivered" => {
            let req: RevReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            atproto::mark_outbox_delivered(session, req.rev)?;
            Ok(RepoRpcOutcome::ok(&(), hints, None))
        }

        // Private space leases
        "upsertLease" => {
            let lease: SpaceLease = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let saved = spaces::upsert_lease(session, lease)?;
            Ok(RepoRpcOutcome::ok(&saved, hints, None))
        }
        "listLeases" => {
            schema::require_repo_meta(session)?;
            let leases = spaces::list_leases(session)?;
            Ok(RepoRpcOutcome::ok(&leases, hints, None))
        }
        "revokeExpiredLeases" => {
            let req: NowReq = parse_payload(method, payload_json)?;
            schema::require_repo_meta(session)?;
            let revoked = spaces::revoke_expired_leases(session, req.now)?;
            Ok(RepoRpcOutcome::ok(&revoked, hints, None))
        }

        _ => Err(PortError::Unsupported(format!(
            "unknown RepoDO RPC method: {method}"
        ))),
    }
}

const fn default_outbox_alarm_batch() -> u32 {
    DEFAULT_OUTBOX_ALARM_BATCH
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOutboxAlarmReq {
    #[serde(default = "default_outbox_alarm_batch")]
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredRetiringPacksReq {
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackIdsReq {
    pub pack_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferRetiringPacksReq {
    pub pack_ids: Vec<String>,
    pub next_retiring_at_secs: i64,
}

/// Dispatches `RepoDO` alarm/maintenance SQL queries and returns a JSON
/// `RpcEnvelope` (`{"ok":...}` or `{"err":...}`).
pub fn dispatch_repo_alarm_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now_secs: i64,
) -> String {
    match method {
        "pendingOutbox" => encode_result(
            &parse_payload::<PendingOutboxAlarmReq>(method, payload_json).and_then(|req| {
                let Some(meta) = schema::load_repo_meta(session)? else {
                    return Ok(Vec::new());
                };
                maintenance::pending_outbox_batch(session, &meta.did, now_secs, req.limit)
            }),
        ),
        "markOutboxDelivered" => encode_result(
            &parse_payload::<RevReq>(method, payload_json)
                .and_then(|req| atproto::mark_outbox_delivered(session, req.rev)),
        ),
        "recordOutboxFailure" => encode_result(
            &parse_payload::<RevReq>(method, payload_json).and_then(|req| {
                Ok(
                    maintenance::record_outbox_failure(session, req.rev, now_secs)?.map(
                        |(attempts, next_retry_at_secs)| OutboxFailureInfo {
                            attempts,
                            next_retry_at_secs,
                        },
                    ),
                )
            }),
        ),
        "takeDueCompaction" => encode_result(&maintenance::take_due_compaction(session, now_secs)),
        "expiredRetiringPacks" => encode_result(
            &parse_payload::<ExpiredRetiringPacksReq>(method, payload_json)
                .and_then(|req| maintenance::expired_retiring_packs(session, now_secs, req.limit)),
        ),
        "deleteRetiredPacks" => encode_result(
            &parse_payload::<PackIdsReq>(method, payload_json)
                .and_then(|req| maintenance::delete_retired_packs(session, &req.pack_ids)),
        ),
        "deferRetiringPacks" => encode_result(
            &parse_payload::<DeferRetiringPacksReq>(method, payload_json).and_then(|req| {
                maintenance::defer_retiring_packs(session, &req.pack_ids, req.next_retiring_at_secs)
            }),
        ),
        "nextAlarmAtSecs" => encode_result(&maintenance::next_repo_alarm_at_secs(session)),
        _ => encode_err(&PortError::Unsupported(format!(
            "unknown RepoDO alarm RPC method: {method}"
        ))),
    }
}
