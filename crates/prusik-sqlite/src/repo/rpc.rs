//! Typed executable per-repository operation contracts ([`RepoOp`]), JSON RPC
//! DTOs ([`RpcMethod`]), and declarative dispatcher for `RepoDO` and native
//! per-repository SQLite transports.

use std::collections::HashMap;

use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx, HandoverRecord,
    HistoricalRecordBlock, HostedRepo, ImportState, ListRecordVersionsQuery, ListRecordsQuery,
    ListReflogQuery, OutboxEntry, PackIndex, PackLocation, PackMeta, PortError, PrivateOpsPage,
    PullMirrorState, PushCommitTx, RecordCidEntry, RecordCommitTx, RecordVersionsPage, RefSnapshot, ReflogEntry,
    RepoMaintenanceState, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredLfsObject, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub use super::client::{RepoOpTransport, RepoStoreClient};
pub use super::maintenance::{UNREFERENCED_LFS_GRACE_SECS, UNVERIFIED_LFS_INITIAL_DELAY_SECS};
use super::{atproto, git, lfs, lifecycle, maintenance, schema, social, spaces};
pub use crate::rpc_util::{AdmitJtiReq, OptB64Bytes};
use crate::rpc_util::{RpcMethod, encode_err, encode_ok, parse_payload};
use crate::session::{SqlSession, add_secs_clamped};

/// Policy controlling how a per-repository transport handles a missing
/// repository database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingRepoPolicy {
    /// Fail with [`PortError::NotFound`] when the repository does not exist.
    Error,
    /// Return [`RepoOp::missing_repo_default`] without creating a database.
    Default,
    /// Create and migrate the repository database if absent.
    Create,
    /// Delete the repository database (idempotent if already absent).
    Delete,
}

/// Execution policy declared by each [`RepoOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoOpPolicy {
    pub missing_repo: MissingRepoPolicy,
    pub require_meta: bool,
    pub triggers_maintenance: bool,
}

impl RepoOpPolicy {
    pub const ERROR_NO_META: Self = Self {
        missing_repo: MissingRepoPolicy::Error,
        require_meta: false,
        triggers_maintenance: false,
    };

    pub const ERROR_META: Self = Self {
        missing_repo: MissingRepoPolicy::Error,
        require_meta: true,
        triggers_maintenance: false,
    };

    pub const ERROR_NO_META_ALARM: Self = Self {
        missing_repo: MissingRepoPolicy::Error,
        require_meta: false,
        triggers_maintenance: true,
    };

    pub const ERROR_META_ALARM: Self = Self {
        missing_repo: MissingRepoPolicy::Error,
        require_meta: true,
        triggers_maintenance: true,
    };

    pub const DEFAULT_NO_META: Self = Self {
        missing_repo: MissingRepoPolicy::Default,
        require_meta: false,
        triggers_maintenance: false,
    };

    pub const CREATE: Self = Self {
        missing_repo: MissingRepoPolicy::Create,
        require_meta: false,
        triggers_maintenance: false,
    };

    pub const DELETE: Self = Self {
        missing_repo: MissingRepoPolicy::Delete,
        require_meta: false,
        triggers_maintenance: false,
    };
}

/// Runtime context supplied to [`RepoOp::execute`].
#[derive(Debug, Clone, Copy)]
pub struct RepoExecCtx<'a> {
    pub now: UnixSeconds,
    pub now_micros: u64,
    pub stage_id: Option<&'a str>,
    pub meta: Option<&'a HostedRepo>,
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

/// Result value and side-effect signals returned by [`RepoOp::execute`] and
/// [`run_repo_op`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoOpEffect<T> {
    pub value: T,
    pub schedule_alarm: bool,
    pub clear_alarm: bool,
    pub failed_import: Option<FailedImportInfo>,
}

impl<T> RepoOpEffect<T> {
    pub const fn ok(value: T) -> Self {
        Self {
            value,
            schedule_alarm: false,
            clear_alarm: false,
            failed_import: None,
        }
    }

    pub const fn with_alarm(value: T) -> Self {
        Self {
            value,
            schedule_alarm: true,
            clear_alarm: false,
            failed_import: None,
        }
    }
}

/// Executable per-repository SQLite + JSON RPC operation contract shared across
/// native SQLite stores, Durable Object dispatch, and remote RPC clients.
pub trait RepoOp:
    RpcMethod<Response: Serialize + Send + 'static> + DeserializeOwned + Send + 'static
{
    const POLICY: RepoOpPolicy;

    fn missing_repo_default() -> Option<Self::Response> {
        None
    }

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError>;
}

/// Executes a single [`RepoOp`] against `session`, enforcing
/// [`RepoOpPolicy::require_meta`] once and applying
/// [`RepoOpPolicy::triggers_maintenance`].
pub fn run_repo_op<O: RepoOp, S: SqlSession + ?Sized>(
    session: &S,
    op: O,
    now: UnixSeconds,
    now_micros: u64,
    stage_id: Option<&str>,
) -> Result<RepoOpEffect<O::Response>, PortError> {
    let meta = if O::POLICY.require_meta {
        Some(schema::require_repo_meta(session)?)
    } else {
        None
    };
    let ctx = RepoExecCtx {
        now,
        now_micros,
        stage_id,
        meta: meta.as_ref(),
    };
    let mut effect = op.execute(session, &ctx)?;
    if O::POLICY.triggers_maintenance {
        effect.schedule_alarm = true;
    }

    Ok(effect)
}

/// Full outcome of dispatching a single `RepoDO` JSON RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRpcOutcome {
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_alarm_at_secs: Option<UnixSeconds>,
    #[serde(default)]
    pub clear_alarm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_import: Option<FailedImportInfo>,
}

impl RepoRpcOutcome {
    fn ok<T: Serialize>(
        value: &T,
        next_alarm_at_secs: Option<UnixSeconds>,
        clear_alarm: bool,
        failed_import: Option<FailedImportInfo>,
    ) -> Self {
        Self {
            envelope_json: encode_ok(value),
            next_alarm_at_secs,
            clear_alarm,
            failed_import,
        }
    }

    fn err(err: &PortError) -> Self {
        Self {
            envelope_json: encode_err(err),
            next_alarm_at_secs: None,
            clear_alarm: false,
            failed_import: None,
        }
    }
}

macro_rules! define_empty_repo_reqs {
    ($($name:ident),+ $(,)?) => {
        $(
            #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
            pub struct $name {}
        )+
    };
}

macro_rules! impl_repo_op {
    (
        $ty:ty =>
        ($method:literal, $resp:ty, $policy:expr) |
        $req:pat_param,
        $session:ident,
        $ctx:pat_param |
        $body:expr
    ) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = $policy;

            fn execute<S: SqlSession + ?Sized>(
                self,
                $session: &S,
                $ctx: &RepoExecCtx<'_>,
            ) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $req = self;
                let value: $resp = $body?;
                Ok(RepoOpEffect::ok(value))
            }
        }
    };
    (
        default
        $ty:ty =>
        ($method:literal, $resp:ty) |
        $req:pat_param,
        $session:ident,
        $ctx:pat_param |
        $body:expr
    ) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = RepoOpPolicy::DEFAULT_NO_META;

            fn missing_repo_default() -> Option<Self::Response> {
                Some(<$resp>::default())
            }

            fn execute<S: SqlSession + ?Sized>(
                self,
                $session: &S,
                $ctx: &RepoExecCtx<'_>,
            ) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $req = self;
                let value: $resp = $body?;
                Ok(RepoOpEffect::ok(value))
            }
        }
    };
}

define_empty_repo_reqs!(
    GetRepoReq,
    DeleteRepoReq,
    StorageUsageReq,
    GetImportStateReq,
    GetHandoverReq,
    GetPullMirrorReq,
    DeletePullMirrorReq,
    ListRefsReq,
    ListPacksReq,
    ListPackHeadersReq,
    ListLfsObjectsReq,
    AllRecordsReq,
    ListRecordCidsReq,
    CollectionsReq,
    HeadReq,
    ListLeasesReq,
    GetMaintenanceStateReq,
    NextMaintenanceDueAtReq,
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CreateRepoReq(pub HostedRepo);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupObjectsReq {
    pub oids: Vec<Oid>,
    #[serde(default)]
    pub max_delta_depth: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrefetchCommitGraphReq {
    pub starts: Vec<Oid>,
    pub stop_at: Vec<Oid>,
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
pub struct LookupLfsObjectsReq {
    pub oids: Vec<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteLfsObjectsReq {
    pub oids: Vec<Sha256Digest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetRecordReq {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRecordBlocksReq {
    pub cids: Vec<RecordCid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportCarReq {
    #[serde(default)]
    pub path_filter: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobCidReq {
    pub cid: BlobCid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListBlobsReq {
    #[serde(default)]
    pub since: Option<Tid>,
    #[serde(default)]
    pub cursor: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorReq {
    pub actor: AccountDid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetSocialEntryReq {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSocialEntriesReq {
    pub collection: RecordCollection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxNumericSocialRkeyReq {
    pub collection: RecordCollection,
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
pub struct RevokeExpiredLeasesReq {
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListPendingOutboxReq {
    pub now: UnixSeconds,
    pub limit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordOutboxFailureReq {
    pub rev: Tid,
    pub next_retry_at: UnixSeconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeDueCompactionReq {
    pub now: UnixSeconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiredRetiringPacksReq {
    pub now: UnixSeconds,
    #[serde(default)]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteRetiredPacksReq {
    pub pack_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferRetiringPacksReq {
    pub pack_ids: Vec<String>,
    pub new_retiring_at: UnixSeconds,
}

const fn default_true() -> bool {
    true
}

/// Request DTO for host-intercepted `stageGitSnapshot` RPC calls so
/// `prusik-wasm` clients share the canonical typed contract with zero bare
/// method strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageGitSnapshotReq {
    pub snapshot_key: String,
    #[serde(default = "default_true")]
    pub include_commits: bool,
}

impl RpcMethod for StageGitSnapshotReq {
    const METHOD: &'static str = "stageGitSnapshot";
    type Response = ();
}

// Repository lifecycle, imports, handover & storage usage
impl_repo_op!(CreateRepoReq => ("createRepo", (), RepoOpPolicy::CREATE) |req, session, _| {
    lifecycle::create_repo(session, &req.0)
});
impl_repo_op!(default GetRepoReq => ("getRepo", Option<HostedRepo>) |_, session, _| {
    schema::load_repo_meta(session)
});
impl_repo_op!(RepoPatch => ("updateRepo", HostedRepo, RepoOpPolicy::ERROR_NO_META) |patch, session, _| {
    lifecycle::update_repo(session, patch)
});

impl RpcMethod for DeleteRepoReq {
    const METHOD: &'static str = "deleteRepo";
    type Response = ();
}

impl RepoOp for DeleteRepoReq {
    const POLICY: RepoOpPolicy = RepoOpPolicy::DELETE;

    fn missing_repo_default() -> Option<Self::Response> {
        Some(())
    }

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        _ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError> {
        lifecycle::delete_repo(session)?;
        Ok(RepoOpEffect {
            value: (),
            schedule_alarm: false,
            clear_alarm: true,
            failed_import: None,
        })
    }
}

impl_repo_op!(StorageUsageReq => ("storageUsage", StorageUsage, RepoOpPolicy::ERROR_META) |_, session, _| {
    lifecycle::storage_usage(session)
});
impl_repo_op!(GetImportStateReq => ("getImportState", Option<ImportState>, RepoOpPolicy::ERROR_META) |_, session, _| {
    lifecycle::get_import_state(session)
});

impl RpcMethod for ImportState {
    const METHOD: &'static str = "putImportState";
    type Response = ();
}

impl RepoOp for ImportState {
    const POLICY: RepoOpPolicy = RepoOpPolicy::ERROR_META;

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError> {
        let is_failed = lifecycle::put_import_state(session, &self)?;
        let failed_import = if is_failed {
            let repo_did = match ctx.meta {
                Some(meta) => meta.did.clone(),
                None => schema::require_repo_meta(session)?.did,
            };
            Some(FailedImportInfo {
                repo_did,
                source_url: self.source_url,
                message: self.message,
            })
        } else {
            None
        };
        Ok(RepoOpEffect {
            value: (),
            schedule_alarm: false,
            clear_alarm: false,
            failed_import,
        })
    }
}

impl_repo_op!(GetHandoverReq => ("getHandover", Option<HandoverRecord>, RepoOpPolicy::ERROR_META) |_, session, _| {
    lifecycle::get_handover(session)
});
impl_repo_op!(HandoverRecord => ("putHandover", (), RepoOpPolicy::ERROR_META) |record, session, _| {
    lifecycle::put_handover(session, &record)
});
impl_repo_op!(GetPullMirrorReq => ("getPullMirror", Option<PullMirrorState>, RepoOpPolicy::ERROR_META) |_, session, _| {
    lifecycle::get_pull_mirror(session)
});
impl_repo_op!(PullMirrorState => ("putPullMirror", (), RepoOpPolicy::ERROR_META_ALARM) |state, session, _| {
    lifecycle::put_pull_mirror(session, &state)
});
impl_repo_op!(DeletePullMirrorReq => ("deletePullMirror", bool, RepoOpPolicy::ERROR_META_ALARM) |_, session, _| {
    lifecycle::delete_pull_mirror(session)
});

// Git transport, objects, packs & compaction
impl_repo_op!(PushCommitTx => ("commitPush", (), RepoOpPolicy::ERROR_NO_META_ALARM) |tx_req, session, ctx| {
    git::commit_push(session, ctx.now, &tx_req, ctx.stage_id)
});
impl_repo_op!(ListRefsReq => ("listRefs", RefSnapshot, RepoOpPolicy::ERROR_NO_META) |_, session, _| {
    git::list_refs(session)
});
impl_repo_op!(LookupObjectsReq => ("lookupObjects", Vec<PackLocation>, RepoOpPolicy::ERROR_META) |req, session, _| {
    git::lookup_objects(session, &req.oids, req.max_delta_depth)
});
impl_repo_op!(ListPacksReq => ("listPacks", Vec<PackMeta>, RepoOpPolicy::ERROR_META) |_, session, _| {
    git::list_packs(session)
});
impl_repo_op!(ListPackHeadersReq => ("listPackHeaders", Vec<PackMeta>, RepoOpPolicy::ERROR_META) |_, session, _| {
    git::list_pack_headers(session)
});
impl_repo_op!(PrefetchCommitGraphReq => ("prefetchCommitGraph", Vec<CommitRow>, RepoOpPolicy::ERROR_META) |req, session, _| {
    git::prefetch_commit_graph(session, &req.starts, &req.stop_at, req.limit)
});
impl_repo_op!(CommitGraphQuery => ("queryCommits", CommitGraphPage, RepoOpPolicy::ERROR_META) |query, session, _| {
    git::query_commits(session, &query)
});
impl_repo_op!(TipReq => ("countReachableCommits", u64, RepoOpPolicy::ERROR_META) |req, session, _| {
    git::count_reachable_commits(session, req.tip)
});
impl_repo_op!(ScheduleCompactionReq => ("scheduleCompaction", (), RepoOpPolicy::ERROR_META_ALARM) |req, session, ctx| {
    git::schedule_compaction(session, ctx.now, req.delay_secs)
});
impl_repo_op!(ListReflogQuery => ("listReflog", Vec<ReflogEntry>, RepoOpPolicy::ERROR_META) |query, session, _| {
    git::list_reflog(session, &query)
});
impl_repo_op!(CompactionSwapTx => ("applyCompaction", (), RepoOpPolicy::ERROR_NO_META_ALARM) |swap_tx, session, ctx| {
    git::apply_compaction(session, &swap_tx, ctx.stage_id)
});

// Git LFS
impl_repo_op!(RecordLfsObjectReq => ("recordLfsObject", (), RepoOpPolicy::ERROR_META_ALARM) |req, session, ctx| {
    lfs::record_lfs_object(session, req.oid, req.size, ctx.now)
});

impl RpcMethod for LookupLfsObjectsReq {
    const METHOD: &'static str = "lookupLfsObjects";
    type Response = HashMap<Sha256Digest, u64>;
}

impl RepoOp for LookupLfsObjectsReq {
    const POLICY: RepoOpPolicy = RepoOpPolicy::ERROR_META;

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError> {
        let found = lfs::lookup_lfs_objects(session, &self.oids)?;
        let missing = self.oids.iter().any(|oid| !found.contains_key(oid));
        if missing {
            let due_at = add_secs_clamped(ctx.now, UNVERIFIED_LFS_INITIAL_DELAY_SECS);
            maintenance::schedule_lfs_unverified_due(session, due_at)?;
        }
        Ok(RepoOpEffect {
            value: found,
            schedule_alarm: missing,
            clear_alarm: false,
            failed_import: None,
        })
    }
}

impl_repo_op!(ListLfsObjectsReq => ("listLfsObjects", Vec<StoredLfsObject>, RepoOpPolicy::ERROR_META) |_, session, _| {
    lfs::list_lfs_objects(session)
});
impl_repo_op!(DeleteLfsObjectsReq => ("deleteLfsObjects", u64, RepoOpPolicy::ERROR_META) |req, session, _| {
    lfs::delete_lfs_objects(session, &req.oids)
});

// ATProto records, blobs, social, JTI & outbox
impl_repo_op!(RecordCommitTx => ("commitRecords", (), RepoOpPolicy::ERROR_NO_META_ALARM) |tx_req, session, ctx| {
    atproto::commit_records(session, ctx.now, &tx_req)
});
impl_repo_op!(default GetRecordReq => ("getRecord", Option<StoredRecord>) |req, session, _| {
    atproto::record(session, req.collection, req.rkey)
});
impl_repo_op!(default ListRecordsQuery => ("listRecords", Vec<StoredRecord>) |query, session, _| {
    atproto::list_records(session, &query)
});
impl_repo_op!(default AllRecordsReq => ("allRecords", Vec<StoredRecord>) |_, session, _| {
    atproto::load_all_records(session)
});
impl_repo_op!(default ListRecordCidsReq => ("listRecordCids", Vec<RecordCidEntry>) |_, session, _| {
    atproto::list_record_cids(session)
});
impl_repo_op!(default ListRecordVersionsQuery => ("listRecordVersions", RecordVersionsPage) |query, session, _| {
    atproto::list_record_versions(session, &query)
});
impl_repo_op!(default HistoricalRecordBlocksReq => ("historicalRecordBlocks", Vec<HistoricalRecordBlock>) |req, session, _| {
    atproto::historical_record_blocks(session, &req.cids)
});
impl_repo_op!(default CollectionsReq => ("collections", Vec<RecordCollection>) |_, session, _| {
    atproto::collections(session)
});
impl_repo_op!(default HeadReq => ("head", Option<SignedAtCommit>) |_, session, _| {
    atproto::load_head(session)
});
impl_repo_op!(default ExportCarReq => ("exportCar", OptB64Bytes) |req, session, _| {
    atproto::export_car(session, req.path_filter.as_deref()).map(OptB64Bytes)
});
impl_repo_op!(StoredBlobMeta => ("registerBlob", (), RepoOpPolicy::ERROR_META) |blob, session, _| {
    atproto::register_blob(session, &blob)
});
impl_repo_op!(default BlobCidReq => ("getBlobMeta", Option<StoredBlobMeta>) |req, session, _| {
    atproto::get_blob_meta(session, req.cid)
});
impl_repo_op!(ListBlobsReq => ("listBlobs", BlobListPage, RepoOpPolicy::ERROR_META) |req, session, _| {
    atproto::list_blobs(session, req.since, req.cursor.as_deref(), req.limit)
});
impl_repo_op!(AdmitJtiReq => ("admitJti", bool, RepoOpPolicy::ERROR_NO_META) |req, session, ctx| {
    atproto::admit_jti(session, &req.issuer, &req.jti, req.expires_micros, ctx.now_micros)
});
impl_repo_op!(ActorReq => ("socialStanding", SocialStanding, RepoOpPolicy::ERROR_NO_META) |req, session, _| {
    social::social_standing(session, &req.actor)
});
impl_repo_op!(default GetSocialEntryReq => ("getSocialEntry", Option<SocialIndexEntry>) |req, session, _| {
    social::get_social_entry(session, req.collection, req.rkey)
});
impl_repo_op!(default ListSocialEntriesReq => ("listSocialEntries", Vec<SocialIndexEntry>) |req, session, _| {
    social::list_social_entries(session, &req.collection)
});
impl_repo_op!(default MaxNumericSocialRkeyReq => ("maxNumericSocialRkey", u32) |req, session, _| {
    social::max_numeric_social_rkey(session, &req.collection)
});
impl_repo_op!(ListPrivateOpsReq => ("listPrivateOps", PrivateOpsPage, RepoOpPolicy::ERROR_META) |req, session, _| {
    atproto::list_private_ops(session, req.since, req.limit)
});
impl_repo_op!(RevReq => ("markOutboxDelivered", (), RepoOpPolicy::ERROR_META_ALARM) |req, session, _| {
    atproto::mark_outbox_delivered(session, req.rev)
});

// Private space leases
impl_repo_op!(SpaceLease => ("upsertLease", SpaceLease, RepoOpPolicy::ERROR_META) |lease, session, _| {
    spaces::upsert_lease(session, lease)
});
impl_repo_op!(ListLeasesReq => ("listLeases", Vec<SpaceLease>, RepoOpPolicy::ERROR_META) |_, session, _| {
    spaces::list_leases(session)
});
impl_repo_op!(RevokeExpiredLeasesReq => ("revokeExpiredLeases", u64, RepoOpPolicy::ERROR_META) |req, session, _| {
    spaces::revoke_expired_leases(session, req.now)
});

// Unified M2 maintenance operations
impl_repo_op!(GetMaintenanceStateReq => ("getMaintenanceState", RepoMaintenanceState, RepoOpPolicy::ERROR_META) |_, session, _| {
    maintenance::get_maintenance_state(session)
});
impl_repo_op!(RepoMaintenanceState => ("putMaintenanceState", (), RepoOpPolicy::ERROR_META_ALARM) |state, session, _| {
    maintenance::put_maintenance_state(session, &state)
});
impl_repo_op!(NextMaintenanceDueAtReq => ("nextMaintenanceDueAt", Option<UnixSeconds>, RepoOpPolicy::ERROR_META) |_, session, _| {
    maintenance::next_maintenance_due_at(session)
});
impl_repo_op!(ListPendingOutboxReq => ("listPendingOutbox", Vec<OutboxEntry>, RepoOpPolicy::ERROR_META) |req, session, ctx| {
    let loaded;
    let meta = match ctx.meta {
        Some(meta) => meta,
        None => {
            loaded = schema::require_repo_meta(session)?;
            &loaded
        }
    };
    maintenance::list_pending_outbox(session, &meta.did, req.now, req.limit)
});
impl_repo_op!(RecordOutboxFailureReq => ("recordOutboxFailure", (), RepoOpPolicy::ERROR_META_ALARM) |req, session, _| {
    maintenance::record_outbox_failure(session, req.rev, req.next_retry_at)
});
impl_repo_op!(TakeDueCompactionReq => ("takeDueCompaction", bool, RepoOpPolicy::ERROR_META_ALARM) |req, session, _| {
    maintenance::take_due_compaction(session, req.now)
});
impl_repo_op!(ExpiredRetiringPacksReq => ("expiredRetiringPacks", Vec<PackMeta>, RepoOpPolicy::ERROR_META) |req, session, _| {
    maintenance::expired_retiring_packs(session, req.now, req.limit)
});

impl RpcMethod for DeleteRetiredPacksReq {
    const METHOD: &'static str = "deleteRetiredPacks";
    type Response = u64;
}

impl RepoOp for DeleteRetiredPacksReq {
    const POLICY: RepoOpPolicy = RepoOpPolicy::ERROR_META;

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        _ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError> {
        if self.pack_ids.is_empty() {
            return Ok(RepoOpEffect::ok(0));
        }
        let deleted = maintenance::delete_retired_packs(session, &self.pack_ids)?;
        Ok(RepoOpEffect::with_alarm(deleted))
    }
}

impl RpcMethod for DeferRetiringPacksReq {
    const METHOD: &'static str = "deferRetiringPacks";
    type Response = ();
}

impl RepoOp for DeferRetiringPacksReq {
    const POLICY: RepoOpPolicy = RepoOpPolicy::ERROR_META;

    fn execute<S: SqlSession + ?Sized>(
        self,
        session: &S,
        _ctx: &RepoExecCtx<'_>,
    ) -> Result<RepoOpEffect<Self::Response>, PortError> {
        if self.pack_ids.is_empty() {
            return Ok(RepoOpEffect::ok(()));
        }
        maintenance::defer_retiring_packs(session, &self.pack_ids, self.new_retiring_at)?;
        Ok(RepoOpEffect::with_alarm(()))
    }
}

/// Validates a staged `commitPush` payload before streaming its out-of-band
/// pack index from object storage: verifies `repo_meta` exists and all ref CAS
/// preconditions hold, returning the target `pack_id`.
pub fn preflight_staged_push<S: SqlSession + ?Sized>(
    session: &S,
    payload_json: &str,
) -> Result<String, PortError> {
    let tx_req: PushCommitTx = parse_payload(<PushCommitTx as RpcMethod>::METHOD, payload_json)?;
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

fn dispatch_repo_op<O: RepoOp, S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
    now_micros: u64,
    stage_id: Option<&str>,
) -> Result<RepoRpcOutcome, PortError> {
    let op: O = parse_payload(method, payload_json)?;
    let effect = run_repo_op(session, op, now, now_micros, stage_id)?;
    let next_alarm = if effect.schedule_alarm {
        maintenance::next_maintenance_due_at(session)?
    } else {
        None
    };

    Ok(RepoRpcOutcome::ok(
        &effect.value,
        next_alarm,
        effect.clear_alarm,
        effect.failed_import,
    ))
}

macro_rules! dispatch_repo_ops {
    (
        $session:expr,
        $method:expr,
        $payload:expr,
        $now:expr,
        $now_micros:expr,
        $stage_id:expr,
        [ $($op:ty),+ $(,)? ]
    ) => {
        match $method {
            $(
                <$op as RpcMethod>::METHOD => dispatch_repo_op::<$op, _>(
                    $session,
                    $method,
                    $payload,
                    $now,
                    $now_micros,
                    $stage_id,
                ),
            )+
            _ => Err(PortError::Unsupported(format!(
                "unknown RepoDO RPC method: {}",
                $method
            ))),
        }
    };
}

/// Dispatches a `RepoDO` JSON RPC method against `session` and returns the
/// JSON-encoded `RpcEnvelope` alongside the next alarm timestamp, clear-alarm
/// signal, and failed-import telemetry.
pub fn dispatch_repo_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
    now_micros: u64,
    stage_id: Option<&str>,
) -> RepoRpcOutcome {
    match dispatch_repo_rpc_inner(session, method, payload_json, now, now_micros, stage_id) {
        Ok(outcome) => outcome,
        Err(err) => RepoRpcOutcome::err(&err),
    }
}

fn dispatch_repo_rpc_inner<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
    now: UnixSeconds,
    now_micros: u64,
    stage_id: Option<&str>,
) -> Result<RepoRpcOutcome, PortError> {
    dispatch_repo_ops!(
        session,
        method,
        payload_json,
        now,
        now_micros,
        stage_id,
        [
            // Repository lifecycle, imports, handover & storage usage
            CreateRepoReq,
            GetRepoReq,
            RepoPatch,
            DeleteRepoReq,
            StorageUsageReq,
            GetImportStateReq,
            ImportState,
            GetHandoverReq,
            HandoverRecord,
            GetPullMirrorReq,
            PullMirrorState,
            DeletePullMirrorReq,
            // Git transport, objects, packs & compaction
            PushCommitTx,
            ListRefsReq,
            LookupObjectsReq,
            ListPacksReq,
            ListPackHeadersReq,
            PrefetchCommitGraphReq,
            CommitGraphQuery,
            TipReq,
            ScheduleCompactionReq,
            CompactionSwapTx,
            ListReflogQuery,
            // Git LFS
            RecordLfsObjectReq,
            LookupLfsObjectsReq,
            ListLfsObjectsReq,
            DeleteLfsObjectsReq,
            // ATProto records, blobs, social, JTI & outbox
            RecordCommitTx,
            GetRecordReq,
            ListRecordsQuery,
            AllRecordsReq,
            ListRecordCidsReq,
            ListRecordVersionsQuery,
            HistoricalRecordBlocksReq,
            CollectionsReq,
            HeadReq,
            ExportCarReq,
            StoredBlobMeta,
            BlobCidReq,
            ListBlobsReq,
            AdmitJtiReq,
            ActorReq,
            GetSocialEntryReq,
            ListSocialEntriesReq,
            MaxNumericSocialRkeyReq,
            ListPrivateOpsReq,
            RevReq,
            // Private space leases
            SpaceLease,
            ListLeasesReq,
            RevokeExpiredLeasesReq,
            // Unified M2 maintenance operations
            GetMaintenanceStateReq,
            RepoMaintenanceState,
            NextMaintenanceDueAtReq,
            ListPendingOutboxReq,
            RecordOutboxFailureReq,
            TakeDueCompactionReq,
            ExpiredRetiringPacksReq,
            DeleteRetiredPacksReq,
            DeferRetiringPacksReq,
        ]
    )
}
