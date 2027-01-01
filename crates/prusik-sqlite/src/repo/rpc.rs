//! Single-source-of-truth executable per-repository operation contracts
//! ([`RepoOp`]), JSON RPC DTOs, dispatcher, and shared [`GitMetaReader`] /
//! [`RepoMetaStore`] client ([`RepoStoreClient`]).

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionIndex, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    LFS_GC_GRACE_SECS, ListRecordVersionsQuery, ListRecordsQuery, ListReflogQuery, MaybeSend,
    OutboxEntry, PackIndex, PackLocation, PackMeta, PortError, PrivateOpsPage, PullMirrorState,
    PushCommitTx, RecordCidEntry, RecordCommitTx, RecordVersionsPage, RefSnapshot, ReflogEntry,
    RepoMaintenanceState, RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry,
    SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
    UNVERIFIED_LFS_INITIAL_DELAY_SECS, portable_async_trait,
};
use prusik_types::{
    AccountDid, BlobCid, ImportStatusKind, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid,
    RepoRole, Sha256Digest, StorageUsage, Tid, UnixSeconds,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{atproto, commit_graph, git, lifecycle, maintenance, schema};
pub use crate::rpc_util::{AdmitJtiReq, OptB64Bytes};
use crate::rpc_util::{RpcMethod, encode_err, encode_ok, parse_payload, unexpected_rpc_error};
use crate::session::{
    FromRow, MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, RowCursor, SqlExt, SqlParam, SqlSession,
    add_secs_clamped, clamping_u64, encode_json_array, impl_from_row, sat_i64,
};

impl_from_row!(StoredLfsObject {
    oid,
    size,
    created_at,
});

impl_from_row!(SocialIndexEntry {
    collection,
    rkey,
    author,
    parent,
    erased,
});

impl FromRow for SpaceLease {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
        Ok(Self {
            indexer: cur.col()?,
            expires_at: cur.col()?,
            lease_seconds: clamping_u64(cur.col::<i64>()?),
            lease_version: clamping_u64(cur.col::<i64>()?),
        })
    }
}

/// Policy controlling how a per-repository transport handles a missing DB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingRepoPolicy {
    Error,
    Default,
    Create,
    Delete,
}

/// Execution policy declared by each [`RepoOp`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoOpPolicy {
    pub missing_repo: MissingRepoPolicy,
    pub require_meta: bool,
    pub triggers_maintenance: bool,
    pub mutates_git: bool,
}

impl RepoOpPolicy {
    const fn new(
        missing_repo: MissingRepoPolicy,
        require_meta: bool,
        triggers_maintenance: bool,
        mutates_git: bool,
    ) -> Self {
        Self {
            missing_repo,
            require_meta,
            triggers_maintenance,
            mutates_git,
        }
    }

    pub const ERROR_NO_META: Self = Self::new(MissingRepoPolicy::Error, false, false, false);
    pub const ERROR_META: Self = Self::new(MissingRepoPolicy::Error, true, false, false);
    pub const ERROR_NO_META_ALARM: Self = Self::new(MissingRepoPolicy::Error, false, true, false);
    pub const ERROR_META_ALARM: Self = Self::new(MissingRepoPolicy::Error, true, true, false);
    pub const DEFAULT_NO_META: Self = Self::new(MissingRepoPolicy::Default, false, false, false);
    pub const CREATE: Self = Self::new(MissingRepoPolicy::Create, false, false, false);
    pub const DELETE: Self = Self::new(MissingRepoPolicy::Delete, false, false, true);

    pub const fn with_mutates_git(mut self) -> Self {
        self.mutates_git = true;
        self
    }
}

/// Runtime context supplied to [`RepoOp::execute`].
#[derive(Debug, Clone, Copy)]
pub struct RepoExecCtx<'a> {
    pub now: UnixSeconds,
    pub now_micros: u64,
    pub stage_id: Option<&'a str>,
    pub meta: Option<&'a HostedRepo>,
}

impl RepoExecCtx<'_> {
    fn repo_did<S: SqlSession + ?Sized>(&self, session: &S) -> Result<RepoDid, PortError> {
        match self.meta {
            Some(meta) => Ok(meta.did.clone()),
            None => Ok(schema::require_repo_meta(session)?.did),
        }
    }
}

/// Telemetry emitted when `putImportState` records `ImportStatusKind::Failed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedImportInfo {
    pub repo_did: RepoDid,
    pub source_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Result value and side-effect signals returned by [`RepoOp::execute`].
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

/// Executable per-repository SQLite + JSON RPC operation contract.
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

/// Executes a single [`RepoOp`] against `session`, enforcing policy guards.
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

/// Single-method execution transport backing [`RepoStoreClient`].
#[portable_async_trait]
pub trait RepoOpTransport: MaybeSend + 'static {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError>;

    async fn stage_git_snapshot(
        &self,
        _repo: &RepoDid,
        _snapshot_key: &str,
        _include_commits: bool,
    ) -> Result<(), PortError> {
        Err(PortError::Unsupported(
            "git snapshot staging is not supported by this metadata store".into(),
        ))
    }
}

#[portable_async_trait]
impl<T: RepoOpTransport> RepoOpTransport for Arc<T> {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        (**self).exec_repo(repo, op).await
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        (**self)
            .stage_git_snapshot(repo, snapshot_key, include_commits)
            .await
    }
}

/// Shared [`GitMetaReader`] + [`RepoMetaStore`] adapter delegating every port
/// method through one [`RepoOpTransport`].
#[derive(Debug, Clone, Default)]
pub struct RepoStoreClient<T>(pub T);

impl<T> RepoStoreClient<T> {
    pub const fn new(transport: T) -> Self {
        Self(transport)
    }

    pub const fn transport(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> From<T> for RepoStoreClient<T> {
    fn from(transport: T) -> Self {
        Self(transport)
    }
}

impl<T> Deref for RepoStoreClient<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Full outcome of dispatching a single `RepoDO` JSON RPC method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRpcOutcome {
    pub envelope_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_alarm_at_secs: Option<UnixSeconds>,
    #[serde(default)]
    pub clear_alarm: bool,
    #[serde(default)]
    pub mutated_git: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_import: Option<FailedImportInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unexpected_error: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Request DTO for host-intercepted `stageGitSnapshot` RPC calls.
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

macro_rules! define_repo_ops {
    (
        git_meta {
            $(
                $g_kind:ident $g_fn:ident ( $g_repo:ident : &RepoDid $(, $g_arg:ident : $g_arg_ty:ty)* $(,)? ) -> $g_resp:ty
                => $g_req:ident ($g_method:literal, $g_policy:expr) $g_def:tt
                build $g_build:expr;
                exec |$g_r:pat_param, $g_s:ident, $g_ctx:pat_param| $g_body:block
            )+
        }
        repo_meta {
            $(
                $r_kind:ident $r_fn:ident ( $($r_arg:ident : $r_arg_ty:ty),* $(,)? ) -> $r_ret:ty
                => $r_req:ident ($r_method:literal, $r_resp:ty, $r_policy:expr) $r_def:tt
                call |$r_this:ident| { $($r_call:tt)* }
                exec |$r_r:pat_param, $r_s:ident, $r_ctx:pat_param| $r_body:block
            )+
        }
    ) => {
        $( define_repo_ops!(@def_req $g_req $g_def); )+
        $( define_repo_ops!(@def_req $r_req $r_def); )+

        $( define_repo_ops!(@impl_op $g_kind $g_req ($g_method, $g_resp, $g_policy) |$g_r, $g_s, $g_ctx| $g_body); )+
        $( define_repo_ops!(@impl_op $r_kind $r_req ($r_method, $r_resp, $r_policy) |$r_r, $r_s, $r_ctx| $r_body); )+

        #[portable_async_trait]
        impl<T: RepoOpTransport> GitMetaReader for RepoStoreClient<T> {
            $(
                async fn $g_fn(&self, $g_repo: &RepoDid $(, $g_arg: $g_arg_ty)*) -> Result<$g_resp, PortError> {
                    self.0.exec_repo($g_repo, $g_build).await
                }
            )+
        }

        #[portable_async_trait]
        impl<T: RepoOpTransport> RepoMetaStore for RepoStoreClient<T> {
            $(
                async fn $r_fn(&self, $($r_arg: $r_arg_ty),*) -> Result<$r_ret, PortError> {
                    let $r_this = self;
                    $($r_call)*
                }
            )+

            async fn stage_git_snapshot(
                &self,
                repo: &RepoDid,
                snapshot_key: &str,
                include_commits: bool,
            ) -> Result<(), PortError> {
                self.0.stage_git_snapshot(repo, snapshot_key, include_commits).await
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
            match method {
                $(
                    <$g_req as RpcMethod>::METHOD => dispatch_repo_op::<$g_req, _>(
                        session, method, payload_json, now, now_micros, stage_id,
                    ),
                )+
                $(
                    <$r_req as RpcMethod>::METHOD => dispatch_repo_op::<$r_req, _>(
                        session, method, payload_json, now, now_micros, stage_id,
                    ),
                )+
                _ => Err(PortError::Unsupported(format!("unknown RepoDO RPC method: {method}"))),
            }
        }
    };
    (@def_req $req:ident existing) => {};
    (@def_req $req:ident {}) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $req {}
    };
    (@def_req $req:ident ( $inner:ty )) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $req(pub $inner);
    };
    (@def_req $req:ident { $( $(#[$fmeta:meta])* $f:ident : $fty:ty ),+ $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $req {
            $( $(#[$fmeta])* pub $f: $fty, )+
        }
    };
    (@impl_op ok $ty:ident ($method:literal, $resp:ty, $policy:expr) |$r:pat_param, $s:ident, $ctx:pat_param| $body:block) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = $policy;

            fn execute<S: SqlSession + ?Sized>(self, $s: &S, $ctx: &RepoExecCtx<'_>) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $r = self;
                Ok(RepoOpEffect::ok($body?))
            }
        }
    };
    (@impl_op default $ty:ident ($method:literal, $resp:ty, $policy:expr) |$r:pat_param, $s:ident, $ctx:pat_param| $body:block) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = $policy;

            fn missing_repo_default() -> Option<Self::Response> {
                Some(<$resp>::default())
            }

            fn execute<S: SqlSession + ?Sized>(self, $s: &S, $ctx: &RepoExecCtx<'_>) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $r = self;
                Ok(RepoOpEffect::ok($body?))
            }
        }
    };
    (@impl_op effect $ty:ident ($method:literal, $resp:ty, $policy:expr) |$r:pat_param, $s:ident, $ctx:pat_param| $body:block) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = $policy;

            fn execute<S: SqlSession + ?Sized>(self, $s: &S, $ctx: &RepoExecCtx<'_>) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $r = self;
                $body
            }
        }
    };
    (@impl_op effect_default $ty:ident ($method:literal, $resp:ty, $policy:expr) |$r:pat_param, $s:ident, $ctx:pat_param| $body:block) => {
        impl RpcMethod for $ty {
            const METHOD: &'static str = $method;
            type Response = $resp;
        }

        impl RepoOp for $ty {
            const POLICY: RepoOpPolicy = $policy;

            fn missing_repo_default() -> Option<Self::Response> {
                Some(<$resp>::default())
            }

            fn execute<S: SqlSession + ?Sized>(self, $s: &S, $ctx: &RepoExecCtx<'_>) -> Result<RepoOpEffect<Self::Response>, PortError> {
                let $r = self;
                $body
            }
        }
    };
}

define_repo_ops! {
    git_meta {
        ok list_refs(repo: &RepoDid) -> RefSnapshot
        => ListRefsReq("listRefs", RepoOpPolicy::ERROR_NO_META) {}
        build ListRefsReq {};
        exec |_, s, _| { git::list_refs(s) }

        ok lookup_objects(repo: &RepoDid, oids: &[Oid], max_delta_depth: usize) -> Vec<PackLocation>
        => LookupObjectsReq("lookupObjects", RepoOpPolicy::ERROR_META) {
            oids: Vec<Oid>,
            #[serde(default)]
            max_delta_depth: usize,
        }
        build LookupObjectsReq { oids: oids.to_vec(), max_delta_depth };
        exec |req, s, _| { git::lookup_objects(s, &req.oids, req.max_delta_depth) }

        ok list_packs(repo: &RepoDid) -> Vec<PackMeta>
        => ListPacksReq("listPacks", RepoOpPolicy::ERROR_META) {}
        build ListPacksReq {};
        exec |_, s, _| { git::list_packs(s) }

        ok list_pack_headers(repo: &RepoDid) -> Vec<PackMeta>
        => ListPackHeadersReq("listPackHeaders", RepoOpPolicy::ERROR_META) {}
        build ListPackHeadersReq {};
        exec |_, s, _| { git::list_pack_headers(s) }

        ok prefetch_commit_graph(repo: &RepoDid, starts: &[Oid], stop_at: &[Oid], limit: usize) -> Vec<CommitRow>
        => PrefetchCommitGraphReq("prefetchCommitGraph", RepoOpPolicy::ERROR_META) {
            starts: Vec<Oid>,
            stop_at: Vec<Oid>,
            limit: usize,
        }
        build PrefetchCommitGraphReq { starts: starts.to_vec(), stop_at: stop_at.to_vec(), limit };
        exec |req, s, _| { commit_graph::prefetch_commit_graph(s, &req.starts, &req.stop_at, req.limit) }

        ok query_commits(repo: &RepoDid, query: CommitGraphQuery) -> CommitGraphPage
        => CommitGraphQuery("queryCommits", RepoOpPolicy::ERROR_META) existing
        build query;
        exec |query, s, _| { commit_graph::query_commits(s, &query) }

        ok count_reachable_commits(repo: &RepoDid, tip: Oid) -> u64
        => TipReq("countReachableCommits", RepoOpPolicy::ERROR_META) { tip: Oid }
        build TipReq { tip };
        exec |req, s, _| { commit_graph::count_reachable_commits(s, req.tip) }
    }

    repo_meta {
        // Lifecycle, imports, handover, pull mirror & storage usage
        ok create_repo(repo: HostedRepo) -> ()
        => CreateRepoReq("createRepo", (), RepoOpPolicy::CREATE) (HostedRepo)
        call |this| {
            let did = repo.did.clone();
            this.0.exec_repo(&did, CreateRepoReq(repo)).await
        }
        exec |req, s, _| { lifecycle::create_repo(s, &req.0) }

        default get_repo(repo: &RepoDid) -> Option<HostedRepo>
        => GetRepoReq("getRepo", Option<HostedRepo>, RepoOpPolicy::DEFAULT_NO_META) {}
        call |this| { this.0.exec_repo(repo, GetRepoReq {}).await }
        exec |_, s, _| { schema::load_repo_meta(s) }

        ok update_repo(repo: &RepoDid, patch: RepoPatch) -> HostedRepo
        => RepoPatch("updateRepo", HostedRepo, RepoOpPolicy::ERROR_NO_META) existing
        call |this| { this.0.exec_repo(repo, patch).await }
        exec |patch, s, _| { lifecycle::update_repo(s, patch) }

        effect_default delete_repo(repo: &RepoDid) -> ()
        => DeleteRepoReq("deleteRepo", (), RepoOpPolicy::DELETE) {}
        call |this| { this.0.exec_repo(repo, DeleteRepoReq {}).await }
        exec |_, s, _| {
            lifecycle::delete_repo(s)?;

            Ok(RepoOpEffect {
                value: (),
                schedule_alarm: false,
                clear_alarm: true,
                failed_import: None,
            })
        }

        ok storage_usage(repo: &RepoDid) -> StorageUsage
        => StorageUsageReq("storageUsage", StorageUsage, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, StorageUsageReq {}).await }
        exec |_, s, _| { lifecycle::storage_usage(s) }

        ok get_import_state(repo: &RepoDid) -> Option<ImportState>
        => GetImportStateReq("getImportState", Option<ImportState>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, GetImportStateReq {}).await }
        exec |_, s, _| {
            s.fetch_opt("SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1", &[])
        }

        effect put_import_state(repo: &RepoDid, state: ImportState) -> ()
        => ImportState("putImportState", (), RepoOpPolicy::ERROR_META) existing
        call |this| { this.0.exec_repo(repo, state).await }
        exec |state, s, ctx| {
            s.exec(
                "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?, ?, ?, ?)",
                &[
                    SqlParam::Text(&state.source_url),
                    SqlParam::Text(state.status.as_str()),
                    SqlParam::from(state.message.as_deref()),
                    SqlParam::from(state.updated_at),
                ],
            )?;

            let failed_import = (state.status == ImportStatusKind::Failed)
                .then(|| {
                    Ok::<_, PortError>(FailedImportInfo {
                        repo_did: ctx.repo_did(s)?,
                        source_url: state.source_url,
                        message: state.message,
                    })
                })
                .transpose()?;

            Ok(RepoOpEffect {
                value: (),
                schedule_alarm: false,
                clear_alarm: false,
                failed_import,
            })
        }

        ok get_handover(repo: &RepoDid) -> Option<HandoverRecord>
        => GetHandoverReq("getHandover", Option<HandoverRecord>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, GetHandoverReq {}).await }
        exec |_, s, _| {
            s.fetch_opt("SELECT target_knot, target_url, phase, updated_at FROM handover_state WHERE id = 1", &[])
        }

        ok put_handover(repo: &RepoDid, record: HandoverRecord) -> ()
        => HandoverRecord("putHandover", (), RepoOpPolicy::ERROR_META) existing
        call |this| { this.0.exec_repo(repo, record).await }
        exec |rec, s, _| {
            s.exec(
                "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) \
                 VALUES (1, ?, ?, ?, '', ?)",
                &[
                    SqlParam::Text(rec.target_knot.as_str()),
                    SqlParam::Text(&rec.target_url),
                    SqlParam::Text(rec.phase.as_str()),
                    SqlParam::from(rec.updated_at),
                ],
            )
        }

        ok get_pull_mirror(repo: &RepoDid) -> Option<PullMirrorState>
        => GetPullMirrorReq("getPullMirror", Option<PullMirrorState>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, GetPullMirrorReq {}).await }
        exec |_, s, _| {
            s.fetch_opt(
                "SELECT remote_url, auth_json, interval_secs, emit_push_event, next_sync_at, \
                        last_sync_at, last_status, last_error, consecutive_failures \
                 FROM repo_pull_mirror WHERE id = 1",
                &[],
            )
        }

        ok put_pull_mirror(repo: &RepoDid, state: PullMirrorState) -> ()
        => PullMirrorState("putPullMirror", (), RepoOpPolicy::ERROR_META_ALARM) existing
        call |this| { this.0.exec_repo(repo, state).await }
        exec |state, s, _| { lifecycle::put_pull_mirror(s, &state) }

        ok delete_pull_mirror(repo: &RepoDid) -> bool
        => DeletePullMirrorReq("deletePullMirror", bool, RepoOpPolicy::ERROR_META_ALARM) {}
        call |this| { this.0.exec_repo(repo, DeletePullMirrorReq {}).await }
        exec |_, s, _| {
            Ok(s.fetch_opt::<i64>("DELETE FROM repo_pull_mirror WHERE id = 1 RETURNING 1", &[])?
                .is_some())
        }

        // Git mutations, reflog & compaction
        ok commit_push(repo: &RepoDid, tx: PushCommitTx) -> ()
        => PushCommitTx("commitPush", (), RepoOpPolicy::ERROR_NO_META_ALARM.with_mutates_git()) existing
        call |this| { this.0.exec_repo(repo, tx).await }
        exec |tx_req, s, ctx| { git::commit_push(s, ctx.now, &tx_req, ctx.stage_id) }

        ok schedule_compaction(repo: &RepoDid, delay_secs: u64) -> ()
        => ScheduleCompactionReq("scheduleCompaction", (), RepoOpPolicy::ERROR_META_ALARM) { delay_secs: u64 }
        call |this| { this.0.exec_repo(repo, ScheduleCompactionReq { delay_secs }).await }
        exec |req, s, ctx| { git::schedule_compaction(s, ctx.now, req.delay_secs) }

        ok list_reflog(repo: &RepoDid, query: ListReflogQuery) -> Vec<ReflogEntry>
        => ListReflogQuery("listReflog", Vec<ReflogEntry>, RepoOpPolicy::ERROR_META) existing
        call |this| { this.0.exec_repo(repo, query).await }
        exec |query, s, _| { git::list_reflog(s, &query) }

        ok apply_compaction(repo: &RepoDid, tx: CompactionSwapTx) -> ()
        => CompactionSwapTx("applyCompaction", (), RepoOpPolicy::ERROR_NO_META_ALARM.with_mutates_git()) existing
        call |this| { this.0.exec_repo(repo, tx).await }
        exec |swap_tx, s, ctx| { git::apply_compaction(s, &swap_tx, ctx.stage_id) }

        // Git LFS
        ok record_lfs_object(repo: &RepoDid, oid: Sha256Digest, size: u64) -> ()
        => RecordLfsObjectReq("recordLfsObject", (), RepoOpPolicy::ERROR_META_ALARM) { oid: Sha256Digest, size: u64 }
        call |this| { this.0.exec_repo(repo, RecordLfsObjectReq { oid, size }).await }
        exec |req, s, ctx| {
            let hex = req.oid.to_hex();
            let due_at = add_secs_clamped(ctx.now, LFS_GC_GRACE_SECS as u64);

            s.transaction(|tx| {
                tx.exec(
                    "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
                    &[SqlParam::Text(&hex), SqlParam::Int(sat_i64(req.size)), SqlParam::from(ctx.now)],
                )?;

                maintenance::schedule_lfs_unreferenced_due(tx, due_at)
            })
        }

        effect lookup_lfs_objects(repo: &RepoDid, oids: &[Sha256Digest]) -> HashMap<Sha256Digest, u64>
        => LookupLfsObjectsReq("lookupLfsObjects", HashMap<Sha256Digest, u64>, RepoOpPolicy::ERROR_META) { oids: Vec<Sha256Digest> }
        call |this| { this.0.exec_repo(repo, LookupLfsObjectsReq { oids: oids.to_vec() }).await }
        exec |req, s, ctx| {
            let found: HashMap<Sha256Digest, u64> = if req.oids.is_empty() {
                HashMap::new()
            } else {
                let hex_json = encode_json_array(&req.oids, "lfs oid batch")?;
                s.fetch_all::<(Sha256Digest, u64)>(
                    "SELECT oid, size FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?))",
                    &[SqlParam::Text(&hex_json)],
                )?
                .into_iter()
                .collect()
            };

            let missing = req.oids.iter().any(|oid| !found.contains_key(oid));
            if missing {
                let due_at = add_secs_clamped(ctx.now, UNVERIFIED_LFS_INITIAL_DELAY_SECS as u64);
                maintenance::schedule_lfs_unverified_due(s, due_at)?;
            }

            Ok(RepoOpEffect {
                value: found,
                schedule_alarm: missing,
                clear_alarm: false,
                failed_import: None,
            })
        }

        ok list_lfs_objects(repo: &RepoDid) -> Vec<StoredLfsObject>
        => ListLfsObjectsReq("listLfsObjects", Vec<StoredLfsObject>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, ListLfsObjectsReq {}).await }
        exec |_, s, _| {
            s.fetch_all("SELECT oid, size, created_at FROM lfs_objects ORDER BY created_at ASC, oid ASC", &[])
        }

        ok delete_lfs_objects(repo: &RepoDid, oids: &[Sha256Digest]) -> u64
        => DeleteLfsObjectsReq("deleteLfsObjects", u64, RepoOpPolicy::ERROR_META) { oids: Vec<Sha256Digest> }
        call |this| { this.0.exec_repo(repo, DeleteLfsObjectsReq { oids: oids.to_vec() }).await }
        exec |req, s, _| {
            if req.oids.is_empty() {
                Ok(0)
            } else {
                let hex_json = encode_json_array(&req.oids, "lfs oid batch")?;
                let deleted = s.fetch_all::<i64>(
                    "DELETE FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?)) RETURNING 1",
                    &[SqlParam::Text(&hex_json)],
                )?;
                Ok(deleted.len() as u64)
            }
        }

        // ATProto records, blobs, social, JTI & outbox
        ok commit_records(repo: &RepoDid, tx: RecordCommitTx) -> ()
        => RecordCommitTx("commitRecords", (), RepoOpPolicy::ERROR_NO_META_ALARM) existing
        call |this| { this.0.exec_repo(repo, tx).await }
        exec |tx_req, s, ctx| { atproto::commit_records(s, ctx.now, &tx_req) }

        default record(repo: &RepoDid, collection: &RecordCollection, rkey: &RecordRkey) -> Option<StoredRecord>
        => GetRecordReq("getRecord", Option<StoredRecord>, RepoOpPolicy::DEFAULT_NO_META) {
            collection: RecordCollection,
            rkey: RecordRkey,
        }
        call |this| {
            this.0.exec_repo(repo, GetRecordReq { collection: collection.clone(), rkey: rkey.clone() }).await
        }
        exec |req, s, _| {
            let row = s.fetch_opt::<(RecordCid, Bytes)>(
                "SELECT cid, body FROM at_records WHERE collection = ? AND rkey = ?",
                &[SqlParam::Text(req.collection.as_str()), SqlParam::Text(req.rkey.as_str())],
            )?;

            Ok(row.map(|(cid, body)| StoredRecord { collection: req.collection, rkey: req.rkey, cid, body }))
        }

        default list_records(repo: &RepoDid, query: ListRecordsQuery) -> Vec<StoredRecord>
        => ListRecordsQuery("listRecords", Vec<StoredRecord>, RepoOpPolicy::DEFAULT_NO_META) existing
        call |this| { this.0.exec_repo(repo, query).await }
        exec |query, s, _| { atproto::list_records(s, &query) }

        default all_records(repo: &RepoDid) -> Vec<StoredRecord>
        => AllRecordsReq("allRecords", Vec<StoredRecord>, RepoOpPolicy::DEFAULT_NO_META) {}
        call |this| { this.0.exec_repo(repo, AllRecordsReq {}).await }
        exec |_, s, _| { atproto::load_all_records(s) }

        default list_record_cids(repo: &RepoDid) -> Vec<RecordCidEntry>
        => ListRecordCidsReq("listRecordCids", Vec<RecordCidEntry>, RepoOpPolicy::DEFAULT_NO_META) {}
        call |this| { this.0.exec_repo(repo, ListRecordCidsReq {}).await }
        exec |_, s, _| {
            s.fetch_all("SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC", &[])
        }

        default list_record_versions(repo: &RepoDid, query: ListRecordVersionsQuery) -> RecordVersionsPage
        => ListRecordVersionsQuery("listRecordVersions", RecordVersionsPage, RepoOpPolicy::DEFAULT_NO_META) existing
        call |this| { this.0.exec_repo(repo, query).await }
        exec |query, s, _| { atproto::list_record_versions(s, &query) }

        default historical_record_blocks(repo: &RepoDid, cids: &[RecordCid]) -> Vec<HistoricalRecordBlock>
        => HistoricalRecordBlocksReq("historicalRecordBlocks", Vec<HistoricalRecordBlock>, RepoOpPolicy::DEFAULT_NO_META) { cids: Vec<RecordCid> }
        call |this| { this.0.exec_repo(repo, HistoricalRecordBlocksReq { cids: cids.to_vec() }).await }
        exec |req, s, _| { atproto::historical_record_blocks(s, &req.cids) }

        default collections(repo: &RepoDid) -> Vec<RecordCollection>
        => CollectionsReq("collections", Vec<RecordCollection>, RepoOpPolicy::DEFAULT_NO_META) {}
        call |this| { this.0.exec_repo(repo, CollectionsReq {}).await }
        exec |_, s, _| {
            s.fetch_all("SELECT DISTINCT collection FROM at_records ORDER BY collection ASC", &[])
        }

        default head(repo: &RepoDid) -> Option<SignedAtCommit>
        => HeadReq("head", Option<SignedAtCommit>, RepoOpPolicy::DEFAULT_NO_META) {}
        call |this| { this.0.exec_repo(repo, HeadReq {}).await }
        exec |_, s, _| { atproto::load_head(s) }

        default export_car(repo: &RepoDid, path_filter: Option<&str>) -> Option<Bytes>
        => ExportCarReq("exportCar", OptB64Bytes, RepoOpPolicy::DEFAULT_NO_META) {
            #[serde(default)]
            path_filter: Option<String>,
        }
        call |this| {
            Ok(this.0.exec_repo(repo, ExportCarReq { path_filter: path_filter.map(str::to_owned) }).await?.0)
        }
        exec |req, s, _| { atproto::export_car(s, req.path_filter.as_deref()).map(OptB64Bytes) }

        ok register_blob(repo: &RepoDid, blob: StoredBlobMeta) -> ()
        => StoredBlobMeta("registerBlob", (), RepoOpPolicy::ERROR_META) existing
        call |this| { this.0.exec_repo(repo, blob).await }
        exec |blob, s, _| { atproto::register_blob(s, &blob) }

        default get_blob_meta(repo: &RepoDid, cid: BlobCid) -> Option<StoredBlobMeta>
        => BlobCidReq("getBlobMeta", Option<StoredBlobMeta>, RepoOpPolicy::DEFAULT_NO_META) { cid: BlobCid }
        call |this| { this.0.exec_repo(repo, BlobCidReq { cid }).await }
        exec |req, s, _| {
            let cid_str = req.cid.to_string();
            let row = s.fetch_opt::<(String, u64, Option<Tid>, UnixSeconds)>(
                "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?",
                &[SqlParam::Text(&cid_str)],
            )?;

            Ok(row.map(|(mime_type, size, rev, created_at_secs)| StoredBlobMeta {
                cid: req.cid,
                mime_type,
                size,
                rev,
                created_at_secs,
            }))
        }

        ok list_blobs(repo: &RepoDid, since: Option<Tid>, cursor: Option<&str>, limit: u32) -> BlobListPage
        => ListBlobsReq("listBlobs", BlobListPage, RepoOpPolicy::ERROR_META) {
            #[serde(default)]
            since: Option<Tid>,
            #[serde(default)]
            cursor: Option<String>,
            limit: u32,
        }
        call |this| { this.0.exec_repo(repo, ListBlobsReq { since, cursor: cursor.map(str::to_owned), limit }).await }
        exec |req, s, _| { atproto::list_blobs(s, req.since, req.cursor.as_deref(), req.limit) }

        ok admit_jti(repo: &RepoDid, issuer: &AccountDid, jti: &str, expires_micros: u64) -> bool
        => AdmitJtiReq("admitJti", bool, RepoOpPolicy::ERROR_NO_META) existing
        call |this| {
            this.0.exec_repo(repo, AdmitJtiReq { issuer: issuer.clone(), jti: jti.to_owned(), expires_micros }).await
        }
        exec |req, s, ctx| { atproto::admit_jti(s, &req.issuer, &req.jti, req.expires_micros, ctx.now_micros) }

        ok social_standing(repo: &RepoDid, actor: &AccountDid) -> SocialStanding
        => ActorReq("socialStanding", SocialStanding, RepoOpPolicy::ERROR_NO_META) { actor: AccountDid }
        call |this| { this.0.exec_repo(repo, ActorReq { actor: actor.clone() }).await }
        exec |req, s, _| {
            let meta = schema::require_repo_meta(s)?;
            let role = if meta.owner == req.actor {
                RepoRole::Owner
            } else if s.fetch_one::<bool>(
                "SELECT EXISTS(SELECT 1 FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?)",
                &[SqlParam::Text(req.actor.as_str())],
            )? {
                RepoRole::Collaborator
            } else {
                RepoRole::Stranger
            };

            Ok(SocialStanding { role, blocked: false, contribution_policy: meta.contribution_policy })
        }

        default get_social_entry(repo: &RepoDid, collection: &RecordCollection, rkey: &RecordRkey) -> Option<SocialIndexEntry>
        => GetSocialEntryReq("getSocialEntry", Option<SocialIndexEntry>, RepoOpPolicy::DEFAULT_NO_META) {
            collection: RecordCollection,
            rkey: RecordRkey,
        }
        call |this| {
            this.0.exec_repo(repo, GetSocialEntryReq { collection: collection.clone(), rkey: rkey.clone() }).await
        }
        exec |req, s, _| {
            s.fetch_opt(
                "SELECT collection, rkey, author, parent, erased FROM social_index WHERE collection = ? AND rkey = ?",
                &[SqlParam::Text(req.collection.as_str()), SqlParam::Text(req.rkey.as_str())],
            )
        }

        default list_social_entries(repo: &RepoDid, collection: &RecordCollection) -> Vec<SocialIndexEntry>
        => ListSocialEntriesReq("listSocialEntries", Vec<SocialIndexEntry>, RepoOpPolicy::DEFAULT_NO_META) {
            collection: RecordCollection,
        }
        call |this| { this.0.exec_repo(repo, ListSocialEntriesReq { collection: collection.clone() }).await }
        exec |req, s, _| {
            s.fetch_all(
                "SELECT collection, rkey, author, parent, erased FROM social_index WHERE collection = ? ORDER BY rkey ASC",
                &[SqlParam::Text(req.collection.as_str())],
            )
        }

        default max_numeric_social_rkey(repo: &RepoDid, collection: &RecordCollection) -> u32
        => MaxNumericSocialRkeyReq("maxNumericSocialRkey", u32, RepoOpPolicy::DEFAULT_NO_META) {
            collection: RecordCollection,
        }
        call |this| { this.0.exec_repo(repo, MaxNumericSocialRkeyReq { collection: collection.clone() }).await }
        exec |req, s, _| {
            let raw = s.fetch_one::<i64>(
                "SELECT COALESCE(MAX(CAST(rkey AS INTEGER)), 0) FROM social_index \
                 WHERE collection = ? AND length(rkey) > 0 AND rkey NOT GLOB '*[^0-9]*' \
                   AND CAST(rkey AS INTEGER) BETWEEN 1 AND 4294967295",
                &[SqlParam::Text(req.collection.as_str())],
            )?;

            Ok(u32::try_from(raw).unwrap_or(0))
        }

        ok list_private_ops(repo: &RepoDid, since: Option<Tid>, limit: u32) -> PrivateOpsPage
        => ListPrivateOpsReq("listPrivateOps", PrivateOpsPage, RepoOpPolicy::ERROR_META) {
            #[serde(default)]
            since: Option<Tid>,
            limit: u32,
        }
        call |this| { this.0.exec_repo(repo, ListPrivateOpsReq { since, limit }).await }
        exec |req, s, _| { atproto::list_private_ops(s, req.since, req.limit) }

        ok mark_outbox_delivered(repo: &RepoDid, rev: Tid) -> ()
        => RevReq("markOutboxDelivered", (), RepoOpPolicy::ERROR_META_ALARM) { rev: Tid }
        call |this| { this.0.exec_repo(repo, RevReq { rev }).await }
        exec |req, s, _| {
            s.exec(
                "DELETE FROM outbox WHERE rev = ? AND visibility = 'public'",
                &[SqlParam::Text(req.rev.as_str())],
            )
        }

        // Private space leases
        ok upsert_lease(repo: &RepoDid, lease: SpaceLease) -> SpaceLease
        => SpaceLease("upsertLease", SpaceLease, RepoOpPolicy::ERROR_META) existing
        call |this| { this.0.exec_repo(repo, lease).await }
        exec |lease, s, _| {
            s.exec(
                "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) \
                 VALUES (?, ?, ?, NULL, ?)",
                &[
                    SqlParam::Text(lease.indexer.as_str()),
                    SqlParam::from(lease.expires_at),
                    SqlParam::Int(sat_i64(lease.lease_seconds)),
                    SqlParam::Int(sat_i64(lease.lease_version)),
                ],
            )?;

            Ok(lease)
        }

        ok list_leases(repo: &RepoDid) -> Vec<SpaceLease>
        => ListLeasesReq("listLeases", Vec<SpaceLease>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, ListLeasesReq {}).await }
        exec |_, s, _| {
            s.fetch_all(
                "SELECT indexer_did, expires_at, lease_seconds, lease_version FROM private_leases ORDER BY indexer_did ASC",
                &[],
            )
        }

        ok revoke_expired_leases(repo: &RepoDid, now: UnixSeconds) -> u64
        => RevokeExpiredLeasesReq("revokeExpiredLeases", u64, RepoOpPolicy::ERROR_META) { now: UnixSeconds }
        call |this| { this.0.exec_repo(repo, RevokeExpiredLeasesReq { now }).await }
        exec |req, s, _| {
            let deleted = s.fetch_all::<i64>(
                "DELETE FROM private_leases WHERE expires_at <= ? RETURNING 1",
                &[SqlParam::from(req.now)],
            )?;

            Ok(deleted.len() as u64)
        }

        // Unified M2 maintenance operations
        ok get_maintenance_state(repo: &RepoDid) -> RepoMaintenanceState
        => GetMaintenanceStateReq("getMaintenanceState", RepoMaintenanceState, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, GetMaintenanceStateReq {}).await }
        exec |_, s, _| {
            Ok(s.fetch_opt::<RepoMaintenanceState>(
                "SELECT compaction_retry_count, compaction_next_retry_at, \
                        lfs_unverified_due_at, lfs_unreferenced_due_at, \
                        retired_packs_retry_count, retired_packs_next_retry_at \
                 FROM repo_maintenance_state WHERE id = 1",
                &[],
            )?
            .unwrap_or_default())
        }

        ok put_maintenance_state(repo: &RepoDid, state: RepoMaintenanceState) -> ()
        => RepoMaintenanceState("putMaintenanceState", (), RepoOpPolicy::ERROR_META_ALARM) existing
        call |this| { this.0.exec_repo(repo, state).await }
        exec |state, s, _| {
            s.exec(
                "INSERT OR REPLACE INTO repo_maintenance_state \
                 (id, compaction_retry_count, compaction_next_retry_at, \
                  lfs_unverified_due_at, lfs_unreferenced_due_at, \
                  retired_packs_retry_count, retired_packs_next_retry_at) \
                 VALUES (1, ?, ?, ?, ?, ?, ?)",
                &[
                    SqlParam::Int(i64::from(state.compaction_retry_count)),
                    SqlParam::from(state.compaction_next_retry_at),
                    SqlParam::from(state.lfs_unverified_due_at),
                    SqlParam::from(state.lfs_unreferenced_due_at),
                    SqlParam::Int(i64::from(state.retired_packs_retry_count)),
                    SqlParam::from(state.retired_packs_next_retry_at),
                ],
            )
        }

        ok next_maintenance_due_at(repo: &RepoDid) -> Option<UnixSeconds>
        => NextMaintenanceDueAtReq("nextMaintenanceDueAt", Option<UnixSeconds>, RepoOpPolicy::ERROR_META) {}
        call |this| { this.0.exec_repo(repo, NextMaintenanceDueAtReq {}).await }
        exec |_, s, _| { maintenance::next_maintenance_due_at(s) }

        ok list_pending_outbox(repo: &RepoDid, now: UnixSeconds, limit: u32) -> Vec<OutboxEntry>
        => ListPendingOutboxReq("listPendingOutbox", Vec<OutboxEntry>, RepoOpPolicy::ERROR_META) { now: UnixSeconds, limit: u32 }
        call |this| { this.0.exec_repo(repo, ListPendingOutboxReq { now, limit }).await }
        exec |req, s, ctx| {
            let repo_did = ctx.repo_did(s)?;
            maintenance::list_pending_outbox(s, &repo_did, req.now, req.limit)
        }

        ok record_outbox_failure(repo: &RepoDid, rev: Tid, next_retry_at: UnixSeconds) -> ()
        => RecordOutboxFailureReq("recordOutboxFailure", (), RepoOpPolicy::ERROR_META_ALARM) { rev: Tid, next_retry_at: UnixSeconds }
        call |this| { this.0.exec_repo(repo, RecordOutboxFailureReq { rev, next_retry_at }).await }
        exec |req, s, _| {
            let clamped = req.next_retry_at.get().clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);

            s.exec(
                "UPDATE outbox SET attempts = attempts + 1, next_retry_at = ? \
                 WHERE rev = ? AND delivered = 0 AND visibility = 'public'",
                &[SqlParam::Int(clamped), SqlParam::Text(req.rev.as_str())],
            )
        }

        ok take_due_compaction(repo: &RepoDid, now: UnixSeconds) -> bool
        => TakeDueCompactionReq("takeDueCompaction", bool, RepoOpPolicy::ERROR_META_ALARM) { now: UnixSeconds }
        call |this| { this.0.exec_repo(repo, TakeDueCompactionReq { now }).await }
        exec |req, s, _| {
            Ok(s.fetch_opt::<i64>(
                "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ? RETURNING 1",
                &[SqlParam::from(req.now)],
            )?
            .is_some())
        }

        ok expired_retiring_packs(repo: &RepoDid, now: UnixSeconds, limit: Option<u32>) -> Vec<PackMeta>
        => ExpiredRetiringPacksReq("expiredRetiringPacks", Vec<PackMeta>, RepoOpPolicy::ERROR_META) {
            now: UnixSeconds,
            #[serde(default)]
            limit: Option<u32>,
        }
        call |this| { this.0.exec_repo(repo, ExpiredRetiringPacksReq { now, limit }).await }
        exec |req, s, _| {
            let lim = match req.limit {
                Some(n) => i64::from(n),
                None => -1,
            };

            s.fetch_all(
                "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
                 FROM git_packs \
                 WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ? \
                 ORDER BY retiring_at ASC, pack_id ASC LIMIT ?",
                &[SqlParam::from(req.now), SqlParam::Int(lim)],
            )
        }

        effect delete_retired_packs(repo: &RepoDid, pack_ids: &[String]) -> u64
        => DeleteRetiredPacksReq("deleteRetiredPacks", u64, RepoOpPolicy::ERROR_META) { pack_ids: Vec<String> }
        call |this| { this.0.exec_repo(repo, DeleteRetiredPacksReq { pack_ids: pack_ids.to_vec() }).await }
        exec |req, s, _| {
            if req.pack_ids.is_empty() {
                return Ok(RepoOpEffect::ok(0));
            }

            Ok(RepoOpEffect::with_alarm(maintenance::delete_retired_packs(s, &req.pack_ids)?))
        }

        effect defer_retiring_packs(repo: &RepoDid, pack_ids: &[String], new_retiring_at: UnixSeconds) -> ()
        => DeferRetiringPacksReq("deferRetiringPacks", (), RepoOpPolicy::ERROR_META) { pack_ids: Vec<String>, new_retiring_at: UnixSeconds }
        call |this| { this.0.exec_repo(repo, DeferRetiringPacksReq { pack_ids: pack_ids.to_vec(), new_retiring_at }).await }
        exec |req, s, _| {
            if req.pack_ids.is_empty() {
                return Ok(RepoOpEffect::ok(()));
            }

            maintenance::defer_retiring_packs(s, &req.pack_ids, req.new_retiring_at)?;

            Ok(RepoOpEffect::with_alarm(()))
        }
    }
}

/// Preflight classification for host-streamed object-storage RPC operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedRpcPlan {
    Direct,
    Snapshot {
        snapshot_key: String,
        include_commits: bool,
    },
    Staged {
        index_key: String,
    },
}

/// Inspects a `RepoDO` RPC for host-streamed R2 operations (`stageGitSnapshot`,
/// staged `commitPush`, staged `applyCompaction`) with fast preflight checks.
pub fn prepare_staged_repo_rpc<S: SqlSession + ?Sized>(
    session: &S,
    method: &str,
    payload_json: &str,
) -> Result<StagedRpcPlan, PortError> {
    match method {
        StageGitSnapshotReq::METHOD => {
            let req: StageGitSnapshotReq = parse_payload(method, payload_json)?;
            if req.snapshot_key.is_empty() {
                return Err(PortError::InvalidInput(
                    "snapshot_key must be a non-empty string".to_owned(),
                ));
            }

            Ok(StagedRpcPlan::Snapshot {
                snapshot_key: req.snapshot_key,
                include_commits: req.include_commits,
            })
        }

        PushCommitTx::METHOD => {
            if !payload_json.contains("\"staged\"") {
                return Ok(StagedRpcPlan::Direct);
            }

            let tx_req: PushCommitTx = parse_payload(method, payload_json)?;
            let Some(PackIndex::Staged { index_key }) = tx_req.pack.as_ref().map(|p| &p.index)
            else {
                return Ok(StagedRpcPlan::Direct);
            };

            session.transaction(|tx| {
                schema::require_repo_meta(tx)?;
                git::verify_ref_updates_cas(tx, &tx_req.ref_updates)
            })?;

            Ok(StagedRpcPlan::Staged {
                index_key: index_key.clone(),
            })
        }

        CompactionSwapTx::METHOD => {
            if !payload_json.contains("\"staged\"") {
                return Ok(StagedRpcPlan::Direct);
            }

            let swap: CompactionSwapTx = parse_payload(method, payload_json)?;
            let CompactionIndex::Staged { index_key } = swap.objects else {
                return Ok(StagedRpcPlan::Direct);
            };

            schema::require_repo_meta(session)?;

            Ok(StagedRpcPlan::Staged { index_key })
        }

        _ => Ok(StagedRpcPlan::Direct),
    }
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

    let next_alarm_at_secs = if effect.schedule_alarm {
        maintenance::next_maintenance_due_at(session)?
    } else {
        None
    };

    Ok(RepoRpcOutcome {
        envelope_json: encode_ok(&effect.value),
        next_alarm_at_secs,
        clear_alarm: effect.clear_alarm,
        mutated_git: O::POLICY.mutates_git,
        failed_import: effect.failed_import,
        unexpected_error: None,
    })
}

/// Dispatches a `RepoDO` JSON RPC method against `session`.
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
        Err(err) => {
            if let Some(sid) = stage_id {
                let _ = session.transaction(|tx| schema::clear_staged_index(tx, sid));
            }

            RepoRpcOutcome {
                envelope_json: encode_err(&err),
                next_alarm_at_secs: None,
                clear_alarm: false,
                mutated_git: false,
                failed_import: None,
                unexpected_error: unexpected_rpc_error(&err),
            }
        }
    }
}
