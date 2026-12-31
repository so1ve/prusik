use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use bytes::Bytes;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, Oid, ParseError, RecordCid, RecordCollection, RecordRkey, RefName, RepoDid,
    RepoName, RepoRkey, RepoRole, ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds,
    Visibility,
};
use serde::{Deserialize, Serialize};
use serde_with::base64::Base64;
use serde_with::{DisplayFromStr, serde_as};

use crate::compute::RemoteSyncAuth;
use crate::git_meta::{CommitHead, CompactionSwapTx, GitMetaReader, PushPack, RefUpdate};
use crate::{MaybeSend, PortError, portable_async_trait};

/// Core metadata for a repository hosted on this knot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostedRepo {
    pub did: RepoDid,
    pub owner: AccountDid,
    pub rkey: RepoRkey,
    pub name: RepoName,
    pub object_format: ObjectFormat,
    pub visibility: Visibility,
    pub contribution_policy: ContributionPolicy,
    pub default_branch: BranchName,
    pub description: Option<String>,
    pub created_at_secs: UnixSeconds,
}

impl HostedRepo {
    /// Applies every present field in `patch` to this repository record.
    pub fn apply_patch(&mut self, patch: RepoPatch) {
        if let Some(name) = patch.name {
            self.name = name;
        }
        if let Some(rkey) = patch.rkey {
            self.rkey = rkey;
        }
        if let Some(branch) = patch.default_branch {
            self.default_branch = branch;
        }
        if let Some(vis) = patch.visibility {
            self.visibility = vis;
        }
        if let Some(policy) = patch.contribution_policy {
            self.contribution_policy = policy;
        }
        if let Some(desc) = patch.description {
            self.description = desc;
        }
    }
}

/// Partial update applied to a repository's mutable metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<RepoName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rkey: Option<RepoRkey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<BranchName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<Visibility>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribution_policy: Option<ContributionPolicy>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::rust::double_option"
    )]
    pub description: Option<Option<String>>,
}

/// Full signed ATProto commit block persisted alongside its [`CommitHead`].
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAtCommit {
    pub head: CommitHead,
    #[serde(rename = "commit_bytes_b64")]
    #[serde_as(as = "Base64")]
    pub commit_bytes: Bytes,
}

/// Transactional outbox entry for reliable delivery to the Firehose hub or
/// private notify queue.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub repo_did: RepoDid,
    pub rev: Tid,
    pub visibility: Visibility,
    #[serde(rename = "frame_b64")]
    #[serde_as(as = "Base64")]
    pub frame: Bytes,
    pub delivered: bool,
    pub attempts: u32,
    pub next_retry_at_secs: UnixSeconds,
}

/// Optimistic concurrency precondition for a record mutation (`swapRecord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwapCondition {
    /// Apply unconditionally regardless of prior record state.
    Any,
    /// Succeed only if no record currently exists at `(collection, rkey)`.
    MustNotExist,
    /// Succeed only if the current record has this exact CID.
    Matches { cid: RecordCid },
}

/// Payload for an ATProto record create/put or delete operation.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordWriteKind {
    Put {
        cid: RecordCid,
        #[serde(rename = "body_b64")]
        #[serde_as(as = "Base64")]
        body: Bytes,
    },
    Delete,
}

/// Social index metadata recorded atomically with a social record write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialRecordMeta {
    pub author: AccountDid,
    pub parent: Option<String>,
    pub erased: bool,
}

/// Version history metadata recorded atomically with a social record write for
/// `org.tangled.repo.listRecordVersions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordVersionWrite {
    pub change_id: String,
    pub editor: AccountDid,
    pub created_at: String,
}

/// Single ATProto record mutation with optional CID CAS, social index
/// projection, and version-chain entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordWrite {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub swap: SwapCondition,
    #[serde(rename = "write")]
    pub kind: RecordWriteKind,
    pub social: Option<SocialRecordMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<RecordVersionWrite>,
}

/// Origin of a server-side Git reflog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReflogSource {
    GitPush,
    DeleteBranch,
    ReflogRestore,
    Import,
    MirrorSync,
    System,
}

impl ReflogSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GitPush => "git-push",
            Self::DeleteBranch => "delete-branch",
            Self::ReflogRestore => "reflog-restore",
            Self::Import => "import",
            Self::MirrorSync => "mirror-sync",
            Self::System => "system",
        }
    }
}

impl fmt::Display for ReflogSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReflogSource {
    type Err = ParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "git-push" => Ok(Self::GitPush),
            "delete-branch" => Ok(Self::DeleteBranch),
            "reflog-restore" => Ok(Self::ReflogRestore),
            "import" => Ok(Self::Import),
            "mirror-sync" => Ok(Self::MirrorSync),
            "system" => Ok(Self::System),
            _ => Err(ParseError::invalid("reflog source", raw)),
        }
    }
}

/// Audit context recorded atomically into `git_reflog` when a push transaction
/// mutates repository refs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflogContext {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<AccountDid>,
    pub source: ReflogSource,
}

/// Single server-side ref mutation audit record stored in `git_reflog`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflogEntry {
    pub id: i64,
    pub ref_name: RefName,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_oid: Option<Oid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_oid: Option<Oid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<AccountDid>,
    pub source: ReflogSource,
    pub created_at_secs: UnixSeconds,
}

/// Paginated query for [`RepoMetaStore::list_reflog`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListReflogQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_name: Option<RefName>,
    pub limit: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_id: Option<i64>,
}

/// Outcome of the most recent pull mirror sync attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PullMirrorSyncStatus {
    Ok,
    Failed,
}

impl PullMirrorSyncStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for PullMirrorSyncStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PullMirrorSyncStatus {
    type Err = ParseError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            "ok" => Ok(Self::Ok),
            "failed" => Ok(Self::Failed),
            _ => Err(ParseError::invalid("pull mirror sync status", raw)),
        }
    }
}

/// Persisted per-repository scheduled Git pull mirror configuration and status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullMirrorState {
    pub remote_url: String,
    #[serde(default)]
    pub auth: RemoteSyncAuth,
    pub interval_secs: u64,
    #[serde(default)]
    pub emit_push_event: bool,
    pub next_sync_at: UnixSeconds,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<UnixSeconds>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<PullMirrorSyncStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub consecutive_failures: u32,
}

/// Atomic Git push transaction: ref CAS + pack/object/commit-graph index +
/// ATProto commit + outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCommitTx {
    pub ref_updates: Vec<RefUpdate>,
    pub new_default_branch: Option<BranchName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pack: Option<PushPack>,
    pub record_writes: Vec<RecordWrite>,
    pub at_commit: Option<SignedAtCommit>,
    pub outbox: Option<OutboxEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflog: Option<ReflogContext>,
}

/// Atomic ATProto record write transaction with `swapRecord` CAS, signed
/// commit, and outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommitTx {
    pub writes: Vec<RecordWrite>,
    pub at_commit: SignedAtCommit,
    pub outbox: Option<OutboxEntry>,
}

/// Stored canonical DAG-CBOR ATProto record.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub cid: RecordCid,
    #[serde(rename = "body_b64")]
    #[serde_as(as = "Base64")]
    pub body: Bytes,
}

/// Lightweight ATProto record index entry containing only `(collection, rkey,
/// cid)` without the full CBOR record body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCidEntry {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub cid: RecordCid,
}

/// Paginated record listing query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRecordsQuery {
    pub collection: RecordCollection,
    pub limit: u32,
    pub cursor: Option<String>,
    pub reverse: bool,
}

/// A single entry in a record's version chain
/// (`org.tangled.repo.listRecordVersions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordVersionEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cid: Option<RecordCid>,
    pub change_id: String,
    pub editor: AccountDid,
    pub created_at: String,
}

/// Paginated version-chain query for [`RepoMetaStore::list_record_versions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRecordVersionsQuery {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub limit: u32,
    pub offset: usize,
    pub newest_first: bool,
}

/// Paginated slice returned by [`RepoMetaStore::list_record_versions`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordVersionsPage {
    pub total: usize,
    pub versions: Vec<RecordVersionEntry>,
}

/// Historical CBOR record block retained in `record_versions` for
/// `com.atproto.sync.getBlocks`.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRecordBlock {
    pub cid: RecordCid,
    #[serde(rename = "body_b64")]
    #[serde_as(as = "Base64")]
    pub body: Bytes,
}

/// Stored metadata for an ATProto blob uploaded to a repository.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlobMeta {
    #[serde_as(as = "DisplayFromStr")]
    pub cid: BlobCid,
    pub mime_type: String,
    pub size: u64,
    /// Optional ATProto repository commit revision in which this blob was
    /// introduced.
    pub rev: Option<Tid>,
    pub created_at_secs: UnixSeconds,
}

/// Paginated list of blob CIDs stored in a repository.
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobListPage {
    #[serde_as(as = "Vec<DisplayFromStr>")]
    pub cids: Vec<BlobCid>,
    pub next_cursor: Option<String>,
}

/// Social index row tracking ownership and soft-erasure of a contributed
/// record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialIndexEntry {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub author: AccountDid,
    pub parent: Option<String>,
    pub erased: bool,
}

/// Resolved authorization standing for an actor on a repository.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialStanding {
    pub role: RepoRole,
    pub blocked: bool,
    pub contribution_policy: ContributionPolicy,
}

/// Single private repository operation persisted for authorized indexer
/// polling.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOp {
    pub rev: Tid,
    #[serde(rename = "frame_b64")]
    #[serde_as(as = "Base64")]
    pub frame: Bytes,
    pub created_at_secs: UnixSeconds,
}

/// Paginated private repository operation stream response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOpsPage {
    pub ops: Vec<PrivateOp>,
    pub next_cursor: Option<Tid>,
}

/// Active read lease granting an authorized indexer service access to a private
/// repository space.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceLease {
    pub indexer: ServiceDid,
    pub expires_at: UnixSeconds,
    pub lease_seconds: u64,
    pub lease_version: u64,
}

/// Persisted status of an asynchronous repository import or fork operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportState {
    pub source_url: String,
    pub status: ImportStatusKind,
    pub message: Option<String>,
    pub updated_at: UnixSeconds,
}

/// Persisted metadata for a Git LFS object tracked in a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLfsObject {
    pub oid: Sha256Digest,
    pub size: u64,
    pub created_at: UnixSeconds,
}

/// Persisted state machine record for a Tangled foster-knot repository
/// handover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverRecord {
    pub target_knot: KnotId,
    pub target_url: String,
    pub phase: HandoverPhase,
    pub updated_at: UnixSeconds,
}

/// Persisted per-repository background maintenance scheduling and retry state
/// shared across native and Workers runtimes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RepoMaintenanceState {
    pub compaction_retry_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compaction_next_retry_at: Option<UnixSeconds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lfs_unverified_due_at: Option<UnixSeconds>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lfs_unreferenced_due_at: Option<UnixSeconds>,
    pub retired_packs_retry_count: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_packs_next_retry_at: Option<UnixSeconds>,
}

/// Per-repository strongly consistent metadata and index store
/// (Per-Repo Durable Object SQLite on Cloudflare; SQLite/Postgres on native).
#[portable_async_trait]
pub trait RepoMetaStore: GitMetaReader + MaybeSend + 'static {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError>;

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError>;

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError>;

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError>;

    async fn commit_push(&self, repo: &RepoDid, tx: PushCommitTx) -> Result<(), PortError>;

    async fn commit_records(&self, repo: &RepoDid, tx: RecordCommitTx) -> Result<(), PortError>;

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError>;

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError>;

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError>;

    /// Lists `(collection, rkey, cid)` for every record in `repo` without
    /// loading full CBOR record bodies.
    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError>;

    /// Lists persisted version-chain entries for `(collection, rkey)` in
    /// `repo`.
    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError>;

    /// Loads historical record CBOR blocks by CID (for
    /// `com.atproto.sync.getBlocks` queries targeting superseded or erased
    /// versions).
    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError>;

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError>;

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError>;

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError>;

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError>;

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError>;

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError>;

    /// Records a single-use JWT `jti` for replay protection. Returns `Ok(true)`
    /// if newly admitted, or `Ok(false)` if this `(issuer, jti)` was already
    /// seen and has not expired.
    async fn admit_jti(
        &self,
        repo: &RepoDid,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError>;

    async fn social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> Result<SocialStanding, PortError>;

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError>;

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError>;

    /// Returns the maximum positive integer rkey recorded in `social_index` for
    /// `collection` (including soft-erased rows so sequential IDs such as
    /// ticket numbers are never reused), or `0` if none exist.
    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError>;

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError>;

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError>;

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: Tid) -> Result<(), PortError>;

    /// Loads the persisted per-repository maintenance scheduling and retry
    /// state (returning [`RepoMaintenanceState::default`] if not yet written).
    async fn get_maintenance_state(
        &self,
        repo: &RepoDid,
    ) -> Result<RepoMaintenanceState, PortError>;

    /// Persists the updated per-repository maintenance scheduling and retry
    /// state.
    async fn put_maintenance_state(
        &self,
        repo: &RepoDid,
        state: RepoMaintenanceState,
    ) -> Result<(), PortError>;

    /// Computes the earliest pending Unix timestamp across outbox retries,
    /// scheduled compaction, retiring pack GC, and maintenance timers, or
    /// `None` if no background work is pending.
    async fn next_maintenance_due_at(
        &self,
        repo: &RepoDid,
    ) -> Result<Option<UnixSeconds>, PortError>;

    /// Lists up to `limit` undelivered public outbox frames due at or before
    /// `now` in ascending revision order.
    async fn list_pending_outbox(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, PortError>;

    /// Records a failed public outbox delivery attempt for `rev`, incrementing
    /// its attempt counter and scheduling the next retry at `next_retry_at`.
    async fn record_outbox_failure(
        &self,
        repo: &RepoDid,
        rev: Tid,
        next_retry_at: UnixSeconds,
    ) -> Result<(), PortError>;

    /// Atomically consumes a due compaction schedule (`scheduled_at <= now`),
    /// returning `true` if compaction should run.
    async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<bool, PortError>;

    /// Lists packfiles in [`crate::PackState::Retiring`] whose
    /// `retiring_at_secs <= now`, optionally capped to `limit` rows.
    async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: Option<u32>,
    ) -> Result<Vec<crate::PackMeta>, PortError>;

    /// Permanently deletes retired pack rows (and lingering object rows
    /// pointing at them) and returns the number of retired packs removed.
    async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
    ) -> Result<u64, PortError>;

    /// Pushes `retiring_at_secs` forward to `new_retiring_at` for the
    /// specified retiring packs after a transient object-store deletion
    /// failure.
    async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
        new_retiring_at: UnixSeconds,
    ) -> Result<(), PortError>;

    /// Creates or renews a private-space read lease for an indexer, returning
    /// the persisted lease (including its authoritative `lease_version`).
    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError>;

    /// Lists all leases recorded for `repo`.
    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError>;

    /// Removes leases on `repo` whose `expires_at <= now` and returns the
    /// number of revoked leases.
    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError>;

    /// Returns the persisted import/fork job state for `repo`, if any.
    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError>;

    /// Persists or updates the import/fork job state for `repo`.
    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError>;

    /// Returns the persisted foster-knot handover record for `repo`, if any.
    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError>;

    /// Persists or updates the foster-knot handover record for `repo`.
    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError>;

    /// Atomically installs a compacted L1 packfile, updates object locations,
    /// and transitions retired L0 packs to [`PackState::Retiring`].
    async fn apply_compaction(&self, repo: &RepoDid, tx: CompactionSwapTx)
    -> Result<(), PortError>;

    /// Computes exact repository byte usage across active Git packfiles, Git
    /// LFS objects, and ATProto blobs.
    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError>;

    /// Records or updates a Git LFS object's byte size for exact per-repo and
    /// per-owner quota accounting.
    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: Sha256Digest,
        size: u64,
    ) -> Result<(), PortError>;

    /// Looks up recorded Git LFS object byte sizes by SHA-256 OID, returning
    /// only the OIDs present in `repo`.
    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError>;

    /// Lists all Git LFS objects recorded for `repo`.
    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError>;

    /// Deletes the specified Git LFS object metadata records from `repo` and
    /// returns the number of rows removed.
    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError>;

    /// Lists server-side Git reflog audit entries for `repo`, newest first.
    async fn list_reflog(
        &self,
        repo: &RepoDid,
        query: ListReflogQuery,
    ) -> Result<Vec<ReflogEntry>, PortError>;

    /// Returns the persisted pull mirror configuration and status for `repo`,
    /// if configured.
    async fn get_pull_mirror(&self, repo: &RepoDid) -> Result<Option<PullMirrorState>, PortError>;

    /// Persists or updates the pull mirror configuration and status for `repo`.
    async fn put_pull_mirror(
        &self,
        repo: &RepoDid,
        state: PullMirrorState,
    ) -> Result<(), PortError>;

    /// Removes any pull mirror configuration for `repo`, returning `true` if a
    /// mirror was configured and removed.
    async fn delete_pull_mirror(&self, repo: &RepoDid) -> Result<bool, PortError>;

    /// Stages a consistent point-in-time [`crate::RepoGitSnapshot`] of `repo`
    /// directly to shared object storage at `snapshot_key`.
    ///
    /// When `include_commits` is `false`, the `commits` array is omitted
    /// (empty) in the staged snapshot.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FirehoseFrame, PackMeta, PackState};

    #[test]
    fn repo_patch_opt_nullable_and_apply_patch() {
        let mut hosted = HostedRepo {
            did: RepoDid::new("did:plc:squid").unwrap(),
            owner: AccountDid::new("did:plc:alice").unwrap(),
            rkey: RepoRkey::new("prusik").unwrap(),
            name: RepoName::new("prusik").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Private,
            contribution_policy: ContributionPolicy::Collaborators,
            default_branch: BranchName::new("main").unwrap(),
            description: Some("initial".into()),
            created_at_secs: UnixSeconds::new(1_700_000_000),
        };

        // Omitted description leaves existing value intact.
        let noop: RepoPatch = serde_json::from_str("{}").unwrap();
        assert_eq!(noop.description, None);
        hosted.apply_patch(noop);
        assert_eq!(hosted.description.as_deref(), Some("initial"));

        // Explicit `null` clears description (`Some(None)`).
        let clear = RepoPatch {
            visibility: Some(Visibility::Public),
            description: Some(None),
            ..RepoPatch::default()
        };
        let clear_json = serde_json::to_value(&clear).unwrap();
        assert_eq!(
            clear_json,
            serde_json::json!({ "visibility": "public", "description": null })
        );
        let decoded_clear: RepoPatch = serde_json::from_value(clear_json).unwrap();
        assert_eq!(decoded_clear, clear);
        hosted.apply_patch(decoded_clear);
        assert_eq!(hosted.visibility, Visibility::Public);
        assert_eq!(hosted.description, None);

        // Explicit string sets description (`Some(Some(...))`) alongside
        // name/rkey/default_branch/contribution_policy updates.
        let update: RepoPatch = serde_json::from_value(serde_json::json!({
            "name": "renamed",
            "rkey": "renamed-key",
            "default_branch": "trunk",
            "contribution_policy": "anyone",
            "description": "updated"
        }))
        .unwrap();
        assert_eq!(update.description, Some(Some("updated".to_owned())));
        hosted.apply_patch(update);
        assert_eq!(hosted.name.as_str(), "renamed");
        assert_eq!(hosted.rkey.as_str(), "renamed-key");
        assert_eq!(hosted.default_branch.as_str(), "trunk");
        assert_eq!(hosted.contribution_policy, ContributionPolicy::Anyone);
        assert_eq!(hosted.description.as_deref(), Some("updated"));
    }

    #[test]
    fn stored_lfs_object_json_roundtrip() {
        let oid = Sha256Digest::hash(b"hello lfs");
        let obj = StoredLfsObject {
            oid,
            size: 9,
            created_at: UnixSeconds::new(1_700_000_000),
        };
        let value = serde_json::to_value(&obj).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "oid": oid.to_hex(),
                "size": 9,
                "created_at": 1_700_000_000
            })
        );
        let decoded: StoredLfsObject = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, obj);
        assert!(
            serde_json::from_value::<StoredLfsObject>(serde_json::json!({
                "oid": "not-hex",
                "size": 9,
                "created_at": 1_700_000_000
            }))
            .is_err()
        );
    }

    #[test]
    fn serde_with_dto_json_wire_shapes_round_trip() {
        let repo = RepoDid::new("did:plc:squid").unwrap();
        let rev = Tid::from_parts(1_700_000_000_000_000, 1).unwrap();
        let blob1 = BlobCid::from_bytes(b"blob-1");
        let blob2 = BlobCid::from_bytes(b"blob-2");

        let frame = FirehoseFrame {
            seq: 42,
            repo_did: repo,
            rev,
            bytes: Bytes::from_static(b"hello"),
        };
        let frame_json = serde_json::to_value(&frame).unwrap();
        assert_eq!(frame_json["bytes_b64"], "aGVsbG8=");
        assert_eq!(
            serde_json::from_value::<FirehoseFrame>(frame_json).unwrap(),
            frame
        );

        let pack_with_inline = PackMeta {
            pack_id: "p1".to_owned(),
            level: 0,
            byte_size: 5,
            object_count: 1,
            inline_bytes: Some(Bytes::from_static(b"world")),
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(1_700_000_000),
            clean: false,
        };
        let pack_json = serde_json::to_value(&pack_with_inline).unwrap();
        assert_eq!(pack_json["inline_bytes"], "d29ybGQ=");
        assert_eq!(pack_json["clean"], false);
        assert_eq!(
            serde_json::from_value::<PackMeta>(pack_json).unwrap(),
            pack_with_inline
        );

        let pack_without_inline = PackMeta {
            inline_bytes: None,
            clean: true,
            ..pack_with_inline
        };
        let pack_absent_json = serde_json::to_value(&pack_without_inline).unwrap();
        assert!(pack_absent_json.get("inline_bytes").is_none());
        assert_eq!(pack_absent_json["clean"], true);
        assert_eq!(
            serde_json::from_value::<PackMeta>(pack_absent_json).unwrap(),
            pack_without_inline
        );

        // Omitting `clean` in wire JSON defaults to `false`.
        let minimal_pack: PackMeta = serde_json::from_value(serde_json::json!({
            "pack_id": "p-minimal",
            "level": 0,
            "byte_size": 10,
            "object_count": 1,
            "state": "Active",
            "created_at_secs": 1_700_000_000
        }))
        .unwrap();
        assert!(!minimal_pack.clean);

        let blob_meta = StoredBlobMeta {
            cid: blob1,
            mime_type: "image/png".to_owned(),
            size: 6,
            rev: Some(rev),
            created_at_secs: UnixSeconds::new(1_700_000_000),
        };
        let blob_json = serde_json::to_value(&blob_meta).unwrap();
        assert_eq!(blob_json["cid"], blob1.to_string());
        assert_eq!(
            serde_json::from_value::<StoredBlobMeta>(blob_json).unwrap(),
            blob_meta
        );

        let blob_page = BlobListPage {
            cids: vec![blob1, blob2],
            next_cursor: None,
        };
        let page_json = serde_json::to_value(&blob_page).unwrap();
        assert_eq!(
            page_json["cids"],
            serde_json::json!([blob1.to_string(), blob2.to_string()])
        );
        assert_eq!(
            serde_json::from_value::<BlobListPage>(page_json).unwrap(),
            blob_page
        );
    }

    #[test]
    fn swap_condition_and_maintenance_state_wire_json_round_trip() {
        let cid = prusik_types::RecordBody::from_cbor(&"v1").unwrap().cid();
        for (cond, expected) in [
            (SwapCondition::Any, serde_json::json!({ "kind": "any" })),
            (
                SwapCondition::MustNotExist,
                serde_json::json!({ "kind": "must_not_exist" }),
            ),
            (
                SwapCondition::Matches { cid },
                serde_json::json!({ "kind": "matches", "cid": cid.to_string() }),
            ),
        ] {
            let encoded = serde_json::to_value(cond).unwrap();
            assert_eq!(encoded, expected);
            assert_eq!(
                serde_json::from_value::<SwapCondition>(encoded).unwrap(),
                cond
            );
        }

        let state = RepoMaintenanceState {
            compaction_retry_count: 2,
            compaction_next_retry_at: Some(UnixSeconds::new(1_700_000_060)),
            lfs_unverified_due_at: Some(UnixSeconds::new(1_700_004_500)),
            lfs_unreferenced_due_at: None,
            retired_packs_retry_count: 1,
            retired_packs_next_retry_at: Some(UnixSeconds::new(1_700_000_120)),
        };
        let encoded = serde_json::to_value(&state).unwrap();
        assert!(encoded.get("lfs_unreferenced_due_at").is_none());
        assert_eq!(
            serde_json::from_value::<RepoMaintenanceState>(encoded).unwrap(),
            state
        );
        assert_eq!(
            serde_json::from_str::<RepoMaintenanceState>("{}").unwrap(),
            RepoMaintenanceState::default()
        );
    }
}
