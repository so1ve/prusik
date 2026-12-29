use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition,
    RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, StorageUsage, Tid, UnixSeconds, Visibility,
};
use serde::{Deserialize, Serialize};

use crate::{BoxFuture, MaybeSend, PortError, RepoGitSnapshot};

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
    pub created_at_secs: i64,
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
        with = "crate::serde_helpers::opt_nullable"
    )]
    pub description: Option<Option<String>>,
}

/// Lifecycle state of a stored packfile for tombstone grace-period cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackState {
    Active,
    Retiring { retiring_at_secs: i64 },
}

/// Metadata for a Git packfile tracked in the repository's SQLite index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMeta {
    pub pack_id: String,
    pub level: u8,
    pub byte_size: u64,
    pub object_count: u64,
    /// Optional raw bytes for small inline hot packs (<64 KiB).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_helpers::opt_base64_bytes"
    )]
    pub inline_bytes: Option<Bytes>,
    pub state: PackState,
    pub created_at_secs: i64,
}

/// Byte location of a single Git object within a stored packfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackLocation {
    pub oid: Oid,
    pub kind: ObjectKind,
    pub pack_id: String,
    pub pack_offset: u64,
    pub compressed_len: u64,
    pub uncompressed_len: u64,
    pub delta_base: Option<Oid>,
}

/// Indexed commit-graph metadata row enabling zero-object-store log/ancestry
/// queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRow {
    pub oid: Oid,
    pub tree_oid: Oid,
    pub parents: Vec<Oid>,
    pub author_time: i64,
    pub committer_time: i64,
    pub author_line: String,
    pub summary: String,
}

/// Query parameters for paginated commit-graph traversal.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphQuery {
    #[serde(default)]
    pub tip: Option<Oid>,
    #[serde(default)]
    pub cursor: Option<Oid>,
    pub limit: u32,
}

/// Paginated commit-graph query result.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitGraphPage {
    pub commits: Vec<CommitRow>,
    #[serde(default)]
    pub next_cursor: Option<Oid>,
}

/// Consistent point-in-time snapshot of all Git refs and the default branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefSnapshot {
    pub default_branch: BranchName,
    pub refs: BTreeMap<RefName, Oid>,
}

/// A single ref compare-and-swap command inside a push transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefUpdate {
    pub name: RefName,
    pub transition: RefTransition,
}

/// Summary pointer to the repository's latest signed ATProto commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitHead {
    pub cid: RecordCid,
    pub rev: Tid,
    pub data_cid: RecordCid,
}

/// Full signed ATProto commit block persisted alongside its [`CommitHead`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAtCommit {
    pub head: CommitHead,
    #[serde(
        rename = "commit_bytes_b64",
        with = "crate::serde_helpers::base64_bytes"
    )]
    pub commit_bytes: Bytes,
}

/// Transactional outbox entry for reliable delivery to the Firehose hub or
/// private notify queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub repo_did: RepoDid,
    pub rev: Tid,
    pub visibility: Visibility,
    #[serde(rename = "frame_b64", with = "crate::serde_helpers::base64_bytes")]
    pub frame: Bytes,
    pub delivered: bool,
    pub attempts: u32,
    pub next_retry_at_secs: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SwapConditionWire {
    Any,
    MustNotExist,
    Matches { cid: RecordCid },
}

impl From<SwapCondition> for SwapConditionWire {
    fn from(value: SwapCondition) -> Self {
        match value {
            SwapCondition::Any => Self::Any,
            SwapCondition::MustNotExist => Self::MustNotExist,
            SwapCondition::Matches(cid) => Self::Matches { cid },
        }
    }
}

impl From<SwapConditionWire> for SwapCondition {
    fn from(value: SwapConditionWire) -> Self {
        match value {
            SwapConditionWire::Any => Self::Any,
            SwapConditionWire::MustNotExist => Self::MustNotExist,
            SwapConditionWire::Matches { cid } => Self::Matches(cid),
        }
    }
}

/// Optimistic concurrency precondition for a record mutation (`swapRecord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SwapConditionWire", into = "SwapConditionWire")]
pub enum SwapCondition {
    /// Apply unconditionally regardless of prior record state.
    Any,
    /// Succeed only if no record currently exists at `(collection, rkey)`.
    MustNotExist,
    /// Succeed only if the current record has this exact CID.
    Matches(RecordCid),
}

/// Payload for an ATProto record create/put or delete operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordWriteKind {
    Put {
        cid: RecordCid,
        #[serde(rename = "body_b64", with = "crate::serde_helpers::base64_bytes")]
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

/// Single ATProto record mutation with optional CID CAS and social index
/// projection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordWrite {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub swap: SwapCondition,
    #[serde(rename = "write")]
    pub kind: RecordWriteKind,
    pub social: Option<SocialRecordMeta>,
}

/// Atomic Git push transaction: ref CAS + pack/object/commit-graph index +
/// ATProto commit + outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCommitTx {
    pub ref_updates: Vec<RefUpdate>,
    pub new_default_branch: Option<BranchName>,
    pub pack: Option<PackMeta>,
    pub objects: Vec<PackLocation>,
    pub commits: Vec<CommitRow>,
    pub record_writes: Vec<RecordWrite>,
    pub at_commit: Option<SignedAtCommit>,
    pub outbox: Option<OutboxEntry>,
}

/// Result of a committed Git push transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushCommitResult {
    pub refs: RefSnapshot,
    pub commit_head: Option<CommitHead>,
}

/// Atomic ATProto record write transaction with `swapRecord` CAS, signed
/// commit, and outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommitTx {
    pub writes: Vec<RecordWrite>,
    pub at_commit: SignedAtCommit,
    pub outbox: Option<OutboxEntry>,
}

/// Result of a committed ATProto record write transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordCommitResult {
    pub head: CommitHead,
}

/// Stored canonical DAG-CBOR ATProto record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub cid: RecordCid,
    #[serde(rename = "body_b64", with = "crate::serde_helpers::base64_bytes")]
    pub body: Bytes,
}

/// Paginated record listing query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListRecordsQuery {
    pub collection: RecordCollection,
    pub limit: u32,
    pub cursor: Option<String>,
    pub reverse: bool,
}

/// Stored metadata for an ATProto blob uploaded to a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlobMeta {
    #[serde(with = "crate::serde_helpers::plain_blob_cid")]
    pub cid: BlobCid,
    pub mime_type: String,
    pub size: u64,
    /// Optional ATProto repository commit revision in which this blob was
    /// introduced.
    pub rev: Option<Tid>,
    pub created_at_secs: i64,
}

/// Paginated list of blob CIDs stored in a repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobListPage {
    #[serde(with = "crate::serde_helpers::plain_blob_cid_vec")]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateOp {
    pub rev: Tid,
    #[serde(rename = "frame_b64", with = "crate::serde_helpers::base64_bytes")]
    pub frame: Bytes,
    pub created_at_secs: i64,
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
    pub notify_url: Option<String>,
    pub lease_version: u64,
}

/// Persisted status of an asynchronous repository import or fork operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportState {
    pub repo: RepoDid,
    pub source_url: String,
    pub status: ImportStatusKind,
    pub message: Option<String>,
    pub updated_at: UnixSeconds,
}

/// Persisted state machine record for a Tangled foster-knot repository
/// handover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverRecord {
    pub repo: RepoDid,
    pub target_knot: KnotId,
    pub target_url: String,
    pub phase: HandoverPhase,
    pub token_hash: String,
    pub updated_at: UnixSeconds,
}

/// Atomic LSM packfile compaction swap: installs a consolidated L1 pack,
/// re-indexes surviving object locations, and marks superseded L0 packs as
/// [`PackState::Retiring`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionSwapTx {
    pub new_pack: PackMeta,
    pub new_objects: Vec<PackLocation>,
    pub retire_pack_ids: Vec<String>,
    pub retiring_at: UnixSeconds,
}

/// Per-repository strongly consistent metadata and index store
/// (Per-Repo Durable Object SQLite on Cloudflare; SQLite/Postgres on native).
pub trait RepoMetaStore: MaybeSend + 'static {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>>;

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>>;

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>>;

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>>;

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>>;

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>>;

    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>>;

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>>;

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>>;

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>>;

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>>;

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>>;

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>>;

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>>;

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>>;

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>>;

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>>;

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>>;

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>>;

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>>;

    /// Records a single-use JWT `jti` for replay protection. Returns `Ok(true)`
    /// if newly admitted, or `Ok(false)` if this `(issuer, jti)` was already
    /// seen and has not expired.
    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>>;

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>>;

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>>;

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>>;

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>>;

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>>;

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>>;

    /// Creates or renews a private-space read lease for an indexer, returning
    /// the persisted lease (including its authoritative `lease_version`).
    fn upsert_lease<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::upsert_lease not supported".into(),
            ))
        })
    }

    /// Lists all leases recorded for `repo`.
    fn list_leases<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::list_leases not supported".into(),
            ))
        })
    }

    /// Removes leases on `repo` whose `expires_at <= now` and returns the
    /// number of revoked leases.
    fn revoke_expired_leases<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::revoke_expired_leases not supported".into(),
            ))
        })
    }

    /// Returns the persisted import/fork job state for `repo`, if any.
    fn get_import_state<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::get_import_state not supported".into(),
            ))
        })
    }

    /// Persists or updates the import/fork job state for `repo`.
    fn put_import_state<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::put_import_state not supported".into(),
            ))
        })
    }

    /// Returns the persisted foster-knot handover record for `repo`, if any.
    fn get_handover<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::get_handover not supported".into(),
            ))
        })
    }

    /// Persists or updates the foster-knot handover record for `repo`.
    fn put_handover<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::put_handover not supported".into(),
            ))
        })
    }

    /// Atomically installs a compacted L1 packfile, updates object locations,
    /// and transitions retired L0 packs to [`PackState::Retiring`].
    fn apply_compaction<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::apply_compaction not supported".into(),
            ))
        })
    }

    /// Computes exact repository byte usage across active Git packfiles, Git
    /// LFS objects, and ATProto blobs.
    fn storage_usage<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::storage_usage not supported".into(),
            ))
        })
    }

    /// Records or updates a Git LFS object's byte size (`oid` is lowercase
    /// SHA-256 hex) for exact per-repo and per-owner quota accounting.
    fn record_lfs_object<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _oid: &'a str,
        _size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::record_lfs_object not supported".into(),
            ))
        })
    }

    /// Removes a Git LFS object entry from quota accounting (idempotent if
    /// already absent).
    fn delete_lfs_object<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _oid: &'a str,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::delete_lfs_object not supported".into(),
            ))
        })
    }

    /// Exports a consistent point-in-time snapshot of all Git metadata
    /// (format, default branch, refs, packs including inline pack bytes,
    /// object locations, and commit-graph rows) for stateless remote compute.
    fn export_git_snapshot<'a>(
        &'a self,
        _repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        Box::pin(async {
            Err(PortError::Unsupported(
                "RepoMetaStore::export_git_snapshot not supported".into(),
            ))
        })
    }
}

impl<T: RepoMetaStore + ?Sized> RepoMetaStore for Arc<T> {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).create_repo(repo)
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        (**self).get_repo(repo)
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        (**self).update_repo(repo, patch)
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).delete_repo(repo)
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        (**self).commit_push(repo, tx)
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        (**self).commit_records(repo, tx)
    }

    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        (**self).list_refs(repo)
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        (**self).lookup_objects(repo, oids)
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        (**self).list_packs(repo)
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        (**self).get_commit(repo, oid)
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        (**self).query_commits(repo, query)
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        (**self).record(repo, collection, rkey)
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        (**self).list_records(repo, query)
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        (**self).all_records(repo)
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        (**self).collections(repo)
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        (**self).head(repo)
    }

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        (**self).heads()
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        (**self).export_car(repo, path_filter)
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).register_blob(repo, blob)
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        (**self).get_blob_meta(repo, cid)
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        (**self).list_blobs(repo, since, cursor, limit)
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        (**self).admit_jti(repo, issuer, jti, expires_micros)
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        (**self).social_standing(repo, actor)
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        (**self).get_social_entry(repo, collection, rkey)
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        (**self).list_social_entries(repo, collection)
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        (**self).list_private_ops(repo, since, limit)
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).schedule_compaction(repo, delay_secs)
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        (**self).outbox_pending(repo, limit)
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).mark_outbox_delivered(repo, rev)
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        (**self).upsert_lease(repo, lease)
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        (**self).list_leases(repo)
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        (**self).revoke_expired_leases(repo, now)
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        (**self).get_import_state(repo)
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).put_import_state(repo, state)
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        (**self).get_handover(repo)
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).put_handover(repo, record)
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).apply_compaction(repo, tx)
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        (**self).storage_usage(repo)
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).record_lfs_object(repo, oid, size)
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        (**self).delete_lfs_object(repo, oid)
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        (**self).export_git_snapshot(repo)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MinimalRepoMeta;

    impl RepoMetaStore for MinimalRepoMeta {
        fn create_repo<'a>(&'a self, _repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn get_repo<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn update_repo<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _patch: RepoPatch,
        ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
            Box::pin(async { Err(PortError::NotFound("stub".into())) })
        }
        fn delete_repo<'a>(&'a self, _repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn commit_push<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _tx: PushCommitTx,
        ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }
        fn commit_records<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _tx: RecordCommitTx,
        ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }
        fn list_refs<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
            Box::pin(async { Err(PortError::Unsupported("stub".into())) })
        }
        fn lookup_objects<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _oids: &'a [Oid],
        ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_packs<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn get_commit<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _oid: Oid,
        ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn query_commits<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _query: CommitGraphQuery,
        ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
            Box::pin(async { Ok(CommitGraphPage::default()) })
        }
        fn record<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _collection: &'a RecordCollection,
            _rkey: &'a RecordRkey,
        ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn list_records<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _query: ListRecordsQuery,
        ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn all_records<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn collections<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn head<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn export_car<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _path_filter: Option<&'a str>,
        ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn register_blob<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _blob: StoredBlobMeta,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn get_blob_meta<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _cid: BlobCid,
        ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn list_blobs<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _since: Option<&'a Tid>,
            _cursor: Option<&'a str>,
            _limit: u32,
        ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
            Box::pin(async { Ok(BlobListPage::default()) })
        }
        fn admit_jti<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _issuer: &'a AccountDid,
            _jti: &'a str,
            _expires_micros: u64,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            Box::pin(async { Ok(true) })
        }
        fn social_standing<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _actor: &'a AccountDid,
        ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
            Box::pin(async { Ok(SocialStanding::default()) })
        }
        fn get_social_entry<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _collection: &'a RecordCollection,
            _rkey: &'a RecordRkey,
        ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
            Box::pin(async { Ok(None) })
        }
        fn list_social_entries<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _collection: &'a RecordCollection,
        ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn list_private_ops<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _since: Option<&'a Tid>,
            _limit: u32,
        ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
            Box::pin(async { Ok(PrivateOpsPage::default()) })
        }
        fn schedule_compaction<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _delay_secs: u64,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
        fn outbox_pending<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _limit: u32,
        ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn mark_outbox_delivered<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _rev: &'a Tid,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct M3RepoMeta;

    impl RepoMetaStore for M3RepoMeta {
        fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRepoMeta.create_repo(repo)
        }
        fn get_repo<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
            MinimalRepoMeta.get_repo(repo)
        }
        fn update_repo<'a>(
            &'a self,
            repo: &'a RepoDid,
            patch: RepoPatch,
        ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
            MinimalRepoMeta.update_repo(repo, patch)
        }
        fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRepoMeta.delete_repo(repo)
        }
        fn commit_push<'a>(
            &'a self,
            repo: &'a RepoDid,
            tx: PushCommitTx,
        ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
            MinimalRepoMeta.commit_push(repo, tx)
        }
        fn commit_records<'a>(
            &'a self,
            repo: &'a RepoDid,
            tx: RecordCommitTx,
        ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
            MinimalRepoMeta.commit_records(repo, tx)
        }
        fn list_refs<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
            MinimalRepoMeta.list_refs(repo)
        }
        fn lookup_objects<'a>(
            &'a self,
            repo: &'a RepoDid,
            oids: &'a [Oid],
        ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
            MinimalRepoMeta.lookup_objects(repo, oids)
        }
        fn list_packs<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
            MinimalRepoMeta.list_packs(repo)
        }
        fn get_commit<'a>(
            &'a self,
            repo: &'a RepoDid,
            oid: Oid,
        ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
            MinimalRepoMeta.get_commit(repo, oid)
        }
        fn query_commits<'a>(
            &'a self,
            repo: &'a RepoDid,
            query: CommitGraphQuery,
        ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
            MinimalRepoMeta.query_commits(repo, query)
        }
        fn record<'a>(
            &'a self,
            repo: &'a RepoDid,
            collection: &'a RecordCollection,
            rkey: &'a RecordRkey,
        ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
            MinimalRepoMeta.record(repo, collection, rkey)
        }
        fn list_records<'a>(
            &'a self,
            repo: &'a RepoDid,
            query: ListRecordsQuery,
        ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
            MinimalRepoMeta.list_records(repo, query)
        }
        fn all_records<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
            MinimalRepoMeta.all_records(repo)
        }
        fn collections<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
            MinimalRepoMeta.collections(repo)
        }
        fn head<'a>(
            &'a self,
            repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
            MinimalRepoMeta.head(repo)
        }
        fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
            MinimalRepoMeta.heads()
        }
        fn export_car<'a>(
            &'a self,
            repo: &'a RepoDid,
            path_filter: Option<&'a str>,
        ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
            MinimalRepoMeta.export_car(repo, path_filter)
        }
        fn register_blob<'a>(
            &'a self,
            repo: &'a RepoDid,
            blob: StoredBlobMeta,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRepoMeta.register_blob(repo, blob)
        }
        fn get_blob_meta<'a>(
            &'a self,
            repo: &'a RepoDid,
            cid: BlobCid,
        ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
            MinimalRepoMeta.get_blob_meta(repo, cid)
        }
        fn list_blobs<'a>(
            &'a self,
            repo: &'a RepoDid,
            since: Option<&'a Tid>,
            cursor: Option<&'a str>,
            limit: u32,
        ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
            MinimalRepoMeta.list_blobs(repo, since, cursor, limit)
        }
        fn admit_jti<'a>(
            &'a self,
            repo: &'a RepoDid,
            issuer: &'a AccountDid,
            jti: &'a str,
            expires_micros: u64,
        ) -> BoxFuture<'a, Result<bool, PortError>> {
            MinimalRepoMeta.admit_jti(repo, issuer, jti, expires_micros)
        }
        fn social_standing<'a>(
            &'a self,
            repo: &'a RepoDid,
            actor: &'a AccountDid,
        ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
            MinimalRepoMeta.social_standing(repo, actor)
        }
        fn get_social_entry<'a>(
            &'a self,
            repo: &'a RepoDid,
            collection: &'a RecordCollection,
            rkey: &'a RecordRkey,
        ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
            MinimalRepoMeta.get_social_entry(repo, collection, rkey)
        }
        fn list_social_entries<'a>(
            &'a self,
            repo: &'a RepoDid,
            collection: &'a RecordCollection,
        ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
            MinimalRepoMeta.list_social_entries(repo, collection)
        }
        fn list_private_ops<'a>(
            &'a self,
            repo: &'a RepoDid,
            since: Option<&'a Tid>,
            limit: u32,
        ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
            MinimalRepoMeta.list_private_ops(repo, since, limit)
        }
        fn schedule_compaction<'a>(
            &'a self,
            repo: &'a RepoDid,
            delay_secs: u64,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRepoMeta.schedule_compaction(repo, delay_secs)
        }
        fn outbox_pending<'a>(
            &'a self,
            repo: &'a RepoDid,
            limit: u32,
        ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
            MinimalRepoMeta.outbox_pending(repo, limit)
        }
        fn mark_outbox_delivered<'a>(
            &'a self,
            repo: &'a RepoDid,
            rev: &'a Tid,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            MinimalRepoMeta.mark_outbox_delivered(repo, rev)
        }

        fn upsert_lease<'a>(
            &'a self,
            _repo: &'a RepoDid,
            mut lease: SpaceLease,
        ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
            Box::pin(async move {
                lease.lease_version += 1;
                Ok(lease)
            })
        }

        fn list_leases<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn revoke_expired_leases<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _now: UnixSeconds,
        ) -> BoxFuture<'a, Result<u64, PortError>> {
            Box::pin(async { Ok(2) })
        }

        fn get_import_state<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
            Box::pin(async { Ok(None) })
        }

        fn put_import_state<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _state: ImportState,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }

        fn get_handover<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
            Box::pin(async { Ok(None) })
        }

        fn put_handover<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _record: HandoverRecord,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }

        fn apply_compaction<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _tx: CompactionSwapTx,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }

        fn storage_usage<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
            Box::pin(async {
                Ok(StorageUsage {
                    pack_bytes: 10,
                    lfs_bytes: 20,
                    blob_bytes: 30,
                })
            })
        }

        fn record_lfs_object<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _oid: &'a str,
            _size: u64,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }

        fn delete_lfs_object<'a>(
            &'a self,
            _repo: &'a RepoDid,
            _oid: &'a str,
        ) -> BoxFuture<'a, Result<(), PortError>> {
            Box::pin(async { Ok(()) })
        }

        fn export_git_snapshot<'a>(
            &'a self,
            _repo: &'a RepoDid,
        ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
            Box::pin(async {
                Ok(RepoGitSnapshot {
                    object_format: ObjectFormat::Sha256,
                    default_branch: Some(BranchName::new("main").unwrap()),
                    ..RepoGitSnapshot::default()
                })
            })
        }
    }

    #[test]
    fn repo_meta_m3_dtos_round_trip_and_arc_forwards_all_methods() {
        let repo = RepoDid::new("did:plc:squid").unwrap();
        let indexer = ServiceDid::new("did:web:indexer.example.com").unwrap();
        let target_knot = KnotId::from_hostname("foster.example.com").unwrap();
        let now = UnixSeconds::new(1_700_000_000);

        let lease = SpaceLease {
            indexer,
            expires_at: now.saturating_add_secs(259_200),
            lease_seconds: 259_200,
            notify_url: Some("https://indexer.example.com".into()),
            lease_version: 3,
        };
        assert_eq!(
            serde_json::from_str::<SpaceLease>(&serde_json::to_string(&lease).unwrap()).unwrap(),
            lease
        );

        let import_state = ImportState {
            repo: repo.clone(),
            source_url: "https://github.com/org/repo.git".into(),
            status: ImportStatusKind::Fetching,
            message: Some("downloading objects".into()),
            updated_at: now,
        };
        let import_json = serde_json::to_value(&import_state).unwrap();
        assert_eq!(import_json["status"], "fetching");
        assert_eq!(
            serde_json::from_value::<ImportState>(import_json).unwrap(),
            import_state
        );

        let handover = HandoverRecord {
            repo: repo.clone(),
            target_knot,
            target_url: "https://foster.example.com".into(),
            phase: HandoverPhase::Pending,
            token_hash: "deadbeef".into(),
            updated_at: now,
        };
        assert_eq!(
            serde_json::from_str::<HandoverRecord>(&serde_json::to_string(&handover).unwrap())
                .unwrap(),
            handover
        );

        let swap_tx = CompactionSwapTx {
            new_pack: PackMeta {
                pack_id: "l1-1".into(),
                level: 1,
                byte_size: 2048,
                object_count: 5,
                inline_bytes: None,
                state: PackState::Active,
                created_at_secs: now.get(),
            },
            new_objects: Vec::new(),
            retire_pack_ids: vec!["l0-1".into(), "l0-2".into()],
            retiring_at: now.saturating_add_secs(900),
        };
        assert_eq!(
            serde_json::from_str::<CompactionSwapTx>(&serde_json::to_string(&swap_tx).unwrap())
                .unwrap(),
            swap_tx
        );

        // Minimal impl defaults to PortError::Unsupported on all 11 new methods
        let minimal = Arc::new(MinimalRepoMeta);
        assert!(matches!(
            futures::executor::block_on(minimal.upsert_lease(&repo, lease.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.list_leases(&repo)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.revoke_expired_leases(&repo, now)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.get_import_state(&repo)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.put_import_state(&repo, import_state.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.get_handover(&repo)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.put_handover(&repo, handover.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.apply_compaction(&repo, swap_tx.clone())),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.storage_usage(&repo)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.record_lfs_object(&repo, "aa", 10)),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.delete_lfs_object(&repo, "aa")),
            Err(PortError::Unsupported(_))
        ));
        assert!(matches!(
            futures::executor::block_on(minimal.export_git_snapshot(&repo)),
            Err(PortError::Unsupported(_))
        ));

        // Arc<T> must forward every single new method to the inner impl
        let m3 = Arc::new(M3RepoMeta);
        let updated = futures::executor::block_on(m3.upsert_lease(&repo, lease)).unwrap();
        assert_eq!(updated.lease_version, 4);
        assert!(
            futures::executor::block_on(m3.list_leases(&repo))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            futures::executor::block_on(m3.revoke_expired_leases(&repo, now)).unwrap(),
            2
        );
        assert!(
            futures::executor::block_on(m3.get_import_state(&repo))
                .unwrap()
                .is_none()
        );
        futures::executor::block_on(m3.put_import_state(&repo, import_state)).unwrap();
        assert!(
            futures::executor::block_on(m3.get_handover(&repo))
                .unwrap()
                .is_none()
        );
        futures::executor::block_on(m3.put_handover(&repo, handover)).unwrap();
        futures::executor::block_on(m3.apply_compaction(&repo, swap_tx)).unwrap();
        assert_eq!(
            futures::executor::block_on(m3.storage_usage(&repo))
                .unwrap()
                .total_bytes(),
            60
        );
        futures::executor::block_on(m3.record_lfs_object(&repo, "aa", 10)).unwrap();
        futures::executor::block_on(m3.delete_lfs_object(&repo, "aa")).unwrap();
        let snap = futures::executor::block_on(m3.export_git_snapshot(&repo)).unwrap();
        assert_eq!(snap.object_format, ObjectFormat::Sha256);
    }

    #[test]
    fn repo_patch_and_rpc_wire_dtos_round_trip() {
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
            created_at_secs: 1_700_000_000,
        };

        // Absent description -> None (no-op); null description -> Some(None)
        // (clear); string description -> Some(Some(s)) (set).
        let noop: RepoPatch = serde_json::from_str("{}").unwrap();
        assert_eq!(noop.description, None);
        hosted.apply_patch(noop);
        assert_eq!(hosted.description.as_deref(), Some("initial"));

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

        // Plain blob CID string (not {"$link"}) in StoredBlobMeta and
        // BlobListPage.
        let blob_cid = BlobCid::from_bytes(b"hello blob");
        let meta = StoredBlobMeta {
            cid: blob_cid,
            mime_type: "text/plain".into(),
            size: 10,
            rev: None,
            created_at_secs: 1_700_000_000,
        };
        let meta_json = serde_json::to_value(&meta).unwrap();
        assert_eq!(meta_json["cid"], blob_cid.to_string());
        assert_eq!(
            serde_json::from_value::<StoredBlobMeta>(meta_json).unwrap(),
            meta
        );

        let page = BlobListPage {
            cids: vec![blob_cid],
            next_cursor: None,
        };
        let page_json = serde_json::to_value(&page).unwrap();
        assert_eq!(page_json["cids"][0], blob_cid.to_string());
        assert_eq!(
            serde_json::from_value::<BlobListPage>(page_json).unwrap(),
            page
        );

        // Base64 Bytes + tagged SwapCondition/RecordWriteKind wire shapes.
        let rec_cid = prusik_types::RecordBody::from_cbor(&"rec").unwrap().cid();
        let write = RecordWrite {
            collection: RecordCollection::new("org.tangled.track.ticket").unwrap(),
            rkey: RecordRkey::new("1").unwrap(),
            swap: SwapCondition::Matches(rec_cid),
            kind: RecordWriteKind::Put {
                cid: rec_cid,
                body: Bytes::from_static(b"\x01\x02\x03"),
            },
            social: None,
        };
        let write_json = serde_json::to_value(&write).unwrap();
        assert_eq!(write_json["swap"]["kind"], "matches");
        assert_eq!(write_json["swap"]["cid"], rec_cid.to_string());
        assert_eq!(write_json["write"]["kind"], "put");
        assert_eq!(write_json["write"]["body_b64"], "AQID");
        assert_eq!(
            serde_json::from_value::<RecordWrite>(write_json).unwrap(),
            write
        );
    }
}
