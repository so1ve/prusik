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

macro_rules! str_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident ($label:literal) {
            $($variant:ident => $wire:literal),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum $name {
            $($variant,)+
        }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $wire,)+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ParseError;

            fn from_str(raw: &str) -> Result<Self, Self::Err> {
                match raw {
                    $($wire => Ok(Self::$variant),)+
                    _ => Err(ParseError::invalid($label, raw)),
                }
            }
        }
    };
}

str_enum! {
    /// Origin of a server-side Git reflog entry.
    pub enum ReflogSource("reflog source") {
        GitPush => "git-push",
        DeleteBranch => "delete-branch",
        ReflogRestore => "reflog-restore",
        Import => "import",
        MirrorSync => "mirror-sync",
        System => "system",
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

str_enum! {
    /// Outcome of the most recent pull mirror sync attempt.
    pub enum PullMirrorSyncStatus("pull mirror sync status") {
        Ok => "ok",
        Failed => "failed",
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
/// (Per-Repo Durable Object SQLite on Cloudflare; SQLite on native).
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
    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError>;

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError>;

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

    /// Records a single-use JWT `jti`; returns `Ok(true)` if newly admitted,
    /// `Ok(false)` on unexpired replay.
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

    /// Maximum positive integer rkey in `social_index` (including soft-erased
    /// rows so sequential IDs are never reused), or `0` if none exist.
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

    async fn get_maintenance_state(
        &self,
        repo: &RepoDid,
    ) -> Result<RepoMaintenanceState, PortError>;

    async fn put_maintenance_state(
        &self,
        repo: &RepoDid,
        state: RepoMaintenanceState,
    ) -> Result<(), PortError>;

    async fn next_maintenance_due_at(
        &self,
        repo: &RepoDid,
    ) -> Result<Option<UnixSeconds>, PortError>;

    async fn list_pending_outbox(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, PortError>;

    async fn record_outbox_failure(
        &self,
        repo: &RepoDid,
        rev: Tid,
        next_retry_at: UnixSeconds,
    ) -> Result<(), PortError>;

    async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<bool, PortError>;

    async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: Option<u32>,
    ) -> Result<Vec<crate::PackMeta>, PortError>;

    async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
    ) -> Result<u64, PortError>;

    async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
        new_retiring_at: UnixSeconds,
    ) -> Result<(), PortError>;

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError>;

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError>;

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError>;

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError>;
    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError>;
    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError>;
    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError>;

    async fn apply_compaction(&self, repo: &RepoDid, tx: CompactionSwapTx)
    -> Result<(), PortError>;

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError>;

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: Sha256Digest,
        size: u64,
    ) -> Result<(), PortError>;

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError>;

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError>;

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError>;

    async fn list_reflog(
        &self,
        repo: &RepoDid,
        query: ListReflogQuery,
    ) -> Result<Vec<ReflogEntry>, PortError>;

    async fn get_pull_mirror(&self, repo: &RepoDid) -> Result<Option<PullMirrorState>, PortError>;

    async fn put_pull_mirror(
        &self,
        repo: &RepoDid,
        state: PullMirrorState,
    ) -> Result<(), PortError>;

    async fn delete_pull_mirror(&self, repo: &RepoDid) -> Result<bool, PortError>;

    /// Stages a consistent point-in-time [`crate::RepoGitSnapshot`] to shared
    /// object storage at `snapshot_key`.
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

        hosted.apply_patch(serde_json::from_value(clear_json).unwrap());
        assert_eq!(hosted.visibility, Visibility::Public);
        assert_eq!(hosted.description, None);

        let update: RepoPatch = serde_json::from_value(serde_json::json!({
            "name": "renamed",
            "rkey": "renamed-key",
            "default_branch": "trunk",
            "contribution_policy": "anyone",
            "description": "updated"
        }))
        .unwrap();
        hosted.apply_patch(update);

        assert_eq!(hosted.name.as_str(), "renamed");
        assert_eq!(hosted.rkey.as_str(), "renamed-key");
        assert_eq!(hosted.default_branch.as_str(), "trunk");
        assert_eq!(hosted.contribution_policy, ContributionPolicy::Anyone);
        assert_eq!(hosted.description.as_deref(), Some("updated"));
    }
}
