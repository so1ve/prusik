use std::collections::HashMap;

use bytes::Bytes;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, RecordCid, RecordCollection, RecordRkey, RepoDid, RepoName, RepoRkey, RepoRole,
    ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};
use serde::{Deserialize, Serialize};
use serde_with::base64::Base64;
use serde_with::{DisplayFromStr, IfIsHumanReadable, serde_as};

use crate::git_meta::{
    CommitHead, CommitRow, CompactionSwapTx, GitMetaReader, PackLocation, PackMeta, RefSnapshot,
    RefUpdate,
};
use crate::{MaybeSend, PortError, RepoGitSnapshot, portable_async_trait};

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
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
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
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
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
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecordWriteKind {
    Put {
        cid: RecordCid,
        #[serde(rename = "body_b64")]
        #[serde_as(as = "IfIsHumanReadable<Base64>")]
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
    /// Optional object-store key containing NDJSON-encoded object and commit
    /// index rows when the pack index was spilled out-of-band to shared object
    /// storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_key: Option<String>,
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
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRecord {
    pub collection: RecordCollection,
    pub rkey: RecordRkey,
    pub cid: RecordCid,
    #[serde(rename = "body_b64")]
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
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
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
    pub body: Bytes,
}

/// Stored metadata for an ATProto blob uploaded to a repository.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBlobMeta {
    #[serde_as(as = "IfIsHumanReadable<DisplayFromStr>")]
    pub cid: BlobCid,
    pub mime_type: String,
    pub size: u64,
    /// Optional ATProto repository commit revision in which this blob was
    /// introduced.
    pub rev: Option<Tid>,
    pub created_at_secs: i64,
}

/// Paginated list of blob CIDs stored in a repository.
#[serde_as]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobListPage {
    #[serde_as(as = "Vec<IfIsHumanReadable<DisplayFromStr>>")]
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
    #[serde_as(as = "IfIsHumanReadable<Base64>")]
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

/// Persisted metadata for a Git LFS object tracked in a repository.
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredLfsObject {
    #[serde_as(as = "IfIsHumanReadable<DisplayFromStr>")]
    pub oid: Sha256Digest,
    pub size: u64,
    pub created_at: UnixSeconds,
}

/// Persisted state machine record for a Tangled foster-knot repository
/// handover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoverRecord {
    pub repo: RepoDid,
    pub target_knot: KnotId,
    pub target_url: String,
    pub phase: HandoverPhase,
    pub updated_at: UnixSeconds,
}

/// Per-repository strongly consistent metadata and index store
/// (Per-Repo Durable Object SQLite on Cloudflare; SQLite/Postgres on native).
#[portable_async_trait]
pub trait RepoMetaStore: GitMetaReader + MaybeSend + 'static {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError>;

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError>;

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError>;

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError>;

    async fn commit_push(
        &self,
        repo: &RepoDid,
        tx: PushCommitTx,
    ) -> Result<PushCommitResult, PortError>;

    async fn commit_records(
        &self,
        repo: &RepoDid,
        tx: RecordCommitTx,
    ) -> Result<RecordCommitResult, PortError>;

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
        since: Option<&Tid>,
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
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError>;

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError>;

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: &Tid) -> Result<(), PortError>;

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
        oid: &Sha256Digest,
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

    /// Exports a consistent point-in-time snapshot of all Git metadata
    /// (format, default branch, refs, packs including inline pack bytes,
    /// object locations, and commit-graph rows) for stateless remote compute.
    async fn export_git_snapshot(&self, repo: &RepoDid) -> Result<RepoGitSnapshot, PortError>;

    /// Returns `true` when this store can stream NDJSON-encoded staged pack
    /// indexes (`index_key`) directly from shared object storage during
    /// [`Self::commit_push`] and [`Self::apply_compaction`] instead of
    /// requiring callers to decode them inline first.
    fn supports_staged_indexes(&self) -> bool {
        false
    }

    /// Streams a repository's [`RepoGitSnapshot`] directly to shared object
    /// storage at `snapshot_key` without crossing an RPC boundary.
    ///
    /// Returns `Ok(true)` when staged directly, or `Ok(false)` when callers
    /// should fall back to [`Self::export_git_snapshot`] + `ObjectStore::put`.
    async fn stage_git_snapshot_direct(
        &self,
        _repo: &RepoDid,
        _snapshot_key: &str,
    ) -> Result<bool, PortError> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FirehoseFrame, PackState};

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
            created_at_secs: 1_700_000_000,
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
            created_at_secs: 1_700_000_000,
        };
        let pack_json = serde_json::to_value(&pack_with_inline).unwrap();
        assert_eq!(pack_json["inline_bytes"], "d29ybGQ=");
        assert_eq!(
            serde_json::from_value::<PackMeta>(pack_json).unwrap(),
            pack_with_inline
        );

        let pack_without_inline = PackMeta {
            inline_bytes: None,
            ..pack_with_inline
        };
        let pack_absent_json = serde_json::to_value(&pack_without_inline).unwrap();
        assert!(pack_absent_json.get("inline_bytes").is_none());
        assert_eq!(
            serde_json::from_value::<PackMeta>(pack_absent_json).unwrap(),
            pack_without_inline
        );

        let blob_meta = StoredBlobMeta {
            cid: blob1,
            mime_type: "image/png".to_owned(),
            size: 6,
            rev: Some(rev),
            created_at_secs: 1_700_000_000,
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
}
