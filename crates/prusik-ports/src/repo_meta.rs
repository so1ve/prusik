use bytes::Bytes;
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, RecordCid, RecordCollection, RecordRkey, RepoDid, RepoName, RepoRkey, RepoRole,
    ServiceDid, Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};
use serde::{Deserialize, Serialize};

use crate::git_meta::{
    CommitHead, CommitRow, CompactionSwapTx, GitMetaReader, PackLocation, PackMeta, RefSnapshot,
    RefUpdate,
};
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRecordBlock {
    pub cid: RecordCid,
    #[serde(rename = "body_b64", with = "crate::serde_helpers::base64_bytes")]
    pub body: Bytes,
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

/// Per-repository strongly consistent metadata and index store
/// (Per-Repo Durable Object SQLite on Cloudflare; SQLite/Postgres on native).
pub trait RepoMetaStore: GitMetaReader + MaybeSend + 'static {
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

    /// Lists `(collection, rkey, cid)` for every record in `repo` without
    /// loading full CBOR record bodies.
    ///
    /// Storage backends should override this with a projection query
    /// (`SELECT collection, rkey, cid FROM at_records`) to avoid transferring
    /// record bodies on commit preparation.
    fn list_record_cids<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCidEntry>, PortError>> {
        Box::pin(async move {
            let records = self.all_records(repo).await?;
            Ok(records
                .into_iter()
                .map(|rec| RecordCidEntry {
                    collection: rec.collection,
                    rkey: rec.rkey,
                    cid: rec.cid,
                })
                .collect())
        })
    }

    /// Lists persisted version-chain entries for `(collection, rkey)` in
    /// `repo`.
    fn list_record_versions<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _query: ListRecordVersionsQuery,
    ) -> BoxFuture<'a, Result<RecordVersionsPage, PortError>> {
        Box::pin(async { Ok(RecordVersionsPage::default()) })
    }

    /// Loads historical record CBOR blocks by CID (for
    /// `com.atproto.sync.getBlocks` queries targeting superseded or erased
    /// versions).
    fn historical_record_blocks<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _cids: &'a [RecordCid],
    ) -> BoxFuture<'a, Result<Vec<HistoricalRecordBlock>, PortError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>>;

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>>;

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

    /// Records or updates a Git LFS object's byte size for exact per-repo and
    /// per-owner quota accounting.
    fn record_lfs_object<'a>(
        &'a self,
        _repo: &'a RepoDid,
        _oid: &'a Sha256Digest,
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
        _oid: &'a Sha256Digest,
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
}
