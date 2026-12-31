//! Shared [`GitMetaReader`] and [`RepoMetaStore`] client built over a single
//! typed [`RepoOpTransport`].

use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx, GitMetaReader,
    HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState, ListRecordVersionsQuery,
    ListRecordsQuery, ListReflogQuery, MaybeSend, OutboxEntry, PackLocation, PackMeta, PortError,
    PrivateOpsPage, PullMirrorState, PushCommitTx, RecordCidEntry, RecordCommitTx,
    RecordVersionsPage, RefSnapshot, ReflogEntry, RepoMaintenanceState, RepoMetaStore, RepoPatch,
    SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject,
    StoredRecord, portable_async_trait,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds,
};

use super::rpc::{
    ActorReq, AdmitJtiReq, AllRecordsReq, BlobCidReq, CollectionsReq, CreateRepoReq,
    DeferRetiringPacksReq, DeleteLfsObjectsReq, DeletePullMirrorReq, DeleteRepoReq,
    DeleteRetiredPacksReq, ExpiredRetiringPacksReq, ExportCarReq, GetHandoverReq,
    GetImportStateReq, GetMaintenanceStateReq, GetPullMirrorReq, GetRecordReq, GetRepoReq,
    GetSocialEntryReq, HeadReq, HistoricalRecordBlocksReq, ListBlobsReq, ListLeasesReq,
    ListLfsObjectsReq, ListPackHeadersReq, ListPacksReq, ListPendingOutboxReq, ListPrivateOpsReq,
    ListRecordCidsReq, ListRefsReq, ListSocialEntriesReq, LookupLfsObjectsReq, LookupObjectsReq,
    MaxNumericSocialRkeyReq, NextMaintenanceDueAtReq, PrefetchCommitGraphReq, RecordLfsObjectReq,
    RecordOutboxFailureReq, RepoOp, RevReq, RevokeExpiredLeasesReq, ScheduleCompactionReq,
    StorageUsageReq, TakeDueCompactionReq, TipReq,
};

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
/// method through a single [`RepoOpTransport`].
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

#[portable_async_trait]
impl<T: RepoOpTransport> GitMetaReader for RepoStoreClient<T> {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.0.exec_repo(repo, ListRefsReq {}).await
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.0
            .exec_repo(
                repo,
                LookupObjectsReq {
                    oids: oids.to_vec(),
                    max_delta_depth,
                },
            )
            .await
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.0.exec_repo(repo, ListPacksReq {}).await
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.0.exec_repo(repo, ListPackHeadersReq {}).await
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        self.0
            .exec_repo(
                repo,
                PrefetchCommitGraphReq {
                    starts: starts.to_vec(),
                    stop_at: stop_at.to_vec(),
                    limit,
                },
            )
            .await
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        self.0.exec_repo(repo, query).await
    }

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.0.exec_repo(repo, TipReq { tip }).await
    }
}

#[portable_async_trait]
impl<T: RepoOpTransport> RepoMetaStore for RepoStoreClient<T> {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        let did = repo.did.clone();
        self.0.exec_repo(&did, CreateRepoReq(repo)).await
    }

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.0.exec_repo(repo, GetRepoReq {}).await
    }

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.0.exec_repo(repo, patch).await
    }

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        self.0.exec_repo(repo, DeleteRepoReq {}).await
    }

    async fn commit_push(&self, repo: &RepoDid, tx: PushCommitTx) -> Result<(), PortError> {
        self.0.exec_repo(repo, tx).await
    }

    async fn commit_records(&self, repo: &RepoDid, tx: RecordCommitTx) -> Result<(), PortError> {
        self.0.exec_repo(repo, tx).await
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        self.0
            .exec_repo(
                repo,
                GetRecordReq {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                },
            )
            .await
    }

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError> {
        self.0.exec_repo(repo, query).await
    }

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError> {
        self.0.exec_repo(repo, AllRecordsReq {}).await
    }

    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError> {
        self.0.exec_repo(repo, ListRecordCidsReq {}).await
    }

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError> {
        self.0.exec_repo(repo, query).await
    }

    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError> {
        self.0
            .exec_repo(
                repo,
                HistoricalRecordBlocksReq {
                    cids: cids.to_vec(),
                },
            )
            .await
    }

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError> {
        self.0.exec_repo(repo, CollectionsReq {}).await
    }

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError> {
        self.0.exec_repo(repo, HeadReq {}).await
    }

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError> {
        let bytes = self
            .0
            .exec_repo(
                repo,
                ExportCarReq {
                    path_filter: path_filter.map(str::to_owned),
                },
            )
            .await?;
        Ok(bytes.0)
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        self.0.exec_repo(repo, blob).await
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        self.0.exec_repo(repo, BlobCidReq { cid }).await
    }

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError> {
        self.0
            .exec_repo(
                repo,
                ListBlobsReq {
                    since,
                    cursor: cursor.map(str::to_owned),
                    limit,
                },
            )
            .await
    }

    async fn admit_jti(
        &self,
        repo: &RepoDid,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        self.0
            .exec_repo(
                repo,
                AdmitJtiReq {
                    issuer: issuer.clone(),
                    jti: jti.to_owned(),
                    expires_micros,
                },
            )
            .await
    }

    async fn social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> Result<SocialStanding, PortError> {
        self.0
            .exec_repo(
                repo,
                ActorReq {
                    actor: actor.clone(),
                },
            )
            .await
    }

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError> {
        self.0
            .exec_repo(
                repo,
                GetSocialEntryReq {
                    collection: collection.clone(),
                    rkey: rkey.clone(),
                },
            )
            .await
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
        self.0
            .exec_repo(
                repo,
                ListSocialEntriesReq {
                    collection: collection.clone(),
                },
            )
            .await
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        self.0
            .exec_repo(
                repo,
                MaxNumericSocialRkeyReq {
                    collection: collection.clone(),
                },
            )
            .await
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        self.0
            .exec_repo(repo, ListPrivateOpsReq { since, limit })
            .await
    }

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError> {
        self.0
            .exec_repo(repo, ScheduleCompactionReq { delay_secs })
            .await
    }

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: Tid) -> Result<(), PortError> {
        self.0.exec_repo(repo, RevReq { rev }).await
    }

    async fn get_maintenance_state(
        &self,
        repo: &RepoDid,
    ) -> Result<RepoMaintenanceState, PortError> {
        self.0.exec_repo(repo, GetMaintenanceStateReq {}).await
    }

    async fn put_maintenance_state(
        &self,
        repo: &RepoDid,
        state: RepoMaintenanceState,
    ) -> Result<(), PortError> {
        self.0.exec_repo(repo, state).await
    }

    async fn next_maintenance_due_at(
        &self,
        repo: &RepoDid,
    ) -> Result<Option<UnixSeconds>, PortError> {
        self.0.exec_repo(repo, NextMaintenanceDueAtReq {}).await
    }

    async fn list_pending_outbox(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, PortError> {
        self.0
            .exec_repo(repo, ListPendingOutboxReq { now, limit })
            .await
    }

    async fn record_outbox_failure(
        &self,
        repo: &RepoDid,
        rev: Tid,
        next_retry_at: UnixSeconds,
    ) -> Result<(), PortError> {
        self.0
            .exec_repo(repo, RecordOutboxFailureReq { rev, next_retry_at })
            .await
    }

    async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<bool, PortError> {
        self.0.exec_repo(repo, TakeDueCompactionReq { now }).await
    }

    async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
        limit: Option<u32>,
    ) -> Result<Vec<PackMeta>, PortError> {
        self.0
            .exec_repo(repo, ExpiredRetiringPacksReq { now, limit })
            .await
    }

    async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
    ) -> Result<u64, PortError> {
        self.0
            .exec_repo(
                repo,
                DeleteRetiredPacksReq {
                    pack_ids: pack_ids.to_vec(),
                },
            )
            .await
    }

    async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: &[String],
        new_retiring_at: UnixSeconds,
    ) -> Result<(), PortError> {
        self.0
            .exec_repo(
                repo,
                DeferRetiringPacksReq {
                    pack_ids: pack_ids.to_vec(),
                    new_retiring_at,
                },
            )
            .await
    }

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError> {
        self.0.exec_repo(repo, lease).await
    }

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError> {
        self.0.exec_repo(repo, ListLeasesReq {}).await
    }

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError> {
        self.0.exec_repo(repo, RevokeExpiredLeasesReq { now }).await
    }

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError> {
        self.0.exec_repo(repo, GetImportStateReq {}).await
    }

    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError> {
        self.0.exec_repo(repo, state).await
    }

    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError> {
        self.0.exec_repo(repo, GetHandoverReq {}).await
    }

    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError> {
        self.0.exec_repo(repo, record).await
    }

    async fn apply_compaction(
        &self,
        repo: &RepoDid,
        tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        self.0.exec_repo(repo, tx).await
    }

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError> {
        self.0.exec_repo(repo, StorageUsageReq {}).await
    }

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: Sha256Digest,
        size: u64,
    ) -> Result<(), PortError> {
        self.0
            .exec_repo(repo, RecordLfsObjectReq { oid, size })
            .await
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        self.0
            .exec_repo(
                repo,
                LookupLfsObjectsReq {
                    oids: oids.to_vec(),
                },
            )
            .await
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.0.exec_repo(repo, ListLfsObjectsReq {}).await
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        self.0
            .exec_repo(
                repo,
                DeleteLfsObjectsReq {
                    oids: oids.to_vec(),
                },
            )
            .await
    }

    async fn list_reflog(
        &self,
        repo: &RepoDid,
        query: ListReflogQuery,
    ) -> Result<Vec<ReflogEntry>, PortError> {
        self.0.exec_repo(repo, query).await
    }

    async fn get_pull_mirror(&self, repo: &RepoDid) -> Result<Option<PullMirrorState>, PortError> {
        self.0.exec_repo(repo, GetPullMirrorReq {}).await
    }

    async fn put_pull_mirror(
        &self,
        repo: &RepoDid,
        state: PullMirrorState,
    ) -> Result<(), PortError> {
        self.0.exec_repo(repo, state).await
    }

    async fn delete_pull_mirror(&self, repo: &RepoDid) -> Result<bool, PortError> {
        self.0.exec_repo(repo, DeletePullMirrorReq {}).await
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        self.0
            .stage_git_snapshot(repo, snapshot_key, include_commits)
            .await
    }
}
