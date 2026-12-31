//! [`GitMetaReader`] and [`RepoMetaStore`] implementation for [`BridgePorts`]
//! over `HostBridge::repo_rpc`.

use std::borrow::Cow;
use std::collections::HashMap;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx, GitMetaReader,
    HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState, ListRecordVersionsQuery,
    ListRecordsQuery, PackLocation, PackMeta, PortError, PrivateOpsPage, PushCommitTx,
    RecordCidEntry, RecordCommitTx, RecordVersionsPage, RefSnapshot, RepoMetaStore, RepoPatch,
    SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject,
    StoredRecord, portable_async_trait,
};
use prusik_sqlite::repo::rpc::{
    ActorReq, AdmitJtiReq, BlobCidReq, CollectionReq, ExportCarReq, HistoricalRecordBlocksReq,
    LfsOidsReq, ListBlobsReq, ListPrivateOpsReq, LookupObjectsReq, NowReq, PrefetchCommitGraphReq,
    RecordKeyReq, RecordLfsObjectReq, RevReq, ScheduleCompactionReq, TipReq,
};
use prusik_sqlite::rpc_util::decode_b64;
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds,
};
use serde::Serialize;

use super::BridgePorts;

#[derive(Serialize)]
struct StageGitSnapshotReq<'a> {
    snapshot_key: &'a str,
    include_commits: bool,
}

#[portable_async_trait]
impl GitMetaReader for BridgePorts {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.call_repo_empty(repo, "listRefs").await
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.call_repo(
            repo,
            "lookupObjects",
            &LookupObjectsReq {
                oids: Cow::Borrowed(oids),
                max_delta_depth,
            },
        )
        .await
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.call_repo_empty(repo, "listPacks").await
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.call_repo_empty(repo, "listPackHeaders").await
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        self.call_repo(
            repo,
            "prefetchCommitGraph",
            &PrefetchCommitGraphReq {
                starts: Cow::Borrowed(starts),
                stop_at: Cow::Borrowed(stop_at),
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
        self.call_repo(repo, "queryCommits", &query).await
    }

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.call_repo(repo, "countReachableCommits", &TipReq { tip })
            .await
    }
}

#[portable_async_trait]
impl RepoMetaStore for BridgePorts {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.call_repo(&repo.did, "createRepo", &repo).await
    }

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.call_repo_empty(repo, "getRepo").await
    }

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.call_repo(repo, "updateRepo", &patch).await
    }

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        self.call_repo_empty(repo, "deleteRepo").await
    }

    async fn commit_push(&self, repo: &RepoDid, tx: PushCommitTx) -> Result<(), PortError> {
        self.call_repo(repo, "commitPush", &tx).await
    }

    async fn commit_records(&self, repo: &RepoDid, tx: RecordCommitTx) -> Result<(), PortError> {
        self.call_repo(repo, "commitRecords", &tx).await
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        self.call_repo(
            repo,
            "getRecord",
            &RecordKeyReq {
                collection: Cow::Borrowed(collection),
                rkey: Cow::Borrowed(rkey),
            },
        )
        .await
    }

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError> {
        self.call_repo(repo, "listRecords", &query).await
    }

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError> {
        self.call_repo_empty(repo, "allRecords").await
    }

    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError> {
        self.call_repo_empty(repo, "listRecordCids").await
    }

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError> {
        self.call_repo(repo, "listRecordVersions", &query).await
    }

    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError> {
        self.call_repo(
            repo,
            "historicalRecordBlocks",
            &HistoricalRecordBlocksReq {
                cids: Cow::Borrowed(cids),
            },
        )
        .await
    }

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError> {
        self.call_repo_empty(repo, "collections").await
    }

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError> {
        self.call_repo_empty(repo, "head").await
    }

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError> {
        let b64: Option<String> = self
            .call_repo(
                repo,
                "exportCar",
                &ExportCarReq {
                    path_filter: path_filter.map(Cow::Borrowed),
                },
            )
            .await?;

        b64.as_deref()
            .map(|raw| {
                decode_b64(raw).map_err(|err| match err {
                    PortError::InvalidInput(msg) => PortError::Corrupt(msg),
                    other => other,
                })
            })
            .transpose()
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        self.call_repo(repo, "registerBlob", &blob).await
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        self.call_repo(repo, "getBlobMeta", &BlobCidReq { cid })
            .await
    }

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError> {
        self.call_repo(
            repo,
            "listBlobs",
            &ListBlobsReq {
                since: since.copied(),
                cursor: cursor.map(Cow::Borrowed),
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
        self.call_repo(
            repo,
            "admitJti",
            &AdmitJtiReq {
                issuer: Cow::Borrowed(issuer),
                jti: Cow::Borrowed(jti),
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
        self.call_repo(
            repo,
            "socialStanding",
            &ActorReq {
                actor: Cow::Borrowed(actor),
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
        self.call_repo(
            repo,
            "getSocialEntry",
            &RecordKeyReq {
                collection: Cow::Borrowed(collection),
                rkey: Cow::Borrowed(rkey),
            },
        )
        .await
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
        self.call_repo(
            repo,
            "listSocialEntries",
            &CollectionReq {
                collection: Cow::Borrowed(collection),
            },
        )
        .await
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        self.call_repo(
            repo,
            "maxNumericSocialRkey",
            &CollectionReq {
                collection: Cow::Borrowed(collection),
            },
        )
        .await
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        self.call_repo(
            repo,
            "listPrivateOps",
            &ListPrivateOpsReq {
                since: since.copied(),
                limit,
            },
        )
        .await
    }

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError> {
        self.call_repo(
            repo,
            "scheduleCompaction",
            &ScheduleCompactionReq { delay_secs },
        )
        .await
    }

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: &Tid) -> Result<(), PortError> {
        self.call_repo(repo, "markOutboxDelivered", &RevReq { rev: *rev })
            .await
    }

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError> {
        self.call_repo(repo, "upsertLease", &lease).await
    }

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError> {
        self.call_repo_empty(repo, "listLeases").await
    }

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError> {
        self.call_repo(repo, "revokeExpiredLeases", &NowReq { now })
            .await
    }

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError> {
        self.call_repo_empty(repo, "getImportState").await
    }

    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError> {
        self.call_repo(repo, "putImportState", &state).await
    }

    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError> {
        self.call_repo_empty(repo, "getHandover").await
    }

    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError> {
        self.call_repo(repo, "putHandover", &record).await
    }

    async fn apply_compaction(
        &self,
        repo: &RepoDid,
        tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        self.call_repo(repo, "applyCompaction", &tx).await
    }

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError> {
        self.call_repo_empty(repo, "storageUsage").await
    }

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: &Sha256Digest,
        size: u64,
    ) -> Result<(), PortError> {
        self.call_repo(
            repo,
            "recordLfsObject",
            &RecordLfsObjectReq { oid: *oid, size },
        )
        .await
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        self.call_repo(
            repo,
            "lookupLfsObjects",
            &LfsOidsReq {
                oids: Cow::Borrowed(oids),
            },
        )
        .await
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.call_repo_empty(repo, "listLfsObjects").await
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        self.call_repo(
            repo,
            "deleteLfsObjects",
            &LfsOidsReq {
                oids: Cow::Borrowed(oids),
            },
        )
        .await
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        self.call_repo(
            repo,
            "stageGitSnapshot",
            &StageGitSnapshotReq {
                snapshot_key,
                include_commits,
            },
        )
        .await
    }
}
