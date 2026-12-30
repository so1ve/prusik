//! [`GitMetaReader`] and [`RepoMetaStore`] implementation for [`BridgePorts`]
//! over `HostBridge::repo_rpc`.

use std::collections::HashMap;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx, GitMetaReader,
    HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState, ListRecordVersionsQuery,
    ListRecordsQuery, PackLocation, PackMeta, PortError, PrivateOpsPage, PushCommitResult,
    PushCommitTx, RecordCidEntry, RecordCommitResult, RecordCommitTx, RecordVersionsPage,
    RefSnapshot, RepoGitSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry,
    SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
    portable_async_trait,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds,
};
use serde::Serialize;

use super::BridgePorts;
use crate::dto::decode_b64;

#[derive(Serialize)]
struct LookupObjectsReq<'a> {
    oids: &'a [Oid],
    max_delta_depth: usize,
}

#[derive(Serialize)]
struct PrefetchCommitGraphReq<'a> {
    starts: &'a [Oid],
    stop_at: &'a [Oid],
    limit: usize,
}

#[derive(Serialize)]
struct RecordKeyReq<'a> {
    collection: &'a RecordCollection,
    rkey: &'a RecordRkey,
}

#[derive(Serialize)]
struct HistoricalRecordBlocksReq<'a> {
    cids: &'a [RecordCid],
}

#[derive(Serialize)]
struct ExportCarReq<'a> {
    path_filter: Option<&'a str>,
}

#[derive(Serialize)]
struct BlobCidReq {
    cid: String,
}

#[derive(Serialize)]
struct ListBlobsReq<'a> {
    since: Option<&'a Tid>,
    cursor: Option<&'a str>,
    limit: u32,
}

#[derive(Serialize)]
struct AdmitJtiReq<'a> {
    issuer: &'a AccountDid,
    jti: &'a str,
    expires_micros: u64,
}

#[derive(Serialize)]
struct ActorReq<'a> {
    actor: &'a AccountDid,
}

#[derive(Serialize)]
struct CollectionReq<'a> {
    collection: &'a RecordCollection,
}

#[derive(Serialize)]
struct ListPrivateOpsReq<'a> {
    since: Option<&'a Tid>,
    limit: u32,
}

#[derive(Serialize)]
struct ScheduleCompactionReq {
    delay_secs: u64,
}

#[derive(Serialize)]
struct RevReq<'a> {
    rev: &'a Tid,
}

#[derive(Serialize)]
struct NowReq {
    now: UnixSeconds,
}

#[derive(Serialize)]
struct RecordLfsObjectReq {
    oid: String,
    size: u64,
}

#[derive(Serialize)]
struct LfsOidsReq {
    oids: Vec<String>,
}

#[derive(Serialize)]
struct StageGitSnapshotReq<'a> {
    snapshot_key: &'a str,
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
                oids,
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
                starts,
                stop_at,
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

    async fn commit_push(
        &self,
        repo: &RepoDid,
        tx: PushCommitTx,
    ) -> Result<PushCommitResult, PortError> {
        self.call_repo(repo, "commitPush", &tx).await
    }

    async fn commit_records(
        &self,
        repo: &RepoDid,
        tx: RecordCommitTx,
    ) -> Result<RecordCommitResult, PortError> {
        self.call_repo(repo, "commitRecords", &tx).await
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        self.call_repo(repo, "getRecord", &RecordKeyReq { collection, rkey })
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
            &HistoricalRecordBlocksReq { cids },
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
            .call_repo(repo, "exportCar", &ExportCarReq { path_filter })
            .await?;

        b64.as_deref().map(decode_b64).transpose()
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        self.call_repo(repo, "registerBlob", &blob).await
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        self.call_repo(
            repo,
            "getBlobMeta",
            &BlobCidReq {
                cid: cid.to_string(),
            },
        )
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
                since,
                cursor,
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
                issuer,
                jti,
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
        self.call_repo(repo, "socialStanding", &ActorReq { actor })
            .await
    }

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError> {
        self.call_repo(repo, "getSocialEntry", &RecordKeyReq { collection, rkey })
            .await
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
        self.call_repo(repo, "listSocialEntries", &CollectionReq { collection })
            .await
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        self.call_repo(repo, "maxNumericSocialRkey", &CollectionReq { collection })
            .await
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        self.call_repo(repo, "listPrivateOps", &ListPrivateOpsReq { since, limit })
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
        self.call_repo(repo, "markOutboxDelivered", &RevReq { rev })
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
            &RecordLfsObjectReq {
                oid: oid.to_hex(),
                size,
            },
        )
        .await
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
        let raw: HashMap<String, u64> = self
            .call_repo(repo, "lookupLfsObjects", &LfsOidsReq { oids: hex_oids })
            .await?;
        let mut out = HashMap::with_capacity(raw.len());
        for (oid_hex, size) in raw {
            let digest = Sha256Digest::from_hex(&oid_hex).map_err(|err| {
                PortError::Corrupt(format!("invalid LFS oid in lookupLfsObjects: {err}"))
            })?;
            out.insert(digest, size);
        }

        Ok(out)
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.call_repo_empty(repo, "listLfsObjects").await
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();

        self.call_repo(repo, "deleteLfsObjects", &LfsOidsReq { oids: hex_oids })
            .await
    }

    async fn export_git_snapshot(&self, repo: &RepoDid) -> Result<RepoGitSnapshot, PortError> {
        self.call_repo_empty(repo, "exportGitSnapshot").await
    }

    fn supports_staged_indexes(&self) -> bool {
        true
    }

    async fn stage_git_snapshot_direct(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
    ) -> Result<bool, PortError> {
        self.call_repo::<_, ()>(
            repo,
            "stageGitSnapshot",
            &StageGitSnapshotReq { snapshot_key },
        )
        .await?;

        Ok(true)
    }
}
