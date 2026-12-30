//! [`GitMetaReader`] and [`RepoMetaStore`] implementation for [`BridgePorts`]
//! over `HostBridge::repo_rpc`.

use std::collections::HashMap;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, PackLocation, PackMeta, PortError, PrivateOpsPage,
    PushCommitResult, PushCommitTx, RecordCidEntry, RecordCommitResult, RecordCommitTx,
    RecordVersionsPage, RefSnapshot, RepoGitSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit,
    SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds,
};
use serde_json::json;

use super::BridgePorts;
use crate::dto::decode_b64;

impl GitMetaReader for BridgePorts {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listRefs").await })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
        max_delta_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "lookupObjects",
                &json!({ "oids": oids, "max_delta_depth": max_delta_depth }),
            )
            .await
        })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listPacks").await })
    }

    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listPackHeaders").await })
    }

    fn prefetch_commit_graph<'a>(
        &'a self,
        repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "prefetchCommitGraph",
                &json!({ "starts": starts, "stop_at": stop_at, "limit": limit }),
            )
            .await
        })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        Box::pin(async move { self.call_repo(repo, "queryCommits", &query).await })
    }
}

impl RepoMetaStore for BridgePorts {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let did = repo.did.clone();
            let _: () = self.call_repo(&did, "createRepo", &repo).await?;

            Ok(())
        })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "getRepo").await })
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async move { self.call_repo(repo, "updateRepo", &patch).await })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_repo_empty(repo, "deleteRepo").await?;

            Ok(())
        })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        Box::pin(async move { self.call_repo(repo, "commitPush", &tx).await })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        Box::pin(async move { self.call_repo(repo, "commitRecords", &tx).await })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "getRecord",
                &json!({ "collection": collection, "rkey": rkey }),
            )
            .await
        })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async move { self.call_repo(repo, "listRecords", &query).await })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "allRecords").await })
    }

    fn list_record_cids<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCidEntry>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listRecordCids").await })
    }

    fn list_record_versions<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordVersionsQuery,
    ) -> BoxFuture<'a, Result<RecordVersionsPage, PortError>> {
        Box::pin(async move { self.call_repo(repo, "listRecordVersions", &query).await })
    }

    fn historical_record_blocks<'a>(
        &'a self,
        repo: &'a RepoDid,
        cids: &'a [RecordCid],
    ) -> BoxFuture<'a, Result<Vec<HistoricalRecordBlock>, PortError>> {
        Box::pin(async move {
            self.call_repo(repo, "historicalRecordBlocks", &json!({ "cids": cids }))
                .await
        })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "collections").await })
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "head").await })
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let b64: Option<String> = self
                .call_repo(repo, "exportCar", &json!({ "path_filter": path_filter }))
                .await?;

            b64.as_deref().map(decode_b64).transpose()
        })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_repo(repo, "registerBlob", &blob).await?;

            Ok(())
        })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        Box::pin(async move {
            self.call_repo(repo, "getBlobMeta", &json!({ "cid": cid.to_string() }))
                .await
        })
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "listBlobs",
                &json!({ "since": since, "cursor": cursor, "limit": limit }),
            )
            .await
        })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "admitJti",
                &json!({ "issuer": issuer, "jti": jti, "expires_micros": expires_micros }),
            )
            .await
        })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        Box::pin(async move {
            self.call_repo(repo, "socialStanding", &json!({ "actor": actor }))
                .await
        })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "getSocialEntry",
                &json!({ "collection": collection, "rkey": rkey }),
            )
            .await
        })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "listSocialEntries",
                &json!({ "collection": collection }),
            )
            .await
        })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        Box::pin(async move {
            self.call_repo(
                repo,
                "listPrivateOps",
                &json!({ "since": since, "limit": limit }),
            )
            .await
        })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_repo(
                    repo,
                    "scheduleCompaction",
                    &json!({ "delay_secs": delay_secs }),
                )
                .await?;

            Ok(())
        })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_repo(repo, "markOutboxDelivered", &json!({ "rev": rev }))
                .await?;

            Ok(())
        })
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        Box::pin(async move { self.call_repo(repo, "upsertLease", &lease).await })
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listLeases").await })
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call_repo(repo, "revokeExpiredLeases", &json!({ "now": now }))
                .await
        })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "getImportState").await })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_repo(repo, "putImportState", &state).await?;

            Ok(())
        })
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "getHandover").await })
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_repo(repo, "putHandover", &record).await?;

            Ok(())
        })
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_repo(repo, "applyCompaction", &tx).await?;

            Ok(())
        })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "storageUsage").await })
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call_repo(
                    repo,
                    "recordLfsObject",
                    &json!({ "oid": oid.to_hex(), "size": size }),
                )
                .await?;

            Ok(())
        })
    }

    fn lookup_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<HashMap<Sha256Digest, u64>, PortError>> {
        Box::pin(async move {
            let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
            let raw: HashMap<String, u64> = self
                .call_repo(repo, "lookupLfsObjects", &json!({ "oids": hex_oids }))
                .await?;
            let mut out = HashMap::with_capacity(raw.len());
            for (oid_hex, size) in raw {
                let digest = Sha256Digest::from_hex(&oid_hex).map_err(|err| {
                    PortError::Corrupt(format!("invalid LFS oid in lookupLfsObjects: {err}"))
                })?;
                out.insert(digest, size);
            }

            Ok(out)
        })
    }

    fn list_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredLfsObject>, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "listLfsObjects").await })
    }

    fn delete_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();

            self.call_repo(repo, "deleteLfsObjects", &json!({ "oids": hex_oids }))
                .await
        })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        Box::pin(async move { self.call_repo_empty(repo, "exportGitSnapshot").await })
    }
}
