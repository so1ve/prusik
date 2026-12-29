//! [`GitMetaReader`] and [`RepoMetaStore`] adapter over `HostBridge::repo_rpc`.

use std::sync::Arc;

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HostedRepo, ImportState, ListRecordsQuery, OutboxEntry,
    PackLocation, PackMeta, PortError, PrivateOpsPage, PushCommitResult, PushCommitTx,
    RecordCommitResult, RecordCommitTx, RefSnapshot, RepoGitSnapshot, RepoMetaStore, RepoPatch,
    SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCollection, RecordRkey, RepoDid, Sha256Digest, StorageUsage,
    Tid, UnixSeconds,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use super::{decode_envelope, encode_payload};
use crate::bridge::HostBridge;
use crate::dto::decode_b64;

/// [`GitMetaReader`] and [`RepoMetaStore`] adapter dispatching calls over
/// `HostBridge::repo_rpc`.
pub struct BridgeRepoMetaStore<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeRepoMetaStore<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        repo: &RepoDid,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self
            .bridge
            .repo_rpc(repo.as_str(), method, payload_json)
            .await?;

        decode_envelope(method, &raw)
    }

    async fn call_empty<R: DeserializeOwned>(
        &self,
        repo: &RepoDid,
        method: &str,
    ) -> Result<R, PortError> {
        let raw = self
            .bridge
            .repo_rpc(repo.as_str(), method, "{}".to_owned())
            .await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> GitMetaReader for BridgeRepoMetaStore<B> {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        Box::pin(async move { self.call_empty(repo, "listRefs").await })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        Box::pin(async move {
            self.call(repo, "lookupObjects", &json!({ "oids": oids }))
                .await
        })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "listPacks").await })
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        Box::pin(async move { self.call(repo, "getCommit", &json!({ "oid": oid })).await })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        Box::pin(async move { self.call(repo, "queryCommits", &query).await })
    }
}

impl<B: HostBridge> RepoMetaStore for BridgeRepoMetaStore<B> {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let did = repo.did.clone();
            let _: () = self.call(&did, "createRepo", &repo).await?;

            Ok(())
        })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "getRepo").await })
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async move { self.call(repo, "updateRepo", &patch).await })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call_empty(repo, "deleteRepo").await?;

            Ok(())
        })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        Box::pin(async move { self.call(repo, "commitPush", &tx).await })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        Box::pin(async move { self.call(repo, "commitRecords", &tx).await })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        Box::pin(async move {
            self.call(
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
        Box::pin(async move { self.call(repo, "listRecords", &query).await })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "allRecords").await })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "collections").await })
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "head").await })
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            let b64: Option<String> = self
                .call(repo, "exportCar", &json!({ "path_filter": path_filter }))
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
            let _: () = self.call(repo, "registerBlob", &blob).await?;

            Ok(())
        })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        Box::pin(async move {
            self.call(repo, "getBlobMeta", &json!({ "cid": cid.to_string() }))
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
            self.call(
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
            self.call(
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
            self.call(repo, "socialStanding", &json!({ "actor": actor }))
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
            self.call(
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
            self.call(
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
            self.call(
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
                .call(
                    repo,
                    "scheduleCompaction",
                    &json!({ "delay_secs": delay_secs }),
                )
                .await?;

            Ok(())
        })
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        Box::pin(async move {
            self.call(repo, "outboxPending", &json!({ "limit": limit }))
                .await
        })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(repo, "markOutboxDelivered", &json!({ "rev": rev }))
                .await?;

            Ok(())
        })
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        Box::pin(async move { self.call(repo, "upsertLease", &lease).await })
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "listLeases").await })
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call(repo, "revokeExpiredLeases", &json!({ "now": now }))
                .await
        })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "getImportState").await })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call(repo, "putImportState", &state).await?;

            Ok(())
        })
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        Box::pin(async move { self.call_empty(repo, "getHandover").await })
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call(repo, "putHandover", &record).await?;

            Ok(())
        })
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call(repo, "applyCompaction", &tx).await?;

            Ok(())
        })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        Box::pin(async move { self.call_empty(repo, "storageUsage").await })
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(
                    repo,
                    "recordLfsObject",
                    &json!({ "oid": oid.to_hex(), "size": size }),
                )
                .await?;

            Ok(())
        })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(repo, "deleteLfsObject", &json!({ "oid": oid.to_hex() }))
                .await?;

            Ok(())
        })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        Box::pin(async move { self.call_empty(repo, "exportGitSnapshot").await })
    }
}
