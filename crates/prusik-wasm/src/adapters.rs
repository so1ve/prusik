//! `prusik-ports` trait adapters backed by [`HostBridge`].

use std::ops::Range;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::StatusCode;
use prusik_ports::{
    BlobListPage, BlockRecord, BoxFuture, ByteStream, Clock, CommitGraphPage, CommitGraphQuery,
    CommitHead, CommitRow, CompactionRequest, CompactionSummary, CompactionSwapTx, ComputeOffload,
    Entropy, FirehoseFrame, FirehoseHub, HandoverRecord, HeavyIngestRequest, HeavyReadRequest,
    HostedRepo, HttpClient, HttpRequest, HttpResponse, ImportState, InviteCodeRecord,
    KeyReservation, ListPage, ListRecordsQuery, MemberRecord, NotifyRegistration, ObjectMeta,
    ObjectStore, OutboxEntry, PackLocation, PackMeta, PortError, PreparedPackSummary,
    PresignRequest, PresignedUrl, PrivateOpsPage, PushCommitResult, PushCommitTx, PutOptions,
    RecordCommitResult, RecordCommitTx, RefSnapshot, RegistryStore, RemoteSyncRequest,
    RemoteSyncSummary, RepoGitSnapshot, RepoListPage, RepoMetaStore, RepoPatch, SignedAtCommit,
    SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCollection, RecordRkey, RepoDid, ServiceDid, StorageUsage, Tid,
    UnixSeconds,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;

use crate::bridge::HostBridge;
use crate::dto::{
    ComputeReadResultDto, HttpFetchRequestDto, R2StreamSpec, RpcEnvelope, decode_b64,
    deserialize_headers_json, encode_b64,
};

/// Maximum bytes read into WASM memory for ATProto blob MIME sniffing when
/// deferring the full download to Cloudflare R2 streaming.
const BLOB_SNIFF_BYTES: u64 = 512;

/// Controls whether a read-only R2 download route defers its response body to
/// zero-copy Worker streaming (`r2StreamJson`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamDeferralMode {
    None,
    AtprotoBlob,
    LfsObject,
}

/// Recorded zero-copy R2 stream target captured during a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredR2Stream {
    pub spec: R2StreamSpec,
    /// When set (ATProto `sync.getBlob`), overrides the `Content-Length` header
    /// computed from the 512-byte sniff buffer with the true object byte size.
    pub override_content_length: Option<u64>,
}

#[derive(Default)]
struct StreamDeferralState {
    last_head: Option<(String, u64)>,
    deferred: Option<DeferredR2Stream>,
}

/// [`ObjectStore`] adapter delegating to `HostBridge::r2_*`, with optional
/// zero-copy R2 stream deferral for blob & LFS downloads.
pub struct BridgeObjectStore<B> {
    bridge: Arc<B>,
    deferral_mode: StreamDeferralMode,
    state: Mutex<StreamDeferralState>,
}

impl<B: HostBridge> BridgeObjectStore<B> {
    pub fn new(bridge: Arc<B>, deferral_mode: StreamDeferralMode) -> Self {
        Self {
            bridge,
            deferral_mode,
            state: Mutex::new(StreamDeferralState::default()),
        }
    }

    pub fn take_deferred_stream(&self) -> Option<DeferredR2Stream> {
        self.state.lock().unwrap().deferred.take()
    }

    fn record_head(&self, key: &str, size: u64) {
        self.state.lock().unwrap().last_head = Some((key.to_owned(), size));
    }

    fn cached_head_size(&self, key: &str) -> Option<u64> {
        let guard = self.state.lock().unwrap();
        match &guard.last_head {
            Some((k, size)) if k == key => Some(*size),
            _ => None,
        }
    }

    fn record_deferred(&self, deferred: DeferredR2Stream) {
        self.state.lock().unwrap().deferred = Some(deferred);
    }
}

impl<B: HostBridge> ObjectStore for BridgeObjectStore<B> {
    fn head<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<ObjectMeta>, PortError>> {
        Box::pin(async move {
            let Some(json) = self.bridge.r2_head(key).await? else {
                return Ok(None);
            };
            let meta: ObjectMeta = serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid ObjectMeta JSON: {err}")))?;
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                self.record_head(key, meta.size);
            }

            Ok(Some(meta))
        })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            if self.deferral_mode == StreamDeferralMode::AtprotoBlob && key.starts_with("blobs/") {
                let Some(meta) = self.head(key).await? else {
                    return Ok(None);
                };
                if meta.size == 0 {
                    return Ok(Some(Bytes::new()));
                }
                let sniff_len = meta.size.min(BLOB_SNIFF_BYTES);
                let prefix = self.bridge.r2_get_range(key, 0, sniff_len).await?;
                self.record_deferred(DeferredR2Stream {
                    spec: R2StreamSpec {
                        key: key.to_owned(),
                        offset: None,
                        length: None,
                    },
                    override_content_length: Some(meta.size),
                });

                return Ok(Some(prefix));
            }

            self.bridge.r2_get(key).await
        })
    }

    fn get_stream<'a>(
        &'a self,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<ByteStream>, PortError>> {
        Box::pin(async move {
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                let size = match self.cached_head_size(key) {
                    Some(sz) => sz,
                    None => match self.head(key).await? {
                        Some(meta) => meta.size,
                        None => return Ok(None),
                    },
                };
                if size > 0 {
                    self.record_deferred(DeferredR2Stream {
                        spec: R2StreamSpec {
                            key: key.to_owned(),
                            offset: None,
                            length: None,
                        },
                        override_content_length: None,
                    });
                }
                let empty: ByteStream = Box::pin(futures::stream::empty());

                return Ok(Some(empty));
            }
            let Some(bytes) = self.get(key).await? else {
                return Ok(None);
            };
            let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));

            Ok(Some(stream))
        })
    }

    fn get_range<'a>(
        &'a self,
        key: &'a str,
        range: Range<u64>,
    ) -> BoxFuture<'a, Result<Bytes, PortError>> {
        Box::pin(async move {
            if range.end <= range.start {
                return Ok(Bytes::new());
            }
            if self.deferral_mode == StreamDeferralMode::LfsObject && key.starts_with("lfs/") {
                self.record_deferred(DeferredR2Stream {
                    spec: R2StreamSpec {
                        key: key.to_owned(),
                        offset: Some(range.start),
                        length: Some(range.end - range.start),
                    },
                    override_content_length: None,
                });

                return Ok(Bytes::new());
            }

            self.bridge.r2_get_range(key, range.start, range.end).await
        })
    }

    fn put<'a>(
        &'a self,
        key: &'a str,
        body: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let opts_json = serde_json::to_string(&opts)
                .map_err(|err| PortError::Internal(format!("serialize PutOptions: {err}")))?;

            self.bridge.r2_put(key, body, opts_json).await
        })
    }

    fn delete_batch<'a>(&'a self, keys: &'a [String]) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            if keys.is_empty() {
                return Ok(());
            }
            let keys_json = serde_json::to_string(keys)
                .map_err(|err| PortError::Internal(format!("serialize delete keys: {err}")))?;

            self.bridge.r2_delete_batch(keys_json).await
        })
    }

    fn list<'a>(
        &'a self,
        prefix: &'a str,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<ListPage, PortError>> {
        Box::pin(async move {
            let json = self.bridge.r2_list(prefix, cursor, limit).await?;

            serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid ListPage JSON: {err}")))
        })
    }

    fn presign<'a>(
        &'a self,
        req: PresignRequest,
    ) -> BoxFuture<'a, Result<Option<PresignedUrl>, PortError>> {
        Box::pin(async move {
            let req_json = serde_json::to_string(&req)
                .map_err(|err| PortError::Internal(format!("serialize PresignRequest: {err}")))?;
            let Some(json) = self.bridge.r2_presign(req_json).await? else {
                return Ok(None);
            };
            let presigned: PresignedUrl = serde_json::from_str(&json)
                .map_err(|err| PortError::Corrupt(format!("invalid PresignedUrl JSON: {err}")))?;

            Ok(Some(presigned))
        })
    }
}

fn encode_payload<P: Serialize>(method: &str, payload: &P) -> Result<String, PortError> {
    serde_json::to_string(payload)
        .map_err(|err| PortError::Internal(format!("failed to serialize {method} payload: {err}")))
}

fn decode_envelope<T: DeserializeOwned>(method: &str, raw: &str) -> Result<T, PortError> {
    let envelope: RpcEnvelope<T> = serde_json::from_str(raw)
        .map_err(|err| PortError::Corrupt(format!("invalid RPC envelope from {method}: {err}")))?;

    envelope.into_result()
}

/// [`RepoMetaStore`] adapter dispatching calls over `HostBridge::repo_rpc`.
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

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        Box::pin(async move {
            let registry = BridgeRegistryStore::new(Arc::clone(&self.bridge));
            let mut cursor: Option<String> = None;
            let mut out = Vec::new();
            loop {
                let page = registry.list_repos(cursor.as_deref(), 200).await?;
                for repo in page.repos {
                    if let Some(signed) = self.head(&repo.did).await? {
                        out.push((repo.did, signed.head));
                    }
                }
                match page.next_cursor {
                    Some(next) if Some(&next) != cursor.as_ref() => cursor = Some(next),
                    _ => break,
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));

            Ok(out)
        })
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
        oid: &'a str,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(
                    repo,
                    "recordLfsObject",
                    &json!({ "oid": oid, "size": size }),
                )
                .await?;

            Ok(())
        })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(repo, "deleteLfsObject", &json!({ "oid": oid }))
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

/// [`RegistryStore`] adapter dispatching calls over `HostBridge::registry_rpc`.
pub struct BridgeRegistryStore<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeRegistryStore<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.registry_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.registry_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> RegistryStore for BridgeRegistryStore<B> {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move { self.call("getRepo", &json!({ "did": did })).await })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        Box::pin(async move {
            self.call(
                "getRepoByName",
                &json!({ "owner": owner, "name_or_rkey": name_or_rkey }),
            )
            .await
        })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        Box::pin(async move {
            self.call("listRepos", &json!({ "cursor": cursor, "limit": limit }))
                .await
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("registerRepo", &repo).await?;

            Ok(())
        })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        Box::pin(async move {
            self.call("updateRepo", &json!({ "did": did, "patch": patch }))
                .await
        })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("deleteRepo", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isDeleted", &json!({ "did": did })).await })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            self.call(
                "admitKnotJti",
                &json!({ "issuer": issuer, "jti": jti, "expires_micros": expires_micros }),
            )
            .await
        })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("createInviteCode", &record).await?;

            Ok(())
        })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        Box::pin(async move {
            self.call(
                "redeemInviteCode",
                &json!({ "code": code, "redeemed_by": redeemed_by, "now": now }),
            )
            .await
        })
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listInviteCodes").await })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("addMember", &member).await?;

            Ok(())
        })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("removeMember", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isMember", &json!({ "did": did })).await })
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listMembers").await })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("blockAccount", &record).await?;

            Ok(())
        })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("unblockAccount", &json!({ "did": did })).await?;

            Ok(())
        })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("isBlocked", &json!({ "did": did })).await })
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        Box::pin(async move { self.call_empty("listBlocked").await })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self.call("putReservation", &reservation).await?;

            Ok(())
        })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async move {
            self.call(
                "takeReservation",
                &json!({ "repo_did": repo_did, "owner": owner, "now": now }),
            )
            .await
        })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        Box::pin(async move {
            self.call(
                "getReservation",
                &json!({ "repo_did": repo_did, "now": now }),
            )
            .await
        })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move { self.call("registerNotify", &registration).await })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        Box::pin(async move {
            self.call("listNotifyTargets", &json!({ "service": service }))
                .await
        })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        Box::pin(async move {
            self.call("ownerStorageBytes", &json!({ "owner": owner }))
                .await
        })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let _: () = self
                .call(
                    "updateRepoStorageBytes",
                    &json!({ "repo": repo, "total_bytes": total_bytes }),
                )
                .await?;

            Ok(())
        })
    }
}

/// [`ComputeOffload`] adapter dispatching calls over `HostBridge::compute_rpc`.
pub struct BridgeComputeOffload<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeComputeOffload<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.compute_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> ComputeOffload for BridgeComputeOffload<B> {
    fn ingest_heavy_pack<'a>(
        &'a self,
        req: HeavyIngestRequest,
    ) -> BoxFuture<'a, Result<PreparedPackSummary, PortError>> {
        Box::pin(async move { self.call("ingestHeavyPack", &req).await })
    }

    fn run_compaction<'a>(
        &'a self,
        req: CompactionRequest,
    ) -> BoxFuture<'a, Result<CompactionSummary, PortError>> {
        Box::pin(async move { self.call("runCompaction", &req).await })
    }

    fn run_heavy_read<'a>(
        &'a self,
        req: HeavyReadRequest,
    ) -> BoxFuture<'a, Result<ByteStream, PortError>> {
        Box::pin(async move {
            let dto: ComputeReadResultDto = self.call("runHeavyRead", &req).await?;
            let bytes = decode_b64(&dto.body_b64)?;
            let stream: ByteStream = Box::pin(futures::stream::once(async move { Ok(bytes) }));

            Ok(stream)
        })
    }

    fn run_remote_sync<'a>(
        &'a self,
        req: RemoteSyncRequest,
    ) -> BoxFuture<'a, Result<RemoteSyncSummary, PortError>> {
        Box::pin(async move { self.call("runRemoteSync", &req).await })
    }
}

/// [`FirehoseHub`] adapter dispatching calls over `HostBridge::firehose_rpc`.
pub struct BridgeFirehoseHub<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeFirehoseHub<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }

    async fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: &P,
    ) -> Result<R, PortError> {
        let payload_json = encode_payload(method, payload)?;
        let raw = self.bridge.firehose_rpc(method, payload_json).await?;

        decode_envelope(method, &raw)
    }

    async fn call_empty<R: DeserializeOwned>(&self, method: &str) -> Result<R, PortError> {
        let raw = self.bridge.firehose_rpc(method, "{}".to_owned()).await?;

        decode_envelope(method, &raw)
    }
}

impl<B: HostBridge> FirehoseHub for BridgeFirehoseHub<B> {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        Box::pin(async move {
            self.call(
                "deliverPublicFrame",
                &json!({ "repo_did": repo, "rev": rev, "frame_b64": encode_b64(&frame) }),
            )
            .await
        })
    }

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        Box::pin(async move { self.call_empty("latestSeq").await })
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        Box::pin(async move { self.call_empty("oldestSeq").await })
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        Box::pin(async move {
            self.call(
                "replayFrames",
                &json!({ "after_seq": after_seq, "limit": limit }),
            )
            .await
        })
    }
}

/// [`HttpClient`] adapter dispatching outbound requests over
/// `HostBridge::http_fetch`.
pub struct BridgeHttpClient<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeHttpClient<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> HttpClient for BridgeHttpClient<B> {
    fn execute<'a>(&'a self, req: HttpRequest) -> BoxFuture<'a, Result<HttpResponse, PortError>> {
        Box::pin(async move {
            let headers: Vec<(String, String)> = req
                .headers
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|s| (k.as_str().to_owned(), s.to_owned()))
                })
                .collect();
            let has_body = req.body.is_some();
            let body = req.body.unwrap_or_default();
            let req_dto = HttpFetchRequestDto {
                method: req.method.as_str().to_owned(),
                url: req.url.to_string(),
                headers,
                has_body,
            };
            let req_json = serde_json::to_string(&req_dto)
                .map_err(|err| PortError::Internal(format!("serialize HttpRequest: {err}")))?;
            let raw = self.bridge.http_fetch(req_json, body).await?;
            let status = StatusCode::from_u16(raw.status).map_err(|err| {
                PortError::Corrupt(format!("invalid HTTP status {}: {err}", raw.status))
            })?;
            let resp_headers = deserialize_headers_json(&raw.headers_json)?;

            Ok(HttpResponse {
                status,
                headers: resp_headers,
                body: raw.body,
            })
        })
    }
}

/// [`Clock`] adapter backed by `HostBridge::now_unix_micros`.
pub struct BridgeClock<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeClock<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> Clock for BridgeClock<B> {
    fn now_unix_micros(&self) -> u64 {
        self.bridge.now_unix_micros()
    }
}

/// [`Entropy`] adapter backed by `HostBridge::random_bytes`.
pub struct BridgeEntropy<B> {
    bridge: Arc<B>,
}

impl<B: HostBridge> BridgeEntropy<B> {
    pub fn new(bridge: Arc<B>) -> Self {
        Self { bridge }
    }
}

impl<B: HostBridge> Entropy for BridgeEntropy<B> {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), PortError> {
        self.bridge.random_bytes(dest)
    }
}
