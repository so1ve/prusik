use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures::executor::block_on;
use http::{HeaderMap, StatusCode, header};
use prusik_git::{
    CompactionPolicy, format_ls_refs_response, format_v2_fetch_response, parse_upload_pack_request,
    write_str,
};
use prusik_ports::{
    BlobListPage, Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionRequest,
    CompactionSummary, CompactionSwapTx, ComputeOffload, GitMetaReader, HandoverRecord,
    HeavyIngestRequest, HistoricalRecordBlock, HostedRepo, HttpClient, HttpResponse, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, LocalForkRequest, ObjectStore,
    OffloadedReceivePackResult, PackLocation, PackMeta, PortError, PreparedPackSummary,
    PrivateOpsPage, PushCommitResult, PushCommitTx, PutOptions, ReceivePackCaps, RecordCidEntry,
    RecordCommitResult, RecordCommitTx, RecordVersionsPage, RefSnapshot, RefUpdate,
    RejectedRefCommand, RemoteSyncRequest, RemoteSyncSummary, RepoGitSnapshot, RepoMetaStore,
    RepoPatch, ReportStatusMode, STAGED_INDEX_SPILL_THRESHOLD, SignedAtCommit, SocialIndexEntry,
    SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
    decode_staged_pack_index_ndjson, encode_staged_pack_index_ndjson, portable_async_trait,
    staged_index_key,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ObjectFormat, ObjectKind, Oid, PackLimits, RecordCid,
    RecordCollection, RecordRkey, RefName, RefTransition, RepoDid, Sha256Digest, StorageUsage, Tid,
    UnixSeconds,
};
use serde_json::json;

use crate::CoreRequest;
use crate::domain::compute::{self, ComputeContext};
use crate::tests::harness::{
    CustomStores, Harness, ManualClock, MemMeta, MemObjects, MemRegistry, MockHttp, SeededEntropy,
    body_bytes, build_receive_pack_body, compute_object_oid, json_body, make_commit, make_tree,
    write_pack_from_objects,
};
use crate::transport::transfer;

struct StagedIndexAwareMeta {
    inner: Arc<MemMeta>,
    objects: Arc<MemObjects>,
    supports_staged: AtomicBool,
    direct_snapshot: AtomicBool,
    fail_commit_push: AtomicBool,
    fail_apply_compaction: AtomicBool,
    direct_snapshot_calls: AtomicUsize,
    export_snapshot_calls: AtomicUsize,
    commit_push_seen: Mutex<Vec<(Option<String>, usize, usize)>>,
    apply_compaction_seen: Mutex<Vec<(Option<String>, usize)>>,
}

impl StagedIndexAwareMeta {
    fn new(inner: Arc<MemMeta>, objects: Arc<MemObjects>, supports_staged: bool) -> Arc<Self> {
        Arc::new(Self {
            inner,
            objects,
            supports_staged: AtomicBool::new(supports_staged),
            direct_snapshot: AtomicBool::new(false),
            fail_commit_push: AtomicBool::new(false),
            fail_apply_compaction: AtomicBool::new(false),
            direct_snapshot_calls: AtomicUsize::new(0),
            export_snapshot_calls: AtomicUsize::new(0),
            commit_push_seen: Mutex::new(Vec::new()),
            apply_compaction_seen: Mutex::new(Vec::new()),
        })
    }

    fn set_direct_snapshot(&self, enabled: bool) {
        self.direct_snapshot.store(enabled, Ordering::SeqCst);
    }

    fn set_fail_commit_push(&self, fail: bool) {
        self.fail_commit_push.store(fail, Ordering::SeqCst);
    }

    fn set_fail_apply_compaction(&self, fail: bool) {
        self.fail_apply_compaction.store(fail, Ordering::SeqCst);
    }

    fn take_commit_push_seen(&self) -> Vec<(Option<String>, usize, usize)> {
        std::mem::take(&mut *self.commit_push_seen.lock().unwrap())
    }

    fn take_apply_compaction_seen(&self) -> Vec<(Option<String>, usize)> {
        std::mem::take(&mut *self.apply_compaction_seen.lock().unwrap())
    }
}

#[portable_async_trait]
impl GitMetaReader for StagedIndexAwareMeta {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.inner.list_refs(repo).await
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.inner.lookup_objects(repo, oids, max_delta_depth).await
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.inner.list_packs(repo).await
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.inner.list_pack_headers(repo).await
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        self.inner
            .prefetch_commit_graph(repo, starts, stop_at, limit)
            .await
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        self.inner.query_commits(repo, query).await
    }
}

#[portable_async_trait]
impl RepoMetaStore for StagedIndexAwareMeta {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.inner.create_repo(repo).await
    }

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.inner.get_repo(repo).await
    }

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.inner.update_repo(repo, patch).await
    }

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        self.inner.delete_repo(repo).await
    }

    async fn commit_push(
        &self,
        repo: &RepoDid,
        mut tx: PushCommitTx,
    ) -> Result<PushCommitResult, PortError> {
        self.commit_push_seen.lock().unwrap().push((
            tx.index_key.clone(),
            tx.objects.len(),
            tx.commits.len(),
        ));
        if self.fail_commit_push.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected commit_push failure".into(),
            ));
        }
        if self.supports_staged.load(Ordering::SeqCst)
            && let Some(key) = tx.index_key.take()
        {
            let pack_id = tx
                .pack
                .as_ref()
                .map(|p| p.pack_id.as_str())
                .ok_or_else(|| PortError::InvalidInput("index_key without pack".into()))?;
            let bytes = self
                .objects
                .get(&key)
                .await?
                .ok_or(PortError::NotFound(key))?;
            let (objects, commits) = decode_staged_pack_index_ndjson(pack_id, &bytes)?;
            tx.objects = objects;
            tx.commits = commits;
        }
        self.inner.commit_push(repo, tx).await
    }

    async fn commit_records(
        &self,
        repo: &RepoDid,
        tx: RecordCommitTx,
    ) -> Result<RecordCommitResult, PortError> {
        self.inner.commit_records(repo, tx).await
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        self.inner.record(repo, collection, rkey).await
    }

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError> {
        self.inner.list_records(repo, query).await
    }

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError> {
        self.inner.all_records(repo).await
    }

    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError> {
        self.inner.list_record_cids(repo).await
    }

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError> {
        self.inner.list_record_versions(repo, query).await
    }

    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError> {
        self.inner.historical_record_blocks(repo, cids).await
    }

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError> {
        self.inner.collections(repo).await
    }

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError> {
        self.inner.head(repo).await
    }

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError> {
        self.inner.export_car(repo, path_filter).await
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        self.inner.register_blob(repo, blob).await
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        self.inner.get_blob_meta(repo, cid).await
    }

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError> {
        self.inner.list_blobs(repo, since, cursor, limit).await
    }

    async fn admit_jti(
        &self,
        repo: &RepoDid,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        self.inner
            .admit_jti(repo, issuer, jti, expires_micros)
            .await
    }

    async fn social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> Result<SocialStanding, PortError> {
        self.inner.social_standing(repo, actor).await
    }

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError> {
        self.inner.get_social_entry(repo, collection, rkey).await
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
        self.inner.list_social_entries(repo, collection).await
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        self.inner.max_numeric_social_rkey(repo, collection).await
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        self.inner.list_private_ops(repo, since, limit).await
    }

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError> {
        self.inner.schedule_compaction(repo, delay_secs).await
    }

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: &Tid) -> Result<(), PortError> {
        self.inner.mark_outbox_delivered(repo, rev).await
    }

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError> {
        self.inner.upsert_lease(repo, lease).await
    }

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError> {
        self.inner.list_leases(repo).await
    }

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError> {
        self.inner.revoke_expired_leases(repo, now).await
    }

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError> {
        self.inner.get_import_state(repo).await
    }

    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError> {
        self.inner.put_import_state(repo, state).await
    }

    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError> {
        self.inner.get_handover(repo).await
    }

    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError> {
        self.inner.put_handover(repo, record).await
    }

    async fn apply_compaction(
        &self,
        repo: &RepoDid,
        mut tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        self.apply_compaction_seen
            .lock()
            .unwrap()
            .push((tx.index_key.clone(), tx.new_objects.len()));
        if self.fail_apply_compaction.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected apply_compaction failure".into(),
            ));
        }
        if self.supports_staged.load(Ordering::SeqCst)
            && let Some(key) = tx.index_key.take()
        {
            let bytes = self
                .objects
                .get(&key)
                .await?
                .ok_or(PortError::NotFound(key))?;
            let (new_objects, _) = decode_staged_pack_index_ndjson(&tx.new_pack.pack_id, &bytes)?;
            tx.new_objects = new_objects;
        }
        self.inner.apply_compaction(repo, tx).await
    }

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError> {
        self.inner.storage_usage(repo).await
    }

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: &Sha256Digest,
        size: u64,
    ) -> Result<(), PortError> {
        self.inner.record_lfs_object(repo, oid, size).await
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        self.inner.lookup_lfs_objects(repo, oids).await
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.inner.list_lfs_objects(repo).await
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        self.inner.delete_lfs_objects(repo, oids).await
    }

    async fn export_git_snapshot(&self, repo: &RepoDid) -> Result<RepoGitSnapshot, PortError> {
        self.export_snapshot_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.export_git_snapshot(repo).await
    }

    fn supports_staged_indexes(&self) -> bool {
        self.supports_staged.load(Ordering::SeqCst)
    }

    async fn stage_git_snapshot_direct(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
    ) -> Result<bool, PortError> {
        self.direct_snapshot_calls.fetch_add(1, Ordering::SeqCst);
        if !self.direct_snapshot.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let snapshot = self.inner.export_git_snapshot(repo).await?;
        let bytes = serde_json::to_vec(&snapshot)
            .map_err(|err| PortError::Internal(format!("snapshot encode: {err}")))?;
        self.objects
            .put(
                snapshot_key,
                Bytes::from(bytes),
                PutOptions {
                    content_type: Some("application/json".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await?;
        Ok(true)
    }
}

struct RecordingOffload {
    objects: Arc<MemObjects>,
    http: Arc<MockHttp>,
    clock: Arc<ManualClock>,
    last_remote_sync_index_key: Mutex<Option<String>>,
    last_compact_index_key: Mutex<Option<String>>,
    last_ingest_index_key: Mutex<Option<String>>,
}

impl RecordingOffload {
    fn new(objects: Arc<MemObjects>, http: Arc<MockHttp>, clock: Arc<ManualClock>) -> Arc<Self> {
        Arc::new(Self {
            objects,
            http,
            clock,
            last_remote_sync_index_key: Mutex::new(None),
            last_compact_index_key: Mutex::new(None),
            last_ingest_index_key: Mutex::new(None),
        })
    }

    fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            meta: None,
            registry: None,
            http: Arc::clone(&self.http) as Arc<dyn HttpClient>,
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            entropy: Arc::new(SeededEntropy::new(77)),
            compaction_policy: CompactionPolicy::default(),
            pack_limits: PackLimits::native_default(),
        }
    }
}

#[portable_async_trait]
impl ComputeOffload for RecordingOffload {
    async fn ingest_heavy_pack(
        &self,
        req: HeavyIngestRequest,
    ) -> Result<PreparedPackSummary, PortError> {
        let summary = compute::execute_ingest_pack(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_ingest_index_key.lock().unwrap() = summary.index_key.clone();
        Ok(summary)
    }

    async fn run_compaction(&self, req: CompactionRequest) -> Result<CompactionSummary, PortError> {
        let summary = compute::execute_compact(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_compact_index_key.lock().unwrap() =
            summary.swap_tx.as_ref().and_then(|tx| tx.index_key.clone());
        Ok(summary)
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        let summary = compute::execute_remote_sync(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_remote_sync_index_key.lock().unwrap() =
            summary.pack.as_ref().and_then(|p| p.index_key.clone());
        Ok(summary)
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        compute::execute_local_fork(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))
    }
}

struct LargePackFixture {
    commit_oid: Oid,
    first_blob_oid: Oid,
    last_blob_oid: Oid,
    total_objects: usize,
    pack_bytes: Bytes,
}

fn build_large_pack_fixture(blob_count: usize) -> LargePackFixture {
    let format = ObjectFormat::Sha1;
    let mut blobs: Vec<(String, Vec<u8>, Oid)> = Vec::with_capacity(blob_count);
    for i in 0..blob_count {
        let name = format!("f{i:04}.txt");
        let content = format!("blob-{i:04}\n").into_bytes();
        let oid = compute_object_oid(format, ObjectKind::Blob, &content);
        blobs.push((name, content, oid));
    }

    let tree_entries: Vec<(&str, &str, Oid)> = blobs
        .iter()
        .map(|(name, _, oid)| ("100644", name.as_str(), *oid))
        .collect();
    let tree_bytes = make_tree(&tree_entries);
    let tree_oid = compute_object_oid(format, ObjectKind::Tree, &tree_bytes);

    let commit_bytes = make_commit(tree_oid, &[], 1_780_000_000, "large pack commit\n");
    let commit_oid = compute_object_oid(format, ObjectKind::Commit, &commit_bytes);

    let mut pack_entries: Vec<(ObjectKind, &[u8])> = Vec::with_capacity(blob_count + 2);
    for (_, content, _) in &blobs {
        pack_entries.push((ObjectKind::Blob, content.as_slice()));
    }
    pack_entries.push((ObjectKind::Tree, tree_bytes.as_slice()));
    pack_entries.push((ObjectKind::Commit, commit_bytes.as_slice()));

    let (pack_bytes, _) = write_pack_from_objects(format, &pack_entries);
    let first_blob_oid = blobs.first().unwrap().2;
    let last_blob_oid = blobs.last().unwrap().2;

    LargePackFixture {
        commit_oid,
        first_blob_oid,
        last_blob_oid,
        total_objects: blob_count + 2,
        pack_bytes,
    }
}

fn install_mock_git_remote(http: &MockHttp, host: &str, tip: Oid, pack_bytes: Bytes) {
    let host_owned = host.to_owned();
    http.set_handler(move |req| {
        if req.url.host_str() != Some(host_owned.as_str()) {
            return None;
        }
        if req.url.path().ends_with("/info/refs") {
            let mut body = Vec::new();
            write_str(&mut body, "# service=git-upload-pack\n").unwrap();
            body.extend_from_slice(b"0000");
            write_str(&mut body, "version 2\n").unwrap();
            write_str(&mut body, "agent=git/test-spilled\n").unwrap();
            write_str(&mut body, "ls-refs\n").unwrap();
            write_str(&mut body, "fetch=shallow filter\n").unwrap();
            write_str(&mut body, "object-format=sha1\n").unwrap();
            body.extend_from_slice(b"0000");
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        if req.url.path().ends_with("/git-upload-pack") {
            let parsed =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), ObjectFormat::Sha1)
                    .unwrap();
            let reply = match parsed {
                prusik_git::UploadPackRequest::V2LsRefs(ls_req) => {
                    let mut refs = std::collections::BTreeMap::new();
                    refs.insert(RefName::new("refs/heads/main").unwrap(), tip);
                    format_ls_refs_response(
                        &ls_req,
                        &RefSnapshot {
                            default_branch: BranchName::new("main").unwrap(),
                            refs,
                        },
                        &std::collections::BTreeMap::new(),
                    )
                }
                prusik_git::UploadPackRequest::V2Fetch(fetch_req) => format_v2_fetch_response(
                    &prusik_git::V2FetchResponseOpts {
                        emit_acks_ready: false,
                        common_haves: &[],
                        shallow: &[],
                        unshallow: &[],
                        sideband_all: fetch_req.sideband_all,
                        no_progress: fetch_req.no_progress,
                        progress_messages: &[],
                    },
                    &pack_bytes,
                ),
                other => panic!("unexpected upload-pack request: {other:?}"),
            };
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(reply),
            }));
        }
        None
    });
}

fn build_harness(
    supports_staged: bool,
    worker_http: Arc<MockHttp>,
) -> (
    Harness,
    Arc<StagedIndexAwareMeta>,
    Arc<RecordingOffload>,
    Arc<MemObjects>,
) {
    let now_secs = 1_780_309_900i64;
    let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
    let objects = Arc::new(MemObjects::new());
    let inner_meta = Arc::new(MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let meta_wrapper = StagedIndexAwareMeta::new(
        Arc::clone(&inner_meta),
        Arc::clone(&objects),
        supports_staged,
    );
    let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
    let offload = RecordingOffload::new(Arc::clone(&objects), worker_http, Arc::clone(&clock));
    let offload_for_cfg = Arc::clone(&offload);
    let h = Harness::with_custom_stores(
        CustomStores {
            clock,
            now_secs,
            objects: Arc::clone(&objects),
            object_store: Arc::clone(&objects) as Arc<dyn ObjectStore>,
            meta: inner_meta,
            meta_store: Arc::clone(&meta_wrapper) as Arc<dyn RepoMetaStore>,
            registry,
        },
        move |cfg| {
            cfg.compute_offload = Some(offload_for_cfg as Arc<dyn ComputeOffload>);
            cfg.compute_offload_threshold_bytes = 1;
        },
    );
    (h, meta_wrapper, offload, objects)
}

#[test]
fn stage_git_snapshot_honors_direct_staging_and_falls_back() {
    block_on(async {
        let worker_http = Arc::new(MockHttp::new());
        let (h, meta_wrapper, _, objects) = build_harness(false, worker_http);
        let repo_did_str = h.create_repo("snap-direct", false, "sd-create").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        // 1. Direct snapshot staging returns `true`: ZERO `export_git_snapshot`
        //    RPCs occur, and the snapshot object is written straight to R2.
        meta_wrapper.set_direct_snapshot(true);
        let direct_key = compute::stage_git_snapshot(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(direct_key.starts_with(&format!("staging/snapshots/{repo_did}/")));
        assert_eq!(meta_wrapper.direct_snapshot_calls.load(Ordering::SeqCst), 1);
        assert_eq!(meta_wrapper.export_snapshot_calls.load(Ordering::SeqCst), 0);
        let direct_bytes = objects.get(&direct_key).await.unwrap().unwrap();
        let direct_snap: RepoGitSnapshot = serde_json::from_slice(&direct_bytes).unwrap();
        assert_eq!(direct_snap.object_format, ObjectFormat::Sha1);

        // 2. Direct snapshot staging returns `false`: falls back cleanly to
        //    `export_git_snapshot` + `objects.put`.
        meta_wrapper.set_direct_snapshot(false);
        let fallback_key = compute::stage_git_snapshot(&h.service, &repo_did)
            .await
            .unwrap();
        assert!(fallback_key.starts_with(&format!("staging/snapshots/{repo_did}/")));
        assert_ne!(fallback_key, direct_key);
        assert_eq!(meta_wrapper.direct_snapshot_calls.load(Ordering::SeqCst), 2);
        assert_eq!(meta_wrapper.export_snapshot_calls.load(Ordering::SeqCst), 1);
        let fallback_bytes = objects.get(&fallback_key).await.unwrap().unwrap();
        let fallback_snap: RepoGitSnapshot = serde_json::from_slice(&fallback_bytes).unwrap();
        assert_eq!(fallback_snap, direct_snap);
    });
}

#[test]
fn spilled_remote_sync_and_compaction_resolve_on_native_and_clean_up_on_success_and_error() {
    block_on(async {
        let fixture = build_large_pack_fixture(STAGED_INDEX_SPILL_THRESHOLD);
        assert!(fixture.total_objects > STAGED_INDEX_SPILL_THRESHOLD);

        let worker_http = Arc::new(MockHttp::new());
        install_mock_git_remote(
            &worker_http,
            "large.native.example",
            fixture.commit_oid,
            fixture.pack_bytes.clone(),
        );
        let (h, meta_wrapper, offload, objects) = build_harness(false, Arc::clone(&worker_http));

        // 1. Remote sync spills > 2000 objects to R2 NDJSON, native store
        //    resolves `index_key` before `commit_push`, and `staging/indexes/`
        //    is cleaned up.
        let cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-native-import",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.native.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "native-import-ok",
            )
            .await;
        assert_eq!(cr.status, StatusCode::OK);
        let repo_did_str = json_body(&cr)["did"].as_str().unwrap().to_owned();
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let spilled_sync_key = offload
            .last_remote_sync_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("execute_remote_sync must spill index_key above threshold");
        assert!(spilled_sync_key.starts_with(&format!("staging/indexes/{repo_did}/")));

        let push_calls = meta_wrapper.take_commit_push_seen();
        assert_eq!(push_calls.len(), 1);
        assert_eq!(
            push_calls[0].0, None,
            "native store must receive index_key: None"
        );
        assert_eq!(push_calls[0].1, fixture.total_objects);
        assert_eq!(push_calls[0].2, 1);

        let refs = h.meta.list_refs(&repo_did).await.unwrap();
        assert_eq!(
            refs.refs.get(&RefName::new("refs/heads/main").unwrap()),
            Some(&fixture.commit_oid)
        );
        let looked_up = h
            .meta
            .lookup_objects(
                &repo_did,
                &[
                    fixture.commit_oid,
                    fixture.first_blob_oid,
                    fixture.last_blob_oid,
                ],
                0,
            )
            .await
            .unwrap();
        assert_eq!(looked_up.len(), 3);
        assert!(
            h.meta
                .get_commit(&repo_did, fixture.commit_oid)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index object must be cleaned up after native remote-sync commit"
        );

        // 2. Stateless compaction spills `new_objects` > 2000 to R2 NDJSON,
        //    native store resolves it before `apply_compaction`, and
        //    `staging/indexes/` is cleaned up.
        let comp_summary = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(comp_summary.objects_kept as usize, fixture.total_objects);
        let spilled_compact_key = offload
            .last_compact_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("stateless execute_compact must spill index_key above threshold");
        assert!(spilled_compact_key.starts_with(&format!("staging/indexes/{repo_did}/")));

        let compact_calls = meta_wrapper.take_apply_compaction_seen();
        assert_eq!(compact_calls.len(), 1);
        assert_eq!(
            compact_calls[0].0, None,
            "native store must receive resolved swap_tx with index_key: None"
        );
        assert_eq!(compact_calls[0].1, fixture.total_objects);
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index object must be cleaned up after native compaction"
        );

        // 3. Failure during compaction cleans up BOTH `staging/indexes/` AND
        //    the uncommitted L1 packfile.
        let packs_before_err = objects
            .list(&format!("packs/{repo_did}/"), None, 100)
            .await
            .unwrap()
            .objects
            .len();
        meta_wrapper.set_fail_apply_compaction(true);
        let comp_err = compute::run_compaction(&h.service, &repo_did).await;
        assert!(comp_err.is_err());
        meta_wrapper.set_fail_apply_compaction(false);
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index object must be cleaned up even when compaction fails"
        );
        assert_eq!(
            objects
                .list(&format!("packs/{repo_did}/"), None, 100)
                .await
                .unwrap()
                .objects
                .len(),
            packs_before_err,
            "failed compaction must delete uncommitted L1 pack"
        );

        // 4. Failure during remote-sync commit cleans up BOTH
        //    `staging/indexes/` AND the uncommitted imported packfile.
        meta_wrapper.set_fail_commit_push(true);
        let fail_cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-native-import-fail",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.native.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "native-import-fail",
            )
            .await;
        assert_eq!(fail_cr.status, StatusCode::OK);
        let fail_did_str = json_body(&fail_cr)["did"].as_str().unwrap().to_owned();
        let fail_did = RepoDid::new(&fail_did_str).unwrap();
        let import_state = h.meta.get_import_state(&fail_did).await.unwrap().unwrap();
        assert_eq!(import_state.status.as_str(), "failed");
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index object must be cleaned up after failed remote-sync"
        );
        assert!(
            objects
                .list(&format!("packs/{fail_did}/"), None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "uncommitted pack must be cleaned up after failed remote-sync"
        );
    });
}

#[test]
fn spilled_remote_sync_and_compaction_pass_through_when_store_supports_staged_indexes() {
    block_on(async {
        let fixture = build_large_pack_fixture(STAGED_INDEX_SPILL_THRESHOLD);

        let worker_http = Arc::new(MockHttp::new());
        install_mock_git_remote(
            &worker_http,
            "large.staged.example",
            fixture.commit_oid,
            fixture.pack_bytes.clone(),
        );
        let (h, meta_wrapper, offload, objects) = build_harness(true, Arc::clone(&worker_http));

        // 1. Remote sync with `supports_staged_indexes() == true` passes
        //    `index_key` straight through with empty inline `objects`/`commits`
        //    and cleans up `staging/indexes/` after commit.
        let cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-staged-import",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.staged.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "staged-import-ok",
            )
            .await;
        assert_eq!(cr.status, StatusCode::OK);
        let repo_did_str = json_body(&cr)["did"].as_str().unwrap().to_owned();
        let repo_did = RepoDid::new(&repo_did_str).unwrap();

        let expected_sync_key = offload
            .last_remote_sync_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("expected spilled index_key from execute_remote_sync");
        let push_calls = meta_wrapper.take_commit_push_seen();
        assert_eq!(push_calls.len(), 1);
        assert_eq!(push_calls[0].0.as_deref(), Some(expected_sync_key.as_str()));
        assert_eq!(
            push_calls[0].1, 0,
            "inline objects must stay empty on passthrough"
        );
        assert_eq!(
            push_calls[0].2, 0,
            "inline commits must stay empty on passthrough"
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up after passthrough remote-sync"
        );

        // 2. Compaction with `supports_staged_indexes() == true` passes
        //    `swap_tx.index_key` straight through with empty `new_objects` and
        //    cleans up `staging/indexes/` after apply_compaction.
        let comp = compute::run_compaction(&h.service, &repo_did)
            .await
            .unwrap();
        assert_eq!(comp.objects_kept as usize, fixture.total_objects);
        let expected_compact_key = offload
            .last_compact_index_key
            .lock()
            .unwrap()
            .clone()
            .expect("expected spilled index_key from execute_compact");
        let compact_calls = meta_wrapper.take_apply_compaction_seen();
        assert_eq!(compact_calls.len(), 1);
        assert_eq!(
            compact_calls[0].0.as_deref(),
            Some(expected_compact_key.as_str())
        );
        assert_eq!(
            compact_calls[0].1, 0,
            "inline new_objects must stay empty on passthrough compaction"
        );
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "staged index must be cleaned up after passthrough compaction"
        );

        // 3. Failure paths STILL clean up `staging/indexes/` on passthrough
        //    stores too.
        meta_wrapper.set_fail_apply_compaction(true);
        assert!(
            compute::run_compaction(&h.service, &repo_did)
                .await
                .is_err()
        );
        meta_wrapper.set_fail_apply_compaction(false);
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );

        meta_wrapper.set_fail_commit_push(true);
        let fail_cr = h
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "large-staged-import-fail",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceExternal",
                        "uri": "https://large.staged.example/org/big.git",
                    }
                }),
                &h.alice_signer,
                &h.alice,
                h.service.knot_id.as_str(),
                "staged-import-fail",
            )
            .await;
        assert_eq!(fail_cr.status, StatusCode::OK);
        assert!(
            objects
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty()
        );
    });
}

#[test]
fn spilled_receive_pack_and_local_fork_resolve_passthrough_and_clean_up() {
    block_on(async {
        let fixture = build_large_pack_fixture(STAGED_INDEX_SPILL_THRESHOLD);
        let worker_http = Arc::new(MockHttp::new());

        // 1. Native `handle_git_receive_pack` offload path
        //    (`execute_ingest_pack`) spills > 2000 objects, resolves before
        //    commit_push, and cleans up `staging/indexes/`.
        let (h_native, meta_native, offload_native, objects_native) =
            build_harness(false, Arc::clone(&worker_http));
        let repo_did_str = h_native.create_repo("rp-native", false, "rpn-cr").await;
        let repo_did = RepoDid::new(&repo_did_str).unwrap();
        let rw_tok = h_native.jwt(
            &h_native.alice_signer,
            &h_native.alice,
            &repo_did_str,
            "org.tangled.git.receivePack",
            "rpn-push",
        );

        let push_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            fixture.commit_oid,
            "refs/heads/main",
            "report-status",
            &fixture.pack_bytes,
        );
        let push_resp = h_native
            .service
            .handle_http(
                CoreRequest::post(format!("/{repo_did_str}/git-receive-pack"), push_body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {rw_tok}")),
            )
            .await;
        assert_eq!(push_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&push_resp)).contains("ok refs/heads/main"));
        assert!(
            offload_native
                .last_ingest_index_key
                .lock()
                .unwrap()
                .is_some(),
            "execute_ingest_pack must spill index_key above threshold"
        );
        let native_pushes = meta_native.take_commit_push_seen();
        assert_eq!(native_pushes.len(), 1);
        assert_eq!(native_pushes[0].0, None);
        assert_eq!(native_pushes[0].1, fixture.total_objects);
        assert_eq!(
            h_native
                .meta
                .lookup_objects(&repo_did, &[fixture.commit_oid, fixture.last_blob_oid], 0)
                .await
                .unwrap()
                .len(),
            2
        );
        assert!(
            objects_native
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "offloaded receive-pack must clean up staging/indexes/"
        );

        // 2. `execute_local_fork` also spills and cleans up via `createRepo`
        //    fork workflow.
        let fork_resp = h_native
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": "rp-native-fork",
                    "source": {
                        "$type": "org.tangled.repo.defs#sourceTangled",
                        "did": repo_did_str,
                    }
                }),
                &h_native.bob_signer,
                &h_native.bob,
                h_native.service.knot_id.as_str(),
                "rpn-fork",
            )
            .await;
        assert_eq!(fork_resp.status, StatusCode::OK);
        let fork_did = RepoDid::new(json_body(&fork_resp)["did"].as_str().unwrap()).unwrap();
        assert_eq!(
            h_native
                .meta
                .list_refs(&fork_did)
                .await
                .unwrap()
                .refs
                .get(&RefName::new("refs/heads/main").unwrap()),
            Some(&fixture.commit_oid)
        );
        assert!(
            objects_native
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "offloaded local fork must clean up staging/indexes/"
        );

        // 3. `execute_receive_pack` + `commit_streaming_receive_pack` with
        //    `supports_staged_indexes() == true`: passes `index_key` through
        //    and cleans up on BOTH success and atomic-abort error!
        let (h_staged, meta_staged, offload_staged, objects_staged) =
            build_harness(true, Arc::clone(&worker_http));
        let staged_did_str = h_staged.create_repo("rp-staged", false, "rps-cr").await;
        let staged_did = RepoDid::new(&staged_did_str).unwrap();
        let staged_tok = h_staged.jwt(
            &h_staged.alice_signer,
            &h_staged.alice,
            &staged_did_str,
            "org.tangled.git.receivePack",
            "rps-push",
        );

        let snap_key = compute::stage_git_snapshot(&h_staged.service, &staged_did)
            .await
            .unwrap();
        let stream_body = build_receive_pack_body(
            Oid::null(ObjectFormat::Sha1),
            fixture.commit_oid,
            "refs/heads/main",
            "report-status",
            &fixture.pack_bytes,
        );
        let offloaded_res = compute::execute_receive_pack(
            &offload_staged.context(),
            staged_did.clone(),
            ObjectFormat::Sha1,
            Some(snap_key),
            &stream_body,
        )
        .await
        .unwrap();
        let stream_idx_key = offloaded_res
            .pack
            .as_ref()
            .and_then(|p| p.index_key.clone())
            .expect("execute_receive_pack must spill index_key above threshold");
        assert!(offloaded_res.pack.as_ref().unwrap().objects.is_empty());
        assert!(offloaded_res.pack.as_ref().unwrap().commits.is_empty());
        let stream_idx_meta = objects_staged.head(&stream_idx_key).await.unwrap().unwrap();
        assert_eq!(
            stream_idx_meta.content_type.as_deref(),
            Some("application/x-ndjson")
        );

        let commit_resp = transfer::commit_streaming_receive_pack(
            &h_staged.service,
            CoreRequest::post(format!("/{staged_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {staged_tok}")),
            offloaded_res,
        )
        .await;
        assert_eq!(commit_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&commit_resp)).contains("ok refs/heads/main"));
        let staged_pushes = meta_staged.take_commit_push_seen();
        assert_eq!(staged_pushes.len(), 1);
        assert_eq!(staged_pushes[0].0.as_deref(), Some(stream_idx_key.as_str()));
        assert_eq!(staged_pushes[0].1, 0);
        assert_eq!(staged_pushes[0].2, 0);
        assert!(
            objects_staged
                .list("staging/indexes/", None, 100)
                .await
                .unwrap()
                .objects
                .is_empty(),
            "streaming receive-pack must clean up staging/indexes/ on success"
        );

        // Atomic abort failure also deletes the staged index AND uncommitted
        // remote pack!
        let abort_pack_id = "abort-spilled-p1";
        let abort_pack_key = format!("packs/{staged_did}/{abort_pack_id}.pack");
        let abort_idx_key = staged_index_key(&staged_did, abort_pack_id);
        let ndjson = encode_staged_pack_index_ndjson(
            &[PackLocation {
                oid: fixture.commit_oid,
                kind: ObjectKind::Commit,
                pack_id: abort_pack_id.into(),
                pack_offset: 12,
                compressed_len: 10,
                uncompressed_len: 20,
                delta_base: None,
            }],
            &[],
        )
        .unwrap();
        objects_staged.insert(&abort_pack_key, b"ABORT-PACK".as_slice());
        objects_staged
            .put(
                &abort_idx_key,
                ndjson,
                PutOptions {
                    content_type: Some("application/x-ndjson".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await
            .unwrap();

        let abort_tok = h_staged.jwt(
            &h_staged.alice_signer,
            &h_staged.alice,
            &staged_did_str,
            "org.tangled.git.receivePack",
            "rps-abort",
        );
        let abort_resp = transfer::commit_streaming_receive_pack(
            &h_staged.service,
            CoreRequest::post(format!("/{staged_did_str}/git-receive-pack"), Vec::new())
                .with_header(header::AUTHORIZATION, &format!("Bearer {abort_tok}")),
            OffloadedReceivePackResult {
                ref_updates: vec![RefUpdate {
                    name: RefName::new("refs/heads/main").unwrap(),
                    transition: RefTransition::Advance {
                        old: fixture.commit_oid,
                        new: fixture.first_blob_oid,
                    },
                }],
                rejected_commands: vec![RejectedRefCommand {
                    raw_ref: "refs/tngl/bad".into(),
                    reason: "ref namespace is reserved by knot".into(),
                }],
                caps: ReceivePackCaps {
                    report_status: ReportStatusMode::V1,
                    atomic: true,
                    ..ReceivePackCaps::default()
                },
                push_options: Vec::new(),
                pack: Some(PreparedPackSummary {
                    pack_id: abort_pack_id.into(),
                    byte_size: 10,
                    object_count: 1,
                    pack_key: Some(abort_pack_key.clone()),
                    objects: Vec::new(),
                    commits: Vec::new(),
                    index_key: Some(abort_idx_key.clone()),
                }),
                unpack_error: None,
            },
        )
        .await;
        assert_eq!(abort_resp.status, StatusCode::OK);
        assert!(String::from_utf8_lossy(body_bytes(&abort_resp)).contains("atomic push failed"));
        assert!(
            objects_staged.head(&abort_idx_key).await.unwrap().is_none(),
            "atomic abort must delete staged index object"
        );
        assert!(
            objects_staged
                .head(&abort_pack_key)
                .await
                .unwrap()
                .is_none(),
            "atomic abort must delete uncommitted remote pack"
        );
    });
}
