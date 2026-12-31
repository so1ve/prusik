use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, StatusCode, header};
use prusik_atproto::{K256Signer, KeyCodec, PublicKey, mint_service_jwt, parse_service_jwt};
use prusik_atrepo::decode_frame;
use prusik_git::{
    format_ls_refs_response, format_v2_fetch_response, parse_upload_pack_request, write_str,
};
use prusik_ports::{
    BlobListPage, Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionIndex,
    CompactionPlan, CompactionRequest, CompactionSummary, CompactionSwapTx, ComputeOffload,
    FirehoseFrame, FirehoseHub, FirehoseReplay, GitMetaReader, HandoverRecord,
    HistoricalRecordBlock, HostedRepo, HttpClient, HttpResponse, ImportState, ListPage,
    ListRecordVersionsQuery, ListRecordsQuery, LocalForkRequest, NotifyRetryJob, NotifyRetryQueue,
    ObjectMeta, ObjectStore, OffloadedCompactionResult, PackIndex, PackLocation, PackMeta,
    PackState, PortError, PreparedPackSummary, PresignRequest, PresignedUrl, PrivateOpsPage,
    PushCommitTx, PutOptions, RecordCidEntry, RecordCommitTx, RecordVersionsPage, RefSnapshot,
    RegistryStore, RemoteSyncRequest, RemoteSyncSummary, RepoMetaStore, RepoPatch, SignedAtCommit,
    SocialIndexEntry, SocialStanding, SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord,
    decode_git_snapshot_ndjson_gz, portable_async_trait,
};
use prusik_social::COLLABORATOR_COLLECTION;
pub(super) use prusik_testutil::git_fixtures::{
    build_receive_pack_body, build_two_commit_pack, compute_object_oid, make_commit, make_tree,
};
pub(super) use prusik_testutil::{
    ManualClock, MemObjectStore as MemObjects, MemRegistry, MemRepoMetaStore as MemMeta,
    MockHttpClient as MockHttp, SeededEntropy, write_pack_from_objects,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BlobCid, BranchName, ObjectFormat, ObjectKind, Oid, PackLimits,
    RecordCid, RecordCollection, RecordRkey, RefName, RepoDid, Sha256Digest, StorageUsage, Tid,
    UnixSeconds,
};
use serde_json::{Value, json};
use url::Url;

use crate::domain::compute::{self, ComputeContext};
use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotPorts, KnotService};

#[derive(Default)]
pub(super) struct MemFirehose {
    pub(super) seq: AtomicI64,
    pub(super) frames: Mutex<Vec<FirehoseFrame>>,
    pub(super) seen: Mutex<HashMap<(RepoDid, Tid), i64>>,
    pub(super) oldest_override: Mutex<Option<i64>>,
}

impl MemFirehose {
    pub(super) fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    pub(super) fn event_types(&self) -> Vec<String> {
        self.frames
            .lock()
            .unwrap()
            .iter()
            .filter_map(|f| decode_frame(&f.bytes).ok().and_then(|d| d.event_type))
            .collect()
    }
}

#[portable_async_trait]
impl FirehoseHub for MemFirehose {
    async fn deliver_public_frame(
        &self,
        repo: &RepoDid,
        rev: &Tid,
        frame: Bytes,
    ) -> Result<i64, PortError> {
        let mut seen = self.seen.lock().unwrap();
        let seq = if let Some(&existing) = seen.get(&(repo.clone(), *rev)) {
            existing
        } else {
            let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
            seen.insert((repo.clone(), *rev), next);
            // Store raw unstamped frame bytes verbatim (matching
            // SqliteFirehoseHub) so `subscribe_replay_frames` is tested for
            // stamping `seq` on replay.
            self.frames.lock().unwrap().push(FirehoseFrame {
                seq: next,
                repo_did: repo.clone(),
                rev: *rev,
                bytes: frame,
            });
            next
        };
        Ok(seq)
    }
}

#[portable_async_trait]
impl FirehoseReplay for MemFirehose {
    async fn latest_seq(&self) -> Result<i64, PortError> {
        Ok(self.seq.load(Ordering::SeqCst))
    }

    async fn oldest_seq(&self) -> Result<Option<i64>, PortError> {
        Ok(self
            .oldest_override
            .lock()
            .unwrap()
            .or_else(|| self.frames.lock().unwrap().first().map(|f| f.seq)))
    }

    async fn replay_frames(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<FirehoseFrame>, PortError> {
        Ok(self
            .frames
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
pub(super) struct MemNotifyRetryQueue {
    jobs: Mutex<Vec<NotifyRetryJob>>,
}

impl MemNotifyRetryQueue {
    pub(super) fn jobs(&self) -> Vec<NotifyRetryJob> {
        self.jobs.lock().unwrap().clone()
    }

    pub(super) fn clear(&self) {
        self.jobs.lock().unwrap().clear();
    }
}

#[portable_async_trait]
impl NotifyRetryQueue for MemNotifyRetryQueue {
    async fn enqueue(&self, job: NotifyRetryJob) -> Result<(), PortError> {
        self.jobs.lock().unwrap().push(job);
        Ok(())
    }
}

pub(super) fn body_bytes(resp: &CoreResponse) -> &[u8] {
    resp.body
        .as_bytes()
        .expect("expected buffered CoreBody::Bytes response")
}

pub(super) fn json_body(resp: &CoreResponse) -> Value {
    serde_json::from_slice(body_bytes(resp)).expect("expected JSON response body")
}

pub(super) async fn resolve_body(body: &CoreBody, objects: &dyn ObjectStore) -> Bytes {
    match body {
        CoreBody::Bytes(bytes) => bytes.clone(),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => match (*offset, *length) {
            (Some(start), Some(len)) => objects
                .get_range(key, start..start.saturating_add(len))
                .await
                .unwrap(),
            (None, None) => objects.get(key).await.unwrap().unwrap(),
            (Some(start), None) => {
                let meta = objects.head(key).await.unwrap().unwrap();
                objects.get_range(key, start..meta.size).await.unwrap()
            }
            (None, Some(len)) => objects.get_range(key, 0..len).await.unwrap(),
        },
        CoreBody::ComputeStream(_) | CoreBody::GitPackStream(_) => {
            panic!("expected buffered or ObjectRange response, got streaming body")
        }
    }
}

type CommitRecordsHook =
    Box<dyn Fn(&MemMeta, &RepoDid, &RecordCommitTx) -> Option<PortError> + Send + Sync>;
type DeleteLfsHook = Box<dyn Fn(&RepoDid, &[Sha256Digest]) + Send + Sync>;
type DeleteObjectsHook = Box<dyn Fn(&[String]) + Send + Sync>;

pub(super) struct FaultMetaStore {
    inner: Arc<MemMeta>,
    objects: Option<Arc<MemObjects>>,
    fail_create_repo: AtomicBool,
    fail_commit_records: AtomicBool,
    fail_commit_push: AtomicBool,
    fail_apply_compaction: AtomicBool,
    fail_list_private_ops: AtomicBool,
    commit_records_calls: AtomicUsize,
    lookup_objects_calls: AtomicUsize,
    list_leases_calls: AtomicUsize,
    pub(super) stage_snapshot_calls: AtomicUsize,
    commit_records_hook: Mutex<Option<CommitRecordsHook>>,
    on_delete_lfs_objects: Mutex<Option<DeleteLfsHook>>,
    stage_snapshot_records: Mutex<Vec<(bool, usize)>>,
    commit_push_indexes: Mutex<Vec<Option<PackIndex>>>,
    apply_compaction_txs: Mutex<Vec<CompactionSwapTx>>,
    list_private_ops_limits: Mutex<Vec<u32>>,
}

impl FaultMetaStore {
    pub(super) fn new(inner: Arc<MemMeta>) -> Arc<Self> {
        Self::with_objects(inner, None)
    }

    pub(super) fn with_objects(inner: Arc<MemMeta>, objects: Option<Arc<MemObjects>>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            objects,
            fail_create_repo: AtomicBool::new(false),
            fail_commit_records: AtomicBool::new(false),
            fail_commit_push: AtomicBool::new(false),
            fail_apply_compaction: AtomicBool::new(false),
            fail_list_private_ops: AtomicBool::new(false),
            commit_records_calls: AtomicUsize::new(0),
            lookup_objects_calls: AtomicUsize::new(0),
            list_leases_calls: AtomicUsize::new(0),
            stage_snapshot_calls: AtomicUsize::new(0),
            commit_records_hook: Mutex::new(None),
            on_delete_lfs_objects: Mutex::new(None),
            stage_snapshot_records: Mutex::new(Vec::new()),
            commit_push_indexes: Mutex::new(Vec::new()),
            apply_compaction_txs: Mutex::new(Vec::new()),
            list_private_ops_limits: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn set_fail_create_repo(&self, fail: bool) {
        self.fail_create_repo.store(fail, Ordering::SeqCst);
    }

    pub(super) fn set_fail_commit_records(&self, fail: bool) {
        self.fail_commit_records.store(fail, Ordering::SeqCst);
    }

    pub(super) fn set_fail_commit_push(&self, fail: bool) {
        self.fail_commit_push.store(fail, Ordering::SeqCst);
    }

    pub(super) fn set_fail_apply_compaction(&self, fail: bool) {
        self.fail_apply_compaction.store(fail, Ordering::SeqCst);
    }

    pub(super) fn set_fail_list_private_ops(&self, fail: bool) {
        self.fail_list_private_ops.store(fail, Ordering::SeqCst);
    }

    pub(super) fn commit_records_calls(&self) -> usize {
        self.commit_records_calls.load(Ordering::SeqCst)
    }

    pub(super) fn reset_commit_records_calls(&self) {
        self.commit_records_calls.store(0, Ordering::SeqCst);
    }

    pub(super) fn lookup_objects_calls(&self) -> usize {
        self.lookup_objects_calls.load(Ordering::SeqCst)
    }

    pub(super) fn reset_lookup_objects_calls(&self) {
        self.lookup_objects_calls.store(0, Ordering::SeqCst);
    }

    pub(super) fn list_leases_calls(&self) -> usize {
        self.list_leases_calls.load(Ordering::SeqCst)
    }

    pub(super) fn reset_list_leases_calls(&self) {
        self.list_leases_calls.store(0, Ordering::SeqCst);
    }

    pub(super) fn take_stage_snapshot_records(&self) -> Vec<(bool, usize)> {
        std::mem::take(&mut *self.stage_snapshot_records.lock().unwrap())
    }

    pub(super) fn take_commit_push_indexes(&self) -> Vec<Option<PackIndex>> {
        std::mem::take(&mut *self.commit_push_indexes.lock().unwrap())
    }

    pub(super) fn take_apply_compaction_indexes(&self) -> Vec<CompactionIndex> {
        self.take_apply_compaction_txs()
            .into_iter()
            .map(|tx| tx.objects)
            .collect()
    }

    pub(super) fn take_apply_compaction_txs(&self) -> Vec<CompactionSwapTx> {
        std::mem::take(&mut *self.apply_compaction_txs.lock().unwrap())
    }

    pub(super) fn take_list_private_ops_limits(&self) -> Vec<u32> {
        std::mem::take(&mut *self.list_private_ops_limits.lock().unwrap())
    }

    pub(super) fn set_commit_records_hook(
        &self,
        hook: impl Fn(&MemMeta, &RepoDid, &RecordCommitTx) -> Option<PortError> + Send + Sync + 'static,
    ) {
        *self.commit_records_hook.lock().unwrap() = Some(Box::new(hook));
    }

    pub(super) fn set_on_delete_lfs_objects(
        &self,
        hook: impl Fn(&RepoDid, &[Sha256Digest]) + Send + Sync + 'static,
    ) {
        *self.on_delete_lfs_objects.lock().unwrap() = Some(Box::new(hook));
    }
}

#[portable_async_trait]
impl GitMetaReader for FaultMetaStore {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.inner.list_refs(repo).await
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        self.lookup_objects_calls.fetch_add(1, Ordering::SeqCst);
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

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.inner.count_reachable_commits(repo, tip).await
    }
}

#[portable_async_trait]
impl RepoMetaStore for FaultMetaStore {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        if self.fail_create_repo.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected create_repo failure".into(),
            ));
        }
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

    async fn commit_push(&self, repo: &RepoDid, tx: PushCommitTx) -> Result<(), PortError> {
        self.commit_push_indexes
            .lock()
            .unwrap()
            .push(tx.pack.as_ref().map(|p| p.index.clone()));
        if self.fail_commit_push.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected commit_push failure".into(),
            ));
        }
        self.inner.commit_push(repo, tx).await
    }

    async fn commit_records(&self, repo: &RepoDid, tx: RecordCommitTx) -> Result<(), PortError> {
        self.commit_records_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_commit_records.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected commit_records failure".into(),
            ));
        }
        if let Some(err) = self
            .commit_records_hook
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|hook| hook(self.inner.as_ref(), repo, &tx))
        {
            return Err(err);
        }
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
        self.list_private_ops_limits.lock().unwrap().push(limit);
        if self.fail_list_private_ops.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected list_private_ops failure".into(),
            ));
        }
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
        self.list_leases_calls.fetch_add(1, Ordering::SeqCst);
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
        tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        self.apply_compaction_txs.lock().unwrap().push(tx.clone());
        if self.fail_apply_compaction.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected apply_compaction failure".into(),
            ));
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
        if let Some(hook) = self.on_delete_lfs_objects.lock().unwrap().as_ref() {
            hook(repo, oids);
        }
        self.inner.delete_lfs_objects(repo, oids).await
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        self.stage_snapshot_calls.fetch_add(1, Ordering::SeqCst);
        self.inner
            .stage_git_snapshot(repo, snapshot_key, include_commits)
            .await?;
        if let Some(objects) = &self.objects {
            let commit_count = objects
                .get(snapshot_key)
                .await?
                .and_then(|bytes| decode_git_snapshot_ndjson_gz(&bytes).ok())
                .map(|snap| snap.commits.len())
                .unwrap_or(0);
            self.stage_snapshot_records
                .lock()
                .unwrap()
                .push((include_commits, commit_count));
        }
        Ok(())
    }
}

pub(super) struct SpyObjectStore {
    inner: Arc<MemObjects>,
    heads: AtomicUsize,
    fail_deletes: AtomicBool,
    on_delete_batch: Mutex<Option<DeleteObjectsHook>>,
}

impl SpyObjectStore {
    pub(super) fn new(inner: Arc<MemObjects>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            heads: AtomicUsize::new(0),
            fail_deletes: AtomicBool::new(false),
            on_delete_batch: Mutex::new(None),
        })
    }

    pub(super) fn head_count(&self) -> usize {
        self.heads.load(Ordering::SeqCst)
    }

    pub(super) fn reset_heads(&self) {
        self.heads.store(0, Ordering::SeqCst);
    }

    pub(super) fn set_fail_deletes(&self, fail: bool) {
        self.fail_deletes.store(fail, Ordering::SeqCst);
    }

    pub(super) fn set_on_delete_batch(&self, hook: impl Fn(&[String]) + Send + Sync + 'static) {
        *self.on_delete_batch.lock().unwrap() = Some(Box::new(hook));
    }
}

#[portable_async_trait]
impl ObjectStore for SpyObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, PortError> {
        self.heads.fetch_add(1, Ordering::SeqCst);
        self.inner.head(key).await
    }

    async fn get(&self, key: &str) -> Result<Option<Bytes>, PortError> {
        self.inner.get(key).await
    }

    async fn get_range(&self, key: &str, range: Range<u64>) -> Result<Bytes, PortError> {
        self.inner.get_range(key, range).await
    }

    async fn put(&self, key: &str, body: Bytes, opts: PutOptions) -> Result<(), PortError> {
        self.inner.put(key, body, opts).await
    }

    async fn delete_batch(&self, keys: &[String]) -> Result<(), PortError> {
        if let Some(hook) = self.on_delete_batch.lock().unwrap().as_ref() {
            hook(keys);
        }
        if self.fail_deletes.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable(
                "injected object delete error".into(),
            ));
        }
        self.inner.delete_batch(keys).await
    }

    async fn list(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ListPage, PortError> {
        self.inner.list(prefix, cursor, limit).await
    }

    async fn presign(&self, req: PresignRequest) -> Result<Option<PresignedUrl>, PortError> {
        self.inner.presign(req).await
    }
}

pub(super) struct LocalComputeOffload {
    pub(super) objects: Arc<MemObjects>,
    http: Arc<MockHttp>,
    clock: Arc<ManualClock>,
    pub(super) remote_sync_calls: AtomicUsize,
    pub(super) local_fork_calls: AtomicUsize,
    pub(super) last_remote_sync_index_key: Mutex<Option<String>>,
    pub(super) last_compact_index_key: Mutex<Option<String>>,
    pub(super) last_local_fork_index_key: Mutex<Option<String>>,
}

impl LocalComputeOffload {
    pub(super) fn new(
        objects: Arc<MemObjects>,
        http: Arc<MockHttp>,
        clock: Arc<ManualClock>,
    ) -> Arc<Self> {
        Arc::new(Self {
            objects,
            http,
            clock,
            remote_sync_calls: AtomicUsize::new(0),
            local_fork_calls: AtomicUsize::new(0),
            last_remote_sync_index_key: Mutex::new(None),
            last_compact_index_key: Mutex::new(None),
            last_local_fork_index_key: Mutex::new(None),
        })
    }

    pub(super) fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            http: Arc::clone(&self.http) as Arc<dyn HttpClient>,
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            entropy: Arc::new(SeededEntropy::new(41)),
            pack_limits: PackLimits::native_default(),
        }
    }
}

#[portable_async_trait]
impl ComputeOffload for LocalComputeOffload {
    async fn run_compaction(
        &self,
        req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        let res = compute::execute_compact(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_compact_index_key.lock().unwrap() = match res.plan.as_ref().map(|p| &p.objects) {
            Some(CompactionIndex::Staged { index_key }) => Some(index_key.clone()),
            _ => None,
        };
        Ok(res)
    }

    async fn run_remote_sync(
        &self,
        req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        self.remote_sync_calls.fetch_add(1, Ordering::SeqCst);
        let summary = compute::execute_remote_sync(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_remote_sync_index_key.lock().unwrap() = match summary.pack.as_ref() {
            Some(PreparedPackSummary {
                index: PackIndex::Staged { index_key },
                ..
            }) => Some(index_key.clone()),
            _ => None,
        };
        Ok(summary)
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        self.local_fork_calls.fetch_add(1, Ordering::SeqCst);
        let summary = compute::execute_local_fork(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_local_fork_index_key.lock().unwrap() = match summary.pack.as_ref() {
            Some(PreparedPackSummary {
                index: PackIndex::Staged { index_key },
                ..
            }) => Some(index_key.clone()),
            _ => None,
        };
        Ok(summary)
    }
}

pub(super) struct StubCompactionOffload {
    pub(super) compact_calls: AtomicI64,
    expected_oid: Oid,
    retire_pack_id: Mutex<String>,
}

impl StubCompactionOffload {
    pub(super) fn new(expected_oid: Oid) -> Arc<Self> {
        Arc::new(Self {
            compact_calls: AtomicI64::new(0),
            expected_oid,
            retire_pack_id: Mutex::new("offload-pack-1".into()),
        })
    }

    pub(super) fn set_retire_pack_id(&self, pack_id: String) {
        *self.retire_pack_id.lock().unwrap() = pack_id;
    }
}

#[portable_async_trait]
impl ComputeOffload for StubCompactionOffload {
    async fn run_compaction(
        &self,
        _req: CompactionRequest,
    ) -> Result<OffloadedCompactionResult, PortError> {
        self.compact_calls.fetch_add(1, Ordering::SeqCst);
        let oid = self.expected_oid;
        let retire_id = self.retire_pack_id.lock().unwrap().clone();
        Ok(OffloadedCompactionResult {
            summary: CompactionSummary {
                new_pack_id: Some("offload-l1".into()),
                packs_retired: 1,
                objects_kept: 1,
                objects_pruned: 0,
                bytes_written: 1024,
                bytes_reclaimed: 0,
            },
            plan: Some(CompactionPlan {
                new_pack: PackMeta {
                    pack_id: "offload-l1".into(),
                    level: 1,
                    byte_size: 1024,
                    object_count: 1,
                    inline_bytes: None,
                    state: PackState::Active,
                    created_at_secs: 1_780_000_000,
                    clean: true,
                },
                objects: CompactionIndex::Inline {
                    objects: vec![PackLocation {
                        oid,
                        kind: ObjectKind::Commit,
                        pack_id: "offload-l1".into(),
                        pack_offset: 12,
                        compressed_len: 10,
                        uncompressed_len: 20,
                        delta_base: None,
                    }],
                },
                retire_pack_ids: vec![retire_id],
            }),
        })
    }

    async fn run_remote_sync(
        &self,
        _req: RemoteSyncRequest,
    ) -> Result<RemoteSyncSummary, PortError> {
        Err(PortError::Unsupported("unused".into()))
    }

    async fn run_local_fork(&self, _req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        Err(PortError::Unsupported("unused".into()))
    }
}

pub(super) fn install_mock_git_v2_remote(
    http: &MockHttp,
    host: &str,
    format: ObjectFormat,
    tip: Oid,
    pack_bytes: Bytes,
    fail_flag: Option<Arc<AtomicBool>>,
) {
    let host_owned = host.to_owned();
    let format_str = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };
    http.set_handler(move |req| {
        if req.url.host_str() != Some(host_owned.as_str()) {
            return None;
        }
        if fail_flag
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Some(Ok(HttpResponse {
                status: StatusCode::BAD_GATEWAY,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"upstream down"),
            }));
        }
        if req.url.path().ends_with("/info/refs") {
            let mut body = Vec::new();
            write_str(&mut body, "# service=git-upload-pack\n").unwrap();
            body.extend_from_slice(b"0000");
            write_str(&mut body, "version 2\n").unwrap();
            write_str(&mut body, "ls-refs=unborn\n").unwrap();
            write_str(&mut body, "fetch=shallow filter\n").unwrap();
            write_str(&mut body, &format!("object-format={format_str}\n")).unwrap();
            body.extend_from_slice(b"0000");
            return Some(Ok(HttpResponse {
                status: StatusCode::OK,
                headers: HeaderMap::new(),
                body: Bytes::from(body),
            }));
        }
        if req.url.path().ends_with("/git-upload-pack") {
            let parsed =
                parse_upload_pack_request(req.body.as_deref().unwrap_or(&[]), format).unwrap();
            let reply = match parsed {
                prusik_git::UploadPackRequest::V2LsRefs(ls_req) => {
                    let mut refs = BTreeMap::new();
                    refs.insert(RefName::new("refs/heads/main").unwrap(), tip);
                    format_ls_refs_response(
                        &ls_req,
                        &RefSnapshot {
                            default_branch: BranchName::new("main").unwrap(),
                            refs,
                        },
                        &BTreeMap::new(),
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

pub(super) struct CustomStores {
    pub(super) clock: Arc<ManualClock>,
    pub(super) now_secs: i64,
    pub(super) objects: Arc<MemObjects>,
    pub(super) object_store: Arc<dyn ObjectStore>,
    pub(super) meta: Arc<MemMeta>,
    pub(super) meta_store: Arc<dyn RepoMetaStore>,
    pub(super) registry: Arc<MemRegistry>,
}

pub(super) struct Harness {
    pub(super) service: KnotService,
    pub(super) objects: Arc<MemObjects>,
    pub(super) firehose: Arc<MemFirehose>,
    pub(super) meta: Arc<MemMeta>,
    pub(super) registry: Arc<MemRegistry>,
    pub(super) http: Arc<MockHttp>,
    pub(super) clock: Arc<ManualClock>,
    pub(super) knot_signer: Arc<K256Signer>,
    pub(super) alice: AccountDid,
    pub(super) alice_signer: K256Signer,
    pub(super) bob: AccountDid,
    pub(super) bob_signer: K256Signer,
    pub(super) now_secs: i64,
}

impl Harness {
    pub(super) fn new() -> Self {
        Self::with_config(|_| {})
    }

    pub(super) fn with_config(configure: impl FnOnce(&mut KnotConfig)) -> Self {
        Self::with_objects_and_config(Arc::new(MemObjects::new()), configure)
    }

    pub(super) fn with_objects_and_config(
        objects: Arc<MemObjects>,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        let store = Arc::clone(&objects) as Arc<dyn ObjectStore>;
        Self::with_object_store_and_config(objects, store, configure)
    }

    pub(super) fn with_object_store_and_config(
        objects: Arc<MemObjects>,
        object_store: Arc<dyn ObjectStore>,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let meta = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&object_store)),
        );
        let meta_store = Arc::clone(&meta) as Arc<dyn RepoMetaStore>;
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        Self::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects,
                object_store,
                meta,
                meta_store,
                registry,
            },
            configure,
        )
    }

    pub(super) fn with_fault_meta(
        configure: impl FnOnce(&mut KnotConfig),
    ) -> (Self, Arc<FaultMetaStore>) {
        let now_secs = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now_secs as u64) * 1_000_000));
        let objects = Arc::new(MemObjects::new());
        let object_store = Arc::clone(&objects) as Arc<dyn ObjectStore>;
        let meta = Arc::new(
            MemMeta::with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
                .with_objects(Arc::clone(&object_store)),
        );
        let fault_meta = FaultMetaStore::new(Arc::clone(&meta));
        let meta_store = Arc::clone(&fault_meta) as Arc<dyn RepoMetaStore>;
        let registry = Arc::new(MemRegistry::with_clock(Arc::clone(&clock) as Arc<dyn Clock>));
        let h = Self::with_custom_stores(
            CustomStores {
                clock,
                now_secs,
                objects,
                object_store,
                meta,
                meta_store,
                registry,
            },
            configure,
        );
        (h, fault_meta)
    }

    pub(super) fn with_custom_stores(
        stores: CustomStores,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        let CustomStores {
            clock,
            now_secs,
            objects,
            object_store,
            meta,
            meta_store,
            registry,
        } = stores;
        let alice = AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap();
        let alice_signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap();
        let bob_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[99u8; 32]).unwrap());

        let http = Arc::new(MockHttp::new());
        http.register_did_actor(
            alice.as_str(),
            "alice.example.com",
            &alice_signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
        http.register_did_actor(
            bob.as_str(),
            "bob.example.com",
            &bob_signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );

        let entropy = Arc::new(SeededEntropy::new(7));
        let firehose = Arc::new(MemFirehose::default());

        let mut config = KnotConfig::new(
            "knot.example.com",
            Url::parse("https://knot.example.com").unwrap(),
        );
        config.plc_url = "local".to_owned();
        config.default_object_format = ObjectFormat::Sha1;
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];
        config.contact_email = Some("ops@example.com".to_owned());
        configure(&mut config);

        let service = KnotService::new(
            config,
            KnotPorts {
                objects: object_store,
                meta: meta_store,
                registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
                firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
                http: Arc::clone(&http) as Arc<dyn HttpClient>,
                clock: Arc::clone(&clock) as Arc<dyn Clock>,
                entropy,
                signer: Arc::clone(&knot_signer) as Arc<dyn prusik_ports::Signer>,
            },
        )
        .unwrap();

        Self {
            service,
            objects,
            firehose,
            meta,
            registry,
            http,
            clock,
            knot_signer,
            alice,
            alice_signer,
            bob,
            bob_signer,
            now_secs,
        }
    }

    pub(super) fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.http.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some("https://pds.example.com"),
            None,
        );
    }

    pub(super) fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds_endpoint: &str,
        knot_endpoint: Option<&str>,
    ) {
        self.http.register_did_actor(
            did,
            handle,
            &signer.multikey(),
            Some(pds_endpoint),
            knot_endpoint,
        );
    }

    pub(super) fn register_indexer(&self, did: &str, signer: &K256Signer, with_service: bool) {
        let services = if with_service {
            let host = did
                .strip_prefix("did:web:")
                .unwrap_or("indexer.example.com");
            json!([{
                "id": "#tangled_indexer",
                "type": "TangledIndexer",
                "serviceEndpoint": format!("https://{host}"),
            }])
        } else {
            json!([])
        };
        self.http.register_did_doc(
            did,
            serde_json::to_vec(&json!({
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": signer.multikey(),
                }],
                "service": services,
            }))
            .unwrap(),
        );
    }

    pub(super) fn register_spindle(&self, did: &str, signer: &K256Signer, endpoint: Option<&str>) {
        let services = match endpoint {
            Some(url) => json!([{
                "id": "#tangled_spindle",
                "type": "TangledSpindle",
                "serviceEndpoint": url,
            }]),
            None => json!([]),
        };
        self.http.register_did_doc(
            did,
            serde_json::to_vec(&json!({
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#atproto"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": signer.multikey(),
                }],
                "service": services,
            }))
            .unwrap(),
        );
    }

    pub(super) fn verify_knot_jwt(
        &self,
        auth_header: &str,
        expected_aud: &str,
        expected_lxm: &str,
    ) {
        let token = auth_header
            .strip_prefix("Bearer ")
            .expect("expected Bearer Authorization header");
        let parsed = parse_service_jwt(token).expect("valid Knot Service JWT");
        assert_eq!(parsed.claims.iss.as_str(), self.service.knot_id.as_str());
        assert_eq!(parsed.claims.aud_raw, expected_aud);
        parsed
            .check_claims(
                &[expected_aud],
                &[expected_lxm],
                self.clock.now_unix_seconds(),
            )
            .expect("Knot Service JWT claims valid");
        let pubkey = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: prusik_ports::Signer::public_key_compressed(self.knot_signer.as_ref()).to_vec(),
        };
        parsed
            .verify_signature(&pubkey)
            .expect("Knot Service JWT signature must verify against knot signing key");
    }

    pub(super) fn compute_context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.service.objects),
            http: Arc::clone(&self.service.http),
            clock: Arc::clone(&self.service.clock),
            entropy: Arc::clone(&self.service.entropy),
            pack_limits: self.service.config.pack_limits,
        }
    }

    pub(super) async fn resolve_body(&self, body: &CoreBody) -> Bytes {
        resolve_body(body, self.objects.as_ref()).await
    }

    pub(super) fn jwt(
        &self,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        let now = self.clock.now_unix_seconds();
        mint_service_jwt(signer, iss.as_str(), aud, lxm, jti, now, now + 120)
            .unwrap()
            .to_string()
    }

    pub(super) async fn post_xrpc_authed(
        &self,
        lxm: &str,
        payload: &Value,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        jti: &str,
    ) -> CoreResponse {
        let tok = self.jwt(signer, iss, aud, lxm, jti);
        self.service
            .handle_http(
                CoreRequest::post(format!("/xrpc/{lxm}"), serde_json::to_vec(payload).unwrap())
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await
    }

    pub(super) async fn get_xrpc_authed(
        &self,
        lxm: &str,
        query: Option<&str>,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        jti: &str,
    ) -> CoreResponse {
        let tok = self.jwt(signer, iss, aud, lxm, jti);
        let mut req = CoreRequest::get(format!("/xrpc/{lxm}"))
            .with_header(header::AUTHORIZATION, &format!("Bearer {tok}"));
        if let Some(q) = query {
            req = req.with_query(q);
        }
        self.service.handle_http(req).await
    }

    pub(super) async fn create_repo(&self, name: &str, private: bool, jti: &str) -> String {
        let resp = self
            .post_xrpc_authed(
                "org.tangled.repo.createRepo",
                &json!({
                    "name": name,
                    "description": "test repo",
                    "private": private,
                }),
                &self.alice_signer,
                &self.alice,
                self.service.knot_id.as_str(),
                jti,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
        assert_eq!(
            resp.header_str(&header::CACHE_CONTROL),
            Some("no-store"),
            "authenticated responses must set Cache-Control: no-store"
        );
        json_body(&resp)["did"].as_str().unwrap().to_owned()
    }

    pub(super) async fn add_collaborator(&self, repo_did: &str, subject: &AccountDid, jti: &str) {
        let resp = self
            .post_xrpc_authed(
                "com.atproto.repo.createRecord",
                &json!({
                    "repo": repo_did,
                    "collection": COLLABORATOR_COLLECTION,
                    "rkey": subject.as_str(),
                    "record": { "$type": COLLABORATOR_COLLECTION },
                }),
                &self.alice_signer,
                &self.alice,
                repo_did,
                jti,
            )
            .await;
        assert_eq!(resp.status, StatusCode::OK, "body: {:?}", resp.body);
    }

    pub(super) async fn push_pack(
        &self,
        repo_did: &str,
        old: Oid,
        new: Oid,
        ref_name: &str,
        pack: &[u8],
        jti: &str,
    ) -> CoreResponse {
        let body = build_receive_pack_body(old, new, ref_name, "report-status", pack);
        let tok = self.jwt(
            &self.alice_signer,
            &self.alice,
            repo_did,
            "org.tangled.git.receivePack",
            jti,
        );
        self.service
            .handle_http(
                CoreRequest::post(format!("/{repo_did}/git-receive-pack"), body)
                    .with_header(header::AUTHORIZATION, &format!("Bearer {tok}")),
            )
            .await
    }
}

pub(super) fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}
