use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, StatusCode, header};
use prusik_atproto::repo::decode_frame;
use prusik_atproto::{
    K256Signer, KeyCodec, PublicKey, ServiceJwtClaims, mint_service_jwt, parse_service_jwt,
};
use prusik_git::{
    format_ls_refs_response, format_v2_fetch_response, parse_upload_pack_request, write_str,
};
use prusik_ports::{
    Clock, CompactionIndex, CompactionPlan, CompactionRequest, CompactionSummary, CompactionSwapTx,
    ComputeOffload, FirehoseFrame, FirehoseHub, FirehoseReplay, HttpClient, HttpResponse, ListPage,
    LocalForkRequest, NotifyRetryJob, NotifyRetryQueue, ObjectMeta, ObjectStore,
    OffloadedCompactionResult, PackIndex, PackLocation, PackMeta, PackState, PortError,
    PreparedPackSummary, PresignRequest, PresignedUrl, PushCommitTx, PushPack, PutOptions,
    RecordCommitTx, RefSnapshot, RefUpdate, RegistryStore, RemoteSyncRequest, RemoteSyncSummary,
    RepoMetaStore, decode_git_snapshot_ndjson_gz, portable_async_trait,
};
pub use prusik_testutil::git_fixtures::{
    build_receive_pack_body, build_two_commit_pack, compute_object_oid, make_commit, make_tree,
};
use prusik_testutil::prusik_sqlite::repo::rpc::{
    CreateRepoReq, DeleteLfsObjectsReq, ListPrivateOpsReq, LookupObjectsReq,
};
use prusik_testutil::prusik_sqlite::{RepoOp, RepoOpTransport, RepoStoreClient, RpcMethod};
pub use prusik_testutil::prusik_sqlite::{SqlParam, SqlSession};
pub use prusik_testutil::{
    ManualClock, MemObjectStore as MemObjects, SeededEntropy, write_pack_from_objects,
};
use prusik_testutil::{
    MemRegistry, MemRegistryTransport, MemRepoMetaStore as MemMeta, MemRepoTransport,
    MockHttpClient as MockHttp,
};
use prusik_types::{
    AccountDid, AdmissionPolicy, BranchName, ObjectFormat, ObjectKind, Oid, PackLimits, RefName,
    RefTransition, RepoDid, Sha256Digest, Tid, UnixSeconds,
};
use serde_json::{Value, json};
use url::Url;

use crate::domain::compute::{self, ComputeContext};
use crate::social::{COLLABORATOR_COLLECTION, TICKET_COLLECTION};
use crate::{CoreBody, CoreRequest, CoreResponse, KnotConfig, KnotPorts, KnotService};

pub type Actor<'a> = (&'a K256Signer, &'a AccountDid);

#[derive(Default)]
pub struct MemFirehose {
    pub seq: AtomicI64,
    pub frames: Mutex<Vec<FirehoseFrame>>,
    seen: Mutex<HashMap<(RepoDid, Tid), i64>>,
    pub oldest_override: Mutex<Option<i64>>,
    fail_deliver: AtomicBool,
}

impl MemFirehose {
    pub fn set_fail_deliver(&self, fail: bool) {
        self.fail_deliver.store(fail, Ordering::SeqCst);
    }

    pub fn count(&self) -> usize {
        self.frames.lock().unwrap().len()
    }

    pub fn event_types(&self) -> Vec<String> {
        let frames = self.frames.lock().unwrap();

        frames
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
        if self.fail_deliver.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable("injected firehose failure".into()));
        }

        let mut seen = self.seen.lock().unwrap();
        if let Some(&existing) = seen.get(&(repo.clone(), *rev)) {
            return Ok(existing);
        }

        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        seen.insert((repo.clone(), *rev), seq);

        let entry = FirehoseFrame {
            seq,
            repo_did: repo.clone(),
            rev: *rev,
            bytes: frame,
        };
        self.frames.lock().unwrap().push(entry);

        Ok(seq)
    }
}

#[portable_async_trait]
impl FirehoseReplay for MemFirehose {
    async fn latest_seq(&self) -> Result<i64, PortError> {
        Ok(self.seq.load(Ordering::SeqCst))
    }

    async fn oldest_seq(&self) -> Result<Option<i64>, PortError> {
        let over = *self.oldest_override.lock().unwrap();
        Ok(over.or_else(|| self.frames.lock().unwrap().first().map(|f| f.seq)))
    }

    async fn replay_frames(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<FirehoseFrame>, PortError> {
        let frames = self.frames.lock().unwrap();

        Ok(frames
            .iter()
            .filter(|f| f.seq > after_seq)
            .take(limit as usize)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
pub struct MemNotifyRetryQueue {
    jobs: Mutex<Vec<NotifyRetryJob>>,
}

impl MemNotifyRetryQueue {
    pub fn jobs(&self) -> Vec<NotifyRetryJob> {
        self.jobs.lock().unwrap().clone()
    }

    pub fn clear(&self) {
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

pub fn body_bytes(resp: &CoreResponse) -> &[u8] {
    resp.body.as_bytes().expect("expected CoreBody::Bytes")
}

pub fn json_body(resp: &CoreResponse) -> Value {
    serde_json::from_slice(body_bytes(resp)).expect("expected JSON body")
}

#[track_caller]
pub fn assert_status(resp: &CoreResponse, expected: StatusCode) {
    assert_eq!(resp.status, expected, "body: {:?}", resp.body);
}

#[track_caller]
pub fn assert_ok(resp: &CoreResponse) {
    assert_status(resp, StatusCode::OK);
}

#[track_caller]
pub fn ok_json(resp: &CoreResponse) -> Value {
    assert_ok(resp);
    json_body(resp)
}

#[track_caller]
pub fn assert_err(resp: &CoreResponse, status: StatusCode, code: &str) {
    assert_status(resp, status);
    assert_eq!(json_body(resp)["error"].as_str(), Some(code));
}

#[track_caller]
pub fn assert_hdr(
    resp: &CoreResponse,
    name: impl std::borrow::Borrow<HeaderName>,
    expected: Option<&str>,
) {
    let name = name.borrow();
    assert_eq!(resp.header_str(name), expected, "header {name}");
}

#[track_caller]
pub fn assert_link_sec_hdrs(resp: &CoreResponse) {
    assert_hdr(resp, header::CACHE_CONTROL, Some("no-store"));
    assert_hdr(resp, header::REFERRER_POLICY, Some("no-referrer"));
    assert_hdr(resp, header::X_CONTENT_TYPE_OPTIONS, Some("nosniff"));
}

async fn resolve_body(body: &CoreBody, objects: &dyn ObjectStore) -> Bytes {
    match body {
        CoreBody::Bytes(b) => b.clone(),
        CoreBody::ObjectRange {
            key,
            offset,
            length,
        } => match (*offset, *length) {
            (Some(s), Some(l)) => objects.get_range(key, s..s + l).await.unwrap(),
            (None, None) => objects.get(key).await.unwrap().unwrap(),
            (Some(s), None) => {
                let end = objects.head(key).await.unwrap().unwrap().size;
                objects.get_range(key, s..end).await.unwrap()
            }
            (None, Some(l)) => objects.get_range(key, 0..l).await.unwrap(),
        },
        _ => panic!("expected buffered or ObjectRange body"),
    }
}

pub fn basic_header(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

pub fn pseudo_random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed;

    (0..len)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);

            (s >> 32) as u8
        })
        .collect()
}

pub fn make_single_file_commit(filename: &str, content: &[u8], msg: &str) -> (Oid, Bytes) {
    let b_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Blob, content);
    let tree = make_tree(&[("100644", filename, b_oid)]);
    let t_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Tree, &tree);
    let commit = make_commit(t_oid, &[], 1_780_000_000, &format!("{msg}\n"));
    let c_oid = compute_object_oid(ObjectFormat::Sha1, ObjectKind::Commit, &commit);
    let objs = [
        (ObjectKind::Blob, content),
        (ObjectKind::Tree, tree.as_slice()),
        (ObjectKind::Commit, commit.as_slice()),
    ];
    let (pack, _) = write_pack_from_objects(ObjectFormat::Sha1, &objs);

    (c_oid, pack)
}

type CommitRecordsHook =
    Box<dyn Fn(&MemMeta, &RepoDid, &RecordCommitTx) -> Option<PortError> + Send + Sync>;
type DeleteLfsHook = Box<dyn Fn(&RepoDid, &[Sha256Digest]) + Send + Sync>;
type DeleteObjectsHook = Box<dyn Fn(&[String]) + Send + Sync>;

type FaultMetaStore = RepoStoreClient<FaultRepoTransport>;

#[derive(Default)]
struct FaultState {
    fail_create_repo: AtomicBool,
    fail_commit_records: AtomicBool,
    fail_commit_push: AtomicBool,
    fail_apply_compaction: AtomicBool,
    fail_list_private_ops: AtomicBool,
    lookup_objects_calls: AtomicUsize,
    commit_records_hook: Mutex<Option<CommitRecordsHook>>,
    on_delete_lfs_objects: Mutex<Option<DeleteLfsHook>>,
    stage_snapshot_records: Mutex<Vec<(bool, usize)>>,
    commit_push_indexes: Mutex<Vec<Option<PackIndex>>>,
    apply_compaction_txs: Mutex<Vec<CompactionSwapTx>>,
    list_private_ops_limits: Mutex<Vec<u32>>,
}

pub struct FaultRepoTransport {
    inner: Arc<MemMeta>,
    objects: Arc<MemObjects>,
    pub stage_snapshot_calls: AtomicUsize,
    s: FaultState,
}

impl FaultRepoTransport {
    fn new(inner: Arc<MemMeta>, objects: Arc<MemObjects>) -> Arc<FaultMetaStore> {
        let t = Self {
            inner,
            objects,
            stage_snapshot_calls: AtomicUsize::new(0),
            s: FaultState::default(),
        };

        Arc::new(RepoStoreClient::new(t))
    }

    pub fn set_fail_create_repo(&self, v: bool) {
        self.s.fail_create_repo.store(v, Ordering::SeqCst);
    }

    pub fn set_fail_commit_records(&self, v: bool) {
        self.s.fail_commit_records.store(v, Ordering::SeqCst);
    }

    pub fn set_fail_commit_push(&self, v: bool) {
        self.s.fail_commit_push.store(v, Ordering::SeqCst);
    }

    pub fn set_fail_apply_compaction(&self, v: bool) {
        self.s.fail_apply_compaction.store(v, Ordering::SeqCst);
    }

    pub fn set_fail_list_private_ops(&self, v: bool) {
        self.s.fail_list_private_ops.store(v, Ordering::SeqCst);
    }

    pub fn lookup_objects_calls(&self) -> usize {
        self.s.lookup_objects_calls.load(Ordering::SeqCst)
    }

    pub fn reset_lookup_objects_calls(&self) {
        self.s.lookup_objects_calls.store(0, Ordering::SeqCst);
    }

    pub fn take_stage_snapshot_records(&self) -> Vec<(bool, usize)> {
        std::mem::take(&mut *self.s.stage_snapshot_records.lock().unwrap())
    }

    pub fn take_commit_push_indexes(&self) -> Vec<Option<PackIndex>> {
        std::mem::take(&mut *self.s.commit_push_indexes.lock().unwrap())
    }

    pub fn take_apply_compaction_indexes(&self) -> Vec<CompactionIndex> {
        self.take_apply_compaction_txs()
            .into_iter()
            .map(|tx| tx.objects)
            .collect()
    }

    pub fn take_apply_compaction_txs(&self) -> Vec<CompactionSwapTx> {
        std::mem::take(&mut *self.s.apply_compaction_txs.lock().unwrap())
    }

    pub fn take_list_private_ops_limits(&self) -> Vec<u32> {
        std::mem::take(&mut *self.s.list_private_ops_limits.lock().unwrap())
    }

    pub fn set_commit_records_hook(
        &self,
        hook: impl Fn(&MemMeta, &RepoDid, &RecordCommitTx) -> Option<PortError> + Send + Sync + 'static,
    ) {
        *self.s.commit_records_hook.lock().unwrap() = Some(Box::new(hook));
    }

    pub fn set_on_delete_lfs_objects(
        &self,
        hook: impl Fn(&RepoDid, &[Sha256Digest]) + Send + Sync + 'static,
    ) {
        *self.s.on_delete_lfs_objects.lock().unwrap() = Some(Box::new(hook));
    }
}

fn injected(name: &str) -> PortError {
    PortError::Unavailable(format!("injected {name} failure"))
}

#[portable_async_trait]
impl RepoOpTransport for FaultRepoTransport {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        let any = &op as &dyn Any;
        match O::METHOD {
            <LookupObjectsReq as RpcMethod>::METHOD => {
                self.s.lookup_objects_calls.fetch_add(1, Ordering::SeqCst);
            }
            <CreateRepoReq as RpcMethod>::METHOD
                if self.s.fail_create_repo.load(Ordering::SeqCst) =>
            {
                return Err(injected("create_repo"));
            }
            <PushCommitTx as RpcMethod>::METHOD => {
                if let Some(tx) = any.downcast_ref::<PushCommitTx>() {
                    let idx = tx.pack.as_ref().map(|p| p.index.clone());
                    self.s.commit_push_indexes.lock().unwrap().push(idx);
                }
                if self.s.fail_commit_push.load(Ordering::SeqCst) {
                    return Err(injected("commit_push"));
                }
            }
            <RecordCommitTx as RpcMethod>::METHOD => {
                if self.s.fail_commit_records.load(Ordering::SeqCst) {
                    return Err(injected("commit_records"));
                }
                if let Some(tx) = any.downcast_ref::<RecordCommitTx>()
                    && let Some(err) = self
                        .s
                        .commit_records_hook
                        .lock()
                        .unwrap()
                        .as_ref()
                        .and_then(|hook| hook(self.inner.as_ref(), repo, tx))
                {
                    return Err(err);
                }
            }
            <ListPrivateOpsReq as RpcMethod>::METHOD => {
                if let Some(req) = any.downcast_ref::<ListPrivateOpsReq>() {
                    self.s
                        .list_private_ops_limits
                        .lock()
                        .unwrap()
                        .push(req.limit);
                }
                if self.s.fail_list_private_ops.load(Ordering::SeqCst) {
                    return Err(injected("list_private_ops"));
                }
            }
            <CompactionSwapTx as RpcMethod>::METHOD => {
                if let Some(tx) = any.downcast_ref::<CompactionSwapTx>() {
                    self.s.apply_compaction_txs.lock().unwrap().push(tx.clone());
                }
                if self.s.fail_apply_compaction.load(Ordering::SeqCst) {
                    return Err(injected("apply_compaction"));
                }
            }
            <DeleteLfsObjectsReq as RpcMethod>::METHOD => {
                if let Some(req) = any.downcast_ref::<DeleteLfsObjectsReq>()
                    && let Some(hook) = self.s.on_delete_lfs_objects.lock().unwrap().as_ref()
                {
                    hook(repo, &req.oids);
                }
            }
            _ => {}
        }

        self.inner.transport().exec_repo(repo, op).await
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

        let commits = self
            .objects
            .get(snapshot_key)
            .await?
            .and_then(|b| decode_git_snapshot_ndjson_gz(&b).ok())
            .map(|s| s.commits.len())
            .unwrap_or(0);
        self.s
            .stage_snapshot_records
            .lock()
            .unwrap()
            .push((include_commits, commits));

        Ok(())
    }
}

pub struct SpyObjectStore {
    inner: Arc<MemObjects>,
    heads: AtomicUsize,
    fail_deletes: AtomicBool,
    on_delete_batch: Mutex<Option<DeleteObjectsHook>>,
}

impl SpyObjectStore {
    fn new(inner: Arc<MemObjects>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            heads: AtomicUsize::new(0),
            fail_deletes: AtomicBool::new(false),
            on_delete_batch: Mutex::new(None),
        })
    }

    pub fn head_count(&self) -> usize {
        self.heads.load(Ordering::SeqCst)
    }

    pub fn reset_heads(&self) {
        self.heads.store(0, Ordering::SeqCst);
    }

    pub fn set_fail_deletes(&self, fail: bool) {
        self.fail_deletes.store(fail, Ordering::SeqCst);
    }

    pub fn set_on_delete_batch(&self, hook: impl Fn(&[String]) + Send + Sync + 'static) {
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
            return Err(injected("object delete"));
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

pub struct LocalComputeOffload {
    objects: Arc<MemObjects>,
    http: Arc<MockHttp>,
    clock: Arc<ManualClock>,
    pub remote_sync_calls: AtomicUsize,
    pub local_fork_calls: AtomicUsize,
    pub last_remote_sync_index_key: Mutex<Option<String>>,
    pub last_compact_index_key: Mutex<Option<String>>,
    pub last_local_fork_index_key: Mutex<Option<String>>,
}

impl LocalComputeOffload {
    fn new(objects: Arc<MemObjects>, http: Arc<MockHttp>, clock: Arc<ManualClock>) -> Arc<Self> {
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

    pub fn context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.objects) as Arc<dyn ObjectStore>,
            http: Arc::clone(&self.http) as Arc<dyn HttpClient>,
            clock: Arc::clone(&self.clock) as Arc<dyn Clock>,
            entropy: Arc::new(SeededEntropy::new(41)),
            pack_limits: PackLimits::native_default(),
        }
    }
}

fn staged_pack_key(pack: Option<&PreparedPackSummary>) -> Option<String> {
    match pack {
        Some(PreparedPackSummary {
            index: PackIndex::Staged { index_key },
            ..
        }) => Some(index_key.clone()),
        _ => None,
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
        let res = compute::execute_remote_sync(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_remote_sync_index_key.lock().unwrap() = staged_pack_key(res.pack.as_ref());

        Ok(res)
    }

    async fn run_local_fork(&self, req: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        self.local_fork_calls.fetch_add(1, Ordering::SeqCst);
        let res = compute::execute_local_fork(&self.context(), req)
            .await
            .map_err(|e| PortError::Internal(e.to_string()))?;
        *self.last_local_fork_index_key.lock().unwrap() = staged_pack_key(res.pack.as_ref());

        Ok(res)
    }
}

pub struct StubCompactionOffload {
    pub compact_calls: AtomicI64,
    expected_oid: Oid,
    retire_pack_id: Mutex<String>,
}

impl StubCompactionOffload {
    pub fn new(expected_oid: Oid) -> Arc<Self> {
        Arc::new(Self {
            compact_calls: AtomicI64::new(0),
            expected_oid,
            retire_pack_id: Mutex::new("offload-pack-1".into()),
        })
    }

    pub fn set_retire_pack_id(&self, pack_id: String) {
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
        let retire_id = self.retire_pack_id.lock().unwrap().clone();
        let loc = PackLocation {
            oid: self.expected_oid,
            kind: ObjectKind::Commit,
            pack_id: "offload-l1".into(),
            pack_offset: 12,
            compressed_len: 10,
            uncompressed_len: 20,
            delta_base: None,
        };

        let new_pack = PackMeta {
            pack_id: "offload-l1".into(),
            level: 1,
            byte_size: 1024,
            object_count: 1,
            inline_bytes: None,
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(1_780_000_000),
            clean: true,
        };

        let summary = CompactionSummary {
            new_pack_id: Some("offload-l1".into()),
            packs_retired: 1,
            objects_kept: 1,
            objects_pruned: 0,
            bytes_written: 1024,
            bytes_reclaimed: 0,
        };
        let plan = Some(CompactionPlan {
            new_pack,
            objects: CompactionIndex::Inline { objects: vec![loc] },
            retire_pack_ids: vec![retire_id],
        });

        Ok(OffloadedCompactionResult { summary, plan })
    }

    async fn run_remote_sync(&self, _: RemoteSyncRequest) -> Result<RemoteSyncSummary, PortError> {
        Err(PortError::Unsupported("unused".into()))
    }

    async fn run_local_fork(&self, _: LocalForkRequest) -> Result<RemoteSyncSummary, PortError> {
        Err(PortError::Unsupported("unused".into()))
    }
}

pub fn install_mock_git_v2_remote(
    http: &MockHttp,
    host: &str,
    format: ObjectFormat,
    tip: Oid,
    pack_bytes: Bytes,
    fail_flag: Option<Arc<AtomicBool>>,
) {
    let host = host.to_owned();
    let fmt = match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    };

    http.set_handler(move |req| {
        if req.url.host_str() != Some(host.as_str()) {
            return None;
        }

        if fail_flag.as_ref().is_some_and(|f| f.load(Ordering::SeqCst)) {
            return Some(Ok(HttpResponse {
                status: StatusCode::BAD_GATEWAY,
                headers: HeaderMap::new(),
                body: Bytes::from_static(b"upstream down"),
            }));
        }

        let body = if req.url.path().ends_with("/info/refs") {
            let mut b = Vec::new();
            let fmt_line = format!("object-format={fmt}\n");
            for line in [
                "# service=git-upload-pack\n",
                "",
                "version 2\n",
                "ls-refs=unborn\n",
                "fetch=shallow filter\n",
                &fmt_line,
                "",
            ] {
                if line.is_empty() {
                    b.extend_from_slice(b"0000");
                } else {
                    write_str(&mut b, line).unwrap();
                }
            }

            b
        } else if req.url.path().ends_with("/git-upload-pack") {
            let raw = req.body.as_deref().unwrap_or(&[]);
            match parse_upload_pack_request(raw, format).unwrap() {
                prusik_git::UploadPackRequest::V2LsRefs(ls) => {
                    let refs = BTreeMap::from([(RefName::new("refs/heads/main").unwrap(), tip)]);
                    let snap = RefSnapshot {
                        default_branch: BranchName::new("main").unwrap(),
                        refs,
                    };
                    format_ls_refs_response(&ls, &snap, &BTreeMap::new())
                }
                prusik_git::UploadPackRequest::V2Fetch(f) => {
                    let opts = prusik_git::V2FetchResponseOpts {
                        sideband_all: f.sideband_all,
                        no_progress: f.no_progress,
                        ..Default::default()
                    };
                    format_v2_fetch_response(&opts, &pack_bytes)
                }
                other => panic!("unexpected upload-pack request: {other:?}"),
            }
        } else {
            return None;
        };

        Some(Ok(HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from(body),
        }))
    });
}

pub struct Harness {
    pub service: KnotService,
    pub objects: Arc<MemObjects>,
    pub firehose: Arc<MemFirehose>,
    pub meta: Arc<MemMeta>,
    pub registry: Arc<MemRegistry>,
    pub http: Arc<MockHttp>,
    pub clock: Arc<ManualClock>,
    pub knot_signer: Arc<K256Signer>,
    pub alice: AccountDid,
    pub alice_signer: K256Signer,
    pub bob: AccountDid,
    pub bob_signer: K256Signer,
    pub now_secs: i64,
    jti_seq: AtomicUsize,
}

impl Harness {
    pub fn new() -> Self {
        Self::with_config(|_| {})
    }

    pub fn with_config(cfg: impl FnOnce(&mut KnotConfig)) -> Self {
        Self::with_objects_and_config(Arc::new(MemObjects::new()), cfg)
    }

    pub fn with_objects_and_config(
        objects: Arc<MemObjects>,
        cfg: impl FnOnce(&mut KnotConfig),
    ) -> Self {
        Self::build(objects, false, cfg).0
    }

    pub fn with_fault_meta(cfg: impl FnOnce(&mut KnotConfig)) -> (Self, Arc<FaultMetaStore>) {
        let (h, _, fm) = Self::with_spies(Arc::new(MemObjects::new()), cfg);
        (h, fm)
    }

    pub fn with_spies(
        objects: Arc<MemObjects>,
        cfg: impl FnOnce(&mut KnotConfig),
    ) -> (Self, Arc<SpyObjectStore>, Arc<FaultMetaStore>) {
        let (h, spy, fm) = Self::build(objects, true, cfg);
        (h, spy.unwrap(), fm.unwrap())
    }

    pub fn with_local_offload(
        cfg: impl FnOnce(&mut KnotConfig),
    ) -> (
        Self,
        Arc<LocalComputeOffload>,
        Arc<FaultMetaStore>,
        Arc<MockHttp>,
    ) {
        let objects = Arc::new(MemObjects::new());
        let worker_http = Arc::new(MockHttp::new());
        let now = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now as u64) * 1_000_000));
        let offload = LocalComputeOffload::new(
            Arc::clone(&objects),
            Arc::clone(&worker_http),
            Arc::clone(&clock),
        );
        let oc = Arc::clone(&offload);
        let (h, _, fm) = Self::build_with_clock(clock, now, objects, true, move |c| {
            c.compute_offload = Some(oc);
            cfg(c);
        });

        (h, offload, fm.unwrap(), worker_http)
    }

    fn build(
        objects: Arc<MemObjects>,
        spies: bool,
        cfg: impl FnOnce(&mut KnotConfig),
    ) -> (
        Self,
        Option<Arc<SpyObjectStore>>,
        Option<Arc<FaultMetaStore>>,
    ) {
        let now = 1_780_309_900i64;
        let clock = Arc::new(ManualClock::new((now as u64) * 1_000_000));

        Self::build_with_clock(clock, now, objects, spies, cfg)
    }

    fn build_with_clock(
        clock: Arc<ManualClock>,
        now_secs: i64,
        objects: Arc<MemObjects>,
        spies: bool,
        configure: impl FnOnce(&mut KnotConfig),
    ) -> (
        Self,
        Option<Arc<SpyObjectStore>>,
        Option<Arc<FaultMetaStore>>,
    ) {
        let spy = spies.then(|| SpyObjectStore::new(Arc::clone(&objects)));
        let obj_port: Arc<dyn ObjectStore> = match &spy {
            Some(s) => Arc::clone(s) as Arc<dyn ObjectStore>,
            None => Arc::clone(&objects) as Arc<dyn ObjectStore>,
        };

        let clk_port: Arc<dyn Clock> = Arc::clone(&clock) as Arc<dyn Clock>;
        let meta = Arc::new(
            MemRepoTransport::with_clock(Arc::clone(&clk_port))
                .with_objects(Arc::clone(&obj_port))
                .into_store(),
        );
        let fm = spies.then(|| FaultRepoTransport::new(Arc::clone(&meta), Arc::clone(&objects)));
        let meta_port: Arc<dyn RepoMetaStore> = match &fm {
            Some(f) => Arc::clone(f) as Arc<dyn RepoMetaStore>,
            None => Arc::clone(&meta) as Arc<dyn RepoMetaStore>,
        };

        let registry =
            Arc::new(MemRegistryTransport::with_clock(Arc::clone(&clk_port)).into_store());

        let alice = AccountDid::new("did:plc:aliceuser1234567890abcd").unwrap();
        let alice_signer = K256Signer::from_slice(&[11u8; 32]).unwrap();
        let bob = AccountDid::new("did:plc:bobuser1234567890abcdef").unwrap();
        let bob_signer = K256Signer::from_slice(&[22u8; 32]).unwrap();
        let knot_signer = Arc::new(K256Signer::from_slice(&[99u8; 32]).unwrap());

        let http = Arc::new(MockHttp::new());
        for (did, handle, s) in [
            (&alice, "alice.example.com", &alice_signer),
            (&bob, "bob.example.com", &bob_signer),
        ] {
            http.register_did_actor(
                did.as_str(),
                handle,
                &s.multikey(),
                Some("https://pds.example.com"),
                None,
            );
        }

        let firehose = Arc::new(MemFirehose::default());
        let url = Url::parse("https://knot.example.com").unwrap();
        let mut config = KnotConfig::new("knot.example.com", url);
        config.plc_url = "local".to_owned();
        config.default_object_format = ObjectFormat::Sha1;
        config.admission = AdmissionPolicy::Open;
        config.admins = vec![alice.clone()];
        config.contact_email = Some("ops@example.com".to_owned());
        configure(&mut config);

        let ports = KnotPorts {
            objects: obj_port,
            meta: meta_port,
            registry: Arc::clone(&registry) as Arc<dyn RegistryStore>,
            firehose: Arc::clone(&firehose) as Arc<dyn FirehoseHub>,
            http: Arc::clone(&http) as Arc<dyn HttpClient>,
            clock: clk_port,
            entropy: Arc::new(SeededEntropy::new(7)),
            signer: Arc::clone(&knot_signer) as Arc<dyn prusik_ports::Signer>,
        };

        let service = KnotService::new(config, ports).unwrap();
        let h = Self {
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
            jti_seq: AtomicUsize::new(1),
        };

        (h, spy, fm)
    }

    pub fn knot(&self) -> &str {
        self.service.knot_id.as_str()
    }

    pub fn alice(&self) -> Actor<'_> {
        (&self.alice_signer, &self.alice)
    }

    pub fn bob(&self) -> Actor<'_> {
        (&self.bob_signer, &self.bob)
    }

    fn next_jti(&self) -> String {
        format!("jti-{}", self.jti_seq.fetch_add(1, Ordering::Relaxed))
    }

    pub fn register_actor(&self, did: &str, handle: &str, signer: &K256Signer) {
        self.register_actor_with_pds(did, handle, signer, "https://pds.example.com", None);
    }

    pub fn register_actor_with_pds(
        &self,
        did: &str,
        handle: &str,
        signer: &K256Signer,
        pds: &str,
        knot: Option<&str>,
    ) {
        self.http
            .register_did_actor(did, handle, &signer.multikey(), Some(pds), knot);
    }

    fn register_service_did(
        &self,
        did: &str,
        signer: &K256Signer,
        svc: Option<(&str, &str, String)>,
    ) {
        let services = match svc {
            Some((id, ty, ep)) => json!([{ "id": id, "type": ty, "serviceEndpoint": ep }]),
            None => json!([]),
        };

        let doc = json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#atproto"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": signer.multikey(),
            }],
            "service": services,
        });

        self.http
            .register_did_doc(did, serde_json::to_vec(&doc).unwrap());
    }

    pub fn register_indexer(&self, did: &str, signer: &K256Signer, with_service: bool) {
        let host = did
            .strip_prefix("did:web:")
            .unwrap_or("indexer.example.com");
        let ep = with_service.then(|| {
            (
                "#tangled_indexer",
                "TangledIndexer",
                format!("https://{host}"),
            )
        });
        self.register_service_did(did, signer, ep);
    }

    pub fn register_spindle(&self, did: &str, signer: &K256Signer, endpoint: Option<&str>) {
        let ep = endpoint.map(|u| ("#tangled_spindle", "TangledSpindle", u.to_owned()));
        self.register_service_did(did, signer, ep);
    }

    pub fn verify_knot_jwt(&self, auth_header: &str, aud: &str, lxm: &str) {
        let tok = auth_header.strip_prefix("Bearer ").expect("Bearer header");
        let parsed = parse_service_jwt(tok).expect("valid Knot JWT");
        assert_eq!(parsed.claims.iss.as_str(), self.knot());
        assert_eq!(parsed.claims.aud_raw, aud);

        let now = self.clock.now_unix_seconds();
        parsed
            .check_claims(&[aud], &[lxm], now)
            .expect("Knot JWT claims");

        let pk = PublicKey {
            codec: KeyCodec::Secp256k1,
            bytes: prusik_ports::Signer::public_key_compressed(self.knot_signer.as_ref()).to_vec(),
        };
        parsed.verify_signature(&pk).expect("Knot JWT sig");
    }

    pub fn compute_context(&self) -> ComputeContext {
        ComputeContext {
            objects: Arc::clone(&self.service.objects),
            http: Arc::clone(&self.service.http),
            clock: Arc::clone(&self.service.clock),
            entropy: Arc::clone(&self.service.entropy),
            pack_limits: self.service.config.pack_limits,
        }
    }

    pub async fn resolve_body(&self, body: &CoreBody) -> Bytes {
        resolve_body(body, self.objects.as_ref()).await
    }

    pub async fn list_keys(&self, prefix: &str) -> Vec<String> {
        let page = self.objects.list(prefix, None, 100).await.unwrap();
        page.objects.into_iter().map(|o| o.key).collect()
    }

    pub fn jwt(
        &self,
        signer: &K256Signer,
        iss: &AccountDid,
        aud: &str,
        lxm: &str,
        jti: &str,
    ) -> String {
        let iat = self.clock.now_unix_seconds();
        let claims = ServiceJwtClaims {
            iss: iss.as_str(),
            aud,
            lxm,
            jti,
            iat,
            exp: iat + 120,
        };

        mint_service_jwt(signer, claims).unwrap()
    }

    pub fn bearer(&self, (signer, iss): Actor<'_>, aud: &str, lxm: &str) -> String {
        format!(
            "Bearer {}",
            self.jwt(signer, iss, aud, lxm, &self.next_jti())
        )
    }

    pub async fn send(&self, req: CoreRequest) -> CoreResponse {
        self.service.handle_http(req).await
    }

    pub async fn req(
        &self,
        method: Method,
        path: &str,
        query: Option<&str>,
        hdrs: &[(HeaderName, &str)],
        body: impl Into<Bytes>,
    ) -> CoreResponse {
        let mut r = CoreRequest::new(method, path);
        r.body = body.into();
        if let Some(q) = query {
            r = r.with_query(q);
        }

        for (k, v) in hdrs {
            r = r.with_header(k.clone(), v);
        }

        self.send(r).await
    }

    pub async fn get(&self, path: impl Into<String>, query: Option<&str>) -> CoreResponse {
        let path = path.into();
        self.req(Method::GET, &path, query, &[], Bytes::new()).await
    }

    pub async fn get_hdrs(
        &self,
        path: &str,
        query: Option<&str>,
        hdrs: &[(HeaderName, &str)],
    ) -> CoreResponse {
        self.req(Method::GET, path, query, hdrs, Bytes::new()).await
    }

    pub async fn head_hdrs(
        &self,
        path: &str,
        query: Option<&str>,
        hdrs: &[(HeaderName, &str)],
    ) -> CoreResponse {
        self.req(Method::HEAD, path, query, hdrs, Bytes::new())
            .await
    }

    pub async fn post_raw(
        &self,
        path: &str,
        body: impl Into<Bytes>,
        auth: Option<&str>,
    ) -> CoreResponse {
        let mut r = CoreRequest::post(path, body);
        if let Some(a) = auth {
            r = r.with_header(header::AUTHORIZATION, a);
        }

        self.send(r).await
    }

    pub async fn post_xrpc(
        &self,
        who: Actor<'_>,
        aud: &str,
        lxm: &str,
        payload: &Value,
    ) -> CoreResponse {
        let auth = self.bearer(who, aud, lxm);
        let body = serde_json::to_vec(payload).unwrap();

        self.post_raw(&format!("/xrpc/{lxm}"), body, Some(&auth))
            .await
    }

    pub async fn get_xrpc(
        &self,
        who: Actor<'_>,
        aud: &str,
        lxm: &str,
        query: Option<&str>,
    ) -> CoreResponse {
        let auth = self.bearer(who, aud, lxm);
        let path = format!("/xrpc/{lxm}");

        self.get_hdrs(&path, query, &[(header::AUTHORIZATION, &auth)])
            .await
    }

    pub async fn alice_post(&self, aud: &str, lxm: &str, payload: &Value) -> CoreResponse {
        self.post_xrpc(self.alice(), aud, lxm, payload).await
    }

    pub async fn alice_get(&self, aud: &str, lxm: &str, query: Option<&str>) -> CoreResponse {
        self.get_xrpc(self.alice(), aud, lxm, query).await
    }

    pub async fn bob_post(&self, aud: &str, lxm: &str, payload: &Value) -> CoreResponse {
        self.post_xrpc(self.bob(), aud, lxm, payload).await
    }

    pub async fn bob_get(&self, aud: &str, lxm: &str, query: Option<&str>) -> CoreResponse {
        self.get_xrpc(self.bob(), aud, lxm, query).await
    }

    pub async fn create_repo(&self, name: &str, private: bool) -> String {
        let body = json!({ "name": name, "description": "test repo", "private": private });
        let resp = self
            .alice_post(self.knot(), "org.tangled.repo.createRepo", &body)
            .await;
        assert_ok(&resp);
        assert_hdr(&resp, header::CACHE_CONTROL, Some("no-store"));

        json_body(&resp)["did"].as_str().unwrap().to_owned()
    }

    pub async fn add_collaborator(&self, repo_did: &str, subject: &AccountDid) {
        let body = json!({
            "repo": repo_did,
            "collection": COLLABORATOR_COLLECTION,
            "rkey": subject.as_str(),
            "record": { "$type": COLLABORATOR_COLLECTION },
        });

        assert_ok(
            &self
                .alice_post(repo_did, "com.atproto.repo.createRecord", &body)
                .await,
        );
    }

    pub async fn create_ticket(&self, who: Actor<'_>, repo: &str, title: &str) -> CoreResponse {
        let body = json!({
            "repo": repo,
            "collection": TICKET_COLLECTION,
            "record": { "$type": TICKET_COLLECTION, "title": title },
        });

        self.post_xrpc(who, repo, "com.atproto.repo.createRecord", &body)
            .await
    }

    pub async fn alice_ticket(&self, repo: &str, title: &str) -> Value {
        ok_json(&self.create_ticket(self.alice(), repo, title).await)
    }

    pub async fn refresh_lease(&self, repo: &str, indexer: Option<&str>) -> CoreResponse {
        let body = match indexer {
            Some(i) => json!({ "repo": repo, "indexer": i }),
            None => json!({ "repo": repo }),
        };

        self.alice_post(repo, "org.tangled.space.refreshLease", &body)
            .await
    }

    pub async fn delete_repo(&self, who: Actor<'_>, repo: &str, force: bool) -> CoreResponse {
        let body = json!({ "repo": repo, "force": force });

        self.post_xrpc(who, repo, "org.tangled.repo.deleteRepo", &body)
            .await
    }

    pub async fn push_pack(
        &self,
        repo_did: &str,
        old: Oid,
        new: Oid,
        ref_name: &str,
        pack: &[u8],
    ) -> CoreResponse {
        let body = build_receive_pack_body(old, new, ref_name, "report-status", pack);
        let auth = self.bearer(self.alice(), repo_did, "org.tangled.git.receivePack");

        self.post_raw(&format!("/{repo_did}/git-receive-pack"), body, Some(&auth))
            .await
    }

    pub async fn push_main(&self, repo_did: &str, new: Oid, pack: &[u8]) -> CoreResponse {
        self.push_pack(
            repo_did,
            Oid::null(new.format()),
            new,
            "refs/heads/main",
            pack,
        )
        .await
    }

    pub async fn seed_pack(
        &self,
        repo_did: &RepoDid,
        pack_id: &str,
        ref_name: &str,
        tip: Oid,
        pack: Bytes,
        inline: bool,
    ) {
        let lim = self.service.config.pack_limits;
        let ing = prusik_git::ingest_pack(pack.clone(), pack_id, tip.format(), lim, None, &[tip])
            .await
            .unwrap();

        if !inline {
            let key = prusik_git::pack_object_key(repo_did, pack_id);
            self.objects
                .put(&key, pack.clone(), PutOptions::default())
                .await
                .unwrap();
        }

        let meta = PackMeta {
            pack_id: pack_id.into(),
            level: 0,
            byte_size: pack.len() as u64,
            object_count: ing.object_count,
            inline_bytes: inline.then_some(pack),
            state: PackState::Active,
            created_at_secs: UnixSeconds::new(self.now_secs),
            clean: false,
        };

        let index = PackIndex::Inline {
            objects: ing.objects,
            commits: ing.commits,
        };
        let upd = RefUpdate {
            name: RefName::new(ref_name).unwrap(),
            transition: RefTransition::Create { new: tip },
        };
        let tx = PushCommitTx {
            ref_updates: vec![upd],
            new_default_branch: None,
            pack: Some(PushPack { meta, index }),
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };
        self.meta.commit_push(repo_did, tx).await.unwrap();
    }
}
