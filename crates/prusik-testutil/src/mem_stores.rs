//! Real in-memory `rusqlite` test implementations of
//! [`prusik_ports::GitMetaReader`], [`prusik_ports::RepoMetaStore`], and
//! [`prusik_ports::RegistryStore`] built over `prusik-sqlite`.

use std::any::Any;
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use prusik_ports::{
    Clock, CommitGraphQuery, CommitRow, CompactionIndex, CompactionSwapTx, HostedRepo, ObjectStore,
    PackIndex, PackLocation, PackMeta, PortError, PushCommitTx, PushPack, PutOptions, RecordWrite,
    RecordWriteKind, SocialIndexEntry, SocialRecordMeta, StoredBlobMeta, StoredRecord,
    SwapCondition, portable_async_trait,
};
use prusik_sqlite::migrations::{REGISTRY_MIGRATIONS, REPO_MIGRATIONS};
use prusik_sqlite::registry::rpc::{IsBlockedReq, IsMemberReq};
use prusik_sqlite::repo::rpc::{LookupObjectsReq, PrefetchCommitGraphReq};
use prusik_sqlite::repo::{atproto, git, lifecycle, schema, snapshot};
use prusik_sqlite::{
    MissingRepoPolicy, RegistryExecCtx, RegistryOp, RegistryOpTransport, RegistryStoreClient,
    RepoOp, RepoOpTransport, RepoStoreClient, RpcMethod, RusqliteSession, SqlExt, SqlParam,
    SqlSession, open_sqlite, run_repo_op,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RefName, RepoDid, RepoName,
    RepoRkey, UnixSeconds, Visibility,
};
use rusqlite::Connection;

const SNAPSHOT_PAGE_LIMIT: u32 = 512;

/// In-memory [`prusik_ports::GitMetaReader`] + [`prusik_ports::RepoMetaStore`]
/// backed by real per-repository in-memory SQLite connections.
pub type MemRepoMetaStore = RepoStoreClient<MemRepoTransport>;

/// In-memory [`prusik_ports::RegistryStore`] backed by a real in-memory SQLite
/// connection.
pub type MemRegistry = RegistryStoreClient<MemRegistryTransport>;

fn clock_micros(clock: Option<&Arc<dyn Clock>>) -> u64 {
    clock.map(|c| c.now_unix_micros()).unwrap_or(0)
}

fn clock_unix_secs(clock: Option<&Arc<dyn Clock>>) -> UnixSeconds {
    UnixSeconds::new(clock.map(|c| c.now_unix_seconds()).unwrap_or(0))
}

fn default_hosted_repo(repo: RepoDid, default_branch: &str) -> HostedRepo {
    HostedRepo {
        did: repo,
        owner: AccountDid::new("did:plc:testowner1234567890abcd").unwrap(),
        rkey: RepoRkey::new("test-repo").unwrap(),
        name: RepoName::new("test-repo").unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::default(),
        default_branch: BranchName::new(default_branch).unwrap(),
        description: None,
        created_at_secs: UnixSeconds::new(0),
    }
}

fn staged_index_key<O: RepoOp>(op: &O) -> Option<(&str, &'static str)> {
    let any = op as &dyn Any;
    if let Some(tx) = any.downcast_ref::<PushCommitTx>()
        && let Some(pack) = &tx.pack
        && let PackIndex::Staged { index_key } = &pack.index
    {
        return Some((index_key.as_str(), "pack"));
    }

    if let Some(tx) = any.downcast_ref::<CompactionSwapTx>()
        && let CompactionIndex::Staged { index_key } = &tx.objects
    {
        return Some((index_key.as_str(), "compaction"));
    }

    None
}

/// In-memory [`RepoOpTransport`] backed by real per-repository `rusqlite`
/// connections, with call counters, staged-index/snapshot support, and SQL
/// seeding helpers.
#[derive(Default)]
pub struct MemRepoTransport {
    repos: Mutex<HashMap<RepoDid, Arc<Mutex<Connection>>>>,
    lookup_calls: AtomicUsize,
    lookup_with_bases_calls: AtomicUsize,
    prefetch_calls: AtomicUsize,
    query_commits_calls: AtomicUsize,
    fail_delete_repo: AtomicBool,
    next_stage_id: AtomicU64,
    clock: Option<Arc<dyn Clock>>,
    objects: Option<Arc<dyn ObjectStore>>,
}

impl MemRepoTransport {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock: Some(clock),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn with_objects(mut self, objects: Arc<dyn ObjectStore>) -> Self {
        self.objects = Some(objects);
        self
    }

    pub fn with_repo(repo: RepoDid, default_branch: &str) -> Self {
        let transport = Self::new();
        transport.add_repo(default_hosted_repo(repo, default_branch));

        transport
    }

    pub const fn into_store(self) -> MemRepoMetaStore {
        RepoStoreClient::new(self)
    }

    fn open_repo_db(&self) -> Result<Connection, PortError> {
        let conn = open_sqlite(
            None,
            REPO_MIGRATIONS,
            true,
            clock_unix_secs(self.clock.as_ref()),
        )?;
        schema::init_staged_index_tables(&RusqliteSession::new(&conn))?;

        Ok(conn)
    }

    fn get_repo_conn(&self, repo: &RepoDid) -> Option<Arc<Mutex<Connection>>> {
        self.repos.lock().unwrap().get(repo).map(Arc::clone)
    }

    fn ensure_repo_conn(&self, repo: &RepoDid) -> Arc<Mutex<Connection>> {
        if let Some(existing) = self.get_repo_conn(repo) {
            return existing;
        }

        let conn = self.open_repo_db().unwrap();
        lifecycle::create_repo(
            &RusqliteSession::new(&conn),
            &default_hosted_repo(repo.clone(), "main"),
        )
        .unwrap();

        let arc = Arc::new(Mutex::new(conn));
        let mut repos = self.repos.lock().unwrap();

        Arc::clone(repos.entry(repo.clone()).or_insert(arc))
    }

    pub fn add_repo(&self, repo: HostedRepo) {
        let conn = self.open_repo_db().unwrap();
        lifecycle::create_repo(&RusqliteSession::new(&conn), &repo).unwrap();
        self.repos
            .lock()
            .unwrap()
            .insert(repo.did, Arc::new(Mutex::new(conn)));
    }

    pub fn has_repo(&self, repo: &RepoDid) -> bool {
        self.repos.lock().unwrap().contains_key(repo)
    }

    pub fn with_repo_session<R>(
        &self,
        repo: &RepoDid,
        f: impl FnOnce(&RusqliteSession<'_>) -> R,
    ) -> Option<R> {
        let conn = self.get_repo_conn(repo)?;
        let guard = conn.lock().unwrap();

        Some(f(&RusqliteSession::new(&guard)))
    }

    pub fn add_pack(
        &self,
        repo: &RepoDid,
        meta: &PackMeta,
        locations: &[PackLocation],
        commits: &[CommitRow],
    ) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        let tx = PushCommitTx {
            ref_updates: Vec::new(),
            new_default_branch: None,
            pack: Some(PushPack {
                meta: meta.clone(),
                index: PackIndex::Inline {
                    objects: locations.to_vec(),
                    commits: commits.to_vec(),
                },
            }),
            record_writes: Vec::new(),
            at_commit: None,
            outbox: None,
            reflog: None,
        };

        git::commit_push(
            &RusqliteSession::new(&guard),
            clock_unix_secs(self.clock.as_ref()),
            &tx,
            None,
        )
        .unwrap();
    }

    pub fn set_ref(&self, repo: &RepoDid, name: &RefName, oid: Oid) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        RusqliteSession::new(&guard)
            .exec(
                "INSERT OR REPLACE INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                &[
                    SqlParam::Text(name.as_str()),
                    SqlParam::Blob(oid.as_bytes()),
                    SqlParam::from(clock_unix_secs(self.clock.as_ref())),
                ],
            )
            .unwrap();
    }

    pub fn clear_refs(&self, repo: &RepoDid) {
        self.with_repo_session(repo, |s| s.exec("DELETE FROM git_refs", &[]).unwrap());
    }

    pub fn add_commit(&self, repo: &RepoDid, row: &CommitRow) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        let mut parents = Vec::with_capacity(row.parents.iter().map(|p| p.as_bytes().len()).sum());
        for p in &row.parents {
            parents.extend_from_slice(p.as_bytes());
        }

        RusqliteSession::new(&guard)
            .exec(
                "INSERT OR REPLACE INTO git_commits \
                 (oid, tree_oid, parents, author_time, committer_time, author_line, summary) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                &[
                    SqlParam::Blob(row.oid.as_bytes()),
                    SqlParam::Blob(row.tree_oid.as_bytes()),
                    SqlParam::Blob(&parents),
                    SqlParam::Int(row.author_time),
                    SqlParam::Int(row.committer_time),
                    SqlParam::Text(&row.author_line),
                    SqlParam::Text(&row.summary),
                ],
            )
            .unwrap();
    }

    pub fn put_record(
        &self,
        repo: &RepoDid,
        record: &StoredRecord,
        social: Option<&SocialIndexEntry>,
    ) {
        self.apply_record_write(
            repo,
            RecordWrite {
                collection: record.collection.clone(),
                rkey: record.rkey.clone(),
                swap: SwapCondition::Any,
                kind: RecordWriteKind::Put {
                    cid: record.cid,
                    body: record.body.clone(),
                },
                social: social.map(|s| SocialRecordMeta {
                    author: s.author.clone(),
                    parent: s.parent.clone(),
                    erased: s.erased,
                }),
                version: None,
            },
        );
    }

    pub fn apply_record_write(&self, repo: &RepoDid, write: RecordWrite) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        RusqliteSession::new(&guard)
            .transaction(|tx| atproto::apply_record_writes(tx, repo, &[write]))
            .unwrap();
    }

    pub fn register_blob_sync(&self, repo: &RepoDid, blob: &StoredBlobMeta) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        atproto::register_blob(&RusqliteSession::new(&guard), blob).unwrap();
    }

    pub fn compaction_scheduled_count(&self, repo: &RepoDid) -> usize {
        self.with_repo_session(repo, |s| {
            s.fetch_one::<i64>("SELECT COUNT(*) FROM compaction_schedule", &[])
                .unwrap() as usize
        })
        .unwrap_or(0)
    }

    pub fn lookup_calls(&self) -> usize {
        self.lookup_calls.load(Ordering::SeqCst)
    }

    pub fn lookup_with_bases_calls(&self) -> usize {
        self.lookup_with_bases_calls.load(Ordering::SeqCst)
    }

    pub fn prefetch_calls(&self) -> usize {
        self.prefetch_calls.load(Ordering::SeqCst)
    }

    pub fn query_commits_calls(&self) -> usize {
        self.query_commits_calls.load(Ordering::SeqCst)
    }

    pub fn reset_counts(&self) {
        self.lookup_calls.store(0, Ordering::SeqCst);
        self.lookup_with_bases_calls.store(0, Ordering::SeqCst);
        self.prefetch_calls.store(0, Ordering::SeqCst);
        self.query_commits_calls.store(0, Ordering::SeqCst);
    }

    pub fn set_fail_delete_repo(&self, fail: bool) {
        self.fail_delete_repo.store(fail, Ordering::SeqCst);
    }
}

#[portable_async_trait]
impl RepoOpTransport for MemRepoTransport {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        match O::METHOD {
            LookupObjectsReq::METHOD => {
                self.lookup_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(req) = (&op as &dyn Any).downcast_ref::<LookupObjectsReq>()
                    && req.max_delta_depth > 0
                {
                    self.lookup_with_bases_calls.fetch_add(1, Ordering::SeqCst);
                }
            }

            PrefetchCommitGraphReq::METHOD => {
                self.prefetch_calls.fetch_add(1, Ordering::SeqCst);
            }

            CommitGraphQuery::METHOD => {
                self.query_commits_calls.fetch_add(1, Ordering::SeqCst);
            }

            _ => {}
        }

        let staged_raw = if let Some((index_key, kind)) = staged_index_key(&op) {
            let Some(objects_store) = self.objects.as_deref() else {
                return Err(PortError::Unsupported(format!(
                    "staged {kind} index resolution requires MemRepoTransport::with_objects"
                )));
            };

            let raw = objects_store
                .get(index_key)
                .await?
                .ok_or_else(|| PortError::NotFound(format!("staged {kind} index {index_key}")))?;
            Some((raw, kind))
        } else {
            None
        };

        let conn = match O::POLICY.missing_repo {
            MissingRepoPolicy::Delete => {
                if self.fail_delete_repo.load(Ordering::SeqCst) {
                    return Err(PortError::Unavailable(
                        "injected meta delete_repo failure".into(),
                    ));
                }
                self.repos.lock().unwrap().remove(repo);
                return O::missing_repo_default().ok_or_else(|| {
                    PortError::Internal("delete op missing default response".to_owned())
                });
            }

            MissingRepoPolicy::Create => match self.get_repo_conn(repo) {
                Some(existing) => existing,
                None => {
                    let conn = Arc::new(Mutex::new(self.open_repo_db()?));
                    let mut repos = self.repos.lock().unwrap();
                    Arc::clone(repos.entry(repo.clone()).or_insert(conn))
                }
            },

            MissingRepoPolicy::Default => match self.get_repo_conn(repo) {
                Some(existing) => existing,
                None => {
                    return O::missing_repo_default().ok_or_else(|| {
                        PortError::Internal("default op missing default response".to_owned())
                    });
                }
            },

            MissingRepoPolicy::Error => self
                .get_repo_conn(repo)
                .ok_or_else(|| PortError::NotFound(repo.to_string()))?,
        };

        let now = clock_unix_secs(self.clock.as_ref());
        let now_micros = clock_micros(self.clock.as_ref());
        let guard = conn.lock().unwrap();
        let session = RusqliteSession::new(&guard);

        if let Some((raw, kind)) = staged_raw {
            let text = std::str::from_utf8(&raw).map_err(|err| {
                PortError::Corrupt(format!("staged {kind} index is not valid UTF-8: {err}"))
            })?;

            let stage_id = format!(
                "stage-{}",
                self.next_stage_id.fetch_add(1, Ordering::Relaxed)
            );
            let res = snapshot::ingest_staged_index_chunk(&session, &stage_id, text)
                .and_then(|_| run_repo_op(&session, op, now, now_micros, Some(&stage_id)));

            let _ = snapshot::cleanup_staged_index(&session, &stage_id);

            res.map(|effect| effect.value)
        } else {
            run_repo_op(&session, op, now, now_micros, None).map(|effect| effect.value)
        }
    }

    async fn stage_git_snapshot(
        &self,
        repo: &RepoDid,
        snapshot_key: &str,
        include_commits: bool,
    ) -> Result<(), PortError> {
        let Some(objects_store) = self.objects.as_deref() else {
            return Err(PortError::Unsupported(
                "git snapshot staging requires MemRepoTransport::with_objects".into(),
            ));
        };

        let conn = self
            .get_repo_conn(repo)
            .ok_or_else(|| PortError::NotFound(repo.to_string()))?;

        let body = {
            let guard = conn.lock().unwrap();
            let s = RusqliteSession::new(&guard);
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            let mut write_ndjson = |text: &str| {
                enc.write_all(text.as_bytes())
                    .map_err(|e| PortError::Internal(format!("gzip snapshot: {e}")))
            };

            write_ndjson(&snapshot::encode_snapshot_header_ndjson(&s)?)?;

            let mut after = 0i64;
            loop {
                let page =
                    snapshot::encode_snapshot_objects_page_ndjson(&s, after, SNAPSHOT_PAGE_LIMIT)?;
                if page.count == 0 {
                    break;
                }

                write_ndjson(&page.ndjson)?;
                after = page.last_rowid;
            }

            if include_commits {
                let mut after = 0i64;
                loop {
                    let page = snapshot::encode_snapshot_commits_page_ndjson(
                        &s,
                        after,
                        SNAPSHOT_PAGE_LIMIT,
                    )?;
                    if page.count == 0 {
                        break;
                    }

                    write_ndjson(&page.ndjson)?;
                    after = page.last_rowid;
                }
            }

            Bytes::from(
                enc.finish()
                    .map_err(|e| PortError::Internal(format!("finish gzip snapshot: {e}")))?,
            )
        };

        objects_store
            .put(
                snapshot_key,
                body,
                PutOptions {
                    content_type: Some("application/gzip".to_owned()),
                    ..PutOptions::default()
                },
            )
            .await
    }
}

/// In-memory [`RegistryOpTransport`] backed by a real in-memory `rusqlite`
/// connection, with fault-injection controls accessible directly on
/// [`MemRegistry`].
pub struct MemRegistryTransport {
    conn: Arc<Mutex<Connection>>,
    is_blocked_calls: AtomicUsize,
    fail_is_blocked_from_call: Mutex<Option<usize>>,
    fail_is_member: AtomicBool,
    clock: Option<Arc<dyn Clock>>,
}

impl Default for MemRegistryTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl MemRegistryTransport {
    pub fn new() -> Self {
        Self::open_with_clock(None)
    }

    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self::open_with_clock(Some(clock))
    }

    fn open_with_clock(clock: Option<Arc<dyn Clock>>) -> Self {
        let conn = open_sqlite(
            None,
            REGISTRY_MIGRATIONS,
            false,
            clock_unix_secs(clock.as_ref()),
        )
        .unwrap();

        Self {
            conn: Arc::new(Mutex::new(conn)),
            is_blocked_calls: AtomicUsize::new(0),
            fail_is_blocked_from_call: Mutex::new(None),
            fail_is_member: AtomicBool::new(false),
            clock,
        }
    }

    pub const fn into_store(self) -> MemRegistry {
        RegistryStoreClient::new(self)
    }

    pub fn reset_is_blocked_calls(&self) {
        self.is_blocked_calls.store(0, Ordering::SeqCst);
    }

    pub fn set_fail_is_blocked_from_call(&self, from_call: Option<usize>) {
        *self.fail_is_blocked_from_call.lock().unwrap() = from_call;
    }

    pub fn set_fail_is_member(&self, fail: bool) {
        self.fail_is_member.store(fail, Ordering::SeqCst);
    }
}

#[portable_async_trait]
impl RegistryOpTransport for MemRegistryTransport {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        match O::METHOD {
            IsMemberReq::METHOD if self.fail_is_member.load(Ordering::SeqCst) => {
                return Err(PortError::Unavailable(
                    "registry is_member temporarily unavailable".into(),
                ));
            }

            IsBlockedReq::METHOD => {
                let call = self.is_blocked_calls.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(threshold) = *self.fail_is_blocked_from_call.lock().unwrap()
                    && call >= threshold
                {
                    return Err(PortError::Unavailable(
                        "registry is_blocked temporarily unavailable".into(),
                    ));
                }
            }

            _ => {}
        }

        let ctx = RegistryExecCtx {
            now: clock_unix_secs(self.clock.as_ref()),
            now_micros: clock_micros(self.clock.as_ref()),
        };
        let guard = self.conn.lock().unwrap();

        op.execute(&RusqliteSession::new(&guard), ctx)
    }
}
