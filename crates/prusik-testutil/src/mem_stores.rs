//! Real in-memory `rusqlite` test implementations of
//! [`prusik_ports::GitMetaReader`], [`prusik_ports::RepoMetaStore`], and
//! [`prusik_ports::RegistryStore`] built over `prusik-sqlite`'s
//! [`RepoStoreClient`] and [`RegistryStoreClient`].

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
    PackIndex, PackLocation, PackMeta, PackState, PortError, PushCommitTx, PutOptions, RecordWrite,
    SocialIndexEntry, SocialStanding, StoredBlobMeta, StoredRecord, portable_async_trait,
};
use prusik_sqlite::migrations::{REGISTRY_MIGRATIONS, REPO_MIGRATIONS};
use prusik_sqlite::registry::rpc::{IsBlockedReq, IsMemberReq};
use prusik_sqlite::repo::rpc::{ActorReq, LookupObjectsReq, PrefetchCommitGraphReq};
use prusik_sqlite::repo::{atproto, lifecycle, schema, snapshot};
use prusik_sqlite::session::{MAX_PORTABLE_SQL_INT, insert_batch};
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

const STAGED_CHUNK_BYTES: usize = 64 * 1024;
const SNAPSHOT_PAGE_LIMIT: u32 = 512;

/// In-memory [`prusik_ports::GitMetaReader`] + [`prusik_ports::RepoMetaStore`]
/// backed by real per-repository in-memory SQLite connections.
pub type MemRepoMetaStore = RepoStoreClient<MemRepoTransport>;

/// In-memory [`prusik_ports::RegistryStore`] backed by a real in-memory SQLite
/// connection.
pub type MemRegistry = RegistryStoreClient<MemRegistryTransport>;

const fn sat_i64(v: u64) -> i64 {
    if v > MAX_PORTABLE_SQL_INT as u64 {
        MAX_PORTABLE_SQL_INT
    } else {
        v as i64
    }
}

fn clock_micros(clock: Option<&Arc<dyn Clock>>) -> u64 {
    clock.map(|c| c.now_unix_micros()).unwrap_or(0)
}

fn clock_unix_secs(clock: Option<&Arc<dyn Clock>>) -> UnixSeconds {
    UnixSeconds::new(clock.map(|c| c.now_unix_seconds()).unwrap_or(0))
}

fn write_snapshot_pages(
    encoder: &mut GzEncoder<Vec<u8>>,
    label: &str,
    mut fetch_page: impl FnMut(i64) -> Result<snapshot::SnapshotPage, PortError>,
) -> Result<(), PortError> {
    let mut after_rowid = 0i64;
    loop {
        let page = fetch_page(after_rowid)?;
        if page.count == 0 {
            return Ok(());
        }
        encoder
            .write_all(page.ndjson.as_bytes())
            .map_err(|e| PortError::Internal(format!("gzip snapshot {label}: {e}")))?;
        after_rowid = page.last_rowid;
    }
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

fn insert_commit_row(session: &RusqliteSession<'_>, row: &CommitRow) -> Result<(), PortError> {
    let mut parents_blob = Vec::with_capacity(row.parents.iter().map(|p| p.as_bytes().len()).sum());
    for parent in &row.parents {
        parents_blob.extend_from_slice(parent.as_bytes());
    }
    session.exec(
        "INSERT OR REPLACE INTO git_commits \
         (oid, tree_oid, parents, author_time, committer_time, author_line, summary) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Blob(row.oid.as_bytes()),
            SqlParam::Blob(row.tree_oid.as_bytes()),
            SqlParam::Blob(&parents_blob),
            SqlParam::Int(row.author_time),
            SqlParam::Int(row.committer_time),
            SqlParam::Text(&row.author_line),
            SqlParam::Text(&row.summary),
        ],
    )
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

fn ingest_staged_ndjson(
    session: &RusqliteSession<'_>,
    stage_id: &str,
    text: &str,
) -> Result<(), PortError> {
    let mut start = 0;
    while start < text.len() {
        let min_end = text.ceil_char_boundary(start.saturating_add(STAGED_CHUNK_BYTES));
        let end = if min_end >= text.len() {
            text.len()
        } else if let Some(rel) = text[min_end..].find('\n') {
            min_end + rel + 1
        } else {
            text.len()
        };
        snapshot::ingest_staged_index_chunk(session, stage_id, &text[start..end])?;
        start = end;
    }
    Ok(())
}

/// In-memory [`RepoOpTransport`] backed by real per-repository `rusqlite`
/// connections, with call counters, standing overrides, staged-index/snapshot
/// support, and SQL test helpers accessible directly on [`MemRepoMetaStore`].
#[derive(Default)]
pub struct MemRepoTransport {
    repos: Mutex<HashMap<RepoDid, Arc<Mutex<Connection>>>>,
    standing_overrides: Mutex<HashMap<(RepoDid, AccountDid), SocialStanding>>,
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

    /// Creates a transport pre-seeded with a minimal repository entry for
    /// `repo` and `default_branch` (convenient for pure Git/read tests).
    pub fn with_repo(repo: RepoDid, default_branch: &str) -> Self {
        let transport = Self::new();
        transport.add_repo(default_hosted_repo(repo, default_branch));
        transport
    }

    pub const fn into_store(self) -> MemRepoMetaStore {
        RepoStoreClient::new(self)
    }

    fn now_micros(&self) -> u64 {
        clock_micros(self.clock.as_ref())
    }

    fn now_unix_secs(&self) -> UnixSeconds {
        clock_unix_secs(self.clock.as_ref())
    }

    fn open_repo_db(&self) -> Result<Connection, PortError> {
        let conn = open_sqlite(None, REPO_MIGRATIONS, true, self.now_unix_secs())?;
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
        let hosted = default_hosted_repo(repo.clone(), "main");
        lifecycle::create_repo(&RusqliteSession::new(&conn), &hosted).unwrap();
        let arc = Arc::new(Mutex::new(conn));
        let mut repos = self.repos.lock().unwrap();
        Arc::clone(repos.entry(repo.clone()).or_insert(arc))
    }

    pub fn add_repo(&self, repo: HostedRepo) {
        let conn = self.open_repo_db().unwrap();
        lifecycle::create_repo(&RusqliteSession::new(&conn), &repo).unwrap();
        let did = repo.did;
        self.repos
            .lock()
            .unwrap()
            .insert(did.clone(), Arc::new(Mutex::new(conn)));
        self.standing_overrides
            .lock()
            .unwrap()
            .retain(|(r, _), _| r != &did);
    }

    pub fn has_repo(&self, repo: &RepoDid) -> bool {
        self.repos.lock().unwrap().contains_key(repo)
    }

    /// Runs `f` against `repo`'s live [`RusqliteSession`] if the repository
    /// exists, enabling targeted SQL inspection or corruption tests.
    pub fn with_repo_session<R>(
        &self,
        repo: &RepoDid,
        f: impl FnOnce(&RusqliteSession<'_>) -> R,
    ) -> Option<R> {
        let conn = self.get_repo_conn(repo)?;
        let guard = conn.lock().unwrap();
        Some(f(&RusqliteSession::new(&guard)))
    }

    /// Seeds a packfile, its object locations, and commit-graph rows for
    /// `repo`, auto-creating a minimal repo entry if absent.
    pub fn add_pack(
        &self,
        repo: &RepoDid,
        meta: &PackMeta,
        locations: &[PackLocation],
        commits: &[CommitRow],
    ) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        let session = RusqliteSession::new(&guard);
        let (state_str, retiring_at) = match meta.state {
            PackState::Active => ("active", None),
            PackState::Retiring { retiring_at_secs } => ("retiring", Some(retiring_at_secs)),
        };
        let effective_clean = meta.clean && meta.inline_bytes.is_none();
        session
            .transaction(|tx| {
                tx.exec(
                    "INSERT OR REPLACE INTO git_packs \
                     (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        SqlParam::Text(&meta.pack_id),
                        SqlParam::Int(i64::from(meta.level)),
                        SqlParam::Int(sat_i64(meta.byte_size)),
                        SqlParam::Int(sat_i64(meta.object_count)),
                        SqlParam::from(meta.inline_bytes.as_deref()),
                        SqlParam::Text(state_str),
                        SqlParam::from(retiring_at),
                        SqlParam::from(meta.created_at_secs),
                        SqlParam::from(effective_clean),
                    ],
                )?;
                insert_batch(
                    tx,
                    "INSERT OR REPLACE INTO git_objects \
                     (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ",
                    "",
                    7,
                    locations,
                    |loc, params| {
                        params.push(SqlParam::Blob(loc.oid.as_bytes()));
                        params.push(SqlParam::Int(i64::from(loc.kind.as_u8())));
                        params.push(SqlParam::Text(&loc.pack_id));
                        params.push(SqlParam::Int(sat_i64(loc.pack_offset)));
                        params.push(SqlParam::Int(sat_i64(loc.compressed_len)));
                        params.push(SqlParam::Int(sat_i64(loc.uncompressed_len)));
                        params.push(SqlParam::from(loc.delta_base.as_ref().map(Oid::as_bytes)));
                    },
                )?;
                for commit in commits {
                    insert_commit_row(tx, commit)?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// Inserts or updates a Git ref for `repo`, auto-creating a minimal repo
    /// entry if absent.
    pub fn set_ref(&self, repo: &RepoDid, name: &RefName, oid: Oid) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        RusqliteSession::new(&guard)
            .exec(
                "INSERT OR REPLACE INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                &[
                    SqlParam::Text(name.as_str()),
                    SqlParam::Blob(oid.as_bytes()),
                    SqlParam::from(self.now_unix_secs()),
                ],
            )
            .unwrap();
    }

    /// Removes all Git refs from `repo` if it exists.
    pub fn clear_refs(&self, repo: &RepoDid) {
        self.with_repo_session(repo, |s| {
            s.exec("DELETE FROM git_refs", &[]).unwrap();
        });
    }

    /// Inserts or updates a commit-graph row for `repo`, auto-creating a
    /// minimal repo entry if absent.
    pub fn add_commit(&self, repo: &RepoDid, row: &CommitRow) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        insert_commit_row(&RusqliteSession::new(&guard), row).unwrap();
    }

    /// Sets an explicit [`SocialStanding`] override for `(repo, actor)`.
    pub fn set_standing(&self, repo: &RepoDid, actor: AccountDid, standing: SocialStanding) {
        let _ = self.ensure_repo_conn(repo);
        self.standing_overrides
            .lock()
            .unwrap()
            .insert((repo.clone(), actor), standing);
    }

    /// Seeds a record and optional social index row directly into `repo`.
    pub fn put_record(
        &self,
        repo: &RepoDid,
        record: &StoredRecord,
        social: Option<&SocialIndexEntry>,
    ) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        let session = RusqliteSession::new(&guard);
        let cid_str = record.cid.to_string();
        session
            .transaction(|tx| {
                tx.exec(
                    "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?, ?, ?, ?)",
                    &[
                        SqlParam::Text(record.collection.as_str()),
                        SqlParam::Text(record.rkey.as_str()),
                        SqlParam::Text(&cid_str),
                        SqlParam::Blob(record.body.as_ref()),
                    ],
                )?;
                if let Some(entry) = social {
                    tx.exec(
                        "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) \
                         VALUES (?, ?, ?, ?, ?)",
                        &[
                            SqlParam::Text(entry.collection.as_str()),
                            SqlParam::Text(entry.rkey.as_str()),
                            SqlParam::Text(entry.author.as_str()),
                            SqlParam::from(entry.parent.as_deref()),
                            SqlParam::from(entry.erased),
                        ],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }

    /// Applies a validated [`RecordWrite`] (updating records, version history,
    /// and social index) directly to `repo`.
    pub fn apply_record_write(&self, repo: &RepoDid, write: RecordWrite) {
        let conn = self.ensure_repo_conn(repo);
        let guard = conn.lock().unwrap();
        let session = RusqliteSession::new(&guard);
        session
            .transaction(|tx| atproto::apply_record_writes(tx, repo, &[write]))
            .unwrap();
    }

    /// Synchronously registers blob metadata for `repo`.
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
            <LookupObjectsReq as RpcMethod>::METHOD => {
                self.lookup_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(req) = (&op as &dyn Any).downcast_ref::<LookupObjectsReq>()
                    && req.max_delta_depth > 0
                {
                    self.lookup_with_bases_calls.fetch_add(1, Ordering::SeqCst);
                }
            }
            <PrefetchCommitGraphReq as RpcMethod>::METHOD => {
                self.prefetch_calls.fetch_add(1, Ordering::SeqCst);
            }
            <CommitGraphQuery as RpcMethod>::METHOD => {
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
                self.standing_overrides
                    .lock()
                    .unwrap()
                    .retain(|(r, _), _| r != repo);
                return O::missing_repo_default().ok_or_else(|| {
                    PortError::Internal("delete op missing default response".to_owned())
                });
            }
            MissingRepoPolicy::Create => {
                if let Some(existing) = self.get_repo_conn(repo) {
                    existing
                } else {
                    let conn = Arc::new(Mutex::new(self.open_repo_db()?));
                    let mut repos = self.repos.lock().unwrap();
                    Arc::clone(repos.entry(repo.clone()).or_insert(conn))
                }
            }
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

        if let Some(req) = (&op as &dyn Any).downcast_ref::<ActorReq>()
            && let Some(override_standing) = self
                .standing_overrides
                .lock()
                .unwrap()
                .get(&(repo.clone(), req.actor.clone()))
                .copied()
            && let Ok(resp) =
                (Box::new(override_standing) as Box<dyn Any>).downcast::<O::Response>()
        {
            return Ok(*resp);
        }

        let now = self.now_unix_secs();
        let now_micros = self.now_micros();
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
            let result = ingest_staged_ndjson(&session, &stage_id, text)
                .and_then(|()| run_repo_op(&session, op, now, now_micros, Some(&stage_id)));
            let _ = snapshot::cleanup_staged_index(&session, &stage_id);
            result.map(|effect| effect.value)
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
            let session = RusqliteSession::new(&guard);
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());

            let header = snapshot::encode_snapshot_header_ndjson(&session, include_commits)?;
            encoder
                .write_all(header.as_bytes())
                .map_err(|e| PortError::Internal(format!("gzip snapshot header: {e}")))?;

            write_snapshot_pages(&mut encoder, "objects", |after_rowid| {
                snapshot::encode_snapshot_objects_page_ndjson(
                    &session,
                    after_rowid,
                    SNAPSHOT_PAGE_LIMIT,
                )
            })?;

            if include_commits {
                write_snapshot_pages(&mut encoder, "commits", |after_rowid| {
                    snapshot::encode_snapshot_commits_page_ndjson(
                        &session,
                        after_rowid,
                        SNAPSHOT_PAGE_LIMIT,
                    )
                })?;
            }

            let compressed = encoder
                .finish()
                .map_err(|e| PortError::Internal(format!("finish gzip snapshot: {e}")))?;
            Bytes::from(compressed)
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
        let now = clock_unix_secs(clock.as_ref());
        let conn = open_sqlite(None, REGISTRY_MIGRATIONS, false, now).unwrap();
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

    fn now_micros(&self) -> u64 {
        clock_micros(self.clock.as_ref())
    }

    fn now_unix_secs(&self) -> UnixSeconds {
        clock_unix_secs(self.clock.as_ref())
    }
}

#[portable_async_trait]
impl RegistryOpTransport for MemRegistryTransport {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        match O::METHOD {
            <IsMemberReq as RpcMethod>::METHOD => {
                if self.fail_is_member.load(Ordering::SeqCst) {
                    return Err(PortError::Unavailable(
                        "registry is_member temporarily unavailable".into(),
                    ));
                }
            }
            <IsBlockedReq as RpcMethod>::METHOD => {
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
            now: self.now_unix_secs(),
            now_micros: self.now_micros(),
        };
        let guard = self.conn.lock().unwrap();
        op.execute(&RusqliteSession::new(&guard), ctx)
    }
}

#[cfg(test)]
mod tests {
    use prusik_ports::{
        GitMetaReader, PushPack, RefUpdate, RegistryStore, RepoMetaStore,
        decode_git_snapshot_ndjson_gz, encode_staged_pack_index_ndjson,
    };
    use prusik_types::{ObjectKind, RefTransition, RepoRole};

    use super::*;
    use crate::MemObjectStore;

    #[test]
    fn mem_stores_sqlite_smoke_staged_index_snapshot_standing_and_faults() {
        futures::executor::block_on(async {
            let objects = Arc::new(MemObjectStore::new());
            let repo = RepoDid::new("did:plc:smokerepo1234567890abcd").unwrap();
            let meta = MemRepoTransport::with_repo(repo.clone(), "main")
                .with_objects(Arc::clone(&objects) as Arc<dyn ObjectStore>)
                .into_store();

            // Staged push index -> real SQLite staging tables -> snapshot
            // export.
            let oid = Oid::from_hex(&"a".repeat(40)).unwrap();
            let tree = Oid::from_hex(&"b".repeat(40)).unwrap();
            let staged_key = format!("staging/indexes/{repo}/p1.ndjson");
            let ndjson = encode_staged_pack_index_ndjson(
                &[PackLocation {
                    oid,
                    kind: ObjectKind::Commit,
                    pack_id: "p1".into(),
                    pack_offset: 12,
                    compressed_len: 10,
                    uncompressed_len: 20,
                    delta_base: None,
                }],
                &[CommitRow {
                    oid,
                    tree_oid: tree,
                    parents: Vec::new(),
                    author_time: 100,
                    committer_time: 100,
                    author_line: "Alice <a@example.com>".into(),
                    summary: "init".into(),
                }],
            )
            .unwrap();
            objects.insert(&staged_key, ndjson);

            meta.commit_push(
                &repo,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: oid },
                    }],
                    new_default_branch: None,
                    pack: Some(PushPack {
                        meta: PackMeta {
                            pack_id: "p1".into(),
                            level: 0,
                            byte_size: 32,
                            object_count: 1,
                            inline_bytes: None,
                            state: PackState::Active,
                            created_at_secs: UnixSeconds::new(100),
                            clean: true,
                        },
                        index: PackIndex::Staged {
                            index_key: staged_key,
                        },
                    }),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                    reflog: None,
                },
            )
            .await
            .unwrap();

            assert_eq!(
                meta.lookup_objects(&repo, &[oid], 1).await.unwrap().len(),
                1
            );
            assert_eq!(meta.lookup_calls(), 1);
            assert_eq!(meta.lookup_with_bases_calls(), 1);

            let snap_key = format!("staging/snapshots/{repo}/s1.ndjson.gz");
            meta.stage_git_snapshot(&repo, &snap_key, true)
                .await
                .unwrap();
            let snap =
                decode_git_snapshot_ndjson_gz(&objects.get(&snap_key).await.unwrap().unwrap())
                    .unwrap();
            assert_eq!(snap.objects.len(), 1);
            assert_eq!(snap.commits.len(), 1);

            // Standing override + delete_repo fault injection.
            let actor = AccountDid::new("did:plc:actor1234567890abcdefgh").unwrap();
            meta.set_standing(
                &repo,
                actor.clone(),
                SocialStanding {
                    role: RepoRole::Collaborator,
                    blocked: true,
                    contribution_policy: ContributionPolicy::Anyone,
                },
            );
            let standing = meta.social_standing(&repo, &actor).await.unwrap();
            assert_eq!(standing.role, RepoRole::Collaborator);
            assert!(standing.blocked);

            meta.set_fail_delete_repo(true);
            assert!(matches!(
                meta.delete_repo(&repo).await,
                Err(PortError::Unavailable(_))
            ));
            assert!(meta.has_repo(&repo));
            meta.set_fail_delete_repo(false);
            meta.delete_repo(&repo).await.unwrap();
            assert!(!meta.has_repo(&repo));

            // Registry fault injection.
            let reg = MemRegistry::default();
            reg.set_fail_is_member(true);
            assert!(matches!(
                reg.is_member(&actor).await,
                Err(PortError::Unavailable(_))
            ));
            reg.set_fail_is_blocked_from_call(Some(2));
            assert!(!reg.is_blocked(&actor).await.unwrap());
            assert!(matches!(
                reg.is_blocked(&actor).await,
                Err(PortError::Unavailable(_))
            ));
        });
    }
}
