mod atproto;
mod git;
mod schema;
mod social_m3;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HostedRepo, ImportState, ListRecordsQuery, OutboxEntry,
    PackLocation, PackMeta, PackState, PortError, PrivateOpsPage, PushCommitResult, PushCommitTx,
    RecordCidEntry, RecordCommitResult, RecordCommitTx, RefSnapshot, RepoGitSnapshot,
    RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCollection, RecordRkey, RepoDid, Sha256Digest, StorageUsage,
    Tid, UnixSeconds, Visibility,
};
use rusqlite::Connection;

use super::sqlite_util::spawn_db;

/// Default maximum number of per-repository SQLite connections held open
/// concurrently by a disk-backed [`SqliteRepoMetaStore`].
pub const DEFAULT_MAX_OPEN_REPOS: usize = 128;

#[derive(Clone)]
enum StorageMode {
    Disk(PathBuf),
    Memory,
}

struct RepoConnEntry {
    conn: Arc<Mutex<Connection>>,
    last_used: u64,
}

struct RepoConnPool {
    entries: HashMap<RepoDid, RepoConnEntry>,
    tick: u64,
    max_open_repos: usize,
    evict_on_overflow: bool,
}

impl RepoConnPool {
    fn new(max_open_repos: usize, evict_on_overflow: bool) -> Self {
        Self {
            entries: HashMap::new(),
            tick: 0,
            max_open_repos: max_open_repos.max(1),
            evict_on_overflow,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get(&mut self, repo: &RepoDid) -> Option<Arc<Mutex<Connection>>> {
        let tick = self.next_tick();
        let entry = self.entries.get_mut(repo)?;
        entry.last_used = tick;
        Some(Arc::clone(&entry.conn))
    }

    fn insert(
        &mut self,
        repo: &RepoDid,
        conn: Arc<Mutex<Connection>>,
    ) -> Vec<Arc<Mutex<Connection>>> {
        let tick = self.next_tick();
        self.entries.insert(
            repo.clone(),
            RepoConnEntry {
                conn,
                last_used: tick,
            },
        );
        self.evict_excess(Some(repo))
    }

    fn set_max_open_repos(&mut self, max_open_repos: usize) -> Vec<Arc<Mutex<Connection>>> {
        self.max_open_repos = max_open_repos.max(1);
        self.evict_excess(None)
    }

    fn remove(&mut self, repo: &RepoDid) -> Option<Arc<Mutex<Connection>>> {
        self.entries.remove(repo).map(|e| e.conn)
    }

    fn evict_excess(&mut self, protect: Option<&RepoDid>) -> Vec<Arc<Mutex<Connection>>> {
        if !self.evict_on_overflow {
            return Vec::new();
        }
        let mut evicted = Vec::new();
        while self.entries.len() > self.max_open_repos {
            // Prefer evicting the least-recently-used idle connection (not
            // currently checked out by an in-flight DB task); fall back to the
            // oldest non-protected entry if every slot is currently active.
            let idle_victim = self
                .entries
                .iter()
                .filter(|(k, e)| protect != Some(*k) && Arc::strong_count(&e.conn) == 1)
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            let victim = idle_victim.or_else(|| {
                self.entries
                    .iter()
                    .filter(|(k, _)| protect != Some(*k))
                    .min_by_key(|(_, e)| e.last_used)
                    .map(|(k, _)| k.clone())
            });
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(entry) = self.entries.remove(&victim_key) {
                evicted.push(entry.conn);
            }
        }

        evicted
    }
}

struct MaintenanceTracker {
    generation: u64,
    outbox: HashMap<RepoDid, u64>,
    compaction: HashMap<RepoDid, u64>,
    retired_packs: HashMap<RepoDid, u64>,
    outbox_initialized: bool,
    compaction_initialized: bool,
    retired_packs_initialized: bool,
}

impl MaintenanceTracker {
    fn new(initialized: bool) -> Self {
        Self {
            generation: 0,
            outbox: HashMap::new(),
            compaction: HashMap::new(),
            retired_packs: HashMap::new(),
            outbox_initialized: initialized,
            compaction_initialized: initialized,
            retired_packs_initialized: initialized,
        }
    }

    fn next_gen(&mut self) -> u64 {
        self.generation = self.generation.wrapping_add(1);
        self.generation
    }

    fn mark_outbox(&mut self, repo: &RepoDid) {
        let gen_id = self.next_gen();
        self.outbox.insert(repo.clone(), gen_id);
    }

    fn mark_compaction(&mut self, repo: &RepoDid) {
        let gen_id = self.next_gen();
        self.compaction.insert(repo.clone(), gen_id);
    }

    fn mark_retired_packs(&mut self, repo: &RepoDid) {
        let gen_id = self.next_gen();
        self.retired_packs.insert(repo.clone(), gen_id);
    }

    fn remove_repo(&mut self, repo: &RepoDid) {
        self.outbox.remove(repo);
        self.compaction.remove(repo);
        self.retired_packs.remove(repo);
    }
}

/// Per-repository SQLite implementation of [`GitMetaReader`] and
/// [`RepoMetaStore`].
///
/// Mirrors the Cloudflare Per-Repo Durable Object SQLite isolation model: each
/// repository gets its own SQLite database file (or isolated in-memory
/// database) guarded by an `Arc<Mutex<Connection>>` so concurrent pushes to the
/// same repository serialize cleanly on SQLite CAS while distinct repositories
/// proceed in parallel. Disk-backed stores bound open repository connections
/// with an LRU cache (default [`DEFAULT_MAX_OPEN_REPOS`]) so hosting large
/// numbers of repositories never leaks file descriptors or unbounded page
/// cache.
#[derive(Clone)]
pub struct SqliteRepoMetaStore {
    mode: StorageMode,
    pool: Arc<Mutex<RepoConnPool>>,
    maintenance: Arc<Mutex<MaintenanceTracker>>,
}

impl SqliteRepoMetaStore {
    /// Opens a disk-backed per-repo SQLite store storing
    /// `<data_dir>/repos/<sanitized_did>.sqlite`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let repos_dir = data_dir.as_ref().join("repos");
        std::fs::create_dir_all(&repos_dir).map_err(|e| {
            PortError::Internal(format!(
                "failed to create repos dir {}: {e}",
                repos_dir.display()
            ))
        })?;

        Ok(Self {
            mode: StorageMode::Disk(repos_dir),
            pool: Arc::new(Mutex::new(RepoConnPool::new(DEFAULT_MAX_OPEN_REPOS, true))),
            maintenance: Arc::new(Mutex::new(MaintenanceTracker::new(false))),
        })
    }

    /// Creates an isolated in-memory per-repo SQLite store for tests.
    pub fn in_memory() -> Self {
        Self {
            mode: StorageMode::Memory,
            pool: Arc::new(Mutex::new(RepoConnPool::new(DEFAULT_MAX_OPEN_REPOS, false))),
            maintenance: Arc::new(Mutex::new(MaintenanceTracker::new(true))),
        }
    }

    /// Configures the maximum number of open per-repository SQLite connections
    /// retained in the LRU cache for disk-backed stores (clamped to at least
    /// `1`). In-memory stores retain connections because dropping an in-memory
    /// connection discards its state.
    pub fn with_max_open_repos(self, max_open_repos: usize) -> Self {
        let evicted = {
            let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
            pool.set_max_open_repos(max_open_repos)
        };
        drop(evicted);
        self
    }

    #[cfg(test)]
    pub(crate) fn open_connection_count(&self) -> usize {
        let pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
        pool.entries.len()
    }

    pub(crate) fn mark_outbox_dirty(&self, repo: &RepoDid) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_outbox(repo);
    }

    pub(crate) fn mark_compaction_dirty(&self, repo: &RepoDid) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_compaction(repo);
    }

    pub(crate) fn mark_retired_packs_dirty(&self, repo: &RepoDid) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mark_retired_packs(repo);
    }

    pub(crate) fn snapshot_dirty_outbox(&self) -> Option<Vec<(RepoDid, u64)>> {
        let tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !tracker.outbox_initialized {
            return None;
        }
        Some(
            tracker
                .outbox
                .iter()
                .map(|(did, gen_id)| (did.clone(), *gen_id))
                .collect(),
        )
    }

    pub(crate) fn finish_initial_outbox_scan(&self) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .outbox_initialized = true;
    }

    pub(crate) fn clear_outbox_dirty_if_unchanged(&self, repo: &RepoDid, seen_gen: u64) {
        let mut tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tracker.outbox.get(repo) == Some(&seen_gen) {
            tracker.outbox.remove(repo);
        }
    }

    pub(crate) fn snapshot_dirty_compaction(&self) -> Option<Vec<(RepoDid, u64)>> {
        let tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !tracker.compaction_initialized {
            return None;
        }
        Some(
            tracker
                .compaction
                .iter()
                .map(|(did, gen_id)| (did.clone(), *gen_id))
                .collect(),
        )
    }

    pub(crate) fn finish_initial_compaction_scan(&self) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .compaction_initialized = true;
    }

    pub(crate) fn clear_compaction_dirty_if_unchanged(&self, repo: &RepoDid, seen_gen: u64) {
        let mut tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tracker.compaction.get(repo) == Some(&seen_gen) {
            tracker.compaction.remove(repo);
        }
    }

    pub(crate) fn snapshot_dirty_retired_packs(&self) -> Option<Vec<(RepoDid, u64)>> {
        let tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !tracker.retired_packs_initialized {
            return None;
        }
        Some(
            tracker
                .retired_packs
                .iter()
                .map(|(did, gen_id)| (did.clone(), *gen_id))
                .collect(),
        )
    }

    pub(crate) fn finish_initial_retired_packs_scan(&self) {
        self.maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retired_packs_initialized = true;
    }

    pub(crate) fn clear_retired_packs_dirty_if_unchanged(&self, repo: &RepoDid, seen_gen: u64) {
        let mut tracker = self
            .maintenance
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tracker.retired_packs.get(repo) == Some(&seen_gen) {
            tracker.retired_packs.remove(repo);
        }
    }

    fn repo_path(&self, repo: &RepoDid) -> Option<PathBuf> {
        match &self.mode {
            StorageMode::Disk(dir) => {
                Some(dir.join(format!("{}.sqlite", schema::sanitize_did(repo))))
            }
            StorageMode::Memory => None,
        }
    }

    async fn get_or_open(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        {
            let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(conn) = pool.get(repo) {
                return Ok(Some(conn));
            }
        }

        let this = self.clone();
        let repo = repo.clone();
        tokio::task::spawn_blocking(move || this.get_or_open_blocking(&repo, create_if_missing))
            .await
            .map_err(|e| PortError::Internal(format!("blocking repo open panicked: {e}")))?
    }

    fn get_or_open_blocking(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        let (opened, evicted) = match &self.mode {
            StorageMode::Memory => {
                if !create_if_missing {
                    return Ok(None);
                }
                let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(conn) = pool.get(repo) {
                    return Ok(Some(conn));
                }
                let conn = schema::open_connection(None)?;
                let shared = Arc::new(Mutex::new(conn));
                let evicted = pool.insert(repo, Arc::clone(&shared));
                (shared, evicted)
            }
            StorageMode::Disk(_) => {
                let path = self.repo_path(repo).unwrap();
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(conn) = pool.get(repo) {
                    return Ok(Some(conn));
                }
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let conn = schema::open_connection(Some(&path))?;
                let shared = Arc::new(Mutex::new(conn));
                let evicted = pool.insert(repo, Arc::clone(&shared));
                (shared, evicted)
            }
        };
        // Drop evicted connections after releasing the pool lock so SQLite
        // close/checkpoint work does not stall other pool lookups.
        drop(evicted);

        Ok(Some(opened))
    }

    fn with_repo<'a, T, F>(&'a self, repo: &'a RepoDid, f: F) -> BoxFuture<'a, Result<T, PortError>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        Box::pin(async move {
            let Some(conn) = self.get_or_open(repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };

            spawn_db(conn, f).await
        })
    }

    fn with_repo_opt<'a, T, F>(
        &'a self,
        repo: &'a RepoDid,
        default: T,
        f: F,
    ) -> BoxFuture<'a, Result<T, PortError>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        Box::pin(async move {
            let Some(conn) = self.get_or_open(repo, false).await? else {
                return Ok(default);
            };

            spawn_db(conn, f).await
        })
    }

    /// Marks the given pack IDs as retiring with the specified grace timestamp.
    pub async fn retire_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        let updated = self
            .with_repo(repo, move |conn| {
                git::retire_packs(conn, &pack_ids, retiring_at_secs)
            })
            .await?;
        if updated > 0 {
            self.mark_retired_packs_dirty(repo);
        }
        Ok(updated)
    }

    /// Returns `true` if a compaction schedule row exists and is due at or
    /// before `now_secs`, atomically clearing the schedule row so the caller
    /// runs compaction once.
    pub async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, move |conn| {
            git::take_due_compaction(conn, now_secs)
        })
        .await
    }

    pub(crate) async fn has_pending_public_outbox(
        &self,
        repo: &RepoDid,
    ) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |conn| atproto::has_pending_public_outbox(conn))
            .await
    }

    pub(crate) async fn has_scheduled_compaction(&self, repo: &RepoDid) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |conn| git::has_scheduled_compaction(conn))
            .await
    }

    pub(crate) async fn has_retiring_packs(&self, repo: &RepoDid) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |conn| git::has_retiring_packs(conn))
            .await
    }

    /// Lists packs in `PackState::Retiring` whose `retiring_at <= now_secs`,
    /// eligible for object-storage garbage collection.
    pub async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<Vec<PackMeta>, PortError> {
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            git::expired_retiring_packs(conn, now_secs)
        })
        .await
    }

    /// Permanently removes retired pack metadata rows after their backing
    /// objects have been deleted from object storage.
    pub async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        self.with_repo_opt(repo, 0, move |conn| {
            git::delete_retired_packs(conn, &pack_ids)
        })
        .await
    }

    /// Defers retired-pack cleanup to `next_retiring_at_secs` after a
    /// transient object-store deletion failure.
    pub async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        next_retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        let updated = self
            .with_repo_opt(repo, 0, move |conn| {
                git::defer_retiring_packs(conn, &pack_ids, next_retiring_at_secs)
            })
            .await?;
        if updated > 0 {
            self.mark_retired_packs_dirty(repo);
        }
        Ok(updated)
    }

    /// Records a failed public outbox delivery attempt for `rev`, incrementing
    /// `attempts` and scheduling `next_retry_at` with exponential backoff
    /// (capped at 3,600s, matching Cloudflare Worker `RepoDO` alarm retries).
    pub async fn record_outbox_failure(
        &self,
        repo: &RepoDid,
        rev: Tid,
        now_secs: i64,
    ) -> Result<Option<(u32, i64)>, PortError> {
        let res = self
            .with_repo_opt(repo, None, move |conn| {
                atproto::record_outbox_failure(conn, rev, now_secs)
            })
            .await?;
        if res.is_some() {
            self.mark_outbox_dirty(repo);
        }
        Ok(res)
    }
}

impl GitMetaReader for SqliteRepoMetaStore {
    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::list_refs(conn, &repo_did))
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |conn| git::lookup_objects(conn, &oids))
    }

    fn lookup_objects_with_bases<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
        max_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |conn| {
            git::lookup_objects_with_bases(conn, &oids, max_depth)
        })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.with_repo(repo, |conn| git::list_packs(conn))
    }

    fn list_pack_headers<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        self.with_repo(repo, |conn| git::list_pack_headers(conn))
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        self.with_repo(repo, move |conn| git::get_commit(conn, oid))
    }

    fn prefetch_commit_graph<'a>(
        &'a self,
        repo: &'a RepoDid,
        starts: &'a [Oid],
        stop_at: &'a [Oid],
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<CommitRow>, PortError>> {
        let starts = starts.to_vec();
        let stop_at = stop_at.to_vec();
        self.with_repo(repo, move |conn| {
            git::prefetch_commit_graph(conn, &starts, &stop_at, limit)
        })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        self.with_repo(repo, move |conn| git::query_commits(conn, &query))
    }
}

impl RepoMetaStore for SqliteRepoMetaStore {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let conn = self.get_or_open(&repo.did, true).await?.unwrap();
            spawn_db(conn, move |conn| schema::create_repo(conn, &repo)).await
        })
    }

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        self.with_repo_opt(repo, None, |conn| schema::load_repo_meta(conn))
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| {
            schema::update_repo(conn, &repo_did, patch)
        })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            let removed = {
                let mut pool = self.pool.lock().unwrap_or_else(PoisonError::into_inner);
                pool.remove(repo)
            };
            drop(removed);
            self.maintenance
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove_repo(repo);
            if let Some(path) = self.repo_path(repo) {
                tokio::task::spawn_blocking(move || {
                    for suffix in ["", "-wal", "-shm"] {
                        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
                        if candidate.exists() {
                            let _ = std::fs::remove_file(candidate);
                        }
                    }
                })
                .await
                .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?;
            }

            Ok(())
        })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        let has_public_outbox = tx_req
            .outbox
            .as_ref()
            .is_some_and(|o| o.visibility == Visibility::Public);
        let has_pack = tx_req.pack.is_some();
        let has_retiring_pack = tx_req
            .pack
            .as_ref()
            .is_some_and(|p| matches!(p.state, PackState::Retiring { .. }));
        let repo_did = repo.clone();
        Box::pin(async move {
            let res = self
                .with_repo(repo, move |conn| git::commit_push(conn, &repo_did, tx_req))
                .await?;
            if has_public_outbox {
                self.mark_outbox_dirty(repo);
            }
            if has_pack {
                self.mark_compaction_dirty(repo);
            }
            if has_retiring_pack {
                self.mark_retired_packs_dirty(repo);
            }
            Ok(res)
        })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        let has_public_outbox = tx_req
            .outbox
            .as_ref()
            .is_some_and(|o| o.visibility == Visibility::Public);
        let repo_did = repo.clone();
        Box::pin(async move {
            let res = self
                .with_repo(repo, move |conn| {
                    atproto::commit_records(conn, &repo_did, tx_req)
                })
                .await?;
            if has_public_outbox {
                self.mark_outbox_dirty(repo);
            }
            Ok(res)
        })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |conn| {
            atproto::record(conn, collection, rkey)
        })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::list_records(conn, &query)
        })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), |conn| atproto::load_all_records(conn))
    }

    fn list_record_cids<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCidEntry>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), |conn| atproto::list_record_cids(conn))
    }

    fn list_record_versions<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: prusik_ports::ListRecordVersionsQuery,
    ) -> BoxFuture<'a, Result<prusik_ports::RecordVersionsPage, PortError>> {
        self.with_repo_opt(
            repo,
            prusik_ports::RecordVersionsPage::default(),
            move |conn| atproto::list_record_versions(conn, &query),
        )
    }

    fn historical_record_blocks<'a>(
        &'a self,
        repo: &'a RepoDid,
        cids: &'a [prusik_types::RecordCid],
    ) -> BoxFuture<'a, Result<Vec<prusik_ports::HistoricalRecordBlock>, PortError>> {
        let cids = cids.to_vec();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::historical_record_blocks(conn, &cids)
        })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        self.with_repo_opt(repo, Vec::new(), |conn| atproto::collections(conn))
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        self.with_repo_opt(repo, None, |conn| atproto::load_head(conn))
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let path_filter = path_filter.map(str::to_owned);
        self.with_repo_opt(repo, None, move |conn| {
            atproto::export_car(conn, path_filter.as_deref())
        })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| atproto::register_blob(conn, &blob))
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        self.with_repo_opt(repo, None, move |conn| atproto::get_blob_meta(conn, cid))
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let since = since.copied();
        let cursor = cursor.map(str::to_owned);
        self.with_repo(repo, move |conn| {
            atproto::list_blobs(conn, since, cursor.as_deref(), limit)
        })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        self.with_repo(repo, move |conn| {
            atproto::admit_jti(conn, &issuer, &jti, expires_micros)
        })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let repo_did = repo.clone();
        let actor = actor.clone();
        self.with_repo(repo, move |conn| {
            social_m3::social_standing(conn, &repo_did, &actor)
        })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |conn| {
            social_m3::get_social_entry(conn, collection, rkey)
        })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let collection = collection.clone();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            social_m3::list_social_entries(conn, &collection)
        })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        let since = since.copied();
        self.with_repo(repo, move |conn| {
            atproto::list_private_ops(conn, since, limit)
        })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        Box::pin(async move {
            self.with_repo(repo, move |conn| git::schedule_compaction(conn, delay_secs))
                .await?;
            self.mark_compaction_dirty(repo);
            Ok(())
        })
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::outbox_pending(conn, &repo_did, limit)
        })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let rev = *rev;
        self.with_repo(repo, move |conn| atproto::mark_outbox_delivered(conn, rev))
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        self.with_repo(repo, move |conn| social_m3::upsert_lease(conn, lease))
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        self.with_repo(repo, |conn| social_m3::list_leases(conn))
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        self.with_repo(repo, move |conn| {
            social_m3::revoke_expired_leases(conn, now)
        })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| {
            social_m3::get_import_state(conn, repo_did)
        })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| social_m3::put_import_state(conn, &state))
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| social_m3::get_handover(conn, repo_did))
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_repo(repo, move |conn| social_m3::put_handover(conn, &record))
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        swap_tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let retires_packs = !swap_tx.retire_pack_ids.is_empty();
        Box::pin(async move {
            self.with_repo(repo, move |conn| git::apply_compaction(conn, &swap_tx))
                .await?;
            if retires_packs {
                self.mark_retired_packs_dirty(repo);
            }
            Ok(())
        })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        self.with_repo(repo, |conn| social_m3::storage_usage(conn))
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let oid = *oid;
        self.with_repo(repo, move |conn| {
            social_m3::record_lfs_object(conn, oid, size)
        })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let oid = *oid;
        self.with_repo(repo, move |conn| social_m3::delete_lfs_object(conn, oid))
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::export_git_snapshot(conn, &repo_did))
    }
}
