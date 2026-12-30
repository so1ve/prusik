mod atproto;
mod git;
mod schema;
mod social_m3;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_core::lfs::{
    DEFAULT_PRESIGN_EXPIRES_SECS, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS,
};
use prusik_ports::{
    BlobListPage, BoxFuture, Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HostedRepo, ImportState, ListRecordsQuery, OutboxEntry,
    PackLocation, PackMeta, PackState, PortError, PrivateOpsPage, PushCommitResult, PushCommitTx,
    RecordCidEntry, RecordCommitResult, RecordCommitTx, RefSnapshot, RepoGitSnapshot,
    RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding, SpaceLease,
    StoredBlobMeta, StoredLfsObject, StoredRecord,
};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCollection, RecordRkey, RefTransition, RepoDid, Sha256Digest,
    StorageUsage, Tid, UnixSeconds, Visibility,
};
use rusqlite::Connection;

use super::sqlite_util::spawn_db;
use crate::SystemClock;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MaintenanceKind {
    Outbox,
    Compaction,
    RetiredPacks,
}

struct DirtySet {
    repos: HashMap<RepoDid, u64>,
    initialized: bool,
}

impl DirtySet {
    fn new(initialized: bool) -> Self {
        Self {
            repos: HashMap::new(),
            initialized,
        }
    }
}

#[derive(Default)]
struct LfsSweepSchedule {
    unverified_at: Option<i64>,
    unreferenced_at: Option<i64>,
}

fn set_earlier_due(slot: &mut Option<i64>, due_at_secs: i64) {
    *slot = Some(match *slot {
        Some(prev) => prev.min(due_at_secs),
        None => due_at_secs,
    });
}

struct MaintenanceTracker {
    generation: u64,
    outbox: DirtySet,
    compaction: DirtySet,
    retired_packs: DirtySet,
    lfs_sweeps: HashMap<RepoDid, LfsSweepSchedule>,
}

impl MaintenanceTracker {
    fn new(initialized: bool) -> Self {
        Self {
            generation: 0,
            outbox: DirtySet::new(initialized),
            compaction: DirtySet::new(initialized),
            retired_packs: DirtySet::new(initialized),
            lfs_sweeps: HashMap::new(),
        }
    }

    fn set(&self, kind: MaintenanceKind) -> &DirtySet {
        match kind {
            MaintenanceKind::Outbox => &self.outbox,
            MaintenanceKind::Compaction => &self.compaction,
            MaintenanceKind::RetiredPacks => &self.retired_packs,
        }
    }

    fn set_mut(&mut self, kind: MaintenanceKind) -> &mut DirtySet {
        match kind {
            MaintenanceKind::Outbox => &mut self.outbox,
            MaintenanceKind::Compaction => &mut self.compaction,
            MaintenanceKind::RetiredPacks => &mut self.retired_packs,
        }
    }

    fn mark(&mut self, kind: MaintenanceKind, repo: &RepoDid) {
        self.generation = self.generation.wrapping_add(1);
        let gen_id = self.generation;
        self.set_mut(kind).repos.insert(repo.clone(), gen_id);
    }

    fn schedule_lfs_unverified(&mut self, repo: &RepoDid, due_at_secs: i64) {
        let entry = self.lfs_sweeps.entry(repo.clone()).or_default();
        set_earlier_due(&mut entry.unverified_at, due_at_secs);
    }

    fn schedule_lfs_unreferenced(&mut self, repo: &RepoDid, due_at_secs: i64) {
        let entry = self.lfs_sweeps.entry(repo.clone()).or_default();
        set_earlier_due(&mut entry.unreferenced_at, due_at_secs);
    }

    fn take_due_lfs_sweeps_for_repo(&mut self, repo: &RepoDid, now_secs: i64) -> (bool, bool) {
        let Some(sched) = self.lfs_sweeps.get_mut(repo) else {
            return (false, false);
        };
        let run_unverified = sched.unverified_at.is_some_and(|at| at <= now_secs);
        let run_unreferenced = sched.unreferenced_at.is_some_and(|at| at <= now_secs);
        if run_unverified {
            sched.unverified_at = None;
        }
        if run_unreferenced {
            sched.unreferenced_at = None;
        }
        if sched.unverified_at.is_none() && sched.unreferenced_at.is_none() {
            self.lfs_sweeps.remove(repo);
        }
        (run_unverified, run_unreferenced)
    }

    fn take_due_lfs_sweeps(&mut self, now_secs: i64) -> Vec<(RepoDid, bool, bool)> {
        let mut due = Vec::new();
        self.lfs_sweeps.retain(|repo, sched| {
            let run_unverified = sched.unverified_at.is_some_and(|at| at <= now_secs);
            let run_unreferenced = sched.unreferenced_at.is_some_and(|at| at <= now_secs);
            if run_unverified {
                sched.unverified_at = None;
            }
            if run_unreferenced {
                sched.unreferenced_at = None;
            }
            if run_unverified || run_unreferenced {
                due.push((repo.clone(), run_unverified, run_unreferenced));
            }
            sched.unverified_at.is_some() || sched.unreferenced_at.is_some()
        });
        due
    }

    fn remove_repo(&mut self, repo: &RepoDid) {
        self.outbox.repos.remove(repo);
        self.compaction.repos.remove(repo);
        self.retired_packs.repos.remove(repo);
        self.lfs_sweeps.remove(repo);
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
    clock: Arc<dyn Clock>,
}

impl SqliteRepoMetaStore {
    /// Opens a disk-backed per-repo SQLite store storing
    /// `<data_dir>/repos/<sanitized_did>.sqlite`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        Self::open_bounded(data_dir, DEFAULT_MAX_OPEN_REPOS)
    }

    fn open_bounded(data_dir: impl AsRef<Path>, max_open_repos: usize) -> Result<Self, PortError> {
        let repos_dir = data_dir.as_ref().join("repos");
        std::fs::create_dir_all(&repos_dir).map_err(|e| {
            PortError::Internal(format!(
                "failed to create repos dir {}: {e}",
                repos_dir.display()
            ))
        })?;

        Ok(Self {
            mode: StorageMode::Disk(repos_dir),
            pool: Arc::new(Mutex::new(RepoConnPool::new(max_open_repos, true))),
            maintenance: Arc::new(Mutex::new(MaintenanceTracker::new(false))),
            clock: Arc::new(SystemClock),
        })
    }

    #[cfg(test)]
    pub(crate) fn open_with_max_repos(
        data_dir: impl AsRef<Path>,
        max_open_repos: usize,
    ) -> Result<Self, PortError> {
        Self::open_bounded(data_dir, max_open_repos)
    }

    /// Creates an isolated in-memory per-repo SQLite store for tests.
    pub fn in_memory() -> Self {
        Self {
            mode: StorageMode::Memory,
            pool: Arc::new(Mutex::new(RepoConnPool::new(DEFAULT_MAX_OPEN_REPOS, false))),
            maintenance: Arc::new(Mutex::new(MaintenanceTracker::new(true))),
            clock: Arc::new(SystemClock),
        }
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    #[cfg(test)]
    pub(crate) fn lfs_sweep_schedule(&self, repo: &RepoDid) -> (Option<i64>, Option<i64>) {
        let tracker = self.maintenance.lock().unwrap();
        tracker
            .lfs_sweeps
            .get(repo)
            .map(|sched| (sched.unverified_at, sched.unreferenced_at))
            .unwrap_or((None, None))
    }

    #[cfg(test)]
    pub(crate) fn open_connection_count(&self) -> usize {
        self.pool.lock().unwrap().entries.len()
    }

    pub(crate) fn mark_dirty(&self, kind: MaintenanceKind, repo: &RepoDid) {
        self.maintenance.lock().unwrap().mark(kind, repo);
    }

    pub(crate) fn snapshot_dirty(&self, kind: MaintenanceKind) -> Option<Vec<(RepoDid, u64)>> {
        let tracker = self.maintenance.lock().unwrap();
        let set = tracker.set(kind);
        if !set.initialized {
            return None;
        }
        Some(
            set.repos
                .iter()
                .map(|(did, gen_id)| (did.clone(), *gen_id))
                .collect(),
        )
    }

    pub(crate) fn finish_initial_scan(&self, kind: MaintenanceKind) {
        self.maintenance.lock().unwrap().set_mut(kind).initialized = true;
    }

    pub(crate) fn clear_dirty_if_unchanged(
        &self,
        kind: MaintenanceKind,
        repo: &RepoDid,
        seen_gen: u64,
    ) {
        let mut tracker = self.maintenance.lock().unwrap();
        let set = tracker.set_mut(kind);
        if set.repos.get(repo) == Some(&seen_gen) {
            set.repos.remove(repo);
        }
    }

    pub(crate) fn schedule_lfs_unverified(&self, repo: &RepoDid, due_at_secs: i64) {
        self.maintenance
            .lock()
            .unwrap()
            .schedule_lfs_unverified(repo, due_at_secs);
    }

    pub(crate) fn schedule_lfs_unreferenced(&self, repo: &RepoDid, due_at_secs: i64) {
        self.maintenance
            .lock()
            .unwrap()
            .schedule_lfs_unreferenced(repo, due_at_secs);
    }

    pub(crate) fn take_due_lfs_sweeps_for_repo(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> (bool, bool) {
        self.maintenance
            .lock()
            .unwrap()
            .take_due_lfs_sweeps_for_repo(repo, now_secs)
    }

    pub(crate) fn take_due_lfs_sweeps(&self, now_secs: i64) -> Vec<(RepoDid, bool, bool)> {
        self.maintenance
            .lock()
            .unwrap()
            .take_due_lfs_sweeps(now_secs)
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
            let mut pool = self.pool.lock().unwrap();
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
                let mut pool = self.pool.lock().unwrap();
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
                let mut pool = self.pool.lock().unwrap();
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

    pub(crate) async fn outbox_pending(
        &self,
        repo: &RepoDid,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, PortError> {
        let repo_did = repo.clone();
        self.with_repo_opt(repo, Vec::new(), move |conn| {
            atproto::outbox_pending(conn, &repo_did, limit)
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
            self.mark_dirty(MaintenanceKind::RetiredPacks, repo);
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
            self.mark_dirty(MaintenanceKind::Outbox, repo);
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
        max_delta_depth: usize,
    ) -> BoxFuture<'a, Result<Vec<PackLocation>, PortError>> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |conn| {
            git::lookup_objects(conn, &oids, max_delta_depth)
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
                let mut pool = self.pool.lock().unwrap();
                pool.remove(repo)
            };
            drop(removed);
            self.maintenance.lock().unwrap().remove_repo(repo);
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
        let has_ref_delete = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Delete { .. }));
        let repo_did = repo.clone();
        Box::pin(async move {
            let res = self
                .with_repo(repo, move |conn| git::commit_push(conn, &repo_did, tx_req))
                .await?;
            if has_public_outbox {
                self.mark_dirty(MaintenanceKind::Outbox, repo);
            }
            if has_pack {
                self.mark_dirty(MaintenanceKind::Compaction, repo);
            }
            if has_retiring_pack {
                self.mark_dirty(MaintenanceKind::RetiredPacks, repo);
            }
            if has_ref_delete {
                self.schedule_lfs_unreferenced(repo, 0);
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
                self.mark_dirty(MaintenanceKind::Outbox, repo);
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
            let now_secs = self.clock.now_unix_seconds();
            self.with_repo(repo, move |conn| {
                git::schedule_compaction(conn, now_secs, delay_secs)
            })
            .await?;
            self.mark_dirty(MaintenanceKind::Compaction, repo);
            Ok(())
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
                self.mark_dirty(MaintenanceKind::RetiredPacks, repo);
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
        Box::pin(async move {
            let now_secs = self.clock.now_unix_seconds();
            self.with_repo(repo, move |conn| {
                social_m3::record_lfs_object(conn, oid, size, now_secs)
            })
            .await?;
            self.schedule_lfs_unreferenced(repo, now_secs.saturating_add(LFS_GC_GRACE_SECS));
            Ok(())
        })
    }

    fn lookup_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<HashMap<Sha256Digest, u64>, PortError>> {
        let query_oids = oids.to_vec();
        Box::pin(async move {
            let found = self
                .with_repo(repo, move |conn| {
                    social_m3::lookup_lfs_objects(conn, &query_oids)
                })
                .await?;
            if oids.iter().any(|oid| !found.contains_key(oid)) {
                self.schedule_lfs_unverified(
                    repo,
                    self.clock
                        .now_unix_seconds()
                        .saturating_add(LFS_UNVERIFIED_GRACE_SECS)
                        .saturating_add(DEFAULT_PRESIGN_EXPIRES_SECS as i64),
                );
            }
            Ok(found)
        })
    }

    fn list_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredLfsObject>, PortError>> {
        self.with_repo(repo, |conn| social_m3::list_lfs_objects(conn))
    }

    fn delete_lfs_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Sha256Digest],
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |conn| social_m3::delete_lfs_objects(conn, &oids))
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let repo_did = repo.clone();
        self.with_repo(repo, move |conn| git::export_git_snapshot(conn, &repo_did))
    }
}
