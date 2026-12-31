use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx,
    GitMetaReader, HandoverRecord, HistoricalRecordBlock, HostedRepo, ImportState,
    ListRecordVersionsQuery, ListRecordsQuery, OutboxEntry, PackLocation, PackMeta, PackState,
    PortError, PrivateOpsPage, PushCommitTx, RecordCidEntry, RecordCommitTx, RecordVersionsPage,
    RefSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry, SocialStanding,
    SpaceLease, StoredBlobMeta, StoredLfsObject, StoredRecord, portable_async_trait,
};
use prusik_protocol::lfs::{
    DEFAULT_PRESIGN_EXPIRES_SECS, LFS_GC_GRACE_SECS, LFS_UNVERIFIED_GRACE_SECS,
};
use prusik_sqlite::RusqliteSession;
use prusik_sqlite::migrations::REPO_MIGRATIONS;
use prusik_sqlite::repo::{atproto, git, lfs, lifecycle, maintenance, schema, social, spaces};
use prusik_types::{
    AccountDid, BlobCid, Oid, RecordCid, RecordCollection, RecordRkey, RefTransition, RepoDid,
    Sha256Digest, StorageUsage, Tid, UnixSeconds, Visibility,
};
use rusqlite::Connection;

use crate::SystemClock;
use crate::storage::sqlite_util::{lock_mutex, open_sqlite, spawn_db};

const MAX_DIRECT_DID_LEN: usize = 200;
const MAX_LEGACY_FILENAME_LEN: usize = 240;

pub(super) fn sanitize_did(did: &RepoDid) -> String {
    let mut out = String::with_capacity(did.as_str().len());
    for ch in did.as_str().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }

    out
}

pub(super) fn canonical_repo_filename(did: &RepoDid) -> String {
    let raw = did.as_str();
    if raw.len() <= MAX_DIRECT_DID_LEN
        && let Some(msid) = raw.strip_prefix("did:plc:")
        && msid.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return format!("did_plc_{msid}.sqlite");
    }

    format!(
        "repo_{}.sqlite",
        Sha256Digest::hash(raw.as_bytes()).to_hex()
    )
}

fn legacy_repo_filename(did: &RepoDid) -> Option<String> {
    let legacy = format!("{}.sqlite", sanitize_did(did));
    (legacy.len() <= MAX_LEGACY_FILENAME_LEN).then_some(legacy)
}

fn resolve_repo_path(dir: &Path, did: &RepoDid) -> PathBuf {
    let canonical = dir.join(canonical_repo_filename(did));
    if canonical.exists() {
        return canonical;
    }
    if let Some(legacy_name) = legacy_repo_filename(did) {
        let legacy = dir.join(legacy_name);
        if legacy != canonical && legacy.exists() {
            return legacy;
        }
    }

    canonical
}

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
    busy: HashSet<RepoDid>,
    delete_gens: HashMap<RepoDid, u64>,
    tick: u64,
    max_open_repos: usize,
    evict_on_overflow: bool,
}

impl RepoConnPool {
    fn new(max_open_repos: usize, evict_on_overflow: bool) -> Self {
        Self {
            entries: HashMap::new(),
            busy: HashSet::new(),
            delete_gens: HashMap::new(),
            tick: 0,
            max_open_repos: max_open_repos.max(1),
            evict_on_overflow,
        }
    }

    fn delete_gen(&self, repo: &RepoDid) -> u64 {
        self.delete_gens.get(repo).copied().unwrap_or(0)
    }

    fn bump_delete_gen(&mut self, repo: &RepoDid) {
        let slot = self.delete_gens.entry(repo.clone()).or_insert(0);
        *slot = slot.wrapping_add(1);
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
pub enum MaintenanceKind {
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

struct BusyRepoGuard<'a> {
    pool: &'a Mutex<RepoConnPool>,
    cv: &'a Condvar,
    repo: RepoDid,
}

impl Drop for BusyRepoGuard<'_> {
    fn drop(&mut self) {
        let mut pool = match self.pool.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        pool.busy.remove(&self.repo);
        self.cv.notify_all();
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
    pool_cv: Arc<Condvar>,
    maintenance: Arc<Mutex<MaintenanceTracker>>,
    clock: Arc<dyn Clock>,
}

impl SqliteRepoMetaStore {
    /// Opens a disk-backed per-repo SQLite store under `<data_dir>/repos/`.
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
            pool_cv: Arc::new(Condvar::new()),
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
            pool_cv: Arc::new(Condvar::new()),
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

    fn lock_maintenance(&self) -> Result<MutexGuard<'_, MaintenanceTracker>, PortError> {
        lock_mutex(&self.maintenance, "repo maintenance tracker")
    }

    pub(crate) fn mark_dirty(&self, kind: MaintenanceKind, repo: &RepoDid) {
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.mark(kind, repo),
            Err(err) => tracing::error!(repo = %repo, error = %err, "failed to mark repo dirty"),
        }
    }

    pub(crate) fn snapshot_dirty(&self, kind: MaintenanceKind) -> Option<Vec<(RepoDid, u64)>> {
        let tracker = match self.lock_maintenance() {
            Ok(tracker) => tracker,
            Err(err) => {
                tracing::error!(error = %err, "failed to snapshot dirty maintenance set");
                return None;
            }
        };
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
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.set_mut(kind).initialized = true,
            Err(err) => tracing::error!(error = %err, "failed to finish initial maintenance scan"),
        }
    }

    pub(crate) fn clear_dirty_if_unchanged(
        &self,
        kind: MaintenanceKind,
        repo: &RepoDid,
        seen_gen: u64,
    ) {
        match self.lock_maintenance() {
            Ok(mut tracker) => {
                let set = tracker.set_mut(kind);
                if set.repos.get(repo) == Some(&seen_gen) {
                    set.repos.remove(repo);
                }
            }
            Err(err) => {
                tracing::error!(repo = %repo, error = %err, "failed to clear dirty maintenance entry");
            }
        }
    }

    pub(crate) fn schedule_lfs_unverified(&self, repo: &RepoDid, due_at_secs: i64) {
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.schedule_lfs_unverified(repo, due_at_secs),
            Err(err) => {
                tracing::error!(repo = %repo, error = %err, "failed to schedule unverified LFS sweep");
            }
        }
    }

    pub(crate) fn schedule_lfs_unreferenced(&self, repo: &RepoDid, due_at_secs: i64) {
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.schedule_lfs_unreferenced(repo, due_at_secs),
            Err(err) => {
                tracing::error!(repo = %repo, error = %err, "failed to schedule unreferenced LFS sweep");
            }
        }
    }

    pub(crate) fn take_due_lfs_sweeps_for_repo(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> (bool, bool) {
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.take_due_lfs_sweeps_for_repo(repo, now_secs),
            Err(err) => {
                tracing::error!(repo = %repo, error = %err, "failed to query repo LFS sweep schedule");
                (false, false)
            }
        }
    }

    pub(crate) fn take_due_lfs_sweeps(&self, now_secs: i64) -> Vec<(RepoDid, bool, bool)> {
        match self.lock_maintenance() {
            Ok(mut tracker) => tracker.take_due_lfs_sweeps(now_secs),
            Err(err) => {
                tracing::error!(error = %err, "failed to query due LFS sweeps");
                Vec::new()
            }
        }
    }

    async fn get_or_open(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        {
            let mut pool = lock_mutex(&self.pool, "repo connection pool")?;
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
        let (seen_gen, busy_guard) = {
            let mut pool = lock_mutex(&self.pool, "repo connection pool")?;
            while pool.busy.contains(repo) {
                pool = self.pool_cv.wait(pool).map_err(|_| {
                    PortError::Internal("repo connection pool mutex poisoned".to_owned())
                })?;
            }
            if let Some(conn) = pool.get(repo) {
                return Ok(Some(conn));
            }
            pool.busy.insert(repo.clone());
            let seen_gen = pool.delete_gen(repo);
            (
                seen_gen,
                BusyRepoGuard {
                    pool: &self.pool,
                    cv: &self.pool_cv,
                    repo: repo.clone(),
                },
            )
        };

        let path = match &self.mode {
            StorageMode::Memory => {
                if !create_if_missing {
                    return Ok(None);
                }
                None
            }
            StorageMode::Disk(dir) => {
                let path = resolve_repo_path(dir, repo);
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                Some(path)
            }
        };

        // Run disk I/O, PRAGMA setup, and migrations outside the pool mutex so
        // concurrent operations on other repositories are never stalled.
        let opened_conn = open_sqlite(path.as_deref(), REPO_MIGRATIONS, true)?;
        let candidate = Arc::new(Mutex::new(opened_conn));

        let (winner, to_drop) = {
            let mut pool = lock_mutex(&self.pool, "repo connection pool")?;
            if pool.delete_gen(repo) != seen_gen {
                (None, vec![candidate])
            } else if let Some(existing) = pool.get(repo) {
                (Some(existing), vec![candidate])
            } else {
                let evicted = pool.insert(repo, Arc::clone(&candidate));
                (Some(candidate), evicted)
            }
        };

        // Release the per-repo busy slot before dropping evicted/redundant
        // connections so SQLite close/checkpoint work does not stall waiters.
        drop(busy_guard);
        drop(to_drop);

        Ok(winner)
    }

    fn delete_repo_blocking(&self, repo: &RepoDid) -> Result<(), PortError> {
        let (removed, busy_guard) = {
            let mut pool = lock_mutex(&self.pool, "repo connection pool")?;
            while pool.busy.contains(repo) {
                pool = self.pool_cv.wait(pool).map_err(|_| {
                    PortError::Internal("repo connection pool mutex poisoned".to_owned())
                })?;
            }
            pool.busy.insert(repo.clone());
            let removed = pool.remove(repo);
            pool.bump_delete_gen(repo);
            (
                removed,
                BusyRepoGuard {
                    pool: &self.pool,
                    cv: &self.pool_cv,
                    repo: repo.clone(),
                },
            )
        };

        drop(removed);
        self.lock_maintenance()?.remove_repo(repo);
        if let StorageMode::Disk(dir) = &self.mode {
            let path = resolve_repo_path(dir, repo);
            for suffix in ["", "-wal", "-shm"] {
                let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
                if candidate.exists() {
                    let _ = std::fs::remove_file(candidate);
                }
            }
        }
        drop(busy_guard);

        Ok(())
    }

    async fn with_repo<T, F>(&self, repo: &RepoDid, f: F) -> Result<T, PortError>
    where
        T: Send + 'static,
        F: FnOnce(&RusqliteSession<'_>) -> Result<T, PortError> + Send + 'static,
    {
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        };

        spawn_db(conn, f).await
    }

    async fn with_repo_opt<T, F>(&self, repo: &RepoDid, default: T, f: F) -> Result<T, PortError>
    where
        T: Send + 'static,
        F: FnOnce(&RusqliteSession<'_>) -> Result<T, PortError> + Send + 'static,
    {
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Ok(default);
        };

        spawn_db(conn, f).await
    }

    /// Returns `true` if a compaction schedule row exists and is due at or
    /// before `now_secs`, atomically clearing the schedule row so the caller
    /// runs compaction once.
    pub(crate) async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, move |s| {
            maintenance::take_due_compaction(s, now_secs)
        })
        .await
    }

    pub(crate) async fn outbox_pending(
        &self,
        repo: &RepoDid,
        limit: u32,
    ) -> Result<Vec<OutboxEntry>, PortError> {
        let repo_did = repo.clone();
        let now_secs = self.clock.now_unix_seconds();
        self.with_repo_opt(repo, Vec::new(), move |s| {
            maintenance::pending_outbox_batch(s, &repo_did, now_secs, limit)
        })
        .await
    }

    pub(crate) async fn has_pending_public_outbox(
        &self,
        repo: &RepoDid,
    ) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |s| maintenance::has_pending_public_outbox(s))
            .await
    }

    pub(crate) async fn has_scheduled_compaction(&self, repo: &RepoDid) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |s| maintenance::has_scheduled_compaction(s))
            .await
    }

    pub(crate) async fn has_retiring_packs(&self, repo: &RepoDid) -> Result<bool, PortError> {
        self.with_repo_opt(repo, false, |s| maintenance::has_retiring_packs(s))
            .await
    }

    /// Lists packs in `PackState::Retiring` whose `retiring_at <= now_secs`,
    /// eligible for object-storage garbage collection.
    pub(crate) async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<Vec<PackMeta>, PortError> {
        self.with_repo_opt(repo, Vec::new(), move |s| {
            maintenance::expired_retiring_packs(s, now_secs, None)
        })
        .await
    }

    /// Permanently removes retired pack metadata rows after their backing
    /// objects have been deleted from object storage.
    pub(crate) async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        self.with_repo_opt(repo, 0, move |s| {
            maintenance::delete_retired_packs(s, &pack_ids)
        })
        .await
    }

    /// Defers retired-pack cleanup to `next_retiring_at_secs` after a
    /// transient object-store deletion failure.
    pub(crate) async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        next_retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        let updated = self
            .with_repo_opt(repo, 0, move |s| {
                maintenance::defer_retiring_packs(s, &pack_ids, next_retiring_at_secs)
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
    pub(crate) async fn record_outbox_failure(
        &self,
        repo: &RepoDid,
        rev: Tid,
        now_secs: i64,
    ) -> Result<Option<(u32, i64)>, PortError> {
        let res = self
            .with_repo_opt(repo, None, move |s| {
                maintenance::record_outbox_failure(s, rev, now_secs)
            })
            .await?;
        if res.is_some() {
            self.mark_dirty(MaintenanceKind::Outbox, repo);
        }

        Ok(res)
    }
}

#[portable_async_trait]
impl GitMetaReader for SqliteRepoMetaStore {
    async fn list_refs(&self, repo: &RepoDid) -> Result<RefSnapshot, PortError> {
        self.with_repo(repo, |s| git::list_refs(s)).await
    }

    async fn lookup_objects(
        &self,
        repo: &RepoDid,
        oids: &[Oid],
        max_delta_depth: usize,
    ) -> Result<Vec<PackLocation>, PortError> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |s| {
            git::lookup_objects(s, &oids, max_delta_depth)
        })
        .await
    }

    async fn list_packs(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.with_repo(repo, |s| git::list_packs(s)).await
    }

    async fn list_pack_headers(&self, repo: &RepoDid) -> Result<Vec<PackMeta>, PortError> {
        self.with_repo(repo, |s| git::list_pack_headers(s)).await
    }

    async fn prefetch_commit_graph(
        &self,
        repo: &RepoDid,
        starts: &[Oid],
        stop_at: &[Oid],
        limit: usize,
    ) -> Result<Vec<CommitRow>, PortError> {
        let starts = starts.to_vec();
        let stop_at = stop_at.to_vec();
        self.with_repo(repo, move |s| {
            git::prefetch_commit_graph(s, &starts, &stop_at, limit)
        })
        .await
    }

    async fn query_commits(
        &self,
        repo: &RepoDid,
        query: CommitGraphQuery,
    ) -> Result<CommitGraphPage, PortError> {
        self.with_repo(repo, move |s| git::query_commits(s, &query))
            .await
    }

    async fn count_reachable_commits(&self, repo: &RepoDid, tip: Oid) -> Result<u64, PortError> {
        self.with_repo(repo, move |s| git::count_reachable_commits(s, tip))
            .await
    }
}

#[portable_async_trait]
impl RepoMetaStore for SqliteRepoMetaStore {
    async fn create_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        let conn = self.get_or_open(&repo.did, true).await?.ok_or_else(|| {
            PortError::Internal(format!("failed to open connection for {}", repo.did))
        })?;
        spawn_db(conn, move |s| lifecycle::create_repo(s, &repo)).await
    }

    async fn get_repo(&self, repo: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        self.with_repo_opt(repo, None, |s| schema::load_repo_meta(s))
            .await
    }

    async fn update_repo(&self, repo: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        self.with_repo(repo, move |s| lifecycle::update_repo(s, patch))
            .await
    }

    async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        let this = self.clone();
        let repo = repo.clone();
        tokio::task::spawn_blocking(move || this.delete_repo_blocking(&repo))
            .await
            .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?
    }

    async fn commit_push(&self, repo: &RepoDid, tx_req: PushCommitTx) -> Result<(), PortError> {
        let has_public_outbox = tx_req
            .outbox
            .as_ref()
            .is_some_and(|o| o.visibility == Visibility::Public);
        let has_pack = tx_req.pack.is_some();
        let has_retiring_pack = tx_req
            .pack
            .as_ref()
            .is_some_and(|p| matches!(p.meta.state, PackState::Retiring { .. }));
        let has_ref_delete = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Delete { .. }));
        let now_secs = self.clock.now_unix_seconds();
        self.with_repo(repo, move |s| git::commit_push(s, now_secs, &tx_req, None))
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

        Ok(())
    }

    async fn commit_records(
        &self,
        repo: &RepoDid,
        tx_req: RecordCommitTx,
    ) -> Result<(), PortError> {
        let has_public_outbox = tx_req
            .outbox
            .as_ref()
            .is_some_and(|o| o.visibility == Visibility::Public);
        let now_secs = self.clock.now_unix_seconds();
        self.with_repo(repo, move |s| atproto::commit_records(s, now_secs, &tx_req))
            .await?;
        if has_public_outbox {
            self.mark_dirty(MaintenanceKind::Outbox, repo);
        }

        Ok(())
    }

    async fn record(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<StoredRecord>, PortError> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |s| atproto::record(s, collection, rkey))
            .await
    }

    async fn list_records(
        &self,
        repo: &RepoDid,
        query: ListRecordsQuery,
    ) -> Result<Vec<StoredRecord>, PortError> {
        self.with_repo_opt(repo, Vec::new(), move |s| atproto::list_records(s, &query))
            .await
    }

    async fn all_records(&self, repo: &RepoDid) -> Result<Vec<StoredRecord>, PortError> {
        self.with_repo_opt(repo, Vec::new(), |s| atproto::load_all_records(s))
            .await
    }

    async fn list_record_cids(&self, repo: &RepoDid) -> Result<Vec<RecordCidEntry>, PortError> {
        self.with_repo_opt(repo, Vec::new(), |s| atproto::list_record_cids(s))
            .await
    }

    async fn list_record_versions(
        &self,
        repo: &RepoDid,
        query: ListRecordVersionsQuery,
    ) -> Result<RecordVersionsPage, PortError> {
        self.with_repo_opt(repo, RecordVersionsPage::default(), move |s| {
            atproto::list_record_versions(s, &query)
        })
        .await
    }

    async fn historical_record_blocks(
        &self,
        repo: &RepoDid,
        cids: &[RecordCid],
    ) -> Result<Vec<HistoricalRecordBlock>, PortError> {
        let cids = cids.to_vec();
        self.with_repo_opt(repo, Vec::new(), move |s| {
            atproto::historical_record_blocks(s, &cids)
        })
        .await
    }

    async fn collections(&self, repo: &RepoDid) -> Result<Vec<RecordCollection>, PortError> {
        self.with_repo_opt(repo, Vec::new(), |s| atproto::collections(s))
            .await
    }

    async fn head(&self, repo: &RepoDid) -> Result<Option<SignedAtCommit>, PortError> {
        self.with_repo_opt(repo, None, |s| atproto::load_head(s))
            .await
    }

    async fn export_car(
        &self,
        repo: &RepoDid,
        path_filter: Option<&str>,
    ) -> Result<Option<Bytes>, PortError> {
        let path_filter = path_filter.map(str::to_owned);
        self.with_repo_opt(repo, None, move |s| {
            atproto::export_car(s, path_filter.as_deref())
        })
        .await
    }

    async fn register_blob(&self, repo: &RepoDid, blob: StoredBlobMeta) -> Result<(), PortError> {
        self.with_repo(repo, move |s| atproto::register_blob(s, &blob))
            .await
    }

    async fn get_blob_meta(
        &self,
        repo: &RepoDid,
        cid: BlobCid,
    ) -> Result<Option<StoredBlobMeta>, PortError> {
        self.with_repo_opt(repo, None, move |s| atproto::get_blob_meta(s, cid))
            .await
    }

    async fn list_blobs(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<BlobListPage, PortError> {
        let since = since.copied();
        let cursor = cursor.map(str::to_owned);
        self.with_repo(repo, move |s| {
            atproto::list_blobs(s, since, cursor.as_deref(), limit)
        })
        .await
    }

    async fn admit_jti(
        &self,
        repo: &RepoDid,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        let now_micros = self.clock.now_unix_micros();
        self.with_repo(repo, move |s| {
            atproto::admit_jti(s, &issuer, &jti, expires_micros, now_micros)
        })
        .await
    }

    async fn social_standing(
        &self,
        repo: &RepoDid,
        actor: &AccountDid,
    ) -> Result<SocialStanding, PortError> {
        let actor = actor.clone();
        self.with_repo(repo, move |s| social::social_standing(s, &actor))
            .await
    }

    async fn get_social_entry(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
        rkey: &RecordRkey,
    ) -> Result<Option<SocialIndexEntry>, PortError> {
        let collection = collection.clone();
        let rkey = rkey.clone();
        self.with_repo_opt(repo, None, move |s| {
            social::get_social_entry(s, collection, rkey)
        })
        .await
    }

    async fn list_social_entries(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<Vec<SocialIndexEntry>, PortError> {
        let collection = collection.clone();
        self.with_repo_opt(repo, Vec::new(), move |s| {
            social::list_social_entries(s, &collection)
        })
        .await
    }

    async fn max_numeric_social_rkey(
        &self,
        repo: &RepoDid,
        collection: &RecordCollection,
    ) -> Result<u32, PortError> {
        let collection = collection.clone();
        self.with_repo_opt(repo, 0, move |s| {
            social::max_numeric_social_rkey(s, &collection)
        })
        .await
    }

    async fn list_private_ops(
        &self,
        repo: &RepoDid,
        since: Option<&Tid>,
        limit: u32,
    ) -> Result<PrivateOpsPage, PortError> {
        let since = since.copied();
        self.with_repo(repo, move |s| atproto::list_private_ops(s, since, limit))
            .await
    }

    async fn schedule_compaction(&self, repo: &RepoDid, delay_secs: u64) -> Result<(), PortError> {
        let now_secs = self.clock.now_unix_seconds();
        self.with_repo(repo, move |s| {
            git::schedule_compaction(s, now_secs, delay_secs)
        })
        .await?;
        self.mark_dirty(MaintenanceKind::Compaction, repo);

        Ok(())
    }

    async fn mark_outbox_delivered(&self, repo: &RepoDid, rev: &Tid) -> Result<(), PortError> {
        let rev = *rev;
        self.with_repo(repo, move |s| atproto::mark_outbox_delivered(s, rev))
            .await
    }

    async fn upsert_lease(
        &self,
        repo: &RepoDid,
        lease: SpaceLease,
    ) -> Result<SpaceLease, PortError> {
        self.with_repo(repo, move |s| spaces::upsert_lease(s, lease))
            .await
    }

    async fn list_leases(&self, repo: &RepoDid) -> Result<Vec<SpaceLease>, PortError> {
        self.with_repo(repo, |s| spaces::list_leases(s)).await
    }

    async fn revoke_expired_leases(
        &self,
        repo: &RepoDid,
        now: UnixSeconds,
    ) -> Result<u64, PortError> {
        self.with_repo(repo, move |s| spaces::revoke_expired_leases(s, now))
            .await
    }

    async fn get_import_state(&self, repo: &RepoDid) -> Result<Option<ImportState>, PortError> {
        self.with_repo(repo, |s| lifecycle::get_import_state(s))
            .await
    }

    async fn put_import_state(&self, repo: &RepoDid, state: ImportState) -> Result<(), PortError> {
        self.with_repo(repo, move |s| {
            lifecycle::put_import_state(s, &state)?;
            Ok(())
        })
        .await
    }

    async fn get_handover(&self, repo: &RepoDid) -> Result<Option<HandoverRecord>, PortError> {
        self.with_repo(repo, |s| lifecycle::get_handover(s)).await
    }

    async fn put_handover(&self, repo: &RepoDid, record: HandoverRecord) -> Result<(), PortError> {
        self.with_repo(repo, move |s| lifecycle::put_handover(s, &record))
            .await
    }

    async fn apply_compaction(
        &self,
        repo: &RepoDid,
        swap_tx: CompactionSwapTx,
    ) -> Result<(), PortError> {
        let retires_packs = !swap_tx.retire_pack_ids.is_empty();
        self.with_repo(repo, move |s| git::apply_compaction(s, &swap_tx, None))
            .await?;
        if retires_packs {
            self.mark_dirty(MaintenanceKind::RetiredPacks, repo);
        }

        Ok(())
    }

    async fn storage_usage(&self, repo: &RepoDid) -> Result<StorageUsage, PortError> {
        self.with_repo(repo, |s| lifecycle::storage_usage(s)).await
    }

    async fn record_lfs_object(
        &self,
        repo: &RepoDid,
        oid: &Sha256Digest,
        size: u64,
    ) -> Result<(), PortError> {
        let oid = *oid;
        let now_secs = self.clock.now_unix_seconds();
        self.with_repo(repo, move |s| {
            lfs::record_lfs_object(s, oid, size, now_secs)
        })
        .await?;
        self.schedule_lfs_unreferenced(repo, now_secs.saturating_add(LFS_GC_GRACE_SECS));

        Ok(())
    }

    async fn lookup_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<HashMap<Sha256Digest, u64>, PortError> {
        let query_oids = oids.to_vec();
        let found = self
            .with_repo(repo, move |s| lfs::lookup_lfs_objects(s, &query_oids))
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
    }

    async fn list_lfs_objects(&self, repo: &RepoDid) -> Result<Vec<StoredLfsObject>, PortError> {
        self.with_repo(repo, |s| lfs::list_lfs_objects(s)).await
    }

    async fn delete_lfs_objects(
        &self,
        repo: &RepoDid,
        oids: &[Sha256Digest],
    ) -> Result<u64, PortError> {
        let oids = oids.to_vec();
        self.with_repo(repo, move |s| lfs::delete_lfs_objects(s, &oids))
            .await
    }
}
