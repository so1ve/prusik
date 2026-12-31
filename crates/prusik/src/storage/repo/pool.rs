//! Per-repository SQLite file path resolution, bounded LRU connection pooling,
//! and serialized cold-open / deletion coordination.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

use prusik_ports::PortError;
use prusik_sqlite::migrations::REPO_MIGRATIONS;
use prusik_types::{RepoDid, Sha256Digest};
use rusqlite::Connection;

use crate::storage::sqlite_util::{lock_mutex, open_sqlite};

const MAX_DIRECT_DID_LEN: usize = 200;
const MAX_LEGACY_FILENAME_LEN: usize = 240;

/// Default maximum number of per-repository SQLite connections held open
/// concurrently by a disk-backed [`super::SqliteRepoMetaStore`].
pub const DEFAULT_MAX_OPEN_REPOS: usize = 128;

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

#[derive(Clone)]
pub(super) struct RepoConnectionPool {
    mode: StorageMode,
    pool: Arc<Mutex<RepoConnPool>>,
    pool_cv: Arc<Condvar>,
}

impl RepoConnectionPool {
    pub(super) fn open_bounded(
        data_dir: impl AsRef<Path>,
        max_open_repos: usize,
    ) -> Result<Self, PortError> {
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
        })
    }

    pub(super) fn in_memory() -> Self {
        Self {
            mode: StorageMode::Memory,
            pool: Arc::new(Mutex::new(RepoConnPool::new(DEFAULT_MAX_OPEN_REPOS, false))),
            pool_cv: Arc::new(Condvar::new()),
        }
    }

    #[cfg(test)]
    pub(super) fn open_connection_count(&self) -> usize {
        self.pool.lock().unwrap().entries.len()
    }

    pub(super) async fn get_or_open(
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

    pub(super) async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        let this = self.clone();
        let repo = repo.clone();
        tokio::task::spawn_blocking(move || this.delete_repo_blocking(&repo))
            .await
            .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?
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
}
