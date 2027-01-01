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

pub fn sanitize_did(did: &RepoDid) -> String {
    did.as_str()
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

pub fn canonical_repo_filename(did: &RepoDid) -> String {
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

fn resolve_repo_path(dir: &Path, did: &RepoDid) -> PathBuf {
    let canonical = dir.join(canonical_repo_filename(did));
    if canonical.exists() {
        return canonical;
    }

    let legacy_name = format!("{}.sqlite", sanitize_did(did));
    if legacy_name.len() <= MAX_LEGACY_FILENAME_LEN {
        let legacy = dir.join(legacy_name);
        if legacy != canonical && legacy.exists() {
            return legacy;
        }
    }

    canonical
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
}

impl RepoConnPool {
    fn new(max_open_repos: usize) -> Self {
        Self {
            entries: HashMap::new(),
            busy: HashSet::new(),
            delete_gens: HashMap::new(),
            tick: 0,
            max_open_repos: max_open_repos.max(1),
        }
    }

    fn delete_gen(&self, repo: &RepoDid) -> u64 {
        self.delete_gens.get(repo).copied().unwrap_or(0)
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

        let mut evicted = Vec::new();
        while self.entries.len() > self.max_open_repos {
            // Prefer evicting least-recently-used idle connections
            // (`strong_count == 1`).
            let victim = self
                .entries
                .iter()
                .filter(|(k, _)| *k != repo)
                .min_by_key(|(_, e)| (Arc::strong_count(&e.conn) > 1, e.last_used))
                .map(|(k, _)| k.clone());

            let Some(victim_key) = victim else { break };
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
pub struct RepoConnectionPool {
    dir: PathBuf,
    pool: Arc<Mutex<RepoConnPool>>,
    pool_cv: Arc<Condvar>,
}

impl RepoConnectionPool {
    pub fn open_bounded(
        data_dir: impl AsRef<Path>,
        max_open_repos: usize,
    ) -> Result<Self, PortError> {
        let dir = data_dir.as_ref().join("repos");
        std::fs::create_dir_all(&dir).map_err(|e| {
            PortError::Internal(format!("failed to create repos dir {}: {e}", dir.display()))
        })?;

        Ok(Self {
            dir,
            pool: Arc::new(Mutex::new(RepoConnPool::new(max_open_repos))),
            pool_cv: Arc::new(Condvar::new()),
        })
    }

    #[cfg(test)]
    pub fn open_connection_count(&self) -> usize {
        self.pool.lock().unwrap().entries.len()
    }

    fn wait_and_claim_busy<R>(
        &self,
        repo: &RepoDid,
        on_ready: impl FnOnce(&mut RepoConnPool) -> Option<R>,
    ) -> Result<Result<R, BusyRepoGuard<'_>>, PortError> {
        let mut pool = lock_mutex(&self.pool, "repo connection pool")?;
        while pool.busy.contains(repo) {
            pool = self.pool_cv.wait(pool).map_err(|_| {
                PortError::Internal("repo connection pool mutex poisoned".to_owned())
            })?;
        }

        if let Some(early) = on_ready(&mut pool) {
            return Ok(Ok(early));
        }

        pool.busy.insert(repo.clone());

        Ok(Err(BusyRepoGuard {
            pool: &self.pool,
            cv: &self.pool_cv,
            repo: repo.clone(),
        }))
    }

    pub async fn get_or_open(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        if let Some(conn) = lock_mutex(&self.pool, "repo connection pool")?.get(repo) {
            return Ok(Some(conn));
        }

        let (this, repo) = (self.clone(), repo.clone());

        tokio::task::spawn_blocking(move || this.get_or_open_blocking(&repo, create_if_missing))
            .await
            .map_err(|e| PortError::Internal(format!("blocking repo open panicked: {e}")))?
    }

    fn get_or_open_blocking(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        let mut seen_gen = 0;
        let busy_guard = match self.wait_and_claim_busy(repo, |pool| {
            if let Some(conn) = pool.get(repo) {
                return Some(conn);
            }

            seen_gen = pool.delete_gen(repo);

            None
        })? {
            Ok(conn) => return Ok(Some(conn)),
            Err(guard) => guard,
        };

        let path = resolve_repo_path(&self.dir, repo);
        if !create_if_missing && !path.exists() {
            return Ok(None);
        }

        // Open, configure PRAGMAs, and migrate outside the pool mutex.
        let candidate = Arc::new(Mutex::new(open_sqlite(Some(&path), REPO_MIGRATIONS, true)?));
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

        drop(busy_guard);
        drop(to_drop);

        Ok(winner)
    }

    pub async fn delete_repo(&self, repo: &RepoDid) -> Result<(), PortError> {
        let (this, repo) = (self.clone(), repo.clone());

        tokio::task::spawn_blocking(move || this.delete_repo_blocking(&repo))
            .await
            .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?
    }

    fn delete_repo_blocking(&self, repo: &RepoDid) -> Result<(), PortError> {
        let mut removed = None;
        let busy_guard = self
            .wait_and_claim_busy::<()>(repo, |pool| {
                removed = pool.entries.remove(repo).map(|e| e.conn);
                let slot = pool.delete_gens.entry(repo.clone()).or_insert(0);
                *slot = slot.wrapping_add(1);

                None
            })?
            .unwrap_err();

        drop(removed);
        let path = resolve_repo_path(&self.dir, repo);
        for suffix in ["", "-wal", "-shm"] {
            let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
            if candidate.exists() {
                let _ = std::fs::remove_file(candidate);
            }
        }

        drop(busy_guard);

        Ok(())
    }
}
