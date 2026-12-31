//! Per-repository SQLite transport backing [`SqliteRepoMetaStore`].

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use prusik_ports::{Clock, PortError, portable_async_trait};
use prusik_sqlite::repo::maintenance;
use prusik_sqlite::{MissingRepoPolicy, RepoOp, RepoOpTransport, RepoStoreClient, run_repo_op};
use prusik_types::{RepoDid, UnixSeconds};

use super::pool::{DEFAULT_MAX_OPEN_REPOS, RepoConnectionPool};
use crate::SystemClock;
use crate::storage::sqlite_util::spawn_db;

/// Per-repository SQLite implementation of [`prusik_ports::GitMetaReader`] and
/// [`prusik_ports::RepoMetaStore`].
pub type SqliteRepoMetaStore = RepoStoreClient<SqliteRepoTransport>;

/// Per-repository SQLite [`RepoOpTransport`] backing [`SqliteRepoMetaStore`].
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
pub struct SqliteRepoTransport {
    pool: RepoConnectionPool,
    dirty_repos: Arc<Mutex<HashSet<RepoDid>>>,
    needs_initial_scan: Arc<AtomicBool>,
    clock: Arc<dyn Clock>,
}

impl SqliteRepoTransport {
    /// Opens a disk-backed per-repo SQLite store under `<data_dir>/repos/`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<SqliteRepoMetaStore, PortError> {
        Self::open_bounded(data_dir, DEFAULT_MAX_OPEN_REPOS)
    }

    fn open_bounded(
        data_dir: impl AsRef<Path>,
        max_open_repos: usize,
    ) -> Result<SqliteRepoMetaStore, PortError> {
        Ok(RepoStoreClient::new(Self {
            pool: RepoConnectionPool::open_bounded(data_dir, max_open_repos)?,
            dirty_repos: Arc::new(Mutex::new(HashSet::new())),
            needs_initial_scan: Arc::new(AtomicBool::new(true)),
            clock: Arc::new(SystemClock),
        }))
    }

    #[cfg(test)]
    pub(crate) fn open_with_max_repos(
        data_dir: impl AsRef<Path>,
        max_open_repos: usize,
    ) -> Result<SqliteRepoMetaStore, PortError> {
        Self::open_bounded(data_dir, max_open_repos)
    }

    /// Creates an isolated in-memory per-repo SQLite store for tests.
    pub fn in_memory() -> SqliteRepoMetaStore {
        RepoStoreClient::new(Self {
            pool: RepoConnectionPool::in_memory(),
            dirty_repos: Arc::new(Mutex::new(HashSet::new())),
            needs_initial_scan: Arc::new(AtomicBool::new(false)),
            clock: Arc::new(SystemClock),
        })
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    fn now_unix_seconds(&self) -> UnixSeconds {
        UnixSeconds::new(self.clock.now_unix_seconds())
    }

    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: Arc<dyn Clock>) -> SqliteRepoMetaStore {
        self.clock = clock;
        RepoStoreClient::new(self)
    }

    #[cfg(test)]
    pub(crate) fn open_connection_count(&self) -> usize {
        self.pool.open_connection_count()
    }

    /// Marks `repo` as having pending or recently mutated maintenance work so
    /// native background sweeps visit it without scanning idle repositories.
    pub(crate) fn mark_repo_dirty(&self, repo: &RepoDid) {
        self.dirty_repos.lock().unwrap().insert(repo.clone());
    }

    /// Atomically drains and returns all repositories currently marked dirty.
    pub(crate) fn take_dirty_repos(&self) -> Vec<RepoDid> {
        std::mem::take(&mut *self.dirty_repos.lock().unwrap())
            .into_iter()
            .collect()
    }

    pub(crate) fn needs_initial_scan(&self) -> bool {
        self.needs_initial_scan.load(Ordering::Acquire)
    }

    pub(crate) fn finish_initial_scan(&self) {
        self.needs_initial_scan.store(false, Ordering::Release);
    }
}

#[portable_async_trait]
impl RepoOpTransport for SqliteRepoTransport {
    async fn exec_repo<O: RepoOp>(&self, repo: &RepoDid, op: O) -> Result<O::Response, PortError> {
        let conn = match O::POLICY.missing_repo {
            MissingRepoPolicy::Delete => {
                self.pool.delete_repo(repo).await?;
                self.dirty_repos.lock().unwrap().remove(repo);
                return O::missing_repo_default()
                    .ok_or_else(|| PortError::Internal("delete op missing default".into()));
            }
            MissingRepoPolicy::Create => {
                self.pool.get_or_open(repo, true).await?.ok_or_else(|| {
                    PortError::Internal(format!("failed to open connection for {repo}"))
                })?
            }
            MissingRepoPolicy::Default => {
                let Some(conn) = self.pool.get_or_open(repo, false).await? else {
                    return O::missing_repo_default().ok_or_else(|| {
                        PortError::Internal(format!(
                            "repo op {} missing default for absent repo",
                            O::METHOD
                        ))
                    });
                };
                conn
            }
            MissingRepoPolicy::Error => {
                let Some(conn) = self.pool.get_or_open(repo, false).await? else {
                    return Err(PortError::NotFound(repo.as_str().to_owned()));
                };
                conn
            }
        };

        let now = self.now_unix_seconds();
        let now_micros = self.clock.now_unix_micros();
        let (value, has_pending_maintenance) = spawn_db(conn, move |s| {
            let effect = run_repo_op(s, op, now, now_micros, None)?;
            let has_pending_maintenance =
                effect.schedule_alarm && maintenance::next_maintenance_due_at(s)?.is_some();
            Ok((effect.value, has_pending_maintenance))
        })
        .await?;

        if has_pending_maintenance {
            self.mark_repo_dirty(repo);
        }

        Ok(value)
    }
}
