use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use prusik_ports::{Clock, PortError};
use prusik_sqlite::RusqliteSession;
use prusik_types::UnixSeconds;
use rusqlite::Connection;

use crate::SystemClock;

pub fn open_sqlite(
    path: Option<&Path>,
    migrations: &[(i64, &str)],
    foreign_keys: bool,
) -> Result<Connection, PortError> {
    prusik_sqlite::open_sqlite(
        path,
        migrations,
        foreign_keys,
        UnixSeconds::new(SystemClock.now_unix_seconds()),
    )
}

pub fn lock_mutex<'a, T>(mutex: &'a Mutex<T>, label: &str) -> Result<MutexGuard<'a, T>, PortError> {
    mutex
        .lock()
        .map_err(|_| PortError::Internal(format!("{label} mutex poisoned")))
}

pub async fn spawn_db<T, F>(conn: Arc<Mutex<Connection>>, f: F) -> Result<T, PortError>
where
    T: Send + 'static,
    F: FnOnce(&RusqliteSession<'_>) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let guard = lock_mutex(&conn, "sqlite connection")?;
        let session = RusqliteSession::new(&guard);
        f(&session)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking db task panicked: {e}")))?
}

#[cfg(test)]
mod tests {
    use prusik_sqlite::migrations::REPO_MIGRATIONS;

    use super::*;

    #[test]
    fn open_sqlite_concurrent_wal_opens_wait_for_active_writer_instead_of_sqlite_busy() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("concurrent_wal.sqlite");

        // Initialize the database on disk, then hold a `BEGIN IMMEDIATE` write
        // lock across concurrent cold `open_sqlite` calls to verify
        // `busy_timeout = 5000` is configured BEFORE `journal_mode = WAL`.
        let writer = open_sqlite(Some(&db_path), REPO_MIGRATIONS, true).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();

        let barrier = Arc::new(std::sync::Barrier::new(9));
        let mut handles = Vec::with_capacity(8);
        for _ in 0..8 {
            let path = db_path.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let conn = open_sqlite(Some(&path), REPO_MIGRATIONS, true).unwrap();
                let busy_timeout: i64 = conn
                    .pragma_query_value(None, "busy_timeout", |r| r.get(0))
                    .unwrap();
                let mode: String = conn
                    .pragma_query_value(None, "journal_mode", |r| r.get(0))
                    .unwrap();
                assert_eq!(busy_timeout, 5000);
                assert_eq!(mode.to_ascii_lowercase(), "wal");
            }));
        }

        barrier.wait();
        std::thread::sleep(std::time::Duration::from_millis(80));
        writer.execute_batch("COMMIT").unwrap();

        for handle in handles {
            handle.join().unwrap();
        }
    }
}
