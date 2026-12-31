use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_ports::{Clock, PortError, portable_async_trait};
use prusik_sqlite::migrations::REGISTRY_MIGRATIONS;
use prusik_sqlite::{RegistryExecCtx, RegistryOp, RegistryOpTransport, RegistryStoreClient};
use prusik_types::UnixSeconds;
use rusqlite::Connection;

use super::sqlite_util::{open_sqlite, spawn_db};
use crate::SystemClock;

/// SQLite-backed implementation of [`prusik_ports::RegistryStore`] for
/// knot-wide repo directory & tombstones.
pub type SqliteRegistryStore = RegistryStoreClient<SqliteRegistryTransport>;

/// SQLite [`RegistryOpTransport`] backing [`SqliteRegistryStore`].
#[derive(Clone)]
pub struct SqliteRegistryTransport {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteRegistryTransport {
    /// Opens `<data_dir>/registry.sqlite` (creating parent directories as
    /// needed).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<SqliteRegistryStore, PortError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| PortError::Internal(format!("create data dir {}: {e}", dir.display())))?;
        let conn = open_sqlite(
            Some(&dir.join("registry.sqlite")),
            REGISTRY_MIGRATIONS,
            false,
        )?;

        Ok(RegistryStoreClient::new(Self {
            conn: Arc::new(Mutex::new(conn)),
        }))
    }

    /// Creates an in-memory registry store for tests.
    pub fn in_memory() -> Result<SqliteRegistryStore, PortError> {
        let conn = open_sqlite(None, REGISTRY_MIGRATIONS, false)?;

        Ok(RegistryStoreClient::new(Self {
            conn: Arc::new(Mutex::new(conn)),
        }))
    }
}

#[portable_async_trait]
impl RegistryOpTransport for SqliteRegistryTransport {
    async fn exec_registry<O: RegistryOp>(&self, op: O) -> Result<O::Response, PortError> {
        let now = UnixSeconds::new(SystemClock.now_unix_seconds());
        let now_micros = SystemClock.now_unix_micros();
        spawn_db(Arc::clone(&self.conn), move |s| {
            op.execute(s, RegistryExecCtx { now, now_micros })
        })
        .await
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
