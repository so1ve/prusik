use std::cell::Cell;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use prusik_ports::{Clock, PortError};
use prusik_sqlite::session::{SqlParam, SqlRow, SqlSession, SqlValue, apply_migrations};
use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::SystemClock;

pub fn map_sql(err: rusqlite::Error) -> PortError {
    match err {
        rusqlite::Error::SqliteFailure(e, msg)
            if e.code == rusqlite::ErrorCode::ConstraintViolation
                && matches!(
                    e.extended_code.get(),
                    rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                        | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
                ) =>
        {
            PortError::AlreadyExists(msg.unwrap_or_else(|| e.to_string()))
        }
        other => PortError::Internal(format!("sqlite error: {other}")),
    }
}

fn to_value_ref(param: SqlParam<'_>) -> ValueRef<'_> {
    match param {
        SqlParam::Null => ValueRef::Null,
        SqlParam::Int(v) => ValueRef::Integer(v),
        SqlParam::Text(s) => ValueRef::Text(s.as_bytes()),
        SqlParam::Blob(b) => ValueRef::Blob(b),
    }
}

struct TxGuard<'s, 'c> {
    session: &'s RusqliteSession<'c>,
    depth: u32,
    committed: bool,
}

impl Drop for TxGuard<'_, '_> {
    fn drop(&mut self) {
        if !self.committed {
            if self.depth == 0 {
                let _ = self.session.conn.execute_batch("ROLLBACK");
            } else {
                let depth = self.depth;
                let _ = self.session.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT prusik_sp_{depth}; RELEASE SAVEPOINT prusik_sp_{depth}"
                ));
            }
            self.session.tx_depth.set(self.depth);
        }
    }
}

/// Safe native `rusqlite` implementation of [`SqlSession`].
pub struct RusqliteSession<'a> {
    conn: &'a Connection,
    tx_depth: Cell<u32>,
}

impl<'a> RusqliteSession<'a> {
    pub const fn new(conn: &'a Connection) -> Self {
        Self {
            conn,
            tx_depth: Cell::new(0),
        }
    }
}

impl SqlSession for RusqliteSession<'_> {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, PortError> {
        let mut stmt = self.conn.prepare_cached(sql).map_err(map_sql)?;
        let bound = params.iter().copied().map(to_value_ref);
        stmt.execute(rusqlite::params_from_iter(bound))
            .map_err(map_sql)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        let mut stmt = self.conn.prepare_cached(sql).map_err(map_sql)?;
        let col_count = stmt.column_count();
        let bound = params.iter().copied().map(to_value_ref);
        let mut rows = stmt
            .query(rusqlite::params_from_iter(bound))
            .map_err(map_sql)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_sql)? {
            let mut cells = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let value = match row.get_ref(idx).map_err(map_sql)? {
                    ValueRef::Null => SqlValue::Null,
                    ValueRef::Integer(v) => SqlValue::Int(v),
                    ValueRef::Real(v) => {
                        return Err(PortError::Corrupt(format!(
                            "unexpected floating-point SQLite column value: {v}"
                        )));
                    }
                    ValueRef::Text(bytes) => {
                        let text = std::str::from_utf8(bytes).map_err(|e| {
                            PortError::Corrupt(format!("invalid utf-8 in SQLite text column: {e}"))
                        })?;
                        SqlValue::Text(text.to_owned())
                    }
                    ValueRef::Blob(bytes) => SqlValue::Blob(bytes.to_vec()),
                };
                cells.push(value);
            }
            out.push(SqlRow::new(cells));
        }

        Ok(out)
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        self.conn.execute_batch(sql).map_err(map_sql)
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let depth = self.tx_depth.get();
        if depth == 0 {
            self.conn
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(map_sql)?;
        } else {
            self.conn
                .execute_batch(&format!("SAVEPOINT prusik_sp_{depth}"))
                .map_err(map_sql)?;
        }
        self.tx_depth.set(depth + 1);

        let mut guard = TxGuard {
            session: self,
            depth,
            committed: false,
        };

        let result = f(self)?;
        if depth == 0 {
            self.conn.execute_batch("COMMIT").map_err(map_sql)?;
        } else {
            self.conn
                .execute_batch(&format!("RELEASE SAVEPOINT prusik_sp_{depth}"))
                .map_err(map_sql)?;
        }
        guard.committed = true;
        self.tx_depth.set(depth);

        Ok(result)
    }
}

pub fn open_sqlite(
    path: Option<&Path>,
    migrations: &[(i64, &str)],
    foreign_keys: bool,
) -> Result<Connection, PortError> {
    let conn = match path {
        Some(p) => Connection::open(p).map_err(map_sql)?,
        None => Connection::open_in_memory().map_err(map_sql)?,
    };
    if path.is_some() {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(map_sql)?;
    }
    if foreign_keys {
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(map_sql)?;
    }
    conn.pragma_update(None, "busy_timeout", 5000i64)
        .map_err(map_sql)?;
    apply_migrations(
        &RusqliteSession::new(&conn),
        migrations,
        SystemClock.now_unix_seconds(),
    )?;

    Ok(conn)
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
    use prusik_sqlite::SqlExt;

    use super::*;

    #[test]
    fn rusqlite_session_transactions_savepoints_rollbacks_and_real_error() {
        let conn = Connection::open_in_memory().unwrap();
        let session = RusqliteSession::new(&conn);
        session
            .exec_batch("CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER);")
            .unwrap();

        // Outer transaction with inner savepoint rollback keeps outer work.
        session
            .transaction(|tx| {
                tx.exec(
                    "INSERT INTO kv (k, v) VALUES (?, ?)",
                    &[SqlParam::Text("outer"), SqlParam::Int(1)],
                )?;
                let inner: Result<(), PortError> = tx.transaction(|sp| {
                    sp.exec(
                        "INSERT INTO kv (k, v) VALUES (?, ?)",
                        &[SqlParam::Text("inner"), SqlParam::Int(2)],
                    )?;
                    Err(PortError::InvalidInput("abort savepoint".to_owned()))
                });
                assert!(matches!(inner, Err(PortError::InvalidInput(_))));
                Ok(())
            })
            .unwrap();

        let count = session
            .fetch_one::<i64>("SELECT COUNT(*) FROM kv", &[])
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(session.tx_depth.get(), 0);

        // Panic inside transaction rolls back cleanly and resets tx_depth.
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = session.transaction(|tx| -> Result<(), PortError> {
                tx.exec(
                    "INSERT INTO kv (k, v) VALUES (?, ?)",
                    &[SqlParam::Text("panicked"), SqlParam::Int(3)],
                )?;
                panic!("boom");
            });
        }));
        assert!(panic_res.is_err());
        assert_eq!(session.tx_depth.get(), 0);
        let count_after_panic = session
            .fetch_one::<i64>("SELECT COUNT(*) FROM kv", &[])
            .unwrap();
        assert_eq!(count_after_panic, 1);

        // Duplicate PK maps to AlreadyExists.
        let dup = session.exec(
            "INSERT INTO kv (k, v) VALUES (?, ?)",
            &[SqlParam::Text("outer"), SqlParam::Int(9)],
        );
        assert!(matches!(dup, Err(PortError::AlreadyExists(_))));

        // Floating-point SQLite Real column maps to Corrupt.
        let real_err = session.query("SELECT 1.5", &[]);
        assert!(matches!(real_err, Err(PortError::Corrupt(_))));
    }
}
