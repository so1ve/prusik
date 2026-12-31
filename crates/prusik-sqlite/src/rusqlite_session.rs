//! Canonical native `rusqlite` implementation of [`SqlSession`] and SQLite
//! connection bootstrapper shared by native storage backends and unit tests.

use std::cell::Cell;
use std::path::Path;

use prusik_ports::PortError;
use prusik_types::UnixSeconds;
use rusqlite::Connection;
use rusqlite::types::ValueRef;

use crate::session::{
    SqlParam, SqlRow, SqlSession, SqlValue, apply_migrations, validate_sql_params,
};

/// Maps a [`rusqlite::Error`] into the corresponding [`PortError`].
///
/// `SQLITE_CONSTRAINT_UNIQUE` and `SQLITE_CONSTRAINT_PRIMARYKEY` map to
/// [`PortError::AlreadyExists`]; all other errors map to
/// [`PortError::Internal`].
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

struct TxGuard<'c, 'd> {
    conn: &'c Connection,
    tx_depth: &'d Cell<u32>,
    depth: u32,
    committed: bool,
}

impl Drop for TxGuard<'_, '_> {
    fn drop(&mut self) {
        if !self.committed {
            if self.depth == 0 {
                let _ = self.conn.execute_batch("ROLLBACK");
            } else {
                let depth = self.depth;
                let _ = self.conn.execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT prusik_sp_{depth}; RELEASE SAVEPOINT prusik_sp_{depth}"
                ));
            }
            self.tx_depth.set(self.depth);
        }
    }
}

pub(crate) fn exec_conn(
    conn: &Connection,
    sql: &str,
    params: &[SqlParam<'_>],
) -> Result<(), PortError> {
    validate_sql_params(params)?;
    let mut stmt = conn.prepare_cached(sql).map_err(map_sql)?;
    let bound = params.iter().copied().map(to_value_ref);
    stmt.execute(rusqlite::params_from_iter(bound))
        .map_err(map_sql)?;
    Ok(())
}

pub(crate) fn query_conn(
    conn: &Connection,
    sql: &str,
    params: &[SqlParam<'_>],
) -> Result<Vec<SqlRow>, PortError> {
    validate_sql_params(params)?;
    let mut stmt = conn.prepare_cached(sql).map_err(map_sql)?;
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

pub(crate) fn exec_batch_conn(conn: &Connection, sql: &str) -> Result<(), PortError> {
    conn.execute_batch(sql).map_err(map_sql)
}

pub(crate) fn transaction_conn<T>(
    conn: &Connection,
    tx_depth: &Cell<u32>,
    f: impl FnOnce() -> Result<T, PortError>,
) -> Result<T, PortError> {
    let depth = tx_depth.get();
    if depth == 0 {
        conn.execute_batch("BEGIN IMMEDIATE").map_err(map_sql)?;
    } else {
        conn.execute_batch(&format!("SAVEPOINT prusik_sp_{depth}"))
            .map_err(map_sql)?;
    }
    tx_depth.set(depth + 1);

    let mut guard = TxGuard {
        conn,
        tx_depth,
        depth,
        committed: false,
    };

    let result = f()?;
    if depth == 0 {
        conn.execute_batch("COMMIT").map_err(map_sql)?;
    } else {
        conn.execute_batch(&format!("RELEASE SAVEPOINT prusik_sp_{depth}"))
            .map_err(map_sql)?;
    }
    guard.committed = true;
    tx_depth.set(depth);

    Ok(result)
}

/// Safe native `rusqlite` implementation of [`SqlSession`] enforcing the same
/// bound-parameter and safe-integer limits as Cloudflare Durable Object SQLite.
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
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), PortError> {
        exec_conn(self.conn, sql, params)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        query_conn(self.conn, sql, params)
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        exec_batch_conn(self.conn, sql)
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        transaction_conn(self.conn, &self.tx_depth, || f(self))
    }
}

/// Opens a SQLite database (file-backed or in-memory), configures
/// `busy_timeout = 5000` before enabling WAL mode so concurrent cold opens do
/// not fail with `SQLITE_BUSY`, optionally enables `foreign_keys`, and applies
/// `migrations`.
pub fn open_sqlite(
    path: Option<&Path>,
    migrations: &[(i64, &str)],
    foreign_keys: bool,
    now: UnixSeconds,
) -> Result<Connection, PortError> {
    let conn = match path {
        Some(p) => Connection::open(p).map_err(map_sql)?,
        None => Connection::open_in_memory().map_err(map_sql)?,
    };
    conn.pragma_update(None, "busy_timeout", 5000i64)
        .map_err(map_sql)?;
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
    apply_migrations(&RusqliteSession::new(&conn), migrations, now)?;

    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::FIREHOSE_MIGRATIONS;
    use crate::session::{MAX_PORTABLE_SQL_INT, MAX_SQL_BIND_PARAMS, MIN_PORTABLE_SQL_INT, SqlExt};

    #[test]
    fn rusqlite_session_transactions_savepoints_rollbacks_real_and_param_limits() {
        let conn = Connection::open_in_memory().unwrap();
        let session = RusqliteSession::new(&conn);
        session
            .exec_batch(
                "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL CHECK (v != 999));",
            )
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

        assert_eq!(
            session
                .fetch_one::<i64>("SELECT COUNT(*) FROM kv", &[])
                .unwrap(),
            1
        );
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
        assert_eq!(
            session
                .fetch_one::<i64>("SELECT COUNT(*) FROM kv", &[])
                .unwrap(),
            1
        );

        // Duplicate PK maps to AlreadyExists; NOT NULL & CHECK map to Internal.
        assert!(matches!(
            session.exec(
                "INSERT INTO kv (k, v) VALUES (?, ?)",
                &[SqlParam::Text("outer"), SqlParam::Int(9)],
            ),
            Err(PortError::AlreadyExists(_))
        ));
        assert!(matches!(
            session.exec(
                "INSERT INTO kv (k, v) VALUES (?, ?)",
                &[SqlParam::Text("null_v"), SqlParam::Null],
            ),
            Err(PortError::Internal(_))
        ));
        assert!(matches!(
            session.exec(
                "INSERT INTO kv (k, v) VALUES (?, ?)",
                &[SqlParam::Text("bad_v"), SqlParam::Int(999)],
            ),
            Err(PortError::Internal(_))
        ));

        // Floating-point SQLite Real column maps to Corrupt.
        assert!(matches!(
            session.query("SELECT 1.5", &[]),
            Err(PortError::Corrupt(_))
        ));

        // Portable integer bounds enforced identically to Cloudflare DO SQLite.
        assert!(matches!(
            session.exec(
                "INSERT INTO kv (k, v) VALUES (?, ?)",
                &[
                    SqlParam::Text("hi"),
                    SqlParam::Int(MAX_PORTABLE_SQL_INT + 1)
                ],
            ),
            Err(PortError::InvalidInput(_))
        ));
        assert!(matches!(
            session.query("SELECT ?", &[SqlParam::Int(MIN_PORTABLE_SQL_INT - 1)]),
            Err(PortError::InvalidInput(_))
        ));
        assert_eq!(
            session
                .fetch_one::<i64>("SELECT ?", &[SqlParam::Int(MAX_PORTABLE_SQL_INT)])
                .unwrap(),
            MAX_PORTABLE_SQL_INT
        );
        assert_eq!(
            session
                .fetch_one::<i64>("SELECT ?", &[SqlParam::Int(MIN_PORTABLE_SQL_INT)])
                .unwrap(),
            MIN_PORTABLE_SQL_INT
        );

        // Bound-parameter count cap enforced.
        let too_many = vec![SqlParam::Int(1); MAX_SQL_BIND_PARAMS + 1];
        assert!(matches!(
            session.query("SELECT 1", &too_many),
            Err(PortError::InvalidInput(_))
        ));
    }

    #[test]
    fn open_sqlite_sets_pragmas_and_applies_migrations() {
        let conn = open_sqlite(
            None,
            FIREHOSE_MIGRATIONS,
            true,
            UnixSeconds::new(1_700_000_000),
        )
        .unwrap();
        let busy_timeout: i64 = conn
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        let fk: i64 = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000);
        assert_eq!(fk, 1);

        let applied = RusqliteSession::new(&conn)
            .fetch_one::<i64>("SELECT COUNT(*) FROM _schema_migrations", &[])
            .unwrap();
        assert_eq!(applied as usize, FIREHOSE_MIGRATIONS.len());
    }
}
