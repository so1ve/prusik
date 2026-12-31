//! In-memory `rusqlite` implementation of [`SqlSession`] for `prusik-sqlite`
//! unit tests.
//!
//! Enforces the 100 bound-parameter limit ([`MAX_SQL_BIND_PARAMS`]) and
//! round-trips every query result through [`crate::codec::encode_rows`] /
//! [`crate::codec::decode_rows`] so every test simultaneously validates the
//! binary wire codec.

use std::cell::{Cell, RefCell};

use prusik_ports::{HostedRepo, PortError};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RepoDid, RepoName, RepoRkey,
    Visibility,
};
use rusqlite::Connection;
use rusqlite::types::ValueRef;
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::codec::{decode_rows, encode_rows};
use crate::session::{MAX_SQL_BIND_PARAMS, SqlParam, SqlRow, SqlSession, SqlValue};

fn to_value_ref(param: SqlParam<'_>) -> ValueRef<'_> {
    match param {
        SqlParam::Null => ValueRef::Null,
        SqlParam::Int(v) => ValueRef::Integer(v),
        SqlParam::Text(s) => ValueRef::Text(s.as_bytes()),
        SqlParam::Blob(b) => ValueRef::Blob(b),
    }
}

pub fn map_rusqlite_err(err: rusqlite::Error) -> PortError {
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

pub struct RusqliteSession {
    conn: RefCell<Connection>,
    tx_depth: Cell<usize>,
}

impl RusqliteSession {
    pub fn in_memory(foreign_keys: bool) -> Self {
        let conn = Connection::open_in_memory().expect("open in-memory sqlite");
        if foreign_keys {
            conn.pragma_update(None, "foreign_keys", "ON")
                .expect("enable foreign_keys");
        }
        Self {
            conn: RefCell::new(conn),
            tx_depth: Cell::new(0),
        }
    }

    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        f(&self.conn.borrow())
    }
}

impl SqlSession for RusqliteSession {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<usize, PortError> {
        assert!(
            params.len() <= MAX_SQL_BIND_PARAMS,
            "SQL statement exceeded {MAX_SQL_BIND_PARAMS} bound parameters (got {}): {sql}",
            params.len()
        );
        let conn = self.conn.borrow();
        let mut stmt = conn.prepare(sql).map_err(map_rusqlite_err)?;
        let bound = params.iter().copied().map(to_value_ref);
        stmt.execute(rusqlite::params_from_iter(bound))
            .map_err(map_rusqlite_err)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        assert!(
            params.len() <= MAX_SQL_BIND_PARAMS,
            "SQL query exceeded {MAX_SQL_BIND_PARAMS} bound parameters (got {}): {sql}",
            params.len()
        );
        let conn = self.conn.borrow();
        let mut stmt = conn.prepare(sql).map_err(map_rusqlite_err)?;
        let col_count = stmt.column_count();
        let bound = params.iter().copied().map(to_value_ref);
        let mut rows = stmt
            .query(rusqlite::params_from_iter(bound))
            .map_err(map_rusqlite_err)?;

        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(map_rusqlite_err)? {
            let mut cells = Vec::with_capacity(col_count);
            for idx in 0..col_count {
                let value = match row.get_ref(idx).map_err(map_rusqlite_err)? {
                    ValueRef::Null => SqlValue::Null,
                    ValueRef::Integer(v) => SqlValue::Int(v),
                    ValueRef::Real(v) => SqlValue::Int(v as i64),
                    ValueRef::Text(bytes) => {
                        let text = std::str::from_utf8(bytes)
                            .map_err(|e| PortError::Corrupt(format!("invalid utf-8: {e}")))?;
                        SqlValue::Text(text.to_owned())
                    }
                    ValueRef::Blob(bytes) => SqlValue::Blob(bytes.to_vec()),
                };
                cells.push(value);
            }
            out.push(SqlRow(cells));
        }

        // Exercise binary wire codec on every query result in tests.
        let wire = encode_rows(&out);
        decode_rows(&wire)
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        let conn = self.conn.borrow();
        conn.execute_batch(sql).map_err(map_rusqlite_err)
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        let depth = self.tx_depth.get();
        let savepoint = format!("sp_{depth}");
        if depth == 0 {
            self.conn
                .borrow()
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(map_rusqlite_err)?;
        } else {
            self.conn
                .borrow()
                .execute_batch(&format!("SAVEPOINT {savepoint}"))
                .map_err(map_rusqlite_err)?;
        }
        self.tx_depth.set(depth + 1);

        let result = f(self);
        self.tx_depth.set(depth);

        match result {
            Ok(val) => {
                if depth == 0 {
                    self.conn
                        .borrow()
                        .execute_batch("COMMIT")
                        .map_err(map_rusqlite_err)?;
                } else {
                    self.conn
                        .borrow()
                        .execute_batch(&format!("RELEASE SAVEPOINT {savepoint}"))
                        .map_err(map_rusqlite_err)?;
                }
                Ok(val)
            }
            Err(err) => {
                let rollback = if depth == 0 {
                    "ROLLBACK".to_owned()
                } else {
                    format!("ROLLBACK TO SAVEPOINT {savepoint}; RELEASE SAVEPOINT {savepoint}")
                };
                let _ = self.conn.borrow().execute_batch(&rollback);
                Err(err)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum TestRpcEnvelope<T> {
    Ok(T),
    Err(PortError),
}

pub fn decode_ok<T: DeserializeOwned>(envelope_json: &str) -> T {
    match serde_json::from_str::<TestRpcEnvelope<T>>(envelope_json) {
        Ok(TestRpcEnvelope::Ok(val)) => val,
        Ok(TestRpcEnvelope::Err(err)) => panic!("expected Ok envelope, got Err({err:?})"),
        Err(err) => panic!("failed to parse envelope {envelope_json}: {err}"),
    }
}

pub fn decode_err(envelope_json: &str) -> PortError {
    match serde_json::from_str::<TestRpcEnvelope<serde_json::Value>>(envelope_json) {
        Ok(TestRpcEnvelope::Err(err)) => err,
        Ok(TestRpcEnvelope::Ok(val)) => panic!("expected Err envelope, got Ok({val})"),
        Err(err) => panic!("failed to parse envelope {envelope_json}: {err}"),
    }
}

pub fn sample_repo(did: &str, owner: &str, rkey: &str, name: &str) -> HostedRepo {
    HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new(owner).unwrap(),
        rkey: RepoRkey::new(rkey).unwrap(),
        name: RepoName::new(name).unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: Some("portable sqlite repo".to_owned()),
        created_at_secs: 1_700_000_000,
    }
}

pub fn sha1_oid(prefix: u8, n: u32) -> Oid {
    let hex = format!("{prefix:02x}{n:038x}");
    Oid::from_hex(&hex).unwrap()
}
