//! Backend-agnostic SQLite session trait, parameter/value types, row decoding,
//! multi-row batching, schema migrations, and shared SQL helpers.

use bytes::Bytes;
pub use prusik_ports::PortError;
use prusik_ports::{HostedRepo, PullMirrorSyncStatus, ReflogSource, RemoteSyncAuth};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RepoDid,
    RepoName, RepoRkey, ServiceDid, Sha256Digest, Tid, UnixSeconds, Visibility,
};
use serde::Serialize;

/// Maximum bound parameters per SQL statement (enforced by Cloudflare DO
/// SQLite).
pub const MAX_SQL_BIND_PARAMS: usize = 100;

/// Maximum signed integer representable losslessly in JS (`2^53 - 1`).
pub const MAX_PORTABLE_SQL_INT: i64 = (1i64 << 53) - 1;

/// Minimum signed integer representable losslessly in JS (`-(2^53 - 1)`).
pub const MIN_PORTABLE_SQL_INT: i64 = -MAX_PORTABLE_SQL_INT;

/// Enforces portable bound-parameter and safe-integer limits shared by native
/// `rusqlite` and Cloudflare Durable Object SQLite.
pub fn validate_sql_params(params: &[SqlParam<'_>]) -> Result<(), PortError> {
    if params.len() > MAX_SQL_BIND_PARAMS {
        return Err(PortError::InvalidInput(format!(
            "SQL statement exceeded {MAX_SQL_BIND_PARAMS} bound parameters (got {})",
            params.len()
        )));
    }

    for &param in params {
        if let SqlParam::Int(v) = param
            && !(MIN_PORTABLE_SQL_INT..=MAX_PORTABLE_SQL_INT).contains(&v)
        {
            return Err(PortError::InvalidInput(format!(
                "SQL integer parameter {v} outside portable safe integer range [{MIN_PORTABLE_SQL_INT}, {MAX_PORTABLE_SQL_INT}]"
            )));
        }
    }

    Ok(())
}

/// Single bound SQL parameter passed into [`SqlSession::exec`] or
/// [`SqlSession::query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlParam<'a> {
    Null,
    Int(i64),
    Text(&'a str),
    Blob(&'a [u8]),
}

macro_rules! impl_sql_param {
    ($($ty:ty => |$v:ident| $expr:expr),+ $(,)?) => {
        $(
            impl<'a> From<$ty> for SqlParam<'a> {
                fn from($v: $ty) -> Self {
                    $expr
                }
            }

            impl<'a> From<Option<$ty>> for SqlParam<'a> {
                fn from(value: Option<$ty>) -> Self {
                    match value {
                        Some($v) => $expr,
                        None => Self::Null,
                    }
                }
            }
        )+
    };
}

impl_sql_param!(
    i64 => |v| Self::Int(v),
    UnixSeconds => |v| Self::Int(v.get()),
    bool => |v| Self::Int(i64::from(v)),
    &'a str => |v| Self::Text(v),
    &'a [u8] => |v| Self::Blob(v),
);

/// Owned SQLite cell value returned by [`SqlSession::query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlValue {
    Null,
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlValue {
    const fn type_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Int(_) => "integer",
            Self::Text(_) => "text",
            Self::Blob(_) => "blob",
        }
    }
}

/// Positional SQLite result row returned by [`SqlSession::query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlRow(pub Vec<SqlValue>);

impl SqlRow {
    pub const fn new(values: Vec<SqlValue>) -> Self {
        Self(values)
    }

    pub const fn len(&self) -> usize {
        self.0.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn values(&self) -> &[SqlValue] {
        &self.0
    }

    pub fn get<T: FromSqlValue>(&self, idx: usize) -> Result<T, PortError> {
        let value = self.0.get(idx).ok_or_else(|| {
            PortError::Corrupt(format!(
                "sql column index {idx} out of bounds (row len {})",
                self.0.len()
            ))
        })?;

        T::from_sql_value(value)
    }
}

/// Sequential column cursor over a [`SqlRow`].
pub struct RowCursor<'a> {
    row: &'a SqlRow,
    idx: usize,
}

impl<'a> RowCursor<'a> {
    pub const fn new(row: &'a SqlRow) -> Self {
        Self { row, idx: 0 }
    }

    pub fn col<T: FromSqlValue>(&mut self) -> Result<T, PortError> {
        let val = self.row.get(self.idx)?;
        self.idx += 1;

        Ok(val)
    }

    pub fn next_row<T: FromRow>(&mut self) -> Result<T, PortError> {
        T::from_cursor(self)
    }
}

/// Typed decoder for a single [`SqlValue`] cell.
pub trait FromSqlValue: Sized {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError>;
}

impl FromSqlValue for i64 {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Int(v) => Ok(*v),
            other => Err(PortError::Corrupt(format!(
                "expected integer column, got {}",
                other.type_name()
            ))),
        }
    }
}

macro_rules! impl_int_from_sql {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromSqlValue for $ty {
                fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
                    let raw = i64::from_sql_value(value)?;

                    Self::try_from(raw).map_err(|_| {
                        PortError::Corrupt(format!(
                            "out-of-range {} column value: {raw}",
                            stringify!($ty)
                        ))
                    })
                }
            }
        )+
    };
}

impl_int_from_sql!(u64, u32, u8);

impl FromSqlValue for bool {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        Ok(i64::from_sql_value(value)? != 0)
    }
}

impl FromSqlValue for UnixSeconds {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        i64::from_sql_value(value).map(Self::new)
    }
}

impl FromSqlValue for String {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Text(s) => Ok(s.clone()),
            other => Err(PortError::Corrupt(format!(
                "expected text column, got {}",
                other.type_name()
            ))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Blob(b) => Ok(b.clone()),
            other => Err(PortError::Corrupt(format!(
                "expected blob column, got {}",
                other.type_name()
            ))),
        }
    }
}

impl FromSqlValue for Bytes {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Blob(b) => Ok(Self::copy_from_slice(b)),
            other => Err(PortError::Corrupt(format!(
                "expected blob column, got {}",
                other.type_name()
            ))),
        }
    }
}

impl FromSqlValue for Oid {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Blob(b) => {
                Self::from_bytes(b).map_err(|err| PortError::Corrupt(err.to_string()))
            }
            other => Err(PortError::Corrupt(format!(
                "expected blob column for Oid, got {}",
                other.type_name()
            ))),
        }
    }
}

impl FromSqlValue for ObjectKind {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = u8::from_sql_value(value)?;
        Self::from_u8(raw).ok_or_else(|| PortError::Corrupt(format!("bad object kind {raw}")))
    }
}

impl FromSqlValue for RemoteSyncAuth {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = String::from_sql_value(value)?;

        serde_json::from_str(&raw).map_err(|err| {
            PortError::Corrupt(format!("malformed repo_pull_mirror.auth_json: {err}"))
        })
    }
}

macro_rules! impl_text_from_sql {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromSqlValue for $ty {
                fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
                    match value {
                        SqlValue::Text(s) => s.parse::<Self>().map_err(|err| {
                            PortError::Corrupt(format!(
                                "invalid {} column {s:?}: {err}",
                                stringify!($ty)
                            ))
                        }),
                        other => Err(PortError::Corrupt(format!(
                            "expected text column for {}, got {}",
                            stringify!($ty),
                            other.type_name()
                        ))),
                    }
                }
            }
        )+
    };
}

impl_text_from_sql!(
    AccountDid,
    BlobCid,
    BranchName,
    ContributionPolicy,
    HandoverPhase,
    ImportStatusKind,
    KnotId,
    ObjectFormat,
    PullMirrorSyncStatus,
    RecordCid,
    RecordCollection,
    RecordRkey,
    RefName,
    ReflogSource,
    RepoDid,
    RepoName,
    RepoRkey,
    ServiceDid,
    Sha256Digest,
    Tid,
    Visibility,
);

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        match value {
            SqlValue::Null => Ok(None),
            other => T::from_sql_value(other).map(Some),
        }
    }
}

/// Typed decoder for a complete or sequential [`SqlRow`].
pub trait FromRow: Sized {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError>;

    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        Self::from_cursor(&mut RowCursor::new(row))
    }
}

macro_rules! impl_scalar_from_row {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromRow for $ty {
                fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
                    cur.col()
                }
            }
        )+
    };
}

impl_scalar_from_row!(
    bool,
    i64,
    u64,
    u32,
    UnixSeconds,
    String,
    Vec<u8>,
    Bytes,
    Oid,
    Option<i64>,
    Option<Tid>,
    BlobCid,
    RecordCid,
    RecordCollection,
    RecordRkey,
    RefName,
    Sha256Digest,
    Tid,
);

macro_rules! impl_tuple_from_row {
    ($(($($T:ident),+)),+ $(,)?) => {
        $(
            impl<$($T: FromRow),+> FromRow for ($($T,)+) {
                fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
                    Ok(($($T::from_cursor(cur)?,)+))
                }
            }
        )+
    };
}

impl_tuple_from_row!((T0, T1), (T0, T1, T2), (T0, T1, T2, T3));

/// Implements [`FromRow`] directly on a struct whose fields decode
/// positionally via [`FromSqlValue`].
macro_rules! impl_from_row {
    ($target:path { $($field:ident),+ $(,)? }) => {
        impl $crate::session::FromRow for $target {
            fn from_cursor(
                cur: &mut $crate::session::RowCursor<'_>,
            ) -> Result<Self, $crate::session::PortError> {
                Ok(Self {
                    $($field: cur.col()?,)+
                })
            }
        }
    };
}

pub(crate) use impl_from_row;

impl_from_row!(HostedRepo {
    did,
    owner,
    rkey,
    name,
    object_format,
    visibility,
    contribution_policy,
    default_branch,
    description,
    created_at_secs,
});

/// Synchronous SQLite execution backend implemented by both native `rusqlite`
/// connections and Cloudflare Durable Object `SqlStorage` bridges.
pub trait SqlSession {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), PortError>;

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError>;

    fn exec_batch(&self, sql: &str) -> Result<(), PortError>;

    fn transaction<T>(&self, f: impl FnOnce(&Self) -> Result<T, PortError>)
    -> Result<T, PortError>;
}

/// Typed query convenience helpers automatically available on any
/// [`SqlSession`].
pub trait SqlExt {
    fn fetch_one<T: FromRow>(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<T, PortError>;

    fn fetch_opt<T: FromRow>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Option<T>, PortError>;

    fn fetch_all<T: FromRow>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<T>, PortError>;
}

impl<S: SqlSession + ?Sized> SqlExt for S {
    fn fetch_one<T: FromRow>(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<T, PortError> {
        let rows = self.query(sql, params)?;
        let Some(first) = rows.first() else {
            return Err(PortError::Internal(
                "expected one SQL row, got none".to_owned(),
            ));
        };

        T::from_row(first)
    }

    fn fetch_opt<T: FromRow>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Option<T>, PortError> {
        let rows = self.query(sql, params)?;
        rows.first().map(T::from_row).transpose()
    }

    fn fetch_all<T: FromRow>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<T>, PortError> {
        self.query(sql, params)?.iter().map(T::from_row).collect()
    }
}

pub fn clamping_u64(v: i64) -> u64 {
    v.max(0) as u64
}

pub(crate) fn sat_i64(v: u64) -> i64 {
    v.min(MAX_PORTABLE_SQL_INT as u64) as i64
}

pub(crate) fn add_secs_clamped(base: UnixSeconds, delta_secs: u64) -> UnixSeconds {
    UnixSeconds::new(
        base.get()
            .saturating_add(sat_i64(delta_secs))
            .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT),
    )
}

pub(crate) fn encode_json_array<T: Serialize>(
    items: &[T],
    label: &str,
) -> Result<String, PortError> {
    serde_json::to_string(items)
        .map_err(|err| PortError::Internal(format!("serialize {label}: {err}")))
}

pub(crate) fn paginate_page<T, C>(
    mut items: Vec<T>,
    limit: usize,
    cursor_of: impl FnOnce(&T) -> C,
) -> (Vec<T>, Option<C>) {
    let has_more = items.len() > limit;
    if has_more {
        items.truncate(limit);
    }

    let next_cursor = has_more.then(|| items.last().map(cursor_of)).flatten();

    (items, next_cursor)
}

fn batch_sql(prefix: &str, suffix: &str, cols: usize, rows: usize) -> String {
    let row = format!("({})", vec!["?"; cols].join(", "));
    let values = vec![row; rows].join(", ");

    format!("{prefix}{values}{suffix}")
}

/// Executes a chunked multi-row `INSERT` respecting [`MAX_SQL_BIND_PARAMS`].
pub fn insert_batch<'a, S, T, F>(
    session: &S,
    prefix: &str,
    suffix: &str,
    cols_per_row: usize,
    items: &'a [T],
    mut append_params: F,
) -> Result<(), PortError>
where
    S: SqlSession + ?Sized,
    F: FnMut(&'a T, &mut Vec<SqlParam<'a>>),
{
    if items.is_empty() {
        return Ok(());
    }

    if cols_per_row == 0 || cols_per_row > MAX_SQL_BIND_PARAMS {
        return Err(PortError::Internal(format!(
            "invalid cols_per_row {cols_per_row} for insert_batch"
        )));
    }

    let max_rows = MAX_SQL_BIND_PARAMS / cols_per_row;
    let full_sql =
        (items.len() >= max_rows).then(|| batch_sql(prefix, suffix, cols_per_row, max_rows));
    let mut params = Vec::with_capacity(max_rows * cols_per_row);

    for chunk in items.chunks(max_rows) {
        params.clear();
        for item in chunk {
            append_params(item, &mut params);
        }
        debug_assert_eq!(params.len(), chunk.len() * cols_per_row);

        let tail_sql;
        let sql = match (&full_sql, chunk.len() == max_rows) {
            (Some(cached), true) => cached.as_str(),
            _ => {
                tail_sql = batch_sql(prefix, suffix, cols_per_row, chunk.len());
                tail_sql.as_str()
            }
        };

        session.exec(sql, &params)?;
    }

    Ok(())
}

/// Applies versioned SQL migrations transactionally, tracking applied versions
/// in `_schema_migrations`.
pub fn apply_migrations<S: SqlSession + ?Sized>(
    session: &S,
    migrations: &[(i64, &str)],
    now: UnixSeconds,
) -> Result<(), PortError> {
    let mut ordered = migrations.to_vec();
    ordered.sort_by_key(|(version, _)| *version);

    session.transaction(|tx| {
        tx.exec_batch(
            "CREATE TABLE IF NOT EXISTS _schema_migrations (\
                 version INTEGER PRIMARY KEY,\
                 applied_at INTEGER NOT NULL\
             );",
        )?;

        for &(version, sql) in &ordered {
            if tx.fetch_one::<bool>(
                "SELECT EXISTS(SELECT 1 FROM _schema_migrations WHERE version = ?)",
                &[SqlParam::Int(version)],
            )? {
                continue;
            }

            tx.exec_batch(sql)?;
            tx.exec(
                "INSERT INTO _schema_migrations (version, applied_at) VALUES (?, ?)",
                &[SqlParam::Int(version), SqlParam::from(now)],
            )?;
        }

        Ok(())
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JtiTable {
    Repo,
    Knot,
}

pub(crate) fn admit_jti_in_table<S: SqlSession + ?Sized>(
    session: &S,
    table: JtiTable,
    issuer: &AccountDid,
    jti: &str,
    expires_micros: u64,
    now_micros: u64,
) -> Result<bool, PortError> {
    let (delete_sql, insert_sql) = match table {
        JtiTable::Repo => (
            "DELETE FROM jti_seen WHERE expires_micros <= ?",
            "INSERT OR IGNORE INTO jti_seen (issuer, jti, expires_micros) VALUES (?, ?, ?) RETURNING 1",
        ),
        JtiTable::Knot => (
            "DELETE FROM knot_jti WHERE expires_micros <= ?",
            "INSERT OR IGNORE INTO knot_jti (issuer, jti, expires_micros) VALUES (?, ?, ?) RETURNING 1",
        ),
    };

    session.exec(delete_sql, &[SqlParam::Int(sat_i64(now_micros))])?;
    let admitted = session.fetch_opt::<i64>(
        insert_sql,
        &[
            SqlParam::Text(issuer.as_str()),
            SqlParam::Text(jti),
            SqlParam::Int(sat_i64(expires_micros)),
        ],
    )?;

    Ok(admitted.is_some())
}
