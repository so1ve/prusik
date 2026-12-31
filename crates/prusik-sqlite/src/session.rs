//! Backend-agnostic SQLite session trait, parameter/value types, row decoding,
//! multi-row batching, schema migrations, and shared SQL helpers.

use bytes::Bytes;
pub use prusik_ports::PortError;
use prusik_ports::{HostedRepo, PullMirrorSyncStatus, ReflogSource};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RepoDid,
    RepoName, RepoRkey, ServiceDid, Sha256Digest, Tid, UnixSeconds, Visibility,
};
use serde::Serialize;

/// Maximum bound parameters per SQL statement (enforced by Cloudflare Durable
/// Object SQLite and respected uniformly on native SQLite).
pub const MAX_SQL_BIND_PARAMS: usize = 100;

/// Maximum signed integer representable losslessly across both native SQLite
/// and Cloudflare Durable Object SQLite (`2^53 - 1`, JavaScript
/// `Number.MAX_SAFE_INTEGER`).
pub const MAX_PORTABLE_SQL_INT: i64 = (1i64 << 53) - 1;

/// Minimum signed integer representable losslessly across both native SQLite
/// and Cloudflare Durable Object SQLite (`-(2^53 - 1)`, JavaScript
/// `Number.MIN_SAFE_INTEGER`).
pub const MIN_PORTABLE_SQL_INT: i64 = -MAX_PORTABLE_SQL_INT;

/// Validates that bound SQL parameters satisfy portable limits shared by native
/// `rusqlite` and Cloudflare Durable Object SQLite: at most
/// [`MAX_SQL_BIND_PARAMS`] parameters and all integers within
/// `[MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT]`.
pub fn validate_sql_params(params: &[SqlParam<'_>]) -> Result<(), PortError> {
    if params.len() > MAX_SQL_BIND_PARAMS {
        return Err(PortError::InvalidInput(format!(
            "SQL statement exceeded {MAX_SQL_BIND_PARAMS} bound parameters (got {})",
            params.len()
        )));
    }
    for param in params {
        if let SqlParam::Int(v) = *param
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

impl From<i64> for SqlParam<'_> {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<UnixSeconds> for SqlParam<'_> {
    fn from(value: UnixSeconds) -> Self {
        Self::Int(value.get())
    }
}

impl From<bool> for SqlParam<'_> {
    fn from(value: bool) -> Self {
        Self::Int(i64::from(value))
    }
}

impl<'a> From<&'a str> for SqlParam<'a> {
    fn from(value: &'a str) -> Self {
        Self::Text(value)
    }
}

impl<'a> From<&'a [u8]> for SqlParam<'a> {
    fn from(value: &'a [u8]) -> Self {
        Self::Blob(value)
    }
}

impl<'a> From<Option<&'a str>> for SqlParam<'a> {
    fn from(value: Option<&'a str>) -> Self {
        match value {
            Some(s) => Self::Text(s),
            None => Self::Null,
        }
    }
}

impl<'a> From<Option<&'a [u8]>> for SqlParam<'a> {
    fn from(value: Option<&'a [u8]>) -> Self {
        match value {
            Some(b) => Self::Blob(b),
            None => Self::Null,
        }
    }
}

impl From<Option<i64>> for SqlParam<'_> {
    fn from(value: Option<i64>) -> Self {
        match value {
            Some(v) => Self::Int(v),
            None => Self::Null,
        }
    }
}

impl From<Option<UnixSeconds>> for SqlParam<'_> {
    fn from(value: Option<UnixSeconds>) -> Self {
        match value {
            Some(v) => Self::Int(v.get()),
            None => Self::Null,
        }
    }
}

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

    /// Decodes the cell at positional index `idx` into `T`.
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

/// Sequential column cursor over a [`SqlRow`] used by [`impl_from_row!`] and
/// custom [`FromRow`] projections.
pub(crate) struct RowCursor<'a> {
    row: &'a SqlRow,
    idx: usize,
}

impl<'a> RowCursor<'a> {
    pub(crate) const fn new(row: &'a SqlRow) -> Self {
        Self { row, idx: 0 }
    }

    pub(crate) fn next<T: FromSqlValue>(&mut self) -> Result<T, PortError> {
        let val = self.row.get(self.idx)?;
        self.idx += 1;
        Ok(val)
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

impl FromSqlValue for u64 {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = i64::from_sql_value(value)?;
        Self::try_from(raw)
            .map_err(|_| PortError::Corrupt(format!("negative integer column value: {raw}")))
    }
}

impl FromSqlValue for u32 {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = i64::from_sql_value(value)?;
        Self::try_from(raw)
            .map_err(|_| PortError::Corrupt(format!("out-of-range u32 column value: {raw}")))
    }
}

impl FromSqlValue for u8 {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = i64::from_sql_value(value)?;
        Self::try_from(raw)
            .map_err(|_| PortError::Corrupt(format!("out-of-range u8 column value: {raw}")))
    }
}

impl FromSqlValue for bool {
    fn from_sql_value(value: &SqlValue) -> Result<Self, PortError> {
        let raw = i64::from_sql_value(value)?;
        Ok(raw != 0)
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

/// Typed decoder for a complete [`SqlRow`].
pub trait FromRow: Sized {
    fn from_row(row: &SqlRow) -> Result<Self, PortError>;
}

macro_rules! impl_scalar_from_row {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromRow for $ty {
                fn from_row(row: &SqlRow) -> Result<Self, PortError> {
                    row.get::<Self>(0)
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
    u8,
    UnixSeconds,
    String,
    Vec<u8>,
    Bytes,
    Oid,
    Option<String>,
    Option<i64>,
    Option<UnixSeconds>,
    AccountDid,
    BlobCid,
    RecordCid,
    RecordCollection,
    RefName,
    RepoDid,
    Sha256Digest,
    Tid,
);

macro_rules! impl_tuple_from_row {
    ($(($($idx:tt : $T:ident),+)),+ $(,)?) => {
        $(
            impl<$($T: FromSqlValue),+> FromRow for ($($T,)+) {
                fn from_row(row: &SqlRow) -> Result<Self, PortError> {
                    Ok(($(row.get::<$T>($idx)?,)+))
                }
            }
        )+
    };
}

impl_tuple_from_row!(
    (0: T0, 1: T1),
    (0: T0, 1: T1, 2: T2),
    (0: T0, 1: T1, 2: T2, 3: T3),
);

/// Implements [`FromRow`] directly on a struct whose fields decode
/// positionally via [`FromSqlValue`].
macro_rules! impl_from_row {
    ($target:path { $($field:ident),+ $(,)? }) => {
        impl $crate::session::FromRow for $target {
            fn from_row(
                row: &$crate::session::SqlRow,
            ) -> Result<Self, $crate::session::PortError> {
                let mut cur = $crate::session::RowCursor::new(row);
                Ok(Self {
                    $($field: cur.next()?,)+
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
        match rows.first() {
            Some(first) => T::from_row(first).map(Some),
            None => Ok(None),
        }
    }

    fn fetch_all<T: FromRow>(
        &self,
        sql: &str,
        params: &[SqlParam<'_>],
    ) -> Result<Vec<T>, PortError> {
        let rows = self.query(sql, params)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(T::from_row(row)?);
        }
        Ok(out)
    }
}

/// Clamps a signed SQLite integer aggregate to an unsigned byte count.
pub fn clamping_u64(v: i64) -> u64 {
    v.max(0) as u64
}

/// Saturating `u64 -> i64` conversion clamped to [`MAX_PORTABLE_SQL_INT`] so
/// SQLite integer bind parameters stay within JavaScript safe integer bounds on
/// Cloudflare Durable Object SQLite as well as native `rusqlite`.
pub(crate) fn sat_i64(v: u64) -> i64 {
    v.min(MAX_PORTABLE_SQL_INT as u64) as i64
}

/// Adds `delta_secs` to `base` and clamps the result to the portable SQLite
/// safe-integer range `[MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT]`.
pub(crate) fn add_secs_clamped(base: UnixSeconds, delta_secs: u64) -> UnixSeconds {
    UnixSeconds::new(
        base.get()
            .saturating_add(sat_i64(delta_secs))
            .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT),
    )
}

/// Serializes `items` as a JSON array string for SQLite `json_each(?)` batch
/// queries.
pub(crate) fn encode_json_array<T: Serialize>(
    items: &[T],
    label: &str,
) -> Result<String, PortError> {
    serde_json::to_string(items)
        .map_err(|err| PortError::Internal(format!("serialize {label}: {err}")))
}

/// Truncates an over-fetched (`limit + 1`) result page to `limit` items and
/// derives `next_cursor` from the last retained item when additional rows
/// remained.
pub(crate) fn paginate_page<T, C>(
    mut items: Vec<T>,
    limit: usize,
    cursor_of: impl FnOnce(&T) -> C,
) -> (Vec<T>, Option<C>) {
    let has_more = items.len() > limit;
    if has_more {
        items.truncate(limit);
    }
    let next_cursor = if has_more {
        items.last().map(cursor_of)
    } else {
        None
    };

    (items, next_cursor)
}

fn build_row_placeholder(cols_per_row: usize) -> String {
    let mut out = String::with_capacity(cols_per_row * 3 + 2);
    out.push('(');
    for col in 0..cols_per_row {
        if col > 0 {
            out.push_str(", ");
        }
        out.push('?');
    }
    out.push(')');
    out
}

fn build_batch_sql(prefix: &str, suffix: &str, row_placeholder: &str, row_count: usize) -> String {
    let mut sql = String::with_capacity(
        prefix.len() + suffix.len() + row_count * (row_placeholder.len() + 2),
    );
    sql.push_str(prefix);
    for i in 0..row_count {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push_str(row_placeholder);
    }
    sql.push_str(suffix);
    sql
}

/// Executes a chunked multi-row `INSERT` respecting [`MAX_SQL_BIND_PARAMS`] so
/// both native SQLite and Cloudflare Durable Object SQLite stay within the 100
/// bound-parameter cap per statement.
///
/// `prefix` must end with `VALUES ` (for example `"INSERT INTO t (a, b) VALUES
/// "`), and `suffix` may be empty or an `ON CONFLICT ...` clause.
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

    let max_rows_per_stmt = MAX_SQL_BIND_PARAMS / cols_per_row;
    let row_placeholder = build_row_placeholder(cols_per_row);
    let full_sql = if items.len() >= max_rows_per_stmt {
        Some(build_batch_sql(
            prefix,
            suffix,
            &row_placeholder,
            max_rows_per_stmt,
        ))
    } else {
        None
    };

    let mut params = Vec::with_capacity(max_rows_per_stmt * cols_per_row);
    for chunk in items.chunks(max_rows_per_stmt) {
        params.clear();
        for item in chunk {
            append_params(item, &mut params);
        }
        debug_assert_eq!(params.len(), chunk.len() * cols_per_row);
        let tail_sql;
        let sql = match (&full_sql, chunk.len() == max_rows_per_stmt) {
            (Some(cached), true) => cached.as_str(),
            _ => {
                tail_sql = build_batch_sql(prefix, suffix, &row_placeholder, chunk.len());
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
    let mut ordered: Vec<(i64, &str)> = migrations.to_vec();
    ordered.sort_by_key(|(version, _)| *version);

    session.transaction(|tx| {
        tx.exec_batch(
            "CREATE TABLE IF NOT EXISTS _schema_migrations (\
                 version INTEGER PRIMARY KEY,\
                 applied_at INTEGER NOT NULL\
             );",
        )?;

        for &(version, sql) in &ordered {
            let already_applied = tx.fetch_one::<bool>(
                "SELECT EXISTS(SELECT 1 FROM _schema_migrations WHERE version = ?)",
                &[SqlParam::Int(version)],
            )?;
            if already_applied {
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

/// Target SQLite table for [`admit_jti_in_table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JtiTable {
    /// Per-repository `jti_seen` replay table.
    Repo,
    /// Knot-wide registry `knot_jti` replay table.
    Knot,
}

/// Records a single-use JWT `jti` in `table`, pruning expired entries as of
/// `now_micros`.
///
/// Returns `Ok(true)` if newly admitted, or `Ok(false)` on replay.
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
