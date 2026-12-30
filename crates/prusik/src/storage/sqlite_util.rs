use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use prusik_macros::FromRow;
pub use prusik_ports::PortError;
use prusik_ports::{Clock, HostedRepo};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoDid, RepoName, RepoRkey,
    Visibility,
};
pub use rusqlite::Row;
use rusqlite::{Connection, OptionalExtension, Params, TransactionBehavior, params};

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

pub trait FromRow: Sized {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError>;
}

macro_rules! impl_scalar_from_row {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl FromRow for $ty {
                fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
                    row.get(0).map_err(map_sql)
                }
            }
        )+
    };
}

impl_scalar_from_row!(bool, i64, String, Vec<u8>, Option<String>, Option<i64>);

impl FromRow for u64 {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        let raw = i64::from_row(row)?;
        Self::try_from(raw)
            .map_err(|_| PortError::Corrupt(format!("negative integer column value: {raw}")))
    }
}

pub trait SqliteExt {
    fn fetch_one<T: FromRow>(&self, sql: &str, params: impl Params) -> Result<T, PortError>;

    fn fetch_opt<T: FromRow>(&self, sql: &str, params: impl Params)
    -> Result<Option<T>, PortError>;

    fn fetch_all<T: FromRow>(&self, sql: &str, params: impl Params) -> Result<Vec<T>, PortError>;

    fn exec(&self, sql: &str, params: impl Params) -> Result<usize, PortError>;
}

impl SqliteExt for Connection {
    fn fetch_one<T: FromRow>(&self, sql: &str, params: impl Params) -> Result<T, PortError> {
        let mut stmt = self.prepare_cached(sql).map_err(map_sql)?;
        stmt.query_row(params, |row| Ok(T::from_row(row)))
            .map_err(map_sql)?
    }

    fn fetch_opt<T: FromRow>(
        &self,
        sql: &str,
        params: impl Params,
    ) -> Result<Option<T>, PortError> {
        let mut stmt = self.prepare_cached(sql).map_err(map_sql)?;
        stmt.query_row(params, |row| Ok(T::from_row(row)))
            .optional()
            .map_err(map_sql)?
            .transpose()
    }

    fn fetch_all<T: FromRow>(&self, sql: &str, params: impl Params) -> Result<Vec<T>, PortError> {
        let mut stmt = self.prepare_cached(sql).map_err(map_sql)?;
        let rows = stmt
            .query_map(params, |row| Ok(T::from_row(row)))
            .map_err(map_sql)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sql)??);
        }

        Ok(out)
    }

    fn exec(&self, sql: &str, params: impl Params) -> Result<usize, PortError> {
        let mut stmt = self.prepare_cached(sql).map_err(map_sql)?;
        stmt.execute(params).map_err(map_sql)
    }
}

pub fn clamping_u32(v: i64) -> u32 {
    v.max(0) as u32
}

pub fn clamping_u64(v: i64) -> u64 {
    v.max(0) as u64
}

pub fn apply_migrations(
    conn: &mut Connection,
    migrations: &[(i64, &str)],
) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS _schema_migrations (\
             version INTEGER PRIMARY KEY,\
             applied_at INTEGER NOT NULL\
         );",
    )
    .map_err(map_sql)?;

    for &(version, sql) in migrations {
        let already_applied = tx.fetch_one::<bool>(
            "SELECT EXISTS(SELECT 1 FROM _schema_migrations WHERE version = ?1)",
            params![version],
        )?;
        if already_applied {
            continue;
        }
        tx.execute_batch(sql).map_err(map_sql)?;
        let applied_at = SystemClock.now_unix_seconds();
        tx.exec(
            "INSERT INTO _schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![version, applied_at],
        )?;
    }

    tx.commit().map_err(map_sql)?;
    Ok(())
}

pub fn open_sqlite(
    path: Option<&Path>,
    migrations: &[(i64, &str)],
    foreign_keys: bool,
) -> Result<Connection, PortError> {
    let mut conn = match path {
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
    apply_migrations(&mut conn, migrations)?;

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
    F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = lock_mutex(&conn, "sqlite connection")?;
        f(&mut guard)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking db task panicked: {e}")))?
}

#[derive(FromRow)]
struct HostedRepoRow {
    #[row(from_str)]
    did: RepoDid,
    #[row(from_str)]
    owner: AccountDid,
    #[row(from_str)]
    rkey: RepoRkey,
    #[row(from_str)]
    name: RepoName,
    #[row(from_str)]
    object_format: ObjectFormat,
    #[row(from_str)]
    visibility: Visibility,
    #[row(from_str)]
    contribution_policy: ContributionPolicy,
    #[row(from_str)]
    default_branch: BranchName,
    description: Option<String>,
    created_at_secs: i64,
}

impl From<HostedRepoRow> for HostedRepo {
    fn from(row: HostedRepoRow) -> Self {
        Self {
            did: row.did,
            owner: row.owner,
            rkey: row.rkey,
            name: row.name,
            object_format: row.object_format,
            visibility: row.visibility,
            contribution_policy: row.contribution_policy,
            default_branch: row.default_branch,
            description: row.description,
            created_at_secs: row.created_at_secs,
        }
    }
}

impl FromRow for HostedRepo {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        HostedRepoRow::from_row(row).map(Self::from)
    }
}
