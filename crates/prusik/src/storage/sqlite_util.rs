use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_ports::{Clock, HostedRepo, PortError};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoDid, RepoName, RepoRkey,
    Visibility,
};
use rusqlite::{Connection, Row, TransactionBehavior, params};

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
        let already_applied: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM _schema_migrations WHERE version = ?1)",
                params![version],
                |row| row.get(0),
            )
            .map_err(map_sql)?;
        if already_applied {
            continue;
        }
        tx.execute_batch(sql).map_err(map_sql)?;
        let applied_at = SystemClock.now_unix_seconds();
        tx.execute(
            "INSERT INTO _schema_migrations (version, applied_at) VALUES (?1, ?2)",
            params![version, applied_at],
        )
        .map_err(map_sql)?;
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

pub async fn spawn_db<T, F>(conn: Arc<Mutex<Connection>>, f: F) -> Result<T, PortError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = conn.lock().unwrap();
        f(&mut guard)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking db task panicked: {e}")))?
}

pub fn parse_hosted_repo_row(row: &Row<'_>) -> Result<HostedRepo, PortError> {
    let did: String = row.get(0).map_err(map_sql)?;
    let owner: String = row.get(1).map_err(map_sql)?;
    let rkey: String = row.get(2).map_err(map_sql)?;
    let name: String = row.get(3).map_err(map_sql)?;
    let fmt: String = row.get(4).map_err(map_sql)?;
    let vis: String = row.get(5).map_err(map_sql)?;
    let policy: String = row.get(6).map_err(map_sql)?;
    let branch: String = row.get(7).map_err(map_sql)?;
    let description: Option<String> = row.get(8).map_err(map_sql)?;
    let created_at_secs: i64 = row.get(9).map_err(map_sql)?;

    Ok(HostedRepo {
        did: RepoDid::new(did).map_err(|e| PortError::Corrupt(e.to_string()))?,
        owner: AccountDid::new(owner).map_err(|e| PortError::Corrupt(e.to_string()))?,
        rkey: RepoRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
        name: RepoName::new(name).map_err(|e| PortError::Corrupt(e.to_string()))?,
        object_format: fmt
            .parse::<ObjectFormat>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        visibility: vis
            .parse::<Visibility>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        contribution_policy: policy
            .parse::<ContributionPolicy>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        default_branch: BranchName::new(branch).map_err(|e| PortError::Corrupt(e.to_string()))?,
        description,
        created_at_secs,
    })
}
