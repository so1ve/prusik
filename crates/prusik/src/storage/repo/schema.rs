use std::path::Path;

use prusik_ports::{HostedRepo, PortError, RepoPatch};
use prusik_types::RepoDid;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::storage::sqlite_util::{map_sql, open_sqlite, parse_hosted_repo_row};

pub(super) const REPO_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../../../sql/repo/0001_init.sql")),
    (
        2,
        include_str!("../../../../../sql/repo/0002_record_versions.sql"),
    ),
];

pub(super) fn sanitize_did(did: &RepoDid) -> String {
    let mut out = String::with_capacity(did.as_str().len());
    for ch in did.as_str().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }

    out
}

pub(super) fn open_connection(path: Option<&Path>) -> Result<Connection, PortError> {
    open_sqlite(path, REPO_MIGRATIONS, true)
}

pub(super) fn load_repo_meta(conn: &Connection) -> Result<Option<HostedRepo>, PortError> {
    conn.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
        [],
        |row| Ok(parse_hosted_repo_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

pub(super) fn create_repo(conn: &mut Connection, repo: &HostedRepo) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    if load_repo_meta(&tx)?.is_some() {
        return Err(PortError::AlreadyExists(repo.did.as_str().to_owned()));
    }
    tx.execute(
        "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            repo.did.as_str(),
            repo.owner.as_str(),
            repo.rkey.as_str(),
            repo.name.as_str(),
            repo.object_format.as_str(),
            repo.visibility.as_str(),
            repo.contribution_policy.as_str(),
            repo.default_branch.as_str(),
            repo.description.as_deref(),
            repo.created_at_secs,
        ],
    )
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(())
}

pub(super) fn update_repo(
    conn: &mut Connection,
    repo_did: &RepoDid,
    patch: RepoPatch,
) -> Result<HostedRepo, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut current =
        load_repo_meta(&tx)?.ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;
    current.apply_patch(patch);
    tx.execute(
        "UPDATE repo_meta SET name = ?1, rkey = ?2, default_branch = ?3, visibility = ?4, contribution_policy = ?5, description = ?6 WHERE id = 1",
        params![
            current.name.as_str(),
            current.rkey.as_str(),
            current.default_branch.as_str(),
            current.visibility.as_str(),
            current.contribution_policy.as_str(),
            current.description.as_deref(),
        ],
    )
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(current)
}
