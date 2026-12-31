//! Git LFS object metadata tracking queries.

use std::collections::HashMap;

use prusik_macros::FromRow;
use prusik_ports::{PortError, StoredLfsObject};
use prusik_types::{Sha256Digest, UnixSeconds};

use crate::session::{SqlExt, SqlParam, SqlSession, sat_i64};

#[derive(FromRow)]
struct LfsLookupRow {
    #[row(from_str)]
    oid: Sha256Digest,
    #[row(try_from = "i64")]
    size: u64,
}

#[derive(FromRow)]
struct LfsObjectRow {
    #[row(from_str)]
    oid: Sha256Digest,
    #[row(try_from = "i64")]
    size: u64,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    created_at: UnixSeconds,
}

impl From<LfsObjectRow> for StoredLfsObject {
    fn from(row: LfsObjectRow) -> Self {
        Self {
            oid: row.oid,
            size: row.size,
            created_at: row.created_at,
        }
    }
}

pub fn record_lfs_object<S: SqlSession + ?Sized>(
    session: &S,
    oid: Sha256Digest,
    size: u64,
    now_secs: i64,
) -> Result<(), PortError> {
    let hex = oid.to_hex();
    session.exec(
        "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
        &[
            SqlParam::Text(&hex),
            SqlParam::Int(sat_i64(size)),
            SqlParam::Int(now_secs),
        ],
    )?;
    Ok(())
}

pub fn lookup_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Sha256Digest],
) -> Result<HashMap<Sha256Digest, u64>, PortError> {
    if oids.is_empty() {
        return Ok(HashMap::new());
    }
    let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
    let hex_json = serde_json::to_string(&hex_oids)
        .map_err(|e| PortError::Internal(format!("serialize lfs oid batch: {e}")))?;
    let rows = session.fetch_all::<LfsLookupRow>(
        "SELECT oid, size FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?))",
        &[SqlParam::Text(&hex_json)],
    )?;
    Ok(rows.into_iter().map(|row| (row.oid, row.size)).collect())
}

pub fn list_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<StoredLfsObject>, PortError> {
    let rows = session.fetch_all::<LfsObjectRow>(
        "SELECT oid, size, created_at FROM lfs_objects ORDER BY created_at ASC, oid ASC",
        &[],
    )?;
    Ok(rows.into_iter().map(StoredLfsObject::from).collect())
}

pub fn delete_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Sha256Digest],
) -> Result<u64, PortError> {
    if oids.is_empty() {
        return Ok(0);
    }
    let hex_oids: Vec<String> = oids.iter().copied().map(Sha256Digest::to_hex).collect();
    let hex_json = serde_json::to_string(&hex_oids)
        .map_err(|e| PortError::Internal(format!("serialize lfs oid batch: {e}")))?;
    let deleted = session.fetch_all::<i64>(
        "DELETE FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?)) RETURNING 1",
        &[SqlParam::Text(&hex_json)],
    )?;
    Ok(deleted.len() as u64)
}

pub fn has_lfs_objects<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one("SELECT EXISTS(SELECT 1 FROM lfs_objects)", &[])
}
