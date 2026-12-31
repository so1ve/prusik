//! Git LFS object metadata tracking queries.

use std::collections::HashMap;

use prusik_ports::{PortError, StoredLfsObject};
use prusik_types::{Sha256Digest, UnixSeconds};

use super::maintenance::{self, UNREFERENCED_LFS_GRACE_SECS};
use crate::session::{
    SqlExt, SqlParam, SqlSession, add_secs_clamped, encode_json_array, impl_from_row, sat_i64,
};

impl_from_row!(StoredLfsObject {
    oid,
    size,
    created_at,
});

/// Records a verified LFS object and schedules an unreferenced LFS GC pass
/// after [`UNREFERENCED_LFS_GRACE_SECS`] (folding with any earlier pending due
/// time in `repo_maintenance_state`).
pub fn record_lfs_object<S: SqlSession + ?Sized>(
    session: &S,
    oid: Sha256Digest,
    size: u64,
    now: UnixSeconds,
) -> Result<(), PortError> {
    let hex = oid.to_hex();
    let due_at = add_secs_clamped(now, UNREFERENCED_LFS_GRACE_SECS);
    session.transaction(|tx| {
        tx.exec(
            "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?, ?, ?)",
            &[
                SqlParam::Text(&hex),
                SqlParam::Int(sat_i64(size)),
                SqlParam::from(now),
            ],
        )?;
        maintenance::schedule_lfs_unreferenced_due(tx, due_at)
    })
}

pub fn lookup_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Sha256Digest],
) -> Result<HashMap<Sha256Digest, u64>, PortError> {
    if oids.is_empty() {
        return Ok(HashMap::new());
    }
    let hex_json = encode_json_array(oids, "lfs oid batch")?;
    let rows = session.fetch_all::<(Sha256Digest, u64)>(
        "SELECT oid, size FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?))",
        &[SqlParam::Text(&hex_json)],
    )?;
    Ok(rows.into_iter().collect())
}

pub fn list_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<StoredLfsObject>, PortError> {
    session.fetch_all(
        "SELECT oid, size, created_at FROM lfs_objects ORDER BY created_at ASC, oid ASC",
        &[],
    )
}

pub fn delete_lfs_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Sha256Digest],
) -> Result<u64, PortError> {
    if oids.is_empty() {
        return Ok(0);
    }
    let hex_json = encode_json_array(oids, "lfs oid batch")?;
    let deleted = session.fetch_all::<i64>(
        "DELETE FROM lfs_objects WHERE oid IN (SELECT value FROM json_each(?)) RETURNING 1",
        &[SqlParam::Text(&hex_json)],
    )?;
    Ok(deleted.len() as u64)
}

pub fn has_lfs_objects<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one("SELECT EXISTS(SELECT 1 FROM lfs_objects)", &[])
}
