use prusik_macros::FromRow;
use prusik_ports::{PortError, SpaceLease};
use prusik_types::{ServiceDid, UnixSeconds};
use rusqlite::{Connection, params};

use crate::storage::sqlite_util::{SqliteExt, clamping_u64};

#[derive(FromRow)]
struct SpaceLeaseRow {
    #[row(from_str)]
    indexer: ServiceDid,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    expires_at: UnixSeconds,
    #[row(map(from = "i64", with = "clamping_u64"))]
    lease_seconds: u64,
    notify_url: Option<String>,
    #[row(map(from = "i64", with = "clamping_u64"))]
    lease_version: u64,
}

impl From<SpaceLeaseRow> for SpaceLease {
    fn from(row: SpaceLeaseRow) -> Self {
        Self {
            indexer: row.indexer,
            expires_at: row.expires_at,
            lease_seconds: row.lease_seconds,
            notify_url: row.notify_url,
            lease_version: row.lease_version,
        }
    }
}

pub(super) fn upsert_lease(conn: &Connection, lease: SpaceLease) -> Result<SpaceLease, PortError> {
    conn.exec(
        "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            lease.indexer.as_str(),
            lease.expires_at.get(),
            lease.lease_seconds as i64,
            lease.notify_url.as_deref(),
            lease.lease_version as i64,
        ],
    )?;

    Ok(lease)
}

pub(super) fn list_leases(conn: &Connection) -> Result<Vec<SpaceLease>, PortError> {
    let rows = conn.fetch_all::<SpaceLeaseRow>(
        "SELECT indexer_did, expires_at, lease_seconds, notify_url, lease_version \
         FROM private_leases ORDER BY indexer_did ASC",
        [],
    )?;

    Ok(rows.into_iter().map(SpaceLease::from).collect())
}

pub(super) fn revoke_expired_leases(conn: &Connection, now: UnixSeconds) -> Result<u64, PortError> {
    let deleted = conn.exec(
        "DELETE FROM private_leases WHERE expires_at <= ?1",
        params![now.get()],
    )?;

    Ok(deleted as u64)
}
