//! Private repository space read-lease queries.

use prusik_macros::FromRow;
use prusik_ports::{PortError, SpaceLease};
use prusik_types::{ServiceDid, UnixSeconds};

use crate::session::{SqlExt, SqlParam, SqlSession, clamping_u64, sat_i64};

#[derive(FromRow)]
struct SpaceLeaseRow {
    #[row(from_str)]
    indexer: ServiceDid,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    expires_at: UnixSeconds,
    #[row(map(from = "i64", with = "clamping_u64"))]
    lease_seconds: u64,
    #[row(map(from = "i64", with = "clamping_u64"))]
    lease_version: u64,
}

impl From<SpaceLeaseRow> for SpaceLease {
    fn from(row: SpaceLeaseRow) -> Self {
        Self {
            indexer: row.indexer,
            expires_at: row.expires_at,
            lease_seconds: row.lease_seconds,
            lease_version: row.lease_version,
        }
    }
}

pub fn upsert_lease<S: SqlSession + ?Sized>(
    session: &S,
    lease: SpaceLease,
) -> Result<SpaceLease, PortError> {
    session.exec(
        "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) \
         VALUES (?, ?, ?, NULL, ?)",
        &[
            SqlParam::Text(lease.indexer.as_str()),
            SqlParam::Int(lease.expires_at.get()),
            SqlParam::Int(sat_i64(lease.lease_seconds)),
            SqlParam::Int(sat_i64(lease.lease_version)),
        ],
    )?;
    Ok(lease)
}

pub fn list_leases<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<SpaceLease>, PortError> {
    let rows = session.fetch_all::<SpaceLeaseRow>(
        "SELECT indexer_did, expires_at, lease_seconds, lease_version \
         FROM private_leases ORDER BY indexer_did ASC",
        &[],
    )?;
    Ok(rows.into_iter().map(SpaceLease::from).collect())
}

pub fn revoke_expired_leases<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
) -> Result<u64, PortError> {
    let deleted = session.fetch_all::<i64>(
        "DELETE FROM private_leases WHERE expires_at <= ? RETURNING 1",
        &[SqlParam::Int(now.get())],
    )?;
    Ok(deleted.len() as u64)
}
