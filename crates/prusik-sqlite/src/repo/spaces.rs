//! Private repository space read-lease queries.

use prusik_ports::{PortError, SpaceLease};
use prusik_types::UnixSeconds;

use crate::session::{
    FromRow, RowCursor, SqlExt, SqlParam, SqlRow, SqlSession, clamping_u64, sat_i64,
};

impl FromRow for SpaceLease {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        Ok(Self {
            indexer: cur.next()?,
            expires_at: cur.next()?,
            lease_seconds: clamping_u64(cur.next::<i64>()?),
            lease_version: clamping_u64(cur.next::<i64>()?),
        })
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
            SqlParam::from(lease.expires_at),
            SqlParam::Int(sat_i64(lease.lease_seconds)),
            SqlParam::Int(sat_i64(lease.lease_version)),
        ],
    )?;
    Ok(lease)
}

pub fn list_leases<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<SpaceLease>, PortError> {
    session.fetch_all(
        "SELECT indexer_did, expires_at, lease_seconds, lease_version \
         FROM private_leases ORDER BY indexer_did ASC",
        &[],
    )
}

pub fn revoke_expired_leases<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
) -> Result<u64, PortError> {
    let deleted = session.fetch_all::<i64>(
        "DELETE FROM private_leases WHERE expires_at <= ? RETURNING 1",
        &[SqlParam::from(now)],
    )?;
    Ok(deleted.len() as u64)
}
