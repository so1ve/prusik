export interface SpaceLeaseDto {
  indexer: string;
  expires_at: number;
  lease_seconds: number;
  notify_url: string | null;
  lease_version: number;
}

export function upsertLease(sql: SqlStorage, lease: SpaceLeaseDto): SpaceLeaseDto {
  const leaseSeconds = Math.max(0, Math.floor(lease.lease_seconds));
  const leaseVersion = Math.max(0, Math.floor(lease.lease_version));
  const notifyUrl = lease.notify_url ?? null;

  sql.exec(
    "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) VALUES (?, ?, ?, ?, ?)",
    lease.indexer,
    lease.expires_at,
    leaseSeconds,
    notifyUrl,
    leaseVersion,
  );

  return {
    ...lease,
    lease_seconds: leaseSeconds,
    notify_url: notifyUrl,
    lease_version: leaseVersion,
  };
}

export function listLeases(sql: SqlStorage): SpaceLeaseDto[] {
  const rows = sql
    .exec<{
      indexer_did: string;
      expires_at: number;
      lease_seconds: number;
      notify_url: string | null;
      lease_version: number;
    }>(
      "SELECT indexer_did, expires_at, lease_seconds, notify_url, lease_version FROM private_leases ORDER BY indexer_did ASC",
    )
    .toArray();

  return rows.map((r) => ({
    indexer: r.indexer_did,
    expires_at: r.expires_at,
    lease_seconds: Math.max(0, r.lease_seconds),
    notify_url: r.notify_url,
    lease_version: Math.max(0, r.lease_version),
  }));
}

export function revokeExpiredLeases(sql: SqlStorage, nowSecs: number): number {
  return sql.exec("DELETE FROM private_leases WHERE expires_at <= ?", nowSecs).rowsWritten;
}
