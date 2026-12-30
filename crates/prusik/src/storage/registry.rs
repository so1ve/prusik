use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_ports::{
    BlockRecord, BoxFuture, Clock, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, RepoRkey, ServiceDid, UnixSeconds};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use super::sqlite_util::{map_sql, open_sqlite, parse_hosted_repo_row, spawn_db};
use crate::SystemClock;

const REGISTRY_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../../sql/registry/0001_init.sql")),
    (
        2,
        include_str!("../../../../sql/registry/0002_lease_version.sql"),
    ),
];

/// SQLite-backed implementation of [`RegistryStore`] for knot-wide repo
/// directory & tombstones.
#[derive(Clone)]
pub struct SqliteRegistryStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteRegistryStore {
    /// Opens `<data_dir>/registry.sqlite` (creating parent directories as
    /// needed).
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| PortError::Internal(format!("create data dir {}: {e}", dir.display())))?;
        let conn = open_sqlite(
            Some(&dir.join("registry.sqlite")),
            REGISTRY_MIGRATIONS,
            false,
        )?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an in-memory registry store for tests.
    pub fn in_memory() -> Result<Self, PortError> {
        let conn = open_sqlite(None, REGISTRY_MIGRATIONS, false)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn with_db<'a, T, F>(&'a self, f: F) -> BoxFuture<'a, Result<T, PortError>>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move { spawn_db(conn, f).await })
    }
}

fn get_repo_conn(conn: &Connection, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
    conn.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE did = ?1",
        params![did.as_str()],
        |row| Ok(parse_hosted_repo_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

fn decode_invite_code_row(row: &Row<'_>) -> Result<InviteCodeRecord, PortError> {
    let code: String = row.get(0).map_err(map_sql)?;
    let created_by: String = row.get(1).map_err(map_sql)?;
    let created_at: i64 = row.get(2).map_err(map_sql)?;
    let expires_at: Option<i64> = row.get(3).map_err(map_sql)?;
    let max_uses: i64 = row.get(4).map_err(map_sql)?;
    let uses: i64 = row.get(5).map_err(map_sql)?;
    let revoked: i64 = row.get(6).map_err(map_sql)?;

    Ok(InviteCodeRecord {
        code,
        created_by: AccountDid::new(created_by).map_err(|e| PortError::Corrupt(e.to_string()))?,
        created_at: UnixSeconds::new(created_at),
        expires_at: expires_at.map(UnixSeconds::new),
        max_uses: max_uses.max(0) as u32,
        uses: uses.max(0) as u32,
        revoked: revoked != 0,
    })
}

fn decode_reservation_row(row: &Row<'_>) -> Result<KeyReservation, PortError> {
    let did_str: String = row.get(0).map_err(map_sql)?;
    let row_owner: String = row.get(1).map_err(map_sql)?;
    let rkey_str: String = row.get(2).map_err(map_sql)?;
    let signing_key_multibase: String = row.get(3).map_err(map_sql)?;
    let expires_at: i64 = row.get(4).map_err(map_sql)?;

    Ok(KeyReservation {
        repo_did: RepoDid::new(did_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
        owner: AccountDid::new(row_owner).map_err(|e| PortError::Corrupt(e.to_string()))?,
        rkey: RepoRkey::new(rkey_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
        signing_key_multibase,
        expires_at: UnixSeconds::new(expires_at),
    })
}

impl RegistryStore for SqliteRegistryStore {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let did = did.clone();
        self.with_db(move |conn| get_repo_conn(conn, &did))
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let owner = owner.clone();
        let needle = name_or_rkey.to_owned();
        self.with_db(move |conn| {
            // Exact rkey first, then case-insensitive rkey, then exact repo name
            conn.query_row(
                "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE owner = ?1 AND (rkey = ?2 OR lower(rkey) = lower(?2) OR name = ?2) ORDER BY CASE WHEN rkey = ?2 THEN 0 WHEN lower(rkey) = lower(?2) THEN 1 ELSE 2 END LIMIT 1",
                params![owner.as_str(), &needle],
                |row| Ok(parse_hosted_repo_row(row)),
            )
            .optional()
            .map_err(map_sql)?
            .transpose()
        })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        let cursor = cursor.map(str::to_owned);
        self.with_db(move |conn| {
            let limit_usize = limit.max(1) as usize;
            let mut stmt = conn
                .prepare(
                    "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE (?1 IS NULL OR did > ?1) ORDER BY did ASC LIMIT ?2",
                )
                .map_err(map_sql)?;
            let rows = stmt
                .query_map(params![cursor.as_deref(), (limit_usize + 1) as i64], |row| {
                    Ok(parse_hosted_repo_row(row))
                })
                .map_err(map_sql)?;
            let mut repos = Vec::new();
            for item in rows {
                repos.push(item.map_err(map_sql)??);
            }
            let has_more = repos.len() > limit_usize;
            if has_more {
                repos.truncate(limit_usize);
            }
            let next_cursor = if has_more {
                repos.last().map(|r| r.did.as_str().to_owned())
            } else {
                None
            };

            Ok(RepoListPage { repos, next_cursor })
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let was_deleted: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?1)",
                    params![repo.did.as_str()],
                    |row| row.get(0),
                )
                .map_err(map_sql)?;
            if was_deleted {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} was deleted and cannot be reused",
                    repo.did
                )));
            }
            tx.execute(
                "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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
        })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let mut current = get_repo_conn(&tx, &did)?
                .ok_or_else(|| PortError::NotFound(did.as_str().to_owned()))?;
            current.apply_patch(patch);
            tx.execute(
                "UPDATE repos SET name = ?1, rkey = ?2, default_branch = ?3, visibility = ?4, contribution_policy = ?5, description = ?6 WHERE did = ?7",
                params![
                    current.name.as_str(),
                    current.rkey.as_str(),
                    current.default_branch.as_str(),
                    current.visibility.as_str(),
                    current.contribution_policy.as_str(),
                    current.description.as_deref(),
                    did.as_str(),
                ],
            )
            .map_err(map_sql)?;
            tx.commit().map_err(map_sql)?;

            Ok(current)
        })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let deleted = tx
                .execute("DELETE FROM repos WHERE did = ?1", params![did.as_str()])
                .map_err(map_sql)?;
            if deleted > 0 {
                tx.execute(
                    "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?1, ?2)",
                    params![did.as_str(), SystemClock.now_unix_seconds()],
                )
                .map_err(map_sql)?;
            }
            tx.execute(
                "DELETE FROM repo_storage_usage WHERE repo_did = ?1",
                params![did.as_str()],
            )
            .map_err(map_sql)?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?1)",
                params![did.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sql)
        })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let now = SystemClock.now_unix_micros() as i64;
            tx.execute(
                "DELETE FROM knot_jti WHERE expires_micros <= ?1",
                params![now],
            )
            .map_err(map_sql)?;
            let inserted = tx
                .execute(
                    "INSERT OR IGNORE INTO knot_jti (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
                    params![issuer.as_str(), &jti, expires_micros as i64],
                )
                .map_err(map_sql)?;
            tx.commit().map_err(map_sql)?;

            Ok(inserted == 1)
        })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_db(move |conn| {
            conn.execute(
                "INSERT INTO invite_codes (code, created_by, created_at, expires_at, max_uses, uses, revoked) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    &record.code,
                    record.created_by.as_str(),
                    record.created_at.get(),
                    record.expires_at.map(UnixSeconds::get),
                    i64::from(record.max_uses),
                    i64::from(record.uses),
                    i64::from(record.revoked),
                ],
            )
            .map_err(map_sql)?;

            Ok(())
        })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        let code = code.to_owned();
        let redeemed_by = redeemed_by.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let Some(record) = tx
                .query_row(
                    "UPDATE invite_codes SET uses = uses + 1 \
                     WHERE code = ?1 AND revoked = 0 AND uses < max_uses \
                       AND (expires_at IS NULL OR expires_at > ?2) \
                     RETURNING code, created_by, created_at, expires_at, max_uses, uses, revoked",
                    params![&code, now.get()],
                    |row| Ok(decode_invite_code_row(row)),
                )
                .optional()
                .map_err(map_sql)?
                .transpose()?
            else {
                return Err(PortError::NotFound(
                    "invite code not found, expired, revoked, or exhausted".into(),
                ));
            };
            tx.execute(
                "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?1, ?2, ?3)",
                params![redeemed_by.as_str(), record.created_by.as_str(), now.get()],
            )
            .map_err(map_sql)?;
            tx.commit().map_err(map_sql)?;

            Ok(record)
        })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_db(move |conn| {
            conn.execute(
                "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?1, ?2, ?3)",
                params![
                    member.did.as_str(),
                    member.invited_by.as_ref().map(AccountDid::as_str),
                    member.created_at.get(),
                ],
            )
            .map_err(map_sql)?;

            Ok(())
        })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.execute("DELETE FROM members WHERE did = ?1", params![did.as_str()])
                .map_err(map_sql)?;

            Ok(())
        })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM members WHERE did = ?1)",
                params![did.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sql)
        })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_db(move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO blocked_accounts (did, reason, created_at) VALUES (?1, ?2, ?3)",
                params![
                    record.did.as_str(),
                    record.reason.as_deref(),
                    record.created_at.get(),
                ],
            )
            .map_err(map_sql)?;

            Ok(())
        })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.execute(
                "DELETE FROM blocked_accounts WHERE did = ?1",
                params![did.as_str()],
            )
            .map_err(map_sql)?;

            Ok(())
        })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM blocked_accounts WHERE did = ?1)",
                params![did.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sql)
        })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            tx.execute(
                "DELETE FROM key_reservations WHERE expires_at <= ?1",
                params![now.get()],
            )
            .map_err(map_sql)?;
            let existing_owner: Option<String> = tx
                .query_row(
                    "SELECT owner FROM key_reservations WHERE repo_did = ?1",
                    params![reservation.repo_did.as_str()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sql)?;
            if let Some(existing_owner) = existing_owner
                && existing_owner != reservation.owner.as_str()
            {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} is already reserved",
                    reservation.repo_did
                )));
            }
            tx.execute(
                "INSERT OR REPLACE INTO key_reservations (repo_did, owner, rkey, signing_key_multibase, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    reservation.repo_did.as_str(),
                    reservation.owner.as_str(),
                    reservation.rkey.as_str(),
                    &reservation.signing_key_multibase,
                    reservation.expires_at.get(),
                ],
            )
            .map_err(map_sql)?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let repo_did = repo_did.clone();
        let owner = owner.clone();
        self.with_db(move |conn| {
            conn.query_row(
                "DELETE FROM key_reservations \
                 WHERE repo_did = ?1 AND owner = ?2 AND expires_at > ?3 \
                 RETURNING repo_did, owner, rkey, signing_key_multibase, expires_at",
                params![repo_did.as_str(), owner.as_str(), now.get()],
                |row| Ok(decode_reservation_row(row)),
            )
            .optional()
            .map_err(map_sql)?
            .transpose()
        })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let repo_did = repo_did.clone();
        self.with_db(move |conn| {
            conn.query_row(
                "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at \
                 FROM key_reservations WHERE repo_did = ?1 AND expires_at > ?2",
                params![repo_did.as_str(), now.get()],
                |row| Ok(decode_reservation_row(row)),
            )
            .optional()
            .map_err(map_sql)?
            .transpose()
        })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        self.with_db(move |conn| {
            let changed: Option<i64> = conn
                .query_row(
                    "INSERT INTO notify_targets (service, endpoint, token_hash, registered_at) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(service, endpoint) DO UPDATE SET \
                       token_hash = excluded.token_hash, \
                       registered_at = excluded.registered_at \
                     WHERE notify_targets.token_hash IS NOT excluded.token_hash \
                     RETURNING 1",
                    params![
                        registration.service.as_str(),
                        &registration.endpoint,
                        registration.token_hash.as_deref(),
                        registration.registered_at.get(),
                    ],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sql)?;

            Ok(changed.is_some())
        })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        let service = service.cloned();
        self.with_db(move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT service, endpoint, token_hash, registered_at \
                     FROM notify_targets \
                     WHERE (?1 IS NULL OR service = ?1) \
                     ORDER BY service ASC, registered_at ASC, endpoint ASC",
                )
                .map_err(map_sql)?;
            let rows = stmt
                .query_map(params![service.as_ref().map(ServiceDid::as_str)], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .map_err(map_sql)?;
            let mut out = Vec::new();
            for item in rows {
                let (service_str, endpoint, token_hash, registered_at) = item.map_err(map_sql)?;
                out.push(NotifyRegistration {
                    service: ServiceDid::new(service_str)
                        .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    endpoint,
                    token_hash,
                    registered_at: UnixSeconds::new(registered_at),
                });
            }

            Ok(out)
        })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let owner = owner.clone();
        self.with_db(move |conn| {
            let total: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(u.total_bytes), 0) \
                     FROM repos r \
                     JOIN repo_storage_usage u ON u.repo_did = r.did \
                     WHERE r.owner = ?1",
                    params![owner.as_str()],
                    |row| row.get(0),
                )
                .map_err(map_sql)?;

            Ok(total.max(0) as u64)
        })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let repo = repo.clone();
        self.with_db(move |conn| {
            conn.execute(
                "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?1, ?2, ?3)",
                params![
                    repo.as_str(),
                    total_bytes as i64,
                    SystemClock.now_unix_seconds()
                ],
            )
            .map_err(map_sql)?;

            Ok(())
        })
    }

    fn current_lease_version<'a>(
        &'a self,
        min_floor: u64,
        initial_floor: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        self.with_db(move |conn| {
            let existing: Option<i64> = conn
                .query_row(
                    "SELECT version FROM knot_lease_version WHERE id = 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_sql)?;
            if let Some(raw) = existing {
                let current = raw.max(1) as u64;
                if current >= min_floor {
                    return Ok(current);
                }
            }

            let init_v = initial_floor.max(min_floor).max(1);
            let out: i64 = conn
                .query_row(
                    "INSERT INTO knot_lease_version (id, version) VALUES (1, ?1) \
                     ON CONFLICT(id) DO UPDATE SET version = MAX(1, knot_lease_version.version, ?2) \
                     RETURNING version",
                    params![init_v as i64, min_floor as i64],
                    |row| row.get(0),
                )
                .map_err(map_sql)?;
            Ok(out.max(1) as u64)
        })
    }

    fn advance_lease_version<'a>(
        &'a self,
        min_version: u64,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        self.with_db(move |conn| {
            let floor = min_version.max(1);
            let next: i64 = conn
                .query_row(
                    "INSERT INTO knot_lease_version (id, version) VALUES (1, ?1) \
                     ON CONFLICT(id) DO UPDATE SET version = MAX(MAX(0, knot_lease_version.version) + 1, excluded.version) \
                     RETURNING version",
                    params![floor as i64],
                    |row| row.get(0),
                )
                .map_err(map_sql)?;
            Ok(next.max(1) as u64)
        })
    }
}

#[cfg(test)]
mod tests {
    use prusik_types::{BranchName, ContributionPolicy, ObjectFormat, RepoName, Visibility};

    use super::*;

    fn mk_repo(did: &str, owner: &str, rkey: &str, name: &str) -> HostedRepo {
        HostedRepo {
            did: RepoDid::new(did).unwrap(),
            owner: AccountDid::new(owner).unwrap(),
            rkey: RepoRkey::new(rkey).unwrap(),
            name: RepoName::new(name).unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: None,
            created_at_secs: 1000,
        }
    }

    #[tokio::test]
    async fn registry_enforces_owner_rkey_uniqueness_and_deleted_tombstones() {
        let dir = tempfile::tempdir().unwrap();
        let reg = SqliteRegistryStore::open(dir.path()).unwrap();

        let r1 = mk_repo("did:plc:repo1", "did:plc:alice", "prusik", "Prusik");
        reg.register_repo(r1.clone()).await.unwrap();

        // Duplicate (owner, rkey) with different DID is rejected
        let dup = mk_repo("did:plc:repo2", "did:plc:alice", "prusik", "Prusik");
        assert!(matches!(
            reg.register_repo(dup).await,
            Err(PortError::AlreadyExists(_))
        ));

        // Lookup by name or rkey
        let found = reg
            .get_repo_by_name(&r1.owner, "Prusik")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.did, r1.did);

        // Update repo name & default branch
        let updated = reg
            .update_repo(
                &r1.did,
                RepoPatch {
                    name: Some(RepoName::new("prusik-v2").unwrap()),
                    default_branch: Some(BranchName::new("trunk").unwrap()),
                    ..RepoPatch::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.name.as_str(), "prusik-v2");
        assert_eq!(updated.default_branch.as_str(), "trunk");

        // Delete records persistent tombstone and prevents DID reuse
        assert!(!reg.is_deleted(&r1.did).await.unwrap());
        reg.delete_repo(&r1.did).await.unwrap();
        assert!(reg.get_repo(&r1.did).await.unwrap().is_none());
        assert!(reg.is_deleted(&r1.did).await.unwrap());

        // Reopen from disk to confirm tombstone persists
        let reopened = SqliteRegistryStore::open(dir.path()).unwrap();
        assert!(reopened.is_deleted(&r1.did).await.unwrap());
        assert!(matches!(
            reopened.register_repo(r1.clone()).await,
            Err(PortError::AlreadyExists(_))
        ));

        // Knot JTI replay guard
        assert!(
            reopened
                .admit_knot_jti(&r1.owner, "create-1", u64::MAX / 2)
                .await
                .unwrap()
        );
        assert!(
            !reopened
                .admit_knot_jti(&r1.owner, "create-1", u64::MAX / 2)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn registry_list_repos_paginates_and_resolves_rkey_priority() {
        let reg = SqliteRegistryStore::in_memory().unwrap();
        let r1 = mk_repo("did:plc:repoa", "did:plc:alice", "alpha", "Alpha-Repo");
        let r2 = mk_repo("did:plc:repob", "did:plc:alice", "beta", "Beta-Repo");
        let r3 = mk_repo("did:plc:repoc", "did:plc:bob", "gamma", "Gamma-Repo");
        for r in [&r1, &r2, &r3] {
            reg.register_repo(r.clone()).await.unwrap();
        }

        // Case-insensitive rkey lookup
        let by_rkey = reg
            .get_repo_by_name(&r1.owner, "ALPHA")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(by_rkey.did, r1.did);

        // Multi-page cursor pagination
        let p1 = reg.list_repos(None, 2).await.unwrap();
        assert_eq!(p1.repos.len(), 2);
        assert_eq!(p1.repos[0].did, r1.did);
        assert_eq!(p1.repos[1].did, r2.did);
        assert_eq!(p1.next_cursor.as_deref(), Some("did:plc:repob"));

        let p2 = reg.list_repos(p1.next_cursor.as_deref(), 2).await.unwrap();
        assert_eq!(p2.repos.len(), 1);
        assert_eq!(p2.repos[0].did, r3.did);
        assert_eq!(p2.next_cursor, None);
    }

    #[tokio::test]
    async fn m3_invites_members_blocklist_reservations_notify_and_owner_storage() {
        let reg = SqliteRegistryStore::in_memory().unwrap();
        let admin = AccountDid::new("did:plc:admin").unwrap();
        let alice = AccountDid::new("did:plc:alice").unwrap();
        let bob = AccountDid::new("did:plc:bob").unwrap();
        let now = UnixSeconds::new(1_700_000_000);

        // 1. Invite codes + atomic redemption + expiry/exhaustion checks.
        let invite = InviteCodeRecord {
            code: "INVITE-1".into(),
            created_by: admin.clone(),
            created_at: now,
            expires_at: Some(now.saturating_add_secs(600)),
            max_uses: 1,
            uses: 0,
            revoked: false,
        };
        reg.create_invite_code(invite.clone()).await.unwrap();

        // Expired check before redemption.
        assert!(matches!(
            reg.redeem_invite_code("INVITE-1", &alice, now.saturating_add_secs(700))
                .await,
            Err(PortError::NotFound(_))
        ));
        // Valid redemption admits member & increments uses.
        let redeemed = reg
            .redeem_invite_code("INVITE-1", &alice, now.saturating_add_secs(10))
            .await
            .unwrap();
        assert_eq!(redeemed.uses, 1);
        assert!(reg.is_member(&alice).await.unwrap());
        // Exhausted invite fails.
        assert!(matches!(
            reg.redeem_invite_code("INVITE-1", &bob, now.saturating_add_secs(20))
                .await,
            Err(PortError::NotFound(_))
        ));

        // 2. Members & blocklist.
        reg.add_member(MemberRecord {
            did: bob.clone(),
            invited_by: Some(admin.clone()),
            created_at: now,
        })
        .await
        .unwrap();
        assert!(reg.is_member(&bob).await.unwrap());
        reg.remove_member(&bob).await.unwrap();
        assert!(!reg.is_member(&bob).await.unwrap());

        assert!(!reg.is_blocked(&bob).await.unwrap());
        reg.block_account(BlockRecord {
            did: bob.clone(),
            reason: Some("abuse".into()),
            created_at: now,
        })
        .await
        .unwrap();
        assert!(reg.is_blocked(&bob).await.unwrap());
        reg.unblock_account(&bob).await.unwrap();
        assert!(!reg.is_blocked(&bob).await.unwrap());

        // 3. Key reservations (conflict for other owner, atomic take, expiry).
        let repo_did = RepoDid::new("did:plc:reserved1").unwrap();
        let res_alice = KeyReservation {
            repo_did: repo_did.clone(),
            owner: alice.clone(),
            rkey: RepoRkey::new("demo").unwrap(),
            signing_key_multibase: "zQ3shokFTS3brHcDQrn82RUDfCZESWL1ZdCEJwekUDPQiYBme".into(),
            expires_at: now.saturating_add_secs(3600),
        };
        reg.put_reservation(res_alice.clone(), now).await.unwrap();
        let res_bob = KeyReservation {
            owner: bob.clone(),
            ..res_alice.clone()
        };
        assert!(matches!(
            reg.put_reservation(res_bob.clone(), now.saturating_add_secs(10))
                .await,
            Err(PortError::AlreadyExists(_))
        ));
        assert!(
            reg.get_reservation(&repo_did, now.saturating_add_secs(10))
                .await
                .unwrap()
                .is_some()
        );
        // Once past `expires_at`, another owner can claim the reservation
        // using the caller-supplied `now` timestamp (without wall-clock drift).
        let expired_now = now.saturating_add_secs(3601);
        let res_bob_after_expiry = KeyReservation {
            expires_at: expired_now.saturating_add_secs(600),
            ..res_bob
        };
        reg.put_reservation(res_bob_after_expiry, expired_now)
            .await
            .unwrap();
        // Reset back to Alice for ownership take check below.
        let reset_now = expired_now.saturating_add_secs(601);
        let res_alice_renewed = KeyReservation {
            expires_at: reset_now.saturating_add_secs(3600),
            ..res_alice
        };
        reg.put_reservation(res_alice_renewed, reset_now)
            .await
            .unwrap();
        // Wrong owner cannot take reservation.
        assert!(
            reg.take_reservation(&repo_did, &bob, reset_now.saturating_add_secs(10))
                .await
                .unwrap()
                .is_none()
        );
        // Right owner consumes reservation atomically.
        let taken = reg
            .take_reservation(&repo_did, &alice, reset_now.saturating_add_secs(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken.owner, alice);
        assert!(
            reg.get_reservation(&repo_did, reset_now.saturating_add_secs(10))
                .await
                .unwrap()
                .is_none()
        );

        // 4. Notify targets (idempotency + service filtering).
        let svc1 = ServiceDid::new("did:web:idx1.example.com").unwrap();
        let svc2 = ServiceDid::new("did:web:idx2.example.com").unwrap();
        let n1 = NotifyRegistration {
            service: svc1.clone(),
            endpoint: "https://idx1.example.com".into(),
            token_hash: Some("hash1".into()),
            registered_at: now,
        };
        assert!(reg.register_notify(n1.clone()).await.unwrap());
        assert!(!reg.register_notify(n1).await.unwrap());
        assert!(
            reg.register_notify(NotifyRegistration {
                service: svc2.clone(),
                endpoint: "https://idx2.example.com".into(),
                token_hash: None,
                registered_at: now,
            })
            .await
            .unwrap()
        );
        assert_eq!(reg.list_notify_targets(None).await.unwrap().len(), 2);
        assert_eq!(reg.list_notify_targets(Some(&svc1)).await.unwrap().len(), 1);

        // 5. Owner storage byte aggregation across repos + cleanup on delete.
        let r1 = mk_repo("did:plc:stor1", alice.as_str(), "one", "one");
        let r2 = mk_repo("did:plc:stor2", alice.as_str(), "two", "two");
        reg.register_repo(r1.clone()).await.unwrap();
        reg.register_repo(r2.clone()).await.unwrap();
        reg.update_repo_storage_bytes(&r1.did, 1_500).await.unwrap();
        reg.update_repo_storage_bytes(&r2.did, 2_500).await.unwrap();
        assert_eq!(reg.owner_storage_bytes(&alice).await.unwrap(), 4_000);
        reg.delete_repo(&r1.did).await.unwrap();
        assert_eq!(reg.owner_storage_bytes(&alice).await.unwrap(), 2_500);
    }

    #[tokio::test]
    async fn registry_persists_monotonic_lease_version_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let reg = SqliteRegistryStore::open(dir.path()).unwrap();

        // First read initializes from `initial_floor`.
        let v0 = reg
            .current_lease_version(0, 1_700_000_000_000_000)
            .await
            .unwrap();
        assert_eq!(v0, 1_700_000_000_000_000);

        // Steady-state reads ignore a higher `initial_floor` when `min_floor <=
        // current`.
        assert_eq!(
            reg.current_lease_version(0, v0 + 999_999).await.unwrap(),
            v0
        );

        // Upgrade path: higher `min_floor` raises and persists the version.
        let v_raised = reg.current_lease_version(v0 + 50, 1).await.unwrap();
        assert_eq!(v_raised, v0 + 50);

        // Monotonic advance steps by at least +1 and honors `min_version`.
        let v_step = reg.advance_lease_version(1).await.unwrap();
        assert_eq!(v_step, v_raised + 1);
        let v_jump = reg.advance_lease_version(v_step + 500).await.unwrap();
        assert_eq!(v_jump, v_step + 500);

        // Reopen from disk to confirm `knot_lease_version` persisted cleanly.
        drop(reg);
        let reopened = SqliteRegistryStore::open(dir.path()).unwrap();
        assert_eq!(reopened.current_lease_version(0, 1).await.unwrap(), v_jump);
        assert_eq!(reopened.advance_lease_version(1).await.unwrap(), v_jump + 1);
    }

    #[tokio::test]
    async fn registry_live_v1_to_v2_migration_preserves_repos_and_enables_lease_version() {
        use crate::storage::sqlite_util::apply_migrations;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("registry.sqlite");
        let existing = mk_repo("did:plc:v1regrepo", "did:plc:alice", "legacy", "Legacy");

        // Seed a v1-only registry database (`0001_init.sql` only).
        {
            let mut conn = Connection::open(&db_path).unwrap();
            apply_migrations(&mut conn, &[REGISTRY_MIGRATIONS[0]]).unwrap();
            conn.execute(
                "INSERT INTO repos (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) \
                 VALUES (?1, ?2, ?3, ?4, 'sha1', 'public', 'anyone', 'main', NULL, 1000)",
                params![
                    existing.did.as_str(),
                    existing.owner.as_str(),
                    existing.rkey.as_str(),
                    existing.name.as_str(),
                ],
            )
            .unwrap();
        }

        // Opening via `SqliteRegistryStore::open` upgrades v1 -> v2 in place.
        let reg = SqliteRegistryStore::open(dir.path()).unwrap();
        let loaded = reg.get_repo(&existing.did).await.unwrap().unwrap();
        assert_eq!(loaded.name, existing.name);

        let v1 = reg.current_lease_version(0, 42).await.unwrap();
        assert_eq!(v1, 42);
        assert_eq!(reg.advance_lease_version(1).await.unwrap(), 43);

        let conn = Connection::open(&db_path).unwrap();
        let versions: Vec<i64> = {
            let mut stmt = conn
                .prepare("SELECT version FROM _schema_migrations ORDER BY version ASC")
                .unwrap();
            stmt.query_map([], |r| r.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        assert_eq!(versions, vec![1, 2]);
    }
}
