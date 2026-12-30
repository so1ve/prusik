use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_macros::FromRow;
use prusik_ports::{
    BlockRecord, Clock, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch, portable_async_trait,
};
use prusik_types::{AccountDid, RepoDid, RepoRkey, ServiceDid, UnixSeconds};
use rusqlite::{Connection, TransactionBehavior, params};

use super::sqlite_util::{
    FromRow, Row, SqliteExt, clamping_u32, clamping_u64, map_sql, open_sqlite, spawn_db,
};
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

    async fn with_db<T, F>(&self, f: F) -> Result<T, PortError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
    {
        spawn_db(Arc::clone(&self.conn), f).await
    }
}

fn get_repo_conn(conn: &Connection, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
    conn.fetch_opt(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE did = ?1",
        params![did.as_str()],
    )
}

#[derive(FromRow)]
struct InviteCodeRow {
    code: String,
    #[row(from_str)]
    created_by: AccountDid,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    created_at: UnixSeconds,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    expires_at: Option<UnixSeconds>,
    #[row(map(from = "i64", with = "clamping_u32"))]
    max_uses: u32,
    #[row(map(from = "i64", with = "clamping_u32"))]
    uses: u32,
    #[row(bool_int)]
    revoked: bool,
}

impl From<InviteCodeRow> for InviteCodeRecord {
    fn from(row: InviteCodeRow) -> Self {
        Self {
            code: row.code,
            created_by: row.created_by,
            created_at: row.created_at,
            expires_at: row.expires_at,
            max_uses: row.max_uses,
            uses: row.uses,
            revoked: row.revoked,
        }
    }
}

impl FromRow for InviteCodeRecord {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        InviteCodeRow::from_row(row).map(Self::from)
    }
}

#[derive(FromRow)]
struct KeyReservationRow {
    #[row(from_str)]
    repo_did: RepoDid,
    #[row(from_str)]
    owner: AccountDid,
    #[row(from_str)]
    rkey: RepoRkey,
    signing_key_multibase: String,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    expires_at: UnixSeconds,
}

impl From<KeyReservationRow> for KeyReservation {
    fn from(row: KeyReservationRow) -> Self {
        Self {
            repo_did: row.repo_did,
            owner: row.owner,
            rkey: row.rkey,
            signing_key_multibase: row.signing_key_multibase,
            expires_at: row.expires_at,
        }
    }
}

impl FromRow for KeyReservation {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        KeyReservationRow::from_row(row).map(Self::from)
    }
}

#[derive(FromRow)]
struct NotifyRegistrationRow {
    #[row(from_str)]
    service: ServiceDid,
    endpoint: String,
    token_hash: Option<String>,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    registered_at: UnixSeconds,
}

impl From<NotifyRegistrationRow> for NotifyRegistration {
    fn from(row: NotifyRegistrationRow) -> Self {
        Self {
            service: row.service,
            endpoint: row.endpoint,
            token_hash: row.token_hash,
            registered_at: row.registered_at,
        }
    }
}

impl FromRow for NotifyRegistration {
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        NotifyRegistrationRow::from_row(row).map(Self::from)
    }
}

#[portable_async_trait]
impl RegistryStore for SqliteRegistryStore {
    async fn get_repo(&self, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
        let did = did.clone();
        self.with_db(move |conn| get_repo_conn(conn, &did)).await
    }

    async fn get_repo_by_name(
        &self,
        owner: &AccountDid,
        name_or_rkey: &str,
    ) -> Result<Option<HostedRepo>, PortError> {
        let owner = owner.clone();
        let needle = name_or_rkey.to_owned();
        self.with_db(move |conn| {
            // Exact rkey first, then case-insensitive rkey, then exact repo name
            conn.fetch_opt(
                "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE owner = ?1 AND (rkey = ?2 OR lower(rkey) = lower(?2) OR name = ?2) ORDER BY CASE WHEN rkey = ?2 THEN 0 WHEN lower(rkey) = lower(?2) THEN 1 ELSE 2 END LIMIT 1",
                params![owner.as_str(), &needle],
            )
        })
        .await
    }

    async fn list_repos(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<RepoListPage, PortError> {
        let cursor = cursor.map(str::to_owned);
        self.with_db(move |conn| {
            let limit_usize = limit.max(1) as usize;
            let mut repos = conn.fetch_all::<HostedRepo>(
                "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE (?1 IS NULL OR did > ?1) ORDER BY did ASC LIMIT ?2",
                params![cursor.as_deref(), (limit_usize + 1) as i64],
            )?;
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
        .await
    }

    async fn register_repo(&self, repo: HostedRepo) -> Result<(), PortError> {
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let was_deleted = tx.fetch_one::<bool>(
                "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?1)",
                params![repo.did.as_str()],
            )?;
            if was_deleted {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} was deleted and cannot be reused",
                    repo.did
                )));
            }
            tx.exec(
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
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
        .await
    }

    async fn update_repo(&self, did: &RepoDid, patch: RepoPatch) -> Result<HostedRepo, PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let mut current = get_repo_conn(&tx, &did)?
                .ok_or_else(|| PortError::NotFound(did.as_str().to_owned()))?;
            current.apply_patch(patch);
            tx.exec(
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
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(current)
        })
        .await
    }

    async fn delete_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let deleted = tx.exec("DELETE FROM repos WHERE did = ?1", params![did.as_str()])?;
            if deleted > 0 {
                tx.exec(
                    "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?1, ?2)",
                    params![did.as_str(), SystemClock.now_unix_seconds()],
                )?;
            }
            tx.exec(
                "DELETE FROM repo_storage_usage WHERE repo_did = ?1",
                params![did.as_str()],
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
        .await
    }

    async fn unregister_repo(&self, did: &RepoDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            tx.exec("DELETE FROM repos WHERE did = ?1", params![did.as_str()])?;
            tx.exec(
                "DELETE FROM repo_storage_usage WHERE repo_did = ?1",
                params![did.as_str()],
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
        .await
    }

    async fn is_deleted(&self, did: &RepoDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.fetch_one(
                "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?1)",
                params![did.as_str()],
            )
        })
        .await
    }

    async fn admit_knot_jti(
        &self,
        issuer: &AccountDid,
        jti: &str,
        expires_micros: u64,
    ) -> Result<bool, PortError> {
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let now = SystemClock.now_unix_micros() as i64;
            tx.exec(
                "DELETE FROM knot_jti WHERE expires_micros <= ?1",
                params![now],
            )?;
            let inserted = tx.exec(
                "INSERT OR IGNORE INTO knot_jti (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
                params![issuer.as_str(), &jti, expires_micros as i64],
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(inserted == 1)
        })
        .await
    }

    async fn create_invite_code(&self, record: InviteCodeRecord) -> Result<(), PortError> {
        self.with_db(move |conn| {
            conn.exec(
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
            )?;

            Ok(())
        })
        .await
    }

    async fn redeem_invite_code(
        &self,
        code: &str,
        redeemed_by: &AccountDid,
        now: UnixSeconds,
    ) -> Result<InviteCodeRecord, PortError> {
        let code = code.to_owned();
        let redeemed_by = redeemed_by.clone();
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let Some(record) = tx.fetch_opt::<InviteCodeRecord>(
                "UPDATE invite_codes SET uses = uses + 1 \
                 WHERE code = ?1 AND revoked = 0 AND uses < max_uses \
                   AND (expires_at IS NULL OR expires_at > ?2) \
                 RETURNING code, created_by, created_at, expires_at, max_uses, uses, revoked",
                params![&code, now.get()],
            )?
            else {
                return Err(PortError::NotFound(
                    "invite code not found, expired, revoked, or exhausted".into(),
                ));
            };
            tx.exec(
                "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?1, ?2, ?3)",
                params![redeemed_by.as_str(), record.created_by.as_str(), now.get()],
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(record)
        })
        .await
    }

    async fn add_member(&self, member: MemberRecord) -> Result<(), PortError> {
        self.with_db(move |conn| {
            conn.exec(
                "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?1, ?2, ?3)",
                params![
                    member.did.as_str(),
                    member.invited_by.as_ref().map(AccountDid::as_str),
                    member.created_at.get(),
                ],
            )?;

            Ok(())
        })
        .await
    }

    async fn remove_member(&self, did: &AccountDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.exec("DELETE FROM members WHERE did = ?1", params![did.as_str()])?;

            Ok(())
        })
        .await
    }

    async fn is_member(&self, did: &AccountDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.fetch_one(
                "SELECT EXISTS(SELECT 1 FROM members WHERE did = ?1)",
                params![did.as_str()],
            )
        })
        .await
    }

    async fn block_account(&self, record: BlockRecord) -> Result<(), PortError> {
        self.with_db(move |conn| {
            conn.exec(
                "INSERT OR REPLACE INTO blocked_accounts (did, reason, created_at) VALUES (?1, ?2, ?3)",
                params![
                    record.did.as_str(),
                    record.reason.as_deref(),
                    record.created_at.get(),
                ],
            )?;

            Ok(())
        })
        .await
    }

    async fn unblock_account(&self, did: &AccountDid) -> Result<(), PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.exec(
                "DELETE FROM blocked_accounts WHERE did = ?1",
                params![did.as_str()],
            )?;

            Ok(())
        })
        .await
    }

    async fn is_blocked(&self, did: &AccountDid) -> Result<bool, PortError> {
        let did = did.clone();
        self.with_db(move |conn| {
            conn.fetch_one(
                "SELECT EXISTS(SELECT 1 FROM blocked_accounts WHERE did = ?1)",
                params![did.as_str()],
            )
        })
        .await
    }

    async fn put_reservation(
        &self,
        reservation: KeyReservation,
        now: UnixSeconds,
    ) -> Result<(), PortError> {
        self.with_db(move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            tx.exec(
                "DELETE FROM key_reservations WHERE expires_at <= ?1",
                params![now.get()],
            )?;
            let existing_owner = tx.fetch_opt::<String>(
                "SELECT owner FROM key_reservations WHERE repo_did = ?1",
                params![reservation.repo_did.as_str()],
            )?;
            if let Some(existing_owner) = existing_owner
                && existing_owner != reservation.owner.as_str()
            {
                return Err(PortError::AlreadyExists(format!(
                    "repository DID {} is already reserved",
                    reservation.repo_did
                )));
            }
            tx.exec(
                "INSERT OR REPLACE INTO key_reservations (repo_did, owner, rkey, signing_key_multibase, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    reservation.repo_did.as_str(),
                    reservation.owner.as_str(),
                    reservation.rkey.as_str(),
                    &reservation.signing_key_multibase,
                    reservation.expires_at.get(),
                ],
            )?;
            tx.commit().map_err(map_sql)?;

            Ok(())
        })
        .await
    }

    async fn take_reservation(
        &self,
        repo_did: &RepoDid,
        owner: &AccountDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let repo_did = repo_did.clone();
        let owner = owner.clone();
        self.with_db(move |conn| {
            conn.fetch_opt(
                "DELETE FROM key_reservations \
                 WHERE repo_did = ?1 AND owner = ?2 AND expires_at > ?3 \
                 RETURNING repo_did, owner, rkey, signing_key_multibase, expires_at",
                params![repo_did.as_str(), owner.as_str(), now.get()],
            )
        })
        .await
    }

    async fn get_reservation(
        &self,
        repo_did: &RepoDid,
        now: UnixSeconds,
    ) -> Result<Option<KeyReservation>, PortError> {
        let repo_did = repo_did.clone();
        self.with_db(move |conn| {
            conn.fetch_opt(
                "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at \
                 FROM key_reservations WHERE repo_did = ?1 AND expires_at > ?2",
                params![repo_did.as_str(), now.get()],
            )
        })
        .await
    }

    async fn register_notify(&self, registration: NotifyRegistration) -> Result<bool, PortError> {
        self.with_db(move |conn| {
            let changed = conn.fetch_opt::<i64>(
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
            )?;

            Ok(changed.is_some())
        })
        .await
    }

    async fn list_notify_targets(
        &self,
        service: Option<&ServiceDid>,
    ) -> Result<Vec<NotifyRegistration>, PortError> {
        let service = service.cloned();
        self.with_db(move |conn| {
            conn.fetch_all(
                "SELECT service, endpoint, token_hash, registered_at \
                 FROM notify_targets \
                 WHERE (?1 IS NULL OR service = ?1) \
                 ORDER BY service ASC, registered_at ASC, endpoint ASC",
                params![service.as_ref().map(ServiceDid::as_str)],
            )
        })
        .await
    }

    async fn owner_storage_bytes(&self, owner: &AccountDid) -> Result<u64, PortError> {
        let owner = owner.clone();
        self.with_db(move |conn| {
            let total = conn.fetch_one::<i64>(
                "SELECT COALESCE(SUM(u.total_bytes), 0) \
                 FROM repos r \
                 JOIN repo_storage_usage u ON u.repo_did = r.did \
                 WHERE r.owner = ?1",
                params![owner.as_str()],
            )?;

            Ok(clamping_u64(total))
        })
        .await
    }

    async fn update_repo_storage_bytes(
        &self,
        repo: &RepoDid,
        total_bytes: u64,
    ) -> Result<(), PortError> {
        let repo = repo.clone();
        self.with_db(move |conn| {
            conn.exec(
                "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?1, ?2, ?3)",
                params![
                    repo.as_str(),
                    total_bytes as i64,
                    SystemClock.now_unix_seconds()
                ],
            )?;

            Ok(())
        })
        .await
    }

    async fn current_lease_version(
        &self,
        min_floor: u64,
        initial_floor: u64,
    ) -> Result<u64, PortError> {
        self.with_db(move |conn| {
            let existing =
                conn.fetch_opt::<i64>("SELECT version FROM knot_lease_version WHERE id = 1", [])?;
            if let Some(raw) = existing {
                let current = raw.max(1) as u64;
                if current >= min_floor {
                    return Ok(current);
                }
            }

            let init_v = initial_floor.max(min_floor).max(1);
            let out = conn.fetch_one::<i64>(
                "INSERT INTO knot_lease_version (id, version) VALUES (1, ?1) \
                 ON CONFLICT(id) DO UPDATE SET version = MAX(1, knot_lease_version.version, ?2) \
                 RETURNING version",
                params![init_v as i64, min_floor as i64],
            )?;

            Ok(out.max(1) as u64)
        })
        .await
    }

    async fn advance_lease_version(&self, min_version: u64) -> Result<u64, PortError> {
        self.with_db(move |conn| {
            let floor = min_version.max(1);
            let next = conn.fetch_one::<i64>(
                "INSERT INTO knot_lease_version (id, version) VALUES (1, ?1) \
                 ON CONFLICT(id) DO UPDATE SET version = MAX(MAX(0, knot_lease_version.version) + 1, excluded.version) \
                 RETURNING version",
                params![floor as i64],
            )?;

            Ok(next.max(1) as u64)
        })
        .await
    }
}

#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;
