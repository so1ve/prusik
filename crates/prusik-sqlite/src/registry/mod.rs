//! Knot-wide repository directory, deleted DID tombstones, knot-level JTI
//! replay guard, governance (invites, members, blocklist), key reservations,
//! notify webhook targets, owner storage accounting, and knot lease version.

pub mod rpc;

use prusik_macros::FromRow;
use prusik_ports::{
    BlockRecord, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord, NotifyRegistration,
    PortError, RepoListPage, RepoPatch,
};
use prusik_types::{AccountDid, RepoDid, ServiceDid, UnixSeconds};

use crate::migrations::REGISTRY_MIGRATIONS;
use crate::session::{
    FromRow, JtiTable, SqlExt, SqlParam, SqlRow, SqlSession, admit_jti_in_table, apply_migrations,
    clamping_u64, sat_i64,
};

#[derive(FromRow)]
struct KeyReservationRow {
    #[row(from_str)]
    repo_did: RepoDid,
    #[row(from_str)]
    owner: AccountDid,
    #[row(map(from = "i64", with = "UnixSeconds::new"))]
    expires_at: UnixSeconds,
}

impl From<KeyReservationRow> for KeyReservation {
    fn from(row: KeyReservationRow) -> Self {
        Self {
            repo_did: row.repo_did,
            owner: row.owner,
            expires_at: row.expires_at,
        }
    }
}

impl FromRow for KeyReservation {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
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
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        NotifyRegistrationRow::from_row(row).map(Self::from)
    }
}

/// Applies canonical registry schema migrations (`sql/registry/`).
pub fn migrate_registry<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
) -> Result<(), PortError> {
    apply_migrations(session, REGISTRY_MIGRATIONS, now_secs)
}

pub fn get_repo<S: SqlSession + ?Sized>(
    session: &S,
    did: &RepoDid,
) -> Result<Option<HostedRepo>, PortError> {
    session.fetch_opt(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at \
         FROM repos WHERE did = ?",
        &[SqlParam::Text(did.as_str())],
    )
}

pub fn get_repo_by_name<S: SqlSession + ?Sized>(
    session: &S,
    owner: &AccountDid,
    name_or_rkey: &str,
) -> Result<Option<HostedRepo>, PortError> {
    let needle = SqlParam::Text(name_or_rkey);
    session.fetch_opt(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at \
         FROM repos \
         WHERE owner = ? AND (rkey = ? OR lower(rkey) = lower(?) OR name = ?) \
         ORDER BY CASE WHEN rkey = ? THEN 0 WHEN lower(rkey) = lower(?) THEN 1 ELSE 2 END \
         LIMIT 1",
        &[
            SqlParam::Text(owner.as_str()),
            needle,
            needle,
            needle,
            needle,
            needle,
        ],
    )
}

pub fn list_repos<S: SqlSession + ?Sized>(
    session: &S,
    cursor: Option<&str>,
    limit: u32,
) -> Result<RepoListPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let cursor_param = SqlParam::from(cursor);
    let mut repos = session.fetch_all::<HostedRepo>(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at \
         FROM repos WHERE (? IS NULL OR did > ?) ORDER BY did ASC LIMIT ?",
        &[
            cursor_param,
            cursor_param,
            SqlParam::Int(i64::from(limit.max(1)) + 1),
        ],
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
}

pub fn register_repo<S: SqlSession + ?Sized>(
    session: &S,
    repo: &HostedRepo,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        let was_deleted = tx.fetch_one::<bool>(
            "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?)",
            &[SqlParam::Text(repo.did.as_str())],
        )?;
        if was_deleted {
            return Err(PortError::AlreadyExists(format!(
                "repository DID {} was deleted and cannot be reused",
                repo.did
            )));
        }
        tx.exec(
            "INSERT INTO repos \
             (did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                SqlParam::Text(repo.did.as_str()),
                SqlParam::Text(repo.owner.as_str()),
                SqlParam::Text(repo.rkey.as_str()),
                SqlParam::Text(repo.name.as_str()),
                SqlParam::Text(repo.object_format.as_str()),
                SqlParam::Text(repo.visibility.as_str()),
                SqlParam::Text(repo.contribution_policy.as_str()),
                SqlParam::Text(repo.default_branch.as_str()),
                SqlParam::from(repo.description.as_deref()),
                SqlParam::Int(repo.created_at_secs),
            ],
        )?;
        Ok(())
    })
}

pub fn update_repo<S: SqlSession + ?Sized>(
    session: &S,
    did: &RepoDid,
    patch: RepoPatch,
) -> Result<HostedRepo, PortError> {
    session.transaction(|tx| {
        let mut current = get_repo(tx, did)?
            .ok_or_else(|| PortError::NotFound(did.as_str().to_owned()))?;
        current.apply_patch(patch);
        tx.exec(
            "UPDATE repos \
             SET name = ?, rkey = ?, default_branch = ?, visibility = ?, contribution_policy = ?, description = ? \
             WHERE did = ?",
            &[
                SqlParam::Text(current.name.as_str()),
                SqlParam::Text(current.rkey.as_str()),
                SqlParam::Text(current.default_branch.as_str()),
                SqlParam::Text(current.visibility.as_str()),
                SqlParam::Text(current.contribution_policy.as_str()),
                SqlParam::from(current.description.as_deref()),
                SqlParam::Text(did.as_str()),
            ],
        )?;
        Ok(current)
    })
}

pub fn delete_repo<S: SqlSession + ?Sized>(
    session: &S,
    did: &RepoDid,
    now_secs: i64,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        let deleted = tx.fetch_opt::<i64>(
            "DELETE FROM repos WHERE did = ? RETURNING 1",
            &[SqlParam::Text(did.as_str())],
        )?;
        if deleted.is_some() {
            tx.exec(
                "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?, ?)",
                &[SqlParam::Text(did.as_str()), SqlParam::Int(now_secs)],
            )?;
        }
        tx.exec(
            "DELETE FROM repo_storage_usage WHERE repo_did = ?",
            &[SqlParam::Text(did.as_str())],
        )?;
        Ok(())
    })
}

pub fn unregister_repo<S: SqlSession + ?Sized>(
    session: &S,
    did: &RepoDid,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        tx.exec(
            "DELETE FROM repos WHERE did = ?",
            &[SqlParam::Text(did.as_str())],
        )?;
        tx.exec(
            "DELETE FROM repo_storage_usage WHERE repo_did = ?",
            &[SqlParam::Text(did.as_str())],
        )?;
        Ok(())
    })
}

pub fn is_deleted<S: SqlSession + ?Sized>(session: &S, did: &RepoDid) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?)",
        &[SqlParam::Text(did.as_str())],
    )
}

pub fn admit_knot_jti<S: SqlSession + ?Sized>(
    session: &S,
    issuer: &AccountDid,
    jti: &str,
    expires_micros: u64,
    now_micros: u64,
) -> Result<bool, PortError> {
    session.transaction(|tx| {
        admit_jti_in_table(tx, JtiTable::Knot, issuer, jti, expires_micros, now_micros)
    })
}

pub fn create_invite_code<S: SqlSession + ?Sized>(
    session: &S,
    record: &InviteCodeRecord,
) -> Result<(), PortError> {
    session.exec(
        "INSERT INTO invite_codes (code, created_by, created_at, expires_at, max_uses, uses, revoked) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&record.code),
            SqlParam::Text(record.created_by.as_str()),
            SqlParam::Int(record.created_at.get()),
            SqlParam::from(record.expires_at.map(UnixSeconds::get)),
            SqlParam::Int(i64::from(record.max_uses)),
            SqlParam::Int(i64::from(record.uses)),
            SqlParam::from(record.revoked),
        ],
    )?;
    Ok(())
}

pub fn redeem_invite_code<S: SqlSession + ?Sized>(
    session: &S,
    code: &str,
    redeemed_by: &AccountDid,
    now: UnixSeconds,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        let Some(created_by) = tx.fetch_opt::<String>(
            "UPDATE invite_codes SET uses = uses + 1 \
             WHERE code = ? AND revoked = 0 AND uses < max_uses \
               AND (expires_at IS NULL OR expires_at > ?) \
             RETURNING created_by",
            &[SqlParam::Text(code), SqlParam::Int(now.get())],
        )?
        else {
            return Err(PortError::NotFound(
                "invite code not found, expired, revoked, or exhausted".to_owned(),
            ));
        };
        tx.exec(
            "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
            &[
                SqlParam::Text(redeemed_by.as_str()),
                SqlParam::Text(&created_by),
                SqlParam::Int(now.get()),
            ],
        )?;
        Ok(())
    })
}

pub fn add_member<S: SqlSession + ?Sized>(
    session: &S,
    member: &MemberRecord,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?, ?, ?)",
        &[
            SqlParam::Text(member.did.as_str()),
            SqlParam::from(member.invited_by.as_ref().map(AccountDid::as_str)),
            SqlParam::Int(member.created_at.get()),
        ],
    )?;
    Ok(())
}

pub fn remove_member<S: SqlSession + ?Sized>(
    session: &S,
    did: &AccountDid,
) -> Result<(), PortError> {
    session.exec(
        "DELETE FROM members WHERE did = ?",
        &[SqlParam::Text(did.as_str())],
    )?;
    Ok(())
}

pub fn is_member<S: SqlSession + ?Sized>(session: &S, did: &AccountDid) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM members WHERE did = ?)",
        &[SqlParam::Text(did.as_str())],
    )
}

pub fn block_account<S: SqlSession + ?Sized>(
    session: &S,
    record: &BlockRecord,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR REPLACE INTO blocked_accounts (did, reason, created_at) VALUES (?, ?, ?)",
        &[
            SqlParam::Text(record.did.as_str()),
            SqlParam::from(record.reason.as_deref()),
            SqlParam::Int(record.created_at.get()),
        ],
    )?;
    Ok(())
}

pub fn unblock_account<S: SqlSession + ?Sized>(
    session: &S,
    did: &AccountDid,
) -> Result<(), PortError> {
    session.exec(
        "DELETE FROM blocked_accounts WHERE did = ?",
        &[SqlParam::Text(did.as_str())],
    )?;
    Ok(())
}

pub fn is_blocked<S: SqlSession + ?Sized>(
    session: &S,
    did: &AccountDid,
) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM blocked_accounts WHERE did = ?)",
        &[SqlParam::Text(did.as_str())],
    )
}

pub fn put_reservation<S: SqlSession + ?Sized>(
    session: &S,
    reservation: &KeyReservation,
    now: UnixSeconds,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        tx.exec(
            "DELETE FROM key_reservations WHERE expires_at <= ?",
            &[SqlParam::Int(now.get())],
        )?;
        let existing_owner = tx.fetch_opt::<String>(
            "SELECT owner FROM key_reservations WHERE repo_did = ?",
            &[SqlParam::Text(reservation.repo_did.as_str())],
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
            "INSERT OR REPLACE INTO key_reservations (repo_did, owner, rkey, signing_key_multibase, expires_at) \
             VALUES (?, ?, '', '', ?)",
            &[
                SqlParam::Text(reservation.repo_did.as_str()),
                SqlParam::Text(reservation.owner.as_str()),
                SqlParam::Int(reservation.expires_at.get()),
            ],
        )?;
        Ok(())
    })
}

pub fn take_reservation<S: SqlSession + ?Sized>(
    session: &S,
    repo_did: &RepoDid,
    owner: &AccountDid,
    now: UnixSeconds,
) -> Result<Option<KeyReservation>, PortError> {
    session.fetch_opt(
        "DELETE FROM key_reservations \
         WHERE repo_did = ? AND owner = ? AND expires_at > ? \
         RETURNING repo_did, owner, expires_at",
        &[
            SqlParam::Text(repo_did.as_str()),
            SqlParam::Text(owner.as_str()),
            SqlParam::Int(now.get()),
        ],
    )
}

pub fn get_reservation<S: SqlSession + ?Sized>(
    session: &S,
    repo_did: &RepoDid,
    now: UnixSeconds,
) -> Result<Option<KeyReservation>, PortError> {
    session.fetch_opt(
        "SELECT repo_did, owner, expires_at FROM key_reservations WHERE repo_did = ? AND expires_at > ?",
        &[SqlParam::Text(repo_did.as_str()), SqlParam::Int(now.get())],
    )
}

pub fn register_notify<S: SqlSession + ?Sized>(
    session: &S,
    registration: &NotifyRegistration,
) -> Result<bool, PortError> {
    let changed = session.fetch_opt::<i64>(
        "INSERT INTO notify_targets (service, endpoint, token_hash, registered_at) \
         VALUES (?, ?, ?, ?) \
         ON CONFLICT(service, endpoint) DO UPDATE SET \
             token_hash = excluded.token_hash, \
             registered_at = excluded.registered_at \
         WHERE notify_targets.token_hash IS NOT excluded.token_hash \
         RETURNING 1",
        &[
            SqlParam::Text(registration.service.as_str()),
            SqlParam::Text(&registration.endpoint),
            SqlParam::from(registration.token_hash.as_deref()),
            SqlParam::Int(registration.registered_at.get()),
        ],
    )?;
    Ok(changed.is_some())
}

pub fn list_notify_targets<S: SqlSession + ?Sized>(
    session: &S,
    service: &str,
) -> Result<Vec<NotifyRegistration>, PortError> {
    session.fetch_all(
        "SELECT service, endpoint, token_hash, registered_at \
         FROM notify_targets WHERE service = ? \
         ORDER BY registered_at ASC, endpoint ASC",
        &[SqlParam::Text(service)],
    )
}

pub fn owner_storage_bytes<S: SqlSession + ?Sized>(
    session: &S,
    owner: &AccountDid,
) -> Result<u64, PortError> {
    let total = session.fetch_one::<i64>(
        "SELECT COALESCE(SUM(u.total_bytes), 0) \
         FROM repos r \
         JOIN repo_storage_usage u ON u.repo_did = r.did \
         WHERE r.owner = ?",
        &[SqlParam::Text(owner.as_str())],
    )?;
    Ok(clamping_u64(total))
}

pub fn update_repo_storage_bytes<S: SqlSession + ?Sized>(
    session: &S,
    repo: &RepoDid,
    total_bytes: u64,
    now_secs: i64,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?, ?, ?)",
        &[
            SqlParam::Text(repo.as_str()),
            SqlParam::Int(sat_i64(total_bytes)),
            SqlParam::Int(now_secs),
        ],
    )?;
    Ok(())
}

pub fn current_lease_version<S: SqlSession + ?Sized>(
    session: &S,
    min_floor: u64,
    initial_floor: u64,
) -> Result<u64, PortError> {
    let existing =
        session.fetch_opt::<i64>("SELECT version FROM knot_lease_version WHERE id = 1", &[])?;
    if let Some(raw) = existing {
        let current = raw.max(1) as u64;
        if current >= min_floor {
            return Ok(current);
        }
    }

    let init_v = initial_floor.max(min_floor).max(1);
    let out = session.fetch_one::<i64>(
        "INSERT INTO knot_lease_version (id, version) VALUES (1, ?) \
         ON CONFLICT(id) DO UPDATE SET version = MAX(1, knot_lease_version.version, ?) \
         RETURNING version",
        &[
            SqlParam::Int(sat_i64(init_v)),
            SqlParam::Int(sat_i64(min_floor)),
        ],
    )?;

    Ok(out.max(1) as u64)
}

pub fn advance_lease_version<S: SqlSession + ?Sized>(
    session: &S,
    min_version: u64,
) -> Result<u64, PortError> {
    let floor = min_version.max(1);
    let next = session.fetch_one::<i64>(
        "INSERT INTO knot_lease_version (id, version) VALUES (1, ?) \
         ON CONFLICT(id) DO UPDATE SET version = MAX(MAX(0, knot_lease_version.version) + 1, excluded.version) \
         RETURNING version",
        &[SqlParam::Int(sat_i64(floor))],
    )?;

    Ok(next.max(1) as u64)
}

#[cfg(test)]
mod tests;
