use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use prusik_ports::{
    BlockRecord, BoxFuture, HostedRepo, InviteCodeRecord, KeyReservation, MemberRecord,
    NotifyRegistration, PortError, RegistryStore, RepoListPage, RepoPatch,
};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, RepoDid, RepoName, RepoRkey,
    ServiceDid, UnixSeconds, Visibility,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

const REGISTRY_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS repos (
    did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL CHECK (object_format IN ('sha1', 'sha256')),
    visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    contribution_policy TEXT NOT NULL DEFAULT 'anyone' CHECK (contribution_policy IN ('anyone', 'collaborators', 'members')),
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE(owner, rkey)
);
CREATE INDEX IF NOT EXISTS repos_owner_name ON repos (owner, name);

CREATE TABLE IF NOT EXISTS deleted_repos (
    did TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS knot_jti_seen (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    max_uses INTEGER NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS members (
    did TEXT PRIMARY KEY,
    invited_by TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_accounts (
    did TEXT PRIMARY KEY,
    reason TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS key_reservations (
    repo_did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    signing_key_multibase TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_targets (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token_hash TEXT,
    registered_at INTEGER NOT NULL,
    PRIMARY KEY (service, endpoint)
);

CREATE TABLE IF NOT EXISTS repo_storage_usage (
    repo_did TEXT PRIMARY KEY,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
"#;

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
        let path = dir.join("registry.sqlite");
        let conn = Connection::open(&path).map_err(map_sql)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(map_sql)?;
        conn.pragma_update(None, "busy_timeout", 5000i64)
            .map_err(map_sql)?;
        conn.execute_batch(REGISTRY_SCHEMA).map_err(map_sql)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Creates an in-memory registry store for tests.
    pub fn in_memory() -> Result<Self, PortError> {
        let conn = Connection::open_in_memory().map_err(map_sql)?;
        conn.execute_batch(REGISTRY_SCHEMA).map_err(map_sql)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }
}

fn map_sql(err: rusqlite::Error) -> PortError {
    match err {
        rusqlite::Error::SqliteFailure(e, msg)
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            PortError::AlreadyExists(msg.unwrap_or_else(|| e.to_string()))
        }
        other => PortError::Internal(format!("sqlite registry error: {other}")),
    }
}

async fn spawn_db<T, F>(conn: Arc<Mutex<Connection>>, f: F) -> Result<T, PortError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking registry task panicked: {e}")))?
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn now_unix_micros() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

fn parse_repo_row(row: &rusqlite::Row<'_>) -> Result<HostedRepo, PortError> {
    let did: String = row.get(0).map_err(map_sql)?;
    let owner: String = row.get(1).map_err(map_sql)?;
    let rkey: String = row.get(2).map_err(map_sql)?;
    let name: String = row.get(3).map_err(map_sql)?;
    let fmt: String = row.get(4).map_err(map_sql)?;
    let vis: String = row.get(5).map_err(map_sql)?;
    let policy: String = row.get(6).map_err(map_sql)?;
    let branch: String = row.get(7).map_err(map_sql)?;
    let description: Option<String> = row.get(8).map_err(map_sql)?;
    let created_at_secs: i64 = row.get(9).map_err(map_sql)?;

    Ok(HostedRepo {
        did: RepoDid::new(did).map_err(|e| PortError::Corrupt(e.to_string()))?,
        owner: AccountDid::new(owner).map_err(|e| PortError::Corrupt(e.to_string()))?,
        rkey: RepoRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
        name: RepoName::new(name).map_err(|e| PortError::Corrupt(e.to_string()))?,
        object_format: fmt
            .parse::<ObjectFormat>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        visibility: vis
            .parse::<Visibility>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        contribution_policy: match policy.as_str() {
            "anyone" => ContributionPolicy::Anyone,
            "collaborators" => ContributionPolicy::Collaborators,
            "members" => ContributionPolicy::Members,
            other => {
                return Err(PortError::Corrupt(format!(
                    "bad contribution_policy {other}"
                )));
            }
        },
        default_branch: BranchName::new(branch).map_err(|e| PortError::Corrupt(e.to_string()))?,
        description,
        created_at_secs,
    })
}

fn get_repo_tx(tx: &Transaction<'_>, did: &RepoDid) -> Result<Option<HostedRepo>, PortError> {
    tx.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE did = ?1",
        params![did.as_str()],
        |row| Ok(parse_repo_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

impl RegistryStore for SqliteRegistryStore {
    fn get_repo<'a>(
        &'a self,
        did: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE did = ?1",
                    params![did.as_str()],
                    |row| Ok(parse_repo_row(row)),
                )
                .optional()
                .map_err(map_sql)?
                .transpose()
            })
            .await
        })
    }

    fn get_repo_by_name<'a>(
        &'a self,
        owner: &'a AccountDid,
        name_or_rkey: &'a str,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let conn = Arc::clone(&self.conn);
        let owner = owner.clone();
        let needle = name_or_rkey.to_owned();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                // Exact rkey first, then case-insensitive rkey, then exact repo name
                let found = conn
                    .query_row(
                        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE owner = ?1 AND (rkey = ?2 OR lower(rkey) = lower(?2) OR name = ?2) ORDER BY CASE WHEN rkey = ?2 THEN 0 WHEN lower(rkey) = lower(?2) THEN 1 ELSE 2 END LIMIT 1",
                        params![owner.as_str(), &needle],
                        |row| Ok(parse_repo_row(row)),
                    )
                    .optional()
                    .map_err(map_sql)?
                    .transpose()?;
                Ok(found)
            })
            .await
        })
    }

    fn list_repos<'a>(
        &'a self,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<RepoListPage, PortError>> {
        let conn = Arc::clone(&self.conn);
        let cursor = cursor.map(str::to_owned);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let limit_usize = limit.max(1) as usize;
                let mut stmt = conn
                    .prepare(
                        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repos WHERE (?1 IS NULL OR did > ?1) ORDER BY did ASC LIMIT ?2",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map(params![cursor.as_deref(), (limit_usize + 1) as i64], |row| {
                        Ok(parse_repo_row(row))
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
            .await
        })
    }

    fn register_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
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
            .await
        })
    }

    fn update_repo<'a>(
        &'a self,
        did: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let mut current = get_repo_tx(&tx, &did)?
                    .ok_or_else(|| PortError::NotFound(did.as_str().to_owned()))?;
                if let Some(name) = patch.name {
                    current.name = name;
                }
                if let Some(rkey) = patch.rkey {
                    current.rkey = rkey;
                }
                if let Some(branch) = patch.default_branch {
                    current.default_branch = branch;
                }
                if let Some(vis) = patch.visibility {
                    current.visibility = vis;
                }
                if let Some(policy) = patch.contribution_policy {
                    current.contribution_policy = policy;
                }
                if let Some(desc) = patch.description {
                    current.description = desc;
                }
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
            .await
        })
    }

    fn delete_repo<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let deleted = tx
                    .execute("DELETE FROM repos WHERE did = ?1", params![did.as_str()])
                    .map_err(map_sql)?;
                if deleted > 0 {
                    tx.execute(
                        "INSERT OR REPLACE INTO deleted_repos (did, deleted_at) VALUES (?1, ?2)",
                        params![did.as_str(), now_unix_secs()],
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
            .await
        })
    }

    fn is_deleted<'a>(&'a self, did: &'a RepoDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM deleted_repos WHERE did = ?1)",
                    params![did.as_str()],
                    |row| row.get(0),
                )
                .map_err(map_sql)
            })
            .await
        })
    }

    fn admit_knot_jti<'a>(
        &'a self,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let conn = Arc::clone(&self.conn);
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let now = now_unix_micros() as i64;
                tx.execute(
                    "DELETE FROM knot_jti_seen WHERE expires_micros <= ?1",
                    params![now],
                )
                .map_err(map_sql)?;
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO knot_jti_seen (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
                        params![issuer.as_str(), &jti, expires_micros as i64],
                    )
                    .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(inserted == 1)
            })
            .await
        })
    }

    fn create_invite_code<'a>(
        &'a self,
        record: InviteCodeRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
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
            .await
        })
    }

    fn redeem_invite_code<'a>(
        &'a self,
        code: &'a str,
        redeemed_by: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<InviteCodeRecord, PortError>> {
        let conn = Arc::clone(&self.conn);
        let code = code.to_owned();
        let redeemed_by = redeemed_by.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let row = tx
                    .query_row(
                        "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked FROM invite_codes WHERE code = ?1",
                        params![&code],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, Option<i64>>(3)?,
                                row.get::<_, i64>(4)?,
                                row.get::<_, i64>(5)?,
                                row.get::<_, i64>(6)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(map_sql)?;
                let Some((code, created_by_str, created_at, expires_at, max_uses, uses, revoked)) =
                    row
                else {
                    return Err(PortError::NotFound("invite code not found".into()));
                };
                let max_uses = max_uses.max(0) as u32;
                let uses = uses.max(0) as u32;
                let revoked = revoked != 0;
                let expired = expires_at.is_some_and(|exp| exp <= now.get());
                if revoked || expired || uses >= max_uses {
                    return Err(PortError::NotFound(
                        "invite code expired, revoked, or exhausted".into(),
                    ));
                }

                let new_uses = uses.saturating_add(1);
                tx.execute(
                    "UPDATE invite_codes SET uses = ?1 WHERE code = ?2",
                    params![i64::from(new_uses), &code],
                )
                .map_err(map_sql)?;
                tx.execute(
                    "INSERT OR IGNORE INTO members (did, invited_by, created_at) VALUES (?1, ?2, ?3)",
                    params![redeemed_by.as_str(), &created_by_str, now.get()],
                )
                .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;

                Ok(InviteCodeRecord {
                    code,
                    created_by: AccountDid::new(created_by_str)
                        .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    created_at: UnixSeconds::new(created_at),
                    expires_at: expires_at.map(UnixSeconds::new),
                    max_uses,
                    uses: new_uses,
                    revoked,
                })
            })
            .await
        })
    }

    fn list_invite_codes<'a>(&'a self) -> BoxFuture<'a, Result<Vec<InviteCodeRecord>, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT code, created_by, created_at, expires_at, max_uses, uses, revoked \
                         FROM invite_codes ORDER BY created_at DESC, code ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<i64>>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, i64>(6)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (code, created_by, created_at, expires_at, max_uses, uses, revoked) =
                        item.map_err(map_sql)?;
                    out.push(InviteCodeRecord {
                        code,
                        created_by: AccountDid::new(created_by)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        created_at: UnixSeconds::new(created_at),
                        expires_at: expires_at.map(UnixSeconds::new),
                        max_uses: max_uses.max(0) as u32,
                        uses: uses.max(0) as u32,
                        revoked: revoked != 0,
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn add_member<'a>(&'a self, member: MemberRecord) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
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
            .await
        })
    }

    fn remove_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.execute("DELETE FROM members WHERE did = ?1", params![did.as_str()])
                    .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn is_member<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM members WHERE did = ?1)",
                    params![did.as_str()],
                    |row| row.get(0),
                )
                .map_err(map_sql)
            })
            .await
        })
    }

    fn list_members<'a>(&'a self) -> BoxFuture<'a, Result<Vec<MemberRecord>, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT did, invited_by, created_at FROM members ORDER BY created_at ASC, did ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (did, invited_by, created_at) = item.map_err(map_sql)?;
                    let invited_by = invited_by
                        .map(AccountDid::new)
                        .transpose()
                        .map_err(|e| PortError::Corrupt(e.to_string()))?;
                    out.push(MemberRecord {
                        did: AccountDid::new(did)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        invited_by,
                        created_at: UnixSeconds::new(created_at),
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn block_account<'a>(&'a self, record: BlockRecord) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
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
            .await
        })
    }

    fn unblock_account<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.execute(
                    "DELETE FROM blocked_accounts WHERE did = ?1",
                    params![did.as_str()],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn is_blocked<'a>(&'a self, did: &'a AccountDid) -> BoxFuture<'a, Result<bool, PortError>> {
        let conn = Arc::clone(&self.conn);
        let did = did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM blocked_accounts WHERE did = ?1)",
                    params![did.as_str()],
                    |row| row.get(0),
                )
                .map_err(map_sql)
            })
            .await
        })
    }

    fn list_blocked<'a>(&'a self) -> BoxFuture<'a, Result<Vec<BlockRecord>, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT did, reason, created_at FROM blocked_accounts ORDER BY created_at DESC, did ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (did, reason, created_at) = item.map_err(map_sql)?;
                    out.push(BlockRecord {
                        did: AccountDid::new(did)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        reason,
                        created_at: UnixSeconds::new(created_at),
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn put_reservation<'a>(
        &'a self,
        reservation: KeyReservation,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let existing: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT owner, expires_at FROM key_reservations WHERE repo_did = ?1",
                        params![reservation.repo_did.as_str()],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()
                    .map_err(map_sql)?;
                if let Some((existing_owner, existing_expires)) = existing
                    && existing_owner != reservation.owner.as_str()
                {
                    let wall_now = now_unix_secs();
                    let still_active = if reservation.expires_at.get() > wall_now {
                        existing_expires > wall_now
                    } else {
                        existing_expires > 0
                    };
                    if still_active {
                        return Err(PortError::AlreadyExists(format!(
                            "repository DID {} is already reserved",
                            reservation.repo_did
                        )));
                    }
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
            .await
        })
    }

    fn take_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        owner: &'a AccountDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let conn = Arc::clone(&self.conn);
        let repo_did = repo_did.clone();
        let owner = owner.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                tx.execute(
                    "DELETE FROM key_reservations WHERE expires_at <= ?1",
                    params![now.get()],
                )
                .map_err(map_sql)?;
                let row = tx
                    .query_row(
                        "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at FROM key_reservations WHERE repo_did = ?1",
                        params![repo_did.as_str()],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, i64>(4)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(map_sql)?;
                let Some((did_str, row_owner, rkey_str, signing_key_multibase, expires_at)) = row
                else {
                    tx.commit().map_err(map_sql)?;
                    return Ok(None);
                };
                if row_owner != owner.as_str() {
                    tx.commit().map_err(map_sql)?;
                    return Ok(None);
                }
                tx.execute(
                    "DELETE FROM key_reservations WHERE repo_did = ?1",
                    params![repo_did.as_str()],
                )
                .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(Some(KeyReservation {
                    repo_did: RepoDid::new(did_str)
                        .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    owner: AccountDid::new(row_owner)
                        .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    rkey: RepoRkey::new(rkey_str)
                        .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    signing_key_multibase,
                    expires_at: UnixSeconds::new(expires_at),
                }))
            })
            .await
        })
    }

    fn get_reservation<'a>(
        &'a self,
        repo_did: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<Option<KeyReservation>, PortError>> {
        let conn = Arc::clone(&self.conn);
        let repo_did = repo_did.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                tx.execute(
                    "DELETE FROM key_reservations WHERE expires_at <= ?1",
                    params![now.get()],
                )
                .map_err(map_sql)?;
                let row = tx
                    .query_row(
                        "SELECT repo_did, owner, rkey, signing_key_multibase, expires_at FROM key_reservations WHERE repo_did = ?1",
                        params![repo_did.as_str()],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, String>(3)?,
                                row.get::<_, i64>(4)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                match row {
                    None => Ok(None),
                    Some((did_str, row_owner, rkey_str, signing_key_multibase, expires_at)) => {
                        Ok(Some(KeyReservation {
                            repo_did: RepoDid::new(did_str)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            owner: AccountDid::new(row_owner)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            rkey: RepoRkey::new(rkey_str)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            signing_key_multibase,
                            expires_at: UnixSeconds::new(expires_at),
                        }))
                    }
                }
            })
            .await
        })
    }

    fn register_notify<'a>(
        &'a self,
        registration: NotifyRegistration,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let existing: Option<Option<String>> = tx
                    .query_row(
                        "SELECT token_hash FROM notify_targets WHERE service = ?1 AND endpoint = ?2",
                        params![registration.service.as_str(), &registration.endpoint],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(map_sql)?;
                if let Some(prev_hash) = existing
                    && prev_hash == registration.token_hash
                {
                    tx.commit().map_err(map_sql)?;
                    return Ok(false);
                }
                tx.execute(
                    "INSERT OR REPLACE INTO notify_targets (service, endpoint, token_hash, registered_at) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        registration.service.as_str(),
                        &registration.endpoint,
                        registration.token_hash.as_deref(),
                        registration.registered_at.get(),
                    ],
                )
                .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(true)
            })
            .await
        })
    }

    fn list_notify_targets<'a>(
        &'a self,
        service: Option<&'a ServiceDid>,
    ) -> BoxFuture<'a, Result<Vec<NotifyRegistration>, PortError>> {
        let conn = Arc::clone(&self.conn);
        let service = service.cloned();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let mut out = Vec::new();
                if let Some(svc) = service {
                    let mut stmt = conn
                        .prepare(
                            "SELECT service, endpoint, token_hash, registered_at \
                             FROM notify_targets WHERE service = ?1 \
                             ORDER BY registered_at ASC, endpoint ASC",
                        )
                        .map_err(map_sql)?;
                    let rows = stmt
                        .query_map(params![svc.as_str()], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, i64>(3)?,
                            ))
                        })
                        .map_err(map_sql)?;
                    for item in rows {
                        let (service_str, endpoint, token_hash, registered_at) =
                            item.map_err(map_sql)?;
                        out.push(NotifyRegistration {
                            service: ServiceDid::new(service_str)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            endpoint,
                            token_hash,
                            registered_at: UnixSeconds::new(registered_at),
                        });
                    }
                } else {
                    let mut stmt = conn
                        .prepare(
                            "SELECT service, endpoint, token_hash, registered_at \
                             FROM notify_targets \
                             ORDER BY service ASC, registered_at ASC, endpoint ASC",
                        )
                        .map_err(map_sql)?;
                    let rows = stmt
                        .query_map([], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, i64>(3)?,
                            ))
                        })
                        .map_err(map_sql)?;
                    for item in rows {
                        let (service_str, endpoint, token_hash, registered_at) =
                            item.map_err(map_sql)?;
                        out.push(NotifyRegistration {
                            service: ServiceDid::new(service_str)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            endpoint,
                            token_hash,
                            registered_at: UnixSeconds::new(registered_at),
                        });
                    }
                }
                Ok(out)
            })
            .await
        })
    }

    fn owner_storage_bytes<'a>(
        &'a self,
        owner: &'a AccountDid,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let conn = Arc::clone(&self.conn);
        let owner = owner.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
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
            .await
        })
    }

    fn update_repo_storage_bytes<'a>(
        &'a self,
        repo: &'a RepoDid,
        total_bytes: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let conn = Arc::clone(&self.conn);
        let repo = repo.clone();
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO repo_storage_usage (repo_did, total_bytes, updated_at) VALUES (?1, ?2, ?3)",
                    params![repo.as_str(), total_bytes as i64, now_unix_secs()],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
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
        assert_eq!(reg.list_invite_codes().await.unwrap().len(), 1);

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
        assert_eq!(reg.list_members().await.unwrap().len(), 2);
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
        assert_eq!(reg.list_blocked().await.unwrap().len(), 1);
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
        reg.put_reservation(res_alice.clone()).await.unwrap();
        let res_bob = KeyReservation {
            owner: bob.clone(),
            ..res_alice.clone()
        };
        assert!(matches!(
            reg.put_reservation(res_bob).await,
            Err(PortError::AlreadyExists(_))
        ));
        assert!(
            reg.get_reservation(&repo_did, now.saturating_add_secs(10))
                .await
                .unwrap()
                .is_some()
        );
        // Wrong owner cannot take reservation.
        assert!(
            reg.take_reservation(&repo_did, &bob, now.saturating_add_secs(10))
                .await
                .unwrap()
                .is_none()
        );
        // Right owner consumes reservation atomically.
        let taken = reg
            .take_reservation(&repo_did, &alice, now.saturating_add_secs(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(taken.owner, alice);
        assert!(
            reg.get_reservation(&repo_did, now.saturating_add_secs(10))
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
}
