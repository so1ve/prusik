use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use prusik_atrepo::Cid;
use prusik_ports::{
    BlobListPage, BoxFuture, CommitGraphPage, CommitGraphQuery, CommitHead, CommitRow,
    CompactionSwapTx, HandoverRecord, HostedRepo, ImportState, ListRecordsQuery, OutboxEntry,
    PackLocation, PackMeta, PackState, PortError, PrivateOp, PrivateOpsPage, PushCommitResult,
    PushCommitTx, RecordCommitResult, RecordCommitTx, RecordWrite, RecordWriteKind, RefSnapshot,
    RefUpdate, RepoGitSnapshot, RepoMetaStore, RepoPatch, SignedAtCommit, SocialIndexEntry,
    SocialStanding, SpaceLease, StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, BranchName, ContributionPolicy, HandoverPhase, ImportStatusKind, KnotId,
    ObjectFormat, ObjectKind, Oid, RecordCid, RecordCollection, RecordRkey, RefName, RefTransition,
    RepoDid, RepoName, RepoRkey, RepoRole, ServiceDid, StorageUsage, Tid, UnixSeconds, Visibility,
};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS repo_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    did TEXT NOT NULL,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL CHECK (object_format IN ('sha1', 'sha256')),
    visibility TEXT NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'private')),
    contribution_policy TEXT NOT NULL DEFAULT 'anyone' CHECK (contribution_policy IN ('anyone', 'collaborators', 'members')),
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_refs (
    name TEXT PRIMARY KEY,
    oid BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_packs (
    pack_id TEXT PRIMARY KEY,
    level INTEGER NOT NULL DEFAULT 0,
    byte_size INTEGER NOT NULL,
    object_count INTEGER NOT NULL,
    inline_bytes BLOB,
    state TEXT NOT NULL CHECK (state IN ('active', 'retiring')),
    retiring_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_objects (
    oid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    pack_id TEXT NOT NULL,
    pack_offset INTEGER NOT NULL,
    compressed_len INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    delta_base BLOB
);
CREATE INDEX IF NOT EXISTS git_objects_pack ON git_objects (pack_id);

CREATE TABLE IF NOT EXISTS git_commits (
    oid BLOB PRIMARY KEY,
    tree_oid BLOB NOT NULL,
    parents BLOB NOT NULL,
    author_time INTEGER NOT NULL,
    committer_time INTEGER NOT NULL,
    author_line TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS at_records (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS at_commit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    rev TEXT NOT NULL,
    data_cid TEXT NOT NULL,
    body BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS social_index (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    author TEXT NOT NULL,
    parent TEXT,
    erased INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS private_leases (
    indexer_did TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    lease_seconds INTEGER NOT NULL DEFAULT 0,
    notify_url TEXT,
    lease_version INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS lease_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbox (
    rev TEXT PRIMARY KEY,
    visibility TEXT NOT NULL,
    frame BLOB NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS jti_seen (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE TABLE IF NOT EXISTS blobs (
    cid TEXT PRIMARY KEY,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    rev TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS lfs_objects (
    oid TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS import_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('fetching', 'present', 'partial', 'failed')),
    message TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handover_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target_knot TEXT NOT NULL,
    target_url TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('none', 'pending', 'acked', 'completed', 'cancelled', 'quarantined')),
    token_hash TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS compaction_schedule (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scheduled_at INTEGER NOT NULL
);
"#;

#[derive(Clone)]
enum StorageMode {
    Disk(PathBuf),
    Memory,
}

/// Per-repository SQLite implementation of [`RepoMetaStore`].
///
/// Mirrors the Cloudflare Per-Repo Durable Object SQLite isolation model: each
/// repository gets its own SQLite database file (or isolated in-memory
/// database) guarded by an `Arc<Mutex<Connection>>` so concurrent pushes to the
/// same repository serialize cleanly on SQLite CAS while distinct repositories
/// proceed in parallel.
#[derive(Clone)]
pub struct SqliteRepoMetaStore {
    mode: StorageMode,
    conns: Arc<RwLock<HashMap<RepoDid, Arc<Mutex<Connection>>>>>,
}

impl SqliteRepoMetaStore {
    /// Opens a disk-backed per-repo SQLite store storing
    /// `<data_dir>/repos/<sanitized_did>.sqlite`.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let repos_dir = data_dir.as_ref().join("repos");
        std::fs::create_dir_all(&repos_dir).map_err(|e| {
            PortError::Internal(format!(
                "failed to create repos dir {}: {e}",
                repos_dir.display()
            ))
        })?;
        Ok(Self {
            mode: StorageMode::Disk(repos_dir),
            conns: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Creates an isolated in-memory per-repo SQLite store for tests.
    pub fn in_memory() -> Self {
        Self {
            mode: StorageMode::Memory,
            conns: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn repo_path(&self, repo: &RepoDid) -> Option<PathBuf> {
        match &self.mode {
            StorageMode::Disk(dir) => Some(dir.join(format!("{}.sqlite", sanitize_did(repo)))),
            StorageMode::Memory => None,
        }
    }

    async fn get_or_open(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        {
            let map = self
                .conns
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(conn) = map.get(repo) {
                return Ok(Some(Arc::clone(conn)));
            }
        }

        let this = self.clone();
        let repo = repo.clone();
        tokio::task::spawn_blocking(move || this.get_or_open_blocking(&repo, create_if_missing))
            .await
            .map_err(|e| PortError::Internal(format!("blocking repo open panicked: {e}")))?
    }

    fn get_or_open_blocking(
        &self,
        repo: &RepoDid,
        create_if_missing: bool,
    ) -> Result<Option<Arc<Mutex<Connection>>>, PortError> {
        match &self.mode {
            StorageMode::Memory => {
                if !create_if_missing {
                    return Ok(None);
                }
                let mut map = self
                    .conns
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(conn) = map.get(repo) {
                    return Ok(Some(Arc::clone(conn)));
                }
                let conn = open_connection(None)?;
                let shared = Arc::new(Mutex::new(conn));
                map.insert(repo.clone(), Arc::clone(&shared));
                Ok(Some(shared))
            }
            StorageMode::Disk(_) => {
                let path = self.repo_path(repo).expect("disk mode has path");
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let mut map = self
                    .conns
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(conn) = map.get(repo) {
                    return Ok(Some(Arc::clone(conn)));
                }
                if !create_if_missing && !path.exists() {
                    return Ok(None);
                }
                let conn = open_connection(Some(&path))?;
                let shared = Arc::new(Mutex::new(conn));
                map.insert(repo.clone(), Arc::clone(&shared));
                Ok(Some(shared))
            }
        }
    }

    /// Marks the given pack IDs as retiring with the specified grace timestamp.
    pub async fn retire_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Err(PortError::NotFound(repo.as_str().to_owned()));
        };
        spawn_db(conn, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let mut updated = 0usize;
            for pack_id in &pack_ids {
                updated += tx
                    .execute(
                        "UPDATE git_packs SET state = 'retiring', retiring_at = ?1 WHERE pack_id = ?2",
                        params![retiring_at_secs, pack_id],
                    )
                    .map_err(map_sql)?;
            }
            tx.commit().map_err(map_sql)?;
            Ok(updated)
        })
        .await
    }

    /// Returns `true` if a compaction schedule row exists and is due at or
    /// before `now_secs`, atomically clearing the schedule row so the caller
    /// runs compaction once.
    pub async fn take_due_compaction(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<bool, PortError> {
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Ok(false);
        };
        spawn_db(conn, move |conn| {
            let deleted = conn
                .execute(
                    "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ?1",
                    params![now_secs],
                )
                .map_err(map_sql)?;
            Ok(deleted > 0)
        })
        .await
    }

    /// Lists packs in `PackState::Retiring` whose `retiring_at <= now_secs`,
    /// eligible for object-storage garbage collection.
    pub async fn expired_retiring_packs(
        &self,
        repo: &RepoDid,
        now_secs: i64,
    ) -> Result<Vec<PackMeta>, PortError> {
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Ok(Vec::new());
        };
        spawn_db(conn, move |conn| {
            let mut stmt = conn
                .prepare(
                    "SELECT pack_id, level, byte_size, object_count, inline_bytes, retiring_at, created_at \
                     FROM git_packs \
                     WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ?1 \
                     ORDER BY retiring_at ASC, pack_id ASC",
                )
                .map_err(map_sql)?;
            let rows = stmt
                .query_map(params![now_secs], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, Option<Vec<u8>>>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                    ))
                })
                .map_err(map_sql)?;
            let mut out = Vec::new();
            for item in rows {
                let (pack_id, level, byte_size, object_count, inline, retiring_at, created_at) =
                    item.map_err(map_sql)?;
                out.push(PackMeta {
                    pack_id,
                    level: level as u8,
                    byte_size: byte_size as u64,
                    object_count: object_count as u64,
                    inline_bytes: inline.map(Bytes::from),
                    state: PackState::Retiring {
                        retiring_at_secs: retiring_at,
                    },
                    created_at_secs: created_at,
                });
            }
            Ok(out)
        })
        .await
    }

    /// Permanently removes retired pack metadata rows after their backing
    /// objects have been deleted from object storage.
    pub async fn delete_retired_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Ok(0);
        };
        spawn_db(conn, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let mut deleted = 0usize;
            for pack_id in &pack_ids {
                deleted += tx
                    .execute(
                        "DELETE FROM git_packs WHERE pack_id = ?1 AND state = 'retiring'",
                        params![pack_id],
                    )
                    .map_err(map_sql)?;
            }
            tx.commit().map_err(map_sql)?;
            Ok(deleted)
        })
        .await
    }

    /// Defers retired-pack cleanup to `next_retiring_at_secs` after a
    /// transient object-store deletion failure.
    pub async fn defer_retiring_packs(
        &self,
        repo: &RepoDid,
        pack_ids: Vec<String>,
        next_retiring_at_secs: i64,
    ) -> Result<usize, PortError> {
        if pack_ids.is_empty() {
            return Ok(0);
        }
        let Some(conn) = self.get_or_open(repo, false).await? else {
            return Ok(0);
        };
        spawn_db(conn, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            let mut updated = 0usize;
            for pack_id in &pack_ids {
                updated += tx
                    .execute(
                        "UPDATE git_packs SET retiring_at = ?1 WHERE pack_id = ?2 AND state = 'retiring'",
                        params![next_retiring_at_secs, pack_id],
                    )
                    .map_err(map_sql)?;
            }
            tx.commit().map_err(map_sql)?;
            Ok(updated)
        })
        .await
    }
}

fn sanitize_did(did: &RepoDid) -> String {
    let mut out = String::with_capacity(did.as_str().len());
    for ch in did.as_str().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn open_connection(path: Option<&Path>) -> Result<Connection, PortError> {
    let conn = match path {
        Some(p) => Connection::open(p).map_err(map_sql)?,
        None => Connection::open_in_memory().map_err(map_sql)?,
    };
    if path.is_some() {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(map_sql)?;
    }
    conn.pragma_update(None, "foreign_keys", "ON")
        .map_err(map_sql)?;
    conn.pragma_update(None, "busy_timeout", 5000i64)
        .map_err(map_sql)?;
    conn.execute_batch(SCHEMA_SQL).map_err(map_sql)?;
    migrate_schema(&conn)?;
    Ok(conn)
}

fn migrate_schema(conn: &Connection) -> Result<(), PortError> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(private_leases)")
        .map_err(map_sql)?;
    let cols: HashSet<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(map_sql)?
        .collect::<Result<HashSet<_>, _>>()
        .map_err(map_sql)?;
    if !cols.contains("lease_seconds") {
        conn.execute(
            "ALTER TABLE private_leases ADD COLUMN lease_seconds INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .map_err(map_sql)?;
    }
    if !cols.contains("lease_version") {
        conn.execute(
            "ALTER TABLE private_leases ADD COLUMN lease_version INTEGER NOT NULL DEFAULT 1",
            [],
        )
        .map_err(map_sql)?;
    }
    Ok(())
}

fn open_readonly_for_scan(path: &Path) -> Result<Option<Connection>, PortError> {
    match Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(conn) => {
            conn.pragma_update(None, "busy_timeout", 5000i64)
                .map_err(map_sql)?;
            Ok(Some(conn))
        }
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::CannotOpen => {
            Ok(None)
        }
        Err(other) => Err(map_sql(other)),
    }
}

fn is_missing_table_err(err: &rusqlite::Error) -> bool {
    matches!(err, rusqlite::Error::SqliteFailure(_, Some(msg)) if msg.contains("no such table"))
}

fn map_sql(err: rusqlite::Error) -> PortError {
    match err {
        rusqlite::Error::SqliteFailure(e, msg)
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            PortError::AlreadyExists(msg.unwrap_or_else(|| e.to_string()))
        }
        other => PortError::Internal(format!("sqlite error: {other}")),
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
    .map_err(|e| PortError::Internal(format!("blocking db task panicked: {e}")))?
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

fn parse_hosted_repo(row: &rusqlite::Row<'_>) -> Result<HostedRepo, PortError> {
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

fn load_repo_meta_tx(tx: &Transaction<'_>) -> Result<Option<HostedRepo>, PortError> {
    tx.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
        [],
        |row| Ok(parse_hosted_repo(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

fn load_repo_meta_conn(conn: &Connection) -> Result<Option<HostedRepo>, PortError> {
    conn.query_row(
        "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
        [],
        |row| Ok(parse_hosted_repo(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

fn load_ref_snapshot_tx(
    tx: &Transaction<'_>,
    default_branch: BranchName,
) -> Result<RefSnapshot, PortError> {
    let mut stmt = tx
        .prepare("SELECT name, oid FROM git_refs ORDER BY name ASC")
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| {
            let name: String = row.get(0)?;
            let oid: Vec<u8> = row.get(1)?;
            Ok((name, oid))
        })
        .map_err(map_sql)?;
    let mut refs = BTreeMap::new();
    for item in rows {
        let (name, oid_bytes) = item.map_err(map_sql)?;
        let ref_name = RefName::new(name).map_err(|e| PortError::Corrupt(e.to_string()))?;
        let oid = Oid::from_bytes(&oid_bytes).map_err(|e| PortError::Corrupt(e.to_string()))?;
        refs.insert(ref_name, oid);
    }
    Ok(RefSnapshot {
        default_branch,
        refs,
    })
}

fn apply_record_writes_tx(
    tx: &Transaction<'_>,
    repo: &RepoDid,
    writes: &[RecordWrite],
) -> Result<(), PortError> {
    for write in writes {
        let col = write.collection.as_str();
        let rkey = write.rkey.as_str();
        let current: Option<String> = tx
            .query_row(
                "SELECT cid FROM at_records WHERE collection = ?1 AND rkey = ?2",
                params![col, rkey],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_sql)?;

        let current_cid = match current {
            Some(s) => Some(
                RecordCid::parse(&s)
                    .ok_or_else(|| PortError::Corrupt(format!("bad stored record cid {s}")))?,
            ),
            None => None,
        };

        let uri = format!("at://{repo}/{col}/{rkey}");
        match write.swap {
            SwapCondition::Any => {}
            SwapCondition::MustNotExist => {
                if let Some(cid) = current_cid {
                    return Err(PortError::InvalidSwap {
                        uri,
                        current_cid: cid,
                        message: "record already exists".into(),
                    });
                }
            }
            SwapCondition::Matches(expected) => match current_cid {
                None => {
                    return Err(PortError::NotFound(format!("record {uri} not found")));
                }
                Some(actual) if actual != expected => {
                    return Err(PortError::InvalidSwap {
                        uri,
                        current_cid: actual,
                        message: format!("expected swapRecord {expected}, current is {actual}"),
                    });
                }
                Some(_) => {}
            },
        }

        match &write.kind {
            RecordWriteKind::Put { cid, body } => {
                tx.execute(
                    "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?1, ?2, ?3, ?4)",
                    params![col, rkey, cid.to_string(), body.as_ref()],
                )
                .map_err(map_sql)?;
            }
            RecordWriteKind::Delete => {
                tx.execute(
                    "DELETE FROM at_records WHERE collection = ?1 AND rkey = ?2",
                    params![col, rkey],
                )
                .map_err(map_sql)?;
            }
        }

        if let Some(social) = &write.social {
            tx.execute(
                "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    col,
                    rkey,
                    social.author.as_str(),
                    social.parent.as_deref(),
                    i64::from(social.erased),
                ],
            )
            .map_err(map_sql)?;
        }
    }
    Ok(())
}

fn upsert_at_commit_tx(tx: &Transaction<'_>, commit: &SignedAtCommit) -> Result<(), PortError> {
    tx.execute(
        "INSERT OR REPLACE INTO at_commit (id, cid, rev, data_cid, body) VALUES (1, ?1, ?2, ?3, ?4)",
        params![
            commit.head.cid.to_string(),
            commit.head.rev.as_str(),
            commit.head.data_cid.to_string(),
            commit.commit_bytes.as_ref(),
        ],
    )
    .map_err(map_sql)?;
    Ok(())
}

fn insert_outbox_tx(tx: &Transaction<'_>, entry: &OutboxEntry) -> Result<(), PortError> {
    tx.execute(
        "INSERT OR IGNORE INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            entry.rev.as_str(),
            entry.visibility.as_str(),
            entry.frame.as_ref(),
            i64::from(entry.delivered),
            i64::from(entry.attempts),
            entry.next_retry_at_secs,
            now_unix_secs(),
        ],
    )
    .map_err(map_sql)?;
    Ok(())
}

fn decode_commit_row(row: &rusqlite::Row<'_>) -> Result<CommitRow, PortError> {
    let oid_bytes: Vec<u8> = row.get(0).map_err(map_sql)?;
    let tree_bytes: Vec<u8> = row.get(1).map_err(map_sql)?;
    let parents_blob: Vec<u8> = row.get(2).map_err(map_sql)?;
    let author_time: i64 = row.get(3).map_err(map_sql)?;
    let committer_time: i64 = row.get(4).map_err(map_sql)?;
    let author_line: String = row.get(5).map_err(map_sql)?;
    let summary: String = row.get(6).map_err(map_sql)?;

    let oid = Oid::from_bytes(&oid_bytes).map_err(|e| PortError::Corrupt(e.to_string()))?;
    let tree_oid = Oid::from_bytes(&tree_bytes).map_err(|e| PortError::Corrupt(e.to_string()))?;
    let hash_len = oid.format().hash_len();
    if !parents_blob.len().is_multiple_of(hash_len) {
        return Err(PortError::Corrupt(
            "malformed parents blob in git_commits".into(),
        ));
    }
    let mut parents = Vec::with_capacity(parents_blob.len() / hash_len);
    for chunk in parents_blob.chunks_exact(hash_len) {
        parents.push(Oid::from_bytes(chunk).map_err(|e| PortError::Corrupt(e.to_string()))?);
    }

    Ok(CommitRow {
        oid,
        tree_oid,
        parents,
        author_time,
        committer_time,
        author_line,
        summary,
    })
}

fn get_commit_conn(conn: &Connection, oid: Oid) -> Result<Option<CommitRow>, PortError> {
    conn.query_row(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?1",
        params![oid.as_bytes()],
        |row| Ok(decode_commit_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

fn load_all_records_conn(conn: &Connection) -> Result<Vec<StoredRecord>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT collection, rkey, cid, body FROM at_records ORDER BY collection ASC, rkey ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        })
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let (col, rkey, cid_str, body) = item.map_err(map_sql)?;
        out.push(StoredRecord {
            collection: RecordCollection::new(col)
                .map_err(|e| PortError::Corrupt(e.to_string()))?,
            rkey: RecordRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
            cid: RecordCid::parse(&cid_str)
                .ok_or_else(|| PortError::Corrupt(format!("bad cid {cid_str}")))?,
            body: Bytes::from(body),
        });
    }
    Ok(out)
}

fn load_head_conn(conn: &Connection) -> Result<Option<SignedAtCommit>, PortError> {
    conn.query_row(
        "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
        [],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Vec<u8>>(3)?,
            ))
        },
    )
    .optional()
    .map_err(map_sql)?
    .map(|(cid_str, rev_str, data_str, body)| {
        Ok(SignedAtCommit {
            head: CommitHead {
                cid: RecordCid::parse(&cid_str)
                    .ok_or_else(|| PortError::Corrupt(format!("bad commit cid {cid_str}")))?,
                rev: Tid::new(rev_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
                data_cid: RecordCid::parse(&data_str)
                    .ok_or_else(|| PortError::Corrupt(format!("bad data cid {data_str}")))?,
            },
            commit_bytes: Bytes::from(body),
        })
    })
    .transpose()
}

impl RepoMetaStore for SqliteRepoMetaStore {
    fn create_repo<'a>(&'a self, repo: HostedRepo) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        Box::pin(async move {
            let conn = this
                .get_or_open(&repo.did, true)
                .await?
                .expect("create_if_missing returns Some");
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                if load_repo_meta_tx(&tx)?.is_some() {
                    return Err(PortError::AlreadyExists(repo.did.as_str().to_owned()));
                }
                tx.execute(
                    "INSERT INTO repo_meta (id, did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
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

    fn get_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HostedRepo>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, |conn| load_repo_meta_conn(conn)).await
        })
    }

    fn update_repo<'a>(
        &'a self,
        repo: &'a RepoDid,
        patch: RepoPatch,
    ) -> BoxFuture<'a, Result<HostedRepo, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let mut current = load_repo_meta_tx(&tx)?
                    .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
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
                    "UPDATE repo_meta SET name = ?1, rkey = ?2, default_branch = ?3, visibility = ?4, contribution_policy = ?5, description = ?6 WHERE id = 1",
                    params![
                        current.name.as_str(),
                        current.rkey.as_str(),
                        current.default_branch.as_str(),
                        current.visibility.as_str(),
                        current.contribution_policy.as_str(),
                        current.description.as_deref(),
                    ],
                )
                .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(current)
            })
            .await
        })
    }

    fn delete_repo<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            {
                let mut map = this
                    .conns
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.remove(&repo);
            }
            if let Some(path) = this.repo_path(&repo) {
                tokio::task::spawn_blocking(move || {
                    for suffix in ["", "-wal", "-shm"] {
                        let candidate = PathBuf::from(format!("{}{suffix}", path.display()));
                        if candidate.exists() {
                            let _ = std::fs::remove_file(candidate);
                        }
                    }
                })
                .await
                .map_err(|e| PortError::Internal(format!("blocking delete task panicked: {e}")))?;
            }
            Ok(())
        })
    }

    fn commit_push<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: PushCommitTx,
    ) -> BoxFuture<'a, Result<PushCommitResult, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let mut meta = load_repo_meta_tx(&tx)?
                    .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
                let now = now_unix_secs();

                // 1. Atomic Ref CAS verification & mutation
                for RefUpdate { name, transition } in &tx_req.ref_updates {
                    let current: Option<Vec<u8>> = tx
                        .query_row(
                            "SELECT oid FROM git_refs WHERE name = ?1",
                            params![name.as_str()],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(map_sql)?;
                    let current_oid = current
                        .as_deref()
                        .map(Oid::from_bytes)
                        .transpose()
                        .map_err(|e| PortError::Corrupt(e.to_string()))?;

                    match *transition {
                        RefTransition::Create { new } => {
                            if let Some(actual) = current_oid {
                                return Err(PortError::CasConflict(format!(
                                    "ref {name} already exists at {actual}"
                                )));
                            }
                            tx.execute(
                                "INSERT INTO git_refs (name, oid, updated_at) VALUES (?1, ?2, ?3)",
                                params![name.as_str(), new.as_bytes(), now],
                            )
                            .map_err(map_sql)?;
                        }
                        RefTransition::Advance { old, new } => {
                            if current_oid != Some(old) {
                                return Err(PortError::CasConflict(format!(
                                    "ref {name} expected {old}, found {current_oid:?}"
                                )));
                            }
                            tx.execute(
                                "UPDATE git_refs SET oid = ?1, updated_at = ?2 WHERE name = ?3",
                                params![new.as_bytes(), now, name.as_str()],
                            )
                            .map_err(map_sql)?;
                        }
                        RefTransition::Delete { old } => {
                            if current_oid != Some(old) {
                                return Err(PortError::CasConflict(format!(
                                    "ref {name} delete expected {old}, found {current_oid:?}"
                                )));
                            }
                            tx.execute("DELETE FROM git_refs WHERE name = ?1", params![name.as_str()])
                                .map_err(map_sql)?;
                        }
                    }
                }

                // 2. Optional default branch update
                if let Some(branch) = tx_req.new_default_branch {
                    tx.execute(
                        "UPDATE repo_meta SET default_branch = ?1 WHERE id = 1",
                        params![branch.as_str()],
                    )
                    .map_err(map_sql)?;
                    meta.default_branch = branch;
                }

                // 3. Packfile metadata
                if let Some(pack) = &tx_req.pack {
                    let (state_str, retiring_at) = match pack.state {
                        PackState::Active => ("active", None),
                        PackState::Retiring { retiring_at_secs } => {
                            ("retiring", Some(retiring_at_secs))
                        }
                    };
                    tx.execute(
                        "INSERT OR REPLACE INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        params![
                            &pack.pack_id,
                            i64::from(pack.level),
                            pack.byte_size as i64,
                            pack.object_count as i64,
                            pack.inline_bytes.as_deref(),
                            state_str,
                            retiring_at,
                            pack.created_at_secs,
                        ],
                    )
                    .map_err(map_sql)?;
                }

                // 4. Pack object locations
                {
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR IGNORE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        )
                        .map_err(map_sql)?;
                    for loc in &tx_req.objects {
                        let base_bytes = loc.delta_base.as_ref().map(Oid::as_bytes);
                        stmt.execute(params![
                            loc.oid.as_bytes(),
                            i64::from(loc.kind.as_u8()),
                            &loc.pack_id,
                            loc.pack_offset as i64,
                            loc.compressed_len as i64,
                            loc.uncompressed_len as i64,
                            base_bytes,
                        ])
                        .map_err(map_sql)?;
                    }
                }

                // 5. Commit-graph rows
                {
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        )
                        .map_err(map_sql)?;
                    for c in &tx_req.commits {
                        let mut parents_blob = Vec::new();
                        for p in &c.parents {
                            parents_blob.extend_from_slice(p.as_bytes());
                        }
                        stmt.execute(params![
                            c.oid.as_bytes(),
                            c.tree_oid.as_bytes(),
                            &parents_blob,
                            c.author_time,
                            c.committer_time,
                            &c.author_line,
                            &c.summary,
                        ])
                        .map_err(map_sql)?;
                    }
                }

                // 6. ATProto records, commit, and transactional outbox
                apply_record_writes_tx(&tx, &repo, &tx_req.record_writes)?;
                let commit_head = if let Some(at_commit) = &tx_req.at_commit {
                    upsert_at_commit_tx(&tx, at_commit)?;
                    Some(at_commit.head.clone())
                } else {
                    None
                };
                if let Some(outbox) = &tx_req.outbox {
                    insert_outbox_tx(&tx, outbox)?;
                }

                let refs = load_ref_snapshot_tx(&tx, meta.default_branch)?;
                tx.commit().map_err(map_sql)?;
                Ok(PushCommitResult { refs, commit_head })
            })
            .await
        })
    }

    fn commit_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        tx_req: RecordCommitTx,
    ) -> BoxFuture<'a, Result<RecordCommitResult, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                if load_repo_meta_tx(&tx)?.is_none() {
                    return Err(PortError::NotFound(repo.as_str().to_owned()));
                }
                apply_record_writes_tx(&tx, &repo, &tx_req.writes)?;
                upsert_at_commit_tx(&tx, &tx_req.at_commit)?;
                if let Some(outbox) = &tx_req.outbox {
                    insert_outbox_tx(&tx, outbox)?;
                }
                tx.commit().map_err(map_sql)?;
                Ok(RecordCommitResult {
                    head: tx_req.at_commit.head,
                })
            })
            .await
        })
    }

    fn list_refs<'a>(&'a self, repo: &'a RepoDid) -> BoxFuture<'a, Result<RefSnapshot, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(map_sql)?;
                let meta = load_repo_meta_tx(&tx)?
                    .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
                load_ref_snapshot_tx(&tx, meta.default_branch)
            })
            .await
        })
    }

    fn lookup_objects<'a>(
        &'a self,
        repo: &'a RepoDid,
        oids: &'a [Oid],
    ) -> BoxFuture<'a, Result<Vec<Option<PackLocation>>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let oids = oids.to_vec();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE oid = ?1",
                    )
                    .map_err(map_sql)?;
                let mut results = Vec::with_capacity(oids.len());
                for oid in oids {
                    let found = stmt
                        .query_row(params![oid.as_bytes()], |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, i64>(3)?,
                                row.get::<_, i64>(4)?,
                                row.get::<_, Option<Vec<u8>>>(5)?,
                            ))
                        })
                        .optional()
                        .map_err(map_sql)?;
                    let loc = match found {
                        Some((kind_num, pack_id, offset, clen, ulen, base_bytes)) => {
                            let kind = ObjectKind::from_u8(kind_num as u8).ok_or_else(|| {
                                PortError::Corrupt(format!("bad object kind {kind_num}"))
                            })?;
                            let delta_base = base_bytes
                                .as_deref()
                                .map(Oid::from_bytes)
                                .transpose()
                                .map_err(|e| PortError::Corrupt(e.to_string()))?;
                            Some(PackLocation {
                                oid,
                                kind,
                                pack_id,
                                pack_offset: offset as u64,
                                compressed_len: clen as u64,
                                uncompressed_len: ulen as u64,
                                delta_base,
                            })
                        }
                        None => None,
                    };
                    results.push(loc);
                }
                Ok(results)
            })
            .await
        })
    }

    fn list_packs<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<PackMeta>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at FROM git_packs ORDER BY created_at ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, Option<Vec<u8>>>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, Option<i64>>(6)?,
                            row.get::<_, i64>(7)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (pack_id, level, size, count, inline, state_str, retiring_at, created_at) =
                        item.map_err(map_sql)?;
                    let state = match state_str.as_str() {
                        "active" => PackState::Active,
                        "retiring" => PackState::Retiring {
                            retiring_at_secs: retiring_at.unwrap_or(0),
                        },
                        other => return Err(PortError::Corrupt(format!("bad pack state {other}"))),
                    };
                    out.push(PackMeta {
                        pack_id,
                        level: level as u8,
                        byte_size: size as u64,
                        object_count: count as u64,
                        inline_bytes: inline.map(Bytes::from),
                        state,
                        created_at_secs: created_at,
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn get_commit<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: Oid,
    ) -> BoxFuture<'a, Result<Option<CommitRow>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| get_commit_conn(conn, oid)).await
        })
    }

    fn query_commits<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: CommitGraphQuery,
    ) -> BoxFuture<'a, Result<CommitGraphPage, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let limit = (query.limit.max(1)) as usize;
                if let Some(tip) = query.tip {
                    let mut heap: BinaryHeap<(i64, Reverse<u64>, Oid)> = BinaryHeap::new();
                    let mut visited = HashSet::new();
                    let mut arrival = 0u64;
                    if let Some(first) = get_commit_conn(conn, tip)? {
                        visited.insert(first.oid);
                        arrival += 1;
                        heap.push((first.committer_time, Reverse(arrival), first.oid));
                    }
                    let mut past_cursor = query.cursor.is_none();
                    let mut collected = Vec::new();
                    while let Some((_, _, oid)) = heap.pop() {
                        let Some(row) = get_commit_conn(conn, oid)? else {
                            continue;
                        };
                        for &parent in &row.parents {
                            if visited.insert(parent)
                                && let Some(p_row) = get_commit_conn(conn, parent)?
                            {
                                arrival += 1;
                                heap.push((p_row.committer_time, Reverse(arrival), p_row.oid));
                            }
                        }
                        if !past_cursor {
                            if query.cursor == Some(oid) {
                                past_cursor = true;
                            }
                            continue;
                        }
                        collected.push(row);
                        if collected.len() > limit {
                            break;
                        }
                    }
                    let has_more = collected.len() > limit;
                    if has_more {
                        collected.truncate(limit);
                    }
                    let next_cursor = if has_more {
                        collected.last().map(|c| c.oid)
                    } else {
                        None
                    };
                    return Ok(CommitGraphPage {
                        commits: collected,
                        next_cursor,
                    });
                }

                let mut stmt = conn
                    .prepare(
                        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| Ok(decode_commit_row(row)))
                    .map_err(map_sql)?;
                let mut past_cursor = query.cursor.is_none();
                let mut collected = Vec::new();
                for item in rows {
                    let row = item.map_err(map_sql)??;
                    if !past_cursor {
                        if query.cursor == Some(row.oid) {
                            past_cursor = true;
                        }
                        continue;
                    }
                    collected.push(row);
                    if collected.len() > limit {
                        break;
                    }
                }
                let has_more = collected.len() > limit;
                if has_more {
                    collected.truncate(limit);
                }
                let next_cursor = if has_more {
                    collected.last().map(|c| c.oid)
                } else {
                    None
                };
                Ok(CommitGraphPage {
                    commits: collected,
                    next_cursor,
                })
            })
            .await
        })
    }

    fn record<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<StoredRecord>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let collection = collection.clone();
        let rkey = rkey.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT cid, body FROM at_records WHERE collection = ?1 AND rkey = ?2",
                    params![collection.as_str(), rkey.as_str()],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()
                .map_err(map_sql)?
                .map(|(cid_str, body)| {
                    Ok(StoredRecord {
                        collection,
                        rkey,
                        cid: RecordCid::parse(&cid_str)
                            .ok_or_else(|| PortError::Corrupt(format!("bad cid {cid_str}")))?,
                        body: Bytes::from(body),
                    })
                })
                .transpose()
            })
            .await
        })
    }

    fn list_records<'a>(
        &'a self,
        repo: &'a RepoDid,
        query: ListRecordsQuery,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(Vec::new());
            };
            spawn_db(conn, move |conn| {
                let sql = if query.reverse {
                    "SELECT rkey, cid, body FROM at_records WHERE collection = ?1 AND (?2 IS NULL OR rkey > ?2) ORDER BY rkey ASC LIMIT ?3"
                } else {
                    "SELECT rkey, cid, body FROM at_records WHERE collection = ?1 AND (?2 IS NULL OR rkey < ?2) ORDER BY rkey DESC LIMIT ?3"
                };
                let mut stmt = conn.prepare(sql).map_err(map_sql)?;
                let rows = stmt
                    .query_map(
                        params![
                            query.collection.as_str(),
                            query.cursor.as_deref(),
                            i64::from(query.limit),
                        ],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Vec<u8>>(2)?,
                            ))
                        },
                    )
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (rkey, cid_str, body) = item.map_err(map_sql)?;
                    out.push(StoredRecord {
                        collection: query.collection.clone(),
                        rkey: RecordRkey::new(rkey)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        cid: RecordCid::parse(&cid_str)
                            .ok_or_else(|| PortError::Corrupt(format!("bad cid {cid_str}")))?,
                        body: Bytes::from(body),
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn all_records<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<StoredRecord>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(Vec::new());
            };
            spawn_db(conn, |conn| load_all_records_conn(conn)).await
        })
    }

    fn collections<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<RecordCollection>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(Vec::new());
            };
            spawn_db(conn, |conn| {
                let mut stmt = conn
                    .prepare("SELECT DISTINCT collection FROM at_records ORDER BY collection ASC")
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let col = item.map_err(map_sql)?;
                    out.push(
                        RecordCollection::new(col)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                    );
                }
                Ok(out)
            })
            .await
        })
    }

    fn head<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<SignedAtCommit>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, |conn| load_head_conn(conn)).await
        })
    }

    fn heads<'a>(&'a self) -> BoxFuture<'a, Result<Vec<(RepoDid, CommitHead)>, PortError>> {
        let this = self.clone();
        Box::pin(async move {
            // In disk mode, discover any persisted repo DBs off the async
            // runtime thread using read-only handles (no write locks, no DDL,
            // never recreates deleted DBs).
            if let StorageMode::Disk(dir) = this.mode.clone() {
                return tokio::task::spawn_blocking(move || {
                    let entries = std::fs::read_dir(&dir)
                        .map_err(|e| PortError::Internal(format!("read repos dir: {e}")))?;
                    let mut out = Vec::new();
                    for entry in entries {
                        let path = entry
                            .map_err(|e| PortError::Internal(e.to_string()))?
                            .path();
                        if path.extension().and_then(|s| s.to_str()) != Some("sqlite") {
                            continue;
                        }
                        let Some(conn) = open_readonly_for_scan(&path)? else {
                            continue;
                        };
                        let meta = match conn
                            .query_row(
                                "SELECT did, owner, rkey, name, object_format, visibility, contribution_policy, default_branch, description, created_at FROM repo_meta WHERE id = 1",
                                [],
                                |row| Ok(parse_hosted_repo(row)),
                            )
                            .optional()
                        {
                            Ok(opt) => opt.transpose()?,
                            Err(e) if is_missing_table_err(&e) => None,
                            Err(e) => return Err(map_sql(e)),
                        };
                        let Some(meta) = meta else {
                            continue;
                        };
                        let head = match conn
                            .query_row(
                                "SELECT cid, rev, data_cid FROM at_commit WHERE id = 1",
                                [],
                                |row| {
                                    Ok((
                                        row.get::<_, String>(0)?,
                                        row.get::<_, String>(1)?,
                                        row.get::<_, String>(2)?,
                                    ))
                                },
                            )
                            .optional()
                        {
                            Ok(Some((cid_str, rev_str, data_str))) => Some(CommitHead {
                                cid: RecordCid::parse(&cid_str).ok_or_else(|| {
                                    PortError::Corrupt(format!("bad commit cid {cid_str}"))
                                })?,
                                rev: Tid::new(rev_str)
                                    .map_err(|e| PortError::Corrupt(e.to_string()))?,
                                data_cid: RecordCid::parse(&data_str).ok_or_else(|| {
                                    PortError::Corrupt(format!("bad data cid {data_str}"))
                                })?,
                            }),
                            Ok(None) => None,
                            Err(e) if is_missing_table_err(&e) => None,
                            Err(e) => return Err(map_sql(e)),
                        };
                        if let Some(head) = head {
                            out.push((meta.did, head));
                        }
                    }
                    out.sort_by(|a, b| a.0.cmp(&b.0));
                    Ok(out)
                })
                .await
                .map_err(|e| PortError::Internal(format!("blocking heads scan panicked: {e}")))?;
            }

            let pairs: Vec<(RepoDid, Arc<Mutex<Connection>>)> = {
                let map = this
                    .conns
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                map.iter()
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .collect()
            };
            let mut out = Vec::new();
            for (did, conn) in pairs {
                if let Some(signed) = spawn_db(conn, |conn| load_head_conn(conn)).await? {
                    out.push((did, signed.head));
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
            Ok(out)
        })
    }

    fn export_car<'a>(
        &'a self,
        repo: &'a RepoDid,
        path_filter: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let path_filter = path_filter.map(str::to_owned);
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, move |conn| {
                let Some(commit) = load_head_conn(conn)? else {
                    return Ok(None);
                };
                let records = load_all_records_conn(conn)?;
                let mut record_cids: BTreeMap<String, Cid> = BTreeMap::new();
                let mut record_bodies: BTreeMap<String, (Cid, Bytes)> = BTreeMap::new();
                for rec in records {
                    let key = format!("{}/{}", rec.collection, rec.rkey);
                    let cid = rec.cid.cid();
                    record_cids.insert(key.clone(), cid);
                    record_bodies.insert(key, (cid, rec.body));
                }

                let tree = match path_filter.as_deref() {
                    Some(target) => prusik_atrepo::proof(&record_cids, target)
                        .map_err(|e| PortError::Internal(e.to_string()))?,
                    None => prusik_atrepo::build(&record_cids)
                        .map_err(|e| PortError::Internal(e.to_string()))?,
                };

                let commit_cid = commit.head.cid.cid();
                let mut blocks: Vec<(Cid, Vec<u8>)> =
                    Vec::with_capacity(1 + tree.nodes.len() + record_bodies.len());
                blocks.push((commit_cid, commit.commit_bytes.to_vec()));
                blocks.extend(tree.nodes);

                match path_filter.as_deref() {
                    Some(target) => {
                        if let Some((cid, body)) = record_bodies.get(target) {
                            blocks.push((*cid, body.to_vec()));
                        }
                    }
                    None => {
                        for (_, (cid, body)) in record_bodies {
                            blocks.push((cid, body.to_vec()));
                        }
                    }
                }

                let car_bytes =
                    prusik_atrepo::car(commit_cid, blocks.iter().map(|(c, b)| (c, b.as_slice())))
                        .map_err(|e| PortError::Internal(e.to_string()))?;
                Ok(Some(Bytes::from(car_bytes)))
            })
            .await
        })
    }

    fn register_blob<'a>(
        &'a self,
        repo: &'a RepoDid,
        blob: StoredBlobMeta,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO blobs (cid, mime_type, size, rev, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        blob.cid.to_string(),
                        &blob.mime_type,
                        blob.size as i64,
                        blob.rev.as_ref().map(Tid::as_str),
                        blob.created_at_secs,
                    ],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn get_blob_meta<'a>(
        &'a self,
        repo: &'a RepoDid,
        cid: BlobCid,
    ) -> BoxFuture<'a, Result<Option<StoredBlobMeta>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?1",
                    params![cid.to_string()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, Option<String>>(2)?,
                            row.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql)?
                .map(|(mime_type, size, rev, created_at_secs)| {
                    let rev = rev
                        .map(Tid::new)
                        .transpose()
                        .map_err(|e| PortError::Corrupt(e.to_string()))?;
                    Ok(StoredBlobMeta {
                        cid,
                        mime_type,
                        size: size as u64,
                        rev,
                        created_at_secs,
                    })
                })
                .transpose()
            })
            .await
        })
    }

    fn list_blobs<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        cursor: Option<&'a str>,
        limit: u32,
    ) -> BoxFuture<'a, Result<BlobListPage, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let since = since.copied();
        let cursor = cursor.map(str::to_owned);
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let limit_usize = limit.max(1) as usize;
                let mut stmt = conn
                    .prepare(
                        "SELECT cid FROM blobs WHERE (?1 IS NULL OR (rev IS NOT NULL AND rev > ?1)) AND (?2 IS NULL OR cid > ?2) ORDER BY cid ASC LIMIT ?3",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map(
                        params![
                            since.as_ref().map(Tid::as_str),
                            cursor.as_deref(),
                            (limit_usize + 1) as i64,
                        ],
                        |row| row.get::<_, String>(0),
                    )
                    .map_err(map_sql)?;
                let mut cids = Vec::new();
                for item in rows {
                    let s = item.map_err(map_sql)?;
                    let cid = BlobCid::parse(&s)
                        .ok_or_else(|| PortError::Corrupt(format!("bad blob cid {s}")))?;
                    cids.push(cid);
                }
                let has_more = cids.len() > limit_usize;
                if has_more {
                    cids.truncate(limit_usize);
                }
                let next_cursor = if has_more {
                    cids.last().map(ToString::to_string)
                } else {
                    None
                };
                Ok(BlobListPage { cids, next_cursor })
            })
            .await
        })
    }

    fn admit_jti<'a>(
        &'a self,
        repo: &'a RepoDid,
        issuer: &'a AccountDid,
        jti: &'a str,
        expires_micros: u64,
    ) -> BoxFuture<'a, Result<bool, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let issuer = issuer.clone();
        let jti = jti.to_owned();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let now = now_unix_micros() as i64;
                tx.execute("DELETE FROM jti_seen WHERE expires_micros <= ?1", params![now])
                    .map_err(map_sql)?;
                let inserted = tx
                    .execute(
                        "INSERT OR IGNORE INTO jti_seen (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
                        params![issuer.as_str(), &jti, expires_micros as i64],
                    )
                    .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(inserted == 1)
            })
            .await
        })
    }

    fn social_standing<'a>(
        &'a self,
        repo: &'a RepoDid,
        actor: &'a AccountDid,
    ) -> BoxFuture<'a, Result<SocialStanding, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let actor = actor.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let meta = load_repo_meta_conn(conn)?
                    .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
                let role = if meta.owner == actor {
                    RepoRole::Owner
                } else {
                    let is_collab: bool = conn
                        .query_row(
                            "SELECT EXISTS(SELECT 1 FROM at_records WHERE collection = 'org.tangled.graph.collaborator' AND rkey = ?1)",
                            params![actor.as_str()],
                            |row| row.get(0),
                        )
                        .map_err(map_sql)?;
                    if is_collab {
                        RepoRole::Collaborator
                    } else {
                        RepoRole::Stranger
                    }
                };
                Ok(SocialStanding {
                    role,
                    blocked: false,
                    contribution_policy: meta.contribution_policy,
                })
            })
            .await
        })
    }

    fn get_social_entry<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
        rkey: &'a RecordRkey,
    ) -> BoxFuture<'a, Result<Option<SocialIndexEntry>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let collection = collection.clone();
        let rkey = rkey.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(None);
            };
            spawn_db(conn, move |conn| {
                conn.query_row(
                    "SELECT author, parent, erased FROM social_index WHERE collection = ?1 AND rkey = ?2",
                    params![collection.as_str(), rkey.as_str()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(map_sql)?
                .map(|(author, parent, erased)| {
                    Ok(SocialIndexEntry {
                        collection,
                        rkey,
                        author: AccountDid::new(author)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        parent,
                        erased: erased != 0,
                    })
                })
                .transpose()
            })
            .await
        })
    }

    fn list_social_entries<'a>(
        &'a self,
        repo: &'a RepoDid,
        collection: &'a RecordCollection,
    ) -> BoxFuture<'a, Result<Vec<SocialIndexEntry>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let collection = collection.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(Vec::new());
            };
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT rkey, author, parent, erased FROM social_index WHERE collection = ?1 ORDER BY rkey ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map(params![collection.as_str()], |row| {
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
                    let (rkey, author, parent, erased) = item.map_err(map_sql)?;
                    out.push(SocialIndexEntry {
                        collection: collection.clone(),
                        rkey: RecordRkey::new(rkey)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        author: AccountDid::new(author)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        parent,
                        erased: erased != 0,
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn list_private_ops<'a>(
        &'a self,
        repo: &'a RepoDid,
        since: Option<&'a Tid>,
        limit: u32,
    ) -> BoxFuture<'a, Result<PrivateOpsPage, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let since = since.copied();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let limit_usize = limit.max(1) as usize;
                let mut stmt = conn
                    .prepare(
                        "SELECT rev, frame, created_at FROM outbox WHERE visibility = 'private' AND (?1 IS NULL OR rev > ?1) ORDER BY rev ASC LIMIT ?2",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map(
                        params![since.as_ref().map(Tid::as_str), (limit_usize + 1) as i64],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, Vec<u8>>(1)?,
                                row.get::<_, i64>(2)?,
                            ))
                        },
                    )
                    .map_err(map_sql)?;
                let mut ops = Vec::new();
                for item in rows {
                    let (rev_str, frame, created_at_secs) = item.map_err(map_sql)?;
                    ops.push(PrivateOp {
                        rev: Tid::new(rev_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
                        frame: Bytes::from(frame),
                        created_at_secs,
                    });
                }
                let has_more = ops.len() > limit_usize;
                if has_more {
                    ops.truncate(limit_usize);
                }
                let next_cursor = if has_more {
                    ops.last().map(|o| o.rev)
                } else {
                    None
                };
                Ok(PrivateOpsPage { ops, next_cursor })
            })
            .await
        })
    }

    fn schedule_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        delay_secs: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let at = now_unix_secs().saturating_add(delay_secs as i64);
                conn.execute(
                    "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?1)",
                    params![at],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn outbox_pending<'a>(
        &'a self,
        repo: &'a RepoDid,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<OutboxEntry>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Ok(Vec::new());
            };
            let repo_did = repo.clone();
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT rev, visibility, frame, delivered, attempts, next_retry_at FROM outbox WHERE delivered = 0 AND visibility = 'public' ORDER BY rev ASC LIMIT ?1",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map(params![i64::from(limit)], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, i64>(5)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (rev_str, vis_str, frame, delivered, attempts, next_retry_at_secs) =
                        item.map_err(map_sql)?;
                    out.push(OutboxEntry {
                        repo_did: repo_did.clone(),
                        rev: Tid::new(rev_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
                        visibility: vis_str
                            .parse::<Visibility>()
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        frame: Bytes::from(frame),
                        delivered: delivered != 0,
                        attempts: attempts as u32,
                        next_retry_at_secs,
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn mark_outbox_delivered<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let rev = *rev;
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute(
                    "UPDATE outbox SET delivered = 1 WHERE rev = ?1",
                    params![rev.as_str()],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn upsert_lease<'a>(
        &'a self,
        repo: &'a RepoDid,
        lease: SpaceLease,
    ) -> BoxFuture<'a, Result<SpaceLease, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let current_version: u64 = tx
                    .query_row(
                        "SELECT version FROM lease_counter WHERE id = 1",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(map_sql)?
                    .map(|v| v.max(0) as u64)
                    .unwrap_or(0);
                let max_row_version: u64 = tx
                    .query_row(
                        "SELECT COALESCE(MAX(lease_version), 0) FROM private_leases",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(map_sql)?
                    .max(0) as u64;
                let base_version = current_version.max(max_row_version);
                let next_version = if lease.lease_version > base_version {
                    lease.lease_version
                } else {
                    base_version.saturating_add(1)
                };
                tx.execute(
                    "INSERT OR REPLACE INTO lease_counter (id, version) VALUES (1, ?1)",
                    params![next_version as i64],
                )
                .map_err(map_sql)?;
                tx.execute(
                    "INSERT OR REPLACE INTO private_leases (indexer_did, expires_at, lease_seconds, notify_url, lease_version) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        lease.indexer.as_str(),
                        lease.expires_at.get(),
                        lease.lease_seconds as i64,
                        lease.notify_url.as_deref(),
                        next_version as i64,
                    ],
                )
                .map_err(map_sql)?;
                tx.commit().map_err(map_sql)?;
                Ok(SpaceLease {
                    lease_version: next_version,
                    ..lease
                })
            })
            .await
        })
    }

    fn list_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Vec<SpaceLease>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT indexer_did, expires_at, lease_seconds, notify_url, lease_version \
                         FROM private_leases ORDER BY indexer_did ASC",
                    )
                    .map_err(map_sql)?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, Option<String>>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(map_sql)?;
                let mut out = Vec::new();
                for item in rows {
                    let (indexer_str, expires_at, lease_seconds, notify_url, lease_version) =
                        item.map_err(map_sql)?;
                    out.push(SpaceLease {
                        indexer: ServiceDid::new(indexer_str)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        expires_at: UnixSeconds::new(expires_at),
                        lease_seconds: lease_seconds.max(0) as u64,
                        notify_url,
                        lease_version: lease_version.max(0) as u64,
                    });
                }
                Ok(out)
            })
            .await
        })
    }

    fn revoke_expired_leases<'a>(
        &'a self,
        repo: &'a RepoDid,
        now: UnixSeconds,
    ) -> BoxFuture<'a, Result<u64, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;
                let deleted = tx
                    .execute(
                        "DELETE FROM private_leases WHERE expires_at <= ?1",
                        params![now.get()],
                    )
                    .map_err(map_sql)?;
                if deleted > 0 {
                    let current_version: u64 = tx
                        .query_row(
                            "SELECT version FROM lease_counter WHERE id = 1",
                            [],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()
                        .map_err(map_sql)?
                        .map(|v| v.max(0) as u64)
                        .unwrap_or(0);
                    let next_version = current_version.saturating_add(1);
                    tx.execute(
                        "INSERT OR REPLACE INTO lease_counter (id, version) VALUES (1, ?1)",
                        params![next_version as i64],
                    )
                    .map_err(map_sql)?;
                }
                tx.commit().map_err(map_sql)?;
                Ok(deleted as u64)
            })
            .await
        })
    }

    fn get_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<ImportState>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            let repo_did = repo.clone();
            spawn_db(conn, move |conn| {
                let row = conn
                    .query_row(
                        "SELECT source_url, status, message, updated_at FROM import_state WHERE id = 1",
                        [],
                        |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, i64>(3)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(map_sql)?;
                match row {
                    None => Ok(None),
                    Some((source_url, status_str, message, updated_at)) => Ok(Some(ImportState {
                        repo: repo_did,
                        source_url,
                        status: status_str
                            .parse::<ImportStatusKind>()
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        message,
                        updated_at: UnixSeconds::new(updated_at),
                    })),
                }
            })
            .await
        })
    }

    fn put_import_state<'a>(
        &'a self,
        repo: &'a RepoDid,
        state: ImportState,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO import_state (id, source_url, status, message, updated_at) VALUES (1, ?1, ?2, ?3, ?4)",
                    params![
                        &state.source_url,
                        state.status.as_str(),
                        state.message.as_deref(),
                        state.updated_at.get(),
                    ],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn get_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<Option<HandoverRecord>, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            let repo_did = repo.clone();
            spawn_db(conn, move |conn| {
                let row = conn
                    .query_row(
                        "SELECT target_knot, target_url, phase, token_hash, updated_at FROM handover_state WHERE id = 1",
                        [],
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
                match row {
                    None => Ok(None),
                    Some((target_knot, target_url, phase_str, token_hash, updated_at)) => {
                        Ok(Some(HandoverRecord {
                            repo: repo_did,
                            target_knot: KnotId::new(target_knot)
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            target_url,
                            phase: phase_str
                                .parse::<HandoverPhase>()
                                .map_err(|e| PortError::Corrupt(e.to_string()))?,
                            token_hash,
                            updated_at: UnixSeconds::new(updated_at),
                        }))
                    }
                }
            })
            .await
        })
    }

    fn put_handover<'a>(
        &'a self,
        repo: &'a RepoDid,
        record: HandoverRecord,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO handover_state (id, target_knot, target_url, phase, token_hash, updated_at) VALUES (1, ?1, ?2, ?3, ?4, ?5)",
                    params![
                        record.target_knot.as_str(),
                        &record.target_url,
                        record.phase.as_str(),
                        &record.token_hash,
                        record.updated_at.get(),
                    ],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn apply_compaction<'a>(
        &'a self,
        repo: &'a RepoDid,
        swap_tx: CompactionSwapTx,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql)?;

                // 1. Insert the new consolidated L1 pack metadata row.
                let pack = &swap_tx.new_pack;
                let (state_str, retiring_at) = match pack.state {
                    PackState::Active => ("active", None),
                    PackState::Retiring { retiring_at_secs } => ("retiring", Some(retiring_at_secs)),
                };
                tx.execute(
                    "INSERT OR REPLACE INTO git_packs (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        &pack.pack_id,
                        i64::from(pack.level),
                        pack.byte_size as i64,
                        pack.object_count as i64,
                        pack.inline_bytes.as_deref(),
                        state_str,
                        retiring_at,
                        pack.created_at_secs,
                    ],
                )
                .map_err(map_sql)?;

                // 2. Re-point every surviving reachable object to the new L1 pack.
                {
                    let mut stmt = tx
                        .prepare(
                            "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                        )
                        .map_err(map_sql)?;
                    for loc in &swap_tx.new_objects {
                        let base_bytes = loc.delta_base.as_ref().map(Oid::as_bytes);
                        stmt.execute(params![
                            loc.oid.as_bytes(),
                            i64::from(loc.kind.as_u8()),
                            &loc.pack_id,
                            loc.pack_offset as i64,
                            loc.compressed_len as i64,
                            loc.uncompressed_len as i64,
                            base_bytes,
                        ])
                        .map_err(map_sql)?;
                    }
                }

                // 3. Remove pruned/unreachable object rows that still point to
                //    retired packs, and mark those packs retiring with grace.
                let retire_at = swap_tx.retiring_at.get();
                for retire_id in &swap_tx.retire_pack_ids {
                    if retire_id == &pack.pack_id {
                        continue;
                    }
                    tx.execute(
                        "DELETE FROM git_objects WHERE pack_id = ?1",
                        params![retire_id],
                    )
                    .map_err(map_sql)?;
                    tx.execute(
                        "UPDATE git_packs SET state = 'retiring', retiring_at = ?1 WHERE pack_id = ?2",
                        params![retire_at, retire_id],
                    )
                    .map_err(map_sql)?;
                }

                // 4. Prune commit-graph rows for unreachable commits no longer
                //    present in `git_objects`, and clear pending schedule.
                tx.execute(
                    "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
                    [],
                )
                .map_err(map_sql)?;
                tx.execute("DELETE FROM compaction_schedule WHERE id = 1", [])
                    .map_err(map_sql)?;

                tx.commit().map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn storage_usage<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<StorageUsage, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let pack_bytes: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(byte_size), 0) FROM git_packs WHERE state = 'active'",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(map_sql)?;
                let lfs_bytes: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(size), 0) FROM lfs_objects",
                        [],
                        |row| row.get(0),
                    )
                    .map_err(map_sql)?;
                let blob_bytes: i64 = conn
                    .query_row("SELECT COALESCE(SUM(size), 0) FROM blobs", [], |row| {
                        row.get(0)
                    })
                    .map_err(map_sql)?;
                Ok(StorageUsage {
                    pack_bytes: pack_bytes.max(0) as u64,
                    lfs_bytes: lfs_bytes.max(0) as u64,
                    blob_bytes: blob_bytes.max(0) as u64,
                })
            })
            .await
        })
    }

    fn record_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
        size: u64,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let oid = oid.to_owned();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO lfs_objects (oid, size, created_at) VALUES (?1, ?2, ?3)",
                    params![&oid, size as i64, now_unix_secs()],
                )
                .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn delete_lfs_object<'a>(
        &'a self,
        repo: &'a RepoDid,
        oid: &'a str,
    ) -> BoxFuture<'a, Result<(), PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        let oid = oid.to_owned();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                conn.execute("DELETE FROM lfs_objects WHERE oid = ?1", params![&oid])
                    .map_err(map_sql)?;
                Ok(())
            })
            .await
        })
    }

    fn export_git_snapshot<'a>(
        &'a self,
        repo: &'a RepoDid,
    ) -> BoxFuture<'a, Result<RepoGitSnapshot, PortError>> {
        let this = self.clone();
        let repo = repo.clone();
        Box::pin(async move {
            let Some(conn) = this.get_or_open(&repo, false).await? else {
                return Err(PortError::NotFound(repo.as_str().to_owned()));
            };
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(map_sql)?;
                let meta = load_repo_meta_tx(&tx)?
                    .ok_or_else(|| PortError::NotFound(repo.as_str().to_owned()))?;
                let ref_snapshot = load_ref_snapshot_tx(&tx, meta.default_branch.clone())?;

                let packs = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at \
                             FROM git_packs ORDER BY created_at ASC",
                        )
                        .map_err(map_sql)?;
                    let rows = stmt
                        .query_map([], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, i64>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, i64>(3)?,
                                row.get::<_, Option<Vec<u8>>>(4)?,
                                row.get::<_, String>(5)?,
                                row.get::<_, Option<i64>>(6)?,
                                row.get::<_, i64>(7)?,
                            ))
                        })
                        .map_err(map_sql)?;
                    let mut out = Vec::new();
                    for item in rows {
                        let (
                            pack_id,
                            level,
                            size,
                            count,
                            inline,
                            state_str,
                            retiring_at,
                            created_at,
                        ) = item.map_err(map_sql)?;
                        let state = match state_str.as_str() {
                            "active" => PackState::Active,
                            "retiring" => PackState::Retiring {
                                retiring_at_secs: retiring_at.unwrap_or(0),
                            },
                            other => {
                                return Err(PortError::Corrupt(format!("bad pack state {other}")));
                            }
                        };
                        out.push(PackMeta {
                            pack_id,
                            level: level as u8,
                            byte_size: size as u64,
                            object_count: count as u64,
                            inline_bytes: inline.map(Bytes::from),
                            state,
                            created_at_secs: created_at,
                        });
                    }
                    out
                };

                let objects = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
                             FROM git_objects ORDER BY pack_id ASC, pack_offset ASC",
                        )
                        .map_err(map_sql)?;
                    let rows = stmt
                        .query_map([], |row| {
                            Ok((
                                row.get::<_, Vec<u8>>(0)?,
                                row.get::<_, i64>(1)?,
                                row.get::<_, String>(2)?,
                                row.get::<_, i64>(3)?,
                                row.get::<_, i64>(4)?,
                                row.get::<_, i64>(5)?,
                                row.get::<_, Option<Vec<u8>>>(6)?,
                            ))
                        })
                        .map_err(map_sql)?;
                    let mut out = Vec::new();
                    for item in rows {
                        let (oid_bytes, kind_num, pack_id, offset, clen, ulen, base_bytes) =
                            item.map_err(map_sql)?;
                        let oid = Oid::from_bytes(&oid_bytes)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?;
                        let kind = ObjectKind::from_u8(kind_num as u8).ok_or_else(|| {
                            PortError::Corrupt(format!("bad object kind {kind_num}"))
                        })?;
                        let delta_base = base_bytes
                            .as_deref()
                            .map(Oid::from_bytes)
                            .transpose()
                            .map_err(|e| PortError::Corrupt(e.to_string()))?;
                        out.push(PackLocation {
                            oid,
                            kind,
                            pack_id,
                            pack_offset: offset as u64,
                            compressed_len: clen as u64,
                            uncompressed_len: ulen as u64,
                            delta_base,
                        });
                    }
                    out
                };

                let commits = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
                             FROM git_commits ORDER BY committer_time DESC, oid ASC",
                        )
                        .map_err(map_sql)?;
                    let rows = stmt
                        .query_map([], |row| Ok(decode_commit_row(row)))
                        .map_err(map_sql)?;
                    let mut out = Vec::new();
                    for item in rows {
                        out.push(item.map_err(map_sql)??);
                    }
                    out
                };

                Ok(RepoGitSnapshot {
                    object_format: meta.object_format,
                    default_branch: Some(meta.default_branch),
                    refs: ref_snapshot.refs,
                    packs,
                    objects,
                    commits,
                })
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use prusik_atproto::K256Signer;
    use prusik_atrepo::{Ipld, commit_records, decode_car, encode, read_tree};
    use prusik_ports::SocialRecordMeta;

    use super::*;

    fn sample_repo(did: &str) -> HostedRepo {
        HostedRepo {
            did: RepoDid::new(did).unwrap(),
            owner: AccountDid::new("did:plc:owner").unwrap(),
            rkey: RepoRkey::new("prusik").unwrap(),
            name: RepoName::new("prusik").unwrap(),
            object_format: ObjectFormat::Sha1,
            visibility: Visibility::Public,
            contribution_policy: ContributionPolicy::Anyone,
            default_branch: BranchName::new("main").unwrap(),
            description: Some("test repo".into()),
            created_at_secs: 1_700_000_000,
        }
    }

    #[tokio::test]
    async fn concurrent_push_cas_allows_exactly_one_winner() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
        let repo = sample_repo("did:plc:concurrentrepo");
        store.create_repo(repo.clone()).await.unwrap();

        let ref_main = RefName::new("refs/heads/main").unwrap();
        let oid_init = Oid::from_hex(&"1".repeat(40)).unwrap();
        let oid_a = Oid::from_hex(&"a".repeat(40)).unwrap();
        let oid_b = Oid::from_hex(&"b".repeat(40)).unwrap();

        // Seed initial branch
        store
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: ref_main.clone(),
                        transition: RefTransition::Create { new: oid_init },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: "inline:1".into(),
                        level: 0,
                        byte_size: 16,
                        object_count: 1,
                        inline_bytes: Some(Bytes::from_static(b"PACK\0\0\0\x02")),
                        state: PackState::Active,
                        created_at_secs: 100,
                    }),
                    objects: vec![PackLocation {
                        oid: oid_init,
                        kind: ObjectKind::Commit,
                        pack_id: "inline:1".into(),
                        pack_offset: 12,
                        compressed_len: 4,
                        uncompressed_len: 10,
                        delta_base: None,
                    }],
                    commits: vec![CommitRow {
                        oid: oid_init,
                        tree_oid: Oid::from_hex(&"2".repeat(40)).unwrap(),
                        parents: vec![],
                        author_time: 100,
                        committer_time: 100,
                        author_line: "Ray <ray@example.com>".into(),
                        summary: "initial".into(),
                    }],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        // Race two concurrent advances from oid_init -> oid_a and oid_init ->
        // oid_b
        let s1 = store.clone();
        let s2 = store.clone();
        let d1 = repo.did.clone();
        let d2 = repo.did.clone();
        let r1 = ref_main.clone();
        let r2 = ref_main.clone();

        let (res1, res2) = tokio::join!(
            s1.commit_push(
                &d1,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: r1,
                        transition: RefTransition::Advance {
                            old: oid_init,
                            new: oid_a,
                        },
                    }],
                    new_default_branch: None,
                    pack: None,
                    objects: vec![],
                    commits: vec![],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            ),
            s2.commit_push(
                &d2,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: r2,
                        transition: RefTransition::Advance {
                            old: oid_init,
                            new: oid_b,
                        },
                    }],
                    new_default_branch: None,
                    pack: None,
                    objects: vec![],
                    commits: vec![],
                    record_writes: vec![],
                    at_commit: None,
                    outbox: None,
                },
            ),
        );

        let wins = [res1.is_ok(), res2.is_ok()]
            .into_iter()
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1, "exactly one concurrent CAS push must win");
        let loser = if res1.is_err() {
            res1.unwrap_err()
        } else {
            res2.unwrap_err()
        };
        assert!(matches!(loser, PortError::CasConflict(_)));

        let snap = store.list_refs(&repo.did).await.unwrap();
        let winner_oid = snap.refs[&ref_main];
        assert!(winner_oid == oid_a || winner_oid == oid_b);

        // Verify pack inline bytes & object lookup persisted
        let packs = store.list_packs(&repo.did).await.unwrap();
        assert_eq!(packs.len(), 1);
        assert_eq!(
            packs[0].inline_bytes.as_deref(),
            Some(&b"PACK\0\0\0\x02"[..])
        );
        let locs = store.lookup_objects(&repo.did, &[oid_init]).await.unwrap();
        assert_eq!(locs[0].as_ref().unwrap().pack_id, "inline:1");
    }

    #[tokio::test]
    async fn commit_records_swap_cas_and_export_car_full_and_non_inclusion_proof() {
        let store = SqliteRepoMetaStore::in_memory();
        let repo = sample_repo("did:plc:carrepo");
        store.create_repo(repo.clone()).await.unwrap();

        let signer = K256Signer::from_slice(&[3u8; 32]).unwrap();
        let col = RecordCollection::new("org.tangled.track.ticket").unwrap();
        let rkey1 = RecordRkey::new("3lubrptx57d10").unwrap();
        let rkey2 = RecordRkey::new("3lubrptx57d20").unwrap();

        let body1 = encode(&Ipld::String("first".into())).unwrap();
        let cid1 = RecordCid::from_dag_cbor(&body1);
        let body2 = encode(&Ipld::String("second".into())).unwrap();
        let cid2 = RecordCid::from_dag_cbor(&body2);

        let mut records_map = BTreeMap::new();
        records_map.insert(format!("{col}/{rkey1}"), cid1.cid());
        records_map.insert(format!("{col}/{rkey2}"), cid2.cid());

        let rev1 = Tid::from_parts(1_700_000_000_000_000, 1).unwrap();
        let committed = commit_records(
            repo.did.as_str(),
            rev1.as_str(),
            &records_map,
            &[(&cid1.cid(), &body1), (&cid2.cid(), &body2)],
            &signer,
        )
        .unwrap();

        let at_commit = SignedAtCommit {
            head: CommitHead {
                cid: committed.commit.record_cid,
                rev: rev1,
                data_cid: RecordCid::new(committed.data).unwrap(),
            },
            commit_bytes: Bytes::from(committed.commit.bytes.clone()),
        };

        store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![
                        RecordWrite {
                            collection: col.clone(),
                            rkey: rkey1.clone(),
                            swap: SwapCondition::MustNotExist,
                            kind: RecordWriteKind::Put {
                                cid: cid1,
                                body: Bytes::from(body1.clone()),
                            },
                            social: Some(SocialRecordMeta {
                                author: repo.owner.clone(),
                                parent: None,
                                erased: false,
                            }),
                        },
                        RecordWrite {
                            collection: col.clone(),
                            rkey: rkey2.clone(),
                            swap: SwapCondition::MustNotExist,
                            kind: RecordWriteKind::Put {
                                cid: cid2,
                                body: Bytes::from(body2.clone()),
                            },
                            social: Some(SocialRecordMeta {
                                author: repo.owner.clone(),
                                parent: None,
                                erased: false,
                            }),
                        },
                    ],
                    at_commit: at_commit.clone(),
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev: rev1,
                        visibility: Visibility::Public,
                        frame: Bytes::from_static(b"frame1"),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();

        // Stale swapRecord returns InvalidSwap with current CID
        let stale_err = store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![RecordWrite {
                        collection: col.clone(),
                        rkey: rkey1.clone(),
                        swap: SwapCondition::Matches(cid2),
                        kind: RecordWriteKind::Put {
                            cid: cid2,
                            body: Bytes::from(body2.clone()),
                        },
                        social: None,
                    }],
                    at_commit,
                    outbox: None,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            stale_err,
            PortError::InvalidSwap { current_cid, .. } if current_cid == cid1
        ));

        // Full CAR export decodes cleanly to the exact MST
        let full_car = store.export_car(&repo.did, None).await.unwrap().unwrap();
        let decoded_full = decode_car(&full_car).unwrap();
        assert_eq!(decoded_full.roots, vec![committed.commit.cid]);
        let full_blocks: BTreeMap<Cid, Vec<u8>> = decoded_full.blocks.into_iter().collect();
        assert_eq!(
            read_tree(committed.data, &full_blocks).unwrap(),
            records_map
        );

        // Single-record non-inclusion CAR export succeeds and excludes
        // unrelated record bodies
        let proof_car = store
            .export_car(&repo.did, Some("org.tangled.track.ticket/3lubrptx57d15"))
            .await
            .unwrap()
            .unwrap();
        let decoded_proof = decode_car(&proof_car).unwrap();
        assert_eq!(decoded_proof.roots, vec![committed.commit.cid]);
        assert!(
            !decoded_proof.blocks.iter().any(|(c, _)| *c == cid1.cid()),
            "non-inclusion proof must not bundle unrelated record bodies"
        );

        // Outbox pending -> mark delivered
        let pending = store.outbox_pending(&repo.did, 10).await.unwrap();
        assert_eq!(pending.len(), 1);
        store.mark_outbox_delivered(&repo.did, &rev1).await.unwrap();
        assert!(
            store
                .outbox_pending(&repo.did, 10)
                .await
                .unwrap()
                .is_empty()
        );

        // Blob listing with since TID filter
        let b1 = BlobCid::from_bytes(b"blob-1");
        let b2 = BlobCid::from_bytes(b"blob-2");
        let rev2 = Tid::from_parts(1_700_000_001_000_000, 1).unwrap();
        store
            .register_blob(
                &repo.did,
                StoredBlobMeta {
                    cid: b1,
                    mime_type: "image/png".into(),
                    size: 6,
                    rev: Some(rev1),
                    created_at_secs: 100,
                },
            )
            .await
            .unwrap();
        store
            .register_blob(
                &repo.did,
                StoredBlobMeta {
                    cid: b2,
                    mime_type: "image/png".into(),
                    size: 6,
                    rev: Some(rev2),
                    created_at_secs: 101,
                },
            )
            .await
            .unwrap();
        let since_page = store
            .list_blobs(&repo.did, Some(&rev1), None, 10)
            .await
            .unwrap();
        assert_eq!(since_page.cids, vec![b2]);

        // JTI single-use admission
        assert!(
            store
                .admit_jti(&repo.did, &repo.owner, "jti-1", u64::MAX / 2)
                .await
                .unwrap()
        );
        assert!(
            !store
                .admit_jti(&repo.did, &repo.owner, "jti-1", u64::MAX / 2)
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn commit_graph_social_standing_private_ops_pack_retirement_and_disk_heads() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
        let mut repo = sample_repo("did:plc:graphrepo");
        repo.visibility = Visibility::Private;
        store.create_repo(repo.clone()).await.unwrap();

        let c1 = Oid::from_hex(&"1".repeat(40)).unwrap();
        let c2 = Oid::from_hex(&"2".repeat(40)).unwrap();
        let c3 = Oid::from_hex(&"3".repeat(40)).unwrap();
        let tree = Oid::from_hex(&"9".repeat(40)).unwrap();

        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let rev3 = Tid::from_parts(1_700_000_000_000_003, 1).unwrap();

        let signer = K256Signer::from_slice(&[7u8; 32]).unwrap();
        let collab = AccountDid::new("did:plc:collab").unwrap();
        let stranger = AccountDid::new("did:plc:stranger").unwrap();
        let collab_col = RecordCollection::new("org.tangled.graph.collaborator").unwrap();
        let collab_rkey = RecordRkey::new(collab.as_str()).unwrap();
        let collab_body = encode(&Ipld::String("grant".into())).unwrap();
        let collab_cid = RecordCid::from_dag_cbor(&collab_body);

        let mut map = BTreeMap::new();
        map.insert(format!("{collab_col}/{collab_rkey}"), collab_cid.cid());
        let committed = commit_records(
            repo.did.as_str(),
            rev1.as_str(),
            &map,
            &[(&collab_cid.cid(), &collab_body)],
            &signer,
        )
        .unwrap();
        let signed_commit = SignedAtCommit {
            head: CommitHead {
                cid: committed.commit.record_cid,
                rev: rev1,
                data_cid: RecordCid::new(committed.data).unwrap(),
            },
            commit_bytes: Bytes::from(committed.commit.bytes.clone()),
        };

        store
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: c3 },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: "packs/p1.pack".into(),
                        level: 0,
                        byte_size: 128,
                        object_count: 3,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 100,
                    }),
                    objects: vec![],
                    commits: vec![
                        CommitRow {
                            oid: c1,
                            tree_oid: tree,
                            parents: vec![],
                            author_time: 100,
                            committer_time: 100,
                            author_line: "Ray <ray@example.com>".into(),
                            summary: "c1".into(),
                        },
                        CommitRow {
                            oid: c2,
                            tree_oid: tree,
                            parents: vec![c1],
                            author_time: 200,
                            committer_time: 200,
                            author_line: "Ray <ray@example.com>".into(),
                            summary: "c2".into(),
                        },
                        CommitRow {
                            oid: c3,
                            tree_oid: tree,
                            parents: vec![c2],
                            author_time: 300,
                            committer_time: 300,
                            author_line: "Ray <ray@example.com>".into(),
                            summary: "c3".into(),
                        },
                    ],
                    record_writes: vec![RecordWrite {
                        collection: collab_col.clone(),
                        rkey: collab_rkey.clone(),
                        swap: SwapCondition::MustNotExist,
                        kind: RecordWriteKind::Put {
                            cid: collab_cid,
                            body: Bytes::from(collab_body),
                        },
                        social: None,
                    }],
                    at_commit: Some(signed_commit.clone()),
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev: rev1,
                        visibility: Visibility::Private,
                        frame: Bytes::from_static(b"priv-1"),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();

        // Commit-graph query with tip and exclusive cursor pagination
        let page1 = store
            .query_commits(
                &repo.did,
                CommitGraphQuery {
                    tip: Some(c3),
                    cursor: None,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        assert_eq!(page1.commits.len(), 2);
        assert_eq!(page1.commits[0].oid, c3);
        assert_eq!(page1.commits[1].oid, c2);
        assert_eq!(page1.next_cursor, Some(c2));

        let page2 = store
            .query_commits(
                &repo.did,
                CommitGraphQuery {
                    tip: Some(c3),
                    cursor: page1.next_cursor,
                    limit: 2,
                },
            )
            .await
            .unwrap();
        assert_eq!(page2.commits.len(), 1);
        assert_eq!(page2.commits[0].oid, c1);
        assert_eq!(page2.next_cursor, None);

        // Social standing distinguishes owner, collaborator, and stranger
        assert_eq!(
            store
                .social_standing(&repo.did, &repo.owner)
                .await
                .unwrap()
                .role,
            RepoRole::Owner
        );
        assert_eq!(
            store
                .social_standing(&repo.did, &collab)
                .await
                .unwrap()
                .role,
            RepoRole::Collaborator
        );
        assert_eq!(
            store
                .social_standing(&repo.did, &stranger)
                .await
                .unwrap()
                .role,
            RepoRole::Stranger
        );

        // Append two more private ops and verify cursor pagination
        for (rev, payload) in [(rev2, &b"priv-2"[..]), (rev3, &b"priv-3"[..])] {
            store
                .commit_records(
                    &repo.did,
                    RecordCommitTx {
                        writes: vec![],
                        at_commit: signed_commit.clone(),
                        outbox: Some(OutboxEntry {
                            repo_did: repo.did.clone(),
                            rev,
                            visibility: Visibility::Private,
                            frame: Bytes::copy_from_slice(payload),
                            delivered: false,
                            attempts: 0,
                            next_retry_at_secs: 0,
                        }),
                    },
                )
                .await
                .unwrap();
        }
        let ops1 = store.list_private_ops(&repo.did, None, 2).await.unwrap();
        assert_eq!(ops1.ops.len(), 2);
        assert_eq!(ops1.next_cursor, Some(rev2));
        let ops2 = store
            .list_private_ops(&repo.did, ops1.next_cursor.as_ref(), 2)
            .await
            .unwrap();
        assert_eq!(ops2.ops.len(), 1);
        assert_eq!(ops2.ops[0].rev, rev3);
        assert_eq!(ops2.next_cursor, None);

        // Append a public outbox entry after older private ops to verify
        // outbox_pending excludes private ops and never head-of-line starves
        // public entries.
        let rev4 = Tid::from_parts(1_700_000_000_000_004, 1).unwrap();
        store
            .commit_records(
                &repo.did,
                RecordCommitTx {
                    writes: vec![],
                    at_commit: signed_commit.clone(),
                    outbox: Some(OutboxEntry {
                        repo_did: repo.did.clone(),
                        rev: rev4,
                        visibility: Visibility::Public,
                        frame: Bytes::from_static(b"pub-after-priv"),
                        delivered: false,
                        attempts: 0,
                        next_retry_at_secs: 0,
                    }),
                },
            )
            .await
            .unwrap();
        let pending_pub = store.outbox_pending(&repo.did, 1).await.unwrap();
        assert_eq!(pending_pub.len(), 1);
        assert_eq!(pending_pub[0].rev, rev4);
        assert_eq!(pending_pub[0].visibility, Visibility::Public);

        // Retire packs and schedule compaction
        let retired = store
            .retire_packs(&repo.did, vec!["packs/p1.pack".into()], 999)
            .await
            .unwrap();
        assert_eq!(retired, 1);
        let packs = store.list_packs(&repo.did).await.unwrap();
        assert_eq!(
            packs[0].state,
            PackState::Retiring {
                retiring_at_secs: 999
            }
        );
        store.schedule_compaction(&repo.did, 300).await.unwrap();

        // Disk heads discovery works both with active WAL writer open and on a
        // fresh handle
        let live_heads = store.heads().await.unwrap();
        assert_eq!(live_heads.len(), 1);
        assert_eq!(live_heads[0].0, repo.did);

        let fresh = SqliteRepoMetaStore::open(dir.path()).unwrap();
        let heads = fresh.heads().await.unwrap();
        assert_eq!(heads.len(), 1);
        assert_eq!(heads[0].0, repo.did);

        // Delete removes DB files and subsequent read-only heads() scan does
        // not recreate them
        let db_path = dir
            .path()
            .join("repos")
            .join(format!("{}.sqlite", sanitize_did(&repo.did)));
        assert!(db_path.exists());
        store.delete_repo(&repo.did).await.unwrap();
        fresh.delete_repo(&repo.did).await.unwrap();
        assert!(!db_path.exists());
        assert!(fresh.get_repo(&repo.did).await.unwrap().is_none());
        assert!(fresh.heads().await.unwrap().is_empty());
        assert!(!db_path.exists());
    }

    #[tokio::test]
    async fn m3_leases_import_handover_lfs_storage_and_atomic_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteRepoMetaStore::open(dir.path()).unwrap();
        let repo = sample_repo("did:plc:m3repo");
        store.create_repo(repo.clone()).await.unwrap();

        // 1. Space leases: monotonic lease_version + expiry revocation.
        let idx1 = ServiceDid::new("did:web:indexer1.example.com").unwrap();
        let idx2 = ServiceDid::new("did:web:indexer2.example.com").unwrap();
        let l1 = store
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: idx1.clone(),
                    expires_at: UnixSeconds::new(1_700_000_500),
                    lease_seconds: 500,
                    notify_url: Some("https://indexer1.example.com".into()),
                    lease_version: 0,
                },
            )
            .await
            .unwrap();
        assert_eq!(l1.lease_version, 1);

        let l2 = store
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: idx2.clone(),
                    expires_at: UnixSeconds::new(1_700_005_000),
                    lease_seconds: 5_000,
                    notify_url: None,
                    lease_version: 0,
                },
            )
            .await
            .unwrap();
        assert_eq!(l2.lease_version, 2);
        assert_eq!(store.list_leases(&repo.did).await.unwrap().len(), 2);

        let revoked = store
            .revoke_expired_leases(&repo.did, UnixSeconds::new(1_700_001_000))
            .await
            .unwrap();
        assert_eq!(revoked, 1);
        let remaining = store.list_leases(&repo.did).await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].indexer, idx2);

        // Renewing after revocation strictly advances lease_version past
        // revoked version.
        let l2_renewed = store
            .upsert_lease(
                &repo.did,
                SpaceLease {
                    indexer: idx2.clone(),
                    expires_at: UnixSeconds::new(1_700_009_000),
                    lease_seconds: 8_000,
                    notify_url: None,
                    lease_version: 0,
                },
            )
            .await
            .unwrap();
        assert!(l2_renewed.lease_version > l2.lease_version);

        // 2. Import state & handover state persistence.
        assert!(store.get_import_state(&repo.did).await.unwrap().is_none());
        let imp = ImportState {
            repo: repo.did.clone(),
            source_url: "https://git.example.com/org/repo.git".into(),
            status: ImportStatusKind::Fetching,
            message: Some("cloning".into()),
            updated_at: UnixSeconds::new(1_700_000_100),
        };
        store
            .put_import_state(&repo.did, imp.clone())
            .await
            .unwrap();
        assert_eq!(store.get_import_state(&repo.did).await.unwrap(), Some(imp));

        assert!(store.get_handover(&repo.did).await.unwrap().is_none());
        let ho = HandoverRecord {
            repo: repo.did.clone(),
            target_knot: KnotId::new("did:web:foster.example.com").unwrap(),
            target_url: "https://foster.example.com".into(),
            phase: HandoverPhase::Pending,
            token_hash: "deadbeef".into(),
            updated_at: UnixSeconds::new(1_700_000_200),
        };
        store.put_handover(&repo.did, ho.clone()).await.unwrap();
        assert_eq!(store.get_handover(&repo.did).await.unwrap(), Some(ho));

        // 3. Storage usage: active packs + ATProto blobs + LFS objects.
        let oid_keep = Oid::from_hex(&"a".repeat(40)).unwrap();
        let oid_orphan = Oid::from_hex(&"b".repeat(40)).unwrap();
        store
            .commit_push(
                &repo.did,
                PushCommitTx {
                    ref_updates: vec![RefUpdate {
                        name: RefName::new("refs/heads/main").unwrap(),
                        transition: RefTransition::Create { new: oid_keep },
                    }],
                    new_default_branch: None,
                    pack: Some(PackMeta {
                        pack_id: "l0-a".into(),
                        level: 0,
                        byte_size: 1_000,
                        object_count: 2,
                        inline_bytes: None,
                        state: PackState::Active,
                        created_at_secs: 100,
                    }),
                    objects: vec![
                        PackLocation {
                            oid: oid_keep,
                            kind: ObjectKind::Blob,
                            pack_id: "l0-a".into(),
                            pack_offset: 12,
                            compressed_len: 50,
                            uncompressed_len: 100,
                            delta_base: None,
                        },
                        PackLocation {
                            oid: oid_orphan,
                            kind: ObjectKind::Blob,
                            pack_id: "l0-a".into(),
                            pack_offset: 62,
                            compressed_len: 50,
                            uncompressed_len: 100,
                            delta_base: None,
                        },
                    ],
                    commits: Vec::new(),
                    record_writes: Vec::new(),
                    at_commit: None,
                    outbox: None,
                },
            )
            .await
            .unwrap();

        let blob_cid = BlobCid::from_bytes(b"atproto-blob");
        store
            .register_blob(
                &repo.did,
                StoredBlobMeta {
                    cid: blob_cid,
                    mime_type: "application/octet-stream".into(),
                    size: 250,
                    rev: None,
                    created_at_secs: 100,
                },
            )
            .await
            .unwrap();
        let lfs_oid = "1".repeat(64);
        store
            .record_lfs_object(&repo.did, &lfs_oid, 4_000)
            .await
            .unwrap();
        let usage = store.storage_usage(&repo.did).await.unwrap();
        assert_eq!(usage.pack_bytes, 1_000);
        assert_eq!(usage.blob_bytes, 250);
        assert_eq!(usage.lfs_bytes, 4_000);
        assert_eq!(usage.total_bytes(), 5_250);

        store.delete_lfs_object(&repo.did, &lfs_oid).await.unwrap();
        assert_eq!(store.storage_usage(&repo.did).await.unwrap().lfs_bytes, 0);

        // 4. Atomic compaction swap + due schedule + retired pack GC helpers.
        store.schedule_compaction(&repo.did, 0).await.unwrap();
        assert!(
            store
                .take_due_compaction(&repo.did, now_unix_secs() + 10)
                .await
                .unwrap()
        );
        assert!(
            !store
                .take_due_compaction(&repo.did, now_unix_secs() + 10)
                .await
                .unwrap()
        );

        store
            .apply_compaction(
                &repo.did,
                CompactionSwapTx {
                    new_pack: PackMeta {
                        pack_id: "l1-compacted".into(),
                        level: 1,
                        byte_size: 400,
                        object_count: 1,
                        inline_bytes: Some(Bytes::from_static(b"PACK-L1")),
                        state: PackState::Active,
                        created_at_secs: 200,
                    },
                    new_objects: vec![PackLocation {
                        oid: oid_keep,
                        kind: ObjectKind::Blob,
                        pack_id: "l1-compacted".into(),
                        pack_offset: 12,
                        compressed_len: 40,
                        uncompressed_len: 100,
                        delta_base: None,
                    }],
                    retire_pack_ids: vec!["l0-a".into()],
                    retiring_at: UnixSeconds::new(1_700_000_900),
                },
            )
            .await
            .unwrap();

        // Storage usage now reflects only active L1 pack (400), not retired L0.
        assert_eq!(
            store.storage_usage(&repo.did).await.unwrap().pack_bytes,
            400
        );
        let locs = store
            .lookup_objects(&repo.did, &[oid_keep, oid_orphan])
            .await
            .unwrap();
        assert_eq!(locs[0].as_ref().unwrap().pack_id, "l1-compacted");
        assert!(
            locs[1].is_none(),
            "pruned orphan must be removed from index"
        );

        // Expired retired pack discovery + permanent deletion.
        assert!(
            store
                .expired_retiring_packs(&repo.did, 1_700_000_899)
                .await
                .unwrap()
                .is_empty()
        );
        let expired = store
            .expired_retiring_packs(&repo.did, 1_700_000_900)
            .await
            .unwrap();
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].pack_id, "l0-a");
        assert_eq!(
            store
                .delete_retired_packs(&repo.did, vec!["l0-a".into()])
                .await
                .unwrap(),
            1
        );
        assert_eq!(store.list_packs(&repo.did).await.unwrap().len(), 1);

        // Export consistent Git snapshot capturing format, default branch,
        // refs, active inline pack, surviving object location, and commits.
        let snapshot = store.export_git_snapshot(&repo.did).await.unwrap();
        assert_eq!(snapshot.object_format, repo.object_format);
        assert_eq!(snapshot.default_branch.as_ref(), Some(&repo.default_branch));
        assert_eq!(snapshot.packs.len(), 1);
        assert_eq!(snapshot.packs[0].pack_id, "l1-compacted");
        assert_eq!(
            snapshot.packs[0].inline_bytes.as_deref(),
            Some(b"PACK-L1".as_slice())
        );
        assert_eq!(snapshot.objects.len(), 1);
        assert_eq!(snapshot.objects[0].oid, oid_keep);
        assert_eq!(
            snapshot.refs.get(&RefName::new("refs/heads/main").unwrap()),
            Some(&oid_keep)
        );
    }
}
