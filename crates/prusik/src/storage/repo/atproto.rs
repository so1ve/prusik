use std::collections::HashSet;

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{
    BlobListPage, Clock, CommitHead, HistoricalRecordBlock, ListRecordVersionsQuery,
    ListRecordsQuery, OutboxEntry, PortError, PrivateOp, PrivateOpsPage, RecordCidEntry,
    RecordCommitResult, RecordCommitTx, RecordVersionEntry, RecordVersionsPage, RecordWrite,
    RecordWriteKind, SignedAtCommit, StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid, Visibility,
};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::schema;
use crate::SystemClock;
use crate::storage::sqlite_util::{SqliteExt, map_sql};

/// Maximum number of retained private outbox frames per repository (matching
/// `EXPORT_FRAME_WINDOW` in `prusik-core` and Cloudflare Worker `RepoDO`).
pub(super) const EXPORT_FRAME_WINDOW: usize = 5_000;

/// Maximum exponential backoff delay in seconds for failed public outbox
/// deliveries (matching `worker/src/repo/alarm.ts`).
const MAX_OUTBOX_BACKOFF_SECS: i64 = 3_600;

#[derive(FromRow)]
struct RecordBodyRow {
    #[row(from_str)]
    cid: RecordCid,
    #[row(bytes)]
    body: Bytes,
}

#[derive(FromRow)]
struct ListedRecordRow {
    #[row(from_str)]
    rkey: RecordRkey,
    #[row(from_str)]
    cid: RecordCid,
    #[row(bytes)]
    body: Bytes,
}

#[derive(FromRow)]
struct RecordVersionRow {
    #[row(from_str)]
    cid: Option<RecordCid>,
    change_id: String,
    #[row(from_str)]
    editor: AccountDid,
    created_at: String,
}

impl From<RecordVersionRow> for RecordVersionEntry {
    fn from(row: RecordVersionRow) -> Self {
        Self {
            cid: row.cid,
            change_id: row.change_id,
            editor: row.editor,
            created_at: row.created_at,
        }
    }
}

#[derive(FromRow)]
struct StoredRecordRow {
    #[row(from_str)]
    collection: RecordCollection,
    #[row(from_str)]
    rkey: RecordRkey,
    #[row(from_str)]
    cid: RecordCid,
    #[row(bytes)]
    body: Bytes,
}

impl From<StoredRecordRow> for StoredRecord {
    fn from(row: StoredRecordRow) -> Self {
        Self {
            collection: row.collection,
            rkey: row.rkey,
            cid: row.cid,
            body: row.body,
        }
    }
}

#[derive(FromRow)]
struct RecordCidRow {
    #[row(from_str)]
    collection: RecordCollection,
    #[row(from_str)]
    rkey: RecordRkey,
    #[row(from_str)]
    cid: RecordCid,
}

impl From<RecordCidRow> for RecordCidEntry {
    fn from(row: RecordCidRow) -> Self {
        Self {
            collection: row.collection,
            rkey: row.rkey,
            cid: row.cid,
        }
    }
}

#[derive(FromRow)]
struct CollectionRow {
    #[row(from_str)]
    collection: RecordCollection,
}

#[derive(FromRow)]
struct AtCommitRow {
    #[row(from_str)]
    cid: RecordCid,
    #[row(from_str)]
    rev: Tid,
    #[row(from_str)]
    data_cid: RecordCid,
    #[row(bytes)]
    commit_bytes: Bytes,
}

impl From<AtCommitRow> for SignedAtCommit {
    fn from(row: AtCommitRow) -> Self {
        Self {
            head: CommitHead {
                cid: row.cid,
                rev: row.rev,
                data_cid: row.data_cid,
            },
            commit_bytes: row.commit_bytes,
        }
    }
}

#[derive(FromRow)]
struct BlobMetaRow {
    mime_type: String,
    #[row(try_from = "i64")]
    size: u64,
    #[row(from_str)]
    rev: Option<Tid>,
    created_at_secs: i64,
}

#[derive(FromRow)]
struct BlobCidRow {
    #[row(from_str)]
    cid: BlobCid,
}

#[derive(FromRow)]
struct PrivateOpRow {
    #[row(from_str)]
    rev: Tid,
    #[row(bytes)]
    frame: Bytes,
    created_at_secs: i64,
}

impl From<PrivateOpRow> for PrivateOp {
    fn from(row: PrivateOpRow) -> Self {
        Self {
            rev: row.rev,
            frame: row.frame,
            created_at_secs: row.created_at_secs,
        }
    }
}

#[derive(FromRow)]
struct OutboxRow {
    #[row(from_str)]
    rev: Tid,
    #[row(from_str)]
    visibility: Visibility,
    #[row(bytes)]
    frame: Bytes,
    #[row(bool_int)]
    delivered: bool,
    #[row(try_from = "i64")]
    attempts: u32,
    next_retry_at_secs: i64,
}

pub(super) fn apply_record_writes(
    tx: &Transaction<'_>,
    repo: &RepoDid,
    writes: &[RecordWrite],
) -> Result<(), PortError> {
    for write in writes {
        let col = write.collection.as_str();
        let rkey = write.rkey.as_str();
        let current = tx.fetch_opt::<String>(
            "SELECT cid FROM at_records WHERE collection = ?1 AND rkey = ?2",
            params![col, rkey],
        )?;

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
                tx.exec(
                    "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?1, ?2, ?3, ?4)",
                    params![col, rkey, cid.to_string(), body.as_ref()],
                )?;
            }
            RecordWriteKind::Delete => {
                tx.exec(
                    "DELETE FROM at_records WHERE collection = ?1 AND rkey = ?2",
                    params![col, rkey],
                )?;
            }
        }

        if let Some(social) = &write.social {
            tx.exec(
                "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    col,
                    rkey,
                    social.author.as_str(),
                    social.parent.as_deref(),
                    i64::from(social.erased),
                ],
            )?;
        }

        if let Some(version) = &write.version {
            let (cid_str, body_slice): (Option<String>, Option<&[u8]>) = match &write.kind {
                RecordWriteKind::Put { cid, body } => (Some(cid.to_string()), Some(body.as_ref())),
                RecordWriteKind::Delete => (None, None),
            };
            tx.exec(
                "INSERT INTO record_versions (collection, rkey, cid, change_id, editor, created_at, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    col,
                    rkey,
                    cid_str.as_deref(),
                    version.change_id.as_str(),
                    version.editor.as_str(),
                    version.created_at.as_str(),
                    body_slice,
                ],
            )?;
        }
    }

    Ok(())
}

pub(super) fn upsert_at_commit(
    tx: &Transaction<'_>,
    commit: &SignedAtCommit,
) -> Result<(), PortError> {
    tx.exec(
        "INSERT OR REPLACE INTO at_commit (id, cid, rev, data_cid, body) VALUES (1, ?1, ?2, ?3, ?4)",
        params![
            commit.head.cid.to_string(),
            commit.head.rev.as_str(),
            commit.head.data_cid.to_string(),
            commit.commit_bytes.as_ref(),
        ],
    )?;

    Ok(())
}

pub(super) fn insert_outbox(tx: &Transaction<'_>, entry: &OutboxEntry) -> Result<(), PortError> {
    tx.exec(
        "INSERT OR IGNORE INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            entry.rev.as_str(),
            entry.visibility.as_str(),
            entry.frame.as_ref(),
            i64::from(entry.delivered),
            i64::from(entry.attempts),
            entry.next_retry_at_secs,
            SystemClock.now_unix_seconds(),
        ],
    )?;
    if entry.visibility == Visibility::Private {
        prune_private_outbox(tx)?;
    }

    Ok(())
}

pub(super) fn prune_private_outbox(conn: &Connection) -> Result<usize, PortError> {
    let Some(cutoff_rev) = conn.fetch_opt::<String>(
        "SELECT rev FROM outbox WHERE visibility = 'private' ORDER BY rev DESC LIMIT 1 OFFSET ?1",
        params![EXPORT_FRAME_WINDOW as i64],
    )?
    else {
        return Ok(0);
    };
    conn.exec(
        "DELETE FROM outbox WHERE visibility = 'private' AND rev <= ?1",
        params![cutoff_rev],
    )
}

pub(super) fn commit_records(
    conn: &mut Connection,
    repo_did: &RepoDid,
    tx_req: RecordCommitTx,
) -> Result<RecordCommitResult, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    if schema::load_repo_meta(&tx)?.is_none() {
        return Err(PortError::NotFound(repo_did.as_str().to_owned()));
    }
    apply_record_writes(&tx, repo_did, &tx_req.writes)?;
    upsert_at_commit(&tx, &tx_req.at_commit)?;
    if let Some(outbox) = &tx_req.outbox {
        insert_outbox(&tx, outbox)?;
    }
    tx.commit().map_err(map_sql)?;

    Ok(RecordCommitResult {
        head: tx_req.at_commit.head,
    })
}

pub(super) fn record(
    conn: &Connection,
    collection: RecordCollection,
    rkey: RecordRkey,
) -> Result<Option<StoredRecord>, PortError> {
    let row = conn.fetch_opt::<RecordBodyRow>(
        "SELECT cid, body FROM at_records WHERE collection = ?1 AND rkey = ?2",
        params![collection.as_str(), rkey.as_str()],
    )?;
    Ok(row.map(|r| StoredRecord {
        collection,
        rkey,
        cid: r.cid,
        body: r.body,
    }))
}

pub(super) fn list_records(
    conn: &Connection,
    query: &ListRecordsQuery,
) -> Result<Vec<StoredRecord>, PortError> {
    let sql = if query.reverse {
        "SELECT rkey, cid, body FROM at_records WHERE collection = ?1 AND (?2 IS NULL OR rkey > ?2) ORDER BY rkey ASC LIMIT ?3"
    } else {
        "SELECT rkey, cid, body FROM at_records WHERE collection = ?1 AND (?2 IS NULL OR rkey < ?2) ORDER BY rkey DESC LIMIT ?3"
    };
    let rows = conn.fetch_all::<ListedRecordRow>(
        sql,
        params![
            query.collection.as_str(),
            query.cursor.as_deref(),
            i64::from(query.limit),
        ],
    )?;

    Ok(rows
        .into_iter()
        .map(|row| StoredRecord {
            collection: query.collection.clone(),
            rkey: row.rkey,
            cid: row.cid,
            body: row.body,
        })
        .collect())
}

pub(super) fn list_record_versions(
    conn: &Connection,
    query: &ListRecordVersionsQuery,
) -> Result<RecordVersionsPage, PortError> {
    let total_i64 = conn.fetch_one::<i64>(
        "SELECT COUNT(*) FROM record_versions WHERE collection = ?1 AND rkey = ?2",
        params![query.collection.as_str(), query.rkey.as_str()],
    )?;
    let total = usize::try_from(total_i64.max(0)).unwrap_or(0);
    if total == 0 || query.offset >= total || query.limit == 0 {
        return Ok(RecordVersionsPage {
            total,
            versions: Vec::new(),
        });
    }

    let sql = if query.newest_first {
        "SELECT cid, change_id, editor, created_at FROM record_versions \
         WHERE collection = ?1 AND rkey = ?2 ORDER BY id DESC LIMIT ?3 OFFSET ?4"
    } else {
        "SELECT cid, change_id, editor, created_at FROM record_versions \
         WHERE collection = ?1 AND rkey = ?2 ORDER BY id ASC LIMIT ?3 OFFSET ?4"
    };
    let rows = conn.fetch_all::<RecordVersionRow>(
        sql,
        params![
            query.collection.as_str(),
            query.rkey.as_str(),
            i64::from(query.limit),
            i64::try_from(query.offset).unwrap_or(i64::MAX),
        ],
    )?;

    Ok(RecordVersionsPage {
        total,
        versions: rows.into_iter().map(RecordVersionEntry::from).collect(),
    })
}

pub(super) fn historical_record_blocks(
    conn: &Connection,
    cids: &[RecordCid],
) -> Result<Vec<HistoricalRecordBlock>, PortError> {
    if cids.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::with_capacity(cids.len());
    let mut out = Vec::new();
    for &cid in cids {
        if !seen.insert(cid) {
            continue;
        }
        if let Some(body) = conn.fetch_opt::<Vec<u8>>(
            "SELECT body FROM record_versions WHERE cid = ?1 AND body IS NOT NULL LIMIT 1",
            params![cid.to_string()],
        )? {
            out.push(HistoricalRecordBlock {
                cid,
                body: Bytes::from(body),
            });
        }
    }

    Ok(out)
}

pub(super) fn load_all_records(conn: &Connection) -> Result<Vec<StoredRecord>, PortError> {
    let rows = conn.fetch_all::<StoredRecordRow>(
        "SELECT collection, rkey, cid, body FROM at_records ORDER BY collection ASC, rkey ASC",
        [],
    )?;

    Ok(rows.into_iter().map(StoredRecord::from).collect())
}

pub(super) fn list_record_cids(conn: &Connection) -> Result<Vec<RecordCidEntry>, PortError> {
    let rows = conn.fetch_all::<RecordCidRow>(
        "SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC",
        [],
    )?;

    Ok(rows.into_iter().map(RecordCidEntry::from).collect())
}

pub(super) fn has_pending_public_outbox(conn: &Connection) -> Result<bool, PortError> {
    conn.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM outbox WHERE delivered = 0 AND visibility = 'public')",
        [],
    )
}

pub(super) fn collections(conn: &Connection) -> Result<Vec<RecordCollection>, PortError> {
    let rows = conn.fetch_all::<CollectionRow>(
        "SELECT DISTINCT collection FROM at_records ORDER BY collection ASC",
        [],
    )?;

    Ok(rows.into_iter().map(|row| row.collection).collect())
}

pub(super) fn load_head(conn: &Connection) -> Result<Option<SignedAtCommit>, PortError> {
    Ok(conn
        .fetch_opt::<AtCommitRow>(
            "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
            [],
        )?
        .map(SignedAtCommit::from))
}

pub(super) fn export_car(
    conn: &Connection,
    path_filter: Option<&str>,
) -> Result<Option<Bytes>, PortError> {
    let Some(commit) = load_head(conn)? else {
        return Ok(None);
    };
    let records = load_all_records(conn)?;
    let car_bytes = prusik_atrepo::export_repo_car(
        commit.head.cid.cid(),
        &commit.commit_bytes,
        &records,
        path_filter,
    )
    .map_err(|e| PortError::Internal(e.to_string()))?;

    Ok(Some(Bytes::from(car_bytes)))
}

pub(super) fn register_blob(conn: &Connection, blob: &StoredBlobMeta) -> Result<(), PortError> {
    conn.exec(
        "INSERT OR REPLACE INTO blobs (cid, mime_type, size, rev, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            blob.cid.to_string(),
            &blob.mime_type,
            blob.size as i64,
            blob.rev.as_ref().map(Tid::as_str),
            blob.created_at_secs,
        ],
    )?;

    Ok(())
}

pub(super) fn get_blob_meta(
    conn: &Connection,
    cid: BlobCid,
) -> Result<Option<StoredBlobMeta>, PortError> {
    let row = conn.fetch_opt::<BlobMetaRow>(
        "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?1",
        params![cid.to_string()],
    )?;
    Ok(row.map(|r| StoredBlobMeta {
        cid,
        mime_type: r.mime_type,
        size: r.size,
        rev: r.rev,
        created_at_secs: r.created_at_secs,
    }))
}

pub(super) fn list_blobs(
    conn: &Connection,
    since: Option<Tid>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<BlobListPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let mut cids: Vec<BlobCid> = conn
        .fetch_all::<BlobCidRow>(
            "SELECT cid FROM blobs WHERE (?1 IS NULL OR (rev IS NOT NULL AND rev > ?1)) AND (?2 IS NULL OR cid > ?2) ORDER BY cid ASC LIMIT ?3",
            params![
                since.as_ref().map(Tid::as_str),
                cursor,
                (limit_usize + 1) as i64,
            ],
        )?
        .into_iter()
        .map(|row| row.cid)
        .collect();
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
}

pub(super) fn admit_jti(
    conn: &mut Connection,
    issuer: &AccountDid,
    jti: &str,
    expires_micros: u64,
) -> Result<bool, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let now = SystemClock.now_unix_micros() as i64;
    tx.exec(
        "DELETE FROM jti_seen WHERE expires_micros <= ?1",
        params![now],
    )?;
    let inserted = tx.exec(
        "INSERT OR IGNORE INTO jti_seen (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
        params![issuer.as_str(), jti, expires_micros as i64],
    )?;
    tx.commit().map_err(map_sql)?;

    Ok(inserted == 1)
}

pub(super) fn list_private_ops(
    conn: &Connection,
    since: Option<Tid>,
    limit: u32,
) -> Result<PrivateOpsPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let mut ops: Vec<PrivateOp> = conn
        .fetch_all::<PrivateOpRow>(
            "SELECT rev, frame, created_at FROM outbox WHERE visibility = 'private' AND (?1 IS NULL OR rev > ?1) ORDER BY rev ASC LIMIT ?2",
            params![since.as_ref().map(Tid::as_str), (limit_usize + 1) as i64],
        )?
        .into_iter()
        .map(PrivateOp::from)
        .collect();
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
}

pub(super) fn outbox_pending(
    conn: &Connection,
    repo_did: &RepoDid,
    limit: u32,
) -> Result<Vec<OutboxEntry>, PortError> {
    outbox_pending_at(conn, repo_did, SystemClock.now_unix_seconds(), limit)
}

pub(super) fn outbox_pending_at(
    conn: &Connection,
    repo_did: &RepoDid,
    now_secs: i64,
    limit: u32,
) -> Result<Vec<OutboxEntry>, PortError> {
    let rows = conn.fetch_all::<OutboxRow>(
        "SELECT rev, visibility, frame, delivered, attempts, next_retry_at \
         FROM outbox \
         WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ?1 \
         ORDER BY rev ASC LIMIT ?2",
        params![now_secs, i64::from(limit)],
    )?;

    Ok(rows
        .into_iter()
        .map(|row| OutboxEntry {
            repo_did: repo_did.clone(),
            rev: row.rev,
            visibility: row.visibility,
            frame: row.frame,
            delivered: row.delivered,
            attempts: row.attempts,
            next_retry_at_secs: row.next_retry_at_secs,
        })
        .collect())
}

pub(super) fn record_outbox_failure(
    conn: &mut Connection,
    rev: Tid,
    now_secs: i64,
) -> Result<Option<(u32, i64)>, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let existing = tx.fetch_opt::<i64>(
        "SELECT attempts FROM outbox WHERE rev = ?1 AND delivered = 0 AND visibility = 'public'",
        params![rev.as_str()],
    )?;
    let Some(attempts) = existing else {
        tx.commit().map_err(map_sql)?;
        return Ok(None);
    };
    let next_attempts = (attempts.max(0) as u32).saturating_add(1);
    let backoff_secs = (1i64 << next_attempts.min(12)).min(MAX_OUTBOX_BACKOFF_SECS);
    let next_retry_at = now_secs.saturating_add(backoff_secs);
    tx.exec(
        "UPDATE outbox SET attempts = ?1, next_retry_at = ?2 WHERE rev = ?3 AND visibility = 'public'",
        params![i64::from(next_attempts), next_retry_at, rev.as_str()],
    )?;
    tx.commit().map_err(map_sql)?;

    Ok(Some((next_attempts, next_retry_at)))
}

pub(super) fn mark_outbox_delivered(conn: &mut Connection, rev: Tid) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    tx.exec(
        "DELETE FROM outbox WHERE rev = ?1 AND visibility = 'public'",
        params![rev.as_str()],
    )?;
    prune_private_outbox(&tx)?;
    tx.commit().map_err(map_sql)?;

    Ok(())
}
