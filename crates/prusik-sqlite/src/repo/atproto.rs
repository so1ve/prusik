//! ATProto repository records, version history, CAR v1 export, blobs, JTI
//! replay guard, private operation stream, and outbox delivery.

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{
    BlobListPage, CommitHead, HistoricalRecordBlock, ListRecordVersionsQuery, ListRecordsQuery,
    OutboxEntry, PortError, PrivateOp, PrivateOpsPage, RecordCidEntry, RecordCommitTx,
    RecordVersionEntry, RecordVersionsPage, RecordWrite, RecordWriteKind, SignedAtCommit,
    StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid, Visibility,
};

use super::schema;
use crate::session::{SqlExt, SqlParam, SqlSession, admit_jti_in_table, sat_i64};

/// Maximum number of retained private outbox frames per repository.
pub const EXPORT_FRAME_WINDOW: usize = 5_000;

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
struct HistoricalBlockRow {
    #[row(from_str)]
    cid: RecordCid,
    #[row(bytes)]
    body: Bytes,
}

impl From<HistoricalBlockRow> for HistoricalRecordBlock {
    fn from(row: HistoricalBlockRow) -> Self {
        Self {
            cid: row.cid,
            body: row.body,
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

pub fn apply_record_writes<S: SqlSession + ?Sized>(
    session: &S,
    repo: &RepoDid,
    writes: &[RecordWrite],
) -> Result<(), PortError> {
    for write in writes {
        let col = write.collection.as_str();
        let rkey = write.rkey.as_str();
        let current = session.fetch_opt::<String>(
            "SELECT cid FROM at_records WHERE collection = ? AND rkey = ?",
            &[SqlParam::Text(col), SqlParam::Text(rkey)],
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
                        message: "record already exists".to_owned(),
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

        let (version_cid, version_body): (Option<String>, Option<&[u8]>) = match &write.kind {
            RecordWriteKind::Put { cid, body } => {
                let cid_str = cid.to_string();
                session.exec(
                    "INSERT OR REPLACE INTO at_records (collection, rkey, cid, body) VALUES (?, ?, ?, ?)",
                    &[
                        SqlParam::Text(col),
                        SqlParam::Text(rkey),
                        SqlParam::Text(&cid_str),
                        SqlParam::Blob(body.as_ref()),
                    ],
                )?;
                (Some(cid_str), Some(body.as_ref()))
            }
            RecordWriteKind::Delete => {
                session.exec(
                    "DELETE FROM at_records WHERE collection = ? AND rkey = ?",
                    &[SqlParam::Text(col), SqlParam::Text(rkey)],
                )?;
                (None, None)
            }
        };

        if let Some(social) = &write.social {
            session.exec(
                "INSERT OR REPLACE INTO social_index (collection, rkey, author, parent, erased) \
                 VALUES (?, ?, ?, ?, ?)",
                &[
                    SqlParam::Text(col),
                    SqlParam::Text(rkey),
                    SqlParam::Text(social.author.as_str()),
                    SqlParam::from(social.parent.as_deref()),
                    SqlParam::from(social.erased),
                ],
            )?;
        }

        if let Some(version) = &write.version {
            session.exec(
                "INSERT INTO record_versions (collection, rkey, cid, change_id, editor, created_at, body) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                &[
                    SqlParam::Text(col),
                    SqlParam::Text(rkey),
                    SqlParam::from(version_cid.as_deref()),
                    SqlParam::Text(&version.change_id),
                    SqlParam::Text(version.editor.as_str()),
                    SqlParam::Text(&version.created_at),
                    SqlParam::from(version_body),
                ],
            )?;
        }
    }

    Ok(())
}

pub fn upsert_at_commit<S: SqlSession + ?Sized>(
    session: &S,
    commit: &SignedAtCommit,
) -> Result<(), PortError> {
    let cid = commit.head.cid.to_string();
    let data_cid = commit.head.data_cid.to_string();
    session.exec(
        "INSERT OR REPLACE INTO at_commit (id, cid, rev, data_cid, body) VALUES (1, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&cid),
            SqlParam::Text(commit.head.rev.as_str()),
            SqlParam::Text(&data_cid),
            SqlParam::Blob(commit.commit_bytes.as_ref()),
        ],
    )?;
    Ok(())
}

fn prune_private_outbox<S: SqlSession + ?Sized>(session: &S) -> Result<usize, PortError> {
    let Some(cutoff_rev) = session.fetch_opt::<String>(
        "SELECT rev FROM outbox WHERE visibility = 'private' ORDER BY rev DESC LIMIT 1 OFFSET ?",
        &[SqlParam::Int(EXPORT_FRAME_WINDOW as i64)],
    )?
    else {
        return Ok(0);
    };
    session.exec(
        "DELETE FROM outbox WHERE visibility = 'private' AND rev <= ?",
        &[SqlParam::Text(&cutoff_rev)],
    )
}

pub fn insert_outbox<S: SqlSession + ?Sized>(
    session: &S,
    entry: &OutboxEntry,
    now_secs: i64,
) -> Result<(), PortError> {
    session.exec(
        "INSERT OR IGNORE INTO outbox (rev, visibility, frame, delivered, attempts, next_retry_at, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Text(entry.rev.as_str()),
            SqlParam::Text(entry.visibility.as_str()),
            SqlParam::Blob(entry.frame.as_ref()),
            SqlParam::from(entry.delivered),
            SqlParam::Int(i64::from(entry.attempts)),
            SqlParam::Int(entry.next_retry_at_secs),
            SqlParam::Int(now_secs),
        ],
    )?;
    if entry.visibility == Visibility::Private {
        prune_private_outbox(session)?;
    }
    Ok(())
}

pub fn commit_records<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
    tx_req: &RecordCommitTx,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;
        apply_record_writes(tx, &meta.did, &tx_req.writes)?;
        upsert_at_commit(tx, &tx_req.at_commit)?;
        if let Some(outbox) = &tx_req.outbox {
            insert_outbox(tx, outbox, now_secs)?;
        }
        Ok(())
    })
}

pub fn record<S: SqlSession + ?Sized>(
    session: &S,
    collection: RecordCollection,
    rkey: RecordRkey,
) -> Result<Option<StoredRecord>, PortError> {
    let row = session.fetch_opt::<RecordBodyRow>(
        "SELECT cid, body FROM at_records WHERE collection = ? AND rkey = ?",
        &[
            SqlParam::Text(collection.as_str()),
            SqlParam::Text(rkey.as_str()),
        ],
    )?;
    Ok(row.map(|r| StoredRecord {
        collection,
        rkey,
        cid: r.cid,
        body: r.body,
    }))
}

pub fn list_records<S: SqlSession + ?Sized>(
    session: &S,
    query: &ListRecordsQuery,
) -> Result<Vec<StoredRecord>, PortError> {
    let sql = if query.reverse {
        "SELECT rkey, cid, body FROM at_records \
         WHERE collection = ? AND (? IS NULL OR rkey > ?) ORDER BY rkey ASC LIMIT ?"
    } else {
        "SELECT rkey, cid, body FROM at_records \
         WHERE collection = ? AND (? IS NULL OR rkey < ?) ORDER BY rkey DESC LIMIT ?"
    };
    let cursor = SqlParam::from(query.cursor.as_deref());
    let rows = session.fetch_all::<ListedRecordRow>(
        sql,
        &[
            SqlParam::Text(query.collection.as_str()),
            cursor,
            cursor,
            SqlParam::Int(i64::from(query.limit)),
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

pub fn list_record_versions<S: SqlSession + ?Sized>(
    session: &S,
    query: &ListRecordVersionsQuery,
) -> Result<RecordVersionsPage, PortError> {
    let total_i64 = session.fetch_one::<i64>(
        "SELECT COUNT(*) FROM record_versions WHERE collection = ? AND rkey = ?",
        &[
            SqlParam::Text(query.collection.as_str()),
            SqlParam::Text(query.rkey.as_str()),
        ],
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
         WHERE collection = ? AND rkey = ? ORDER BY id DESC LIMIT ? OFFSET ?"
    } else {
        "SELECT cid, change_id, editor, created_at FROM record_versions \
         WHERE collection = ? AND rkey = ? ORDER BY id ASC LIMIT ? OFFSET ?"
    };
    let rows = session.fetch_all::<RecordVersionRow>(
        sql,
        &[
            SqlParam::Text(query.collection.as_str()),
            SqlParam::Text(query.rkey.as_str()),
            SqlParam::Int(i64::from(query.limit)),
            SqlParam::Int(i64::try_from(query.offset).unwrap_or(i64::MAX)),
        ],
    )?;

    Ok(RecordVersionsPage {
        total,
        versions: rows.into_iter().map(RecordVersionEntry::from).collect(),
    })
}

pub fn historical_record_blocks<S: SqlSession + ?Sized>(
    session: &S,
    cids: &[RecordCid],
) -> Result<Vec<HistoricalRecordBlock>, PortError> {
    if cids.is_empty() {
        return Ok(Vec::new());
    }
    let cids_json = serde_json::to_string(cids)
        .map_err(|e| PortError::Internal(format!("serialize record cid batch: {e}")))?;
    let rows = session.fetch_all::<HistoricalBlockRow>(
        "SELECT cid, body FROM record_versions \
         WHERE cid IN (SELECT value FROM json_each(?)) \
           AND cid IS NOT NULL AND body IS NOT NULL \
         GROUP BY cid",
        &[SqlParam::Text(&cids_json)],
    )?;
    Ok(rows.into_iter().map(HistoricalRecordBlock::from).collect())
}

pub fn load_all_records<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<StoredRecord>, PortError> {
    let rows = session.fetch_all::<StoredRecordRow>(
        "SELECT collection, rkey, cid, body FROM at_records ORDER BY collection ASC, rkey ASC",
        &[],
    )?;
    Ok(rows.into_iter().map(StoredRecord::from).collect())
}

pub fn list_record_cids<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<RecordCidEntry>, PortError> {
    let rows = session.fetch_all::<RecordCidRow>(
        "SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC",
        &[],
    )?;
    Ok(rows.into_iter().map(RecordCidEntry::from).collect())
}

pub fn collections<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<RecordCollection>, PortError> {
    let rows = session.fetch_all::<CollectionRow>(
        "SELECT DISTINCT collection FROM at_records ORDER BY collection ASC",
        &[],
    )?;
    Ok(rows.into_iter().map(|row| row.collection).collect())
}

pub fn load_head<S: SqlSession + ?Sized>(session: &S) -> Result<Option<SignedAtCommit>, PortError> {
    Ok(session
        .fetch_opt::<AtCommitRow>(
            "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
            &[],
        )?
        .map(SignedAtCommit::from))
}

/// Builds a repository CAR v1 export directly via
/// [`prusik_atrepo::export_repo_car`].
pub fn export_car<S: SqlSession + ?Sized>(
    session: &S,
    path_filter: Option<&str>,
) -> Result<Option<Bytes>, PortError> {
    let Some(commit) = load_head(session)? else {
        return Ok(None);
    };
    let records = load_all_records(session)?;
    let car_bytes = prusik_atrepo::export_repo_car(
        commit.head.cid.cid(),
        &commit.commit_bytes,
        &records,
        path_filter,
    )
    .map_err(|e| PortError::Internal(e.to_string()))?;

    Ok(Some(Bytes::from(car_bytes)))
}

pub fn register_blob<S: SqlSession + ?Sized>(
    session: &S,
    blob: &StoredBlobMeta,
) -> Result<(), PortError> {
    let cid_str = blob.cid.to_string();
    session.exec(
        "INSERT OR REPLACE INTO blobs (cid, mime_type, size, rev, created_at) VALUES (?, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&cid_str),
            SqlParam::Text(&blob.mime_type),
            SqlParam::Int(sat_i64(blob.size)),
            SqlParam::from(blob.rev.as_ref().map(Tid::as_str)),
            SqlParam::Int(blob.created_at_secs),
        ],
    )?;
    Ok(())
}

pub fn get_blob_meta<S: SqlSession + ?Sized>(
    session: &S,
    cid: BlobCid,
) -> Result<Option<StoredBlobMeta>, PortError> {
    let cid_str = cid.to_string();
    let row = session.fetch_opt::<BlobMetaRow>(
        "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?",
        &[SqlParam::Text(&cid_str)],
    )?;
    Ok(row.map(|r| StoredBlobMeta {
        cid,
        mime_type: r.mime_type,
        size: r.size,
        rev: r.rev,
        created_at_secs: r.created_at_secs,
    }))
}

pub fn list_blobs<S: SqlSession + ?Sized>(
    session: &S,
    since: Option<Tid>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<BlobListPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let since_param = SqlParam::from(since.as_ref().map(Tid::as_str));
    let cursor_param = SqlParam::from(cursor);
    let mut cids: Vec<BlobCid> = session
        .fetch_all::<BlobCidRow>(
            "SELECT cid FROM blobs \
             WHERE (? IS NULL OR (rev IS NOT NULL AND rev > ?)) \
               AND (? IS NULL OR cid > ?) \
             ORDER BY cid ASC LIMIT ?",
            &[
                since_param,
                since_param,
                cursor_param,
                cursor_param,
                SqlParam::Int((limit_usize + 1) as i64),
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

pub fn admit_jti<S: SqlSession + ?Sized>(
    session: &S,
    issuer: &AccountDid,
    jti: &str,
    expires_micros: u64,
    now_micros: u64,
) -> Result<bool, PortError> {
    session.transaction(|tx| {
        admit_jti_in_table(tx, "jti_seen", issuer, jti, expires_micros, now_micros)
    })
}

pub fn list_private_ops<S: SqlSession + ?Sized>(
    session: &S,
    since: Option<Tid>,
    limit: u32,
) -> Result<PrivateOpsPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let since_param = SqlParam::from(since.as_ref().map(Tid::as_str));
    let mut ops: Vec<PrivateOp> = session
        .fetch_all::<PrivateOpRow>(
            "SELECT rev, frame, created_at FROM outbox \
             WHERE visibility = 'private' AND (? IS NULL OR rev > ?) \
             ORDER BY rev ASC LIMIT ?",
            &[
                since_param,
                since_param,
                SqlParam::Int((limit_usize + 1) as i64),
            ],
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

pub fn mark_outbox_delivered<S: SqlSession + ?Sized>(
    session: &S,
    rev: Tid,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        tx.exec(
            "DELETE FROM outbox WHERE rev = ? AND visibility = 'public'",
            &[SqlParam::Text(rev.as_str())],
        )?;
        prune_private_outbox(tx)?;
        Ok(())
    })
}
