//! ATProto repository records, version history, CAR v1 export, blobs, JTI
//! replay guard, private operation stream, and outbox delivery.

use bytes::Bytes;
use prusik_ports::{
    BlobListPage, CommitHead, HistoricalRecordBlock, ListRecordVersionsQuery, ListRecordsQuery,
    OutboxEntry, PortError, PrivateOp, PrivateOpsPage, RecordCidEntry, RecordCommitTx,
    RecordVersionEntry, RecordVersionsPage, RecordWrite, RecordWriteKind, SignedAtCommit,
    StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid, UnixSeconds,
    Visibility,
};

use super::schema;
use crate::session::{
    FromRow, JtiTable, RowCursor, SqlExt, SqlParam, SqlRow, SqlSession, admit_jti_in_table,
    encode_json_array, impl_from_row, paginate_page, sat_i64,
};

/// Maximum number of retained private outbox frames per repository.
pub const EXPORT_FRAME_WINDOW: usize = 5_000;

impl_from_row!(RecordVersionEntry {
    cid,
    change_id,
    editor,
    created_at,
});

impl_from_row!(HistoricalRecordBlock { cid, body });

impl_from_row!(StoredRecord {
    collection,
    rkey,
    cid,
    body,
});

impl_from_row!(RecordCidEntry {
    collection,
    rkey,
    cid,
});

impl_from_row!(PrivateOp {
    rev,
    frame,
    created_at_secs,
});

impl FromRow for SignedAtCommit {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        Ok(Self {
            head: CommitHead {
                cid: cur.next()?,
                rev: cur.next()?,
                data_cid: cur.next()?,
            },
            commit_bytes: cur.next()?,
        })
    }
}

fn verify_swap_condition(
    repo: &RepoDid,
    col: &str,
    rkey: &str,
    current_cid: Option<RecordCid>,
    swap: SwapCondition,
) -> Result<(), PortError> {
    match swap {
        SwapCondition::Any => Ok(()),
        SwapCondition::MustNotExist => match current_cid {
            Some(cid) => Err(PortError::InvalidSwap {
                uri: format!("at://{repo}/{col}/{rkey}"),
                current_cid: cid,
                message: "record already exists".to_owned(),
            }),
            None => Ok(()),
        },
        SwapCondition::Matches { cid: expected } => match current_cid {
            None => Err(PortError::NotFound(format!(
                "record at://{repo}/{col}/{rkey} not found"
            ))),
            Some(actual) if actual != expected => Err(PortError::InvalidSwap {
                uri: format!("at://{repo}/{col}/{rkey}"),
                current_cid: actual,
                message: format!("expected swapRecord {expected}, current is {actual}"),
            }),
            Some(_) => Ok(()),
        },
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
        let current_cid = session.fetch_opt::<RecordCid>(
            "SELECT cid FROM at_records WHERE collection = ? AND rkey = ?",
            &[SqlParam::Text(col), SqlParam::Text(rkey)],
        )?;
        verify_swap_condition(repo, col, rkey, current_cid, write.swap)?;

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
    )
}

fn prune_private_outbox<S: SqlSession + ?Sized>(session: &S) -> Result<(), PortError> {
    let Some(cutoff_rev) = session.fetch_opt::<String>(
        "SELECT rev FROM outbox WHERE visibility = 'private' ORDER BY rev DESC LIMIT 1 OFFSET ?",
        &[SqlParam::Int(EXPORT_FRAME_WINDOW as i64)],
    )?
    else {
        return Ok(());
    };
    session.exec(
        "DELETE FROM outbox WHERE visibility = 'private' AND rev <= ?",
        &[SqlParam::Text(&cutoff_rev)],
    )
}

pub fn insert_outbox<S: SqlSession + ?Sized>(
    session: &S,
    entry: &OutboxEntry,
    now: UnixSeconds,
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
            SqlParam::from(entry.next_retry_at_secs),
            SqlParam::from(now),
        ],
    )?;
    if entry.visibility == Visibility::Private {
        prune_private_outbox(session)?;
    }
    Ok(())
}

pub fn commit_records<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
    tx_req: &RecordCommitTx,
) -> Result<(), PortError> {
    session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;
        apply_record_writes(tx, &meta.did, &tx_req.writes)?;
        upsert_at_commit(tx, &tx_req.at_commit)?;
        if let Some(outbox) = &tx_req.outbox {
            insert_outbox(tx, outbox, now)?;
        }
        Ok(())
    })
}

pub fn record<S: SqlSession + ?Sized>(
    session: &S,
    collection: RecordCollection,
    rkey: RecordRkey,
) -> Result<Option<StoredRecord>, PortError> {
    let row = session.fetch_opt::<(RecordCid, Bytes)>(
        "SELECT cid, body FROM at_records WHERE collection = ? AND rkey = ?",
        &[
            SqlParam::Text(collection.as_str()),
            SqlParam::Text(rkey.as_str()),
        ],
    )?;
    Ok(row.map(|(cid, body)| StoredRecord {
        collection,
        rkey,
        cid,
        body,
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
    let rows = session.fetch_all::<(RecordRkey, RecordCid, Bytes)>(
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
        .map(|(rkey, cid, body)| StoredRecord {
            collection: query.collection.clone(),
            rkey,
            cid,
            body,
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
    let versions = session.fetch_all::<RecordVersionEntry>(
        sql,
        &[
            SqlParam::Text(query.collection.as_str()),
            SqlParam::Text(query.rkey.as_str()),
            SqlParam::Int(i64::from(query.limit)),
            SqlParam::Int(sat_i64(query.offset as u64)),
        ],
    )?;

    Ok(RecordVersionsPage { total, versions })
}

pub fn historical_record_blocks<S: SqlSession + ?Sized>(
    session: &S,
    cids: &[RecordCid],
) -> Result<Vec<HistoricalRecordBlock>, PortError> {
    if cids.is_empty() {
        return Ok(Vec::new());
    }
    let cids_json = encode_json_array(cids, "record cid batch")?;
    session.fetch_all(
        "SELECT cid, body FROM record_versions \
         WHERE cid IN (SELECT value FROM json_each(?)) \
           AND cid IS NOT NULL AND body IS NOT NULL \
         GROUP BY cid",
        &[SqlParam::Text(&cids_json)],
    )
}

pub fn load_all_records<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<StoredRecord>, PortError> {
    session.fetch_all(
        "SELECT collection, rkey, cid, body FROM at_records ORDER BY collection ASC, rkey ASC",
        &[],
    )
}

pub fn list_record_cids<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<RecordCidEntry>, PortError> {
    session.fetch_all(
        "SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC",
        &[],
    )
}

pub fn collections<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<Vec<RecordCollection>, PortError> {
    session.fetch_all(
        "SELECT DISTINCT collection FROM at_records ORDER BY collection ASC",
        &[],
    )
}

pub fn load_head<S: SqlSession + ?Sized>(session: &S) -> Result<Option<SignedAtCommit>, PortError> {
    session.fetch_opt(
        "SELECT cid, rev, data_cid, body FROM at_commit WHERE id = 1",
        &[],
    )
}

/// Builds a repository CAR v1 export directly via
/// [`prusik_atproto::repo::export_repo_car`].
pub fn export_car<S: SqlSession + ?Sized>(
    session: &S,
    path_filter: Option<&str>,
) -> Result<Option<Bytes>, PortError> {
    let Some(commit) = load_head(session)? else {
        return Ok(None);
    };
    let records = load_all_records(session)?;
    let car_bytes = prusik_atproto::repo::export_repo_car(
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
            SqlParam::from(blob.created_at_secs),
        ],
    )
}

pub fn get_blob_meta<S: SqlSession + ?Sized>(
    session: &S,
    cid: BlobCid,
) -> Result<Option<StoredBlobMeta>, PortError> {
    let cid_str = cid.to_string();
    let row = session.fetch_opt::<(String, u64, Option<Tid>, UnixSeconds)>(
        "SELECT mime_type, size, rev, created_at FROM blobs WHERE cid = ?",
        &[SqlParam::Text(&cid_str)],
    )?;
    Ok(
        row.map(|(mime_type, size, rev, created_at_secs)| StoredBlobMeta {
            cid,
            mime_type,
            size,
            rev,
            created_at_secs,
        }),
    )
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
    let rows = session.fetch_all::<BlobCid>(
        "SELECT cid FROM blobs \
         WHERE (? IS NULL OR (rev IS NOT NULL AND rev > ?)) \
           AND (? IS NULL OR cid > ?) \
         ORDER BY cid ASC LIMIT ?",
        &[
            since_param,
            since_param,
            cursor_param,
            cursor_param,
            SqlParam::Int(i64::from(limit.max(1)) + 1),
        ],
    )?;
    let (cids, next_cursor) = paginate_page(rows, limit_usize, ToString::to_string);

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
        schema::require_repo_meta(tx)?;
        admit_jti_in_table(tx, JtiTable::Repo, issuer, jti, expires_micros, now_micros)
    })
}

pub fn list_private_ops<S: SqlSession + ?Sized>(
    session: &S,
    since: Option<Tid>,
    limit: u32,
) -> Result<PrivateOpsPage, PortError> {
    let limit_usize = limit.max(1) as usize;
    let since_param = SqlParam::from(since.as_ref().map(Tid::as_str));
    let rows = session.fetch_all::<PrivateOp>(
        "SELECT rev, frame, created_at FROM outbox \
         WHERE visibility = 'private' AND (? IS NULL OR rev > ?) \
         ORDER BY rev ASC LIMIT ?",
        &[
            since_param,
            since_param,
            SqlParam::Int(i64::from(limit.max(1)) + 1),
        ],
    )?;
    let (ops, next_cursor) = paginate_page(rows, limit_usize, |op| op.rev);

    Ok(PrivateOpsPage { ops, next_cursor })
}

pub fn mark_outbox_delivered<S: SqlSession + ?Sized>(
    session: &S,
    rev: Tid,
) -> Result<(), PortError> {
    session.exec(
        "DELETE FROM outbox WHERE rev = ? AND visibility = 'public'",
        &[SqlParam::Text(rev.as_str())],
    )
}
