use bytes::Bytes;
use prusik_ports::{
    BlobListPage, Clock, CommitHead, HistoricalRecordBlock, ListRecordVersionsQuery,
    ListRecordsQuery, OutboxEntry, PortError, PrivateOp, PrivateOpsPage, RecordCidEntry,
    RecordCommitResult, RecordCommitTx, RecordVersionEntry, RecordVersionsPage, RecordWrite,
    RecordWriteKind, SignedAtCommit, StoredBlobMeta, StoredRecord, SwapCondition,
};
use prusik_types::{
    AccountDid, BlobCid, RecordCid, RecordCollection, RecordRkey, RepoDid, Tid, Visibility,
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use super::schema;
use crate::SystemClock;
use crate::storage::sqlite_util::map_sql;

/// Maximum number of retained private outbox frames per repository (matching
/// `EXPORT_FRAME_WINDOW` in `prusik-core` and Cloudflare Worker `RepoDO`).
pub(super) const EXPORT_FRAME_WINDOW: usize = 5_000;

/// Maximum exponential backoff delay in seconds for failed public outbox
/// deliveries (matching `worker/src/repo/alarm.ts`).
const MAX_OUTBOX_BACKOFF_SECS: i64 = 3_600;

pub(super) fn apply_record_writes(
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

        if let Some(version) = &write.version {
            let (cid_str, body_slice): (Option<String>, Option<&[u8]>) = match &write.kind {
                RecordWriteKind::Put { cid, body } => (Some(cid.to_string()), Some(body.as_ref())),
                RecordWriteKind::Delete => (None, None),
            };
            tx.execute(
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
            )
            .map_err(map_sql)?;
        }
    }

    Ok(())
}

pub(super) fn upsert_at_commit(
    tx: &Transaction<'_>,
    commit: &SignedAtCommit,
) -> Result<(), PortError> {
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

pub(super) fn insert_outbox(tx: &Transaction<'_>, entry: &OutboxEntry) -> Result<(), PortError> {
    tx.execute(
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
    )
    .map_err(map_sql)?;
    if entry.visibility == Visibility::Private {
        prune_private_outbox(tx)?;
    }

    Ok(())
}

pub(super) fn prune_private_outbox(conn: &Connection) -> Result<usize, PortError> {
    let cutoff: Option<String> = conn
        .query_row(
            "SELECT rev FROM outbox WHERE visibility = 'private' ORDER BY rev DESC LIMIT 1 OFFSET ?1",
            params![EXPORT_FRAME_WINDOW as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sql)?;
    let Some(cutoff_rev) = cutoff else {
        return Ok(0);
    };
    conn.execute(
        "DELETE FROM outbox WHERE visibility = 'private' AND rev <= ?1",
        params![cutoff_rev],
    )
    .map_err(map_sql)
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
            rkey: RecordRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
            cid: RecordCid::parse(&cid_str)
                .ok_or_else(|| PortError::Corrupt(format!("bad cid {cid_str}")))?,
            body: Bytes::from(body),
        });
    }

    Ok(out)
}

pub(super) fn list_record_versions(
    conn: &Connection,
    query: &ListRecordVersionsQuery,
) -> Result<RecordVersionsPage, PortError> {
    let total_i64: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM record_versions WHERE collection = ?1 AND rkey = ?2",
            params![query.collection.as_str(), query.rkey.as_str()],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    let total = usize::try_from(total_i64.max(0)).unwrap_or(0);
    if total == 0 || query.offset >= total || query.limit == 0 {
        return Ok(RecordVersionsPage {
            total,
            versions: Vec::new(),
        });
    }

    let order = if query.newest_first { "DESC" } else { "ASC" };
    let sql = format!(
        "SELECT cid, change_id, editor, created_at FROM record_versions \
         WHERE collection = ?1 AND rkey = ?2 ORDER BY id {order} LIMIT ?3 OFFSET ?4"
    );
    let mut stmt = conn.prepare(&sql).map_err(map_sql)?;
    let rows = stmt
        .query_map(
            params![
                query.collection.as_str(),
                query.rkey.as_str(),
                i64::from(query.limit),
                i64::try_from(query.offset).unwrap_or(i64::MAX),
            ],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        )
        .map_err(map_sql)?;

    let mut versions = Vec::new();
    for item in rows {
        let (cid_opt, change_id, editor_raw, created_at) = item.map_err(map_sql)?;
        let cid = match cid_opt {
            Some(s) => Some(
                RecordCid::parse(&s)
                    .ok_or_else(|| PortError::Corrupt(format!("bad version cid {s}")))?,
            ),
            None => None,
        };
        let editor = AccountDid::new(editor_raw).map_err(|e| PortError::Corrupt(e.to_string()))?;
        versions.push(RecordVersionEntry {
            cid,
            change_id,
            editor,
            created_at,
        });
    }
    Ok(RecordVersionsPage { total, versions })
}

pub(super) fn historical_record_blocks(
    conn: &Connection,
    cids: &[RecordCid],
) -> Result<Vec<HistoricalRecordBlock>, PortError> {
    use std::collections::HashSet;

    if cids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare_cached(
            "SELECT body FROM record_versions WHERE cid = ?1 AND body IS NOT NULL LIMIT 1",
        )
        .map_err(map_sql)?;
    let mut seen = HashSet::with_capacity(cids.len());
    let mut out = Vec::new();
    for &cid in cids {
        if !seen.insert(cid) {
            continue;
        }
        if let Some(body) = stmt
            .query_row(params![cid.to_string()], |row| row.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(map_sql)?
        {
            out.push(HistoricalRecordBlock {
                cid,
                body: Bytes::from(body),
            });
        }
    }
    Ok(out)
}

pub(super) fn load_all_records(conn: &Connection) -> Result<Vec<StoredRecord>, PortError> {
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

pub(super) fn list_record_cids(conn: &Connection) -> Result<Vec<RecordCidEntry>, PortError> {
    let mut stmt = conn
        .prepare("SELECT collection, rkey, cid FROM at_records ORDER BY collection ASC, rkey ASC")
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let (col, rkey, cid_str) = item.map_err(map_sql)?;
        out.push(RecordCidEntry {
            collection: RecordCollection::new(col)
                .map_err(|e| PortError::Corrupt(e.to_string()))?,
            rkey: RecordRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
            cid: RecordCid::parse(&cid_str)
                .ok_or_else(|| PortError::Corrupt(format!("bad cid {cid_str}")))?,
        });
    }

    Ok(out)
}

pub(super) fn has_pending_public_outbox(conn: &Connection) -> Result<bool, PortError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM outbox WHERE delivered = 0 AND visibility = 'public')",
        [],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

pub(super) fn collections(conn: &Connection) -> Result<Vec<RecordCollection>, PortError> {
    let mut stmt = conn
        .prepare("SELECT DISTINCT collection FROM at_records ORDER BY collection ASC")
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        let col = item.map_err(map_sql)?;
        out.push(RecordCollection::new(col).map_err(|e| PortError::Corrupt(e.to_string()))?);
    }

    Ok(out)
}

pub(super) fn load_head(conn: &Connection) -> Result<Option<SignedAtCommit>, PortError> {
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
}

pub(super) fn get_blob_meta(
    conn: &Connection,
    cid: BlobCid,
) -> Result<Option<StoredBlobMeta>, PortError> {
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
}

pub(super) fn list_blobs(
    conn: &Connection,
    since: Option<Tid>,
    cursor: Option<&str>,
    limit: u32,
) -> Result<BlobListPage, PortError> {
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
                cursor,
                (limit_usize + 1) as i64,
            ],
            |row| row.get::<_, String>(0),
        )
        .map_err(map_sql)?;
    let mut cids = Vec::new();
    for item in rows {
        let s = item.map_err(map_sql)?;
        let cid =
            BlobCid::parse(&s).ok_or_else(|| PortError::Corrupt(format!("bad blob cid {s}")))?;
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
    tx.execute(
        "DELETE FROM jti_seen WHERE expires_micros <= ?1",
        params![now],
    )
    .map_err(map_sql)?;
    let inserted = tx
        .execute(
            "INSERT OR IGNORE INTO jti_seen (issuer, jti, expires_micros) VALUES (?1, ?2, ?3)",
            params![issuer.as_str(), jti, expires_micros as i64],
        )
        .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(inserted == 1)
}

pub(super) fn list_private_ops(
    conn: &Connection,
    since: Option<Tid>,
    limit: u32,
) -> Result<PrivateOpsPage, PortError> {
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
    let mut stmt = conn
        .prepare(
            "SELECT rev, visibility, frame, delivered, attempts, next_retry_at \
             FROM outbox \
             WHERE delivered = 0 AND visibility = 'public' AND next_retry_at <= ?1 \
             ORDER BY rev ASC LIMIT ?2",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map(params![now_secs, i64::from(limit)], |row| {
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
}

pub(super) fn record_outbox_failure(
    conn: &mut Connection,
    rev: Tid,
    now_secs: i64,
) -> Result<Option<(u32, i64)>, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT attempts FROM outbox WHERE rev = ?1 AND delivered = 0 AND visibility = 'public'",
            params![rev.as_str()],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sql)?;
    let Some(attempts) = existing else {
        tx.commit().map_err(map_sql)?;
        return Ok(None);
    };
    let next_attempts = (attempts.max(0) as u32).saturating_add(1);
    let backoff_secs = (1i64 << next_attempts.min(12)).min(MAX_OUTBOX_BACKOFF_SECS);
    let next_retry_at = now_secs.saturating_add(backoff_secs);
    tx.execute(
        "UPDATE outbox SET attempts = ?1, next_retry_at = ?2 WHERE rev = ?3 AND visibility = 'public'",
        params![i64::from(next_attempts), next_retry_at, rev.as_str()],
    )
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)?;

    Ok(Some((next_attempts, next_retry_at)))
}

pub(super) fn mark_outbox_delivered(conn: &mut Connection, rev: Tid) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    tx.execute(
        "DELETE FROM outbox WHERE rev = ?1 AND visibility = 'public'",
        params![rev.as_str()],
    )
    .map_err(map_sql)?;
    prune_private_outbox(&tx)?;
    tx.commit().map_err(map_sql)?;

    Ok(())
}
