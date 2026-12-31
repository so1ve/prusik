//! Bounded, chunked NDJSON repository snapshot export and staged pack-index
//! ingestion over [`SqlSession`], delegating wire line encoding/decoding to
//! [`prusik_ports`] so there is a single canonical NDJSON codec across native
//! SQLite, compute offload workers, and Cloudflare DOs.

use prusik_ports::{
    CommitRow, PackLocation, PackMeta, PortError, StagedIndexRow, decode_staged_index_row,
    write_commit_line, write_snapshot_object_line,
};
use prusik_types::Oid;
use serde::{Deserialize, Serialize};

use super::git::{self, decode_parents_blob};
use super::schema;
use crate::session::{FromRow, RowCursor, SqlExt, SqlParam, SqlRow, SqlSession};

/// One bounded NDJSON page produced by [`encode_snapshot_objects_page_ndjson`]
/// or [`encode_snapshot_commits_page_ndjson`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotPage {
    pub ndjson: String,
    pub last_rowid: i64,
    pub count: usize,
}

struct SnapshotObjectEntry {
    rowid: i64,
    loc: PackLocation,
}

impl FromRow for SnapshotObjectEntry {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        let rowid = cur.next()?;
        let loc = PackLocation {
            oid: cur.next()?,
            kind: cur.next()?,
            pack_id: cur.next()?,
            pack_offset: cur.next()?,
            compressed_len: cur.next()?,
            uncompressed_len: cur.next()?,
            delta_base: cur.next()?,
        };
        Ok(Self { rowid, loc })
    }
}

struct SnapshotCommitEntry {
    rowid: i64,
    commit: CommitRow,
}

impl FromRow for SnapshotCommitEntry {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        let rowid = cur.next()?;
        let oid: Oid = cur.next()?;
        let tree_oid = cur.next()?;
        let parents_blob: Vec<u8> = cur.next()?;
        let parents = decode_parents_blob(oid.format().hash_len(), &parents_blob)?;
        let commit = CommitRow {
            oid,
            tree_oid,
            parents,
            author_time: cur.next()?,
            committer_time: cur.next()?,
            author_line: cur.next()?,
            summary: cur.next()?,
        };
        Ok(Self { rowid, commit })
    }
}

/// Encodes line 1 (`["h", ...]`) of the compact NDJSON repository snapshot
/// matching [`prusik_ports::decode_git_snapshot_ndjson_gz`].
pub fn encode_snapshot_header_ndjson<S: SqlSession + ?Sized>(
    session: &S,
) -> Result<String, PortError> {
    let (meta, ref_snapshot, packs) = session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;
        let refs = git::load_ref_snapshot(tx, meta.default_branch.clone())?;
        let packs: Vec<PackMeta> = tx.fetch_all(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
             FROM git_packs WHERE state != 'deleted' ORDER BY created_at ASC",
            &[],
        )?;
        Ok((meta, refs, packs))
    })?;

    let mut line = serde_json::to_string(&(
        "h",
        meta.object_format,
        Some(&meta.default_branch),
        &ref_snapshot.refs,
        &packs,
    ))
    .map_err(|err| PortError::Internal(format!("encode git snapshot header: {err}")))?;
    line.push('\n');
    Ok(line)
}

/// Encodes up to `limit` object index rows with `rowid > after_rowid` as
/// compact 8-element `["o", ...]` NDJSON lines.
pub fn encode_snapshot_objects_page_ndjson<S: SqlSession + ?Sized>(
    session: &S,
    after_rowid: i64,
    limit: u32,
) -> Result<SnapshotPage, PortError> {
    if limit == 0 {
        return Ok(SnapshotPage {
            ndjson: String::new(),
            last_rowid: after_rowid,
            count: 0,
        });
    }

    let rows = session.fetch_all::<SnapshotObjectEntry>(
        "SELECT rowid, oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
         FROM git_objects WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
        &[SqlParam::Int(after_rowid), SqlParam::Int(i64::from(limit))],
    )?;
    if rows.is_empty() {
        return Ok(SnapshotPage {
            ndjson: String::new(),
            last_rowid: after_rowid,
            count: 0,
        });
    }

    let mut buf = Vec::with_capacity(rows.len().saturating_mul(112));
    for entry in &rows {
        write_snapshot_object_line(&mut buf, &entry.loc)?;
    }

    let last_rowid = rows.last().map(|r| r.rowid).unwrap_or(after_rowid);
    let ndjson = String::from_utf8(buf)
        .map_err(|err| PortError::Internal(format!("snapshot objects utf-8: {err}")))?;

    Ok(SnapshotPage {
        ndjson,
        last_rowid,
        count: rows.len(),
    })
}

/// Encodes up to `limit` commit-graph rows with `rowid > after_rowid` as
/// compact 8-element `["c", ...]` NDJSON lines.
pub fn encode_snapshot_commits_page_ndjson<S: SqlSession + ?Sized>(
    session: &S,
    after_rowid: i64,
    limit: u32,
) -> Result<SnapshotPage, PortError> {
    if limit == 0 {
        return Ok(SnapshotPage {
            ndjson: String::new(),
            last_rowid: after_rowid,
            count: 0,
        });
    }

    let rows = session.fetch_all::<SnapshotCommitEntry>(
        "SELECT rowid, oid, tree_oid, parents, author_time, committer_time, author_line, summary \
         FROM git_commits WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
        &[SqlParam::Int(after_rowid), SqlParam::Int(i64::from(limit))],
    )?;
    if rows.is_empty() {
        return Ok(SnapshotPage {
            ndjson: String::new(),
            last_rowid: after_rowid,
            count: 0,
        });
    }

    let mut buf = Vec::with_capacity(rows.len().saturating_mul(192));
    for entry in &rows {
        write_commit_line(&mut buf, &entry.commit)?;
    }

    let last_rowid = rows.last().map(|r| r.rowid).unwrap_or(after_rowid);
    let ndjson = String::from_utf8(buf)
        .map_err(|err| PortError::Internal(format!("snapshot commits utf-8: {err}")))?;

    Ok(SnapshotPage {
        ndjson,
        last_rowid,
        count: rows.len(),
    })
}

/// Parses a chunk of newline-delimited staged pack index lines
/// (`["o", ...]` 7-element object rows and `["c", ...]` 8-element commit rows
/// produced by [`prusik_ports::encode_staged_pack_index_ndjson`]) and inserts
/// them into `_staged_git_objects` and `_staged_git_commits` under `stage_id`
/// in a single transaction, returning the total number of rows ingested.
pub fn ingest_staged_index_chunk<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    ndjson_chunk: &str,
) -> Result<u64, PortError> {
    let mut objects = Vec::new();
    let mut commits = Vec::new();

    for (idx, raw_line) in ndjson_chunk.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let parsed = decode_staged_index_row(line).map_err(|err| {
            PortError::Corrupt(format!(
                "malformed staged pack index line {}: {err}",
                idx + 1
            ))
        })?;
        match parsed {
            StagedIndexRow::Object(row) => objects.push(row),
            StagedIndexRow::Commit(row) => commits.push(row),
        }
    }

    let total = objects.len().saturating_add(commits.len()) as u64;
    if total == 0 {
        return Ok(0);
    }

    session.transaction(|tx| {
        git::insert_staged_object_rows(tx, stage_id, &objects, false)?;
        git::insert_staged_commits(tx, stage_id, &commits)?;
        Ok(total)
    })
}

/// Deletes all staged object and commit rows belonging to `stage_id` inside one
/// transaction.
pub fn cleanup_staged_index<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
) -> Result<(), PortError> {
    session.transaction(|tx| schema::clear_staged_index(tx, stage_id))
}
