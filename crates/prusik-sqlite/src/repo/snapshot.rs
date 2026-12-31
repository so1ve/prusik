//! Bounded, chunked NDJSON repository snapshot export and staged pack-index
//! ingestion over [`SqlSession`], keeping all SQLite schema and NDJSON codec
//! knowledge single-sourced in Rust across native SQLite and Cloudflare DOs.

use std::borrow::Cow;
use std::fmt;

use prusik_ports::{CommitRow, PackLocation, PackMeta, PortError};
use prusik_types::{ObjectKind, Oid};
use serde::{Deserialize, Serialize};

use super::git::{self, StagedObjectRow, decode_parents_blob};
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
    _include_commits: bool,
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
        let loc = &entry.loc;
        serde_json::to_writer(
            &mut buf,
            &(
                "o",
                loc.oid,
                loc.kind.as_u8(),
                loc.pack_id.as_str(),
                loc.pack_offset,
                loc.compressed_len,
                loc.uncompressed_len,
                loc.delta_base,
            ),
        )
        .map_err(|err| PortError::Internal(format!("encode git snapshot object row: {err}")))?;
        buf.push(b'\n');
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
        let c = &entry.commit;
        serde_json::to_writer(
            &mut buf,
            &(
                "c",
                c.oid,
                c.tree_oid,
                &c.parents,
                c.author_time,
                c.committer_time,
                c.author_line.as_str(),
                c.summary.as_str(),
            ),
        )
        .map_err(|err| PortError::Internal(format!("encode git snapshot commit row: {err}")))?;
        buf.push(b'\n');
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

#[derive(Deserialize)]
#[serde(try_from = "u8")]
struct WireObjectKind(ObjectKind);

impl TryFrom<u8> for WireObjectKind {
    type Error = String;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        ObjectKind::from_u8(value)
            .map(Self)
            .ok_or_else(|| format!("invalid git object kind: {value}"))
    }
}

enum StagedIndexRow {
    Object(StagedObjectRow),
    Commit(CommitRow),
}

fn next_seq_field<'de, A, T, V>(seq: &mut A, index: usize, expecting: &V) -> Result<T, A::Error>
where
    A: serde::de::SeqAccess<'de>,
    T: Deserialize<'de>,
    V: serde::de::Expected,
{
    seq.next_element()?
        .ok_or_else(|| serde::de::Error::invalid_length(index, expecting))
}

impl<'de> Deserialize<'de> for StagedIndexRow {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RowVisitor;

        impl<'de> serde::de::Visitor<'de> for RowVisitor {
            type Value = StagedIndexRow;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 7-element [\"o\", ...] or 8-element [\"c\", ...] staged index row")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let tag: Cow<'de, str> = next_seq_field(&mut seq, 0, &self)?;
                let (row, expected_len) = match tag.as_ref() {
                    "o" => {
                        let oid = next_seq_field(&mut seq, 1, &self)?;
                        let WireObjectKind(kind) = next_seq_field(&mut seq, 2, &self)?;
                        let pack_offset = next_seq_field(&mut seq, 3, &self)?;
                        let compressed_len = next_seq_field(&mut seq, 4, &self)?;
                        let uncompressed_len = next_seq_field(&mut seq, 5, &self)?;
                        let delta_base = next_seq_field(&mut seq, 6, &self)?;
                        (
                            StagedIndexRow::Object(StagedObjectRow {
                                oid,
                                kind,
                                pack_offset,
                                compressed_len,
                                uncompressed_len,
                                delta_base,
                            }),
                            7usize,
                        )
                    }
                    "c" => {
                        let oid = next_seq_field(&mut seq, 1, &self)?;
                        let tree_oid = next_seq_field(&mut seq, 2, &self)?;
                        let parents = next_seq_field(&mut seq, 3, &self)?;
                        let author_time = next_seq_field(&mut seq, 4, &self)?;
                        let committer_time = next_seq_field(&mut seq, 5, &self)?;
                        let author_line = next_seq_field(&mut seq, 6, &self)?;
                        let summary = next_seq_field(&mut seq, 7, &self)?;
                        (
                            StagedIndexRow::Commit(CommitRow {
                                oid,
                                tree_oid,
                                parents,
                                author_time,
                                committer_time,
                                author_line,
                                summary,
                            }),
                            8usize,
                        )
                    }
                    other => {
                        return Err(serde::de::Error::unknown_variant(other, &["o", "c"]));
                    }
                };
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::invalid_length(expected_len + 1, &self));
                }
                Ok(row)
            }
        }

        deserializer.deserialize_seq(RowVisitor)
    }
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
        let parsed: StagedIndexRow = serde_json::from_str(line).map_err(|err| {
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
