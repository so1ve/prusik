//! Git refs, packfiles, object index, commit-graph queries, staged pack index
//! merging, atomic push commits, and LSM compaction swaps.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet, VecDeque};

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{
    CommitGraphPage, CommitGraphQuery, CommitRow, CompactionIndex, CompactionSwapTx, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PushCommitTx, RefSnapshot, RefUpdate,
    refs_snapshot_digest,
};
use prusik_types::{BranchName, ObjectKind, Oid, RefName, RefTransition};

use super::{atproto, schema};
use crate::session::{
    FromRow, MAX_PORTABLE_SQL_INT, MIN_PORTABLE_SQL_INT, SqlExt, SqlParam, SqlRow, SqlSession,
    insert_batch, sat_i64,
};

const COMMIT_GRAPH_BATCH_SIZE: usize = 256;
const OBJECT_LOOKUP_BATCH_SIZE: usize = 512;

#[derive(FromRow)]
struct GitRefRow {
    #[row(from_str)]
    name: RefName,
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
}

fn parse_pack_state(state_str: &str, retiring_at: Option<i64>) -> Result<PackState, PortError> {
    match state_str {
        "active" => Ok(PackState::Active),
        "retiring" => Ok(PackState::Retiring {
            retiring_at_secs: retiring_at.unwrap_or(0),
        }),
        other => Err(PortError::Corrupt(format!("bad pack state {other}"))),
    }
}

#[derive(FromRow)]
pub(super) struct PackMetaRow {
    pack_id: String,
    #[row(try_from = "i64")]
    level: u8,
    #[row(try_from = "i64")]
    byte_size: u64,
    #[row(try_from = "i64")]
    object_count: u64,
    #[row(bytes)]
    inline_bytes: Option<Bytes>,
    state: String,
    retiring_at: Option<i64>,
    created_at_secs: i64,
    #[row(bool_int)]
    clean: bool,
}

impl PackMetaRow {
    pub(super) fn into_pack_meta(self) -> Result<PackMeta, PortError> {
        let state = parse_pack_state(&self.state, self.retiring_at)?;
        Ok(PackMeta {
            pack_id: self.pack_id,
            level: self.level,
            byte_size: self.byte_size,
            object_count: self.object_count,
            inline_bytes: self.inline_bytes,
            state,
            created_at_secs: self.created_at_secs,
            clean: self.clean,
        })
    }
}

fn parse_object_kind(raw: i64) -> Result<ObjectKind, String> {
    u8::try_from(raw)
        .ok()
        .and_then(ObjectKind::from_u8)
        .ok_or_else(|| format!("bad object kind {raw}"))
}

#[derive(FromRow)]
struct PackLocationRow {
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
    #[row(parse(from = "i64", with = "parse_object_kind"))]
    kind: ObjectKind,
    pack_id: String,
    #[row(try_from = "i64")]
    pack_offset: u64,
    #[row(try_from = "i64")]
    compressed_len: u64,
    #[row(try_from = "i64")]
    uncompressed_len: u64,
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    delta_base: Option<Oid>,
}

impl From<PackLocationRow> for PackLocation {
    fn from(row: PackLocationRow) -> Self {
        Self {
            oid: row.oid,
            kind: row.kind,
            pack_id: row.pack_id,
            pack_offset: row.pack_offset,
            compressed_len: row.compressed_len,
            uncompressed_len: row.uncompressed_len,
            delta_base: row.delta_base,
        }
    }
}

impl FromRow for PackLocation {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        PackLocationRow::from_row(row).map(Self::from)
    }
}

fn decode_parents_blob(hash_len: usize, parents_blob: &[u8]) -> Result<Vec<Oid>, PortError> {
    if hash_len == 0 || !parents_blob.len().is_multiple_of(hash_len) {
        return Err(PortError::Corrupt(
            "malformed parents blob in git_commits".to_owned(),
        ));
    }
    let mut parents = Vec::with_capacity(parents_blob.len() / hash_len);
    for chunk in parents_blob.chunks_exact(hash_len) {
        parents.push(Oid::from_bytes(chunk).map_err(|e| PortError::Corrupt(e.to_string()))?);
    }
    Ok(parents)
}

fn encode_parents_blob(parents: &[Oid]) -> Vec<u8> {
    let total_len: usize = parents.iter().map(|p| p.as_bytes().len()).sum();
    let mut blob = Vec::with_capacity(total_len);
    for p in parents {
        blob.extend_from_slice(p.as_bytes());
    }
    blob
}

#[derive(FromRow)]
struct CommitDbRow {
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    tree_oid: Oid,
    parents_blob: Vec<u8>,
    author_time: i64,
    committer_time: i64,
    author_line: String,
    summary: String,
}

impl CommitDbRow {
    fn into_commit_row(self) -> Result<CommitRow, PortError> {
        let parents = decode_parents_blob(self.oid.format().hash_len(), &self.parents_blob)?;
        Ok(CommitRow {
            oid: self.oid,
            tree_oid: self.tree_oid,
            parents,
            author_time: self.author_time,
            committer_time: self.committer_time,
            author_line: self.author_line,
            summary: self.summary,
        })
    }
}

impl FromRow for CommitRow {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        CommitDbRow::from_row(row)?.into_commit_row()
    }
}

#[derive(FromRow)]
struct CommitParentsRow {
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
    parents_blob: Vec<u8>,
}

struct HeapCommit {
    committer_time: i64,
    arrival: u64,
    row: CommitRow,
}

impl PartialEq for HeapCommit {
    fn eq(&self, other: &Self) -> bool {
        self.committer_time == other.committer_time && self.arrival == other.arrival
    }
}

impl Eq for HeapCommit {}

impl PartialOrd for HeapCommit {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapCommit {
    fn cmp(&self, other: &Self) -> Ordering {
        self.committer_time
            .cmp(&other.committer_time)
            .then_with(|| other.arrival.cmp(&self.arrival))
    }
}

pub fn load_ref_snapshot<S: SqlSession + ?Sized>(
    session: &S,
    default_branch: BranchName,
) -> Result<RefSnapshot, PortError> {
    let refs: BTreeMap<RefName, Oid> = session
        .fetch_all::<GitRefRow>("SELECT name, oid FROM git_refs ORDER BY name ASC", &[])?
        .into_iter()
        .map(|row| (row.name, row.oid))
        .collect();

    Ok(RefSnapshot {
        default_branch,
        refs,
    })
}

pub fn list_refs<S: SqlSession + ?Sized>(session: &S) -> Result<RefSnapshot, PortError> {
    session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;
        load_ref_snapshot(tx, meta.default_branch)
    })
}

fn upsert_pack<S: SqlSession + ?Sized>(session: &S, pack: &PackMeta) -> Result<(), PortError> {
    let (state_str, retiring_at) = match pack.state {
        PackState::Active => ("active", None),
        PackState::Retiring { retiring_at_secs } => ("retiring", Some(retiring_at_secs)),
    };
    let effective_clean = pack.clean && pack.inline_bytes.is_none();
    session.exec(
        "INSERT OR REPLACE INTO git_packs \
         (pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &[
            SqlParam::Text(&pack.pack_id),
            SqlParam::Int(i64::from(pack.level)),
            SqlParam::Int(sat_i64(pack.byte_size)),
            SqlParam::Int(sat_i64(pack.object_count)),
            SqlParam::from(pack.inline_bytes.as_deref()),
            SqlParam::Text(state_str),
            SqlParam::from(retiring_at),
            SqlParam::Int(pack.created_at_secs),
            SqlParam::Int(i64::from(effective_clean)),
        ],
    )?;
    Ok(())
}

fn insert_objects<S: SqlSession + ?Sized>(
    session: &S,
    objects: &[PackLocation],
    replace: bool,
) -> Result<(), PortError> {
    let (prefix, suffix) = if replace {
        (
            "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ",
            "",
        )
    } else {
        (
            "INSERT INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ",
            " ON CONFLICT(oid) DO UPDATE SET \
                 pack_id = excluded.pack_id, \
                 pack_offset = excluded.pack_offset, \
                 compressed_len = excluded.compressed_len, \
                 uncompressed_len = excluded.uncompressed_len, \
                 kind = excluded.kind, \
                 delta_base = NULL \
             WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL",
        )
    };

    insert_batch(session, prefix, suffix, 7, objects, |loc, params| {
        params.push(SqlParam::Blob(loc.oid.as_bytes()));
        params.push(SqlParam::Int(i64::from(loc.kind.as_u8())));
        params.push(SqlParam::Text(&loc.pack_id));
        params.push(SqlParam::Int(sat_i64(loc.pack_offset)));
        params.push(SqlParam::Int(sat_i64(loc.compressed_len)));
        params.push(SqlParam::Int(sat_i64(loc.uncompressed_len)));
        params.push(SqlParam::from(loc.delta_base.as_ref().map(Oid::as_bytes)));
    })
}

fn insert_commits<S: SqlSession + ?Sized>(
    session: &S,
    commits: &[CommitRow],
) -> Result<(), PortError> {
    if commits.is_empty() {
        return Ok(());
    }
    let encoded: Vec<(&CommitRow, Vec<u8>)> = commits
        .iter()
        .map(|c| (c, encode_parents_blob(&c.parents)))
        .collect();

    insert_batch(
        session,
        "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ",
        "",
        7,
        &encoded,
        |(c, parents_blob), params| {
            params.push(SqlParam::Blob(c.oid.as_bytes()));
            params.push(SqlParam::Blob(c.tree_oid.as_bytes()));
            params.push(SqlParam::Blob(parents_blob));
            params.push(SqlParam::Int(c.author_time));
            params.push(SqlParam::Int(c.committer_time));
            params.push(SqlParam::Text(&c.author_line));
            params.push(SqlParam::Text(&c.summary));
        },
    )
}

/// Inserts a batch of staged Git object index rows into `_staged_git_objects`
/// respecting the 100 bound-parameter SQLite limit (14 rows x 7 columns = 98).
#[cfg(any(test, feature = "test-support"))]
pub fn insert_staged_objects<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    objects: &[PackLocation],
    replace: bool,
) -> Result<(), PortError> {
    let (prefix, suffix) = if replace {
        (
            "INSERT OR REPLACE INTO _staged_git_objects (stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ",
            "",
        )
    } else {
        (
            "INSERT INTO _staged_git_objects (stage_id, oid, kind, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES ",
            " ON CONFLICT(stage_id, oid) DO UPDATE SET \
                 kind = excluded.kind, \
                 pack_offset = excluded.pack_offset, \
                 compressed_len = excluded.compressed_len, \
                 uncompressed_len = excluded.uncompressed_len, \
                 delta_base = NULL \
             WHERE _staged_git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL",
        )
    };

    insert_batch(session, prefix, suffix, 7, objects, |loc, params| {
        params.push(SqlParam::Text(stage_id));
        params.push(SqlParam::Blob(loc.oid.as_bytes()));
        params.push(SqlParam::Int(i64::from(loc.kind.as_u8())));
        params.push(SqlParam::Int(sat_i64(loc.pack_offset)));
        params.push(SqlParam::Int(sat_i64(loc.compressed_len)));
        params.push(SqlParam::Int(sat_i64(loc.uncompressed_len)));
        params.push(SqlParam::from(loc.delta_base.as_ref().map(Oid::as_bytes)));
    })
}

/// Inserts a batch of staged commit-graph rows into `_staged_git_commits`
/// respecting the 100 bound-parameter SQLite limit (12 rows x 8 columns = 96).
#[cfg(any(test, feature = "test-support"))]
pub fn insert_staged_commits<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    commits: &[CommitRow],
) -> Result<(), PortError> {
    if commits.is_empty() {
        return Ok(());
    }
    let encoded: Vec<(&CommitRow, Vec<u8>)> = commits
        .iter()
        .map(|c| (c, encode_parents_blob(&c.parents)))
        .collect();

    insert_batch(
        session,
        "INSERT OR IGNORE INTO _staged_git_commits (stage_id, oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ",
        "",
        8,
        &encoded,
        |(c, parents_blob), params| {
            params.push(SqlParam::Text(stage_id));
            params.push(SqlParam::Blob(c.oid.as_bytes()));
            params.push(SqlParam::Blob(c.tree_oid.as_bytes()));
            params.push(SqlParam::Blob(parents_blob));
            params.push(SqlParam::Int(c.author_time));
            params.push(SqlParam::Int(c.committer_time));
            params.push(SqlParam::Text(&c.author_line));
            params.push(SqlParam::Text(&c.summary));
        },
    )
}

/// Atomically merges staged pack object (and, for non-replacing pushes,
/// commit-graph) rows for `stage_id` into `git_objects` / `git_commits` and
/// deletes the staging rows for `stage_id`.
pub fn merge_staged_index_into_repo<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    pack_id: &str,
    replace: bool,
) -> Result<(), PortError> {
    if replace {
        session.exec(
            "INSERT OR REPLACE INTO git_objects \
             (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) \
             SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base \
             FROM _staged_git_objects WHERE stage_id = ?",
            &[SqlParam::Text(pack_id), SqlParam::Text(stage_id)],
        )?;
    } else {
        session.exec(
            "INSERT INTO git_objects \
             (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) \
             SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base \
             FROM _staged_git_objects WHERE stage_id = ? \
             ON CONFLICT(oid) DO UPDATE SET \
                 pack_id = excluded.pack_id, \
                 pack_offset = excluded.pack_offset, \
                 compressed_len = excluded.compressed_len, \
                 uncompressed_len = excluded.uncompressed_len, \
                 kind = excluded.kind, \
                 delta_base = NULL \
             WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL",
            &[SqlParam::Text(pack_id), SqlParam::Text(stage_id)],
        )?;
        session.exec(
            "INSERT OR IGNORE INTO git_commits \
             (oid, tree_oid, parents, author_time, committer_time, author_line, summary) \
             SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
             FROM _staged_git_commits WHERE stage_id = ?",
            &[SqlParam::Text(stage_id)],
        )?;
    }
    schema::clear_staged_index(session, stage_id)
}

fn check_ref_transition(
    name: &RefName,
    current_oid: Option<Oid>,
    transition: RefTransition,
) -> Result<Option<Oid>, PortError> {
    match transition {
        RefTransition::Create { new } => {
            if let Some(actual) = current_oid {
                return Err(PortError::CasConflict(format!(
                    "ref {name} already exists at {actual}"
                )));
            }
            Ok(Some(new))
        }
        RefTransition::Advance { old, new } => {
            if current_oid != Some(old) {
                return Err(PortError::CasConflict(format!(
                    "ref {name} expected {old}, found {current_oid:?}"
                )));
            }
            Ok(Some(new))
        }
        RefTransition::Delete { old } => {
            if current_oid != Some(old) {
                return Err(PortError::CasConflict(format!(
                    "ref {name} delete expected {old}, found {current_oid:?}"
                )));
            }
            Ok(None)
        }
    }
}

/// Preflight check that verifies every [`RefUpdate`] compare-and-swap
/// precondition against `git_refs` without mutating any rows.
pub fn verify_ref_updates_cas<S: SqlSession + ?Sized>(
    session: &S,
    ref_updates: &[RefUpdate],
) -> Result<(), PortError> {
    let mut simulated: HashMap<&RefName, Option<Oid>> = HashMap::with_capacity(ref_updates.len());
    for update in ref_updates {
        let current_oid = if let Some(&cached) = simulated.get(&update.name) {
            cached
        } else {
            let raw = session.fetch_opt::<Vec<u8>>(
                "SELECT oid FROM git_refs WHERE name = ?",
                &[SqlParam::Text(update.name.as_str())],
            )?;
            raw.as_deref()
                .map(Oid::from_bytes)
                .transpose()
                .map_err(|e| PortError::Corrupt(e.to_string()))?
        };
        let next_oid = check_ref_transition(&update.name, current_oid, update.transition)?;
        simulated.insert(&update.name, next_oid);
    }
    Ok(())
}

fn query_objects_batch<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Oid],
) -> Result<Vec<PackLocation>, PortError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for chunk in oids.chunks(OBJECT_LOOKUP_BATCH_SIZE) {
        let hex_json = serde_json::to_string(chunk)
            .map_err(|e| PortError::Internal(format!("serialize oid batch: {e}")))?;
        let rows: Vec<PackLocation> = session.fetch_all(
            "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
             FROM git_objects WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
            &[SqlParam::Text(&hex_json)],
        )?;
        out.extend(rows);
    }
    Ok(out)
}

pub fn lookup_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Oid],
    max_delta_depth: usize,
) -> Result<Vec<PackLocation>, PortError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen: HashSet<Oid> = HashSet::with_capacity(oids.len());
    let mut frontier: Vec<Oid> = Vec::with_capacity(oids.len());
    for &oid in oids {
        if seen.insert(oid) {
            frontier.push(oid);
        }
    }
    let mut found: HashMap<Oid, PackLocation> = HashMap::with_capacity(frontier.len());

    for depth in 0..=max_delta_depth {
        if frontier.is_empty() {
            break;
        }
        let batch = query_objects_batch(session, &frontier)?;
        let mut next = Vec::new();
        for loc in batch {
            if depth < max_delta_depth
                && let Some(base_oid) = loc.delta_base
                && seen.insert(base_oid)
            {
                next.push(base_oid);
            }
            found.insert(loc.oid, loc);
        }
        frontier = next;
    }

    Ok(found.into_values().collect())
}

pub fn list_packs<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    session
        .fetch_all::<PackMetaRow>(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
             FROM git_packs ORDER BY created_at ASC",
            &[],
        )?
        .into_iter()
        .map(PackMetaRow::into_pack_meta)
        .collect()
}

pub fn list_pack_headers<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    session
        .fetch_all::<PackMetaRow>(
            "SELECT pack_id, level, byte_size, object_count, NULL AS inline_bytes, state, retiring_at, created_at, clean \
             FROM git_packs ORDER BY created_at ASC",
            &[],
        )?
        .into_iter()
        .map(PackMetaRow::into_pack_meta)
        .collect()
}

fn get_commit<S: SqlSession + ?Sized>(
    session: &S,
    oid: Oid,
) -> Result<Option<CommitRow>, PortError> {
    session.fetch_opt(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
         FROM git_commits WHERE oid = ?",
        &[SqlParam::Blob(oid.as_bytes())],
    )
}

fn fetch_commits_batch<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Oid],
    cache: &mut HashMap<Oid, Option<CommitRow>>,
) -> Result<(), PortError> {
    for batch in oids.chunks(COMMIT_GRAPH_BATCH_SIZE) {
        for &oid in batch {
            cache.entry(oid).or_insert(None);
        }
        let hex_json = serde_json::to_string(batch)
            .map_err(|e| PortError::Internal(format!("serialize commit oid batch: {e}")))?;
        let rows: Vec<CommitRow> = session.fetch_all(
            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
             FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
            &[SqlParam::Text(&hex_json)],
        )?;
        for row in rows {
            cache.insert(row.oid, Some(row));
        }
    }
    Ok(())
}

pub fn prefetch_commit_graph<S: SqlSession + ?Sized>(
    session: &S,
    starts: &[Oid],
    stop_at: &[Oid],
    limit: usize,
) -> Result<Vec<CommitRow>, PortError> {
    if starts.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    if starts.len() == 1 && limit == 1 {
        return Ok(get_commit(session, starts[0])?.into_iter().collect());
    }

    let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
    let mut seen: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    for &oid in starts {
        if seen.insert(oid) {
            queue.push_back(oid);
        }
    }

    let mut out = Vec::new();
    let mut batch = Vec::new();
    while !queue.is_empty() && out.len() < limit {
        batch.clear();
        let batch_cap = (limit - out.len()).min(COMMIT_GRAPH_BATCH_SIZE);
        while batch.len() < batch_cap
            && let Some(oid) = queue.pop_front()
        {
            batch.push(oid);
        }
        let hex_json = serde_json::to_string(&batch)
            .map_err(|e| PortError::Internal(format!("serialize commit oid batch: {e}")))?;
        let rows: Vec<CommitRow> = session.fetch_all(
            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
             FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
            &[SqlParam::Text(&hex_json)],
        )?;
        let mut by_oid: HashMap<Oid, CommitRow> =
            rows.into_iter().map(|row| (row.oid, row)).collect();

        for &oid in &batch {
            if out.len() >= limit {
                break;
            }
            let Some(row) = by_oid.remove(&oid) else {
                continue;
            };
            if !stop_set.contains(&oid) {
                for &parent in &row.parents {
                    if seen.insert(parent) {
                        queue.push_back(parent);
                    }
                }
            }
            out.push(row);
        }
    }

    Ok(out)
}

fn finish_commit_page(mut commits: Vec<CommitRow>, limit: usize) -> CommitGraphPage {
    let has_more = commits.len() > limit;
    if has_more {
        commits.truncate(limit);
    }
    let next_cursor = if has_more {
        commits.last().map(|c| c.oid)
    } else {
        None
    };

    CommitGraphPage {
        commits,
        next_cursor,
    }
}

pub fn query_commits<S: SqlSession + ?Sized>(
    session: &S,
    query: &CommitGraphQuery,
) -> Result<CommitGraphPage, PortError> {
    let limit = query.limit.max(1) as usize;

    if let Some(tip) = query.tip {
        let mut heap: BinaryHeap<HeapCommit> = BinaryHeap::new();
        let mut visited: HashSet<Oid> = HashSet::new();
        let mut cache: HashMap<Oid, Option<CommitRow>> = HashMap::new();
        let mut arrival = 0u64;

        fetch_commits_batch(session, &[tip], &mut cache)?;
        if let Some(Some(first)) = cache.remove(&tip) {
            visited.insert(first.oid);
            arrival += 1;
            heap.push(HeapCommit {
                committer_time: first.committer_time,
                arrival,
                row: first,
            });
        }

        let mut past_cursor = query.cursor.is_none();
        let mut collected = Vec::with_capacity(limit + 1);
        while let Some(HeapCommit { row, .. }) = heap.pop() {
            let should_collect = if past_cursor {
                true
            } else {
                if query.cursor == Some(row.oid) {
                    past_cursor = true;
                }
                false
            };
            if should_collect && collected.len() >= limit {
                collected.push(row);
                break;
            }

            let mut unvisited_parents = Vec::new();
            for &parent in &row.parents {
                if visited.insert(parent) {
                    unvisited_parents.push(parent);
                }
            }

            if should_collect {
                collected.push(row);
            }

            if unvisited_parents.is_empty() {
                continue;
            }

            let mut to_fetch = Vec::new();
            let mut queued_fetch = HashSet::new();
            for &parent in &unvisited_parents {
                if !cache.contains_key(&parent) && queued_fetch.insert(parent) {
                    to_fetch.push(parent);
                }
            }
            if !to_fetch.is_empty() {
                if to_fetch.len() < COMMIT_GRAPH_BATCH_SIZE {
                    'prefetch: for item in &heap {
                        for &hp in &item.row.parents {
                            if !visited.contains(&hp)
                                && !cache.contains_key(&hp)
                                && queued_fetch.insert(hp)
                            {
                                to_fetch.push(hp);
                                if to_fetch.len() >= COMMIT_GRAPH_BATCH_SIZE {
                                    break 'prefetch;
                                }
                            }
                        }
                    }
                }
                fetch_commits_batch(session, &to_fetch, &mut cache)?;
            }

            for parent in unvisited_parents {
                if let Some(Some(p_row)) = cache.remove(&parent) {
                    arrival += 1;
                    heap.push(HeapCommit {
                        committer_time: p_row.committer_time,
                        arrival,
                        row: p_row,
                    });
                }
            }
        }

        return Ok(finish_commit_page(collected, limit));
    }

    let limit_param = i64::from(query.limit.max(1)) + 1;
    let commits = match query.cursor {
        None => session.fetch_all::<CommitRow>(
            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
             FROM git_commits ORDER BY committer_time DESC, oid ASC LIMIT ?",
            &[SqlParam::Int(limit_param)],
        )?,
        Some(cursor_oid) => {
            let Some(cursor_time) = session.fetch_opt::<i64>(
                "SELECT committer_time FROM git_commits WHERE oid = ?",
                &[SqlParam::Blob(cursor_oid.as_bytes())],
            )?
            else {
                return Ok(CommitGraphPage::default());
            };
            session.fetch_all::<CommitRow>(
                "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
                 FROM git_commits \
                 WHERE (committer_time < ? OR (committer_time = ? AND oid > ?)) \
                 ORDER BY committer_time DESC, oid ASC LIMIT ?",
                &[
                    SqlParam::Int(cursor_time),
                    SqlParam::Int(cursor_time),
                    SqlParam::Blob(cursor_oid.as_bytes()),
                    SqlParam::Int(limit_param),
                ],
            )?
        }
    };

    Ok(finish_commit_page(commits, limit))
}

pub fn count_reachable_commits<S: SqlSession + ?Sized>(
    session: &S,
    tip: Oid,
) -> Result<u64, PortError> {
    let mut seen: HashSet<Oid> = HashSet::new();
    let mut frontier: VecDeque<Oid> = VecDeque::new();
    seen.insert(tip);
    frontier.push_back(tip);

    let mut count: u64 = 0;
    let mut batch: Vec<Oid> = Vec::with_capacity(COMMIT_GRAPH_BATCH_SIZE);

    while !frontier.is_empty() {
        batch.clear();
        while batch.len() < COMMIT_GRAPH_BATCH_SIZE
            && let Some(oid) = frontier.pop_front()
        {
            batch.push(oid);
        }

        let hex_json = serde_json::to_string(&batch)
            .map_err(|e| PortError::Internal(format!("serialize commit oid batch: {e}")))?;
        let rows: Vec<CommitParentsRow> = session.fetch_all(
            "SELECT oid, parents FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
            &[SqlParam::Text(&hex_json)],
        )?;

        for row in rows {
            count += 1;
            let parents = decode_parents_blob(row.oid.format().hash_len(), &row.parents_blob)?;
            for parent in parents {
                if seen.insert(parent) {
                    frontier.push_back(parent);
                }
            }
        }
    }

    Ok(count)
}

/// Atomically applies a Git push transaction (ref CAS, optional default branch,
/// pack/object/commit-graph index — inline or merged from `stage_id` — plus
/// ATProto record writes, signed ATProto commit, and outbox entry).
pub fn commit_push<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
    tx_req: &PushCommitTx,
    stage_id: Option<&str>,
) -> Result<(), PortError> {
    if let Some(pack) = &tx_req.pack
        && matches!(pack.index, PackIndex::Staged { .. })
        && stage_id.is_none()
    {
        return Err(PortError::Unsupported(
            "unresolved staged pack index_key requires a stage_id".to_owned(),
        ));
    }

    session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;

        // 1. Atomic Ref CAS verification & mutation
        for RefUpdate { name, transition } in &tx_req.ref_updates {
            let current = tx.fetch_opt::<Vec<u8>>(
                "SELECT oid FROM git_refs WHERE name = ?",
                &[SqlParam::Text(name.as_str())],
            )?;
            let current_oid = current
                .as_deref()
                .map(Oid::from_bytes)
                .transpose()
                .map_err(|e| PortError::Corrupt(e.to_string()))?;
            let next_oid = check_ref_transition(name, current_oid, *transition)?;

            match (current_oid, next_oid) {
                (None, Some(new)) => {
                    tx.exec(
                        "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                        &[
                            SqlParam::Text(name.as_str()),
                            SqlParam::Blob(new.as_bytes()),
                            SqlParam::Int(now_secs),
                        ],
                    )?;
                }
                (Some(_), Some(new)) => {
                    tx.exec(
                        "UPDATE git_refs SET oid = ?, updated_at = ? WHERE name = ?",
                        &[
                            SqlParam::Blob(new.as_bytes()),
                            SqlParam::Int(now_secs),
                            SqlParam::Text(name.as_str()),
                        ],
                    )?;
                }
                (_, None) => {
                    tx.exec(
                        "DELETE FROM git_refs WHERE name = ?",
                        &[SqlParam::Text(name.as_str())],
                    )?;
                }
            }
        }

        // 2. Optional default branch update
        if let Some(branch) = &tx_req.new_default_branch {
            tx.exec(
                "UPDATE repo_meta SET default_branch = ? WHERE id = 1",
                &[SqlParam::Text(branch.as_str())],
            )?;
        }

        // 3. Packfile clean-flag invariants + pack/object/commit index (inline
        //    or merged from staging)
        let existing_active_packs: i64 =
            tx.fetch_one("SELECT COUNT(*) FROM git_packs WHERE state = 'active'", &[])?;
        let has_dirty_ref_op = tx_req.ref_updates.iter().any(|u| {
            !(u.name.is_head() || u.name.is_tag())
                || matches!(
                    u.transition,
                    RefTransition::Delete { .. } | RefTransition::Advance { .. }
                )
        });
        if has_dirty_ref_op || (tx_req.pack.is_some() && existing_active_packs > 0) {
            tx.exec("UPDATE git_packs SET clean = 0 WHERE state = 'active'", &[])?;
        }

        if let Some(pack) = &tx_req.pack {
            let has_non_public_refs: i64 = tx.fetch_one(
                "SELECT EXISTS(SELECT 1 FROM git_refs WHERE name NOT LIKE 'refs/heads/%' AND name NOT LIKE 'refs/tags/%')",
                &[],
            )?;
            let mut pack_meta = pack.meta.clone();
            pack_meta.clean = pack.meta.clean
                && pack.meta.inline_bytes.is_none()
                && existing_active_packs == 0
                && !has_dirty_ref_op
                && has_non_public_refs == 0;
            upsert_pack(tx, &pack_meta)?;
            match (&pack.index, stage_id) {
                (PackIndex::Staged { .. }, Some(sid)) => {
                    merge_staged_index_into_repo(tx, sid, &pack.meta.pack_id, false)?;
                }
                (PackIndex::Inline { objects, commits }, _) => {
                    insert_objects(tx, objects, false)?;
                    insert_commits(tx, commits)?;
                }
                (PackIndex::Staged { .. }, None) => {
                    return Err(PortError::Unsupported(
                        "unresolved staged pack index_key requires a stage_id".to_owned(),
                    ));
                }
            }
        }

        // 4. ATProto records, signed commit, and transactional outbox
        atproto::apply_record_writes(tx, &meta.did, &tx_req.record_writes)?;
        if let Some(at_commit) = &tx_req.at_commit {
            atproto::upsert_at_commit(tx, at_commit)?;
        }
        if let Some(outbox) = &tx_req.outbox {
            atproto::insert_outbox(tx, outbox, now_secs)?;
        }

        Ok(())
    })
}

/// Atomically installs a compacted L1 packfile, updates object locations
/// (inline or merged from `stage_id`), transitions superseded packs to
/// `PackState::Retiring`, prunes unreachable commit-graph rows, and clears
/// `compaction_schedule`.
pub fn apply_compaction<S: SqlSession + ?Sized>(
    session: &S,
    swap_tx: &CompactionSwapTx,
    stage_id: Option<&str>,
) -> Result<(), PortError> {
    if matches!(swap_tx.objects, CompactionIndex::Staged { .. }) && stage_id.is_none() {
        return Err(PortError::Unsupported(
            "unresolved staged compaction index_key requires a stage_id".to_owned(),
        ));
    }

    session.transaction(|tx| {
        schema::require_repo_meta(tx)?;

        // 1. Insert the new consolidated L1 pack metadata row.
        upsert_pack(tx, &swap_tx.new_pack)?;

        // 2. Re-point surviving reachable objects to the new L1 pack.
        match (&swap_tx.objects, stage_id) {
            (CompactionIndex::Staged { .. }, Some(sid)) => {
                merge_staged_index_into_repo(tx, sid, &swap_tx.new_pack.pack_id, true)?;
            }
            (CompactionIndex::Inline { objects }, _) => {
                insert_objects(tx, objects, true)?;
            }
            (CompactionIndex::Staged { .. }, None) => {
                return Err(PortError::Unsupported(
                    "unresolved staged compaction index_key requires a stage_id".to_owned(),
                ));
            }
        }

        // 3. Remove pruned/unreachable object rows still pointing to retired
        //    packs and transition those packs to `retiring`.
        let retire_ids: Vec<&str> = swap_tx
            .retire_pack_ids
            .iter()
            .map(String::as_str)
            .filter(|&id| id != swap_tx.new_pack.pack_id)
            .collect();
        if !retire_ids.is_empty() {
            let retire_json = serde_json::to_string(&retire_ids)
                .map_err(|e| PortError::Internal(format!("serialize retire_pack_ids: {e}")))?;
            tx.exec(
                "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[SqlParam::Text(&retire_json)],
            )?;
            tx.exec(
                "UPDATE git_packs SET state = 'retiring', retiring_at = ? \
                 WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[
                    SqlParam::Int(swap_tx.retiring_at.get()),
                    SqlParam::Text(&retire_json),
                ],
            )?;
        }

        // 4. Invalidate `clean` if concurrent packs, non-public refs, or
        //    concurrent ref mutations since the compaction snapshot exist.
        let active_count: i64 =
            tx.fetch_one("SELECT COUNT(*) FROM git_packs WHERE state = 'active'", &[])?;
        let has_non_public_refs: i64 = tx.fetch_one(
            "SELECT EXISTS(SELECT 1 FROM git_refs WHERE name NOT LIKE 'refs/heads/%' AND name NOT LIKE 'refs/tags/%')",
            &[],
        )?;
        let refs_changed = if let Some(expected) = swap_tx.expected_refs_digest.as_deref() {
            let live_refs = tx.fetch_all::<GitRefRow>(
                "SELECT name, oid FROM git_refs ORDER BY name ASC",
                &[],
            )?;
            let live =
                refs_snapshot_digest(live_refs.iter().map(|row| (row.name.as_str(), &row.oid)));
            live != expected
        } else {
            false
        };
        if active_count != 1 || has_non_public_refs != 0 || refs_changed {
            tx.exec("UPDATE git_packs SET clean = 0 WHERE state = 'active'", &[])?;
        }

        // 5. Prune commit-graph rows for unreachable commits and clear
        //    schedule.
        tx.exec(
            "DELETE FROM git_commits \
             WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
            &[],
        )?;
        tx.exec("DELETE FROM compaction_schedule WHERE id = 1", &[])?;

        Ok(())
    })
}

pub fn schedule_compaction<S: SqlSession + ?Sized>(
    session: &S,
    now_secs: i64,
    delay_secs: u64,
) -> Result<(), PortError> {
    let at = now_secs
        .saturating_add(sat_i64(delay_secs))
        .clamp(MIN_PORTABLE_SQL_INT, MAX_PORTABLE_SQL_INT);
    session.exec(
        "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?)",
        &[SqlParam::Int(at)],
    )?;
    Ok(())
}
