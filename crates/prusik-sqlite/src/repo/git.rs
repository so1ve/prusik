//! Git refs, packfiles, object index, staged pack index merging, atomic push
//! commits, and LSM compaction swaps.

use std::collections::{BTreeMap, HashMap, HashSet};

use prusik_ports::{
    CommitRow, CompactionIndex, CompactionSwapTx, ListReflogQuery, PackIndex, PackLocation,
    PackMeta, PackState, PortError, PushCommitTx, RefSnapshot, RefUpdate, ReflogContext,
    ReflogEntry, ReflogSource, refs_snapshot_digest,
};
use prusik_types::{AccountDid, BranchName, ObjectKind, Oid, RefName, RefTransition, UnixSeconds};

pub use super::commit_graph::{count_reachable_commits, prefetch_commit_graph, query_commits};
use super::{atproto, lfs, maintenance, schema};
use crate::session::{
    FromRow, RowCursor, SqlExt, SqlParam, SqlRow, SqlSession, add_secs_clamped, encode_json_array,
    impl_from_row, insert_batch, sat_i64,
};

const OBJECT_LOOKUP_BATCH_SIZE: usize = 512;
const MAX_REFLOG_ENTRIES: i64 = 1_000;
const DEFAULT_REFLOG_LIMIT: u32 = 50;
const MAX_REFLOG_LIMIT: u32 = 200;

impl FromRow for ReflogEntry {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        let id: i64 = cur.next()?;
        let ref_name: RefName = cur.next()?;
        let old_hex: Option<String> = cur.next()?;
        let new_hex: Option<String> = cur.next()?;
        let actor_str: Option<String> = cur.next()?;
        let source_str: String = cur.next()?;
        let created_at_secs: UnixSeconds = cur.next()?;

        let old_oid = old_hex
            .as_deref()
            .map(|h| Oid::from_hex(h).map_err(|e| PortError::Corrupt(e.to_string())))
            .transpose()?;
        let new_oid = new_hex
            .as_deref()
            .map(|h| Oid::from_hex(h).map_err(|e| PortError::Corrupt(e.to_string())))
            .transpose()?;
        let actor = actor_str
            .as_deref()
            .map(|d| AccountDid::new(d).map_err(|e| PortError::Corrupt(e.to_string())))
            .transpose()?;
        let source = ReflogSource::parse(&source_str)
            .ok_or_else(|| PortError::Corrupt(format!("bad reflog source {source_str}")))?;

        Ok(Self {
            id,
            ref_name,
            old_oid,
            new_oid,
            actor,
            source,
            created_at_secs,
        })
    }
}

fn append_reflog_entries<S: SqlSession + ?Sized>(
    tx: &S,
    now: UnixSeconds,
    updates: &[RefUpdate],
    ctx: &ReflogContext,
) -> Result<(), PortError> {
    if updates.is_empty() {
        return Ok(());
    }
    let actor_param = match &ctx.actor {
        Some(did) => SqlParam::Text(did.as_str()),
        None => SqlParam::Null,
    };
    let source_param = SqlParam::Text(ctx.source.as_str());
    for upd in updates {
        let old_hex = upd.transition.old_oid().map(Oid::to_hex);
        let new_hex = upd.transition.new_oid().map(Oid::to_hex);
        tx.exec(
            "INSERT INTO git_reflog (ref_name, old_oid, new_oid, actor, source, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                SqlParam::Text(upd.name.as_str()),
                old_hex
                    .as_deref()
                    .map(SqlParam::Text)
                    .unwrap_or(SqlParam::Null),
                new_hex
                    .as_deref()
                    .map(SqlParam::Text)
                    .unwrap_or(SqlParam::Null),
                actor_param,
                source_param,
                SqlParam::from(now),
            ],
        )?;
    }
    tx.exec(
        "DELETE FROM git_reflog \
         WHERE id <= (SELECT id FROM git_reflog ORDER BY id DESC LIMIT 1 OFFSET ?)",
        &[SqlParam::Int(MAX_REFLOG_ENTRIES)],
    )?;
    Ok(())
}

/// Lists server-side Git reflog entries ordered newest-first (`id DESC`).
pub fn list_reflog<S: SqlSession + ?Sized>(
    session: &S,
    query: &ListReflogQuery,
) -> Result<Vec<ReflogEntry>, PortError> {
    let limit = if query.limit == 0 {
        DEFAULT_REFLOG_LIMIT
    } else {
        query.limit.clamp(1, MAX_REFLOG_LIMIT)
    };
    match (&query.ref_name, query.before_id) {
        (Some(ref_name), Some(before_id)) => session.fetch_all(
            "SELECT id, ref_name, old_oid, new_oid, actor, source, created_at \
             FROM git_reflog WHERE ref_name = ? AND id < ? \
             ORDER BY id DESC LIMIT ?",
            &[
                SqlParam::Text(ref_name.as_str()),
                SqlParam::Int(before_id),
                SqlParam::Int(i64::from(limit)),
            ],
        ),
        (Some(ref_name), None) => session.fetch_all(
            "SELECT id, ref_name, old_oid, new_oid, actor, source, created_at \
             FROM git_reflog WHERE ref_name = ? \
             ORDER BY id DESC LIMIT ?",
            &[
                SqlParam::Text(ref_name.as_str()),
                SqlParam::Int(i64::from(limit)),
            ],
        ),
        (None, Some(before_id)) => session.fetch_all(
            "SELECT id, ref_name, old_oid, new_oid, actor, source, created_at \
             FROM git_reflog WHERE id < ? \
             ORDER BY id DESC LIMIT ?",
            &[SqlParam::Int(before_id), SqlParam::Int(i64::from(limit))],
        ),
        (None, None) => session.fetch_all(
            "SELECT id, ref_name, old_oid, new_oid, actor, source, created_at \
             FROM git_reflog ORDER BY id DESC LIMIT ?",
            &[SqlParam::Int(i64::from(limit))],
        ),
    }
}

const GIT_OBJECTS_UPGRADE_DELTA_CONFLICT_SQL: &str = " ON CONFLICT(oid) DO UPDATE SET \
     pack_id = excluded.pack_id, \
     pack_offset = excluded.pack_offset, \
     compressed_len = excluded.compressed_len, \
     uncompressed_len = excluded.uncompressed_len, \
     kind = excluded.kind, \
     delta_base = NULL \
 WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL";

fn parse_pack_state(
    state_str: &str,
    retiring_at: Option<UnixSeconds>,
) -> Result<PackState, PortError> {
    match state_str {
        "active" => Ok(PackState::Active),
        "retiring" => Ok(PackState::Retiring {
            retiring_at_secs: retiring_at.unwrap_or_default(),
        }),
        other => Err(PortError::Corrupt(format!("bad pack state {other}"))),
    }
}

impl FromRow for PackMeta {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        let pack_id = cur.next()?;
        let level = cur.next()?;
        let byte_size = cur.next()?;
        let object_count = cur.next()?;
        let inline_bytes = cur.next()?;
        let state_str: String = cur.next()?;
        let retiring_at: Option<UnixSeconds> = cur.next()?;
        let created_at_secs = cur.next()?;
        let clean = cur.next()?;
        let state = parse_pack_state(&state_str, retiring_at)?;

        Ok(Self {
            pack_id,
            level,
            byte_size,
            object_count,
            inline_bytes,
            state,
            created_at_secs,
            clean,
        })
    }
}

impl_from_row!(PackLocation {
    oid,
    kind,
    pack_id,
    pack_offset,
    compressed_len,
    uncompressed_len,
    delta_base,
});

pub(super) fn decode_parents_blob(
    hash_len: usize,
    parents_blob: &[u8],
) -> Result<Vec<Oid>, PortError> {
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

pub(super) fn encode_parents_blob(parents: &[Oid]) -> Vec<u8> {
    let total_len: usize = parents.iter().map(|p| p.as_bytes().len()).sum();
    let mut blob = Vec::with_capacity(total_len);
    for p in parents {
        blob.extend_from_slice(p.as_bytes());
    }
    blob
}

impl FromRow for CommitRow {
    fn from_row(row: &SqlRow) -> Result<Self, PortError> {
        let mut cur = RowCursor::new(row);
        let oid: Oid = cur.next()?;
        let tree_oid = cur.next()?;
        let parents_blob: Vec<u8> = cur.next()?;
        let parents = decode_parents_blob(oid.format().hash_len(), &parents_blob)?;

        Ok(Self {
            oid,
            tree_oid,
            parents,
            author_time: cur.next()?,
            committer_time: cur.next()?,
            author_line: cur.next()?,
            summary: cur.next()?,
        })
    }
}

/// Pack-independent staged object index entry stored in `_staged_git_objects`.
pub(super) struct StagedObjectRow {
    pub(super) oid: Oid,
    pub(super) kind: ObjectKind,
    pub(super) pack_offset: u64,
    pub(super) compressed_len: u64,
    pub(super) uncompressed_len: u64,
    pub(super) delta_base: Option<Oid>,
}

enum ResolvedPushIndex<'a> {
    Inline {
        objects: &'a [PackLocation],
        commits: &'a [CommitRow],
    },
    Staged(&'a str),
}

enum ResolvedCompactionIndex<'a> {
    Inline(&'a [PackLocation]),
    Staged(&'a str),
}

pub fn load_ref_snapshot<S: SqlSession + ?Sized>(
    session: &S,
    default_branch: BranchName,
) -> Result<RefSnapshot, PortError> {
    let refs: BTreeMap<RefName, Oid> = session
        .fetch_all::<(RefName, Oid)>("SELECT name, oid FROM git_refs ORDER BY name ASC", &[])?
        .into_iter()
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
            SqlParam::from(pack.created_at_secs),
            SqlParam::from(effective_clean),
        ],
    )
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
            GIT_OBJECTS_UPGRADE_DELTA_CONFLICT_SQL,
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
pub(super) fn insert_staged_object_rows<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    objects: &[StagedObjectRow],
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

/// Test/staging convenience inserting [`PackLocation`] slices into
/// `_staged_git_objects`.
#[cfg(any(test, feature = "test-support"))]
pub fn insert_staged_objects<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    objects: &[PackLocation],
    replace: bool,
) -> Result<(), PortError> {
    let rows: Vec<StagedObjectRow> = objects
        .iter()
        .map(|loc| StagedObjectRow {
            oid: loc.oid,
            kind: loc.kind,
            pack_offset: loc.pack_offset,
            compressed_len: loc.compressed_len,
            uncompressed_len: loc.uncompressed_len,
            delta_base: loc.delta_base,
        })
        .collect();
    insert_staged_object_rows(session, stage_id, &rows, replace)
}

/// Inserts a batch of staged commit-graph rows into `_staged_git_commits`
/// respecting the 100 bound-parameter SQLite limit (12 rows x 8 columns = 96).
pub(super) fn insert_staged_commits<S: SqlSession + ?Sized>(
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
        let sql = format!(
            "INSERT INTO git_objects \
             (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) \
             SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base \
             FROM _staged_git_objects WHERE stage_id = ?{GIT_OBJECTS_UPGRADE_DELTA_CONFLICT_SQL}"
        );
        session.exec(&sql, &[SqlParam::Text(pack_id), SqlParam::Text(stage_id)])?;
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

fn apply_ref_updates<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
    ref_updates: &[RefUpdate],
) -> Result<(), PortError> {
    for RefUpdate { name, transition } in ref_updates {
        let current_oid = session.fetch_opt::<Oid>(
            "SELECT oid FROM git_refs WHERE name = ?",
            &[SqlParam::Text(name.as_str())],
        )?;
        let next_oid = check_ref_transition(name, current_oid, *transition)?;

        match (current_oid, next_oid) {
            (None, Some(new)) => {
                session.exec(
                    "INSERT INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                    &[
                        SqlParam::Text(name.as_str()),
                        SqlParam::Blob(new.as_bytes()),
                        SqlParam::from(now),
                    ],
                )?;
            }
            (Some(_), Some(new)) => {
                session.exec(
                    "UPDATE git_refs SET oid = ?, updated_at = ? WHERE name = ?",
                    &[
                        SqlParam::Blob(new.as_bytes()),
                        SqlParam::from(now),
                        SqlParam::Text(name.as_str()),
                    ],
                )?;
            }
            (_, None) => {
                session.exec(
                    "DELETE FROM git_refs WHERE name = ?",
                    &[SqlParam::Text(name.as_str())],
                )?;
            }
        }
    }
    Ok(())
}

fn has_non_public_refs<S: SqlSession + ?Sized>(session: &S) -> Result<bool, PortError> {
    session.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM git_refs WHERE name NOT LIKE 'refs/heads/%' AND name NOT LIKE 'refs/tags/%')",
        &[],
    )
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
            session.fetch_opt::<Oid>(
                "SELECT oid FROM git_refs WHERE name = ?",
                &[SqlParam::Text(update.name.as_str())],
            )?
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
        let hex_json = encode_json_array(chunk, "oid batch")?;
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

fn list_packs_inner<S: SqlSession + ?Sized>(
    session: &S,
    include_inline: bool,
) -> Result<Vec<PackMeta>, PortError> {
    let sql = if include_inline {
        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at, clean \
         FROM git_packs ORDER BY created_at ASC"
    } else {
        "SELECT pack_id, level, byte_size, object_count, NULL AS inline_bytes, state, retiring_at, created_at, clean \
         FROM git_packs ORDER BY created_at ASC"
    };
    session.fetch_all(sql, &[])
}

pub fn list_packs<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    list_packs_inner(session, true)
}

pub fn list_pack_headers<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    list_packs_inner(session, false)
}

/// Atomically applies a Git push transaction (ref CAS, optional default branch,
/// pack/object/commit-graph index — inline or merged from `stage_id` — plus
/// ATProto record writes, signed ATProto commit, outbox entry, and LFS GC
/// scheduling on ref deletion/updates).
pub fn commit_push<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
    tx_req: &PushCommitTx,
    stage_id: Option<&str>,
) -> Result<(), PortError> {
    let resolved_pack = match &tx_req.pack {
        Some(pack) => {
            let index = match &pack.index {
                PackIndex::Inline { objects, commits } => {
                    ResolvedPushIndex::Inline { objects, commits }
                }
                PackIndex::Staged { .. } => {
                    let Some(sid) = stage_id else {
                        return Err(PortError::Unsupported(
                            "unresolved staged pack index_key requires a stage_id".to_owned(),
                        ));
                    };
                    ResolvedPushIndex::Staged(sid)
                }
            };
            Some((&pack.meta, index))
        }
        None => None,
    };

    session.transaction(|tx| {
        let meta = schema::require_repo_meta(tx)?;

        // 1. Atomic Ref CAS verification & mutation (+ optional audit reflog)
        apply_ref_updates(tx, now, &tx_req.ref_updates)?;
        if let Some(reflog) = &tx_req.reflog {
            append_reflog_entries(tx, now, &tx_req.ref_updates, reflog)?;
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
        if has_dirty_ref_op || (resolved_pack.is_some() && existing_active_packs > 0) {
            tx.exec("UPDATE git_packs SET clean = 0 WHERE state = 'active'", &[])?;
        }

        if let Some((pack_meta_in, index)) = resolved_pack {
            let mut pack_meta = pack_meta_in.clone();
            pack_meta.clean = pack_meta_in.clean
                && pack_meta_in.inline_bytes.is_none()
                && existing_active_packs == 0
                && !has_dirty_ref_op
                && !has_non_public_refs(tx)?;
            upsert_pack(tx, &pack_meta)?;
            match index {
                ResolvedPushIndex::Staged(sid) => {
                    merge_staged_index_into_repo(tx, sid, &pack_meta_in.pack_id, false)?;
                }
                ResolvedPushIndex::Inline { objects, commits } => {
                    insert_objects(tx, objects, false)?;
                    insert_commits(tx, commits)?;
                }
            }
        }

        // 4. ATProto records, signed commit, and transactional outbox
        atproto::apply_record_writes(tx, &meta.did, &tx_req.record_writes)?;
        if let Some(at_commit) = &tx_req.at_commit {
            atproto::upsert_at_commit(tx, at_commit)?;
        }
        if let Some(outbox) = &tx_req.outbox {
            atproto::insert_outbox(tx, outbox, now)?;
        }

        // 5. Persisted unreferenced LFS GC scheduling when refs are deleted or
        //    updated on a repo that tracks LFS objects.
        let has_deleted_ref = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Delete { .. }));
        let has_advanced_ref = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Advance { .. }));
        if (has_deleted_ref || has_advanced_ref) && lfs::has_lfs_objects(tx)? {
            let due_at = if has_deleted_ref {
                now
            } else {
                add_secs_clamped(now, maintenance::UNREFERENCED_LFS_GRACE_SECS)
            };
            maintenance::schedule_lfs_unreferenced_due(tx, due_at)?;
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
    let resolved_objects = match &swap_tx.objects {
        CompactionIndex::Inline { objects } => ResolvedCompactionIndex::Inline(objects),
        CompactionIndex::Staged { .. } => {
            let Some(sid) = stage_id else {
                return Err(PortError::Unsupported(
                    "unresolved staged compaction index_key requires a stage_id".to_owned(),
                ));
            };
            ResolvedCompactionIndex::Staged(sid)
        }
    };

    session.transaction(|tx| {
        schema::require_repo_meta(tx)?;

        // 1. Insert the new consolidated L1 pack metadata row.
        upsert_pack(tx, &swap_tx.new_pack)?;

        // 2. Re-point surviving reachable objects to the new L1 pack.
        match resolved_objects {
            ResolvedCompactionIndex::Staged(sid) => {
                merge_staged_index_into_repo(tx, sid, &swap_tx.new_pack.pack_id, true)?;
            }
            ResolvedCompactionIndex::Inline(objects) => {
                insert_objects(tx, objects, true)?;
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
            let retire_json = encode_json_array(&retire_ids, "retire_pack_ids")?;
            tx.exec(
                "DELETE FROM git_objects WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[SqlParam::Text(&retire_json)],
            )?;
            tx.exec(
                "UPDATE git_packs SET state = 'retiring', retiring_at = ? \
                 WHERE pack_id IN (SELECT value FROM json_each(?))",
                &[
                    SqlParam::from(swap_tx.retiring_at),
                    SqlParam::Text(&retire_json),
                ],
            )?;
        }

        // 4. Invalidate `clean` if concurrent packs, non-public refs, or
        //    concurrent ref mutations since the compaction snapshot exist.
        let active_count: i64 =
            tx.fetch_one("SELECT COUNT(*) FROM git_packs WHERE state = 'active'", &[])?;
        let refs_changed = if let Some(expected) = swap_tx.expected_refs_digest.as_deref() {
            let live_refs = tx.fetch_all::<(RefName, Oid)>(
                "SELECT name, oid FROM git_refs ORDER BY name ASC",
                &[],
            )?;
            let live =
                refs_snapshot_digest(live_refs.iter().map(|(name, oid)| (name.as_str(), oid)));
            live != expected
        } else {
            false
        };
        if active_count != 1 || has_non_public_refs(tx)? || refs_changed {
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
    now: UnixSeconds,
    delay_secs: u64,
) -> Result<(), PortError> {
    let at = add_secs_clamped(now, delay_secs);
    session.exec(
        "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?)",
        &[SqlParam::from(at)],
    )
}
