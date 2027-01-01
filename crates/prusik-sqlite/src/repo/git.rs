//! Git refs, packfiles, object index, staged pack index merging, atomic push
//! commits, and LSM compaction swaps.

use std::collections::{BTreeMap, HashMap, HashSet};

use prusik_ports::{
    CommitRow, CompactionIndex, CompactionSwapTx, LFS_GC_GRACE_SECS, ListReflogQuery, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PushCommitTx, RefSnapshot, RefUpdate,
    ReflogContext, ReflogEntry, StagedObjectRow, refs_snapshot_digest,
};
use prusik_types::{BranchName, Oid, RefName, RefTransition, UnixSeconds};

use super::{atproto, maintenance, schema};
use crate::session::{
    FromRow, RowCursor, SqlExt, SqlParam, SqlSession, add_secs_clamped, encode_json_array,
    impl_from_row, insert_batch, sat_i64,
};

const OBJECT_LOOKUP_BATCH_SIZE: usize = 512;
const MAX_REFLOG_ENTRIES: i64 = 1_000;
const DEFAULT_REFLOG_LIMIT: u32 = 50;
const MAX_REFLOG_LIMIT: u32 = 200;

const GIT_OBJECTS_UPGRADE_DELTA_CONFLICT_SQL: &str = " ON CONFLICT(oid) DO UPDATE SET \
     pack_id = excluded.pack_id, \
     pack_offset = excluded.pack_offset, \
     compressed_len = excluded.compressed_len, \
     uncompressed_len = excluded.uncompressed_len, \
     kind = excluded.kind, \
     delta_base = NULL \
 WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL";

fn decode_opt_hex_oid(raw: Option<&str>) -> Result<Option<Oid>, PortError> {
    raw.map(|h| Oid::from_hex(h).map_err(|e| PortError::Corrupt(e.to_string())))
        .transpose()
}

impl FromRow for ReflogEntry {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
        let id = cur.col()?;
        let ref_name = cur.col()?;
        let old_hex: Option<String> = cur.col()?;
        let new_hex: Option<String> = cur.col()?;

        Ok(Self {
            id,
            ref_name,
            old_oid: decode_opt_hex_oid(old_hex.as_deref())?,
            new_oid: decode_opt_hex_oid(new_hex.as_deref())?,
            actor: cur.col()?,
            source: cur.col()?,
            created_at_secs: cur.col()?,
        })
    }
}

impl FromRow for PackMeta {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
        let pack_id = cur.col()?;
        let level = cur.col()?;
        let byte_size = cur.col()?;
        let object_count = cur.col()?;
        let inline_bytes = cur.col()?;
        let state_str: String = cur.col()?;
        let retiring_at: Option<UnixSeconds> = cur.col()?;
        let created_at_secs = cur.col()?;
        let clean = cur.col()?;

        let state = match state_str.as_str() {
            "active" => PackState::Active,
            "retiring" => PackState::Retiring {
                retiring_at_secs: retiring_at.unwrap_or_default(),
            },
            other => return Err(PortError::Corrupt(format!("bad pack state {other}"))),
        };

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

    parents_blob
        .chunks_exact(hash_len)
        .map(|chunk| Oid::from_bytes(chunk).map_err(|e| PortError::Corrupt(e.to_string())))
        .collect()
}

fn encode_parents_blob(parents: &[Oid]) -> Vec<u8> {
    let mut blob = Vec::with_capacity(parents.iter().map(|p| p.as_bytes().len()).sum());
    for p in parents {
        blob.extend_from_slice(p.as_bytes());
    }

    blob
}

impl FromRow for CommitRow {
    fn from_cursor(cur: &mut RowCursor<'_>) -> Result<Self, PortError> {
        let oid: Oid = cur.col()?;
        let tree_oid = cur.col()?;
        let parents_blob: Vec<u8> = cur.col()?;
        let parents = decode_parents_blob(oid.format().hash_len(), &parents_blob)?;

        Ok(Self {
            oid,
            tree_oid,
            parents,
            author_time: cur.col()?,
            committer_time: cur.col()?,
            author_line: cur.col()?,
            summary: cur.col()?,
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

    let actor_param = SqlParam::from(ctx.actor.as_ref().map(|d| d.as_str()));
    let source_param = SqlParam::Text(ctx.source.as_str());

    for upd in updates {
        let old_hex = upd.transition.old_oid().map(Oid::to_hex);
        let new_hex = upd.transition.new_oid().map(Oid::to_hex);
        tx.exec(
            "INSERT INTO git_reflog (ref_name, old_oid, new_oid, actor, source, created_at) \
             VALUES (?, ?, ?, ?, ?, ?)",
            &[
                SqlParam::Text(upd.name.as_str()),
                SqlParam::from(old_hex.as_deref()),
                SqlParam::from(new_hex.as_deref()),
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
    )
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

    let ref_p = SqlParam::from(query.ref_name.as_ref().map(RefName::as_str));
    let before_p = SqlParam::from(query.before_id);

    session.fetch_all(
        "SELECT id, ref_name, old_oid, new_oid, actor, source, created_at \
         FROM git_reflog \
         WHERE (? IS NULL OR ref_name = ?) AND (? IS NULL OR id < ?) \
         ORDER BY id DESC LIMIT ?",
        &[
            ref_p,
            ref_p,
            before_p,
            before_p,
            SqlParam::Int(i64::from(limit)),
        ],
    )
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
        params.extend([
            SqlParam::Blob(loc.oid.as_bytes()),
            SqlParam::Int(i64::from(loc.kind.as_u8())),
            SqlParam::Text(&loc.pack_id),
            SqlParam::Int(sat_i64(loc.pack_offset)),
            SqlParam::Int(sat_i64(loc.compressed_len)),
            SqlParam::Int(sat_i64(loc.uncompressed_len)),
            SqlParam::from(loc.delta_base.as_ref().map(Oid::as_bytes)),
        ]);
    })
}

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
        params.extend([
            SqlParam::Text(stage_id),
            SqlParam::Blob(loc.oid.as_bytes()),
            SqlParam::Int(i64::from(loc.kind.as_u8())),
            SqlParam::Int(sat_i64(loc.pack_offset)),
            SqlParam::Int(sat_i64(loc.compressed_len)),
            SqlParam::Int(sat_i64(loc.uncompressed_len)),
            SqlParam::from(loc.delta_base.as_ref().map(Oid::as_bytes)),
        ]);
    })
}

fn insert_commits_into<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: Option<&str>,
    commits: &[CommitRow],
) -> Result<(), PortError> {
    if commits.is_empty() {
        return Ok(());
    }

    let encoded: Vec<(&CommitRow, Vec<u8>)> = commits
        .iter()
        .map(|c| (c, encode_parents_blob(&c.parents)))
        .collect();
    let (prefix, cols) = if stage_id.is_some() {
        (
            "INSERT OR IGNORE INTO _staged_git_commits (stage_id, oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ",
            8,
        )
    } else {
        (
            "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES ",
            7,
        )
    };

    insert_batch(
        session,
        prefix,
        "",
        cols,
        &encoded,
        |(c, parents_blob), params| {
            if let Some(sid) = stage_id {
                params.push(SqlParam::Text(sid));
            }
            params.extend([
                SqlParam::Blob(c.oid.as_bytes()),
                SqlParam::Blob(c.tree_oid.as_bytes()),
                SqlParam::Blob(parents_blob),
                SqlParam::Int(c.author_time),
                SqlParam::Int(c.committer_time),
                SqlParam::Text(&c.author_line),
                SqlParam::Text(&c.summary),
            ]);
        },
    )
}

pub(super) fn insert_staged_commits<S: SqlSession + ?Sized>(
    session: &S,
    stage_id: &str,
    commits: &[CommitRow],
) -> Result<(), PortError> {
    insert_commits_into(session, Some(stage_id), commits)
}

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
            &format!(
                "INSERT INTO git_objects \
                 (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) \
                 SELECT oid, kind, ?, pack_offset, compressed_len, uncompressed_len, delta_base \
                 FROM _staged_git_objects WHERE stage_id = ?{GIT_OBJECTS_UPGRADE_DELTA_CONFLICT_SQL}"
            ),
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
        RefTransition::Create { new } => match current_oid {
            Some(actual) => Err(PortError::CasConflict(format!(
                "ref {name} already exists at {actual}"
            ))),
            None => Ok(Some(new)),
        },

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

        match check_ref_transition(name, current_oid, *transition)? {
            Some(new) => session.exec(
                "INSERT OR REPLACE INTO git_refs (name, oid, updated_at) VALUES (?, ?, ?)",
                &[
                    SqlParam::Text(name.as_str()),
                    SqlParam::Blob(new.as_bytes()),
                    SqlParam::from(now),
                ],
            )?,
            None => session.exec(
                "DELETE FROM git_refs WHERE name = ?",
                &[SqlParam::Text(name.as_str())],
            )?,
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

pub fn lookup_objects<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Oid],
    max_delta_depth: usize,
) -> Result<Vec<PackLocation>, PortError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }

    let mut seen: HashSet<Oid> = HashSet::with_capacity(oids.len());
    let mut frontier: Vec<Oid> = oids.iter().copied().filter(|&o| seen.insert(o)).collect();
    let mut found: HashMap<Oid, PackLocation> = HashMap::with_capacity(frontier.len());

    for depth in 0..=max_delta_depth {
        if frontier.is_empty() {
            break;
        }

        let mut next = Vec::new();
        for chunk in frontier.chunks(OBJECT_LOOKUP_BATCH_SIZE) {
            let hex_json = encode_json_array(chunk, "oid batch")?;
            let rows: Vec<PackLocation> = session.fetch_all(
                "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
                 FROM git_objects WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
                &[SqlParam::Text(&hex_json)],
            )?;

            for loc in rows {
                if depth < max_delta_depth
                    && let Some(base_oid) = loc.delta_base
                    && seen.insert(base_oid)
                {
                    next.push(base_oid);
                }
                found.insert(loc.oid, loc);
            }
        }

        frontier = next;
    }

    Ok(found.into_values().collect())
}

pub fn list_packs_inner<S: SqlSession + ?Sized>(
    session: &S,
    include_inline: bool,
) -> Result<Vec<PackMeta>, PortError> {
    let inline_col = if include_inline {
        "inline_bytes"
    } else {
        "NULL AS inline_bytes"
    };

    session.fetch_all(
        &format!(
            "SELECT pack_id, level, byte_size, object_count, {inline_col}, state, retiring_at, created_at, clean \
             FROM git_packs ORDER BY created_at ASC"
        ),
        &[],
    )
}

pub fn list_packs<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    list_packs_inner(session, true)
}

pub fn list_pack_headers<S: SqlSession + ?Sized>(session: &S) -> Result<Vec<PackMeta>, PortError> {
    list_packs_inner(session, false)
}

pub fn commit_push<S: SqlSession + ?Sized>(
    session: &S,
    now: UnixSeconds,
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

        apply_ref_updates(tx, now, &tx_req.ref_updates)?;
        if let Some(reflog) = &tx_req.reflog {
            append_reflog_entries(tx, now, &tx_req.ref_updates, reflog)?;
        }
        if let Some(branch) = &tx_req.new_default_branch {
            tx.exec(
                "UPDATE repo_meta SET default_branch = ? WHERE id = 1",
                &[SqlParam::Text(branch.as_str())],
            )?;
        }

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
            let mut pack_meta = pack.meta.clone();
            pack_meta.clean = pack.meta.clean
                && pack.meta.inline_bytes.is_none()
                && existing_active_packs == 0
                && !has_dirty_ref_op
                && !has_non_public_refs(tx)?;
            upsert_pack(tx, &pack_meta)?;

            match &pack.index {
                PackIndex::Staged { .. } => {
                    merge_staged_index_into_repo(tx, stage_id.unwrap(), &pack.meta.pack_id, false)?;
                }
                PackIndex::Inline { objects, commits } => {
                    insert_objects(tx, objects, false)?;
                    insert_commits_into(tx, None, commits)?;
                }
            }
        }

        atproto::apply_record_writes(tx, &meta.did, &tx_req.record_writes)?;
        if let Some(at_commit) = &tx_req.at_commit {
            atproto::upsert_at_commit(tx, at_commit)?;
        }
        if let Some(outbox) = &tx_req.outbox {
            atproto::insert_outbox(tx, outbox, now)?;
        }

        let has_deleted_ref = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Delete { .. }));
        let has_advanced_ref = tx_req
            .ref_updates
            .iter()
            .any(|u| matches!(u.transition, RefTransition::Advance { .. }));
        if (has_deleted_ref || has_advanced_ref)
            && tx.fetch_one::<bool>("SELECT EXISTS(SELECT 1 FROM lfs_objects)", &[])?
        {
            let due_at = if has_deleted_ref {
                now
            } else {
                add_secs_clamped(now, LFS_GC_GRACE_SECS as u64)
            };
            maintenance::schedule_lfs_unreferenced_due(tx, due_at)?;
        }

        Ok(())
    })
}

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
        upsert_pack(tx, &swap_tx.new_pack)?;

        match &swap_tx.objects {
            CompactionIndex::Staged { .. } => {
                merge_staged_index_into_repo(
                    tx,
                    stage_id.unwrap(),
                    &swap_tx.new_pack.pack_id,
                    true,
                )?;
            }
            CompactionIndex::Inline { objects } => insert_objects(tx, objects, true)?,
        }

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

        let active_count: i64 =
            tx.fetch_one("SELECT COUNT(*) FROM git_packs WHERE state = 'active'", &[])?;
        let refs_changed = if let Some(expected) = swap_tx.expected_refs_digest.as_deref() {
            let live_refs = tx.fetch_all::<(RefName, Oid)>(
                "SELECT name, oid FROM git_refs ORDER BY name ASC",
                &[],
            )?;
            refs_snapshot_digest(live_refs.iter().map(|(n, o)| (n.as_str(), o))) != expected
        } else {
            false
        };

        if active_count != 1 || has_non_public_refs(tx)? || refs_changed {
            tx.exec("UPDATE git_packs SET clean = 0 WHERE state = 'active'", &[])?;
        }

        tx.exec(
            "DELETE FROM git_commits \
             WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
            &[],
        )?;

        tx.exec("DELETE FROM compaction_schedule WHERE id = 1", &[])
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
