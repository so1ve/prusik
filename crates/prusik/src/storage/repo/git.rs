use std::collections::BTreeMap;

use bytes::Bytes;
use prusik_core::compute::{paginate_commits, walk_commit_graph_from_tip};
use prusik_ports::{
    Clock, CommitGraphPage, CommitGraphQuery, CommitRow, CompactionSwapTx, PackLocation, PackMeta,
    PackState, PortError, PushCommitResult, PushCommitTx, RefSnapshot, RefUpdate, RepoGitSnapshot,
};
use prusik_types::{BranchName, ObjectKind, Oid, RefName, RefTransition, RepoDid};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use super::{atproto, schema};
use crate::SystemClock;
use crate::storage::sqlite_util::map_sql;

fn load_ref_snapshot(
    conn: &Connection,
    default_branch: BranchName,
) -> Result<RefSnapshot, PortError> {
    let mut stmt = conn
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

fn parse_pack_state(state_str: &str, retiring_at: Option<i64>) -> Result<PackState, PortError> {
    match state_str {
        "active" => Ok(PackState::Active),
        "retiring" => Ok(PackState::Retiring {
            retiring_at_secs: retiring_at.unwrap_or(0),
        }),
        other => Err(PortError::Corrupt(format!("bad pack state {other}"))),
    }
}

fn decode_pack_meta_row(row: &Row<'_>) -> Result<PackMeta, PortError> {
    let pack_id: String = row.get(0).map_err(map_sql)?;
    let level: i64 = row.get(1).map_err(map_sql)?;
    let byte_size: i64 = row.get(2).map_err(map_sql)?;
    let object_count: i64 = row.get(3).map_err(map_sql)?;
    let inline_bytes: Option<Vec<u8>> = row.get(4).map_err(map_sql)?;
    let state_str: String = row.get(5).map_err(map_sql)?;
    let retiring_at: Option<i64> = row.get(6).map_err(map_sql)?;
    let created_at_secs: i64 = row.get(7).map_err(map_sql)?;

    let state = parse_pack_state(&state_str, retiring_at)?;

    Ok(PackMeta {
        pack_id,
        level: level as u8,
        byte_size: byte_size as u64,
        object_count: object_count as u64,
        inline_bytes: inline_bytes.map(Bytes::from),
        state,
        created_at_secs,
    })
}

fn decode_pack_header_row(row: &Row<'_>) -> Result<PackMeta, PortError> {
    let pack_id: String = row.get(0).map_err(map_sql)?;
    let level: i64 = row.get(1).map_err(map_sql)?;
    let byte_size: i64 = row.get(2).map_err(map_sql)?;
    let object_count: i64 = row.get(3).map_err(map_sql)?;
    let state_str: String = row.get(4).map_err(map_sql)?;
    let retiring_at: Option<i64> = row.get(5).map_err(map_sql)?;
    let created_at_secs: i64 = row.get(6).map_err(map_sql)?;

    let state = parse_pack_state(&state_str, retiring_at)?;

    Ok(PackMeta {
        pack_id,
        level: level as u8,
        byte_size: byte_size as u64,
        object_count: object_count as u64,
        inline_bytes: None,
        state,
        created_at_secs,
    })
}

fn decode_pack_location_row(row: &Row<'_>) -> Result<PackLocation, PortError> {
    let oid_bytes: Vec<u8> = row.get(0).map_err(map_sql)?;
    let kind_num: i64 = row.get(1).map_err(map_sql)?;
    let pack_id: String = row.get(2).map_err(map_sql)?;
    let offset: i64 = row.get(3).map_err(map_sql)?;
    let clen: i64 = row.get(4).map_err(map_sql)?;
    let ulen: i64 = row.get(5).map_err(map_sql)?;
    let base_bytes: Option<Vec<u8>> = row.get(6).map_err(map_sql)?;

    let oid = Oid::from_bytes(&oid_bytes).map_err(|e| PortError::Corrupt(e.to_string()))?;
    let kind = ObjectKind::from_u8(kind_num as u8)
        .ok_or_else(|| PortError::Corrupt(format!("bad object kind {kind_num}")))?;
    let delta_base = base_bytes
        .as_deref()
        .map(Oid::from_bytes)
        .transpose()
        .map_err(|e| PortError::Corrupt(e.to_string()))?;

    Ok(PackLocation {
        oid,
        kind,
        pack_id,
        pack_offset: offset as u64,
        compressed_len: clen as u64,
        uncompressed_len: ulen as u64,
        delta_base,
    })
}

fn decode_commit_row(row: &Row<'_>) -> Result<CommitRow, PortError> {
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

fn upsert_pack(tx: &Transaction<'_>, pack: &PackMeta) -> Result<(), PortError> {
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

    Ok(())
}

fn insert_objects(
    tx: &Transaction<'_>,
    objects: &[PackLocation],
    replace: bool,
) -> Result<(), PortError> {
    let sql = if replace {
        "INSERT OR REPLACE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
    } else {
        "INSERT OR IGNORE INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
    };
    let mut stmt = tx.prepare(sql).map_err(map_sql)?;
    for loc in objects {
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

    Ok(())
}

pub(super) fn list_refs(
    conn: &mut Connection,
    repo_did: &RepoDid,
) -> Result<RefSnapshot, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(map_sql)?;
    let meta = schema::load_repo_meta(&tx)?
        .ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;

    load_ref_snapshot(&tx, meta.default_branch)
}

pub(super) fn lookup_objects(
    conn: &Connection,
    oids: &[Oid],
) -> Result<Vec<Option<PackLocation>>, PortError> {
    let mut stmt = conn
        .prepare_cached(
            "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE oid = ?1",
        )
        .map_err(map_sql)?;
    let mut results = Vec::with_capacity(oids.len());
    for oid in oids {
        let loc = stmt
            .query_row(params![oid.as_bytes()], |row| {
                Ok(decode_pack_location_row(row))
            })
            .optional()
            .map_err(map_sql)?
            .transpose()?;
        results.push(loc);
    }

    Ok(results)
}

pub(super) fn lookup_objects_with_bases(
    conn: &Connection,
    oids: &[Oid],
    max_depth: usize,
) -> Result<Vec<PackLocation>, PortError> {
    use std::collections::{HashMap, HashSet};

    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn
        .prepare_cached(
            "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base FROM git_objects WHERE oid = ?1",
        )
        .map_err(map_sql)?;
    let mut found: HashMap<Oid, PackLocation> = HashMap::new();
    let mut seen: HashSet<Oid> = HashSet::new();
    let mut frontier: Vec<Oid> = Vec::new();
    for &oid in oids {
        if seen.insert(oid) {
            frontier.push(oid);
        }
    }

    for depth in 0..=max_depth {
        if frontier.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for oid in frontier {
            let Some(loc) = stmt
                .query_row(params![oid.as_bytes()], |row| {
                    Ok(decode_pack_location_row(row))
                })
                .optional()
                .map_err(map_sql)?
                .transpose()?
            else {
                continue;
            };
            if depth < max_depth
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

pub(super) fn list_packs(conn: &Connection) -> Result<Vec<PackMeta>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at \
             FROM git_packs ORDER BY created_at ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| Ok(decode_pack_meta_row(row)))
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sql)??);
    }

    Ok(out)
}

pub(super) fn list_pack_headers(conn: &Connection) -> Result<Vec<PackMeta>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT pack_id, level, byte_size, object_count, state, retiring_at, created_at \
             FROM git_packs ORDER BY created_at ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| Ok(decode_pack_header_row(row)))
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sql)??);
    }

    Ok(out)
}

pub(super) fn has_scheduled_compaction(conn: &Connection) -> Result<bool, PortError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM compaction_schedule WHERE id = 1)",
        [],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

pub(super) fn has_retiring_packs(conn: &Connection) -> Result<bool, PortError> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM git_packs WHERE state = 'retiring')",
        [],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

pub(super) fn get_commit(conn: &Connection, oid: Oid) -> Result<Option<CommitRow>, PortError> {
    conn.query_row(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?1",
        params![oid.as_bytes()],
        |row| Ok(decode_commit_row(row)),
    )
    .optional()
    .map_err(map_sql)?
    .transpose()
}

pub(super) fn prefetch_commit_graph(
    conn: &Connection,
    starts: &[Oid],
    stop_at: &[Oid],
    limit: usize,
) -> Result<Vec<CommitRow>, PortError> {
    use std::collections::{HashSet, VecDeque};

    if starts.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    let stop_set: HashSet<Oid> = stop_at.iter().copied().collect();
    let mut seen: HashSet<Oid> = HashSet::new();
    let mut queue: VecDeque<Oid> = VecDeque::new();
    for &oid in starts {
        if seen.insert(oid) {
            queue.push_back(oid);
        }
    }

    let mut stmt = conn
        .prepare_cached(
            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?1",
        )
        .map_err(map_sql)?;
    let mut out = Vec::new();
    while let Some(oid) = queue.pop_front() {
        if out.len() >= limit {
            break;
        }
        let Some(row) = stmt
            .query_row(params![oid.as_bytes()], |row| Ok(decode_commit_row(row)))
            .optional()
            .map_err(map_sql)?
            .transpose()?
        else {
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
    Ok(out)
}

pub(super) fn query_commits(
    conn: &Connection,
    query: &CommitGraphQuery,
) -> Result<CommitGraphPage, PortError> {
    if let Some(tip) = query.tip {
        return walk_commit_graph_from_tip(tip, query.cursor, query.limit, |oid| {
            get_commit(conn, oid)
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

    paginate_commits(
        query.cursor,
        query.limit,
        rows.map(|item| item.map_err(map_sql)?),
        |row| row.oid,
        |row| row,
    )
}

pub(super) fn commit_push(
    conn: &mut Connection,
    repo_did: &RepoDid,
    tx_req: PushCommitTx,
) -> Result<PushCommitResult, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut meta = schema::load_repo_meta(&tx)?
        .ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;
    let now = SystemClock.now_unix_seconds();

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
                tx.execute(
                    "DELETE FROM git_refs WHERE name = ?1",
                    params![name.as_str()],
                )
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

    // 3. Packfile metadata & pack object locations
    if let Some(pack) = &tx_req.pack {
        upsert_pack(&tx, pack)?;
    }
    insert_objects(&tx, &tx_req.objects, false)?;

    // 4. Commit-graph rows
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

    // 5. ATProto records, commit, and transactional outbox
    atproto::apply_record_writes(&tx, repo_did, &tx_req.record_writes)?;
    let commit_head = if let Some(at_commit) = &tx_req.at_commit {
        atproto::upsert_at_commit(&tx, at_commit)?;
        Some(at_commit.head.clone())
    } else {
        None
    };
    if let Some(outbox) = &tx_req.outbox {
        atproto::insert_outbox(&tx, outbox)?;
    }

    let refs = load_ref_snapshot(&tx, meta.default_branch)?;
    tx.commit().map_err(map_sql)?;

    Ok(PushCommitResult { refs, commit_head })
}

pub(super) fn apply_compaction(
    conn: &mut Connection,
    swap_tx: &CompactionSwapTx,
) -> Result<(), PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;

    // 1. Insert the new consolidated L1 pack metadata row.
    upsert_pack(&tx, &swap_tx.new_pack)?;

    // 2. Re-point every surviving reachable object to the new L1 pack.
    insert_objects(&tx, &swap_tx.new_objects, true)?;

    // 3. Remove pruned/unreachable object rows that still point to retired
    //    packs, and mark those packs retiring with grace.
    let retire_at = swap_tx.retiring_at.get();
    for retire_id in &swap_tx.retire_pack_ids {
        if retire_id == &swap_tx.new_pack.pack_id {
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

    // 4. Prune commit-graph rows for unreachable commits no longer present in
    //    `git_objects`, and clear pending schedule.
    tx.execute(
        "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
        [],
    )
    .map_err(map_sql)?;
    tx.execute("DELETE FROM compaction_schedule WHERE id = 1", [])
        .map_err(map_sql)?;

    tx.commit().map_err(map_sql)?;

    Ok(())
}

pub(super) fn schedule_compaction(conn: &Connection, delay_secs: u64) -> Result<(), PortError> {
    let at = SystemClock
        .now_unix_seconds()
        .saturating_add(delay_secs as i64);
    conn.execute(
        "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?1)",
        params![at],
    )
    .map_err(map_sql)?;

    Ok(())
}

pub(super) fn retire_packs(
    conn: &mut Connection,
    pack_ids: &[String],
    retiring_at_secs: i64,
) -> Result<usize, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut updated = 0usize;
    for pack_id in pack_ids {
        updated += tx
            .execute(
                "UPDATE git_packs SET state = 'retiring', retiring_at = ?1 WHERE pack_id = ?2",
                params![retiring_at_secs, pack_id],
            )
            .map_err(map_sql)?;
    }
    tx.commit().map_err(map_sql)?;

    Ok(updated)
}

pub(super) fn take_due_compaction(conn: &Connection, now_secs: i64) -> Result<bool, PortError> {
    let deleted = conn
        .execute(
            "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ?1",
            params![now_secs],
        )
        .map_err(map_sql)?;

    Ok(deleted > 0)
}

pub(super) fn expired_retiring_packs(
    conn: &Connection,
    now_secs: i64,
) -> Result<Vec<PackMeta>, PortError> {
    let mut stmt = conn
        .prepare(
            "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at \
             FROM git_packs \
             WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ?1 \
             ORDER BY retiring_at ASC, pack_id ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map(params![now_secs], |row| Ok(decode_pack_meta_row(row)))
        .map_err(map_sql)?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(map_sql)??);
    }

    Ok(out)
}

pub(super) fn delete_retired_packs(
    conn: &mut Connection,
    pack_ids: &[String],
) -> Result<usize, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut deleted = 0usize;
    for pack_id in pack_ids {
        deleted += tx
            .execute(
                "DELETE FROM git_packs WHERE pack_id = ?1 AND state = 'retiring'",
                params![pack_id],
            )
            .map_err(map_sql)?;
    }
    tx.commit().map_err(map_sql)?;

    Ok(deleted)
}

pub(super) fn defer_retiring_packs(
    conn: &mut Connection,
    pack_ids: &[String],
    next_retiring_at_secs: i64,
) -> Result<usize, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    let mut updated = 0usize;
    for pack_id in pack_ids {
        updated += tx
            .execute(
                "UPDATE git_packs SET retiring_at = ?1 WHERE pack_id = ?2 AND state = 'retiring'",
                params![next_retiring_at_secs, pack_id],
            )
            .map_err(map_sql)?;
    }
    tx.commit().map_err(map_sql)?;

    Ok(updated)
}

pub(super) fn export_git_snapshot(
    conn: &mut Connection,
    repo_did: &RepoDid,
) -> Result<RepoGitSnapshot, PortError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(map_sql)?;
    let meta = schema::load_repo_meta(&tx)?
        .ok_or_else(|| PortError::NotFound(repo_did.as_str().to_owned()))?;
    let ref_snapshot = load_ref_snapshot(&tx, meta.default_branch.clone())?;
    let packs = list_packs(&tx)?;

    let objects = {
        let mut stmt = tx
            .prepare(
                "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
                 FROM git_objects ORDER BY pack_id ASC, pack_offset ASC",
            )
            .map_err(map_sql)?;
        let rows = stmt
            .query_map([], |row| Ok(decode_pack_location_row(row)))
            .map_err(map_sql)?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(map_sql)??);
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
}
