use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{
    CommitGraphPage, CommitGraphQuery, CommitRow, CompactionIndex, CompactionSwapTx, PackIndex,
    PackLocation, PackMeta, PackState, PortError, PushCommitTx, PushPack, RefSnapshot, RefUpdate,
    paginate_commits, walk_commit_graph_from_tip,
};
use prusik_types::{BranchName, ObjectKind, Oid, RefName, RefTransition, RepoDid};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::{atproto, schema};
use crate::storage::sqlite_util::{FromRow, Row, SqliteExt, map_sql};

#[derive(FromRow)]
struct GitRefRow {
    #[row(from_str)]
    name: RefName,
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
}

fn load_ref_snapshot(
    conn: &Connection,
    default_branch: BranchName,
) -> Result<RefSnapshot, PortError> {
    let refs: BTreeMap<RefName, Oid> = conn
        .fetch_all::<GitRefRow>("SELECT name, oid FROM git_refs ORDER BY name ASC", [])?
        .into_iter()
        .map(|row| (row.name, row.oid))
        .collect();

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

#[derive(FromRow)]
struct PackMetaRow {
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
}

impl PackMetaRow {
    fn into_pack_meta(self) -> Result<PackMeta, PortError> {
        let state = parse_pack_state(&self.state, self.retiring_at)?;
        Ok(PackMeta {
            pack_id: self.pack_id,
            level: self.level,
            byte_size: self.byte_size,
            object_count: self.object_count,
            inline_bytes: self.inline_bytes,
            state,
            created_at_secs: self.created_at_secs,
        })
    }
}

#[derive(FromRow)]
struct PackHeaderRow {
    pack_id: String,
    #[row(try_from = "i64")]
    level: u8,
    #[row(try_from = "i64")]
    byte_size: u64,
    #[row(try_from = "i64")]
    object_count: u64,
    state: String,
    retiring_at: Option<i64>,
    created_at_secs: i64,
}

impl PackHeaderRow {
    fn into_pack_meta(self) -> Result<PackMeta, PortError> {
        let state = parse_pack_state(&self.state, self.retiring_at)?;
        Ok(PackMeta {
            pack_id: self.pack_id,
            level: self.level,
            byte_size: self.byte_size,
            object_count: self.object_count,
            inline_bytes: None,
            state,
            created_at_secs: self.created_at_secs,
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
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        PackLocationRow::from_row(row).map(Self::from)
    }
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
        let hash_len = self.oid.format().hash_len();
        if !self.parents_blob.len().is_multiple_of(hash_len) {
            return Err(PortError::Corrupt(
                "malformed parents blob in git_commits".into(),
            ));
        }
        let mut parents = Vec::with_capacity(self.parents_blob.len() / hash_len);
        for chunk in self.parents_blob.chunks_exact(hash_len) {
            parents.push(Oid::from_bytes(chunk).map_err(|e| PortError::Corrupt(e.to_string()))?);
        }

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
    fn from_row(row: &Row<'_>) -> Result<Self, PortError> {
        CommitDbRow::from_row(row)?.into_commit_row()
    }
}

const COMMIT_COUNT_BATCH_SIZE: usize = 256;

#[derive(FromRow)]
struct CommitParentsRow {
    #[row(parse(from = "&[u8]", with = "Oid::from_bytes"))]
    oid: Oid,
    parents_blob: Vec<u8>,
}

fn upsert_pack(tx: &Transaction<'_>, pack: &PackMeta) -> Result<(), PortError> {
    let (state_str, retiring_at) = match pack.state {
        PackState::Active => ("active", None),
        PackState::Retiring { retiring_at_secs } => ("retiring", Some(retiring_at_secs)),
    };
    tx.exec(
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
    )?;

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
        "INSERT INTO git_objects (oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(oid) DO UPDATE SET \
             pack_id = excluded.pack_id, \
             pack_offset = excluded.pack_offset, \
             compressed_len = excluded.compressed_len, \
             uncompressed_len = excluded.uncompressed_len, \
             kind = excluded.kind, \
             delta_base = NULL \
         WHERE git_objects.delta_base IS NOT NULL AND excluded.delta_base IS NULL"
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

fn query_objects_batch(conn: &Connection, oids: &[Oid]) -> Result<Vec<PackLocation>, PortError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let hex_json = serde_json::to_string(oids)
        .map_err(|e| PortError::Internal(format!("serialize oid batch: {e}")))?;
    conn.fetch_all(
        "SELECT oid, kind, pack_id, pack_offset, compressed_len, uncompressed_len, delta_base \
         FROM git_objects WHERE oid IN (SELECT unhex(value) FROM json_each(?1))",
        params![hex_json],
    )
}

pub(super) fn lookup_objects(
    conn: &Connection,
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
        let batch = query_objects_batch(conn, &frontier)?;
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

pub(super) fn list_packs(conn: &Connection) -> Result<Vec<PackMeta>, PortError> {
    conn.fetch_all::<PackMetaRow>(
        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at \
         FROM git_packs ORDER BY created_at ASC",
        [],
    )?
    .into_iter()
    .map(PackMetaRow::into_pack_meta)
    .collect()
}

pub(super) fn list_pack_headers(conn: &Connection) -> Result<Vec<PackMeta>, PortError> {
    conn.fetch_all::<PackHeaderRow>(
        "SELECT pack_id, level, byte_size, object_count, state, retiring_at, created_at \
         FROM git_packs ORDER BY created_at ASC",
        [],
    )?
    .into_iter()
    .map(PackHeaderRow::into_pack_meta)
    .collect()
}

pub(super) fn has_scheduled_compaction(conn: &Connection) -> Result<bool, PortError> {
    conn.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM compaction_schedule WHERE id = 1)",
        [],
    )
}

pub(super) fn has_retiring_packs(conn: &Connection) -> Result<bool, PortError> {
    conn.fetch_one(
        "SELECT EXISTS(SELECT 1 FROM git_packs WHERE state = 'retiring')",
        [],
    )
}

fn get_commit(conn: &Connection, oid: Oid) -> Result<Option<CommitRow>, PortError> {
    conn.fetch_opt(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits WHERE oid = ?1",
        params![oid.as_bytes()],
    )
}

pub(super) fn prefetch_commit_graph(
    conn: &Connection,
    starts: &[Oid],
    stop_at: &[Oid],
    limit: usize,
) -> Result<Vec<CommitRow>, PortError> {
    if starts.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }
    if starts.len() == 1 && limit == 1 {
        return Ok(get_commit(conn, starts[0])?.into_iter().collect());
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
    while let Some(oid) = queue.pop_front() {
        if out.len() >= limit {
            break;
        }
        let Some(row) = get_commit(conn, oid)? else {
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
        .prepare_cached(
            "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary FROM git_commits ORDER BY committer_time DESC, oid ASC",
        )
        .map_err(map_sql)?;
    let rows = stmt
        .query_map([], |row| Ok(CommitRow::from_row(row)))
        .map_err(map_sql)?;

    paginate_commits(
        query.cursor,
        query.limit,
        rows.map(|item| item.map_err(map_sql)?),
        |row| row.oid,
        |row| row,
    )
}

pub(super) fn count_reachable_commits(conn: &Connection, tip: Oid) -> Result<u64, PortError> {
    let mut seen: HashSet<Oid> = HashSet::new();
    let mut frontier: VecDeque<Oid> = VecDeque::new();
    seen.insert(tip);
    frontier.push_back(tip);

    let mut count: u64 = 0;
    let mut batch: Vec<Oid> = Vec::with_capacity(COMMIT_COUNT_BATCH_SIZE);

    while !frontier.is_empty() {
        batch.clear();
        while batch.len() < COMMIT_COUNT_BATCH_SIZE
            && let Some(oid) = frontier.pop_front()
        {
            batch.push(oid);
        }

        let hex_json = serde_json::to_string(&batch)
            .map_err(|e| PortError::Internal(format!("serialize commit oid batch: {e}")))?;
        let rows: Vec<CommitParentsRow> = conn.fetch_all(
            "SELECT oid, parents FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?1))",
            params![hex_json],
        )?;

        for row in rows {
            count += 1;
            let hash_len = row.oid.format().hash_len();
            if !row.parents_blob.len().is_multiple_of(hash_len) {
                return Err(PortError::Corrupt(
                    "malformed parents blob in git_commits".into(),
                ));
            }
            for chunk in row.parents_blob.chunks_exact(hash_len) {
                let parent =
                    Oid::from_bytes(chunk).map_err(|e| PortError::Corrupt(e.to_string()))?;
                if seen.insert(parent) {
                    frontier.push_back(parent);
                }
            }
        }
    }

    Ok(count)
}

fn insert_commits(tx: &Transaction<'_>, commits: &[CommitRow]) -> Result<(), PortError> {
    if commits.is_empty() {
        return Ok(());
    }
    let mut stmt = tx
        .prepare(
            "INSERT OR IGNORE INTO git_commits (oid, tree_oid, parents, author_time, committer_time, author_line, summary) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .map_err(map_sql)?;
    for c in commits {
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

    Ok(())
}

pub(super) fn commit_push(
    conn: &mut Connection,
    repo_did: &RepoDid,
    now_secs: i64,
    tx_req: PushCommitTx,
) -> Result<(), PortError> {
    let pack_parts = match &tx_req.pack {
        Some(PushPack {
            meta,
            index: PackIndex::Inline { objects, commits },
        }) => Some((meta, objects.as_slice(), commits.as_slice())),
        Some(PushPack {
            index: PackIndex::Staged { .. },
            ..
        }) => {
            return Err(PortError::Unsupported(
                "unresolved staged pack index_key is not supported by native SQLite store".into(),
            ));
        }
        None => None,
    };

    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;
    if schema::load_repo_meta(&tx)?.is_none() {
        return Err(PortError::NotFound(repo_did.as_str().to_owned()));
    }

    // 1. Atomic Ref CAS verification & mutation
    for RefUpdate { name, transition } in &tx_req.ref_updates {
        let current = tx.fetch_opt::<Vec<u8>>(
            "SELECT oid FROM git_refs WHERE name = ?1",
            params![name.as_str()],
        )?;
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
                tx.exec(
                    "INSERT INTO git_refs (name, oid, updated_at) VALUES (?1, ?2, ?3)",
                    params![name.as_str(), new.as_bytes(), now_secs],
                )?;
            }
            RefTransition::Advance { old, new } => {
                if current_oid != Some(old) {
                    return Err(PortError::CasConflict(format!(
                        "ref {name} expected {old}, found {current_oid:?}"
                    )));
                }
                tx.exec(
                    "UPDATE git_refs SET oid = ?1, updated_at = ?2 WHERE name = ?3",
                    params![new.as_bytes(), now_secs, name.as_str()],
                )?;
            }
            RefTransition::Delete { old } => {
                if current_oid != Some(old) {
                    return Err(PortError::CasConflict(format!(
                        "ref {name} delete expected {old}, found {current_oid:?}"
                    )));
                }
                tx.exec(
                    "DELETE FROM git_refs WHERE name = ?1",
                    params![name.as_str()],
                )?;
            }
        }
    }

    // 2. Optional default branch update
    if let Some(branch) = tx_req.new_default_branch {
        tx.exec(
            "UPDATE repo_meta SET default_branch = ?1 WHERE id = 1",
            params![branch.as_str()],
        )?;
    }

    // 3. Packfile metadata, object locations & commit-graph rows
    if let Some((pack, objects, commits)) = pack_parts {
        upsert_pack(&tx, pack)?;
        insert_objects(&tx, objects, false)?;
        insert_commits(&tx, commits)?;
    }

    // 4. ATProto records, commit, and transactional outbox
    atproto::apply_record_writes(&tx, repo_did, &tx_req.record_writes)?;
    if let Some(at_commit) = &tx_req.at_commit {
        atproto::upsert_at_commit(&tx, at_commit)?;
    }
    if let Some(outbox) = &tx_req.outbox {
        atproto::insert_outbox(&tx, outbox, now_secs)?;
    }

    tx.commit().map_err(map_sql)?;

    Ok(())
}

pub(super) fn apply_compaction(
    conn: &mut Connection,
    swap_tx: &CompactionSwapTx,
) -> Result<(), PortError> {
    let new_objects = match &swap_tx.objects {
        CompactionIndex::Inline { objects } => objects.as_slice(),
        CompactionIndex::Staged { .. } => {
            return Err(PortError::Unsupported(
                "unresolved staged pack index_key is not supported by native SQLite store".into(),
            ));
        }
    };
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql)?;

    // 1. Insert the new consolidated L1 pack metadata row.
    upsert_pack(&tx, &swap_tx.new_pack)?;

    // 2. Re-point every surviving reachable object to the new L1 pack.
    insert_objects(&tx, new_objects, true)?;

    // 3. Remove pruned/unreachable object rows that still point to retired
    //    packs, and mark those packs retiring with grace.
    let retire_at = swap_tx.retiring_at.get();
    for retire_id in &swap_tx.retire_pack_ids {
        if retire_id == &swap_tx.new_pack.pack_id {
            continue;
        }
        tx.exec(
            "DELETE FROM git_objects WHERE pack_id = ?1",
            params![retire_id],
        )?;
        tx.exec(
            "UPDATE git_packs SET state = 'retiring', retiring_at = ?1 WHERE pack_id = ?2",
            params![retire_at, retire_id],
        )?;
    }

    // 4. Prune commit-graph rows for unreachable commits no longer present in
    //    `git_objects`, and clear pending schedule.
    tx.exec(
        "DELETE FROM git_commits WHERE NOT EXISTS (SELECT 1 FROM git_objects WHERE git_objects.oid = git_commits.oid)",
        [],
    )?;
    tx.exec("DELETE FROM compaction_schedule WHERE id = 1", [])?;

    tx.commit().map_err(map_sql)?;

    Ok(())
}

pub(super) fn schedule_compaction(
    conn: &Connection,
    now_secs: i64,
    delay_secs: u64,
) -> Result<(), PortError> {
    let at = now_secs.saturating_add(delay_secs as i64);
    conn.exec(
        "INSERT OR REPLACE INTO compaction_schedule (id, scheduled_at) VALUES (1, ?1)",
        params![at],
    )?;

    Ok(())
}

pub(super) fn take_due_compaction(conn: &Connection, now_secs: i64) -> Result<bool, PortError> {
    let deleted = conn.exec(
        "DELETE FROM compaction_schedule WHERE id = 1 AND scheduled_at <= ?1",
        params![now_secs],
    )?;

    Ok(deleted > 0)
}

pub(super) fn expired_retiring_packs(
    conn: &Connection,
    now_secs: i64,
) -> Result<Vec<PackMeta>, PortError> {
    conn.fetch_all::<PackMetaRow>(
        "SELECT pack_id, level, byte_size, object_count, inline_bytes, state, retiring_at, created_at \
         FROM git_packs \
         WHERE state = 'retiring' AND retiring_at IS NOT NULL AND retiring_at <= ?1 \
         ORDER BY retiring_at ASC, pack_id ASC",
        params![now_secs],
    )?
    .into_iter()
    .map(PackMetaRow::into_pack_meta)
    .collect()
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
        deleted += tx.exec(
            "DELETE FROM git_packs WHERE pack_id = ?1 AND state = 'retiring'",
            params![pack_id],
        )?;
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
        updated += tx.exec(
            "UPDATE git_packs SET retiring_at = ?1 WHERE pack_id = ?2 AND state = 'retiring'",
            params![next_retiring_at_secs, pack_id],
        )?;
    }
    tx.commit().map_err(map_sql)?;

    Ok(updated)
}
