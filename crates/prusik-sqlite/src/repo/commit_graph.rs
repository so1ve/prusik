//! Indexed Git commit-graph queries, batched BFS prefetching, cursor
//! pagination, and reachable commit counting.

use std::collections::{HashMap, HashSet, VecDeque};

use prusik_ports::{
    CommitGraphPage, CommitGraphQuery, CommitRow, PortError, walk_commit_graph_from_tip,
};
use prusik_types::Oid;

use super::git::decode_parents_blob;
use crate::session::{SqlExt, SqlParam, SqlSession, encode_json_array};

const COMMIT_GRAPH_BATCH_SIZE: usize = 256;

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

fn select_commits_by_oids<S: SqlSession + ?Sized>(
    session: &S,
    oids: &[Oid],
) -> Result<Vec<CommitRow>, PortError> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let hex_json = encode_json_array(oids, "commit oid batch")?;
    session.fetch_all(
        "SELECT oid, tree_oid, parents, author_time, committer_time, author_line, summary \
         FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
        &[SqlParam::Text(&hex_json)],
    )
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
        let rows = select_commits_by_oids(session, &batch)?;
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

fn query_commits_from_tip<S: SqlSession + ?Sized>(
    session: &S,
    tip: Oid,
    cursor: Option<Oid>,
    limit: u32,
) -> Result<CommitGraphPage, PortError> {
    let batch_limit = if cursor.is_none() {
        (limit.max(1) as usize + 1).min(COMMIT_GRAPH_BATCH_SIZE)
    } else {
        COMMIT_GRAPH_BATCH_SIZE
    };
    let mut cache: HashMap<Oid, Option<CommitRow>> = HashMap::new();

    walk_commit_graph_from_tip(tip, cursor, limit, |oid| {
        if let Some(row) = cache.remove(&oid) {
            return Ok(row);
        }
        let prefetched = prefetch_commit_graph(session, &[oid], &[], batch_limit)?;
        for row in prefetched {
            cache.entry(row.oid).or_insert(Some(row));
        }
        Ok(cache.remove(&oid).flatten())
    })
}

pub fn query_commits<S: SqlSession + ?Sized>(
    session: &S,
    query: &CommitGraphQuery,
) -> Result<CommitGraphPage, PortError> {
    if let Some(tip) = query.tip {
        return query_commits_from_tip(session, tip, query.cursor, query.limit);
    }

    let limit = query.limit.max(1) as usize;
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

    Ok(CommitGraphPage::from_overfetched(commits, limit))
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

        let hex_json = encode_json_array(&batch, "commit oid batch")?;
        let rows = session.fetch_all::<(Oid, Vec<u8>)>(
            "SELECT oid, parents FROM git_commits WHERE oid IN (SELECT unhex(value) FROM json_each(?))",
            &[SqlParam::Text(&hex_json)],
        )?;

        for (oid, parents_blob) in rows {
            count += 1;
            let parents = decode_parents_blob(oid.format().hash_len(), &parents_blob)?;
            for parent in parents {
                if seen.insert(parent) {
                    frontier.push_back(parent);
                }
            }
        }
    }

    Ok(count)
}
