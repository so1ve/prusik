use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use prusik_ports::{CommitGraphPage, CommitRow, HostedRepo, PortError};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RepoDid, RepoName, RepoRkey,
    Visibility,
};
use rusqlite::{Connection, Row};

pub fn map_sql(err: rusqlite::Error) -> PortError {
    match err {
        rusqlite::Error::SqliteFailure(e, msg)
            if e.code == rusqlite::ErrorCode::ConstraintViolation =>
        {
            PortError::AlreadyExists(msg.unwrap_or_else(|| e.to_string()))
        }
        other => PortError::Internal(format!("sqlite error: {other}")),
    }
}

pub fn open_sqlite(
    path: Option<&Path>,
    schema: &str,
    foreign_keys: bool,
) -> Result<Connection, PortError> {
    let conn = match path {
        Some(p) => Connection::open(p).map_err(map_sql)?,
        None => Connection::open_in_memory().map_err(map_sql)?,
    };
    if path.is_some() {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(map_sql)?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(map_sql)?;
    }
    if foreign_keys {
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(map_sql)?;
    }
    conn.pragma_update(None, "busy_timeout", 5000i64)
        .map_err(map_sql)?;
    conn.execute_batch(schema).map_err(map_sql)?;

    Ok(conn)
}

pub async fn spawn_db<T, F>(conn: Arc<Mutex<Connection>>, f: F) -> Result<T, PortError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = conn.lock().unwrap();
        f(&mut guard)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking db task panicked: {e}")))?
}

pub fn parse_hosted_repo_row(row: &Row<'_>) -> Result<HostedRepo, PortError> {
    let did: String = row.get(0).map_err(map_sql)?;
    let owner: String = row.get(1).map_err(map_sql)?;
    let rkey: String = row.get(2).map_err(map_sql)?;
    let name: String = row.get(3).map_err(map_sql)?;
    let fmt: String = row.get(4).map_err(map_sql)?;
    let vis: String = row.get(5).map_err(map_sql)?;
    let policy: String = row.get(6).map_err(map_sql)?;
    let branch: String = row.get(7).map_err(map_sql)?;
    let description: Option<String> = row.get(8).map_err(map_sql)?;
    let created_at_secs: i64 = row.get(9).map_err(map_sql)?;

    Ok(HostedRepo {
        did: RepoDid::new(did).map_err(|e| PortError::Corrupt(e.to_string()))?,
        owner: AccountDid::new(owner).map_err(|e| PortError::Corrupt(e.to_string()))?,
        rkey: RepoRkey::new(rkey).map_err(|e| PortError::Corrupt(e.to_string()))?,
        name: RepoName::new(name).map_err(|e| PortError::Corrupt(e.to_string()))?,
        object_format: fmt
            .parse::<ObjectFormat>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        visibility: vis
            .parse::<Visibility>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        contribution_policy: policy
            .parse::<ContributionPolicy>()
            .map_err(|e| PortError::Corrupt(e.to_string()))?,
        default_branch: BranchName::new(branch).map_err(|e| PortError::Corrupt(e.to_string()))?,
        description,
        created_at_secs,
    })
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

pub fn walk_commit_graph_from_tip(
    tip: Oid,
    cursor: Option<Oid>,
    limit: u32,
    mut load: impl FnMut(Oid) -> Result<Option<CommitRow>, PortError>,
) -> Result<CommitGraphPage, PortError> {
    let limit = limit.max(1) as usize;
    let mut heap = BinaryHeap::new();
    let mut visited = HashSet::new();
    let mut arrival = 0u64;

    if let Some(first) = load(tip)? {
        visited.insert(first.oid);
        arrival += 1;
        heap.push(HeapCommit {
            committer_time: first.committer_time,
            arrival,
            row: first,
        });
    }

    let mut past_cursor = cursor.is_none();
    let mut collected = Vec::new();
    while let Some(HeapCommit { row, .. }) = heap.pop() {
        for &parent in &row.parents {
            if visited.insert(parent)
                && let Some(p_row) = load(parent)?
            {
                arrival += 1;
                heap.push(HeapCommit {
                    committer_time: p_row.committer_time,
                    arrival,
                    row: p_row,
                });
            }
        }
        if !past_cursor {
            if cursor == Some(row.oid) {
                past_cursor = true;
            }
            continue;
        }
        collected.push(row);
        if collected.len() > limit {
            break;
        }
    }

    Ok(finish_commit_page(collected, limit))
}

pub fn paginate_commits<T>(
    cursor: Option<Oid>,
    limit: u32,
    rows: impl IntoIterator<Item = Result<T, PortError>>,
    oid_of: impl Fn(&T) -> Oid,
    into_row: impl Fn(T) -> CommitRow,
) -> Result<CommitGraphPage, PortError> {
    let limit = limit.max(1) as usize;
    let mut past_cursor = cursor.is_none();
    let mut collected = Vec::new();
    for item in rows {
        let item = item?;
        if !past_cursor {
            if cursor == Some(oid_of(&item)) {
                past_cursor = true;
            }
            continue;
        }
        collected.push(into_row(item));
        if collected.len() > limit {
            break;
        }
    }

    Ok(finish_commit_page(collected, limit))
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
