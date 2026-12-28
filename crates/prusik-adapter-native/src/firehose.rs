use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use prusik_ports::{BoxFuture, FirehoseFrame, FirehoseHub, PortError};
use prusik_types::{RepoDid, Tid};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tokio::sync::broadcast;

const DEFAULT_RETENTION_SECS: i64 = 72 * 60 * 60;
const BROADCAST_CAPACITY: usize = 1024;

const FIREHOSE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS firehose_frames (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_did TEXT NOT NULL,
    rev TEXT NOT NULL,
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(repo_did, rev)
);
CREATE INDEX IF NOT EXISTS firehose_created_at ON firehose_frames (created_at);

CREATE TABLE IF NOT EXISTS firehose_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    latest_seq INTEGER NOT NULL
);
"#;

/// Durable SQLite + `tokio::sync::broadcast` implementation of [`FirehoseHub`].
///
/// Guarantees idempotent delivery by `(repo_did, rev)`, globally monotonic
/// sequence numbers, configurable retention pruning (default 72h), cursor
/// replay, and live WebSocket fan-out.
#[derive(Clone)]
pub struct SqliteFirehoseHub {
    conn: Arc<Mutex<Connection>>,
    tx: broadcast::Sender<FirehoseFrame>,
    retention_secs: i64,
}

impl SqliteFirehoseHub {
    /// Opens `<data_dir>/registry.sqlite` (storing the `firehose_frames` table
    /// alongside the registry database) with 72h frame retention.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| PortError::Internal(format!("create data dir {}: {e}", dir.display())))?;
        let path = dir.join("registry.sqlite");
        let conn = Connection::open(&path).map_err(|e| map_sql(&e))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| map_sql(&e))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| map_sql(&e))?;
        conn.pragma_update(None, "busy_timeout", 5000i64)
            .map_err(|e| map_sql(&e))?;
        conn.execute_batch(FIREHOSE_SCHEMA)
            .map_err(|e| map_sql(&e))?;
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            tx,
            retention_secs: DEFAULT_RETENTION_SECS,
        })
    }

    /// Creates an in-memory Firehose hub for tests.
    pub fn in_memory() -> Result<Self, PortError> {
        let conn = Connection::open_in_memory().map_err(|e| map_sql(&e))?;
        conn.execute_batch(FIREHOSE_SCHEMA)
            .map_err(|e| map_sql(&e))?;
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            tx,
            retention_secs: DEFAULT_RETENTION_SECS,
        })
    }

    pub fn with_retention_secs(mut self, secs: i64) -> Self {
        self.retention_secs = secs;
        self
    }

    /// Subscribes to live public Firehose frames for streaming over
    /// `subscribeRepos` WebSockets.
    pub fn subscribe(&self) -> broadcast::Receiver<FirehoseFrame> {
        self.tx.subscribe()
    }
}

fn map_sql(err: &rusqlite::Error) -> PortError {
    PortError::Internal(format!("sqlite firehose error: {err}"))
}

async fn spawn_db<T, F>(conn: Arc<Mutex<Connection>>, f: F) -> Result<T, PortError>
where
    T: Send + 'static,
    F: FnOnce(&mut Connection) -> Result<T, PortError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut guard = conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    })
    .await
    .map_err(|e| PortError::Internal(format!("blocking firehose task panicked: {e}")))?
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl FirehoseHub for SqliteFirehoseHub {
    fn deliver_public_frame<'a>(
        &'a self,
        repo: &'a RepoDid,
        rev: &'a Tid,
        frame: Bytes,
    ) -> BoxFuture<'a, Result<i64, PortError>> {
        let conn = Arc::clone(&self.conn);
        let tx_chan = self.tx.clone();
        let retention = self.retention_secs;
        let repo = repo.clone();
        let rev = *rev;
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let tx = conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(|e| map_sql(&e))?;
                if let Some(existing) = tx
                    .query_row(
                        "SELECT seq FROM firehose_frames WHERE repo_did = ?1 AND rev = ?2",
                        params![repo.as_str(), rev.as_str()],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(|e| map_sql(&e))?
                {
                    return Ok(existing);
                }

                let now = now_unix_secs();
                tx.execute(
                    "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
                    params![repo.as_str(), rev.as_str(), frame.as_ref(), now],
                )
                .map_err(|e| map_sql(&e))?;
                let seq = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO firehose_meta (id, latest_seq) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET latest_seq = MAX(latest_seq, excluded.latest_seq)",
                    params![seq],
                )
                .map_err(|e| map_sql(&e))?;

                let cutoff = now.saturating_sub(retention);
                tx.execute(
                    "DELETE FROM firehose_frames WHERE created_at < ?1",
                    params![cutoff],
                )
                .map_err(|e| map_sql(&e))?;
                tx.commit().map_err(|e| map_sql(&e))?;

                // Broadcast while still holding the serialized SQLite mutex so live
                // subscribers always observe strictly monotonic `seq` ordering.
                let _ = tx_chan.send(FirehoseFrame {
                    seq,
                    repo_did: repo,
                    rev,
                    bytes: frame,
                });
                Ok(seq)
            })
            .await
        })
    }

    fn latest_seq<'a>(&'a self) -> BoxFuture<'a, Result<i64, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, |conn| {
                let from_meta: i64 = conn
                    .query_row(
                        "SELECT latest_seq FROM firehose_meta WHERE id = 1",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .optional()
                    .map_err(|e| map_sql(&e))?
                    .unwrap_or(0);
                let from_frames: i64 = conn
                    .query_row(
                        "SELECT COALESCE(MAX(seq), 0) FROM firehose_frames",
                        [],
                        |row| row.get::<_, i64>(0),
                    )
                    .map_err(|e| map_sql(&e))?;
                Ok(from_meta.max(from_frames))
            })
            .await
        })
    }

    fn oldest_seq<'a>(&'a self) -> BoxFuture<'a, Result<Option<i64>, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, |conn| {
                conn.query_row("SELECT MIN(seq) FROM firehose_frames", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })
                .map_err(|e| map_sql(&e))
            })
            .await
        })
    }

    fn replay_frames<'a>(
        &'a self,
        after_seq: i64,
        limit: u32,
    ) -> BoxFuture<'a, Result<Vec<FirehoseFrame>, PortError>> {
        let conn = Arc::clone(&self.conn);
        Box::pin(async move {
            spawn_db(conn, move |conn| {
                let mut stmt = conn
                    .prepare(
                        "SELECT seq, repo_did, rev, bytes FROM firehose_frames WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
                    )
                    .map_err(|e| map_sql(&e))?;
                let rows = stmt
                    .query_map(params![after_seq, i64::from(limit)], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                        ))
                    })
                    .map_err(|e| map_sql(&e))?;
                let mut out = Vec::new();
                for item in rows {
                    let (seq, repo_str, rev_str, bytes) = item.map_err(|e| map_sql(&e))?;
                    out.push(FirehoseFrame {
                        seq,
                        repo_did: RepoDid::new(repo_str)
                            .map_err(|e| PortError::Corrupt(e.to_string()))?,
                        rev: Tid::new(rev_str).map_err(|e| PortError::Corrupt(e.to_string()))?,
                        bytes: Bytes::from(bytes),
                    });
                }
                Ok(out)
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn firehose_is_idempotent_replays_by_cursor_and_broadcasts_live() {
        let hub = SqliteFirehoseHub::in_memory().unwrap();
        assert_eq!(hub.latest_seq().await.unwrap(), 0);
        assert_eq!(hub.oldest_seq().await.unwrap(), None);

        let mut rx = hub.subscribe();
        let repo = RepoDid::new("did:plc:repo1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();

        let seq1 = hub
            .deliver_public_frame(&repo, &rev1, Bytes::from_static(b"f1"))
            .await
            .unwrap();
        assert_eq!(seq1, 1);

        // Duplicate (repo, rev) returns same seq and does NOT broadcast again
        let seq1_dup = hub
            .deliver_public_frame(&repo, &rev1, Bytes::from_static(b"f1"))
            .await
            .unwrap();
        assert_eq!(seq1_dup, 1);

        let seq2 = hub
            .deliver_public_frame(&repo, &rev2, Bytes::from_static(b"f2"))
            .await
            .unwrap();
        assert_eq!(seq2, 2);

        // Live broadcast received exactly 2 distinct frames
        let live1 = rx.recv().await.unwrap();
        let live2 = rx.recv().await.unwrap();
        assert_eq!(live1.seq, 1);
        assert_eq!(live1.bytes.as_ref(), b"f1");
        assert_eq!(live2.seq, 2);
        assert_eq!(live2.bytes.as_ref(), b"f2");
        assert!(rx.try_recv().is_err());

        // Replay & sequence bounds
        assert_eq!(hub.oldest_seq().await.unwrap(), Some(1));
        assert_eq!(hub.latest_seq().await.unwrap(), 2);
        let replayed = hub.replay_frames(1, 10).await.unwrap();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].seq, 2);
    }

    #[tokio::test]
    async fn firehose_persists_on_disk_coexists_with_registry_and_preserves_latest_seq_on_prune() {
        use crate::SqliteRegistryStore;

        let dir = tempfile::tempdir().unwrap();
        let _registry = SqliteRegistryStore::open(dir.path()).unwrap();
        let hub = SqliteFirehoseHub::open(dir.path()).unwrap();

        let repo = RepoDid::new("did:plc:persist1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();

        assert_eq!(
            hub.deliver_public_frame(&repo, &rev1, Bytes::from_static(b"old"))
                .await
                .unwrap(),
            1
        );

        // Age frame 1 beyond 72h retention directly in SQLite, then deliver
        // frame 2 to trigger prune
        {
            let conn = hub.conn.lock().unwrap();
            conn.execute(
                "UPDATE firehose_frames SET created_at = 1 WHERE seq = 1",
                [],
            )
            .unwrap();
        }
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev2, Bytes::from_static(b"new"))
                .await
                .unwrap(),
            2
        );
        assert_eq!(hub.oldest_seq().await.unwrap(), Some(2));
        assert_eq!(hub.latest_seq().await.unwrap(), 2);

        // Even if all retained rows are pruned later, latest_seq does not
        // regress to 0
        {
            let conn = hub.conn.lock().unwrap();
            conn.execute("DELETE FROM firehose_frames", []).unwrap();
        }
        assert_eq!(hub.oldest_seq().await.unwrap(), None);
        assert_eq!(hub.latest_seq().await.unwrap(), 2);

        // Reopen from disk preserves latest_seq
        let reopened = SqliteFirehoseHub::open(dir.path()).unwrap();
        assert_eq!(reopened.latest_seq().await.unwrap(), 2);
    }

    #[tokio::test]
    async fn concurrent_deliveries_broadcast_in_strictly_monotonic_seq_order() {
        let hub = SqliteFirehoseHub::in_memory().unwrap();
        let mut rx = hub.subscribe();
        let repo = RepoDid::new("did:plc:concurrent").unwrap();

        let count = 32usize;
        let mut handles = Vec::with_capacity(count);
        for i in 0..count {
            let h = hub.clone();
            let r = repo.clone();
            let rev = Tid::from_parts(1_700_000_000_000_000 + i as u64, 1).unwrap();
            handles.push(tokio::spawn(async move {
                h.deliver_public_frame(&r, &rev, Bytes::from(format!("f-{i}")))
                    .await
                    .unwrap()
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }

        for expected_seq in 1..=(count as i64) {
            let frame = rx.recv().await.unwrap();
            assert_eq!(
                frame.seq, expected_seq,
                "live broadcast must never reorder committed seqs"
            );
        }
        assert!(rx.try_recv().is_err());
    }
}
