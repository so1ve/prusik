use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_macros::FromRow;
use prusik_ports::{
    Clock, FirehoseFrame, FirehoseHub, FirehoseReplay, PortError, portable_async_trait,
};
use prusik_types::{RepoDid, Tid};
use rusqlite::{Connection, TransactionBehavior, params};
use tokio::sync::broadcast;

use crate::SystemClock;
use crate::storage::sqlite_util::{SqliteExt, map_sql, open_sqlite, spawn_db};

const DEFAULT_RETENTION_SECS: i64 = 72 * 60 * 60;
const BROADCAST_CAPACITY: usize = 1024;

const FIREHOSE_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../../sql/firehose/0001_init.sql")),
    (
        2,
        include_str!("../../../../sql/firehose/0002_total_bytes.sql"),
    ),
];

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
    /// Opens `<data_dir>/firehose.sqlite` (isolated from `registry.sqlite` to
    /// avoid SQLite write-lock contention) with 72h frame retention.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, PortError> {
        let dir = data_dir.as_ref();
        std::fs::create_dir_all(dir)
            .map_err(|e| PortError::Internal(format!("create data dir {}: {e}", dir.display())))?;
        let conn = open_sqlite(
            Some(&dir.join("firehose.sqlite")),
            FIREHOSE_MIGRATIONS,
            false,
        )?;

        Ok(Self::from_conn(conn))
    }

    /// Creates an in-memory Firehose hub for tests.
    pub fn in_memory() -> Result<Self, PortError> {
        let conn = open_sqlite(None, FIREHOSE_MIGRATIONS, false)?;

        Ok(Self::from_conn(conn))
    }

    fn from_conn(conn: Connection) -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            conn: Arc::new(Mutex::new(conn)),
            tx,
            retention_secs: DEFAULT_RETENTION_SECS,
        }
    }

    /// Subscribes to live public Firehose frames for streaming over
    /// `subscribeRepos` WebSockets.
    pub fn subscribe(&self) -> broadcast::Receiver<FirehoseFrame> {
        self.tx.subscribe()
    }
}

#[derive(FromRow)]
struct FirehoseFrameRow {
    seq: i64,
    #[row(from_str)]
    repo_did: RepoDid,
    #[row(from_str)]
    rev: Tid,
    #[row(bytes)]
    bytes: Bytes,
}

impl From<FirehoseFrameRow> for FirehoseFrame {
    fn from(row: FirehoseFrameRow) -> Self {
        Self {
            seq: row.seq,
            repo_did: row.repo_did,
            rev: row.rev,
            bytes: row.bytes,
        }
    }
}

#[portable_async_trait]
impl FirehoseHub for SqliteFirehoseHub {
    async fn deliver_public_frame(
        &self,
        repo: &RepoDid,
        rev: &Tid,
        frame: Bytes,
    ) -> Result<i64, PortError> {
        let conn = Arc::clone(&self.conn);
        let tx_chan = self.tx.clone();
        let retention = self.retention_secs;
        let repo = repo.clone();
        let rev = *rev;
        spawn_db(conn, move |conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql)?;
            if let Some(existing) = tx.fetch_opt::<i64>(
                "SELECT seq FROM firehose_frames WHERE repo_did = ?1 AND rev = ?2",
                params![repo.as_str(), rev.as_str()],
            )? {
                return Ok(existing);
            }

            let now = SystemClock.now_unix_seconds();
            let frame_len = frame.len() as i64;
            tx.exec(
                "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![repo.as_str(), rev.as_str(), frame.as_ref(), now],
            )?;
            let seq = tx.last_insert_rowid();
            tx.exec(
                "INSERT INTO firehose_meta (id, latest_seq, total_bytes) VALUES (1, ?1, ?2) \
                 ON CONFLICT(id) DO UPDATE SET \
                     latest_seq = MAX(latest_seq, excluded.latest_seq), \
                     total_bytes = total_bytes + excluded.total_bytes",
                params![seq, frame_len],
            )?;

            let cutoff = now.saturating_sub(retention);
            let pruned_lengths = tx.fetch_all::<i64>(
                "DELETE FROM firehose_frames WHERE created_at < ?1 RETURNING LENGTH(bytes)",
                params![cutoff],
            )?;
            let pruned_bytes = pruned_lengths.into_iter().fold(0i64, i64::saturating_add);
            if pruned_bytes > 0 {
                tx.exec(
                    "UPDATE firehose_meta SET total_bytes = MAX(0, total_bytes - ?1) WHERE id = 1",
                    params![pruned_bytes],
                )?;
            }
            tx.commit().map_err(map_sql)?;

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
    }
}

#[portable_async_trait]
impl FirehoseReplay for SqliteFirehoseHub {
    async fn latest_seq(&self) -> Result<i64, PortError> {
        spawn_db(Arc::clone(&self.conn), |conn| {
            let from_meta = conn
                .fetch_opt::<i64>("SELECT latest_seq FROM firehose_meta WHERE id = 1", [])?
                .unwrap_or(0);
            let from_frames =
                conn.fetch_one::<i64>("SELECT COALESCE(MAX(seq), 0) FROM firehose_frames", [])?;
            Ok(from_meta.max(from_frames))
        })
        .await
    }

    async fn oldest_seq(&self) -> Result<Option<i64>, PortError> {
        spawn_db(Arc::clone(&self.conn), |conn| {
            conn.fetch_one::<Option<i64>>("SELECT MIN(seq) FROM firehose_frames", [])
        })
        .await
    }

    async fn replay_frames(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<FirehoseFrame>, PortError> {
        spawn_db(Arc::clone(&self.conn), move |conn| {
            let rows = conn.fetch_all::<FirehoseFrameRow>(
                "SELECT seq, repo_did, rev, bytes FROM firehose_frames WHERE seq > ?1 ORDER BY seq ASC LIMIT ?2",
                params![after_seq, i64::from(limit)],
            )?;
            Ok(rows.into_iter().map(FirehoseFrame::from).collect())
        })
        .await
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
        assert!(dir.path().join("registry.sqlite").exists());
        assert!(dir.path().join("firehose.sqlite").exists());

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

    #[tokio::test]
    async fn firehose_v2_migration_backfills_and_tracks_total_bytes_across_insert_and_prune() {
        use crate::storage::sqlite_util::apply_migrations;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("firehose.sqlite");

        // Seed a v1-only firehose database (`0001_init.sql` only) with two
        // frames.
        {
            let mut conn = Connection::open(&db_path).unwrap();
            apply_migrations(&mut conn, &[FIREHOSE_MIGRATIONS[0]]).unwrap();
            let now = SystemClock.now_unix_seconds();
            conn.execute(
                "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
                params!["did:plc:mig1", "3lubrptx57d10", &b"hello"[..], 1i64],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO firehose_frames (repo_did, rev, bytes, created_at) VALUES (?1, ?2, ?3, ?4)",
                params!["did:plc:mig1", "3lubrptx57d20", &b"world!!"[..], now],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO firehose_meta (id, latest_seq) VALUES (1, 2)",
                [],
            )
            .unwrap();
        }

        // Opening via `SqliteFirehoseHub::open` applies v2 and backfills
        // total_bytes = 5 + 7 = 12.
        let hub = SqliteFirehoseHub::open(dir.path()).unwrap();
        let read_total_bytes = |h: &SqliteFirehoseHub| -> i64 {
            let conn = h.conn.lock().unwrap();
            conn.query_row(
                "SELECT total_bytes FROM firehose_meta WHERE id = 1",
                [],
                |row| row.get(0),
            )
            .unwrap()
        };
        assert_eq!(read_total_bytes(&hub), 12);

        let repo = RepoDid::new("did:plc:mig1").unwrap();
        let rev3 = Tid::from_parts(1_700_000_000_000_003, 1).unwrap();

        // Delivering frame 3 (+4 bytes) prunes aged frame 1 (-5 bytes): 12 + 4
        // - 5 = 11.
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev3, Bytes::from_static(b"four"))
                .await
                .unwrap(),
            3
        );
        assert_eq!(read_total_bytes(&hub), 11);

        // Idempotent redelivery of rev3 must not alter total_bytes.
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev3, Bytes::from_static(b"four"))
                .await
                .unwrap(),
            3
        );
        assert_eq!(read_total_bytes(&hub), 11);
    }
}
