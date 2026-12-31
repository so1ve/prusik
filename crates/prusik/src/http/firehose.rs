use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_ports::{
    Clock, FirehoseFrame, FirehoseHub, FirehoseReplay, PortError, portable_async_trait,
};
use prusik_sqlite::firehose;
use prusik_sqlite::migrations::FIREHOSE_MIGRATIONS;
use prusik_types::{RepoDid, Tid};
use rusqlite::Connection;
use tokio::sync::broadcast;

use crate::SystemClock;
use crate::storage::sqlite_util::{open_sqlite, spawn_db};

const BROADCAST_CAPACITY: usize = 1024;

/// Durable SQLite + `tokio::sync::broadcast` implementation of [`FirehoseHub`].
///
/// Guarantees idempotent delivery by `(repo_did, rev)`, globally monotonic
/// sequence numbers, CBOR `seq` stamping, 72h age & 128 MiB byte-budget
/// retention eviction, cursor replay, and live WebSocket fan-out.
#[derive(Clone)]
pub struct SqliteFirehoseHub {
    conn: Arc<Mutex<Connection>>,
    tx: broadcast::Sender<FirehoseFrame>,
}

impl SqliteFirehoseHub {
    /// Opens `<data_dir>/firehose.sqlite` (isolated from `registry.sqlite` to
    /// avoid SQLite write-lock contention) with 72h / 128 MiB frame retention.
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
        }
    }

    /// Subscribes to live public Firehose frames for streaming over
    /// `subscribeRepos` WebSockets.
    pub fn subscribe(&self) -> broadcast::Receiver<FirehoseFrame> {
        self.tx.subscribe()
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
        let repo = repo.clone();
        let rev = *rev;
        spawn_db(conn, move |session| {
            let now = SystemClock.now_unix_seconds();
            let delivered = firehose::deliver_public_frame(session, &repo, &rev, &frame, now)?;
            if delivered.is_new {
                // Broadcast while still holding the serialized SQLite mutex so
                // live subscribers always observe strictly monotonic `seq`
                // ordering.
                let _ = tx_chan.send(FirehoseFrame {
                    seq: delivered.seq,
                    repo_did: repo,
                    rev,
                    bytes: delivered.frame_bytes,
                });
            }

            Ok(delivered.seq)
        })
        .await
    }
}

#[portable_async_trait]
impl FirehoseReplay for SqliteFirehoseHub {
    async fn latest_seq(&self) -> Result<i64, PortError> {
        spawn_db(Arc::clone(&self.conn), |s| firehose::latest_seq(s)).await
    }

    async fn oldest_seq(&self) -> Result<Option<i64>, PortError> {
        spawn_db(Arc::clone(&self.conn), |s| firehose::oldest_seq(s)).await
    }

    async fn replay_frames(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<FirehoseFrame>, PortError> {
        spawn_db(Arc::clone(&self.conn), move |session| {
            firehose::replay_frames(session, after_seq, limit)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use prusik_atrepo::{Ipld, decode_frame, identity_frame, stamp_frame_seq};

    use super::*;

    fn mk_identity_frame(repo: &RepoDid, ts: &str) -> Bytes {
        Bytes::from(identity_frame(0, repo.as_str(), ts).unwrap())
    }

    fn decoded_seq(bytes: &[u8]) -> i64 {
        let decoded = decode_frame(bytes).unwrap();
        let Ipld::Map(body) = decoded.body else {
            panic!("expected CBOR map body");
        };
        let Some(Ipld::Integer(seq)) = body.get("seq") else {
            panic!("expected integer seq in body");
        };
        i64::try_from(*seq).unwrap()
    }

    #[tokio::test]
    async fn firehose_is_idempotent_replays_by_cursor_and_broadcasts_live() {
        let hub = SqliteFirehoseHub::in_memory().unwrap();
        assert_eq!(hub.latest_seq().await.unwrap(), 0);
        assert_eq!(hub.oldest_seq().await.unwrap(), None);

        let mut rx = hub.subscribe();
        let repo = RepoDid::new("did:plc:repo1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let f1 = mk_identity_frame(&repo, "2026-01-01T00:00:01Z");
        let f2 = mk_identity_frame(&repo, "2026-01-01T00:00:02Z");

        let seq1 = hub
            .deliver_public_frame(&repo, &rev1, f1.clone())
            .await
            .unwrap();
        assert_eq!(seq1, 1);

        // Duplicate (repo, rev) returns same seq and does NOT broadcast again
        let seq1_dup = hub.deliver_public_frame(&repo, &rev1, f1).await.unwrap();
        assert_eq!(seq1_dup, 1);

        let seq2 = hub
            .deliver_public_frame(&repo, &rev2, f2.clone())
            .await
            .unwrap();
        assert_eq!(seq2, 2);

        // Live broadcast received exactly 2 distinct stamped frames
        let live1 = rx.recv().await.unwrap();
        let live2 = rx.recv().await.unwrap();
        assert_eq!(live1.seq, 1);
        assert_eq!(decoded_seq(&live1.bytes), 1);
        assert_eq!(live2.seq, 2);
        assert_eq!(decoded_seq(&live2.bytes), 2);
        assert_eq!(
            live2.bytes.as_ref(),
            stamp_frame_seq(&f2, 2).unwrap().as_slice()
        );
        assert!(rx.try_recv().is_err());

        // Replay & sequence bounds
        assert_eq!(hub.oldest_seq().await.unwrap(), Some(1));
        assert_eq!(hub.latest_seq().await.unwrap(), 2);
        let replayed = hub.replay_frames(1, 10).await.unwrap();
        assert_eq!(replayed.len(), 1);
        assert_eq!(replayed[0].seq, 2);
        assert_eq!(decoded_seq(&replayed[0].bytes), 2);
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
            hub.deliver_public_frame(
                &repo,
                &rev1,
                mk_identity_frame(&repo, "2026-01-01T00:00:01Z")
            )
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
            hub.deliver_public_frame(
                &repo,
                &rev2,
                mk_identity_frame(&repo, "2026-01-01T00:00:02Z")
            )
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
            let frame = mk_identity_frame(&r, &format!("2026-01-01T00:00:{i:02}Z"));
            handles.push(tokio::spawn(async move {
                h.deliver_public_frame(&r, &rev, frame).await.unwrap()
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
            assert_eq!(decoded_seq(&frame.bytes), expected_seq);
        }
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn firehose_v2_migration_backfills_and_tracks_total_bytes_across_insert_and_prune() {
        use prusik_sqlite::session::apply_migrations;
        use rusqlite::params;

        use crate::storage::sqlite_util::RusqliteSession;

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("firehose.sqlite");

        // Seed a v1-only firehose database (`0001_init.sql` only) with two
        // frames.
        {
            let conn = Connection::open(&db_path).unwrap();
            let now = SystemClock.now_unix_seconds();
            apply_migrations(&RusqliteSession::new(&conn), &[FIREHOSE_MIGRATIONS[0]], now).unwrap();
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
        let frame3 = mk_identity_frame(&repo, "2026-01-01T00:00:03Z");
        let stamped3_len = stamp_frame_seq(&frame3, 3).unwrap().len() as i64;

        // Delivering frame 3 (+stamped3_len bytes) prunes aged frame 1 (-5
        // bytes): 12 + stamped3_len - 5 = 7 + stamped3_len.
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev3, frame3.clone())
                .await
                .unwrap(),
            3
        );
        assert_eq!(read_total_bytes(&hub), 7 + stamped3_len);

        // Idempotent redelivery of rev3 must not alter total_bytes.
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev3, frame3)
                .await
                .unwrap(),
            3
        );
        assert_eq!(read_total_bytes(&hub), 7 + stamped3_len);
    }
}
