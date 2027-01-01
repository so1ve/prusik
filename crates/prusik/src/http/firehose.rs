use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use prusik_ports::{
    Clock, FirehoseFrame, FirehoseHub, FirehoseReplay, PortError, portable_async_trait,
};
use prusik_sqlite::firehose;
use prusik_sqlite::migrations::FIREHOSE_MIGRATIONS;
use prusik_types::{RepoDid, Tid, UnixSeconds};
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
            let now = UnixSeconds::new(SystemClock.now_unix_seconds());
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
    use prusik_atproto::repo::{Ipld, decode_frame, identity_frame, stamp_frame_seq};

    use super::*;

    fn mk_frame(repo: &RepoDid, ts: &str) -> Bytes {
        Bytes::from(identity_frame(0, repo.as_str(), ts).unwrap())
    }

    fn decoded_seq(bytes: &[u8]) -> i64 {
        let Ipld::Map(body) = decode_frame(bytes).unwrap().body else {
            panic!("expected CBOR map body");
        };
        let Some(Ipld::Integer(seq)) = body.get("seq") else {
            panic!("expected integer seq");
        };

        i64::try_from(*seq).unwrap()
    }

    #[tokio::test]
    async fn firehose_broadcasts_idempotently_persists_on_disk_and_orders_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let _registry = crate::SqliteRegistryTransport::open(dir.path()).unwrap();
        let hub = SqliteFirehoseHub::open(dir.path()).unwrap();
        assert!(dir.path().join("registry.sqlite").exists());
        assert!(dir.path().join("firehose.sqlite").exists());

        let mut rx = hub.subscribe();
        let repo = RepoDid::new("did:plc:repo1").unwrap();
        let rev1 = Tid::from_parts(1_700_000_000_000_001, 1).unwrap();
        let rev2 = Tid::from_parts(1_700_000_000_000_002, 1).unwrap();
        let f1 = mk_frame(&repo, "2026-01-01T00:00:01Z");
        let f2 = mk_frame(&repo, "2026-01-01T00:00:02Z");

        assert_eq!(
            hub.deliver_public_frame(&repo, &rev1, f1.clone())
                .await
                .unwrap(),
            1
        );

        // Duplicate (repo, rev) returns same seq and does not re-broadcast.
        assert_eq!(hub.deliver_public_frame(&repo, &rev1, f1).await.unwrap(), 1);
        assert_eq!(
            hub.deliver_public_frame(&repo, &rev2, f2.clone())
                .await
                .unwrap(),
            2
        );

        let live1 = rx.recv().await.unwrap();
        let live2 = rx.recv().await.unwrap();
        assert_eq!((live1.seq, decoded_seq(&live1.bytes)), (1, 1));
        assert_eq!(
            live2.bytes.as_ref(),
            stamp_frame_seq(&f2, 2).unwrap().as_slice()
        );
        assert!(rx.try_recv().is_err());

        // Reopen from disk preserves latest_seq.
        let reopened = SqliteFirehoseHub::open(dir.path()).unwrap();
        assert_eq!(reopened.latest_seq().await.unwrap(), 2);

        // Concurrent deliveries broadcast in strictly monotonic seq order.
        let count = 32usize;
        let mut rx2 = reopened.subscribe();
        let handles: Vec<_> = (0..count)
            .map(|i| {
                let h = reopened.clone();
                let r = repo.clone();
                let rev = Tid::from_parts(1_700_000_000_000_100 + i as u64, 1).unwrap();
                let frame = mk_frame(&r, &format!("2026-01-01T00:00:{i:02}Z"));

                tokio::spawn(async move { h.deliver_public_frame(&r, &rev, frame).await.unwrap() })
            })
            .collect();
        for h in handles {
            h.await.unwrap();
        }

        for expected in 3..=(2 + count as i64) {
            let frame = rx2.recv().await.unwrap();
            assert_eq!((frame.seq, decoded_seq(&frame.bytes)), (expected, expected));
        }

        assert!(rx2.try_recv().is_err());
    }
}
