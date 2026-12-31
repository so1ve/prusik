//! In-memory `rusqlite` implementation of [`SqlSession`] for `prusik-sqlite`
//! unit tests.
//!
//! Delegates SQL execution, parameter validation, and panic-safe transactions
//! to [`crate::rusqlite_session`] and round-trips every query result through
//! [`crate::codec::encode_rows`] / [`crate::codec::decode_rows`] so every test
//! simultaneously validates the binary wire codec.

use std::cell::Cell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use prusik_ports::{HostedRepo, PortError};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RepoDid, RepoName, RepoRkey,
    UnixSeconds, Visibility,
};
use rusqlite::Connection;
use serde::de::DeserializeOwned;

use crate::codec::{decode_rows, encode_rows};
use crate::rpc_util::RpcEnvelope;
use crate::rusqlite_session::{
    exec_batch_conn, exec_conn, open_sqlite, query_conn, transaction_conn,
};
use crate::session::{SqlParam, SqlRow, SqlSession};

pub struct RusqliteSession {
    conn: Connection,
    tx_depth: Cell<u32>,
}

impl RusqliteSession {
    pub fn in_memory(foreign_keys: bool) -> Self {
        let conn = open_sqlite(None, &[], foreign_keys, UnixSeconds::new(0)).unwrap();
        Self {
            conn,
            tx_depth: Cell::new(0),
        }
    }

    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        f(&self.conn)
    }
}

impl SqlSession for RusqliteSession {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), PortError> {
        exec_conn(&self.conn, sql, params)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        let out = query_conn(&self.conn, sql, params)?;
        // Exercise binary wire codec on every query result in tests.
        let wire = encode_rows(&out);
        decode_rows(&wire)
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        exec_batch_conn(&self.conn, sql)
    }

    fn transaction<T>(
        &self,
        f: impl FnOnce(&Self) -> Result<T, PortError>,
    ) -> Result<T, PortError> {
        transaction_conn(&self.conn, &self.tx_depth, || f(self))
    }
}

pub fn decode_ok<T: DeserializeOwned>(envelope_json: &str) -> T {
    match serde_json::from_str::<RpcEnvelope<T>>(envelope_json) {
        Ok(RpcEnvelope::Ok(val)) => val,
        Ok(RpcEnvelope::Err(err)) => panic!("expected Ok envelope, got Err({err:?})"),
        Err(err) => panic!("failed to parse envelope {envelope_json}: {err}"),
    }
}

pub fn decode_err(envelope_json: &str) -> PortError {
    match serde_json::from_str::<RpcEnvelope<serde_json::Value>>(envelope_json) {
        Ok(RpcEnvelope::Err(err)) => err,
        Ok(RpcEnvelope::Ok(val)) => panic!("expected Err envelope, got Ok({val})"),
        Err(err) => panic!("failed to parse envelope {envelope_json}: {err}"),
    }
}

pub fn sample_repo(did: &str, owner: &str, rkey: &str, name: &str) -> HostedRepo {
    HostedRepo {
        did: RepoDid::new(did).unwrap(),
        owner: AccountDid::new(owner).unwrap(),
        rkey: RepoRkey::new(rkey).unwrap(),
        name: RepoName::new(name).unwrap(),
        object_format: ObjectFormat::Sha1,
        visibility: Visibility::Public,
        contribution_policy: ContributionPolicy::Anyone,
        default_branch: BranchName::new("main").unwrap(),
        description: Some("portable sqlite repo".to_owned()),
        created_at_secs: UnixSeconds::new(1_700_000_000),
    }
}

pub fn sha1_oid(prefix: u8, n: u32) -> Oid {
    let hex = format!("{prefix:02x}{n:038x}");
    Oid::from_hex(&hex).unwrap()
}

pub fn block_on<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}
