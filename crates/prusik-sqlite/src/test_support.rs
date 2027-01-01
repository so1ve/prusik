//! In-memory `rusqlite` [`SqlSession`] for `prusik-sqlite` unit tests,
//! round-tripping every query result through the binary wire codec.

use std::cell::Cell;

use prusik_ports::{HostedRepo, PortError};
use prusik_types::{
    AccountDid, BranchName, ContributionPolicy, ObjectFormat, Oid, RepoDid, RepoName, RepoRkey,
    UnixSeconds, Visibility,
};
use rusqlite::Connection;
use serde::de::DeserializeOwned;

use super::{RusqliteSession as BaseSession, open_sqlite, transaction_conn};
use crate::codec::{decode_rows, encode_rows};
use crate::rpc_util::RpcEnvelope;
use crate::session::{SqlParam, SqlRow, SqlSession};

pub struct RusqliteSession {
    conn: Connection,
    tx_depth: Cell<u32>,
}

impl RusqliteSession {
    pub fn in_memory(foreign_keys: bool) -> Self {
        Self {
            conn: open_sqlite(None, &[], foreign_keys, UnixSeconds::new(0)).unwrap(),
            tx_depth: Cell::new(0),
        }
    }

    pub fn with_conn<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        f(&self.conn)
    }
}

impl SqlSession for RusqliteSession {
    fn exec(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<(), PortError> {
        BaseSession::new(&self.conn).exec(sql, params)
    }

    fn query(&self, sql: &str, params: &[SqlParam<'_>]) -> Result<Vec<SqlRow>, PortError> {
        let out = BaseSession::new(&self.conn).query(sql, params)?;
        decode_rows(&encode_rows(&out))
    }

    fn exec_batch(&self, sql: &str) -> Result<(), PortError> {
        BaseSession::new(&self.conn).exec_batch(sql)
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
        Ok(RpcEnvelope::Err(err)) => {
            panic!("expected Ok envelope, got Err({err}) ({envelope_json})")
        }
        Err(err) => panic!("failed to decode Ok envelope: {err} ({envelope_json})"),
    }
}

pub fn decode_err(envelope_json: &str) -> PortError {
    match serde_json::from_str::<RpcEnvelope<serde_json::Value>>(envelope_json) {
        Ok(RpcEnvelope::Err(err)) => err,
        other => panic!("expected Err envelope, got {other:?} ({envelope_json})"),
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
    Oid::from_hex(&format!("{prefix:02x}{n:038x}")).unwrap()
}
