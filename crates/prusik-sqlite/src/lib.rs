#![forbid(unsafe_code)]
//! Portable SQLite storage engine for Prusik repositories, the knot registry,
//! and the public ATProto firehose.
//!
//! All SQL statements, transactions, CAS checks, pagination, eviction, and RPC
//! dispatch live here over the backend-agnostic [`session::SqlSession`] trait
//! so native `rusqlite` and Cloudflare Workers Durable Object SQLite execute
//! identical logic on both native and `wasm32-unknown-unknown` targets.

pub mod codec;
pub mod firehose;
pub mod migrations;
pub mod registry;
pub mod repo;
pub mod rpc_util;
#[cfg(any(test, feature = "rusqlite"))]
pub mod rusqlite_session;
pub mod session;

pub use registry::rpc::{RegistryExecCtx, RegistryOp, RegistryOpTransport, RegistryStoreClient};
pub use repo::rpc::{
    MissingRepoPolicy, RepoExecCtx, RepoOp, RepoOpEffect, RepoOpPolicy, RepoOpTransport,
    RepoStoreClient, run_repo_op,
};
pub use rpc_util::{OptB64Bytes, RpcMethod};
#[cfg(test)]
use rusqlite_session::test_support;
#[cfg(any(test, feature = "rusqlite"))]
pub use rusqlite_session::{RusqliteSession, map_sql, open_sqlite};
pub use session::{
    FromRow, FromSqlValue, MAX_PORTABLE_SQL_INT, MAX_SQL_BIND_PARAMS, MIN_PORTABLE_SQL_INT, SqlExt,
    SqlParam, SqlRow, SqlSession, SqlValue, validate_sql_params,
};
