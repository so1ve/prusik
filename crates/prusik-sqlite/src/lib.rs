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
mod rpc_util;
pub mod session;

#[cfg(test)]
mod test_support;

pub use session::{
    FromRow, FromSqlValue, MAX_SQL_BIND_PARAMS, SqlExt, SqlParam, SqlRow, SqlSession, SqlValue,
};
