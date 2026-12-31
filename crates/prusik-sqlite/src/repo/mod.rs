//! Per-repository SQLite operations, snapshot streaming, and JSON RPC dispatch.

pub mod atproto;
pub mod client;
pub mod commit_graph;
pub mod git;
pub mod lfs;
pub mod lifecycle;
pub mod maintenance;
pub mod rpc;
pub mod schema;
pub mod snapshot;
pub mod social;
pub mod spaces;

#[cfg(test)]
mod tests;
