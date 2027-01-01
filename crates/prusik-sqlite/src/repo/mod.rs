//! Per-repository portable SQLite storage modules and RPC dispatcher.

pub mod atproto;
pub mod commit_graph;
pub mod git;
pub mod lifecycle;
pub mod maintenance;
pub mod rpc;
pub mod schema;
pub mod snapshot;

#[cfg(test)]
mod tests;
