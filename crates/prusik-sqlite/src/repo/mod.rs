//! Per-repository SQLite operations and JSON RPC dispatch.

pub mod atproto;
pub mod git;
pub mod lfs;
pub mod lifecycle;
pub mod maintenance;
pub mod rpc;
pub mod schema;
pub mod social;
pub mod spaces;

#[cfg(test)]
mod tests;
