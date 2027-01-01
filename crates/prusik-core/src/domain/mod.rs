//! Pure HTTP-free Tangled 1.0 & ATProto domain modules organized as an acyclic
//! DAG above [`crate::access`] and [`crate::store`].
//!
//! All functions in `domain/` operate strictly on typed domain inputs and
//! outputs with zero HTTP request/response envelope or transport coupling.

pub mod compute;
pub mod git_transfer;
pub mod governance;
pub mod handover;
pub mod identity;
pub mod lfs;
pub mod maintenance;
pub mod mirror;
pub mod reflog;
pub mod repo;
pub mod signature;
pub mod social;
pub mod spaces;
pub mod spindle;
pub mod sync;
