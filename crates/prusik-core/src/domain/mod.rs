//! Pure HTTP-free Tangled 1.0 & ATProto domain modules organized as an acyclic
//! DAG above [`crate::access`] and [`crate::store`].
//!
//! All functions in `domain/` operate strictly on typed domain inputs and
//! outputs with zero HTTP request/response envelope or transport coupling.

pub mod compute;
pub(crate) mod git_transfer;
pub(crate) mod governance;
pub(crate) mod handover;
pub mod identity;
pub mod lfs;
pub mod maintenance;
pub(crate) mod mirror;
pub(crate) mod reflog;
pub(crate) mod repo;
pub(crate) mod signature;
pub(crate) mod social;
pub(crate) mod spaces;
pub(crate) mod spindle;
pub(crate) mod sync;
