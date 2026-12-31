//! Native storage adapters over Apache `object_store` and SQLite.

pub mod object_store;
pub mod registry;
pub mod repo;
pub(crate) mod sqlite_util;

pub use self::object_store::{ObjectStoreAdapter, S3Config};
pub use self::registry::{SqliteRegistryStore, SqliteRegistryTransport};
pub use self::repo::{DEFAULT_MAX_OPEN_REPOS, SqliteRepoMetaStore, SqliteRepoTransport};
