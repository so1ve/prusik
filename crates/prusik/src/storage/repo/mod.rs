mod pool;
mod store;
#[cfg(test)]
mod tests;

pub use pool::DEFAULT_MAX_OPEN_REPOS;
pub use store::{SqliteRepoMetaStore, SqliteRepoTransport};
