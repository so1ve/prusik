mod store;
#[cfg(test)]
mod tests;

pub(crate) use store::MaintenanceKind;
pub use store::{DEFAULT_MAX_OPEN_REPOS, SqliteRepoMetaStore};
