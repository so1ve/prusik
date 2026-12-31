//! Canonical SQLite schema migrations shared across native `rusqlite` and
//! Cloudflare Workers Durable Object SQLite stores.
//!
//! Generated at compile time by `build.rs` from
//! `sql/{repo,registry,firehose}/`.

include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_migrations_are_non_empty_and_sequential() {
        for (name, list) in [
            ("repo", REPO_MIGRATIONS),
            ("registry", REGISTRY_MIGRATIONS),
            ("firehose", FIREHOSE_MIGRATIONS),
        ] {
            assert!(!list.is_empty(), "{name} migrations must not be empty");
            for (idx, &(version, sql)) in list.iter().enumerate() {
                assert_eq!(version, (idx + 1) as i64, "{name} version mismatch");
                assert!(
                    !sql.trim().is_empty(),
                    "{name} migration v{version} SQL must not be empty"
                );
            }
        }
    }
}
