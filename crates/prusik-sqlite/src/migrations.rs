//! Canonical SQLite schema migrations shared across native `rusqlite` and
//! Cloudflare Workers Durable Object SQLite stores.

/// Per-repository SQLite schema migrations (`sql/repo/`).
pub const REPO_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../sql/repo/0001_init.sql")),
    (
        2,
        include_str!("../../../sql/repo/0002_record_versions.sql"),
    ),
    (3, include_str!("../../../sql/repo/0003_pack_clean.sql")),
];

/// Global knot registry SQLite schema migrations (`sql/registry/`).
pub const REGISTRY_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../sql/registry/0001_init.sql")),
    (
        2,
        include_str!("../../../sql/registry/0002_lease_version.sql"),
    ),
];

/// Public ATProto firehose SQLite schema migrations (`sql/firehose/`).
pub const FIREHOSE_MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../../../sql/firehose/0001_init.sql")),
    (
        2,
        include_str!("../../../sql/firehose/0002_total_bytes.sql"),
    ),
];
