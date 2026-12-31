CREATE TABLE IF NOT EXISTS repo_maintenance_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    compaction_retry_count INTEGER NOT NULL DEFAULT 0,
    compaction_next_retry_at INTEGER,
    lfs_unverified_due_at INTEGER,
    lfs_unreferenced_due_at INTEGER,
    retired_packs_retry_count INTEGER NOT NULL DEFAULT 0,
    retired_packs_next_retry_at INTEGER
);
