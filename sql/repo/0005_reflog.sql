CREATE TABLE IF NOT EXISTS git_reflog (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ref_name TEXT NOT NULL,
    old_oid TEXT,
    new_oid TEXT,
    actor TEXT,
    source TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_reflog_ref_name
    ON git_reflog (ref_name, id DESC);
