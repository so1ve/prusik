-- Singleton per-repository scheduled Git pull mirror configuration and sync status.
CREATE TABLE IF NOT EXISTS repo_pull_mirror (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    remote_url TEXT NOT NULL,
    auth_json TEXT NOT NULL,
    interval_secs INTEGER NOT NULL,
    emit_push_event INTEGER NOT NULL DEFAULT 0,
    next_sync_at INTEGER NOT NULL,
    last_sync_at INTEGER,
    last_status TEXT,
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0
);
