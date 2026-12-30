CREATE TABLE IF NOT EXISTS record_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT,
    change_id TEXT NOT NULL,
    editor TEXT NOT NULL,
    created_at TEXT NOT NULL,
    body BLOB
);

CREATE INDEX IF NOT EXISTS idx_record_versions_lookup
    ON record_versions (collection, rkey, id);

CREATE INDEX IF NOT EXISTS idx_record_versions_cid
    ON record_versions (cid)
    WHERE cid IS NOT NULL;
