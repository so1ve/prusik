CREATE TABLE IF NOT EXISTS firehose_frames (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_did TEXT NOT NULL,
    rev TEXT NOT NULL,
    bytes BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (repo_did, rev)
);

CREATE INDEX IF NOT EXISTS idx_firehose_frames_created ON firehose_frames (created_at);

CREATE TABLE IF NOT EXISTS firehose_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    latest_seq INTEGER NOT NULL
);
