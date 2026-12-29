CREATE TABLE IF NOT EXISTS repo_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    did TEXT NOT NULL,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL,
    visibility TEXT NOT NULL DEFAULT 'public',
    contribution_policy TEXT NOT NULL DEFAULT 'anyone',
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_refs (
    name TEXT PRIMARY KEY,
    oid BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS git_packs (
    pack_id TEXT PRIMARY KEY,
    level INTEGER NOT NULL DEFAULT 0,
    byte_size INTEGER NOT NULL,
    object_count INTEGER NOT NULL,
    inline_bytes BLOB,
    state TEXT NOT NULL,
    retiring_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_packs_state_retiring ON git_packs (state, retiring_at);

CREATE INDEX IF NOT EXISTS idx_git_packs_created ON git_packs (created_at);

CREATE TABLE IF NOT EXISTS git_objects (
    oid BLOB PRIMARY KEY,
    kind INTEGER NOT NULL,
    pack_id TEXT NOT NULL,
    pack_offset INTEGER NOT NULL,
    compressed_len INTEGER NOT NULL,
    uncompressed_len INTEGER NOT NULL,
    delta_base BLOB
);

CREATE INDEX IF NOT EXISTS git_objects_pack ON git_objects (pack_id);

CREATE TABLE IF NOT EXISTS git_commits (
    oid BLOB PRIMARY KEY,
    tree_oid BLOB NOT NULL,
    parents BLOB NOT NULL,
    author_time INTEGER NOT NULL,
    committer_time INTEGER NOT NULL,
    author_line TEXT NOT NULL,
    summary TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_git_commits_time_oid ON git_commits (committer_time DESC, oid ASC);

CREATE TABLE IF NOT EXISTS at_records (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    cid TEXT NOT NULL,
    body BLOB NOT NULL,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS at_commit (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cid TEXT NOT NULL,
    rev TEXT NOT NULL,
    data_cid TEXT NOT NULL,
    body BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS social_index (
    collection TEXT NOT NULL,
    rkey TEXT NOT NULL,
    author TEXT NOT NULL,
    parent TEXT,
    erased INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (collection, rkey)
);

CREATE TABLE IF NOT EXISTS private_leases (
    indexer_did TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL,
    lease_seconds INTEGER NOT NULL DEFAULT 0,
    notify_url TEXT,
    lease_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_private_leases_expires ON private_leases (expires_at);

CREATE TABLE IF NOT EXISTS lease_counter (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS outbox (
    rev TEXT PRIMARY KEY,
    visibility TEXT NOT NULL,
    frame BLOB NOT NULL,
    delivered INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_outbox_pending ON outbox (delivered, visibility, next_retry_at);

CREATE TABLE IF NOT EXISTS jti_seen (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE INDEX IF NOT EXISTS idx_jti_seen_expires ON jti_seen (expires_micros);

CREATE TABLE IF NOT EXISTS blobs (
    cid TEXT PRIMARY KEY,
    mime_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    rev TEXT,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_blobs_rev_cid ON blobs (rev, cid);

CREATE TABLE IF NOT EXISTS lfs_objects (
    oid TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS import_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    source_url TEXT NOT NULL,
    status TEXT NOT NULL,
    message TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS handover_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    target_knot TEXT NOT NULL,
    target_url TEXT NOT NULL,
    phase TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS compaction_schedule (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    scheduled_at INTEGER NOT NULL
);
