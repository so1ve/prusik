CREATE TABLE IF NOT EXISTS repos (
    did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    name TEXT NOT NULL,
    object_format TEXT NOT NULL,
    visibility TEXT NOT NULL DEFAULT 'public',
    contribution_policy TEXT NOT NULL DEFAULT 'anyone',
    default_branch TEXT NOT NULL DEFAULT 'main',
    description TEXT,
    created_at INTEGER NOT NULL,
    UNIQUE (owner, rkey)
);

CREATE INDEX IF NOT EXISTS repos_owner_name ON repos (owner, name);

CREATE TABLE IF NOT EXISTS deleted_repos (
    did TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS knot_jti (
    issuer TEXT NOT NULL,
    jti TEXT NOT NULL,
    expires_micros INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);

CREATE INDEX IF NOT EXISTS idx_knot_jti_expires ON knot_jti (expires_micros);

CREATE TABLE IF NOT EXISTS invite_codes (
    code TEXT PRIMARY KEY,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    max_uses INTEGER NOT NULL,
    uses INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS members (
    did TEXT PRIMARY KEY,
    invited_by TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_accounts (
    did TEXT PRIMARY KEY,
    reason TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS key_reservations (
    repo_did TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    rkey TEXT NOT NULL,
    signing_key_multibase TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_key_reservations_expires ON key_reservations (expires_at);

CREATE TABLE IF NOT EXISTS notify_targets (
    service TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    token_hash TEXT,
    registered_at INTEGER NOT NULL,
    PRIMARY KEY (service, endpoint)
);

CREATE TABLE IF NOT EXISTS repo_storage_usage (
    repo_did TEXT PRIMARY KEY,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);
