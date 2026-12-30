CREATE TABLE IF NOT EXISTS knot_lease_version (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
