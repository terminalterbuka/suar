-- Fleet organization and monitoring snapshot foundation for Suar v0.5.0.
-- IDs are INTEGER and timestamps are RFC 3339 UTC strings, consistent with
-- migrations 0001 through 0004 (ADR-005). This migration is additive and
-- stores only the latest monitoring snapshot per server.

CREATE TABLE server_groups (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    name_key    TEXT NOT NULL,
    description TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);
CREATE UNIQUE INDEX server_groups_name_key ON server_groups (name_key);

CREATE TABLE server_group_members (
    server_id  INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    group_id   INTEGER NOT NULL REFERENCES server_groups(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (server_id, group_id)
);
CREATE INDEX server_group_members_group ON server_group_members (group_id);

CREATE TABLE server_tags (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL,
    name_key   TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX server_tags_name_key ON server_tags (name_key);

CREATE TABLE server_tag_members (
    server_id  INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    tag_id     INTEGER NOT NULL REFERENCES server_tags(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (server_id, tag_id)
);
CREATE INDEX server_tag_members_tag ON server_tag_members (tag_id);

CREATE TABLE server_monitoring_snapshots (
    server_id              INTEGER PRIMARY KEY
                           REFERENCES servers(id) ON DELETE CASCADE,
    operational_status     TEXT NOT NULL
                           CHECK (operational_status IN
                                  ('unknown','online','degraded','offline')),
    checked_at             TEXT,
    last_success_at        TEXT,
    latency_ms             INTEGER,
    detected_hostname      TEXT,
    os_id                  TEXT,
    os_name                TEXT,
    os_version             TEXT,
    kernel_version         TEXT,
    architecture           TEXT,
    uptime_seconds         INTEGER,
    load_1                 REAL,
    load_5                 REAL,
    load_15                REAL,
    cpu_percent            REAL,
    memory_total_bytes     INTEGER,
    memory_available_bytes INTEGER,
    memory_used_percent    REAL,
    disk_data              TEXT,
    capability_data        TEXT,
    collector_status       TEXT,
    error_code             TEXT,
    updated_at             TEXT NOT NULL
);
CREATE INDEX monitoring_snapshots_status
    ON server_monitoring_snapshots (operational_status);
