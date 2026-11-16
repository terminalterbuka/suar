-- Server Management Core for Suar v0.3.0: server inventory and
-- capability detection results.
--
-- credential_ciphertext holds the versioned AES-256-GCM payload
-- ("v1.<nonce>.<sealed>"); its Additional Authenticated Data binds the
-- ciphertext to the owning server ID, so a ciphertext moved between rows
-- fails to decrypt. host_key stores the OpenSSH public key an operator
-- explicitly approved; NULL means no host key is trusted yet.
--
-- Timestamps are RFC 3339 UTC, consistent with schema_migrations.
-- SQL stays portable where practical (ADR-005).
CREATE TABLE servers (
    id                    INTEGER PRIMARY KEY,
    name                  TEXT NOT NULL,
    hostname              TEXT NOT NULL,
    port                  INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    username              TEXT NOT NULL,
    auth_method           TEXT NOT NULL CHECK (auth_method IN ('password', 'ssh_key')),
    credential_ciphertext TEXT,
    host_key              TEXT,
    host_key_added_at     TEXT,
    os                    TEXT,
    kernel                TEXT,
    architecture          TEXT,
    remote_hostname       TEXT,
    status                TEXT NOT NULL DEFAULT 'unknown'
                          CHECK (status IN ('unknown', 'reachable', 'unreachable')),
    last_tested_at        TEXT,
    created_at            TEXT NOT NULL,
    updated_at            TEXT NOT NULL
);

-- Names and host:port pairs are unique case-insensitively; the service
-- normalizes input before storing, and the LOWER() expression indexes also
-- guard direct inserts.
CREATE UNIQUE INDEX servers_name_lower ON servers (LOWER(name));
CREATE UNIQUE INDEX servers_host_port  ON servers (LOWER(hostname), port);

-- One row per detected capability per server; re-detection overwrites.
-- version is nullable: not every capability carries a version (sftp).
CREATE TABLE capabilities (
    server_id   INTEGER NOT NULL REFERENCES servers (id) ON DELETE CASCADE,
    capability  TEXT NOT NULL,
    available   INTEGER NOT NULL CHECK (available IN (0, 1)),
    version     TEXT,
    detected_at TEXT NOT NULL,
    PRIMARY KEY (server_id, capability)
);

CREATE INDEX capabilities_server_id ON capabilities (server_id);
