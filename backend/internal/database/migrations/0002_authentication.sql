-- Authentication core for Suar v0.2.0: users and server-side sessions.
-- Passwords are stored as Argon2id PHC strings; session tokens are stored
-- only as SHA-256 hashes. Timestamps are RFC 3339 UTC, consistent with
-- schema_migrations. SQL stays portable where practical (ADR-005).
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);

-- Usernames are matched case-insensitively; the expression index also works
-- on PostgreSQL if the backend is introduced later.
CREATE UNIQUE INDEX users_username_lower ON users (LOWER(username));

CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE INDEX sessions_user_id ON sessions (user_id);
CREATE INDEX sessions_expires_at ON sessions (expires_at);
