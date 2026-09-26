-- Baseline schema for Suar v0.1.x (foundation).
-- Instance-level key/value settings. Domain tables (users, servers, ...)
-- arrive with the phases that need them; see docs/DATABASE.md.
CREATE TABLE app_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
