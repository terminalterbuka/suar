-- Baseline schema for Suar (PostgreSQL).
-- Instance-level key/value settings. Domain tables arrive with subsequent
-- versioned migrations; see docs/DATABASE.md.
CREATE TABLE app_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
