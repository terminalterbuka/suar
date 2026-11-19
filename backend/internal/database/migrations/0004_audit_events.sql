-- Audit events for Suar v0.4.0: metadata records for terminal session
-- lifecycle (and future audited actions), per the initial data model in
-- docs/DATABASE.md.
--
-- A row records actor, action, target, outcome, timestamp and a random
-- correlation ID that pairs one open event with exactly one close event.
-- Terminal input/output, credentials, session tokens and key material are
-- never stored here (docs/SECURITY.md); metadata carries only duration and
-- close reason.
--
-- Startup recovery (see internal/audit): an open event without a matching
-- close event (its backend died or restarted mid-session) receives a
-- synthetic close with outcome "interrupted" and close_reason
-- "server_restart". The correlation index makes that lookup cheap.
--
-- Timestamps are RFC 3339 UTC, consistent with schema_migrations.
-- SQL stays portable where practical (ADR-005).
CREATE TABLE audit_events (
    id             INTEGER PRIMARY KEY,
    user_id        INTEGER,               -- references users (id); NULL = system actor
    action         TEXT NOT NULL,
    resource_type  TEXT NOT NULL,
    resource_id    INTEGER,
    outcome        TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    metadata       TEXT,                  -- JSON: duration_ms, close_reason
    created_at     TEXT NOT NULL
);

CREATE INDEX audit_events_correlation ON audit_events (correlation_id);
CREATE INDEX audit_events_user_action ON audit_events (user_id, action);
