-- Suar v3.1.1: Top process snapshot metadata on firing CPU/Memory alerts.
-- Additive, idempotent migration; stores sanitized comm-only top processes (max 5).

ALTER TABLE alert_states
    ADD COLUMN IF NOT EXISTS top_processes JSONB NULL;

ALTER TABLE alert_deliveries
    ADD COLUMN IF NOT EXISTS top_processes JSONB NULL;

ALTER TABLE alert_events
    ADD COLUMN IF NOT EXISTS top_processes JSONB NULL;
