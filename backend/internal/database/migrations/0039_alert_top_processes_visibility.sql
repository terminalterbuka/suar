-- Suar v3.1.2: Record whether /proc visibility was restricted (hidepid / CageFS)
-- during top-process capture on firing CPU/Memory alerts.
-- Additive, idempotent migration; keeps top_processes JSONB schema unchanged.

ALTER TABLE alert_states
    ADD COLUMN IF NOT EXISTS top_processes_restricted BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE alert_deliveries
    ADD COLUMN IF NOT EXISTS top_processes_restricted BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE alert_events
    ADD COLUMN IF NOT EXISTS top_processes_restricted BOOLEAN NOT NULL DEFAULT FALSE;
