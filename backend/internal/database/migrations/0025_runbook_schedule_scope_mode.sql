-- Add explicit scope_mode ('inherit' | 'override') to runbook_schedules.
-- Existing v1.8.0 schedules default to 'override' so they keep their explicit targets.
ALTER TABLE runbook_schedules
    ADD COLUMN IF NOT EXISTS scope_mode TEXT NOT NULL DEFAULT 'override'
        CHECK (scope_mode IN ('inherit', 'override'));
