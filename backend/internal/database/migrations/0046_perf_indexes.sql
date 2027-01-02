-- Suar v3.6.1: Performance indexes for FK joins, top-N sorts, and removal of
-- verified redundant indexes already covered by primary/unique/composite keys.
-- Additive, idempotent migration; zero schema or data loss.

-- 1. Alert deliveries FK & probe transition lookup indexes.
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_server_id
    ON alert_deliveries (server_id)
    WHERE server_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_id
    ON alert_deliveries (rule_id)
    WHERE rule_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_channel_id
    ON alert_deliveries (channel_id)
    WHERE channel_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alert_deliveries_rule_server_created
    ON alert_deliveries (rule_id, server_name, created_at DESC, id DESC);

-- 2. Alert states server FK lookup index.
CREATE INDEX IF NOT EXISTS idx_alert_states_server_id
    ON alert_states (server_id);

-- 3. Runbooks target server FK & status sort indexes.
CREATE INDEX IF NOT EXISTS idx_runbook_run_targets_server_id
    ON runbook_run_targets (server_id)
    WHERE server_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_runbook_runs_status_started
    ON runbook_runs (status, started_at DESC, id DESC);

-- 4. Alert events timeline & rule FK indexes.
CREATE INDEX IF NOT EXISTS idx_alert_events_fired_id
    ON alert_events (fired_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_alert_events_rule_id
    ON alert_events (rule_id)
    WHERE rule_id IS NOT NULL;

-- 5. Approval requests timeline & MCP token FK indexes.
CREATE INDEX IF NOT EXISTS idx_approval_requests_created_id
    ON approval_requests (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_approval_requests_mcp_token_id
    ON approval_requests (requester_mcp_token_id)
    WHERE requester_mcp_token_id IS NOT NULL;

-- 6. Notifications rule FK, auth challenges user FK, and audit tie-breaker sort indexes.
CREATE INDEX IF NOT EXISTS idx_in_app_notifications_rule_id
    ON in_app_notifications (rule_id)
    WHERE rule_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_auth_challenges_user_id
    ON auth_challenges (user_id);
CREATE INDEX IF NOT EXISTS idx_audit_events_created_id
    ON audit_events (created_at DESC, id DESC);

-- 7. Drop 3 verified redundant indexes covered by existing composite/unique/PK indexes:
--    - capabilities_server_id: covered by capabilities PRIMARY KEY (server_id, capability)
--    - idx_server_network_baselines_server_id: covered by UNIQUE (server_id, protocol, port)
--    - sessions_user_id: covered by sessions_user_id_last_activity_idx (user_id, last_activity_at DESC)
DROP INDEX IF EXISTS capabilities_server_id;
DROP INDEX IF EXISTS idx_server_network_baselines_server_id;
DROP INDEX IF EXISTS sessions_user_id;
