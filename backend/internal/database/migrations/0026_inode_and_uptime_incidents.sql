-- Add disk inode telemetry column, disk_inode alert condition,
-- and server_uptime_incidents table for SLA & incident tracking.

ALTER TABLE server_monitoring_snapshots
    ADD COLUMN IF NOT EXISTS max_inode_percent DOUBLE PRECISION NULL;

ALTER TABLE server_metric_samples
    ADD COLUMN IF NOT EXISTS max_inode_percent DOUBLE PRECISION NULL;

ALTER TABLE alert_rules
    DROP CONSTRAINT IF EXISTS alert_rules_condition_check;

ALTER TABLE alert_rules
    ADD CONSTRAINT alert_rules_condition_check
    CHECK (condition IN (
        'server_offline',
        'server_degraded',
        'cpu_high',
        'memory_high',
        'disk_high',
        'disk_inode',
        'net_rx_high',
        'net_tx_high',
        'temp_high'
    ));

CREATE TABLE IF NOT EXISTS server_uptime_incidents (
    id               BIGSERIAL PRIMARY KEY,
    server_id        BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'offline',
    started_at       TIMESTAMPTZ NOT NULL,
    ended_at         TIMESTAMPTZ NULL,
    duration_seconds BIGINT NULL,
    reason           TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_server_uptime_incidents_server_started
    ON server_uptime_incidents (server_id, started_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS uq_server_uptime_incidents_open
    ON server_uptime_incidents (server_id)
    WHERE ended_at IS NULL;
