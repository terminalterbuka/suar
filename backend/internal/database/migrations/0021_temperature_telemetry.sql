-- Add sysfs temperature telemetry columns to snapshots and metric samples,
-- and add the 'temp_high' alert rule condition.

ALTER TABLE server_monitoring_snapshots
    ADD COLUMN IF NOT EXISTS temp_cpu_c DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS temp_max_c DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS temp_sensors JSONB;

ALTER TABLE server_metric_samples
    ADD COLUMN IF NOT EXISTS temp_cpu_c DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS temp_max_c DOUBLE PRECISION;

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
        'net_rx_high',
        'net_tx_high',
        'temp_high'
    ));
