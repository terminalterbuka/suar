ALTER TABLE server_metric_samples
    ADD COLUMN IF NOT EXISTS power_watts DOUBLE PRECISION NULL,
    ADD COLUMN IF NOT EXISTS power_source TEXT NULL;

ALTER TABLE server_metric_samples
    ADD CONSTRAINT chk_server_metric_samples_power_source
    CHECK (power_source IS NULL OR power_source IN ('ipmi', 'ups', 'hwmon', 'rapl', 'estimated'));

ALTER TABLE server_monitoring_snapshots
    ADD COLUMN IF NOT EXISTS power_watts DOUBLE PRECISION NULL,
    ADD COLUMN IF NOT EXISTS power_source TEXT NULL;

ALTER TABLE server_monitoring_snapshots
    ADD CONSTRAINT chk_server_monitoring_snapshots_power_source
    CHECK (power_source IS NULL OR power_source IN ('ipmi', 'ups', 'hwmon', 'rapl', 'estimated'));

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS power_mode TEXT NOT NULL DEFAULT 'auto',
    ADD COLUMN IF NOT EXISTS idle_watts DOUBLE PRECISION NULL,
    ADD COLUMN IF NOT EXISTS max_watts DOUBLE PRECISION NULL;

ALTER TABLE servers
    ADD CONSTRAINT chk_servers_power_mode
    CHECK (power_mode IN ('auto', 'manual_estimate', 'disabled')),
    ADD CONSTRAINT chk_servers_idle_watts
    CHECK (idle_watts IS NULL OR idle_watts >= 0),
    ADD CONSTRAINT chk_servers_max_watts
    CHECK (max_watts IS NULL OR max_watts >= 0),
    ADD CONSTRAINT chk_servers_power_watts_range
    CHECK (idle_watts IS NULL OR max_watts IS NULL OR max_watts >= idle_watts);
