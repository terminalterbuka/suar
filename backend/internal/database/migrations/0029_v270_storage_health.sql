-- Suar v2.7.0: Storage Health Monitoring (ZFS, mdadm RAID, SMART/NVMe) snapshots.
-- Additive migration; existing monitoring and probe tables remain untouched.

CREATE TABLE IF NOT EXISTS server_storage_snapshots (
    server_id            BIGINT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    overall_status       TEXT NOT NULL DEFAULT 'unknown'
                         CHECK (overall_status IN ('unknown', 'healthy', 'degraded', 'failing', 'unsupported', 'permission_denied', 'error')),
    zfs_capability       TEXT NOT NULL DEFAULT 'unsupported'
                         CHECK (zfs_capability IN ('available', 'unsupported', 'permission_denied', 'error')),
    mdadm_capability     TEXT NOT NULL DEFAULT 'unsupported'
                         CHECK (mdadm_capability IN ('available', 'unsupported', 'permission_denied', 'error')),
    smart_capability     TEXT NOT NULL DEFAULT 'unsupported'
                         CHECK (smart_capability IN ('available', 'unsupported', 'permission_denied', 'error')),
    zfs_pool_count       INTEGER NOT NULL DEFAULT 0 CHECK (zfs_pool_count >= 0),
    zfs_degraded_count   INTEGER NOT NULL DEFAULT 0 CHECK (zfs_degraded_count >= 0),
    mdadm_array_count    INTEGER NOT NULL DEFAULT 0 CHECK (mdadm_array_count >= 0),
    mdadm_degraded_count INTEGER NOT NULL DEFAULT 0 CHECK (mdadm_degraded_count >= 0),
    smart_device_count   INTEGER NOT NULL DEFAULT 0 CHECK (smart_device_count >= 0),
    smart_failing_count  INTEGER NOT NULL DEFAULT 0 CHECK (smart_failing_count >= 0),
    smart_standby_count  INTEGER NOT NULL DEFAULT 0 CHECK (smart_standby_count >= 0),
    payload              JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_summary        TEXT NOT NULL DEFAULT '',
    collected_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_server_storage_snapshots_status
    ON server_storage_snapshots (overall_status);

CREATE INDEX IF NOT EXISTS idx_server_storage_snapshots_collected_at
    ON server_storage_snapshots (collected_at ASC);

-- Allow zfs_degraded, raid_degraded, and smart_failing alert rule conditions.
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
        'temp_high',
        'service_down',
        'probe_down',
        'tls_expiring',
        'zfs_degraded',
        'raid_degraded',
        'smart_failing'
    ));
