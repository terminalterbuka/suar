-- Suar v2.8.0: Agentless Network Exposure & Firewall Visibility.
-- Additive migration; existing monitoring, probe, and storage tables remain untouched.

CREATE TABLE IF NOT EXISTS server_network_snapshots (
    server_id               BIGINT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    overall_status          TEXT NOT NULL DEFAULT 'unknown'
                            CHECK (overall_status IN ('unknown', 'healthy', 'drift', 'firewall_inactive', 'permission_denied', 'unsupported', 'error')),
    sockets_capability      TEXT NOT NULL DEFAULT 'unsupported'
                            CHECK (sockets_capability IN ('available', 'unsupported', 'permission_denied', 'error')),
    firewall_capability     TEXT NOT NULL DEFAULT 'unsupported'
                            CHECK (firewall_capability IN ('available', 'unsupported', 'permission_denied', 'error')),
    firewall_backend        TEXT NOT NULL DEFAULT 'none'
                            CHECK (firewall_backend IN ('ufw', 'firewalld', 'nftables', 'iptables', 'none')),
    firewall_status         TEXT NOT NULL DEFAULT 'unknown'
                            CHECK (firewall_status IN ('active', 'inactive', 'unsupported', 'permission_denied', 'error', 'unknown')),
    total_listening_count   INTEGER NOT NULL DEFAULT 0 CHECK (total_listening_count >= 0),
    wildcard_port_count     INTEGER NOT NULL DEFAULT 0 CHECK (wildcard_port_count >= 0),
    public_port_count       INTEGER NOT NULL DEFAULT 0 CHECK (public_port_count >= 0),
    private_port_count      INTEGER NOT NULL DEFAULT 0 CHECK (private_port_count >= 0),
    loopback_port_count     INTEGER NOT NULL DEFAULT 0 CHECK (loopback_port_count >= 0),
    drift_port_count        INTEGER NOT NULL DEFAULT 0 CHECK (drift_port_count >= 0),
    sensitive_exposed_count INTEGER NOT NULL DEFAULT 0 CHECK (sensitive_exposed_count >= 0),
    error_summary           TEXT NOT NULL DEFAULT '',
    payload_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    collected_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_server_network_snapshots_status
    ON server_network_snapshots (overall_status);

CREATE INDEX IF NOT EXISTS idx_server_network_snapshots_collected_at
    ON server_network_snapshots (collected_at ASC);

CREATE TABLE IF NOT EXISTS server_network_baseline_state (
    server_id   BIGINT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    initialized BOOLEAN NOT NULL DEFAULT TRUE,
    source      TEXT NOT NULL DEFAULT 'auto' CHECK (source IN ('auto', 'manual')),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS server_network_baselines (
    id         BIGSERIAL PRIMARY KEY,
    server_id  BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    protocol   TEXT NOT NULL CHECK (protocol IN ('tcp', 'udp')),
    port       INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    note       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (server_id, protocol, port)
);

CREATE INDEX IF NOT EXISTS idx_server_network_baselines_server_id
    ON server_network_baselines (server_id);

-- Expand alert_rules_condition_check from 15 to 17 conditions:
-- add public_port_drift and firewall_inactive.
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
        'smart_failing',
        'public_port_drift',
        'firewall_inactive'
    ));
