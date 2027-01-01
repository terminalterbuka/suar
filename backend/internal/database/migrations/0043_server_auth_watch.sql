-- Suar v3.5.0: Auth & Login Anomaly Watch (Stage 4 Security Roadmap).
-- Additive, idempotent migration; existing servers upgrade cleanly with safe defaults.

-- 1. Lightweight summary columns on servers for fast fleet projection without JSONB joins.
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS auth_anomaly_detected BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS auth_failed_logins_1h INTEGER NOT NULL DEFAULT 0 CHECK (auth_failed_logins_1h >= 0),
    ADD COLUMN IF NOT EXISTS auth_guard_engine TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS auth_audited_at TIMESTAMPTZ;

-- 2. One-row-per-server upsert table storing parsed auth watch metrics, logins, guard status, and anomalies.
CREATE TABLE IF NOT EXISTS server_auth_snapshots (
    server_id             BIGINT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    log_source            TEXT NOT NULL DEFAULT '',
    log_source_restricted BOOLEAN NOT NULL DEFAULT FALSE,
    failed_logins_1h      INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins_1h >= 0),
    failed_logins_24h     INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins_24h >= 0),
    accepted_logins_24h   INTEGER NOT NULL DEFAULT 0 CHECK (accepted_logins_24h >= 0),
    top_failed_ips        JSONB NOT NULL DEFAULT '[]'::jsonb,
    recent_logins         JSONB NOT NULL DEFAULT '[]'::jsonb,
    new_users_detected    JSONB NOT NULL DEFAULT '[]'::jsonb,
    known_passwd_users    JSONB NOT NULL DEFAULT '[]'::jsonb,
    guard_status          JSONB NOT NULL DEFAULT '{}'::jsonb,
    anomalies             JSONB NOT NULL DEFAULT '[]'::jsonb,
    anomaly_detected      BOOLEAN NOT NULL DEFAULT FALSE,
    baseline_initialized  BOOLEAN NOT NULL DEFAULT FALSE,
    audited_at            TIMESTAMPTZ NOT NULL,
    updated_at            TIMESTAMPTZ NOT NULL
);

-- 3. Per-server acknowledged/baseline SSH login source IPs (preserving first_seen_at).
CREATE TABLE IF NOT EXISTS server_known_login_ips (
    server_id     BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    source_ip     TEXT NOT NULL CHECK (length(trim(source_ip)) > 0 AND length(source_ip) <= 64),
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, source_ip)
);

-- 4. Fleet-wide trusted CIDR allowlist (e.g. office/VPN/NetBird ranges) exempted from auth.new_login_ip.
CREATE TABLE IF NOT EXISTS auth_trusted_cidrs (
    id         BIGSERIAL PRIMARY KEY,
    cidr       TEXT NOT NULL UNIQUE CHECK (length(trim(cidr)) > 0 AND length(cidr) <= 64),
    label      TEXT NOT NULL CHECK (length(trim(label)) >= 1 AND length(label) <= 120),
    created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Expand alert_rules_condition_check from 23 to 25 conditions:
-- add server_auth_anomaly and server_auth_failed_spike.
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
        'firewall_inactive',
        'probe_security_drift',
        'probe_tls_weak',
        'server_security_posture_low',
        'server_security_patches_overdue',
        'server_security_drift',
        'server_persistence_changed',
        'server_auth_anomaly',
        'server_auth_failed_spike'
    ));
