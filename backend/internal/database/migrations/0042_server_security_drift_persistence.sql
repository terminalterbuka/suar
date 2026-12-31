-- Suar v3.4.0: Security Drift Detection, Fleet-Wide authorized_keys Map & Persistence Watch.
-- Additive, idempotent migration; existing servers and snapshots upgrade cleanly with safe defaults.

-- 1. Summary columns on servers for fast fleet projection without large JSONB joins.
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_drift_detected BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_persistence_drift BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS authorized_keys_count INTEGER NOT NULL DEFAULT 0
        CHECK (authorized_keys_count >= 0);

-- 2. Drift & persistence baseline/summary columns on server_security_snapshots.
ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS baseline_hash TEXT NOT NULL DEFAULT '';

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS baseline_facts JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS drift_detected BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS drift_summary JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS persistence_items JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS persistence_baseline JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS persistence_drift_detected BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS persistence_drift_summary JSONB NOT NULL DEFAULT '[]'::jsonb;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS persistence_restricted BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE server_security_snapshots
    ADD COLUMN IF NOT EXISTS authorized_keys_restricted BOOLEAN NOT NULL DEFAULT FALSE;

-- 3. Per-server SSH authorized_keys public-key inventory (no raw key blobs, no private keys).
CREATE TABLE IF NOT EXISTS server_authorized_keys (
    server_id          BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    os_user            TEXT NOT NULL,
    source_path        TEXT NOT NULL,
    fingerprint_sha256 TEXT NOT NULL,
    key_type           TEXT NOT NULL,
    key_bits           INTEGER NOT NULL DEFAULT 0 CHECK (key_bits >= 0),
    is_weak            BOOLEAN NOT NULL DEFAULT FALSE,
    comment            TEXT NOT NULL DEFAULT '',
    options_flags      TEXT NOT NULL DEFAULT '',
    first_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, os_user, source_path, fingerprint_sha256)
);

CREATE INDEX IF NOT EXISTS idx_server_authorized_keys_fp
    ON server_authorized_keys (fingerprint_sha256);

-- 4. Fleet-wide known/revoked SSH public key catalog.
CREATE TABLE IF NOT EXISTS ssh_known_keys (
    fingerprint_sha256 TEXT PRIMARY KEY
        CHECK (length(trim(fingerprint_sha256)) > 0 AND length(fingerprint_sha256) <= 128),
    label              TEXT NOT NULL
        CHECK (length(trim(label)) >= 1 AND length(label) <= 120),
    owner              TEXT NOT NULL DEFAULT ''
        CHECK (length(owner) <= 120),
    status             TEXT NOT NULL
        CHECK (status IN ('trusted', 'revoked')),
    notes              TEXT NOT NULL DEFAULT ''
        CHECK (length(notes) <= 500),
    updated_by         BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Expand alert_rules_condition_check from 21 to 23 conditions:
-- add server_security_drift and server_persistence_changed.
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
        'server_persistence_changed'
    ));
