-- Suar v3.3.0: Agentless Linux Hardening Audit (Server Security Posture & Waivers).
-- Additive, idempotent migration; existing servers default safely to unaudited (NULL grade/score).

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_grade TEXT NULL
        CHECK (security_grade IS NULL OR security_grade IN ('A', 'B', 'C', 'D', 'F'));

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_score SMALLINT NULL
        CHECK (security_score IS NULL OR (security_score >= 0 AND security_score <= 100));

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_open_critical SMALLINT NOT NULL DEFAULT 0
        CHECK (security_open_critical >= 0);

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_open_high SMALLINT NOT NULL DEFAULT 0
        CHECK (security_open_high >= 0);

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_restricted_checks SMALLINT NOT NULL DEFAULT 0
        CHECK (security_restricted_checks >= 0);

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_updates_pending INTEGER NOT NULL DEFAULT 0
        CHECK (security_updates_pending >= 0);

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS reboot_required_since TIMESTAMPTZ NULL;

ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS security_audited_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS server_security_snapshots (
    server_id         BIGINT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
    grade             TEXT NOT NULL CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    score             SMALLINT NOT NULL CHECK (score >= 0 AND score <= 100),
    raw_score         SMALLINT NOT NULL CHECK (raw_score >= 0 AND raw_score <= 100),
    checks_total      SMALLINT NOT NULL DEFAULT 0 CHECK (checks_total >= 0),
    checks_passed     SMALLINT NOT NULL DEFAULT 0 CHECK (checks_passed >= 0),
    checks_failed     SMALLINT NOT NULL DEFAULT 0 CHECK (checks_failed >= 0),
    checks_restricted SMALLINT NOT NULL DEFAULT 0 CHECK (checks_restricted >= 0),
    checks            JSONB NOT NULL DEFAULT '[]'::jsonb,
    findings          JSONB NOT NULL DEFAULT '[]'::jsonb,
    patch_exposure    JSONB NOT NULL DEFAULT '{}'::jsonb,
    posture_hash      TEXT NOT NULL DEFAULT '',
    posture_facts     JSONB NOT NULL DEFAULT '{}'::jsonb,
    audited_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_server_security_snapshots_audited_at
    ON server_security_snapshots (audited_at);

CREATE TABLE IF NOT EXISTS server_security_waivers (
    server_id    BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    finding_code TEXT NOT NULL CHECK (length(trim(finding_code)) > 0 AND length(finding_code) <= 128),
    reason       TEXT NOT NULL CHECK (length(trim(reason)) >= 3 AND length(reason) <= 500),
    created_by   BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    expires_at   TIMESTAMPTZ NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, finding_code)
);

CREATE INDEX IF NOT EXISTS idx_server_security_waivers_expires_at
    ON server_security_waivers (expires_at)
    WHERE expires_at IS NOT NULL;

-- Expand alert_rules_condition_check from 19 to 21 conditions:
-- add server_security_posture_low and server_security_patches_overdue.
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
        'server_security_patches_overdue'
    ));
