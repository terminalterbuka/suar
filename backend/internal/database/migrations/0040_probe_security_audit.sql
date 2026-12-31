-- Suar v3.2.0: Probe Security Audit foundation (TLS hardening & security header audit).
-- Additive, idempotent migration; existing probes default safely to security_audit_mode = 'off'.

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_audit_mode TEXT NOT NULL DEFAULT 'off'
        CHECK (security_audit_mode IN ('off', 'passive', 'full'));

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_grade TEXT NULL
        CHECK (security_grade IS NULL OR security_grade IN ('A', 'B', 'C', 'D', 'F'));

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_score SMALLINT NULL
        CHECK (security_score IS NULL OR (security_score >= 0 AND security_score <= 100));

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_drift_detected BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_audited_at TIMESTAMPTZ NULL;

ALTER TABLE endpoint_probes
    ADD COLUMN IF NOT EXISTS security_legacy_tls_checked_at TIMESTAMPTZ NULL;

CREATE TABLE IF NOT EXISTS probe_security_snapshots (
    probe_id         BIGINT PRIMARY KEY REFERENCES endpoint_probes(id) ON DELETE CASCADE,
    grade            TEXT NOT NULL CHECK (grade IN ('A', 'B', 'C', 'D', 'F')),
    score            SMALLINT NOT NULL CHECK (score >= 0 AND score <= 100),
    tls_summary      JSONB NOT NULL DEFAULT '{}'::jsonb,
    header_summary   JSONB NOT NULL DEFAULT '{}'::jsonb,
    findings         JSONB NOT NULL DEFAULT '[]'::jsonb,
    baseline_hash    TEXT NOT NULL DEFAULT '',
    baseline_posture JSONB NOT NULL DEFAULT '{}'::jsonb,
    drift_detected   BOOLEAN NOT NULL DEFAULT FALSE,
    drift_summary    JSONB NOT NULL DEFAULT '[]'::jsonb,
    audited_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_probe_security_snapshots_audited_at
    ON probe_security_snapshots (audited_at);

-- Expand alert_rules_condition_check from 17 to 19 conditions:
-- add probe_security_drift and probe_tls_weak.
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
        'probe_tls_weak'
    ));
