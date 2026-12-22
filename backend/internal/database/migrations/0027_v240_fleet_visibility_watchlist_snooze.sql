-- Suar v2.4.0 consolidated schema migration:
-- 1. Hide from Fleet (servers.hidden_from_fleet)
-- 2. Quick Alert Snooze (alert_snoozes)
-- 3. Service & Container Watchlist (servers.watchlist_mode,
--    service_watchlist_items, server_service_statuses)

-- 1. Hide from Fleet
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS hidden_from_fleet BOOLEAN NOT NULL DEFAULT FALSE;

-- 2. Quick Alert Snooze
CREATE TABLE IF NOT EXISTS alert_snoozes (
    id         BIGSERIAL PRIMARY KEY,
    scope_type TEXT NOT NULL CHECK (scope_type IN ('server', 'group')),
    target_id  BIGINT NOT NULL,
    reason     TEXT NOT NULL DEFAULT '',
    starts_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NULL,
    created_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    cleared_at TIMESTAMPTZ NULL,
    cleared_by BIGINT NULL REFERENCES users(id) ON DELETE SET NULL,
    CHECK (expires_at IS NULL OR expires_at > starts_at)
);

CREATE INDEX IF NOT EXISTS idx_alert_snoozes_active_lookup
    ON alert_snoozes (scope_type, target_id, expires_at DESC)
    WHERE cleared_at IS NULL;

-- 3. Service & Container Watchlist
ALTER TABLE servers
    ADD COLUMN IF NOT EXISTS watchlist_mode TEXT NOT NULL DEFAULT 'inherit'
        CHECK (watchlist_mode IN ('inherit', 'override'));

CREATE TABLE IF NOT EXISTS service_watchlist_items (
    id           BIGSERIAL PRIMARY KEY,
    scope_type   TEXT NOT NULL CHECK (scope_type IN ('server', 'group')),
    target_id    BIGINT NOT NULL,
    runtime      TEXT NOT NULL CHECK (runtime IN ('systemd', 'docker', 'podman')),
    unit_name    TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scope_type, target_id, runtime, unit_name)
);

CREATE INDEX IF NOT EXISTS idx_service_watchlist_items_scope
    ON service_watchlist_items (scope_type, target_id)
    WHERE enabled = TRUE;

CREATE TABLE IF NOT EXISTS server_service_statuses (
    server_id  BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    runtime    TEXT NOT NULL CHECK (runtime IN ('systemd', 'docker', 'podman')),
    unit_name  TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'unknown'
        CHECK (status IN ('active', 'inactive', 'failed', 'not_found', 'unavailable', 'unknown')),
    detail     TEXT NOT NULL DEFAULT '',
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (server_id, runtime, unit_name)
);

-- 4. Allow service_down alert rule condition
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
        'service_down'
    ));
