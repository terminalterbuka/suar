-- Suar: Endpoint Probe Hourly Rollups & SLA (24h/7d/30d) with Maintenance Exclusion.
-- Additive, idempotent migration with one-time backfill from existing endpoint_probe_results.

ALTER TABLE endpoint_probe_results
    ADD COLUMN IF NOT EXISTS in_maintenance BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS endpoint_probe_rollups_hourly (
    probe_id           BIGINT NOT NULL REFERENCES endpoint_probes(id) ON DELETE CASCADE,
    bucket_start       TIMESTAMPTZ NOT NULL,
    total_checks       INTEGER NOT NULL DEFAULT 0 CHECK (total_checks >= 0),
    up_checks          INTEGER NOT NULL DEFAULT 0 CHECK (up_checks >= 0),
    degraded_checks    INTEGER NOT NULL DEFAULT 0 CHECK (degraded_checks >= 0),
    down_checks        INTEGER NOT NULL DEFAULT 0 CHECK (down_checks >= 0),
    maintenance_checks INTEGER NOT NULL DEFAULT 0 CHECK (maintenance_checks >= 0),
    latency_sum_ms     BIGINT NOT NULL DEFAULT 0 CHECK (latency_sum_ms >= 0),
    latency_count      INTEGER NOT NULL DEFAULT 0 CHECK (latency_count >= 0),
    max_latency_ms     INTEGER NULL CHECK (max_latency_ms IS NULL OR max_latency_ms >= 0),
    PRIMARY KEY (probe_id, bucket_start)
);

CREATE INDEX IF NOT EXISTS idx_endpoint_probe_rollups_hourly_bucket_start
    ON endpoint_probe_rollups_hourly (bucket_start);

-- One-time idempotent backfill of existing raw probe results into UTC hourly buckets.
INSERT INTO endpoint_probe_rollups_hourly (
    probe_id,
    bucket_start,
    total_checks,
    up_checks,
    degraded_checks,
    down_checks,
    maintenance_checks,
    latency_sum_ms,
    latency_count,
    max_latency_ms
)
SELECT
    probe_id,
    date_trunc('hour', checked_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS bucket_start,
    COUNT(*)::INTEGER AS total_checks,
    COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'up')::INTEGER AS up_checks,
    COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'degraded')::INTEGER AS degraded_checks,
    COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'down')::INTEGER AS down_checks,
    COUNT(*) FILTER (WHERE in_maintenance)::INTEGER AS maintenance_checks,
    COALESCE(SUM(latency_ms) FILTER (WHERE NOT in_maintenance), 0)::BIGINT AS latency_sum_ms,
    COUNT(*) FILTER (WHERE NOT in_maintenance)::INTEGER AS latency_count,
    MAX(latency_ms) FILTER (WHERE NOT in_maintenance)::INTEGER AS max_latency_ms
FROM endpoint_probe_results
GROUP BY probe_id, date_trunc('hour', checked_at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
ON CONFLICT (probe_id, bucket_start) DO NOTHING;
