package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"
)

// ErrEndpointProbeNotFound is returned when a requested endpoint probe does not exist.
var ErrEndpointProbeNotFound = errors.New("endpoint probe not found")

// EndpointProbe mirrors a row in endpoint_probes.
type EndpointProbe struct {
	ID                         int64
	Name                       string
	ProbeType                  string
	Target                     string
	ServerID                   *int64
	GroupID                    *int64
	IntervalSec                int
	TimeoutMS                  int
	HTTPMethod                 string
	ExpectedStatusMin          int
	ExpectedStatusMax          int
	FollowRedirects            bool
	TLSVerify                  bool
	TLSWarnDays                int
	TLSCritDays                int
	SNIServerName              string
	Enabled                    bool
	LastStatus                 string
	LastCheckedAt              *time.Time
	LastLatencyMS              *int
	LastHTTPStatus             *int
	LastTLSNotAfter            *time.Time
	LastErrorCode              string
	LastErrorMessage           string
	SecurityAuditMode          string
	SecurityGrade              *string
	SecurityScore              *int
	SecurityDriftDetected      bool
	SecurityAuditedAt          *time.Time
	SecurityLegacyTLSCheckedAt *time.Time
	CreatedAt                  time.Time
	UpdatedAt                  time.Time
}

// EndpointProbeInput holds writable configuration fields for creating or updating a probe.
type EndpointProbeInput struct {
	Name              string
	ProbeType         string
	Target            string
	ServerID          *int64
	GroupID           *int64
	IntervalSec       int
	TimeoutMS         int
	HTTPMethod        string
	ExpectedStatusMin int
	ExpectedStatusMax int
	FollowRedirects   bool
	TLSVerify         bool
	TLSWarnDays       int
	TLSCritDays       int
	SNIServerName     string
	Enabled           bool
	SecurityAuditMode string
}

// EndpointProbeResult mirrors a row in endpoint_probe_results.
type EndpointProbeResult struct {
	ID               int64
	ProbeID          int64
	Status           string
	LatencyMS        int
	HTTPStatus       *int
	TLSNotBefore     *time.Time
	TLSNotAfter      *time.Time
	TLSIssuer        string
	TLSSubject       string
	TLSSANs          []string
	TLSDaysRemaining *int
	ErrorCode        string
	ErrorMessage     string
	InMaintenance    bool
	CheckedAt        time.Time
}

// EndpointProbeSLAWindow holds availability and latency aggregates for one SLA window.
type EndpointProbeSLAWindow struct {
	UptimePct         *float64
	TotalChecks       int
	UpChecks          int
	DegradedChecks    int
	DownChecks        int
	MaintenanceChecks int
	AvgLatencyMS      *int
	MaxLatencyMS      *int
}

// EndpointProbeSLASummary bundles 24h, 7d, and 30d SLA metrics for one probe.
type EndpointProbeSLASummary struct {
	Window24h EndpointProbeSLAWindow
	Window7d  EndpointProbeSLAWindow
	Window30d EndpointProbeSLAWindow
}

// EndpointProbeHourlyBucket mirrors one UTC hourly rollup bucket for trend charts.
type EndpointProbeHourlyBucket struct {
	BucketStart       time.Time
	TotalChecks       int
	UpChecks          int
	DegradedChecks    int
	DownChecks        int
	MaintenanceChecks int
	UptimePct         *float64
	AvgLatencyMS      *int
	MaxLatencyMS      *int
}

const sqlCreateEndpointProbe = `
	INSERT INTO endpoint_probes (
		name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, security_audit_mode, created_at, updated_at
	) VALUES (
		$1, $2, $3, $4, $5,
		$6, $7, $8, $9, $10,
		$11, $12, $13, $14, $15,
		$16, $17, NOW(), NOW()
	)
	RETURNING
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at`

const sqlGetEndpointProbeByID = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at
	FROM endpoint_probes
	WHERE id = $1`

const sqlGetEndpointProbeByName = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at
	FROM endpoint_probes
	WHERE LOWER(name) = LOWER($1)`

const sqlUpdateEndpointProbe = `
	UPDATE endpoint_probes
	SET
		name = $1,
		probe_type = $2,
		target = $3,
		server_id = $4,
		group_id = $5,
		interval_sec = $6,
		timeout_ms = $7,
		http_method = $8,
		expected_status_min = $9,
		expected_status_max = $10,
		follow_redirects = $11,
		tls_verify = $12,
		tls_warn_days = $13,
		tls_crit_days = $14,
		sni_server_name = $15,
		enabled = $16,
		security_audit_mode = $17,
		updated_at = NOW()
	WHERE id = $18
	RETURNING
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at`

const sqlDeleteEndpointProbe = `DELETE FROM endpoint_probes WHERE id = $1`

const sqlSetEndpointProbeEnabled = `
	UPDATE endpoint_probes
	SET enabled = $1, updated_at = NOW()
	WHERE id = $2
	RETURNING
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at`

const sqlListEndpointProbesAll = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at
	FROM endpoint_probes
	ORDER BY LOWER(name), id`

const sqlListEndpointProbesScoped = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at
	FROM endpoint_probes
	WHERE server_id = ANY($1) OR group_id = ANY($2)
	ORDER BY LOWER(name), id`

const sqlInsertEndpointProbeResult = `
	INSERT INTO endpoint_probe_results (
		probe_id, status, latency_ms, http_status,
		tls_not_before, tls_not_after, tls_issuer, tls_subject,
		tls_sans, tls_days_remaining, error_code, error_message,
		in_maintenance, checked_at
	) VALUES (
		$1, $2, $3, $4,
		$5, $6, $7, $8,
		$9, $10, $11, $12,
		$13, $14
	)
	RETURNING id`

const sqlUpsertEndpointProbeRollupHourly = `
	INSERT INTO endpoint_probe_rollups_hourly (
		probe_id, bucket_start,
		total_checks, up_checks, degraded_checks, down_checks, maintenance_checks,
		latency_sum_ms, latency_count, max_latency_ms
	) VALUES (
		$1, $2,
		1, $3, $4, $5, $6,
		$7, $8, $9
	)
	ON CONFLICT (probe_id, bucket_start) DO UPDATE SET
		total_checks       = endpoint_probe_rollups_hourly.total_checks + 1,
		up_checks          = endpoint_probe_rollups_hourly.up_checks + EXCLUDED.up_checks,
		degraded_checks    = endpoint_probe_rollups_hourly.degraded_checks + EXCLUDED.degraded_checks,
		down_checks        = endpoint_probe_rollups_hourly.down_checks + EXCLUDED.down_checks,
		maintenance_checks = endpoint_probe_rollups_hourly.maintenance_checks + EXCLUDED.maintenance_checks,
		latency_sum_ms     = endpoint_probe_rollups_hourly.latency_sum_ms + EXCLUDED.latency_sum_ms,
		latency_count      = endpoint_probe_rollups_hourly.latency_count + EXCLUDED.latency_count,
		max_latency_ms     = CASE
			WHEN endpoint_probe_rollups_hourly.max_latency_ms IS NULL THEN EXCLUDED.max_latency_ms
			WHEN EXCLUDED.max_latency_ms IS NULL THEN endpoint_probe_rollups_hourly.max_latency_ms
			ELSE GREATEST(endpoint_probe_rollups_hourly.max_latency_ms, EXCLUDED.max_latency_ms)
		END`

const sqlUpdateEndpointProbeSnapshot = `
	UPDATE endpoint_probes
	SET
		last_status = $1,
		last_checked_at = $2,
		last_latency_ms = $3,
		last_http_status = $4,
		last_tls_not_after = $5,
		last_error_code = $6,
		last_error_message = $7,
		updated_at = NOW()
	WHERE id = $8`

const sqlListRecentEndpointProbeResults = `
	SELECT
		t.id, t.probe_id, t.status, t.latency_ms, t.http_status,
		t.tls_not_before, t.tls_not_after, t.tls_issuer, t.tls_subject,
		t.tls_sans, t.tls_days_remaining, t.error_code, t.error_message,
		t.in_maintenance, t.checked_at
	FROM (SELECT DISTINCT id FROM unnest($1::bigint[]) AS u(id)) AS ids
	CROSS JOIN LATERAL (
		SELECT
			id, probe_id, status, latency_ms, http_status,
			tls_not_before, tls_not_after, tls_issuer, tls_subject,
			tls_sans, tls_days_remaining, error_code, error_message,
			in_maintenance, checked_at
		FROM endpoint_probe_results
		WHERE probe_id = ids.id
		ORDER BY checked_at DESC, id DESC
		LIMIT $2
	) AS t
	ORDER BY t.probe_id, t.checked_at DESC, t.id DESC`

const sqlPruneEndpointProbeResults = `
	DELETE FROM endpoint_probe_results
	WHERE checked_at < NOW() - make_interval(days => $1)`

const sqlPruneEndpointProbeRollups = `
	DELETE FROM endpoint_probe_rollups_hourly
	WHERE bucket_start < NOW() - make_interval(days => $1)`

const sqlBatchProbeSLA24hRaw = `
	SELECT
		probe_id,
		COUNT(*)::INTEGER AS total_checks,
		COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'up')::INTEGER AS up_checks,
		COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'degraded')::INTEGER AS degraded_checks,
		COUNT(*) FILTER (WHERE NOT in_maintenance AND status = 'down')::INTEGER AS down_checks,
		COUNT(*) FILTER (WHERE in_maintenance)::INTEGER AS maintenance_checks,
		COALESCE(SUM(latency_ms) FILTER (WHERE NOT in_maintenance), 0)::BIGINT AS latency_sum_ms,
		COUNT(*) FILTER (WHERE NOT in_maintenance)::INTEGER AS latency_count,
		MAX(latency_ms) FILTER (WHERE NOT in_maintenance)::INTEGER AS max_latency_ms
	FROM endpoint_probe_results
	WHERE probe_id = ANY($1)
	  AND checked_at >= $2
	  AND checked_at <= $3
	GROUP BY probe_id`

const sqlBatchProbeSLARollups7d30d = `
	SELECT
		probe_id,
		COALESCE(SUM(total_checks) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS total_7d,
		COALESCE(SUM(up_checks) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS up_7d,
		COALESCE(SUM(degraded_checks) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS degraded_7d,
		COALESCE(SUM(down_checks) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS down_7d,
		COALESCE(SUM(maintenance_checks) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS maint_7d,
		COALESCE(SUM(latency_sum_ms) FILTER (WHERE bucket_start >= $3), 0)::BIGINT AS lat_sum_7d,
		COALESCE(SUM(latency_count) FILTER (WHERE bucket_start >= $3), 0)::INTEGER AS lat_cnt_7d,
		MAX(max_latency_ms) FILTER (WHERE bucket_start >= $3)::INTEGER AS max_lat_7d,
		COALESCE(SUM(total_checks), 0)::INTEGER AS total_30d,
		COALESCE(SUM(up_checks), 0)::INTEGER AS up_30d,
		COALESCE(SUM(degraded_checks), 0)::INTEGER AS degraded_30d,
		COALESCE(SUM(down_checks), 0)::INTEGER AS down_30d,
		COALESCE(SUM(maintenance_checks), 0)::INTEGER AS maint_30d,
		COALESCE(SUM(latency_sum_ms), 0)::BIGINT AS lat_sum_30d,
		COALESCE(SUM(latency_count), 0)::INTEGER AS lat_cnt_30d,
		MAX(max_latency_ms)::INTEGER AS max_lat_30d
	FROM endpoint_probe_rollups_hourly
	WHERE probe_id = ANY($1)
	  AND bucket_start >= $2
	  AND bucket_start <= $4
	GROUP BY probe_id`

const sqlListEndpointProbeHourlyRollups = `
	SELECT
		bucket_start,
		total_checks,
		up_checks,
		degraded_checks,
		down_checks,
		maintenance_checks,
		latency_sum_ms,
		latency_count,
		max_latency_ms
	FROM endpoint_probe_rollups_hourly
	WHERE probe_id = $1
	  AND bucket_start >= $2
	  AND bucket_start <= $3
	ORDER BY bucket_start ASC`

const sqlListDueEndpointProbes = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message,
		security_audit_mode, security_grade, security_score,
		security_drift_detected, security_audited_at, security_legacy_tls_checked_at,
		created_at, updated_at
	FROM endpoint_probes
	WHERE enabled = TRUE
	  AND (last_checked_at IS NULL OR last_checked_at + make_interval(secs => interval_sec) <= $1)
	ORDER BY last_checked_at ASC NULLS FIRST, id ASC
	LIMIT $2`

type probeRowScanner interface {
	Scan(dest ...any) error
}

func scanEndpointProbe(row probeRowScanner) (EndpointProbe, error) {
	var p EndpointProbe
	var serverID, groupID sql.NullInt64
	var lastCheckedAt, lastTLSNotAfter sql.NullTime
	var lastLatencyMS, lastHTTPStatus sql.NullInt32
	var securityGrade sql.NullString
	var securityScore sql.NullInt32
	var securityAuditedAt, securityLegacyTLSCheckedAt sql.NullTime

	err := row.Scan(
		&p.ID, &p.Name, &p.ProbeType, &p.Target, &serverID, &groupID,
		&p.IntervalSec, &p.TimeoutMS, &p.HTTPMethod, &p.ExpectedStatusMin, &p.ExpectedStatusMax,
		&p.FollowRedirects, &p.TLSVerify, &p.TLSWarnDays, &p.TLSCritDays, &p.SNIServerName,
		&p.Enabled, &p.LastStatus, &lastCheckedAt, &lastLatencyMS, &lastHTTPStatus,
		&lastTLSNotAfter, &p.LastErrorCode, &p.LastErrorMessage,
		&p.SecurityAuditMode, &securityGrade, &securityScore,
		&p.SecurityDriftDetected, &securityAuditedAt, &securityLegacyTLSCheckedAt,
		&p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		return EndpointProbe{}, err
	}
	if serverID.Valid {
		v := serverID.Int64
		p.ServerID = &v
	}
	if groupID.Valid {
		v := groupID.Int64
		p.GroupID = &v
	}
	if lastCheckedAt.Valid {
		t := lastCheckedAt.Time.UTC()
		p.LastCheckedAt = &t
	}
	if lastLatencyMS.Valid {
		v := int(lastLatencyMS.Int32)
		p.LastLatencyMS = &v
	}
	if lastHTTPStatus.Valid {
		v := int(lastHTTPStatus.Int32)
		p.LastHTTPStatus = &v
	}
	if lastTLSNotAfter.Valid {
		t := lastTLSNotAfter.Time.UTC()
		p.LastTLSNotAfter = &t
	}
	if securityGrade.Valid {
		v := securityGrade.String
		p.SecurityGrade = &v
	}
	if securityScore.Valid {
		v := int(securityScore.Int32)
		p.SecurityScore = &v
	}
	if securityAuditedAt.Valid {
		t := securityAuditedAt.Time.UTC()
		p.SecurityAuditedAt = &t
	}
	if securityLegacyTLSCheckedAt.Valid {
		t := securityLegacyTLSCheckedAt.Time.UTC()
		p.SecurityLegacyTLSCheckedAt = &t
	}
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

func normalizedSecurityAuditMode(mode string) string {
	if mode == "" {
		return "off"
	}
	return mode
}

// CreateEndpointProbe inserts a new endpoint probe configuration.
func CreateEndpointProbe(ctx context.Context, db *sql.DB, in EndpointProbeInput) (EndpointProbe, error) {
	row := db.QueryRowContext(
		ctx, sqlCreateEndpointProbe,
		in.Name, in.ProbeType, in.Target, in.ServerID, in.GroupID,
		in.IntervalSec, in.TimeoutMS, in.HTTPMethod, in.ExpectedStatusMin, in.ExpectedStatusMax,
		in.FollowRedirects, in.TLSVerify, in.TLSWarnDays, in.TLSCritDays, in.SNIServerName,
		in.Enabled, normalizedSecurityAuditMode(in.SecurityAuditMode),
	)
	return scanEndpointProbe(row)
}

// CreateEndpointProbeTx inserts a new endpoint probe configuration inside tx.
func CreateEndpointProbeTx(ctx context.Context, tx *sql.Tx, in EndpointProbeInput) (EndpointProbe, error) {
	row := tx.QueryRowContext(
		ctx, sqlCreateEndpointProbe,
		in.Name, in.ProbeType, in.Target, in.ServerID, in.GroupID,
		in.IntervalSec, in.TimeoutMS, in.HTTPMethod, in.ExpectedStatusMin, in.ExpectedStatusMax,
		in.FollowRedirects, in.TLSVerify, in.TLSWarnDays, in.TLSCritDays, in.SNIServerName,
		in.Enabled, normalizedSecurityAuditMode(in.SecurityAuditMode),
	)
	return scanEndpointProbe(row)
}

// GetEndpointProbeByID fetches a single probe by primary key.
func GetEndpointProbeByID(ctx context.Context, db *sql.DB, id int64) (EndpointProbe, error) {
	p, err := scanEndpointProbe(db.QueryRowContext(ctx, sqlGetEndpointProbeByID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointProbe{}, ErrEndpointProbeNotFound
	}
	return p, err
}

// GetEndpointProbeByName fetches a single probe matching LOWER(name).
func GetEndpointProbeByName(ctx context.Context, db *sql.DB, name string) (EndpointProbe, error) {
	p, err := scanEndpointProbe(db.QueryRowContext(ctx, sqlGetEndpointProbeByName, name))
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointProbe{}, ErrEndpointProbeNotFound
	}
	return p, err
}

// UpdateEndpointProbe replaces the writable configuration fields for id.
func UpdateEndpointProbe(ctx context.Context, db *sql.DB, id int64, in EndpointProbeInput) (EndpointProbe, error) {
	row := db.QueryRowContext(
		ctx, sqlUpdateEndpointProbe,
		in.Name, in.ProbeType, in.Target, in.ServerID, in.GroupID,
		in.IntervalSec, in.TimeoutMS, in.HTTPMethod, in.ExpectedStatusMin, in.ExpectedStatusMax,
		in.FollowRedirects, in.TLSVerify, in.TLSWarnDays, in.TLSCritDays, in.SNIServerName,
		in.Enabled, normalizedSecurityAuditMode(in.SecurityAuditMode), id,
	)
	p, err := scanEndpointProbe(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointProbe{}, ErrEndpointProbeNotFound
	}
	return p, err
}

// UpdateEndpointProbeTx replaces the writable configuration fields for id inside tx.
func UpdateEndpointProbeTx(ctx context.Context, tx *sql.Tx, id int64, in EndpointProbeInput) (EndpointProbe, error) {
	row := tx.QueryRowContext(
		ctx, sqlUpdateEndpointProbe,
		in.Name, in.ProbeType, in.Target, in.ServerID, in.GroupID,
		in.IntervalSec, in.TimeoutMS, in.HTTPMethod, in.ExpectedStatusMin, in.ExpectedStatusMax,
		in.FollowRedirects, in.TLSVerify, in.TLSWarnDays, in.TLSCritDays, in.SNIServerName,
		in.Enabled, normalizedSecurityAuditMode(in.SecurityAuditMode), id,
	)
	p, err := scanEndpointProbe(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointProbe{}, ErrEndpointProbeNotFound
	}
	return p, err
}

// SetEndpointProbeEnabledTx updates a probe's enabled flag inside tx.
func SetEndpointProbeEnabledTx(ctx context.Context, tx *sql.Tx, id int64, enabled bool) (EndpointProbe, error) {
	p, err := scanEndpointProbe(tx.QueryRowContext(ctx, sqlSetEndpointProbeEnabled, enabled, id))
	if errors.Is(err, sql.ErrNoRows) {
		return EndpointProbe{}, ErrEndpointProbeNotFound
	}
	return p, err
}

// DeleteEndpointProbe deletes a probe and cascades its historical results.
func DeleteEndpointProbe(ctx context.Context, db *sql.DB, id int64) error {
	res, err := db.ExecContext(ctx, sqlDeleteEndpointProbe, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrEndpointProbeNotFound
	}
	return nil
}

// DeleteEndpointProbeTx deletes a probe and cascades its historical results inside tx.
func DeleteEndpointProbeTx(ctx context.Context, tx *sql.Tx, id int64) error {
	res, err := tx.ExecContext(ctx, sqlDeleteEndpointProbe, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrEndpointProbeNotFound
	}
	return nil
}

// ListEndpointProbesAll returns all endpoint probes for unrestricted callers.
func ListEndpointProbesAll(ctx context.Context, db *sql.DB) ([]EndpointProbe, error) {
	rows, err := db.QueryContext(ctx, sqlListEndpointProbesAll)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectEndpointProbes(rows)
}

// ListEndpointProbesScoped returns only probes linked to serverIDs or groupIDs.
// Global probes (server_id IS NULL AND group_id IS NULL) are never returned.
func ListEndpointProbesScoped(ctx context.Context, db *sql.DB, serverIDs, groupIDs []int64) ([]EndpointProbe, error) {
	if len(serverIDs) == 0 && len(groupIDs) == 0 {
		return []EndpointProbe{}, nil
	}
	if serverIDs == nil {
		serverIDs = []int64{}
	}
	if groupIDs == nil {
		groupIDs = []int64{}
	}
	rows, err := db.QueryContext(ctx, sqlListEndpointProbesScoped, serverIDs, groupIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectEndpointProbes(rows)
}

func collectEndpointProbes(rows *sql.Rows) ([]EndpointProbe, error) {
	out := []EndpointProbe{}
	for rows.Next() {
		p, err := scanEndpointProbe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RecordEndpointProbeResult atomically appends a probe result row, upserts the
// corresponding UTC hourly SLA rollup bucket, and updates the owning probe's
// denormalized last_* snapshot columns.
func RecordEndpointProbeResult(ctx context.Context, db *sql.DB, r EndpointProbeResult) (int64, error) {
	sans := r.TLSSANs
	if sans == nil {
		sans = []string{}
	}
	checkedAt := r.CheckedAt
	if checkedAt.IsZero() {
		checkedAt = time.Now().UTC()
	} else {
		checkedAt = checkedAt.UTC()
	}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var resultID int64
	if err := tx.QueryRowContext(
		ctx, sqlInsertEndpointProbeResult,
		r.ProbeID, r.Status, r.LatencyMS, r.HTTPStatus,
		r.TLSNotBefore, r.TLSNotAfter, r.TLSIssuer, r.TLSSubject,
		sans, r.TLSDaysRemaining, r.ErrorCode, r.ErrorMessage,
		r.InMaintenance, checkedAt,
	).Scan(&resultID); err != nil {
		return 0, err
	}

	bucketStart := checkedAt.Truncate(time.Hour)
	var upInc, degradedInc, downInc, maintInc int
	var latencySum int64
	var latencyCount int
	var maxLatency *int
	if r.InMaintenance {
		maintInc = 1
	} else {
		switch r.Status {
		case "up":
			upInc = 1
		case "degraded":
			degradedInc = 1
		case "down":
			downInc = 1
		}
		lat := r.LatencyMS
		if lat < 0 {
			lat = 0
		}
		latencySum = int64(lat)
		latencyCount = 1
		maxLatency = &lat
	}
	if _, err := tx.ExecContext(
		ctx, sqlUpsertEndpointProbeRollupHourly,
		r.ProbeID, bucketStart,
		upInc, degradedInc, downInc, maintInc,
		latencySum, latencyCount, maxLatency,
	); err != nil {
		return 0, err
	}

	res, err := tx.ExecContext(
		ctx, sqlUpdateEndpointProbeSnapshot,
		r.Status, checkedAt, r.LatencyMS, r.HTTPStatus,
		r.TLSNotAfter, r.ErrorCode, r.ErrorMessage, r.ProbeID,
	)
	if err != nil {
		return 0, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if affected == 0 {
		return 0, ErrEndpointProbeNotFound
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return resultID, nil
}

// ListRecentEndpointProbeResults batch-loads up to limitPerProbe most recent
// results for each probe ID in probeIDs.
func ListRecentEndpointProbeResults(ctx context.Context, db *sql.DB, probeIDs []int64, limitPerProbe int) (map[int64][]EndpointProbeResult, error) {
	out := make(map[int64][]EndpointProbeResult, len(probeIDs))
	if len(probeIDs) == 0 || limitPerProbe <= 0 {
		return out, nil
	}

	rows, err := db.QueryContext(ctx, sqlListRecentEndpointProbeResults, probeIDs, limitPerProbe)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var r EndpointProbeResult
		var httpStatus, tlsDays sql.NullInt32
		var tlsNotBefore, tlsNotAfter sql.NullTime
		if err := rows.Scan(
			&r.ID, &r.ProbeID, &r.Status, &r.LatencyMS, &httpStatus,
			&tlsNotBefore, &tlsNotAfter, &r.TLSIssuer, &r.TLSSubject,
			&r.TLSSANs, &tlsDays, &r.ErrorCode, &r.ErrorMessage,
			&r.InMaintenance, &r.CheckedAt,
		); err != nil {
			return nil, err
		}
		if httpStatus.Valid {
			v := int(httpStatus.Int32)
			r.HTTPStatus = &v
		}
		if tlsDays.Valid {
			v := int(tlsDays.Int32)
			r.TLSDaysRemaining = &v
		}
		if tlsNotBefore.Valid {
			t := tlsNotBefore.Time.UTC()
			r.TLSNotBefore = &t
		}
		if tlsNotAfter.Valid {
			t := tlsNotAfter.Time.UTC()
			r.TLSNotAfter = &t
		}
		if r.TLSSANs == nil {
			r.TLSSANs = []string{}
		}
		r.CheckedAt = r.CheckedAt.UTC()
		out[r.ProbeID] = append(out[r.ProbeID], r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// PruneEndpointProbeResults deletes historical probe results older than retentionDays.
func PruneEndpointProbeResults(ctx context.Context, db *sql.DB, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, fmt.Errorf("retentionDays must be positive, got %d", retentionDays)
	}
	res, err := db.ExecContext(ctx, sqlPruneEndpointProbeResults, retentionDays)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneEndpointProbeRollups deletes hourly rollup buckets older than retentionDays.
func PruneEndpointProbeRollups(ctx context.Context, db *sql.DB, retentionDays int) (int64, error) {
	if retentionDays <= 0 {
		return 0, fmt.Errorf("retentionDays must be positive, got %d", retentionDays)
	}
	res, err := db.ExecContext(ctx, sqlPruneEndpointProbeRollups, retentionDays)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func computeProbeSLAWindow(total, up, degraded, down, maint int, latencySum int64, latencyCount int, maxLatency sql.NullInt32) EndpointProbeSLAWindow {
	w := EndpointProbeSLAWindow{
		TotalChecks:       total,
		UpChecks:          up,
		DegradedChecks:    degraded,
		DownChecks:        down,
		MaintenanceChecks: maint,
	}
	effective := up + degraded + down
	if effective > 0 {
		pct := (float64(up+degraded) / float64(effective)) * 100.0
		pct = math.Round(pct*100) / 100
		w.UptimePct = &pct
	}
	if latencyCount > 0 {
		avg := int(math.Round(float64(latencySum) / float64(latencyCount)))
		w.AvgLatencyMS = &avg
	}
	if maxLatency.Valid {
		v := int(maxLatency.Int32)
		w.MaxLatencyMS = &v
	}
	return w
}

// GetEndpointProbeSLASummaries batch-computes 24h (raw results) and 7d/30d
// (hourly rollups) SLA summaries for probeIDs without N+1 queries.
func GetEndpointProbeSLASummaries(ctx context.Context, db *sql.DB, probeIDs []int64, now time.Time) (map[int64]EndpointProbeSLASummary, error) {
	out := make(map[int64]EndpointProbeSLASummary, len(probeIDs))
	if len(probeIDs) == 0 {
		return out, nil
	}
	nowUTC := now.UTC()
	since24h := nowUTC.Add(-24 * time.Hour)
	since7d := nowUTC.Add(-7 * 24 * time.Hour).Truncate(time.Hour)
	since30d := nowUTC.Add(-30 * 24 * time.Hour).Truncate(time.Hour)
	untilBucket := nowUTC.Truncate(time.Hour)

	rawRows, err := db.QueryContext(ctx, sqlBatchProbeSLA24hRaw, probeIDs, since24h, nowUTC)
	if err != nil {
		return nil, err
	}
	defer rawRows.Close()

	for rawRows.Next() {
		var probeID int64
		var total, up, degraded, down, maint, latCount int
		var latSum int64
		var maxLat sql.NullInt32
		if err := rawRows.Scan(&probeID, &total, &up, &degraded, &down, &maint, &latSum, &latCount, &maxLat); err != nil {
			return nil, err
		}
		summary := out[probeID]
		summary.Window24h = computeProbeSLAWindow(total, up, degraded, down, maint, latSum, latCount, maxLat)
		out[probeID] = summary
	}
	if err := rawRows.Err(); err != nil {
		return nil, err
	}

	rollupRows, err := db.QueryContext(ctx, sqlBatchProbeSLARollups7d30d, probeIDs, since30d, since7d, untilBucket)
	if err != nil {
		return nil, err
	}
	defer rollupRows.Close()

	for rollupRows.Next() {
		var probeID int64
		var total7, up7, deg7, down7, maint7, latCnt7 int
		var latSum7 int64
		var maxLat7 sql.NullInt32
		var total30, up30, deg30, down30, maint30, latCnt30 int
		var latSum30 int64
		var maxLat30 sql.NullInt32
		if err := rollupRows.Scan(
			&probeID,
			&total7, &up7, &deg7, &down7, &maint7, &latSum7, &latCnt7, &maxLat7,
			&total30, &up30, &deg30, &down30, &maint30, &latSum30, &latCnt30, &maxLat30,
		); err != nil {
			return nil, err
		}
		summary := out[probeID]
		summary.Window7d = computeProbeSLAWindow(total7, up7, deg7, down7, maint7, latSum7, latCnt7, maxLat7)
		summary.Window30d = computeProbeSLAWindow(total30, up30, deg30, down30, maint30, latSum30, latCnt30, maxLat30)
		out[probeID] = summary
	}
	if err := rollupRows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListEndpointProbeHourlyRollups returns ordered UTC hourly rollup buckets for
// probeID within [since, until].
func ListEndpointProbeHourlyRollups(ctx context.Context, db *sql.DB, probeID int64, since, until time.Time) ([]EndpointProbeHourlyBucket, error) {
	rows, err := db.QueryContext(
		ctx, sqlListEndpointProbeHourlyRollups,
		probeID, since.UTC().Truncate(time.Hour), until.UTC().Truncate(time.Hour),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]EndpointProbeHourlyBucket, 0)
	for rows.Next() {
		var bucketStart time.Time
		var total, up, degraded, down, maint, latCount int
		var latSum int64
		var maxLat sql.NullInt32
		if err := rows.Scan(&bucketStart, &total, &up, &degraded, &down, &maint, &latSum, &latCount, &maxLat); err != nil {
			return nil, err
		}
		w := computeProbeSLAWindow(total, up, degraded, down, maint, latSum, latCount, maxLat)
		out = append(out, EndpointProbeHourlyBucket{
			BucketStart:       bucketStart.UTC(),
			TotalChecks:       w.TotalChecks,
			UpChecks:          w.UpChecks,
			DegradedChecks:    w.DegradedChecks,
			DownChecks:        w.DownChecks,
			MaintenanceChecks: w.MaintenanceChecks,
			UptimePct:         w.UptimePct,
			AvgLatencyMS:      w.AvgLatencyMS,
			MaxLatencyMS:      w.MaxLatencyMS,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// ListDueEndpointProbes returns up to limit enabled probes due at or before now.
func ListDueEndpointProbes(ctx context.Context, db *sql.DB, now time.Time, limit int) ([]EndpointProbe, error) {
	if limit <= 0 {
		return []EndpointProbe{}, nil
	}
	rows, err := db.QueryContext(ctx, sqlListDueEndpointProbes, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return collectEndpointProbes(rows)
}
