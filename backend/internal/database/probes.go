package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrEndpointProbeNotFound is returned when a requested endpoint probe does not exist.
var ErrEndpointProbeNotFound = errors.New("endpoint probe not found")

// EndpointProbe mirrors a row in endpoint_probes.
type EndpointProbe struct {
	ID                int64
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
	LastStatus        string
	LastCheckedAt     *time.Time
	LastLatencyMS     *int
	LastHTTPStatus    *int
	LastTLSNotAfter   *time.Time
	LastErrorCode     string
	LastErrorMessage  string
	CreatedAt         time.Time
	UpdatedAt         time.Time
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
	CheckedAt        time.Time
}

const sqlCreateEndpointProbe = `
	INSERT INTO endpoint_probes (
		name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, created_at, updated_at
	) VALUES (
		$1, $2, $3, $4, $5,
		$6, $7, $8, $9, $10,
		$11, $12, $13, $14, $15,
		$16, NOW(), NOW()
	)
	RETURNING
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at`

const sqlGetEndpointProbeByID = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at
	FROM endpoint_probes
	WHERE id = $1`

const sqlGetEndpointProbeByName = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at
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
		updated_at = NOW()
	WHERE id = $17
	RETURNING
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at`

const sqlDeleteEndpointProbe = `DELETE FROM endpoint_probes WHERE id = $1`

const sqlListEndpointProbesAll = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at
	FROM endpoint_probes
	ORDER BY LOWER(name), id`

const sqlListEndpointProbesScoped = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at
	FROM endpoint_probes
	WHERE server_id = ANY($1) OR group_id = ANY($2)
	ORDER BY LOWER(name), id`

const sqlInsertEndpointProbeResult = `
	INSERT INTO endpoint_probe_results (
		probe_id, status, latency_ms, http_status,
		tls_not_before, tls_not_after, tls_issuer, tls_subject,
		tls_sans, tls_days_remaining, error_code, error_message, checked_at
	) VALUES (
		$1, $2, $3, $4,
		$5, $6, $7, $8,
		$9, $10, $11, $12, $13
	)
	RETURNING id`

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
		id, probe_id, status, latency_ms, http_status,
		tls_not_before, tls_not_after, tls_issuer, tls_subject,
		tls_sans, tls_days_remaining, error_code, error_message, checked_at
	FROM (
		SELECT
			id, probe_id, status, latency_ms, http_status,
			tls_not_before, tls_not_after, tls_issuer, tls_subject,
			tls_sans, tls_days_remaining, error_code, error_message, checked_at,
			ROW_NUMBER() OVER (PARTITION BY probe_id ORDER BY checked_at DESC, id DESC) AS rn
		FROM endpoint_probe_results
		WHERE probe_id = ANY($1)
	) ranked
	WHERE rn <= $2
	ORDER BY probe_id, checked_at DESC, id DESC`

const sqlPruneEndpointProbeResults = `
	DELETE FROM endpoint_probe_results
	WHERE checked_at < NOW() - make_interval(days => $1)`

const sqlListDueEndpointProbes = `
	SELECT
		id, name, probe_type, target, server_id, group_id,
		interval_sec, timeout_ms, http_method, expected_status_min, expected_status_max,
		follow_redirects, tls_verify, tls_warn_days, tls_crit_days, sni_server_name,
		enabled, last_status, last_checked_at, last_latency_ms, last_http_status,
		last_tls_not_after, last_error_code, last_error_message, created_at, updated_at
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

	err := row.Scan(
		&p.ID, &p.Name, &p.ProbeType, &p.Target, &serverID, &groupID,
		&p.IntervalSec, &p.TimeoutMS, &p.HTTPMethod, &p.ExpectedStatusMin, &p.ExpectedStatusMax,
		&p.FollowRedirects, &p.TLSVerify, &p.TLSWarnDays, &p.TLSCritDays, &p.SNIServerName,
		&p.Enabled, &p.LastStatus, &lastCheckedAt, &lastLatencyMS, &lastHTTPStatus,
		&lastTLSNotAfter, &p.LastErrorCode, &p.LastErrorMessage, &p.CreatedAt, &p.UpdatedAt,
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
	p.CreatedAt = p.CreatedAt.UTC()
	p.UpdatedAt = p.UpdatedAt.UTC()
	return p, nil
}

// CreateEndpointProbe inserts a new endpoint probe configuration.
func CreateEndpointProbe(ctx context.Context, db *sql.DB, in EndpointProbeInput) (EndpointProbe, error) {
	row := db.QueryRowContext(
		ctx, sqlCreateEndpointProbe,
		in.Name, in.ProbeType, in.Target, in.ServerID, in.GroupID,
		in.IntervalSec, in.TimeoutMS, in.HTTPMethod, in.ExpectedStatusMin, in.ExpectedStatusMax,
		in.FollowRedirects, in.TLSVerify, in.TLSWarnDays, in.TLSCritDays, in.SNIServerName,
		in.Enabled,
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
		in.Enabled,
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
		in.Enabled, id,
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
		in.Enabled, id,
	)
	p, err := scanEndpointProbe(row)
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

// RecordEndpointProbeResult atomically appends a probe result row and updates
// the owning probe's denormalized last_* snapshot columns.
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
		sans, r.TLSDaysRemaining, r.ErrorCode, r.ErrorMessage, checkedAt,
	).Scan(&resultID); err != nil {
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
			&r.TLSSANs, &tlsDays, &r.ErrorCode, &r.ErrorMessage, &r.CheckedAt,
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
