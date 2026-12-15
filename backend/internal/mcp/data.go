package mcp

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"suar/internal/audit"
	"suar/internal/auth"
)

const (
	maxStringFilterRunes  = 128
	maxMetricsPointsLimit = 120
	maxEnergySampleGap    = 15 * time.Minute
)

// ServerIDArg strictly decodes a positive integer server ID from either a JSON
// integer or a purely numeric string, rejecting path-like or non-numeric input.
type ServerIDArg int64

func (s *ServerIDArg) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return fmt.Errorf("%w: server_id must be a positive integer", ErrInvalidInput)
	}
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return fmt.Errorf("%w: invalid server_id", ErrInvalidInput)
		}
		if raw == "" || len(raw) > 20 {
			return fmt.Errorf("%w: invalid server_id", ErrInvalidInput)
		}
		for i := 0; i < len(raw); i++ {
			if raw[i] < '0' || raw[i] > '9' {
				return fmt.Errorf("%w: server_id must contain digits only", ErrInvalidInput)
			}
		}
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
		}
		*s = ServerIDArg(id)
		return nil
	}

	// Reject floats/booleans/objects/arrays: require pure integer digits.
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return fmt.Errorf("%w: server_id must be a positive integer", ErrInvalidInput)
		}
	}
	id, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil || id <= 0 {
		return fmt.Errorf("%w: server_id must be positive", ErrInvalidInput)
	}
	*s = ServerIDArg(id)
	return nil
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("%w: arguments must be a JSON object", ErrInvalidInput)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: invalid arguments: %v", ErrInvalidInput, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("%w: trailing data in arguments", ErrInvalidInput)
	}
	return nil
}

func validateSafeFilterString(field, val string) (string, error) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", nil
	}
	if utf8.RuneCountInString(trimmed) > maxStringFilterRunes {
		return "", fmt.Errorf("%w: %s exceeds %d characters", ErrInvalidInput, field, maxStringFilterRunes)
	}
	if strings.Contains(trimmed, "/") || strings.Contains(trimmed, `\`) || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: %s contains disallowed path characters", ErrInvalidInput, field)
	}
	return trimmed, nil
}

func (s *Service) withReadTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("begin mcp read tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit mcp read tx: %w", err)
	}
	return nil
}

func checkServerAccessTx(ctx context.Context, tx *sql.Tx, filter auth.AccessScopeFilter, serverID int64) error {
	if serverID <= 0 {
		return fmt.Errorf("%w: invalid server_id", ErrInvalidInput)
	}
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM servers WHERE id = $1`, serverID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		if !filter.Unrestricted {
			return ErrForbidden
		}
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check server existence: %w", err)
	}
	if filter.Unrestricted {
		return nil
	}
	if filter.IsEmpty() {
		return ErrForbidden
	}
	clause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 2)
	args := append([]any{serverID}, scopeArgs...)
	var allowed int
	err = tx.QueryRowContext(ctx, `SELECT 1 FROM servers s WHERE s.id = $1 AND `+clause, args...).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return fmt.Errorf("check server scope: %w", err)
	}
	return nil
}

func loadServerGroupsTagsTx(ctx context.Context, tx *sql.Tx, serverIDs []int64) (map[int64][]string, map[int64][]string, error) {
	groups := make(map[int64][]string, len(serverIDs))
	tags := make(map[int64][]string, len(serverIDs))
	if len(serverIDs) == 0 {
		return groups, tags, nil
	}

	gRows, err := tx.QueryContext(ctx, `
		SELECT sgm.server_id, sg.name
		FROM server_group_members sgm
		JOIN server_groups sg ON sg.id = sgm.group_id
		WHERE sgm.server_id = ANY($1)
		ORDER BY LOWER(sg.name) ASC, sg.id ASC`, serverIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("load server groups: %w", err)
	}
	defer gRows.Close()
	for gRows.Next() {
		var sid int64
		var name string
		if err := gRows.Scan(&sid, &name); err != nil {
			return nil, nil, err
		}
		groups[sid] = append(groups[sid], name)
	}
	if err := gRows.Err(); err != nil {
		return nil, nil, err
	}

	tRows, err := tx.QueryContext(ctx, `
		SELECT stm.server_id, st.name
		FROM server_tag_members stm
		JOIN server_tags st ON st.id = stm.tag_id
		WHERE stm.server_id = ANY($1)
		ORDER BY LOWER(st.name) ASC, st.id ASC`, serverIDs)
	if err != nil {
		return nil, nil, fmt.Errorf("load server tags: %w", err)
	}
	defer tRows.Close()
	for tRows.Next() {
		var sid int64
		var name string
		if err := tRows.Scan(&sid, &name); err != nil {
			return nil, nil, err
		}
		tags[sid] = append(tags[sid], name)
	}
	return groups, tags, tRows.Err()
}

func queryEnergyForServersTx(ctx context.Context, tx *sql.Tx, serverIDs []int64, from, to time.Time) (map[int64]*float64, error) {
	out := make(map[int64]*float64, len(serverIDs))
	if len(serverIDs) == 0 {
		return out, nil
	}
	maxGapSec := maxEnergySampleGap.Seconds()
	rows, err := tx.QueryContext(ctx, `
		WITH windowed AS (
			SELECT
				server_id,
				sampled_at,
				power_watts,
				LAG(sampled_at) OVER (PARTITION BY server_id ORDER BY sampled_at ASC, id ASC) AS prev_at
			FROM server_metric_samples
			WHERE server_id = ANY($1)
			  AND sampled_at >= $2
			  AND sampled_at <= $3
		)
		SELECT
			server_id,
			COUNT(power_watts) FILTER (WHERE power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $4) / 3600000.0
				ELSE 0 END
			), 0)
		FROM windowed
		GROUP BY server_id`,
		serverIDs, from.UTC(), to.UTC(), maxGapSec,
	)
	if err != nil {
		return nil, fmt.Errorf("query energy kwh: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sid, count int64
		var kwh float64
		if err := rows.Scan(&sid, &count, &kwh); err != nil {
			return nil, err
		}
		if count > 0 {
			rounded := math.Round(kwh*10000) / 10000
			out[sid] = &rounded
		}
	}
	return out, rows.Err()
}

func extractDiskUsedPercent(rawDisk sql.NullString) *float64 {
	if !rawDisk.Valid || strings.TrimSpace(rawDisk.String) == "" {
		return nil
	}
	var disk struct {
		Root *struct {
			UsedPercent float64 `json:"usedPercent"`
		} `json:"root"`
		Primary *struct {
			UsedPercent float64 `json:"usedPercent"`
		} `json:"primary"`
	}
	if err := json.Unmarshal([]byte(rawDisk.String), &disk); err != nil {
		return nil
	}
	if disk.Primary != nil {
		v := disk.Primary.UsedPercent
		return &v
	}
	if disk.Root != nil {
		v := disk.Root.UsedPercent
		return &v
	}
	return nil
}

func nullStrPtr(v sql.NullString) *string {
	if !v.Valid || v.String == "" {
		return nil
	}
	s := v.String
	return &s
}

func nullInt64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func nullIntPtr(v sql.NullInt64) *int {
	if !v.Valid {
		return nil
	}
	n := int(v.Int64)
	return &n
}

func nullFloat64Ptr(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	f := v.Float64
	return &f
}

func nullBoolPtr(v sql.NullBool) *bool {
	if !v.Valid {
		return nil
	}
	b := v.Bool
	return &b
}

func nullTimeISO(v sql.NullTime) *string {
	if !v.Valid {
		return nil
	}
	s := v.Time.UTC().Format(time.RFC3339)
	return &s
}

func (s *Service) listAuditEventsReadOnly(ctx context.Context, action, source string, limit int) (audit.QueryResult, error) {
	store := audit.NewStore(s.db)
	return store.ListEvents(ctx, audit.QueryParams{
		Action:   action,
		Source:   source,
		Page:     1,
		PageSize: limit,
	})
}
