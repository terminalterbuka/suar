// Fleet SQL. Every method takes a dbExecer so the caller owns the read
// transaction; no method reaches for s.db directly.
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"suar/internal/auth"
)

// fleetColumns deliberately excludes credential_ciphertext and raw host_key.
const fleetColumns = `s.id, s.name, s.hostname, s.port, s.username, s.auth_method,
	CASE WHEN s.host_key IS NULL OR s.host_key = '' THEN 'untrusted' ELSE 'trusted' END,
	s.status,
	COALESCE(NULLIF(m.os_name, ''), NULLIF(s.os, '')),
	COALESCE(NULLIF(m.architecture, ''), NULLIF(s.architecture, '')),
	COALESCE(NULLIF(m.detected_hostname, ''), NULLIF(s.remote_hostname, '')),
	m.server_id, m.operational_status, m.checked_at, m.last_success_at,
	m.latency_ms, m.cpu_percent, m.memory_used_percent, m.load_1,
	m.memory_total_bytes, m.memory_available_bytes, m.uptime_seconds,
	m.load_5, m.load_15, m.disk_data, m.error_code,
	m.pending_updates, m.security_updates, m.reboot_required, m.package_manager,
	m.power_watts, m.power_source, s.power_mode, s.idle_watts, s.max_watts,
	m.temp_cpu_c, m.temp_max_c,
	s.jump_host_id, jh.name, s.hidden_from_fleet`

const fleetFrom = ` FROM servers s LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id LEFT JOIN servers jh ON jh.id = s.jump_host_id`

func escapeLike(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func fleetWhere(ctx context.Context, q FleetQuery, cutoff time.Time, startIdx int) (string, []any) {
	clauses := make([]string, 0, 7)
	args := make([]any, 0, 10)
	idx := startIdx
	nextParam := func(v any) string {
		args = append(args, v)
		p := fmt.Sprintf("$%d", idx)
		idx++
		return p
	}
	if filter := auth.ScopeFilterFrom(ctx); !filter.Unrestricted {
		clause, scopeArgs, nextIdx := auth.SQLServerScopeClause("s", filter, idx)
		if clause != "" {
			clauses = append(clauses, clause)
			args = append(args, scopeArgs...)
			idx = nextIdx
		}
	}
	if q.Q != "" {
		pattern := "%" + escapeLike(q.Q) + "%"
		p := nextParam(pattern)
		clauses = append(clauses, fmt.Sprintf(
			`(s.name ILIKE %s ESCAPE '\' OR s.hostname ILIKE %s ESCAPE '\' OR s.username ILIKE %s ESCAPE '\' OR COALESCE(s.remote_hostname, '') ILIKE %s ESCAPE '\' OR COALESCE(m.detected_hostname, '') ILIKE %s ESCAPE '\')`,
			p, p, p, p, p,
		))
	}
	if q.GroupID > 0 {
		clauses = append(clauses, fmt.Sprintf(`EXISTS (SELECT 1 FROM server_group_members gm WHERE gm.server_id = s.id AND gm.group_id = %s)`, nextParam(q.GroupID)))
	}
	if q.TagID > 0 {
		clauses = append(clauses, fmt.Sprintf(`EXISTS (SELECT 1 FROM server_tag_members tm WHERE tm.server_id = s.id AND tm.tag_id = %s)`, nextParam(q.TagID)))
	}
	if q.Health != HealthAll {
		clauses = append(clauses, fmt.Sprintf(`COALESCE(m.operational_status, 'unknown') = %s`, nextParam(q.Health)))
	}
	switch q.Freshness {
	case string(FreshnessStale):
		clauses = append(clauses, fmt.Sprintf(`(m.server_id IS NOT NULL AND m.checked_at IS NOT NULL AND m.checked_at <= %s)`, nextParam(cutoff.UTC())))
	case string(FreshnessFresh):
		clauses = append(clauses, fmt.Sprintf(`(m.server_id IS NOT NULL AND m.checked_at IS NOT NULL AND m.checked_at > %s)`, nextParam(cutoff.UTC())))
	case string(FreshnessUnknown):
		clauses = append(clauses, `(m.server_id IS NULL OR m.checked_at IS NULL)`)
	}
	return strings.Join(clauses, " AND "), args
}

func fleetOrderBy(q FleetQuery) string {
	dir := "ASC"
	if q.Dir == DirDesc {
		dir = "DESC"
	}
	switch q.Sort {
	case SortID:
		return "s.id " + dir
	case SortHealth:
		return `CASE COALESCE(m.operational_status, 'unknown') WHEN 'online' THEN 0 WHEN 'degraded' THEN 1 WHEN 'offline' THEN 2 ELSE 3 END ` + dir + `, s.id ASC`
	case SortCheckedAt:
		return `(m.checked_at IS NULL) ASC, m.checked_at ` + dir + `, s.id ASC`
	default:
		return NaturalSortExpr("s.name") + ` ` + dir + `, LOWER(s.name) ` + dir + `, s.id ASC`
	}
}

func stringPtr(v sql.NullString) *string {
	if !v.Valid || v.String == "" {
		return nil
	}
	s := v.String
	return &s
}

func int64Ptr(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

func float64Ptr(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	f := v.Float64
	return &f
}

func nullTimeToPtr(v sql.NullTime) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

func scanFleetRow(row interface{ Scan(...any) error }, now time.Time, staleAfter time.Duration) (FleetRow, error) {
	var r FleetRow
	var hostKeyStatus string
	var osName, arch, remote sql.NullString
	var snapshotID sql.NullInt64
	var checked, lastSuccess sql.NullTime
	var health, disk, errorCode sql.NullString
	var latency sql.NullInt64
	var memoryTotal, memoryAvailable, uptime sql.NullInt64
	var cpu, memoryUsed, load1, load5, load15 sql.NullFloat64
	var pendingUpdates, securityUpdates sql.NullInt64
	var rebootRequired sql.NullBool
	var packageManager sql.NullString
	var powerWatts, idleWatts, maxWatts sql.NullFloat64
	var powerSource sql.NullString
	var tempCPUC, tempMaxC sql.NullFloat64
	var jumpHostID sql.NullInt64
	var jumpHostName sql.NullString

	err := row.Scan(&r.ID, &r.Name, &r.Hostname, &r.Port, &r.Username, &r.AuthMethod,
		&hostKeyStatus, &r.Status, &osName, &arch, &remote,
		&snapshotID, &health, &checked, &lastSuccess,
		&latency, &cpu, &memoryUsed, &load1,
		&memoryTotal, &memoryAvailable, &uptime, &load5, &load15,
		&disk, &errorCode,
		&pendingUpdates, &securityUpdates, &rebootRequired, &packageManager,
		&powerWatts, &powerSource, &r.PowerMode, &idleWatts, &maxWatts,
		&tempCPUC, &tempMaxC,
		&jumpHostID, &jumpHostName, &r.HiddenFromFleet)
	if err != nil {
		return FleetRow{}, err
	}

	r.HostKeyStatus = hostKeyStatus
	r.OS = stringPtr(osName)
	r.Architecture = stringPtr(arch)
	r.RemoteHostname = stringPtr(remote)
	r.Health = HealthUnknown
	if health.Valid && health.String != "" {
		r.Health = health.String
	}
	r.CheckedAt = nullTimeToPtr(checked)
	r.LastSuccessAt = nullTimeToPtr(lastSuccess)
	r.LatencyMS = int64Ptr(latency)
	r.CPUPercent = float64Ptr(cpu)
	r.MemoryUsedPercent = float64Ptr(memoryUsed)
	r.Load1 = float64Ptr(load1)
	r.PendingUpdates = intPtrFromNullInt64(pendingUpdates)
	r.SecurityUpdates = intPtrFromNullInt64(securityUpdates)
	r.RebootRequired = boolPtrFromNullBool(rebootRequired)
	r.PackageManager = stringPtr(packageManager)
	r.PowerWatts = float64Ptr(powerWatts)
	r.PowerSource = stringPtr(powerSource)
	r.IdleWatts = float64Ptr(idleWatts)
	r.MaxWatts = float64Ptr(maxWatts)
	r.TempCPUC = float64Ptr(tempCPUC)
	r.TempMaxC = float64Ptr(tempMaxC)
	if jumpHostID.Valid {
		id := jumpHostID.Int64
		r.JumpHostID = &id
	}
	r.JumpHostName = stringPtr(jumpHostName)
	r.ErrorCode = stringPtr(errorCode)

	if snapshotID.Valid {
		r.Snapshot = &MonitoringSnapshot{
			CheckedAt: r.CheckedAt, LastSuccessAt: r.LastSuccessAt,
			LatencyMS: int64Ptr(latency), CPUPercent: float64Ptr(cpu),
			MemoryTotalBytes: int64Ptr(memoryTotal), MemoryAvailableBytes: int64Ptr(memoryAvailable),
			MemoryUsedPercent: float64Ptr(memoryUsed), UptimeSeconds: int64Ptr(uptime),
			Load1: float64Ptr(load1), Load5: float64Ptr(load5), Load15: float64Ptr(load15),
			PendingUpdates: r.PendingUpdates, SecurityUpdates: r.SecurityUpdates,
			RebootRequired: r.RebootRequired, PackageManager: r.PackageManager,
			PowerWatts: r.PowerWatts, PowerSource: r.PowerSource,
			TempCPUC: r.TempCPUC, TempMaxC: r.TempMaxC,
		}
	}
	r.Freshness = FreshnessOf(r.Snapshot, now, staleAfter)
	if disk.Valid && disk.String != "" {
		var data DiskData
		if err := json.Unmarshal([]byte(disk.String), &data); err != nil {
			return FleetRow{}, err
		}
		if r.Snapshot != nil {
			r.Snapshot.DiskData = &data
		}
		// Report the primary persistent capacity when the snapshot provides
		// it; legacy snapshots only carry Root, so fall back to that field
		// instead of changing their historical meaning.
		disk := data.Primary
		if disk == nil {
			disk = data.Root
		}
		if disk != nil {
			used := disk.UsedPercent
			r.DiskUsedPercent = &used
		}
	}
	return r, nil
}

func (s *Store) CountFleet(ctx context.Context, exec dbExecer, q FleetQuery, cutoff time.Time) (int64, error) {
	where, args := fleetWhere(ctx, q, cutoff, 1)
	query := `SELECT COUNT(*)` + fleetFrom
	if where != "" {
		query += ` WHERE ` + where
	}
	var n int64
	err := exec.QueryRowContext(ctx, query, args...).Scan(&n)
	return n, err
}

func (s *Store) SummarizeFleet(ctx context.Context, exec dbExecer, q FleetQuery, cutoff time.Time) (FleetSummary, error) {
	where, args := fleetWhere(ctx, q, cutoff, 2)
	query := `SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN COALESCE(m.operational_status, 'unknown') = 'online' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN COALESCE(m.operational_status, 'unknown') = 'degraded' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN COALESCE(m.operational_status, 'unknown') = 'offline' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN COALESCE(m.operational_status, 'unknown') = 'unknown' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN m.server_id IS NOT NULL AND m.checked_at IS NOT NULL AND m.checked_at <= $1 THEN 1 ELSE 0 END), 0),
		COUNT(CASE WHEN COALESCE(m.operational_status, 'unknown') IN ('online', 'degraded') AND m.power_watts IS NOT NULL THEN 1 END),
		COALESCE(SUM(CASE WHEN COALESCE(m.operational_status, 'unknown') IN ('online', 'degraded') AND m.power_watts IS NOT NULL THEN m.power_watts ELSE 0 END), 0)` + fleetFrom
	if where != "" {
		query += ` WHERE ` + where
	}
	values := append([]any{cutoff.UTC()}, args...)
	var sum FleetSummary
	var powerCount int64
	var powerSum float64
	err := exec.QueryRowContext(ctx, query, values...).Scan(
		&sum.Total, &sum.Online, &sum.Degraded, &sum.Offline, &sum.Unknown, &sum.Stale,
		&powerCount, &powerSum)
	if err != nil {
		return sum, err
	}
	if powerCount > 0 {
		rounded := math.Round(powerSum*10) / 10
		sum.TotalPowerWatts = &rounded
	}
	return sum, nil
}

func (s *Store) SummarizeFleetEnergy(ctx context.Context, exec dbExecer, q FleetQuery, cutoff, now time.Time) (kwh24h, kwh7d, kwh30d *float64, err error) {
	nowUTC := now.UTC()
	cutoff30d := nowUTC.Add(-30 * 24 * time.Hour)
	cutoff7d := nowUTC.Add(-7 * 24 * time.Hour)
	cutoff24h := nowUTC.Add(-24 * time.Hour)
	maxGapSec := maxEnergySampleGap.Seconds()

	// Parameters $1..$5 are fixed time/gap args; fleetWhere starts at $6.
	where, args := fleetWhere(ctx, q, cutoff, 6)
	matchingSQL := `SELECT s.id` + fleetFrom
	if where != "" {
		matchingSQL += ` WHERE ` + where
	}
	query := `WITH matching AS (` + matchingSQL + `),
		windowed AS (
			SELECT
				sm.server_id,
				sm.sampled_at,
				sm.power_watts,
				LAG(sm.sampled_at) OVER (PARTITION BY sm.server_id ORDER BY sm.sampled_at ASC, sm.id ASC) AS prev_at
			FROM server_metric_samples sm
			JOIN matching ON matching.id = sm.server_id
			WHERE sm.sampled_at >= $1
			  AND sm.sampled_at <= $2
		)
		SELECT
			COUNT(power_watts) FILTER (WHERE sampled_at >= $3 AND power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN sampled_at >= $3 AND power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $5) / 3600000.0
				ELSE 0 END
			), 0),
			COUNT(power_watts) FILTER (WHERE sampled_at >= $4 AND power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN sampled_at >= $4 AND power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $5) / 3600000.0
				ELSE 0 END
			), 0),
			COUNT(power_watts) FILTER (WHERE power_watts IS NOT NULL),
			COALESCE(SUM(
				CASE WHEN power_watts IS NOT NULL AND prev_at IS NOT NULL THEN
					GREATEST(power_watts, 0) * LEAST(GREATEST(EXTRACT(EPOCH FROM (sampled_at - prev_at)), 0), $5) / 3600000.0
				ELSE 0 END
			), 0)
		FROM windowed`

	values := append([]any{cutoff30d, nowUTC, cutoff24h, cutoff7d, maxGapSec}, args...)
	var c24, c7, c30 int64
	var s24, s7, s30 float64
	if err := exec.QueryRowContext(ctx, query, values...).Scan(&c24, &s24, &c7, &s7, &c30, &s30); err != nil {
		return nil, nil, nil, fmt.Errorf("summarize fleet energy: %w", err)
	}
	return roundKWhPtr(s24, c24), roundKWhPtr(s7, c7), roundKWhPtr(s30, c30), nil
}

func (s *Store) LoadFleetEnergy(ctx context.Context, exec dbExecer, rows []FleetRow, now time.Time) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]int64, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
	}
	summaries, err := queryEnergySummariesExec(ctx, exec, ids, now)
	if err != nil {
		return err
	}
	for i := range rows {
		if e, ok := summaries[rows[i].ID]; ok {
			rows[i].EnergyKWh24h = e.KWh24h
			rows[i].EnergyKWh7d = e.KWh7d
			rows[i].EnergyKWh30d = e.KWh30d
		}
	}
	return nil
}

func (s *Store) ListFleet(ctx context.Context, exec dbExecer, q FleetQuery, cutoff time.Time, now time.Time, staleAfter time.Duration) ([]FleetRow, error) {
	where, args := fleetWhere(ctx, q, cutoff, 1)
	query := `SELECT ` + fleetColumns + fleetFrom
	if where != "" {
		query += ` WHERE ` + where
	}
	limitIdx := len(args) + 1
	offsetIdx := len(args) + 2
	query += fmt.Sprintf(` ORDER BY %s LIMIT $%d OFFSET $%d`, fleetOrderBy(q), limitIdx, offsetIdx)
	args = append(args, q.PageSize, (q.Page-1)*q.PageSize)
	rows, err := exec.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FleetRow{}
	for rows.Next() {
		row, err := scanFleetRow(rows, now, staleAfter)
		if err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// LoadFleetMemberships fills group and tag names for one page in two queries.
func (s *Store) LoadFleetMemberships(ctx context.Context, exec dbExecer, rows []FleetRow) error {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]any, len(rows))
	placeholders := make([]string, len(rows))
	byID := make(map[int64]*FleetRow, len(rows))
	for i := range rows {
		ids[i] = rows[i].ID
		placeholders[i] = fmt.Sprintf("$%d", i+1)
		rows[i].Groups = []OrgRef{}
		rows[i].Tags = []OrgRef{}
		byID[rows[i].ID] = &rows[i]
	}
	inClause := strings.Join(placeholders, ",")
	query := `SELECT gm.server_id, g.id, g.name FROM server_group_members gm
		JOIN server_groups g ON g.id = gm.group_id
		WHERE gm.server_id IN (` + inClause + `) ORDER BY gm.server_id, g.name_key, g.id`
	if err := s.scanOrgRefs(ctx, exec, query, ids, func(serverID int64, ref OrgRef) {
		byID[serverID].Groups = append(byID[serverID].Groups, ref)
	}); err != nil {
		return err
	}
	query = `SELECT tm.server_id, t.id, t.name FROM server_tag_members tm
		JOIN server_tags t ON t.id = tm.tag_id
		WHERE tm.server_id IN (` + inClause + `) ORDER BY tm.server_id, t.name_key, t.id`
	return s.scanOrgRefs(ctx, exec, query, ids, func(serverID int64, ref OrgRef) {
		byID[serverID].Tags = append(byID[serverID].Tags, ref)
	})
}

const (
	sqlLoadFleetHeartbeatsUnrestricted = `
		SELECT h.server_id, h.sampled_at, h.status
		FROM (SELECT DISTINCT id FROM unnest($1::bigint[]) AS u(id)) AS ids
		CROSS JOIN LATERAL (
			SELECT m.server_id, m.id, m.sampled_at, m.status
			FROM server_metric_samples m
			WHERE m.server_id = ids.id
			ORDER BY m.sampled_at DESC, m.id DESC
			LIMIT $2
		) AS h
		ORDER BY h.server_id ASC, h.sampled_at ASC, h.id ASC`

	sqlLoadFleetHeartbeatsScoped = `
		SELECT h.server_id, h.sampled_at, h.status
		FROM (
			SELECT DISTINCT s.id
			FROM unnest($1::bigint[]) AS u(id)
			JOIN servers s ON s.id = u.id
			WHERE EXISTS (
				SELECT 1 FROM server_group_members gm
				WHERE gm.server_id = s.id AND gm.group_id = ANY($3::bigint[])
			)
			OR EXISTS (
				SELECT 1 FROM server_tag_members tm
				WHERE tm.server_id = s.id AND tm.tag_id = ANY($4::bigint[])
			)
		) AS ids
		CROSS JOIN LATERAL (
			SELECT m.server_id, m.id, m.sampled_at, m.status
			FROM server_metric_samples m
			WHERE m.server_id = ids.id
			ORDER BY m.sampled_at DESC, m.id DESC
			LIMIT $2
		) AS h
		ORDER BY h.server_id ASC, h.sampled_at ASC, h.id ASC`
)

// LoadFleetHeartbeats loads up to FleetHeartbeatLimit most recent samples per
// server in chronological order using a LATERAL top-N index seek while
// honoring the caller's AccessScopeFilter.
func (s *Store) LoadFleetHeartbeats(ctx context.Context, exec dbExecer, rows []FleetRow) error {
	if len(rows) == 0 {
		return nil
	}
	serverIDs := make([]int64, len(rows))
	byID := make(map[int64]*FleetRow, len(rows))
	for i := range rows {
		serverIDs[i] = rows[i].ID
		rows[i].Heartbeats = []FleetHeartbeat{}
		rows[i].UptimePercent = nil
		byID[rows[i].ID] = &rows[i]
	}

	var (
		qRows *sql.Rows
		err   error
	)
	filter := auth.ScopeFilterFrom(ctx)
	if filter.Unrestricted {
		qRows, err = exec.QueryContext(ctx, sqlLoadFleetHeartbeatsUnrestricted, serverIDs, FleetHeartbeatLimit)
	} else {
		if filter.IsEmpty() {
			return nil
		}
		groupIDs := filter.GroupIDs
		if groupIDs == nil {
			groupIDs = []int64{}
		}
		tagIDs := filter.TagIDs
		if tagIDs == nil {
			tagIDs = []int64{}
		}
		qRows, err = exec.QueryContext(ctx, sqlLoadFleetHeartbeatsScoped, serverIDs, FleetHeartbeatLimit, groupIDs, tagIDs)
	}
	if err != nil {
		return err
	}
	defer qRows.Close()

	for qRows.Next() {
		var serverID int64
		var sampledAt time.Time
		var status string
		if err := qRows.Scan(&serverID, &sampledAt, &status); err != nil {
			return err
		}
		if row, ok := byID[serverID]; ok {
			row.Heartbeats = append(row.Heartbeats, FleetHeartbeat{
				RecordedAt: sampledAt.UTC(),
				Status:     status,
			})
		}
	}
	if err := qRows.Err(); err != nil {
		return err
	}

	for i := range rows {
		rows[i].UptimePercent = ComputeUptimePercent(rows[i].Heartbeats)
	}
	return nil
}

// ServerOrgRefs returns group and tag names for one server.
func (s *Store) ServerOrgRefs(ctx context.Context, exec dbExecer, serverID int64) ([]OrgRef, []OrgRef, error) {
	query := `SELECT gm.server_id, g.id, g.name FROM server_group_members gm
		JOIN server_groups g ON g.id = gm.group_id
		WHERE gm.server_id = $1 ORDER BY g.name_key, g.id`
	groups := []OrgRef{}
	if err := s.scanOrgRefs(ctx, exec, query, []any{serverID}, func(_ int64, ref OrgRef) {
		groups = append(groups, ref)
	}); err != nil {
		return nil, nil, err
	}
	query = `SELECT tm.server_id, t.id, t.name FROM server_tag_members tm
		JOIN server_tags t ON t.id = tm.tag_id
		WHERE tm.server_id = $1 ORDER BY t.name_key, t.id`
	tags := []OrgRef{}
	if err := s.scanOrgRefs(ctx, exec, query, []any{serverID}, func(_ int64, ref OrgRef) {
		tags = append(tags, ref)
	}); err != nil {
		return nil, nil, err
	}
	return groups, tags, nil
}

func (s *Store) scanOrgRefs(ctx context.Context, exec dbExecer, query string, args []any, add func(int64, OrgRef)) error {
	rows, err := exec.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var serverID, id int64
		var name string
		if err := rows.Scan(&serverID, &id, &name); err != nil {
			return err
		}
		add(serverID, OrgRef{ID: id, Name: name})
	}
	return rows.Err()
}
