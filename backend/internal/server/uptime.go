package server

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"time"

	"suar/internal/maintenance"
)

// UptimeIncident represents one persisted downtime episode for a server.
type UptimeIncident struct {
	ID              int64      `json:"id"`
	ServerID        int64      `json:"server_id"`
	Status          string     `json:"status"`
	StartedAt       time.Time  `json:"started_at"`
	EndedAt         *time.Time `json:"ended_at"`
	DurationSeconds *int64     `json:"duration_seconds"`
	Reason          string     `json:"reason"`
	CreatedAt       time.Time  `json:"created_at"`
}

// UptimeSummary is the response payload for GET /api/v1/servers/{id}/uptime.
type UptimeSummary struct {
	ServerID                   int64            `json:"server_id"`
	SLA24h                     float64          `json:"sla_24h"`
	SLA7d                      float64          `json:"sla_7d"`
	SLA30d                     float64          `json:"sla_30d"`
	MaintenanceExcludedSeconds int64            `json:"maintenance_excluded_seconds"`
	MTTRSeconds                *int64           `json:"mttr_seconds"`
	IncidentCount              int              `json:"incident_count"`
	ActiveIncident             *UptimeIncident  `json:"active_incident"`
	Incidents                  []UptimeIncident `json:"incidents"`
}

func extractMaxInodePtr(d *DiskData) *float64 {
	pct, _, ok := ExtractMaxInodePercent(d)
	if !ok {
		return nil
	}
	v := pct
	return &v
}

// sanitizeIncidentReason keeps only a bounded, secret-free error code or short label.
func sanitizeIncidentReason(errorCode *string) string {
	if errorCode == nil {
		return ""
	}
	r := strings.TrimSpace(*errorCode)
	if len(r) > 120 {
		r = r[:120]
	}
	return r
}

func recordUptimeIncidentTx(ctx context.Context, exec interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, serverID int64, operationalStatus string, errorCode *string, at time.Time) error {
	ts := at.UTC()
	switch operationalStatus {
	case "offline":
		reason := sanitizeIncidentReason(errorCode)
		_, err := exec.ExecContext(ctx, `
			INSERT INTO server_uptime_incidents (server_id, status, started_at, reason)
			VALUES ($1, 'offline', $2, $3)
			ON CONFLICT (server_id) WHERE ended_at IS NULL DO NOTHING`,
			serverID, ts, reason,
		)
		return err
	case "online", "degraded":
		_, err := exec.ExecContext(ctx, `
			UPDATE server_uptime_incidents
			SET ended_at = $2,
			    duration_seconds = GREATEST(0, EXTRACT(EPOCH FROM ($2 - started_at))::BIGINT)
			WHERE server_id = $1 AND ended_at IS NULL`,
			serverID, ts,
		)
		return err
	default:
		return nil
	}
}

// CloseOpenUptimeIncident closes any open downtime incident for serverID (e.g.
// when monitoring is paused or disabled).
func (s *Store) CloseOpenUptimeIncident(ctx context.Context, serverID int64, at time.Time) error {
	ts := at.UTC()
	_, err := s.db.ExecContext(ctx, `
		UPDATE server_uptime_incidents
		SET ended_at = $2,
		    duration_seconds = GREATEST(0, EXTRACT(EPOCH FROM ($2 - started_at))::BIGINT)
		WHERE server_id = $1 AND ended_at IS NULL`,
		serverID, ts,
	)
	return err
}

// ComputeSLA calculates uptime percentage (0..100, rounded to 2 decimal places)
// over window ending at now, clamped to serverCreatedAt so new servers are not
// distorted. Open incidents (EndedAt == nil) count downtime through now.
func ComputeSLA(now, serverCreatedAt time.Time, incidents []UptimeIncident, window time.Duration) float64 {
	sla, _ := ComputeSLAWithExclusions(now, serverCreatedAt, incidents, nil, window)
	return sla
}

// ComputeSLAWithExclusions calculates uptime percentage (0..100, rounded to 2
// decimal places) over window ending at now after subtracting merged maintenance
// exclusion intervals from outage intervals. It also returns the number of
// outage seconds excluded by maintenance within the effective window.
func ComputeSLAWithExclusions(now, serverCreatedAt time.Time, incidents []UptimeIncident, exclusions []maintenance.Interval, window time.Duration) (float64, int64) {
	nowUTC := now.UTC()
	windowStart := nowUTC.Add(-window)
	effectiveStart := windowStart
	if serverCreatedAt.UTC().After(effectiveStart) {
		effectiveStart = serverCreatedAt.UTC()
	}
	totalDur := nowUTC.Sub(effectiveStart)
	if totalDur <= 0 {
		return 100.0, 0
	}

	rawOutages := make([]maintenance.Interval, 0, len(incidents))
	for _, inc := range incidents {
		start := inc.StartedAt.UTC()
		if start.Before(effectiveStart) {
			start = effectiveStart
		}
		end := nowUTC
		if inc.EndedAt != nil {
			end = inc.EndedAt.UTC()
			if end.After(nowUTC) {
				end = nowUTC
			}
		}
		if end.After(start) {
			rawOutages = append(rawOutages, maintenance.Interval{Start: start, End: end})
		}
	}

	mergedOutages := maintenance.MergeIntervals(rawOutages)
	if len(mergedOutages) == 0 {
		return 100.0, 0
	}

	var rawDowntime time.Duration
	for _, iv := range mergedOutages {
		rawDowntime += iv.End.Sub(iv.Start)
	}

	effectiveOutages := mergedOutages
	if len(exclusions) > 0 {
		clippedExcl := make([]maintenance.Interval, 0, len(exclusions))
		for _, ex := range exclusions {
			s := ex.Start.UTC()
			e := ex.End.UTC()
			if s.Before(effectiveStart) {
				s = effectiveStart
			}
			if e.After(nowUTC) {
				e = nowUTC
			}
			if e.After(s) {
				clippedExcl = append(clippedExcl, maintenance.Interval{Start: s, End: e})
			}
		}
		effectiveOutages = maintenance.SubtractIntervals(mergedOutages, clippedExcl)
	}

	var effectiveDowntime time.Duration
	for _, iv := range effectiveOutages {
		effectiveDowntime += iv.End.Sub(iv.Start)
	}
	excludedDur := rawDowntime - effectiveDowntime
	if excludedDur < 0 {
		excludedDur = 0
	}
	excludedSeconds := int64(excludedDur / time.Second)

	if effectiveDowntime <= 0 {
		return 100.0, excludedSeconds
	}
	if effectiveDowntime >= totalDur {
		return 0.0, excludedSeconds
	}
	pct := (1.0 - float64(effectiveDowntime)/float64(totalDur)) * 100.0
	if pct < 0 {
		pct = 0
	} else if pct > 100 {
		pct = 100
	}
	return math.Round(pct*100) / 100, excludedSeconds
}

// ComputeMTTR returns the average duration in seconds of closed incidents whose
// start time falls within window ending at now, or nil if none exist.
func ComputeMTTR(now time.Time, incidents []UptimeIncident, window time.Duration) *int64 {
	cutoff := now.Add(-window)
	var sum int64
	var count int64
	for _, inc := range incidents {
		if inc.EndedAt == nil || inc.EndedAt.Before(cutoff) {
			continue
		}
		var dur int64
		if inc.DurationSeconds != nil {
			dur = *inc.DurationSeconds
		} else {
			dur = int64(inc.EndedAt.Sub(inc.StartedAt).Seconds())
		}
		if dur < 0 {
			dur = 0
		}
		sum += dur
		count++
	}
	if count == 0 {
		return nil
	}
	avg := sum / count
	return &avg
}

// GetServerUptime computes SLA metrics and returns recent uptime incidents for
// serverID. Callers must enforce RBAC and ScopeFilter before calling.
func (s *Store) GetServerUptime(ctx context.Context, serverID int64, days, limit int) (UptimeSummary, error) {
	if days < 1 {
		days = 30
	} else if days > 90 {
		days = 90
	}
	if limit < 1 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}

	var createdAt time.Time
	err := s.db.QueryRowContext(ctx, `SELECT created_at FROM servers WHERE id = $1`, serverID).Scan(&createdAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return UptimeSummary{}, ErrNoSnapshot
		}
		return UptimeSummary{}, err
	}

	now := s.clock()
	slaWindow := 30 * 24 * time.Hour
	if queryWindow := time.Duration(days) * 24 * time.Hour; queryWindow > slaWindow {
		slaWindow = queryWindow
	}
	since := now.Add(-slaWindow)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, server_id, status, started_at, ended_at, duration_seconds, reason, created_at
		FROM server_uptime_incidents
		WHERE server_id = $1 AND (ended_at IS NULL OR ended_at >= $2)
		ORDER BY started_at DESC, id DESC`,
		serverID, since,
	)
	if err != nil {
		return UptimeSummary{}, err
	}
	defer rows.Close()

	var all []UptimeIncident
	var active *UptimeIncident
	for rows.Next() {
		var inc UptimeIncident
		var endedAt sql.NullTime
		var dur sql.NullInt64
		if err := rows.Scan(
			&inc.ID, &inc.ServerID, &inc.Status, &inc.StartedAt,
			&endedAt, &dur, &inc.Reason, &inc.CreatedAt,
		); err != nil {
			return UptimeSummary{}, err
		}
		inc.StartedAt = inc.StartedAt.UTC()
		inc.CreatedAt = inc.CreatedAt.UTC()
		if endedAt.Valid {
			t := endedAt.Time.UTC()
			inc.EndedAt = &t
		}
		if dur.Valid {
			v := dur.Int64
			inc.DurationSeconds = &v
		}
		if inc.EndedAt == nil && active == nil {
			a := inc
			active = &a
		}
		all = append(all, inc)
	}
	if err := rows.Err(); err != nil {
		return UptimeSummary{}, err
	}

	cutoff30d := now.Add(-30 * 24 * time.Hour)
	incidentCount30d := 0
	for _, inc := range all {
		if inc.EndedAt == nil || !inc.EndedAt.Before(cutoff30d) {
			incidentCount30d++
		}
	}

	list := make([]UptimeIncident, 0, len(all))
	for i := 0; i < len(all) && i < limit; i++ {
		list = append(list, all[i])
	}

	var exclusions []maintenance.Interval
	if s.maintenance != nil {
		exclusions, err = s.maintenance.SLAExclusionIntervalsForServer(ctx, serverID, now.Add(-30*24*time.Hour), now)
		if err != nil {
			return UptimeSummary{}, err
		}
	}

	sla24h, _ := ComputeSLAWithExclusions(now, createdAt.UTC(), all, exclusions, 24*time.Hour)
	sla7d, _ := ComputeSLAWithExclusions(now, createdAt.UTC(), all, exclusions, 7*24*time.Hour)
	sla30d, excluded30d := ComputeSLAWithExclusions(now, createdAt.UTC(), all, exclusions, 30*24*time.Hour)

	return UptimeSummary{
		ServerID:                   serverID,
		SLA24h:                     sla24h,
		SLA7d:                      sla7d,
		SLA30d:                     sla30d,
		MaintenanceExcludedSeconds: excluded30d,
		MTTRSeconds:                ComputeMTTR(now, all, 30*24*time.Hour),
		IncidentCount:              incidentCount30d,
		ActiveIncident:             active,
		Incidents:                  list,
	}, nil
}

// GetServerUptime exposes uptime SLA metrics and incident history on Service.
func (s *Service) GetServerUptime(ctx context.Context, serverID int64, days, limit int) (UptimeSummary, error) {
	return s.store.GetServerUptime(ctx, serverID, days, limit)
}
