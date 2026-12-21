package server

import (
	"context"
	"database/sql"
	"math"
	"strings"
	"time"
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
	ServerID       int64            `json:"server_id"`
	SLA24h         float64          `json:"sla_24h"`
	SLA7d          float64          `json:"sla_7d"`
	SLA30d         float64          `json:"sla_30d"`
	MTTRSeconds    *int64           `json:"mttr_seconds"`
	IncidentCount  int              `json:"incident_count"`
	ActiveIncident *UptimeIncident  `json:"active_incident"`
	Incidents      []UptimeIncident `json:"incidents"`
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
	windowStart := now.Add(-window)
	effectiveStart := windowStart
	if serverCreatedAt.After(effectiveStart) {
		effectiveStart = serverCreatedAt
	}
	totalDur := now.Sub(effectiveStart)
	if totalDur <= 0 {
		return 100.0
	}

	var downtime time.Duration
	for _, inc := range incidents {
		start := inc.StartedAt
		if start.Before(effectiveStart) {
			start = effectiveStart
		}
		end := now
		if inc.EndedAt != nil {
			end = *inc.EndedAt
			if end.After(now) {
				end = now
			}
		}
		if end.After(start) {
			downtime += end.Sub(start)
		}
	}

	if downtime <= 0 {
		return 100.0
	}
	if downtime >= totalDur {
		return 0.0
	}
	pct := (1.0 - float64(downtime)/float64(totalDur)) * 100.0
	return math.Round(pct*100) / 100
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

	now := time.Now().UTC()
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

	return UptimeSummary{
		ServerID:       serverID,
		SLA24h:         ComputeSLA(now, createdAt.UTC(), all, 24*time.Hour),
		SLA7d:          ComputeSLA(now, createdAt.UTC(), all, 7*24*time.Hour),
		SLA30d:         ComputeSLA(now, createdAt.UTC(), all, 30*24*time.Hour),
		MTTRSeconds:    ComputeMTTR(now, all, 30*24*time.Hour),
		IncidentCount:  incidentCount30d,
		ActiveIncident: active,
		Incidents:      list,
	}, nil
}

// GetServerUptime exposes uptime SLA metrics and incident history on Service.
func (s *Service) GetServerUptime(ctx context.Context, serverID int64, days, limit int) (UptimeSummary, error) {
	return s.store.GetServerUptime(ctx, serverID, days, limit)
}
