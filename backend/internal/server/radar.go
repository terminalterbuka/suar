// Radar read-model contracts and single-query snapshot loader.
// Strictly read-only: no secrets, SSH keys, passphrases, or credentials cross
// this boundary.
package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"suar/internal/auth"
)

const (
	RadarStatusAll     = "all"
	RadarStatusOnline  = "online"
	RadarStatusWarning = "warning"
	RadarStatusOffline = "offline"
	RadarStatusPaused  = "paused"
	RadarStatusUnknown = "unknown"
	RadarStatusIssues  = "issues"
)

var (
	ErrInvalidRadarQuery = errors.New("invalid radar query")

	radarStatusValues = map[string]struct{}{
		RadarStatusAll:     {},
		RadarStatusOnline:  {},
		RadarStatusWarning: {},
		RadarStatusOffline: {},
		RadarStatusPaused:  {},
		RadarStatusUnknown: {},
		RadarStatusIssues:  {},
	}
)

// RadarQuery represents optional UI filters applied after ScopeFilter isolation.
type RadarQuery struct {
	GroupID int64
	Tag     string
	Status  string
}

// NormalizeRadarQuery trims string inputs and fills defaults.
func NormalizeRadarQuery(q RadarQuery) RadarQuery {
	q.Tag = strings.TrimSpace(q.Tag)
	q.Status = strings.ToLower(strings.TrimSpace(q.Status))
	if q.Status == "" {
		q.Status = RadarStatusAll
	}
	return q
}

// ValidateRadarQuery checks query invariants.
func ValidateRadarQuery(q RadarQuery) error {
	if q.GroupID < 0 {
		return fmt.Errorf("%w: negative groupId", ErrInvalidRadarQuery)
	}
	if _, ok := radarStatusValues[q.Status]; !ok {
		return fmt.Errorf("%w: invalid status", ErrInvalidRadarQuery)
	}
	return nil
}

// RadarSummary counts scoped servers across radar status buckets.
type RadarSummary struct {
	Total   int64
	Online  int64
	Warning int64
	Offline int64
	Paused  int64
	Unknown int64
}

// RadarNode is a lightweight, secret-free server node projection for /radar.
type RadarNode struct {
	ID                int64
	Name              string
	Hostname          string
	Status            string
	PrimaryGroup      *OrgRef
	Groups            []OrgRef
	Tags              []OrgRef
	SSHLatencyMS      *int64
	CPUPercent        *float64
	MemoryPercent     *float64
	DiskPercent       *float64
	NetRXBps          *float64
	NetTXBps          *float64
	ActiveAlertsCount int64
	MaxAlertSeverity  *string
	JumpHopCount      int
	LastSeenAt        *time.Time
}

// RadarSnapshot is the full read model returned by GET /api/v1/radar/snapshot.
type RadarSnapshot struct {
	GeneratedAt time.Time
	Summary     RadarSummary
	Groups      []OrgRef
	Nodes       []RadarNode
}

// mapRadarStatus aligns operational_status from server_monitoring_snapshots
// with radar status buckets. Per-server pause is not yet present in the DB
// schema (v1.9.0), so summary.Paused remains 0.
func mapRadarStatus(opStatus sql.NullString) string {
	switch opStatus.String {
	case HealthOnline:
		return RadarStatusOnline
	case HealthDegraded:
		return RadarStatusWarning
	case HealthOffline:
		return RadarStatusOffline
	default:
		return RadarStatusUnknown
	}
}

func diskUsedPercentFromJSON(raw sql.NullString) (*float64, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	var data DiskData
	if err := json.Unmarshal([]byte(raw.String), &data); err != nil {
		return nil, err
	}
	disk := data.Primary
	if disk == nil {
		disk = data.Root
	}
	if disk == nil {
		return nil, nil
	}
	used := disk.UsedPercent
	return &used, nil
}

// radarSnapshotSQL fetches all scoped servers together with their groups, tags,
// latest monitoring snapshot metrics, active firing alerts, and jump host hop
// count in a single SQL statement (O(1) query count regardless of fleet size).
func radarSnapshotSQL(scopeClause string) string {
	where := "WHERE s.hidden_from_fleet = FALSE"
	if scopeClause != "" {
		where = "WHERE s.hidden_from_fleet = FALSE AND " + scopeClause
	}
	return `WITH scoped_servers AS (
		SELECT
			s.id,
			s.name,
			s.hostname,
			m.operational_status,
			m.latency_ms,
			m.cpu_percent,
			m.memory_used_percent,
			m.disk_data,
			m.net_rx_bps,
			m.net_tx_bps,
			COALESCE(m.last_success_at, m.checked_at) AS last_seen_at
		FROM servers s
		LEFT JOIN server_monitoring_snapshots m ON m.server_id = s.id
		` + where + `
	),
	group_agg AS (
		SELECT
			gm.server_id,
			COALESCE(
				json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY g.name_key, g.id),
				'[]'::json
			) AS groups_json
		FROM server_group_members gm
		JOIN scoped_servers ss ON ss.id = gm.server_id
		JOIN server_groups g ON g.id = gm.group_id
		GROUP BY gm.server_id
	),
	tag_agg AS (
		SELECT
			tm.server_id,
			COALESCE(
				json_agg(json_build_object('id', t.id, 'name', t.name) ORDER BY t.name_key, t.id),
				'[]'::json
			) AS tags_json
		FROM server_tag_members tm
		JOIN scoped_servers ss ON ss.id = tm.server_id
		JOIN server_tags t ON t.id = tm.tag_id
		GROUP BY tm.server_id
	),
	jump_agg AS (
		SELECT
			sjh.server_id,
			COUNT(*)::int AS hop_count
		FROM server_jump_hosts sjh
		JOIN scoped_servers ss ON ss.id = sjh.server_id
		GROUP BY sjh.server_id
	),
	alert_agg AS (
		SELECT
			a.server_id,
			COUNT(*)::bigint AS active_count,
			MAX(
				CASE r.severity
					WHEN 'critical' THEN 3
					WHEN 'warning' THEN 2
					WHEN 'info' THEN 1
					ELSE 0
				END
			) AS max_sev_rank
		FROM alert_states a
		JOIN scoped_servers ss ON ss.id = a.server_id
		JOIN alert_rules r ON r.id = a.rule_id
		WHERE a.status = 'firing'
		GROUP BY a.server_id
	)
	SELECT
		ss.id,
		ss.name,
		ss.hostname,
		ss.operational_status,
		ss.latency_ms,
		ss.cpu_percent,
		ss.memory_used_percent,
		ss.disk_data,
		ss.net_rx_bps,
		ss.net_tx_bps,
		ss.last_seen_at,
		COALESCE(ga.groups_json, '[]'::json),
		COALESCE(ta.tags_json, '[]'::json),
		COALESCE(ja.hop_count, 0),
		COALESCE(aa.active_count, 0),
		COALESCE(aa.max_sev_rank, 0)
	FROM scoped_servers ss
	LEFT JOIN group_agg ga ON ga.server_id = ss.id
	LEFT JOIN tag_agg ta ON ta.server_id = ss.id
	LEFT JOIN jump_agg ja ON ja.server_id = ss.id
	LEFT JOIN alert_agg aa ON aa.server_id = ss.id
	ORDER BY ` + NaturalSortExpr("ss.name") + `, LOWER(ss.name) ASC, ss.id ASC`
}

func severityFromRank(rank int) *string {
	var sev string
	switch rank {
	case 3:
		sev = "critical"
	case 2:
		sev = "warning"
	case 1:
		sev = "info"
	default:
		return nil
	}
	return &sev
}

func nodeMatchesRadarQuery(n RadarNode, q RadarQuery) bool {
	if q.GroupID > 0 {
		found := false
		for _, g := range n.Groups {
			if g.ID == q.GroupID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if q.Tag != "" {
		found := false
		for _, t := range n.Tags {
			if strings.EqualFold(t.Name, q.Tag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	switch q.Status {
	case RadarStatusAll:
		return true
	case RadarStatusIssues:
		return n.Status == RadarStatusWarning || n.Status == RadarStatusOffline || n.ActiveAlertsCount > 0
	default:
		return n.Status == q.Status
	}
}

// LoadRadarSnapshot executes exactly one SQL query to assemble the radar
// snapshot for the caller's access scope.
func (s *Store) LoadRadarSnapshot(ctx context.Context, exec dbExecer, q RadarQuery, now time.Time) (RadarSnapshot, error) {
	filter := auth.ScopeFilterFrom(ctx)
	scopeClause, scopeArgs, _ := auth.SQLServerScopeClause("s", filter, 1)

	out := RadarSnapshot{
		GeneratedAt: now.UTC().Truncate(time.Second),
		Groups:      []OrgRef{},
		Nodes:       []RadarNode{},
	}

	rows, err := exec.QueryContext(ctx, radarSnapshotSQL(scopeClause), scopeArgs...)
	if err != nil {
		return RadarSnapshot{}, err
	}
	defer rows.Close()

	groupMap := make(map[int64]OrgRef)
	for rows.Next() {
		var (
			id, activeAlertsCount         int64
			name, hostname                string
			opStatus, diskJSON            sql.NullString
			latencyMS                     sql.NullInt64
			cpuPct, memPct, netRX, netTX  sql.NullFloat64
			lastSeenAt                    sql.NullTime
			groupsRaw, tagsRaw            []byte
			jumpHopCount, maxAlertSevRank int
		)
		if err := rows.Scan(
			&id, &name, &hostname, &opStatus,
			&latencyMS, &cpuPct, &memPct, &diskJSON,
			&netRX, &netTX, &lastSeenAt,
			&groupsRaw, &tagsRaw,
			&jumpHopCount, &activeAlertsCount, &maxAlertSevRank,
		); err != nil {
			return RadarSnapshot{}, err
		}

		groups := []OrgRef{}
		if len(groupsRaw) > 0 {
			if err := json.Unmarshal(groupsRaw, &groups); err != nil {
				return RadarSnapshot{}, fmt.Errorf("decode radar node groups: %w", err)
			}
		}
		tags := []OrgRef{}
		if len(tagsRaw) > 0 {
			if err := json.Unmarshal(tagsRaw, &tags); err != nil {
				return RadarSnapshot{}, fmt.Errorf("decode radar node tags: %w", err)
			}
		}

		diskPct, err := diskUsedPercentFromJSON(diskJSON)
		if err != nil {
			return RadarSnapshot{}, fmt.Errorf("decode radar disk data: %w", err)
		}

		status := mapRadarStatus(opStatus)
		out.Summary.Total++
		switch status {
		case RadarStatusOnline:
			out.Summary.Online++
		case RadarStatusWarning:
			out.Summary.Warning++
		case RadarStatusOffline:
			out.Summary.Offline++
		case RadarStatusPaused:
			out.Summary.Paused++
		default:
			out.Summary.Unknown++
		}

		var primaryGroup *OrgRef
		if len(groups) > 0 {
			pg := groups[0]
			primaryGroup = &pg
			for _, g := range groups {
				groupMap[g.ID] = g
			}
		}

		node := RadarNode{
			ID:                id,
			Name:              name,
			Hostname:          hostname,
			Status:            status,
			PrimaryGroup:      primaryGroup,
			Groups:            groups,
			Tags:              tags,
			SSHLatencyMS:      int64Ptr(latencyMS),
			CPUPercent:        float64Ptr(cpuPct),
			MemoryPercent:     float64Ptr(memPct),
			DiskPercent:       diskPct,
			NetRXBps:          float64Ptr(netRX),
			NetTXBps:          float64Ptr(netTX),
			ActiveAlertsCount: activeAlertsCount,
			MaxAlertSeverity:  severityFromRank(maxAlertSevRank),
			JumpHopCount:      jumpHopCount,
			LastSeenAt:        nullTimeToPtr(lastSeenAt),
		}
		if nodeMatchesRadarQuery(node, q) {
			out.Nodes = append(out.Nodes, node)
		}
	}
	if err := rows.Err(); err != nil {
		return RadarSnapshot{}, err
	}

	if len(groupMap) > 0 {
		out.Groups = make([]OrgRef, 0, len(groupMap))
		for _, g := range groupMap {
			out.Groups = append(out.Groups, g)
		}
		slices.SortFunc(out.Groups, func(a, b OrgRef) int {
			if c := strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)); c != 0 {
				return c
			}
			if a.ID < b.ID {
				return -1
			}
			if a.ID > b.ID {
				return 1
			}
			return 0
		})
	}

	return out, nil
}

// RadarSnapshot returns the scoped radar snapshot using a single SQL query.
func (s *FleetService) RadarSnapshot(ctx context.Context, q RadarQuery) (RadarSnapshot, error) {
	q = NormalizeRadarQuery(q)
	if err := ValidateRadarQuery(q); err != nil {
		return RadarSnapshot{}, err
	}
	return s.store.LoadRadarSnapshot(ctx, s.store.db, q, s.clock())
}
