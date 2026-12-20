package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"suar/internal/server"
)

// RadarPollerStatus describes the actual runtime state and polling interval of
// the background monitoring collector.
type RadarPollerStatus struct {
	Enabled           bool   `json:"enabled"`
	Status            string `json:"status"`
	IntervalSeconds   int    `json:"intervalSeconds"`
	StaleAfterSeconds int    `json:"staleAfterSeconds"`
	Inflight          int    `json:"inflight"`
}

type radarSummaryDTO struct {
	Total   int64 `json:"total"`
	Online  int64 `json:"online"`
	Warning int64 `json:"warning"`
	Offline int64 `json:"offline"`
	Paused  int64 `json:"paused"`
	Unknown int64 `json:"unknown"`
}

type radarNodeDTO struct {
	ID                int64       `json:"id"`
	Name              string      `json:"name"`
	Hostname          string      `json:"hostname"`
	Status            string      `json:"status"`
	PrimaryGroup      *orgRefDTO  `json:"primaryGroup"`
	Groups            []orgRefDTO `json:"groups"`
	Tags              []orgRefDTO `json:"tags"`
	SSHLatencyMS      *int64      `json:"sshLatencyMs"`
	CPUPercent        *float64    `json:"cpuPercent"`
	MemoryPercent     *float64    `json:"memoryPercent"`
	DiskPercent       *float64    `json:"diskPercent"`
	NetRXBps          *float64    `json:"netRxBps"`
	NetTXBps          *float64    `json:"netTxBps"`
	ActiveAlertsCount int64       `json:"activeAlertsCount"`
	MaxAlertSeverity  *string     `json:"maxAlertSeverity"`
	JumpHopCount      int         `json:"jumpHopCount"`
	LastSeenAt        *string     `json:"lastSeenAt"`
}

type radarSnapshotResponse struct {
	GeneratedAt string            `json:"generatedAt"`
	Poller      RadarPollerStatus `json:"poller"`
	Summary     radarSummaryDTO   `json:"summary"`
	Groups      []orgRefDTO       `json:"groups"`
	Nodes       []radarNodeDTO    `json:"nodes"`
}

var radarParams = map[string]struct{}{
	"groupId": {}, "tag": {}, "status": {},
}

func parseRadarQuery(r *http.Request) (server.RadarQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if _, ok := radarParams[name]; ok && len(values[name]) != 1 {
			return server.RadarQuery{}, errors.New("duplicate query parameter")
		}
	}
	q := server.RadarQuery{
		Tag:    values.Get("tag"),
		Status: values.Get("status"),
	}
	if raw := values.Get("groupId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return server.RadarQuery{}, errors.New("invalid groupId")
		}
		q.GroupID = id
	}
	return server.NormalizeRadarQuery(q), nil
}

func toRadarSnapshotResponse(snap server.RadarSnapshot, poller RadarPollerStatus) radarSnapshotResponse {
	nodes := make([]radarNodeDTO, 0, len(snap.Nodes))
	for _, n := range snap.Nodes {
		var pg *orgRefDTO
		if n.PrimaryGroup != nil {
			v := orgRefDTO{ID: n.PrimaryGroup.ID, Name: n.PrimaryGroup.Name}
			pg = &v
		}
		nodes = append(nodes, radarNodeDTO{
			ID:                n.ID,
			Name:              n.Name,
			Hostname:          n.Hostname,
			Status:            n.Status,
			PrimaryGroup:      pg,
			Groups:            toOrgRefs(n.Groups),
			Tags:              toOrgRefs(n.Tags),
			SSHLatencyMS:      n.SSHLatencyMS,
			CPUPercent:        n.CPUPercent,
			MemoryPercent:     n.MemoryPercent,
			DiskPercent:       n.DiskPercent,
			NetRXBps:          n.NetRXBps,
			NetTXBps:          n.NetTXBps,
			ActiveAlertsCount: n.ActiveAlertsCount,
			MaxAlertSeverity:  n.MaxAlertSeverity,
			JumpHopCount:      n.JumpHopCount,
			LastSeenAt:        timeOrNilTime(n.LastSeenAt),
		})
	}
	return radarSnapshotResponse{
		GeneratedAt: timeString(snap.GeneratedAt),
		Poller:      poller,
		Summary: radarSummaryDTO{
			Total:   snap.Summary.Total,
			Online:  snap.Summary.Online,
			Warning: snap.Summary.Warning,
			Offline: snap.Summary.Offline,
			Paused:  snap.Summary.Paused,
			Unknown: snap.Summary.Unknown,
		},
		Groups: toOrgRefs(snap.Groups),
		Nodes:  nodes,
	}
}

func handleRadarSnapshot(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, err := parseRadarQuery(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		if err := server.ValidateRadarQuery(query); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		snap, err := d.Fleet.RadarSnapshot(r.Context(), query)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		poller := RadarPollerStatus{
			Enabled: false,
			Status:  "disabled",
		}
		if d.PollerStatus != nil {
			poller = d.PollerStatus()
		}
		writeJSON(w, http.StatusOK, toRadarSnapshotResponse(snap, poller))
	}
}
