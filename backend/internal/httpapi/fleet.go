// Fleet, server overview and monitoring read endpoints. Handlers parse and
// project only; all filtering and freshness logic lives in internal/server.
package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"suar/internal/authz"
	"suar/internal/server"
	"suar/internal/watchlist"
)

type FleetService interface {
	Overview(ctx context.Context, q server.FleetQuery) (server.FleetPage, error)
	ServerOverview(ctx context.Context, id int64) (server.ServerOverview, error)
	Monitoring(ctx context.Context, id int64) (server.MonitoringView, error)
	TelemetryHistory(ctx context.Context, id int64, rawRange string) (server.TelemetryHistory, error)
	RadarSnapshot(ctx context.Context, q server.RadarQuery) (server.RadarSnapshot, error)
}

type orgRefDTO struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func toOrgRefs(refs []server.OrgRef) []orgRefDTO {
	out := make([]orgRefDTO, 0, len(refs))
	for _, ref := range refs {
		out = append(out, orgRefDTO{ID: ref.ID, Name: ref.Name})
	}
	return out
}

type fleetSummaryDTO struct {
	Total             int64    `json:"total"`
	Online            int64    `json:"online"`
	Degraded          int64    `json:"degraded"`
	Offline           int64    `json:"offline"`
	Unknown           int64    `json:"unknown"`
	Stale             int64    `json:"stale"`
	TotalPowerWatts   *float64 `json:"totalPowerWatts"`
	TotalEnergyKWh24h *float64 `json:"totalEnergyKwh24h"`
	TotalEnergyKWh7d  *float64 `json:"totalEnergyKwh7d"`
	TotalEnergyKWh30d *float64 `json:"totalEnergyKwh30d"`
}

type fleetHeartbeatDTO struct {
	RecordedAt string `json:"recordedAt"`
	Status     string `json:"status"`
}

func toFleetHeartbeats(samples []server.FleetHeartbeat) []fleetHeartbeatDTO {
	out := make([]fleetHeartbeatDTO, 0, len(samples))
	for _, sample := range samples {
		out = append(out, fleetHeartbeatDTO{
			RecordedAt: timeString(sample.RecordedAt),
			Status:     sample.Status,
		})
	}
	return out
}

type fleetRowDTO struct {
	ID                int64                     `json:"id"`
	Name              string                    `json:"name"`
	Hostname          string                    `json:"hostname"`
	Port              int                       `json:"port"`
	Username          string                    `json:"username"`
	AuthMethod        string                    `json:"authMethod"`
	Status            string                    `json:"status"`
	HostKeyStatus     string                    `json:"hostKeyStatus"`
	JumpHostID        *int64                    `json:"jumpHostId"`
	JumpHostName      *string                   `json:"jumpHostName"`
	HiddenFromFleet   bool                      `json:"hiddenFromFleet"`
	InMaintenance     bool                      `json:"in_maintenance"`
	WatchlistSummary  *watchlist.ServiceSummary `json:"watchlistSummary,omitempty"`
	OS                *string                   `json:"os"`
	Architecture      *string                   `json:"architecture"`
	RemoteHostname    *string                   `json:"remoteHostname"`
	Groups            []orgRefDTO               `json:"groups"`
	Tags              []orgRefDTO               `json:"tags"`
	Health            string                    `json:"health"`
	Freshness         string                    `json:"freshness"`
	CheckedAt         *string                   `json:"checkedAt"`
	LastSuccessAt     *string                   `json:"lastSuccessAt"`
	LatencyMS         *int64                    `json:"latencyMs"`
	CPUPercent        *float64                  `json:"cpuPercent"`
	MemoryUsedPercent *float64                  `json:"memoryUsedPercent"`
	Load1             *float64                  `json:"load1"`
	DiskUsedPercent   *float64                  `json:"diskUsedPercent"`
	PendingUpdates    *int                      `json:"pendingUpdates"`
	SecurityUpdates   *int                      `json:"securityUpdates"`
	RebootRequired    *bool                     `json:"rebootRequired"`
	PackageManager    *string                   `json:"packageManager"`
	PowerMode         string                    `json:"powerMode"`
	IdleWatts         *float64                  `json:"idleWatts"`
	MaxWatts          *float64                  `json:"maxWatts"`
	PowerWatts        *float64                  `json:"powerWatts"`
	PowerSource       *string                   `json:"powerSource"`
	TempCPUC          *float64                  `json:"tempCpuC,omitempty"`
	TempMaxC          *float64                  `json:"tempMaxC,omitempty"`
	EnergyKWh24h      *float64                  `json:"energyKwh24h"`
	EnergyKWh7d       *float64                  `json:"energyKwh7d"`
	EnergyKWh30d      *float64                  `json:"energyKwh30d"`
	ErrorCode         *string                   `json:"errorCode"`
	UptimePercent     *float64                  `json:"uptimePercent"`
	Heartbeats        []fleetHeartbeatDTO       `json:"heartbeats"`
	MetricValidity    metricValidityDTO         `json:"metricValidity"`
}

type fleetPaginationDTO struct {
	Page       int   `json:"page"`
	PageSize   int   `json:"pageSize"`
	Total      int64 `json:"total"`
	TotalPages int   `json:"totalPages"`
}

type fleetFiltersDTO struct {
	Q         string `json:"q"`
	GroupID   *int64 `json:"groupId"`
	TagID     *int64 `json:"tagId"`
	Health    string `json:"health"`
	Freshness string `json:"freshness"`
	Sort      string `json:"sort"`
	Dir       string `json:"dir"`
	Page      int    `json:"page"`
	PageSize  int    `json:"pageSize"`
}

type fleetResponse struct {
	Summary    fleetSummaryDTO    `json:"summary"`
	Servers    []fleetRowDTO      `json:"servers"`
	Pagination fleetPaginationDTO `json:"pagination"`
	Filters    fleetFiltersDTO    `json:"filters"`
}

func toFleetRowDTO(row server.FleetRow) fleetRowDTO {
	return fleetRowDTO{
		ID: row.ID, Name: row.Name, Hostname: row.Hostname, Port: row.Port,
		Username: row.Username, AuthMethod: row.AuthMethod, Status: row.Status,
		HostKeyStatus:   row.HostKeyStatus,
		JumpHostID:      row.JumpHostID,
		JumpHostName:    row.JumpHostName,
		HiddenFromFleet: row.HiddenFromFleet,
		OS:              row.OS, Architecture: row.Architecture, RemoteHostname: row.RemoteHostname,
		Groups: toOrgRefs(row.Groups), Tags: toOrgRefs(row.Tags),
		Health: row.Health, Freshness: string(row.Freshness),
		CheckedAt: timeOrNilTime(row.CheckedAt), LastSuccessAt: timeOrNilTime(row.LastSuccessAt),
		LatencyMS: row.LatencyMS, CPUPercent: row.CPUPercent,
		MemoryUsedPercent: row.MemoryUsedPercent, Load1: row.Load1,
		DiskUsedPercent: row.DiskUsedPercent,
		PendingUpdates:  row.PendingUpdates,
		SecurityUpdates: row.SecurityUpdates,
		RebootRequired:  row.RebootRequired,
		PackageManager:  row.PackageManager,
		PowerMode:       row.PowerMode,
		IdleWatts:       row.IdleWatts,
		MaxWatts:        row.MaxWatts,
		PowerWatts:      row.PowerWatts,
		PowerSource:     row.PowerSource,
		TempCPUC:        row.TempCPUC,
		TempMaxC:        row.TempMaxC,
		EnergyKWh24h:    row.EnergyKWh24h,
		EnergyKWh7d:     row.EnergyKWh7d,
		EnergyKWh30d:    row.EnergyKWh30d,
		ErrorCode:       row.ErrorCode,
		UptimePercent:   row.UptimePercent,
		Heartbeats:      toFleetHeartbeats(row.Heartbeats),
		MetricValidity:  evaluateMetricValidity(row.Snapshot),
	}
}

func timeOrNilTime(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

func toFleetResponse(page server.FleetPage, q server.FleetQuery) fleetResponse {
	rows := make([]fleetRowDTO, 0, len(page.Servers))
	for _, row := range page.Servers {
		rows = append(rows, toFleetRowDTO(row))
	}
	return fleetResponse{
		Summary: fleetSummaryDTO{
			Total: page.Summary.Total, Online: page.Summary.Online,
			Degraded: page.Summary.Degraded, Offline: page.Summary.Offline,
			Unknown: page.Summary.Unknown, Stale: page.Summary.Stale,
			TotalPowerWatts:   page.Summary.TotalPowerWatts,
			TotalEnergyKWh24h: page.Summary.TotalEnergyKWh24h,
			TotalEnergyKWh7d:  page.Summary.TotalEnergyKWh7d,
			TotalEnergyKWh30d: page.Summary.TotalEnergyKWh30d,
		},
		Servers: rows,
		Pagination: fleetPaginationDTO{
			Page: page.Pagination.Page, PageSize: page.Pagination.PageSize,
			Total: page.Pagination.Total, TotalPages: page.Pagination.TotalPages,
		},
		Filters: fleetFiltersDTO{
			Q: q.Q, GroupID: positivePtr(q.GroupID), TagID: positivePtr(q.TagID),
			Health: q.Health, Freshness: q.Freshness, Sort: q.Sort, Dir: q.Dir,
			Page: q.Page, PageSize: q.PageSize,
		},
	}
}

func positivePtr(v int64) *int64 {
	if v <= 0 {
		return nil
	}
	n := v
	return &n
}

var fleetParams = map[string]struct{}{
	"q": {}, "groupId": {}, "tagId": {}, "health": {}, "freshness": {},
	"sort": {}, "dir": {}, "page": {}, "pageSize": {},
}

func parseFleetQuery(r *http.Request) (server.FleetQuery, error) {
	values := r.URL.Query()
	for name := range values {
		if _, ok := fleetParams[name]; ok && len(values[name]) != 1 {
			return server.FleetQuery{}, errors.New("duplicate query parameter")
		}
	}
	q := server.FleetQuery{
		Q: values.Get("q"), Health: values.Get("health"),
		Freshness: values.Get("freshness"), Sort: values.Get("sort"), Dir: values.Get("dir"),
	}
	if raw := values.Get("groupId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return server.FleetQuery{}, errors.New("invalid groupId")
		}
		q.GroupID = id
	}
	if raw := values.Get("tagId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return server.FleetQuery{}, errors.New("invalid tagId")
		}
		q.TagID = id
	}
	if raw := values.Get("page"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > server.MaxPage {
			return server.FleetQuery{}, errors.New("invalid page")
		}
		q.Page = v
	}
	if raw := values.Get("pageSize"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 1 || v > server.MaxPageSize {
			return server.FleetQuery{}, errors.New("invalid pageSize")
		}
		q.PageSize = v
	}
	return server.NormalizeFleetQuery(q), nil
}

func writeFleetError(w http.ResponseWriter, log *slog.Logger, err error) {
	if errors.Is(err, server.ErrInvalidFleetQuery) || errors.Is(err, server.ErrInvalidTelemetryRange) {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
		return
	}
	writeServiceError(w, log, err)
}

func registerFleetRoutes(mux *http.ServeMux, d Deps) {
	read := func(h http.HandlerFunc) http.HandlerFunc {
		return requirePermission(authz.ServersRead, d.Auth, h)
	}
	mux.HandleFunc("GET /api/v1/fleet/overview", read(handleFleetOverview(d)))
	mux.HandleFunc("GET /api/v1/radar/snapshot", read(handleRadarSnapshot(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/overview", read(handleServerOverview(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/monitoring", read(handleServerMonitoring(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/telemetry/history", read(handleServerTelemetryHistory(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/uptime", read(handleServerUptime(d)))
}

func handleFleetOverview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		query, err := parseFleetQuery(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		page, err := d.Fleet.Overview(r.Context(), query)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		resp := toFleetResponse(page, query)
		if (d.Watchlist != nil || d.Maintenance != nil) && len(resp.Servers) > 0 {
			ids := make([]int64, len(resp.Servers))
			for i := range resp.Servers {
				ids[i] = resp.Servers[i].ID
			}
			if d.Watchlist != nil {
				if sums, err := d.Watchlist.LoadServiceSummaries(r.Context(), ids); err == nil {
					for i := range resp.Servers {
						if sum, ok := sums[resp.Servers[i].ID]; ok {
							s := sum
							resp.Servers[i].WatchlistSummary = &s
						}
					}
				}
			}
			if d.Maintenance != nil {
				if inMaint, err := d.Maintenance.InMaintenanceByServerIDs(r.Context(), ids, d.Maintenance.Now()); err == nil {
					for i := range resp.Servers {
						resp.Servers[i].InMaintenance = inMaint[resp.Servers[i].ID]
					}
				}
			}
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

func handleServerOverview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		overview, err := d.Fleet.ServerOverview(r.Context(), id)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		dto := toServerOverviewDTO(overview)
		if d.Maintenance != nil {
			if inMaint, err := d.Maintenance.InMaintenanceByServerIDs(r.Context(), []int64{id}, d.Maintenance.Now()); err == nil {
				dto.InMaintenance = inMaint[id]
			}
		}
		writeJSON(w, http.StatusOK, dto)
	}
}

func handleServerMonitoring(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		view, err := d.Fleet.Monitoring(r.Context(), id)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		writeJSON(w, http.StatusOK, toMonitoringDTO(view))
	}
}

func handleServerTelemetryHistory(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid server id")
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		ranges := r.URL.Query()["range"]
		if len(ranges) > 1 {
			writeError(w, http.StatusBadRequest, "invalid_request", "invalid query parameters")
			return
		}
		rawRange := ""
		if len(ranges) == 1 {
			rawRange = ranges[0]
		}
		history, err := d.Fleet.TelemetryHistory(r.Context(), id, rawRange)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		writeJSON(w, http.StatusOK, toTelemetryHistoryDTO(history))
	}
}

type serverOverviewDTO struct {
	ID                int64       `json:"id"`
	Name              string      `json:"name"`
	Hostname          string      `json:"hostname"`
	Port              int         `json:"port"`
	Username          string      `json:"username"`
	AuthMethod        string      `json:"authMethod"`
	CredentialStatus  string      `json:"credentialStatus"`
	HostKeyStatus     string      `json:"hostKeyStatus"`
	Status            string      `json:"status"`
	OS                *string     `json:"os"`
	Kernel            *string     `json:"kernel"`
	Architecture      *string     `json:"architecture"`
	RemoteHostname    *string     `json:"remoteHostname"`
	LastTestedAt      *string     `json:"lastTestedAt"`
	CreatedAt         string      `json:"createdAt"`
	UpdatedAt         string      `json:"updatedAt"`
	Groups            []orgRefDTO `json:"groups"`
	Tags              []orgRefDTO `json:"tags"`
	Health            string      `json:"health"`
	Freshness         string      `json:"freshness"`
	CheckedAt         *string     `json:"checkedAt"`
	LastSuccessAt     *string     `json:"lastSuccessAt"`
	LatencyMS         *int64      `json:"latencyMs"`
	CPUPercent        *float64    `json:"cpuPercent"`
	MemoryUsedPercent *float64    `json:"memoryUsedPercent"`
	PendingUpdates    *int        `json:"pendingUpdates"`
	SecurityUpdates   *int        `json:"securityUpdates"`
	RebootRequired    *bool       `json:"rebootRequired"`
	PackageManager    *string     `json:"packageManager"`
	PowerMode         string      `json:"powerMode"`
	IdleWatts         *float64    `json:"idleWatts"`
	MaxWatts          *float64    `json:"maxWatts"`
	PowerWatts        *float64    `json:"powerWatts"`
	PowerSource       *string     `json:"powerSource"`
	TempCPUC          *float64    `json:"tempCpuC,omitempty"`
	TempMaxC          *float64    `json:"tempMaxC,omitempty"`
	EnergyKWh24h      *float64    `json:"energyKwh24h"`
	EnergyKWh7d       *float64    `json:"energyKwh7d"`
	EnergyKWh30d      *float64    `json:"energyKwh30d"`
	ErrorCode         *string     `json:"errorCode"`
	// StaleAfterSeconds is the truncated whole-second value kept for
	// compatibility. Use StaleAfterMs for precise client calculations.
	StaleAfterSeconds int64 `json:"staleAfterSeconds"`
	StaleAfterMs      int64 `json:"staleAfterMs"`
	InMaintenance     bool  `json:"in_maintenance"`
}

func toServerOverviewDTO(v server.ServerOverview) serverOverviewDTO {
	return serverOverviewDTO{
		ID: v.ID, Name: v.Name, Hostname: v.Hostname, Port: v.Port,
		Username: v.Username, AuthMethod: v.AuthMethod,
		CredentialStatus: v.CredentialStatus, HostKeyStatus: v.HostKeyStatus, Status: v.Status,
		OS: v.OS, Kernel: v.Kernel, Architecture: v.Architecture, RemoteHostname: v.RemoteHostname,
		LastTestedAt: timeOrNilTime(v.LastTestedAt),
		CreatedAt:    timeString(v.CreatedAt), UpdatedAt: timeString(v.UpdatedAt),
		Groups: toOrgRefs(v.Groups), Tags: toOrgRefs(v.Tags),
		Health: v.Health, Freshness: string(v.Freshness),
		CheckedAt: timeOrNilTime(v.CheckedAt), LastSuccessAt: timeOrNilTime(v.LastSuccessAt),
		LatencyMS: v.LatencyMS, CPUPercent: v.CPUPercent,
		MemoryUsedPercent: v.MemoryUsedPercent,
		PendingUpdates:    v.PendingUpdates,
		SecurityUpdates:   v.SecurityUpdates,
		RebootRequired:    v.RebootRequired,
		PackageManager:    v.PackageManager,
		PowerMode:         v.PowerMode,
		IdleWatts:         v.IdleWatts,
		MaxWatts:          v.MaxWatts,
		PowerWatts:        v.PowerWatts,
		PowerSource:       v.PowerSource,
		TempCPUC:          v.TempCPUC,
		TempMaxC:          v.TempMaxC,
		EnergyKWh24h:      v.EnergyKWh24h,
		EnergyKWh7d:       v.EnergyKWh7d,
		EnergyKWh30d:      v.EnergyKWh30d,
		ErrorCode:         v.ErrorCode,
		StaleAfterSeconds: int64(v.StaleAfter / time.Second),
		StaleAfterMs:      int64(v.StaleAfter / time.Millisecond),
	}
}

type monitoringDTO struct {
	ServerID  int64  `json:"serverId"`
	Freshness string `json:"freshness"`
	// StaleAfterSeconds is truncated whole seconds, retained for compatibility.
	StaleAfterSeconds int64                  `json:"staleAfterSeconds"`
	StaleAfterMs      int64                  `json:"staleAfterMs"`
	Snapshot          *monitoringSnapshotDTO `json:"snapshot"`
}

type monitoringSnapshotDTO struct {
	OperationalStatus string                     `json:"operationalStatus"`
	MetricValidity    metricValidityDTO          `json:"metricValidity"`
	CheckedAt         *string                    `json:"checkedAt"`
	LastSuccessAt     *string                    `json:"lastSuccessAt"`
	LatencyMS         *int64                     `json:"latencyMs"`
	System            monitoringSystemDTO        `json:"system"`
	UptimeSeconds     *int64                     `json:"uptimeSeconds"`
	Load              monitoringLoadDTO          `json:"load"`
	CPUPercent        *float64                   `json:"cpuPercent"`
	CPUBreakdown      *monitoringCPUBreakdownDTO `json:"cpuBreakdown,omitempty"`
	Memory            monitoringMemoryDTO        `json:"memory"`
	Disk              *server.DiskData           `json:"disk"`
	Network           *monitoringNetworkDTO      `json:"network,omitempty"`
	CapabilityData    *server.CapabilityData     `json:"capabilityData"`
	Collectors        *server.CollectorStatus    `json:"collectors"`
	PendingUpdates    *int                       `json:"pendingUpdates"`
	SecurityUpdates   *int                       `json:"securityUpdates"`
	RebootRequired    *bool                      `json:"rebootRequired"`
	PackageManager    *string                    `json:"packageManager"`
	PowerWatts        *float64                   `json:"powerWatts"`
	PowerSource       *string                    `json:"powerSource"`
	Temperature       *monitoringTemperatureDTO  `json:"temperature,omitempty"`
	ErrorCode         *string                    `json:"errorCode"`
}

type monitoringTemperatureDTO struct {
	CPUC    *float64            `json:"cpuC,omitempty"`
	MaxC    *float64            `json:"maxC,omitempty"`
	Sensors []server.TempSensor `json:"sensors,omitempty"`
}

type monitoringSystemDTO struct {
	LogicalCPUs      *int    `json:"logicalCpus,omitempty"`
	DetectedHostname *string `json:"detectedHostname"`
	OSID             *string `json:"osId"`
	OSName           *string `json:"osName"`
	OSVersion        *string `json:"osVersion"`
	KernelVersion    *string `json:"kernelVersion"`
	Architecture     *string `json:"architecture"`
}

type monitoringLoadDTO struct {
	Load1        *float64 `json:"load1"`
	Load5        *float64 `json:"load5"`
	Load15       *float64 `json:"load15"`
	RunqSize     *int     `json:"runqSize,omitempty"`
	ProcsTotal   *int     `json:"procsTotal,omitempty"`
	ProcsBlocked *int     `json:"procsBlocked,omitempty"`
}

type monitoringCPUBreakdownDTO struct {
	UserPct   *float64 `json:"userPct"`
	SystemPct *float64 `json:"systemPct"`
	IowaitPct *float64 `json:"iowaitPct"`
	IRQPct    *float64 `json:"irqPct"`
	OtherPct  *float64 `json:"otherPct"`
	IdlePct   *float64 `json:"idlePct"`
}

type monitoringNetworkDTO struct {
	Interface *string  `json:"interface"`
	RXBps     *float64 `json:"rxBps"`
	TXBps     *float64 `json:"txBps"`
	RXErrors  *int64   `json:"rxErrors"`
	TXErrors  *int64   `json:"txErrors"`
	SampledAt *string  `json:"sampledAt"`
}

type monitoringMemoryDTO struct {
	TotalBytes     *int64   `json:"totalBytes"`
	AvailableBytes *int64   `json:"availableBytes"`
	UsedPercent    *float64 `json:"usedPercent"`
}

func toMonitoringDTO(v server.MonitoringView) monitoringDTO {
	out := monitoringDTO{
		ServerID: v.ServerID, Freshness: string(v.Freshness),
		StaleAfterSeconds: int64(v.StaleAfter / time.Second),
		StaleAfterMs:      int64(v.StaleAfter / time.Millisecond),
	}
	if v.Snapshot == nil {
		return out
	}
	s := v.Snapshot
	var logicalCPUs *int
	if s.CapabilityData != nil && s.CapabilityData.CPUCount != nil {
		v := *s.CapabilityData.CPUCount
		logicalCPUs = &v
	} else if s.CPUCores != nil {
		v := *s.CPUCores
		logicalCPUs = &v
	}
	var cpuBreakdown *monitoringCPUBreakdownDTO
	if s.CPUUserPct != nil || s.CPUSystemPct != nil || s.CPUIowaitPct != nil ||
		s.CPUIRQPct != nil || s.CPUOtherPct != nil || s.CPUIdlePct != nil {
		cpuBreakdown = &monitoringCPUBreakdownDTO{
			UserPct:   s.CPUUserPct,
			SystemPct: s.CPUSystemPct,
			IowaitPct: s.CPUIowaitPct,
			IRQPct:    s.CPUIRQPct,
			OtherPct:  s.CPUOtherPct,
			IdlePct:   s.CPUIdlePct,
		}
	}
	var network *monitoringNetworkDTO
	if s.NetInterface != nil || s.NetRXBps != nil || s.NetTXBps != nil ||
		s.NetRXErrors != nil || s.NetTXErrors != nil || s.NetSampledAt != nil {
		network = &monitoringNetworkDTO{
			Interface: s.NetInterface,
			RXBps:     s.NetRXBps,
			TXBps:     s.NetTXBps,
			RXErrors:  s.NetRXErrors,
			TXErrors:  s.NetTXErrors,
			SampledAt: timeOrNilTime(s.NetSampledAt),
		}
	}
	var temperature *monitoringTemperatureDTO
	if s.TempCPUC != nil || s.TempMaxC != nil || len(s.TempSensors) > 0 {
		temperature = &monitoringTemperatureDTO{
			CPUC:    s.TempCPUC,
			MaxC:    s.TempMaxC,
			Sensors: s.TempSensors,
		}
	}
	out.Snapshot = &monitoringSnapshotDTO{
		OperationalStatus: s.OperationalStatus,
		MetricValidity:    evaluateMetricValidity(s),
		CheckedAt:         timeOrNilTime(s.CheckedAt), LastSuccessAt: timeOrNilTime(s.LastSuccessAt),
		LatencyMS: s.LatencyMS,
		System: monitoringSystemDTO{
			LogicalCPUs:      logicalCPUs,
			DetectedHostname: s.DetectedHostname, OSID: s.OSID, OSName: s.OSName,
			OSVersion: s.OSVersion, KernelVersion: s.KernelVersion, Architecture: s.Architecture,
		},
		UptimeSeconds: s.UptimeSeconds,
		Load: monitoringLoadDTO{
			Load1:        s.Load1,
			Load5:        s.Load5,
			Load15:       s.Load15,
			RunqSize:     s.RunqSize,
			ProcsTotal:   s.ProcsTotal,
			ProcsBlocked: s.ProcsBlocked,
		},
		CPUPercent:   s.CPUPercent,
		CPUBreakdown: cpuBreakdown,
		Memory: monitoringMemoryDTO{
			TotalBytes: s.MemoryTotalBytes, AvailableBytes: s.MemoryAvailableBytes,
			UsedPercent: s.MemoryUsedPercent,
		},
		Disk: s.DiskData, Network: network, CapabilityData: s.CapabilityData,
		Collectors:      s.CollectorStatus,
		PendingUpdates:  s.PendingUpdates,
		SecurityUpdates: s.SecurityUpdates,
		RebootRequired:  s.RebootRequired,
		PackageManager:  s.PackageManager,
		PowerWatts:      s.PowerWatts,
		PowerSource:     s.PowerSource,
		Temperature:     temperature,
		ErrorCode:       s.ErrorCode,
	}
	return out
}

type telemetryHistoryDTO struct {
	ServerID      int64                     `json:"serverId"`
	Range         string                    `json:"range"`
	BucketSeconds int64                     `json:"bucketSeconds"`
	From          string                    `json:"from"`
	To            string                    `json:"to"`
	Summary       telemetrySummaryDTO       `json:"summary"`
	Points        []telemetryPointDTO       `json:"points"`
	Alerts        []telemetryAlertMarkerDTO `json:"alerts"`
}

type metricSummaryStatsDTO struct {
	Min    *float64 `json:"min"`
	Avg    *float64 `json:"avg"`
	Max    *float64 `json:"max"`
	Latest *float64 `json:"latest"`
}

type telemetrySummaryDTO struct {
	TotalSamples  int64                  `json:"totalSamples"`
	UptimePercent *float64               `json:"uptimePercent"`
	CPUCores      *int                   `json:"cpuCores,omitempty"`
	NetInterface  *string                `json:"netInterface,omitempty"`
	CPUPercent    metricSummaryStatsDTO  `json:"cpuPercent"`
	MemoryPercent metricSummaryStatsDTO  `json:"memoryPercent"`
	DiskPercent   metricSummaryStatsDTO  `json:"diskPercent"`
	Load1         metricSummaryStatsDTO  `json:"load1"`
	LatencyMS     metricSummaryStatsDTO  `json:"latencyMs"`
	PowerWatts    metricSummaryStatsDTO  `json:"powerWatts"`
	NetRXBps      metricSummaryStatsDTO  `json:"netRxBps"`
	NetTXBps      metricSummaryStatsDTO  `json:"netTxBps"`
	TempCPUC      *metricSummaryStatsDTO `json:"tempCpuC,omitempty"`
	TempMaxC      *metricSummaryStatsDTO `json:"tempMaxC,omitempty"`
	EnergyKWh24h  *float64               `json:"energyKwh24h"`
	EnergyKWh7d   *float64               `json:"energyKwh7d"`
	EnergyKWh30d  *float64               `json:"energyKwh30d"`
}

type telemetryPointDTO struct {
	Timestamp        string   `json:"timestamp"`
	SampleCount      int64    `json:"sampleCount"`
	Status           string   `json:"status"`
	CPUPercentAvg    *float64 `json:"cpuPercentAvg"`
	CPUPercentMax    *float64 `json:"cpuPercentMax"`
	CPUUserPctAvg    *float64 `json:"cpuUserPctAvg,omitempty"`
	CPUSystemPctAvg  *float64 `json:"cpuSystemPctAvg,omitempty"`
	CPUIowaitPctAvg  *float64 `json:"cpuIowaitPctAvg,omitempty"`
	CPUIRQPctAvg     *float64 `json:"cpuIrqPctAvg,omitempty"`
	CPUOtherPctAvg   *float64 `json:"cpuOtherPctAvg,omitempty"`
	CPUIdlePctAvg    *float64 `json:"cpuIdlePctAvg,omitempty"`
	MemoryPercentAvg *float64 `json:"memoryPercentAvg"`
	MemoryPercentMax *float64 `json:"memoryPercentMax"`
	DiskPercentAvg   *float64 `json:"diskPercentAvg"`
	DiskPercentMax   *float64 `json:"diskPercentMax"`
	Load1Avg         *float64 `json:"load1Avg"`
	Load1Max         *float64 `json:"load1Max"`
	Load5Avg         *float64 `json:"load5Avg,omitempty"`
	Load15Avg        *float64 `json:"load15Avg,omitempty"`
	RunqSizeAvg      *float64 `json:"runqSizeAvg,omitempty"`
	RunqSizeMax      *int     `json:"runqSizeMax,omitempty"`
	ProcsTotalAvg    *float64 `json:"procsTotalAvg,omitempty"`
	ProcsBlockedAvg  *float64 `json:"procsBlockedAvg,omitempty"`
	ProcsBlockedMax  *int     `json:"procsBlockedMax,omitempty"`
	CPUCores         *int     `json:"cpuCores,omitempty"`
	LatencyMSAvg     *float64 `json:"latencyMsAvg"`
	LatencyMSMax     *float64 `json:"latencyMsMax"`
	PowerWattsAvg    *float64 `json:"powerWattsAvg"`
	PowerWattsMax    *float64 `json:"powerWattsMax"`
	NetRXBpsAvg      *float64 `json:"netRxBpsAvg,omitempty"`
	NetRXBpsMax      *float64 `json:"netRxBpsMax,omitempty"`
	NetTXBpsAvg      *float64 `json:"netTxBpsAvg,omitempty"`
	NetTXBpsMax      *float64 `json:"netTxBpsMax,omitempty"`
	NetRXErrorsSum   *int64   `json:"netRxErrorsSum,omitempty"`
	NetTXErrorsSum   *int64   `json:"netTxErrorsSum,omitempty"`
	TempCPUCAvg      *float64 `json:"tempCpuCAvg,omitempty"`
	TempCPUCMax      *float64 `json:"tempCpuCMax,omitempty"`
	TempMaxCAvg      *float64 `json:"tempMaxCAvg,omitempty"`
	TempMaxCMax      *float64 `json:"tempMaxCMax,omitempty"`
}

type telemetryAlertMarkerDTO struct {
	ID        int64  `json:"id"`
	RuleID    *int64 `json:"ruleId"`
	RuleName  string `json:"ruleName"`
	EventType string `json:"eventType"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
	Timestamp string `json:"timestamp"`
}

func toMetricSummaryStatsDTO(s server.MetricSummaryStats) metricSummaryStatsDTO {
	return metricSummaryStatsDTO{
		Min:    s.Min,
		Avg:    s.Avg,
		Max:    s.Max,
		Latest: s.Latest,
	}
}

func toMetricSummaryStatsDTOPtr(s *server.MetricSummaryStats) *metricSummaryStatsDTO {
	if s == nil {
		return nil
	}
	v := toMetricSummaryStatsDTO(*s)
	return &v
}

func toTelemetryHistoryDTO(h server.TelemetryHistory) telemetryHistoryDTO {
	points := make([]telemetryPointDTO, 0, len(h.Points))
	for _, p := range h.Points {
		points = append(points, telemetryPointDTO{
			Timestamp:        timeString(p.Timestamp),
			SampleCount:      p.SampleCount,
			Status:           p.Status,
			CPUPercentAvg:    p.CPUPercentAvg,
			CPUPercentMax:    p.CPUPercentMax,
			CPUUserPctAvg:    p.CPUUserPctAvg,
			CPUSystemPctAvg:  p.CPUSystemPctAvg,
			CPUIowaitPctAvg:  p.CPUIowaitPctAvg,
			CPUIRQPctAvg:     p.CPUIRQPctAvg,
			CPUOtherPctAvg:   p.CPUOtherPctAvg,
			CPUIdlePctAvg:    p.CPUIdlePctAvg,
			MemoryPercentAvg: p.MemoryPercentAvg,
			MemoryPercentMax: p.MemoryPercentMax,
			DiskPercentAvg:   p.DiskPercentAvg,
			DiskPercentMax:   p.DiskPercentMax,
			Load1Avg:         p.Load1Avg,
			Load1Max:         p.Load1Max,
			Load5Avg:         p.Load5Avg,
			Load15Avg:        p.Load15Avg,
			RunqSizeAvg:      p.RunqSizeAvg,
			RunqSizeMax:      p.RunqSizeMax,
			ProcsTotalAvg:    p.ProcsTotalAvg,
			ProcsBlockedAvg:  p.ProcsBlockedAvg,
			ProcsBlockedMax:  p.ProcsBlockedMax,
			CPUCores:         p.CPUCores,
			LatencyMSAvg:     p.LatencyMSAvg,
			LatencyMSMax:     p.LatencyMSMax,
			PowerWattsAvg:    p.PowerWattsAvg,
			PowerWattsMax:    p.PowerWattsMax,
			NetRXBpsAvg:      p.NetRXBpsAvg,
			NetRXBpsMax:      p.NetRXBpsMax,
			NetTXBpsAvg:      p.NetTXBpsAvg,
			NetTXBpsMax:      p.NetTXBpsMax,
			NetRXErrorsSum:   p.NetRXErrorsSum,
			NetTXErrorsSum:   p.NetTXErrorsSum,
			TempCPUCAvg:      p.TempCPUCAvg,
			TempCPUCMax:      p.TempCPUCMax,
			TempMaxCAvg:      p.TempMaxCAvg,
			TempMaxCMax:      p.TempMaxCMax,
		})
	}
	alerts := make([]telemetryAlertMarkerDTO, 0, len(h.Alerts))
	for _, a := range h.Alerts {
		alerts = append(alerts, telemetryAlertMarkerDTO{
			ID:        a.ID,
			RuleID:    a.RuleID,
			RuleName:  a.RuleName,
			EventType: a.EventType,
			Severity:  a.Severity,
			Summary:   a.Summary,
			Timestamp: timeString(a.Timestamp),
		})
	}
	return telemetryHistoryDTO{
		ServerID:      h.ServerID,
		Range:         h.Range,
		BucketSeconds: h.BucketSeconds,
		From:          timeString(h.From),
		To:            timeString(h.To),
		Summary: telemetrySummaryDTO{
			TotalSamples:  h.Summary.TotalSamples,
			UptimePercent: h.Summary.UptimePercent,
			CPUCores:      h.Summary.CPUCores,
			NetInterface:  h.Summary.NetInterface,
			CPUPercent:    toMetricSummaryStatsDTO(h.Summary.CPUPercent),
			MemoryPercent: toMetricSummaryStatsDTO(h.Summary.MemoryPercent),
			DiskPercent:   toMetricSummaryStatsDTO(h.Summary.DiskPercent),
			Load1:         toMetricSummaryStatsDTO(h.Summary.Load1),
			LatencyMS:     toMetricSummaryStatsDTO(h.Summary.LatencyMS),
			PowerWatts:    toMetricSummaryStatsDTO(h.Summary.PowerWatts),
			NetRXBps:      toMetricSummaryStatsDTO(h.Summary.NetRXBps),
			NetTXBps:      toMetricSummaryStatsDTO(h.Summary.NetTXBps),
			TempCPUC:      toMetricSummaryStatsDTOPtr(h.Summary.TempCPUC),
			TempMaxC:      toMetricSummaryStatsDTOPtr(h.Summary.TempMaxC),
			EnergyKWh24h:  h.Summary.EnergyKWh24h,
			EnergyKWh7d:   h.Summary.EnergyKWh7d,
			EnergyKWh30d:  h.Summary.EnergyKWh30d,
		},
		Points: points,
		Alerts: alerts,
	}
}
