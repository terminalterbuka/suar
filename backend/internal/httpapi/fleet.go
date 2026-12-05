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
)

type FleetService interface {
	Overview(ctx context.Context, q server.FleetQuery) (server.FleetPage, error)
	ServerOverview(ctx context.Context, id int64) (server.ServerOverview, error)
	Monitoring(ctx context.Context, id int64) (server.MonitoringView, error)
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
	Total    int64 `json:"total"`
	Online   int64 `json:"online"`
	Degraded int64 `json:"degraded"`
	Offline  int64 `json:"offline"`
	Unknown  int64 `json:"unknown"`
	Stale    int64 `json:"stale"`
}

type fleetRowDTO struct {
	ID                int64             `json:"id"`
	Name              string            `json:"name"`
	Hostname          string            `json:"hostname"`
	Port              int               `json:"port"`
	Username          string            `json:"username"`
	AuthMethod        string            `json:"authMethod"`
	Status            string            `json:"status"`
	HostKeyStatus     string            `json:"hostKeyStatus"`
	OS                *string           `json:"os"`
	Architecture      *string           `json:"architecture"`
	RemoteHostname    *string           `json:"remoteHostname"`
	Groups            []orgRefDTO       `json:"groups"`
	Tags              []orgRefDTO       `json:"tags"`
	Health            string            `json:"health"`
	Freshness         string            `json:"freshness"`
	CheckedAt         *string           `json:"checkedAt"`
	LastSuccessAt     *string           `json:"lastSuccessAt"`
	LatencyMS         *int64            `json:"latencyMs"`
	CPUPercent        *float64          `json:"cpuPercent"`
	MemoryUsedPercent *float64          `json:"memoryUsedPercent"`
	Load1             *float64          `json:"load1"`
	DiskUsedPercent   *float64          `json:"diskUsedPercent"`
	ErrorCode         *string           `json:"errorCode"`
	MetricValidity    metricValidityDTO `json:"metricValidity"`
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
		HostKeyStatus: row.HostKeyStatus,
		OS:            row.OS, Architecture: row.Architecture, RemoteHostname: row.RemoteHostname,
		Groups: toOrgRefs(row.Groups), Tags: toOrgRefs(row.Tags),
		Health: row.Health, Freshness: string(row.Freshness),
		CheckedAt: timeOrNilTime(row.CheckedAt), LastSuccessAt: timeOrNilTime(row.LastSuccessAt),
		LatencyMS: row.LatencyMS, CPUPercent: row.CPUPercent,
		MemoryUsedPercent: row.MemoryUsedPercent, Load1: row.Load1,
		DiskUsedPercent: row.DiskUsedPercent, ErrorCode: row.ErrorCode,
		MetricValidity: evaluateMetricValidity(row.Snapshot),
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
	if errors.Is(err, server.ErrInvalidFleetQuery) {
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
	mux.HandleFunc("GET /api/v1/servers/{id}/overview", read(handleServerOverview(d)))
	mux.HandleFunc("GET /api/v1/servers/{id}/monitoring", read(handleServerMonitoring(d)))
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
		writeJSON(w, http.StatusOK, toFleetResponse(page, query))
	}
}

func handleServerOverview(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		overview, err := d.Fleet.ServerOverview(r.Context(), id)
		if err != nil {
			writeFleetError(w, d.Log, err)
			return
		}
		writeJSON(w, http.StatusOK, toServerOverviewDTO(overview))
	}
}

func handleServerMonitoring(d Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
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
	ErrorCode         *string     `json:"errorCode"`
	// StaleAfterSeconds is the truncated whole-second value kept for
	// compatibility. Use StaleAfterMs for precise client calculations.
	StaleAfterSeconds int64 `json:"staleAfterSeconds"`
	StaleAfterMs      int64 `json:"staleAfterMs"`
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
		MemoryUsedPercent: v.MemoryUsedPercent, ErrorCode: v.ErrorCode,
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
	OperationalStatus string                  `json:"operationalStatus"`
	MetricValidity    metricValidityDTO       `json:"metricValidity"`
	CheckedAt         *string                 `json:"checkedAt"`
	LastSuccessAt     *string                 `json:"lastSuccessAt"`
	LatencyMS         *int64                  `json:"latencyMs"`
	System            monitoringSystemDTO     `json:"system"`
	UptimeSeconds     *int64                  `json:"uptimeSeconds"`
	Load              monitoringLoadDTO       `json:"load"`
	CPUPercent        *float64                `json:"cpuPercent"`
	Memory            monitoringMemoryDTO     `json:"memory"`
	Disk              *server.DiskData        `json:"disk"`
	CapabilityData    *server.CapabilityData  `json:"capabilityData"`
	Collectors        *server.CollectorStatus `json:"collectors"`
	ErrorCode         *string                 `json:"errorCode"`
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
	Load1  *float64 `json:"load1"`
	Load5  *float64 `json:"load5"`
	Load15 *float64 `json:"load15"`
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
		Load:          monitoringLoadDTO{Load1: s.Load1, Load5: s.Load5, Load15: s.Load15},
		CPUPercent:    s.CPUPercent,
		Memory: monitoringMemoryDTO{
			TotalBytes: s.MemoryTotalBytes, AvailableBytes: s.MemoryAvailableBytes,
			UsedPercent: s.MemoryUsedPercent,
		},
		Disk: s.DiskData, CapabilityData: s.CapabilityData,
		Collectors: s.CollectorStatus, ErrorCode: s.ErrorCode,
	}
	return out
}
