package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

type fleetFixture struct {
	handler  http.Handler
	serverID int64
	store    *server.Store
}

func newFleetFixture(t *testing.T, role auth.Role) *fleetFixture {
	return newFleetFixtureWithStaleAfter(t, role, 2*time.Minute)
}

func newFleetFixtureWithStaleAfter(t *testing.T, role auth.Role, staleAfter time.Duration) *fleetFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := server.NewStore(db)
	created, err := store.Create(ctx, nil, server.Server{
		Name: "fleet-target", Hostname: "fleet.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	fleet := server.NewFleetService(store, nil, staleAfter)
	fleet.SetClock(func() time.Time { return time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC) })
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 5, Username: "tester", Role: role}}
	handler := NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:  authSvc,
		Fleet: fleet,
	})
	return &fleetFixture{handler: handler, serverID: created.ID, store: store}
}

func (f *fleetFixture) do(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestFleetRBACAndResponse(t *testing.T) {
	for _, tc := range []struct {
		role   auth.Role
		status int
	}{
		{auth.RoleAdmin, http.StatusOK},
		{auth.RoleOperator, http.StatusOK},
		{auth.RoleViewer, http.StatusOK},
	} {
		f := newFleetFixture(t, tc.role)
		rec := f.do("/api/v1/fleet/overview")
		if rec.Code != tc.status {
			t.Fatalf("role %s status = %d: %s", tc.role, rec.Code, rec.Body.String())
		}
		if tc.status != http.StatusOK {
			continue
		}
		var response fleetResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.Summary.Total != 1 || response.Summary.Unknown != 1 ||
			len(response.Servers) != 1 || response.Pagination.Total != 1 {
			t.Fatalf("response = %+v", response)
		}
		if response.Servers[0].Freshness != "unknown" || response.Servers[0].Health != "unknown" {
			t.Fatalf("row = %+v", response.Servers[0])
		}
		if response.Servers[0].Heartbeats == nil || len(response.Servers[0].Heartbeats) != 0 || response.Servers[0].UptimePercent != nil {
			t.Fatalf("empty heartbeat contract = %+v", response.Servers[0])
		}
		if response.Filters.Freshness != "all" || response.Filters.Sort != "name" || response.Filters.Dir != "asc" {
			t.Fatalf("filters = %+v", response.Filters)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"heartbeats":[]`) || !strings.Contains(body, `"uptimePercent":null`) {
			t.Fatalf("missing empty heartbeat JSON fields: %s", body)
		}
		for _, secret := range []string{"credentialCiphertext", "privateKey", "ciphertext"} {
			if strings.Contains(body, secret) {
				t.Fatalf("response leaked %q: %s", secret, body)
			}
		}
	}

	f := newFleetFixture(t, auth.RoleAdmin)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/overview", nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d", rec.Code)
	}
}

func TestFleetQueryValidation(t *testing.T) {
	bad := []string{
		"/api/v1/fleet/overview?page=0",
		"/api/v1/fleet/overview?page=100001",
		"/api/v1/fleet/overview?page=abc",
		"/api/v1/fleet/overview?pageSize=0",
		"/api/v1/fleet/overview?pageSize=101",
		"/api/v1/fleet/overview?groupId=0",
		"/api/v1/fleet/overview?groupId=-1",
		"/api/v1/fleet/overview?health=bogus",
		"/api/v1/fleet/overview?freshness=bogus",
		"/api/v1/fleet/overview?sort=bogus",
		"/api/v1/fleet/overview?dir=sideways",
		"/api/v1/fleet/overview?page=1&page=2",
		"/api/v1/fleet/overview?groupId=1&groupId=2",
		"/api/v1/fleet/overview?q=" + strings.Repeat("x", 129),
		"/api/v1/fleet/overview?page=999999999999999999999999",
	}
	for _, path := range bad {
		f := newFleetFixture(t, auth.RoleAdmin)
		if rec := f.do(path); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
	good := []string{
		"/api/v1/fleet/overview",
		"/api/v1/fleet/overview?page=2&pageSize=100",
		"/api/v1/fleet/overview?health=online&freshness=fresh&sort=checkedAt&dir=desc",
		"/api/v1/fleet/overview?unknownParam=ignored",
		"/api/v1/fleet/overview?q=" + strings.Repeat("x", 128),
	}
	for _, path := range good {
		f := newFleetFixture(t, auth.RoleAdmin)
		if rec := f.do(path); rec.Code != http.StatusOK {
			t.Fatalf("%s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}

func TestFleetServerEndpoints(t *testing.T) {
	f := newFleetFixture(t, auth.RoleAdmin)
	id := f.serverID

	monitoringPath := "/api/v1/servers/" + strconv.FormatInt(id, 10) + "/monitoring"
	rec := f.do(monitoringPath)
	if rec.Code != http.StatusOK {
		t.Fatalf("monitoring = %d", rec.Code)
	}
	var view monitoringDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Snapshot != nil || view.Freshness != "unknown" || view.StaleAfterSeconds != 120 {
		t.Fatalf("no snapshot view = %+v", view)
	}

	rec = f.do("/api/v1/servers/" + strconv.FormatInt(id, 10) + "/overview")
	if rec.Code != http.StatusOK {
		t.Fatalf("overview = %d: %s", rec.Code, rec.Body.String())
	}
	var overview serverOverviewDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if overview.ID != id || overview.Health != "unknown" || overview.Freshness != "unknown" {
		t.Fatalf("overview = %+v", overview)
	}
	if overview.Groups == nil || overview.Tags == nil {
		t.Fatal("organization collections must be []")
	}

	rec = f.do("/api/v1/servers/999999/monitoring")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing server = %d", rec.Code)
	}
	rec = f.do("/api/v1/servers/not-a-number/overview")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("invalid id = %d", rec.Code)
	}

	rec = f.do("/api/v1/servers/" + strconv.FormatInt(id, 10) + "/telemetry/history?range=1h")
	if rec.Code != http.StatusOK {
		t.Fatalf("telemetry history = %d: %s", rec.Code, rec.Body.String())
	}
	var history telemetryHistoryDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &history); err != nil {
		t.Fatal(err)
	}
	if history.ServerID != id || history.Range != "1h" || history.BucketSeconds != 60 ||
		history.Points == nil || history.Alerts == nil {
		t.Fatalf("telemetry history = %+v", history)
	}
}

func TestStaleAfterPrecisionInResponses(t *testing.T) {
	for _, tc := range []struct {
		configured time.Duration
		ms         int64
		seconds    int64
	}{
		{1500 * time.Millisecond, 1500, 1},
		{2 * time.Second, 2000, 2},
		{90 * time.Second, 90000, 90},
	} {
		f := newFleetFixtureWithStaleAfter(t, auth.RoleAdmin, tc.configured)
		rec := f.do("/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/monitoring")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		wantMs := `"staleAfterMs":` + strconv.FormatInt(tc.ms, 10)
		wantSeconds := `"staleAfterSeconds":` + strconv.FormatInt(tc.seconds, 10)
		if !strings.Contains(body, wantMs) || !strings.Contains(body, wantSeconds) {
			t.Fatalf("configured %v: body = %s, want %s and %s", tc.configured, body, wantMs, wantSeconds)
		}
	}
}

func TestMonitoringFullSnapshotSerialization(t *testing.T) {
	f := newFleetFixture(t, auth.RoleAdmin)
	code := "required_collector_failed"
	failedCode := "collector_failed"
	patch := server.MonitoringSnapshotPatch{
		ServerID:             f.serverID,
		OperationalStatus:    "degraded",
		CheckedAt:            time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC),
		LatencyMS:            server.SetValue[int64](42),
		UptimeSeconds:        server.SetValue[int64](12345),
		CPUPercent:           server.SetValue(12.5),
		Load1:                server.SetValue(0.4),
		MemoryTotalBytes:     server.SetValue[int64](1024),
		MemoryAvailableBytes: server.SetValue[int64](512),
		MemoryUsedPercent:    server.SetValue[float64](50),
		ErrorCodeStage:       server.ErrorStageCollectorEvaluation,
		ErrorCode:            server.SetValue(code),
		DiskData: server.SetValue(server.DiskData{Root: &server.DiskRoot{
			Filesystem: "ext4", MountPoint: "/", TotalBytes: 1024,
			UsedBytes: 512, AvailableBytes: 512, UsedPercent: 50,
		}}),
		CapabilityData: server.SetValue(server.CapabilityData{
			CollectedAt:  "2026-11-20T11:59:00Z",
			Capabilities: []server.CapabilityEntry{{Capability: "systemctl", Available: true}},
		}),
		CollectorStatus: server.SetValue(server.CollectorStatus{
			"cpu":  {State: "ok"},
			"disk": {State: "failed", Code: &failedCode},
		}),
	}
	if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
		t.Fatal(err)
	}

	rec := f.do("/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/monitoring")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	var view map[string]any
	if err := json.Unmarshal([]byte(body), &view); err != nil {
		t.Fatal(err)
	}
	if view["freshness"] != "fresh" {
		t.Fatalf("freshness = %v", view["freshness"])
	}
	snapshot, ok := view["snapshot"].(map[string]any)
	if !ok {
		t.Fatalf("snapshot missing or null: %s", body)
	}
	if snapshot["operationalStatus"] != "degraded" || snapshot["latencyMs"] != float64(42) {
		t.Fatalf("snapshot summary = %+v", snapshot)
	}
	if snapshot["lastSuccessAt"] != nil {
		t.Fatalf("absent lastSuccessAt must stay null, got %v", snapshot["lastSuccessAt"])
	}
	rawCheckedAt, exists := snapshot["checkedAt"]
	if !exists {
		t.Fatalf("checkedAt missing from serialized snapshot: %s", body)
	}
	checkedAtValue, isString := rawCheckedAt.(string)
	if !isString {
		t.Fatalf("checkedAt type = %T, want string", rawCheckedAt)
	}
	const wantCheckedAt = "2026-11-20T11:59:00Z"
	if checkedAtValue != wantCheckedAt {
		t.Fatalf("checkedAt = %q, want %q", checkedAtValue, wantCheckedAt)
	}
	parsedCheckedAt, err := time.Parse(time.RFC3339, checkedAtValue)
	if err != nil {
		t.Fatalf("checkedAt %q is not RFC3339: %v", checkedAtValue, err)
	}
	wantTime := time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC)
	if !parsedCheckedAt.Equal(wantTime) {
		t.Fatalf("parsed checkedAt = %v, want %v", parsedCheckedAt, wantTime)
	}
	collectors, ok := snapshot["collectors"].(map[string]any)
	if !ok || collectors["cpu"] == nil || collectors["disk"] == nil {
		t.Fatalf("collectors = %v", snapshot["collectors"])
	}
	disk, ok := snapshot["disk"].(map[string]any)
	if !ok || disk["root"] == nil {
		t.Fatalf("disk = %v", snapshot["disk"])
	}
	capability, ok := snapshot["capabilityData"].(map[string]any)
	if !ok {
		t.Fatalf("capabilityData = %v", snapshot["capabilityData"])
	}
	if errors, ok := capability["errors"].([]any); !ok || len(errors) != 0 {
		t.Fatalf("capability errors must be []: %v", capability["errors"])
	}
	for _, secret := range []string{"credentialCiphertext", "privateKey", "password", "ciphertext", "stdout"} {
		if strings.Contains(body, secret) {
			t.Fatalf("response leaked %q: %s", secret, body)
		}
	}
}

func TestFleetRowMetricValidityConsistency(t *testing.T) {
	newPatch := func() server.MonitoringSnapshotPatch {
		return server.MonitoringSnapshotPatch{
			OperationalStatus:    "online",
			CheckedAt:            time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC),
			LatencyMS:            server.SetValue[int64](42),
			UptimeSeconds:        server.SetValue[int64](12345),
			ErrorCodeStage:       server.ErrorStageFullSuccess,
			ErrorCode:            server.Clear[string](),
			CPUPercent:           server.SetValue(12.5),
			Load1:                server.SetValue(0.4),
			MemoryTotalBytes:     server.SetValue[int64](1024),
			MemoryAvailableBytes: server.SetValue[int64](512),
			MemoryUsedPercent:    server.SetValue[float64](50),
			DiskData: server.SetValue(server.DiskData{Root: &server.DiskRoot{
				Filesystem: "ext4", MountPoint: "/", TotalBytes: 1024,
				UsedBytes: 512, AvailableBytes: 512, UsedPercent: 50,
			}}),
		}
	}

	t.Run("valid values and zero", func(t *testing.T) {
		f := newFleetFixture(t, auth.RoleAdmin)
		patch := newPatch()
		patch.ServerID = f.serverID
		patch.CPUPercent = server.SetValue(0.0)
		if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
			t.Fatal(err)
		}
		rec := f.do("/api/v1/fleet/overview")
		var response fleetResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		row := response.Servers[0]
		if !row.MetricValidity.Valid || row.MetricValidity.CriticalInvalid {
			t.Fatalf("validity = %+v", row.MetricValidity)
		}
		if *row.CPUPercent != 0 || !row.MetricValidity.Metrics["cpu"].Valid {
			t.Fatalf("zero cpu = %v, check = %+v", row.CPUPercent, row.MetricValidity.Metrics["cpu"])
		}
		for _, name := range []string{"cpu", "memory", "disk"} {
			if !row.MetricValidity.Metrics[name].Critical {
				t.Fatalf("%s must be critical: %+v", name, row.MetricValidity.Metrics[name])
			}
		}
	})

	t.Run("invalid critical metric forwards reason", func(t *testing.T) {
		f := newFleetFixture(t, auth.RoleAdmin)
		patch := newPatch()
		patch.ServerID = f.serverID
		patch.MemoryTotalBytes = server.SetValue[int64](0)
		if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
			t.Fatal(err)
		}
		rec := f.do("/api/v1/fleet/overview")
		var response fleetResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		row := response.Servers[0]
		if row.MetricValidity.Valid || !row.MetricValidity.CriticalInvalid {
			t.Fatalf("validity = %+v", row.MetricValidity)
		}
		mem := row.MetricValidity.Metrics["memory"]
		if !mem.Available || mem.Valid || !strings.Contains(mem.Reason, "byte values") {
			t.Fatalf("memory check = %+v", mem)
		}
	})

	t.Run("unavailable metric and legacy compatibility", func(t *testing.T) {
		f := newFleetFixture(t, auth.RoleAdmin)
		rec := f.do("/api/v1/fleet/overview")
		var response fleetResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		row := response.Servers[0]
		if row.MetricValidity.Metrics["cpu"].Available || row.MetricValidity.CriticalInvalid {
			t.Fatalf("unavailable validity = %+v", row.MetricValidity)
		}
		if !strings.Contains(rec.Body.String(), `"metricValidity"`) {
			t.Fatal("fleet row must carry additive metricValidity field")
		}
	})
}

func TestFleetResponseDoesNotExposeInternalSnapshot(t *testing.T) {
	f := newFleetFixture(t, auth.RoleAdmin)
	patch := server.MonitoringSnapshotPatch{
		ServerID:             f.serverID,
		OperationalStatus:    "online",
		CheckedAt:            time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC),
		ErrorCodeStage:       server.ErrorStageFullSuccess,
		ErrorCode:            server.Clear[string](),
		CPUPercent:           server.SetValue(12.5),
		MemoryTotalBytes:     server.SetValue[int64](1024),
		MemoryAvailableBytes: server.SetValue[int64](512),
		MemoryUsedPercent:    server.SetValue[float64](50),
		DiskData: server.SetValue(server.DiskData{Root: &server.DiskRoot{
			Filesystem: "ext4", MountPoint: "/", TotalBytes: 1024,
			UsedBytes: 512, AvailableBytes: 512, UsedPercent: 50,
		}}),
	}
	if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
		t.Fatal(err)
	}
	rec := f.do("/api/v1/fleet/overview")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	body := strings.ToLower(rec.Body.String())
	for _, key := range []string{`"snapshot"`, `"snapshotid"`, `"internal"`, `"fleetrow"`} {
		if strings.Contains(body, key) {
			t.Fatalf("fleet response exposed internal field %s: %s", key, rec.Body.String())
		}
	}
}

func TestTemperatureHTTPContracts(t *testing.T) {
	f := newFleetFixture(t, auth.RoleAdmin)
	now := time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC)

	// VPS (no temperature) omits tempCpuC, tempMaxC, and temperature.
	if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, server.MonitoringSnapshotPatch{
		ServerID:          f.serverID,
		OperationalStatus: "online",
		CheckedAt:         now,
		ErrorCodeStage:    server.ErrorStageFullSuccess,
		ErrorCode:         server.Clear[string](),
	}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/v1/fleet/overview",
		"/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/overview",
		"/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/monitoring",
	} {
		rec := f.do(path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status = %d: %s", path, rec.Code, rec.Body.String())
		}
		body := rec.Body.String()
		for _, omitted := range []string{`"tempCpuC"`, `"tempMaxC"`, `"temperature"`} {
			if strings.Contains(body, omitted) {
				t.Fatalf("%s must omit %s when nil: %s", path, omitted, body)
			}
		}
	}

	// Host with sensors includes tempCpuC, tempMaxC, and temperature.
	if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, server.MonitoringSnapshotPatch{
		ServerID:          f.serverID,
		OperationalStatus: "online",
		CheckedAt:         now.Add(time.Second),
		TempCPUC:          server.SetValue(57.5),
		TempMaxC:          server.SetValue(63.0),
		TempSensors: server.SetValue([]server.TempSensor{
			{ID: "hwmon0:temp1", Name: "coretemp", Label: "Package id 0", Source: "hwmon", TempC: 57.5},
			{ID: "hwmon1:temp1", Name: "nvme", Label: "Composite", Source: "hwmon", TempC: 63.0},
		}),
		ErrorCodeStage: server.ErrorStageFullSuccess,
		ErrorCode:      server.Clear[string](),
	}); err != nil {
		t.Fatal(err)
	}

	fleetBody := f.do("/api/v1/fleet/overview").Body.String()
	if !strings.Contains(fleetBody, `"tempCpuC":57.5`) || !strings.Contains(fleetBody, `"tempMaxC":63`) {
		t.Fatalf("fleet overview missing temp fields: %s", fleetBody)
	}
	ovBody := f.do("/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/overview").Body.String()
	if !strings.Contains(ovBody, `"tempCpuC":57.5`) || !strings.Contains(ovBody, `"tempMaxC":63`) {
		t.Fatalf("server overview missing temp fields: %s", ovBody)
	}
	monBody := f.do("/api/v1/servers/" + strconv.FormatInt(f.serverID, 10) + "/monitoring").Body.String()
	if !strings.Contains(monBody, `"temperature":{"cpuC":57.5,"maxC":63,"sensors":[`) {
		t.Fatalf("monitoring missing temperature object: %s", monBody)
	}
}

func TestFleetOverviewHeartbeatsPayload(t *testing.T) {
	f := newFleetFixture(t, auth.RoleAdmin)
	base := time.Date(2026, 11, 20, 11, 59, 0, 0, time.UTC)

	for i := 0; i < 26; i++ {
		status := "online"
		switch {
		case i < 2:
			status = "offline"
		case i == 24:
			status = "degraded"
		case i == 25:
			status = "offline"
		}
		patch := server.MonitoringSnapshotPatch{
			ServerID:          f.serverID,
			OperationalStatus: status,
			CheckedAt:         base.Add(-time.Duration(25-i) * time.Minute),
			ErrorCodeStage:    server.ErrorStageFullSuccess,
			ErrorCode:         server.Clear[string](),
		}
		if err := f.store.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
			t.Fatal(err)
		}
	}

	rec := f.do("/api/v1/fleet/overview")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var response fleetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Servers) != 1 {
		t.Fatalf("servers = %d, want 1", len(response.Servers))
	}
	row := response.Servers[0]
	if len(row.Heartbeats) != server.FleetHeartbeatLimit {
		t.Fatalf("heartbeats len = %d, want %d", len(row.Heartbeats), server.FleetHeartbeatLimit)
	}
	if row.UptimePercent == nil || *row.UptimePercent != 95.8 {
		t.Fatalf("uptimePercent = %v, want 95.8", row.UptimePercent)
	}
	if row.Heartbeats[0].Status != "online" || row.Heartbeats[22].Status != "degraded" || row.Heartbeats[23].Status != "offline" {
		t.Fatalf("unexpected boundary statuses: first=%q [22]=%q last=%q",
			row.Heartbeats[0].Status, row.Heartbeats[22].Status, row.Heartbeats[23].Status)
	}
	var prev time.Time
	for i, hb := range row.Heartbeats {
		ts, err := time.Parse(time.RFC3339, hb.RecordedAt)
		if err != nil {
			t.Fatalf("heartbeat[%d].recordedAt %q invalid: %v", i, hb.RecordedAt, err)
		}
		if i > 0 && !ts.After(prev) {
			t.Fatalf("heartbeats not strictly ascending at %d: %v <= %v", i, ts, prev)
		}
		prev = ts
	}
}

func TestFleetOverviewHeartbeatsScopedRBAC(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := server.NewStore(db)
	now := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

	prodSrv, err := store.Create(ctx, nil, server.Server{
		Name: "prod-node", Hostname: "prod.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	stagingSrv, err := store.Create(ctx, nil, server.Server{
		Name: "staging-node", Hostname: "staging.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}

	var prodGroupID, stagingGroupID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('prod', 'prod', $1, $1) RETURNING id`,
		now).Scan(&prodGroupID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('staging', 'staging', $1, $1) RETURNING id`,
		now).Scan(&stagingGroupID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3), ($4, $5, $3)`,
		prodSrv.ID, prodGroupID, now, stagingSrv.ID, stagingGroupID); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		id     int64
		status string
	}{
		{prodSrv.ID, "online"},
		{stagingSrv.ID, "offline"},
	} {
		if err := store.UpsertMonitoringSnapshot(ctx, nil, server.MonitoringSnapshotPatch{
			ServerID:          tc.id,
			OperationalStatus: tc.status,
			CheckedAt:         now.Add(-time.Minute),
			ErrorCodeStage:    server.ErrorStageFullSuccess,
			ErrorCode:         server.Clear[string](),
		}); err != nil {
			t.Fatal(err)
		}
	}

	fleet := server.NewFleetService(store, nil, 2*time.Minute)
	fleet.SetClock(func() time.Time { return now })

	authSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:            6,
			Username:      "op-prod",
			Role:          auth.RoleOperator,
			AccessScope:   auth.AccessScopeRestricted,
			AllowedGroups: []auth.ScopeRef{{ID: prodGroupID, Name: "prod"}},
		},
	}
	handler := NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:  authSvc,
		Fleet: fleet,
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/overview", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("restricted status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp fleetResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Summary.Total != 1 || len(resp.Servers) != 1 || resp.Servers[0].ID != prodSrv.ID {
		t.Fatalf("restricted response = %+v, want only prod server %d", resp, prodSrv.ID)
	}
	if len(resp.Servers[0].Heartbeats) != 1 || resp.Servers[0].UptimePercent == nil || *resp.Servers[0].UptimePercent != 100 {
		t.Fatalf("prod heartbeats/uptime = %+v / %v", resp.Servers[0].Heartbeats, resp.Servers[0].UptimePercent)
	}
	if strings.Contains(rec.Body.String(), "staging-node") {
		t.Fatalf("restricted response leaked staging-node: %s", rec.Body.String())
	}

	// Restricted viewer with zero assigned groups/tags receives an empty fleet.
	authSvc.loginUser = auth.Identity{
		ID:          7,
		Username:    "view-empty",
		Role:        auth.RoleViewer,
		AccessScope: auth.AccessScopeRestricted,
	}
	emptyReq := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/overview", nil)
	emptyReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	emptyRec := httptest.NewRecorder()
	handler.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("empty scope status = %d: %s", emptyRec.Code, emptyRec.Body.String())
	}
	var emptyResp fleetResponse
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &emptyResp); err != nil {
		t.Fatal(err)
	}
	if emptyResp.Summary.Total != 0 || len(emptyResp.Servers) != 0 {
		t.Fatalf("empty scope response = %+v, want 0 servers", emptyResp)
	}
}
