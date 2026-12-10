package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/server"
)

type fakeFleetService struct {
	historyFn func(ctx context.Context, id int64, rawRange string) (server.TelemetryHistory, error)
}

func (f *fakeFleetService) Overview(context.Context, server.FleetQuery) (server.FleetPage, error) {
	return server.FleetPage{}, nil
}

func (f *fakeFleetService) ServerOverview(context.Context, int64) (server.ServerOverview, error) {
	return server.ServerOverview{}, nil
}

func (f *fakeFleetService) Monitoring(context.Context, int64) (server.MonitoringView, error) {
	return server.MonitoringView{}, nil
}

func (f *fakeFleetService) TelemetryHistory(ctx context.Context, id int64, rawRange string) (server.TelemetryHistory, error) {
	if f.historyFn != nil {
		return f.historyFn(ctx, id, rawRange)
	}
	return server.TelemetryHistory{}, nil
}

func newTelemetryHTTPHandler(role auth.Role, fleet FleetService) http.Handler {
	return NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:  &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "tester", Role: role}},
		Fleet: fleet,
	})
}

func TestTelemetryHistoryRBAC(t *testing.T) {
	fleet := &fakeFleetService{
		historyFn: func(_ context.Context, id int64, rawRange string) (server.TelemetryHistory, error) {
			tr, err := server.ParseTelemetryRange(rawRange)
			if err != nil {
				return server.TelemetryHistory{}, err
			}
			to := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
			return server.TelemetryHistory{
				ServerID:      id,
				Range:         tr.Name,
				BucketSeconds: tr.BucketSeconds,
				From:          to.Add(-tr.Window),
				To:            to,
			}, nil
		},
	}

	// Unauthenticated -> 401
	h := newTelemetryHTTPHandler(auth.RoleAdmin, fleet)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/telemetry/history", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d, want 401", rec.Code)
	}

	// Role without servers.read -> 403
	hForbidden := newTelemetryHTTPHandler(auth.Role("none"), fleet)
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/telemetry/history", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec = httptest.NewRecorder()
	hForbidden.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("forbidden role = %d, want 403", rec.Code)
	}

	// Admin, Operator, Viewer -> 200 (including 15m and 30m presets)
	for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleOperator, auth.RoleViewer} {
		hr := newTelemetryHTTPHandler(role, fleet)
		for _, path := range []string{
			"/api/v1/servers/1/telemetry/history",
			"/api/v1/servers/1/telemetry/history?range=15m",
			"/api/v1/servers/1/telemetry/history?range=30m",
		} {
			req = httptest.NewRequest(http.MethodGet, path, nil)
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
			rec = httptest.NewRecorder()
			hr.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("role %s %s = %d: %s", role, path, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestTelemetryHistoryValidationAndErrors(t *testing.T) {
	fleet := &fakeFleetService{
		historyFn: func(_ context.Context, id int64, rawRange string) (server.TelemetryHistory, error) {
			tr, err := server.ParseTelemetryRange(rawRange)
			if err != nil {
				return server.TelemetryHistory{}, err
			}
			if id == 999 {
				return server.TelemetryHistory{}, server.ErrNoServer
			}
			return server.TelemetryHistory{
				ServerID:      id,
				Range:         tr.Name,
				BucketSeconds: tr.BucketSeconds,
				From:          time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC),
				To:            time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC),
			}, nil
		},
	}
	h := newTelemetryHTTPHandler(auth.RoleAdmin, fleet)

	doReq := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	bad := []string{
		"/api/v1/servers/abc/telemetry/history",
		"/api/v1/servers/0/telemetry/history",
		"/api/v1/servers/-5/telemetry/history",
		"/api/v1/servers/1/telemetry/history?range=2h",
		"/api/v1/servers/1/telemetry/history?range=1h&range=6h",
	}
	for _, path := range bad {
		rec := doReq(path)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400: %s", path, rec.Code, rec.Body.String())
		}
		var errBody ErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
			t.Fatal(err)
		}
		if errBody.Error.Code != "invalid_request" {
			t.Fatalf("%s error code = %q, want invalid_request", path, errBody.Error.Code)
		}
	}

	rec := doReq("/api/v1/servers/999/telemetry/history")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing server = %d, want 404", rec.Code)
	}
	var errBody ErrorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatal(err)
	}
	if errBody.Error.Code != "not_found" {
		t.Fatalf("missing server code = %q, want not_found", errBody.Error.Code)
	}

	// Service unexpected error -> 500
	errFleet := &fakeFleetService{
		historyFn: func(context.Context, int64, string) (server.TelemetryHistory, error) {
			return server.TelemetryHistory{}, errors.New("boom")
		},
	}
	hErr := newTelemetryHTTPHandler(auth.RoleAdmin, errFleet)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/telemetry/history", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec = httptest.NewRecorder()
	hErr.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unexpected error = %d, want 500", rec.Code)
	}
}

func TestTelemetryHistoryJSONContract(t *testing.T) {
	f64 := func(v float64) *float64 { return &v }
	ruleID := int64(1)
	fleet := &fakeFleetService{
		historyFn: func(_ context.Context, id int64, rawRange string) (server.TelemetryHistory, error) {
			if rawRange != "" {
				t.Fatalf("default rawRange = %q, want empty", rawRange)
			}
			return server.TelemetryHistory{
				ServerID:      id,
				Range:         "24h",
				BucketSeconds: 900,
				From:          time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC),
				To:            time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC),
				Summary: server.TelemetrySummary{
					TotalSamples:  96,
					UptimePercent: f64(98.96),
					CPUPercent:    server.MetricSummaryStats{Min: f64(4.2), Avg: f64(18.5), Max: f64(72.1), Latest: f64(12.4)},
					MemoryPercent: server.MetricSummaryStats{Min: f64(41.0), Avg: f64(52.3), Max: f64(68.9), Latest: f64(51.2)},
					DiskPercent:   server.MetricSummaryStats{Min: f64(38.0), Avg: f64(38.5), Max: f64(39.1), Latest: f64(39.0)},
					Load1:         server.MetricSummaryStats{Min: f64(0.12), Avg: f64(0.48), Max: f64(2.10), Latest: f64(0.35)},
					LatencyMS:     server.MetricSummaryStats{Min: f64(14.0), Avg: f64(22.5), Max: f64(85.0), Latest: f64(19.0)},
				},
				Points: []server.TelemetryPoint{
					{
						Timestamp:        time.Date(2026, 12, 10, 14, 45, 0, 0, time.UTC),
						SampleCount:      15,
						Status:           "online",
						CPUPercentAvg:    f64(18.2),
						CPUPercentMax:    f64(24.0),
						MemoryPercentAvg: f64(51.5),
						MemoryPercentMax: f64(53.0),
						DiskPercentAvg:   f64(39.0),
						DiskPercentMax:   f64(39.0),
						Load1Avg:         f64(0.42),
						Load1Max:         f64(0.65),
						LatencyMSAvg:     f64(20.4),
						LatencyMSMax:     f64(29.0),
					},
				},
				Alerts: []server.TelemetryAlertMarker{
					{
						ID:        12,
						RuleID:    &ruleID,
						RuleName:  "Host Offline Critical",
						EventType: "firing",
						Severity:  "critical",
						Summary:   "Server is offline",
						Timestamp: time.Date(2026, 12, 10, 14, 32, 10, 0, time.UTC),
					},
				},
			}, nil
		},
	}

	h := newTelemetryHTTPHandler(auth.RoleAdmin, fleet)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/telemetry/history", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["serverId"] != float64(1) || payload["range"] != "24h" || payload["bucketSeconds"] != float64(900) ||
		payload["from"] != "2026-12-09T15:00:00Z" || payload["to"] != "2026-12-10T15:00:00Z" {
		t.Fatalf("top-level mismatch: %+v", payload)
	}
	points := payload["points"].([]any)
	pt := points[0].(map[string]any)
	for _, key := range []string{
		"timestamp", "sampleCount", "status",
		"cpuPercentAvg", "cpuPercentMax",
		"memoryPercentAvg", "memoryPercentMax",
		"diskPercentAvg", "diskPercentMax",
		"load1Avg", "load1Max",
		"latencyMsAvg", "latencyMsMax",
	} {
		if _, ok := pt[key]; !ok {
			t.Fatalf("missing point key %q in %+v", key, pt)
		}
	}
	alerts := payload["alerts"].([]any)
	al := alerts[0].(map[string]any)
	for _, key := range []string{"id", "ruleId", "ruleName", "eventType", "severity", "summary", "timestamp"} {
		if _, ok := al[key]; !ok {
			t.Fatalf("missing alert key %q in %+v", key, al)
		}
	}

	// Nil Points/Alerts serialize as [] (never null).
	emptyHandler := newTelemetryHTTPHandler(auth.RoleAdmin, &fakeFleetService{
		historyFn: func(_ context.Context, id int64, _ string) (server.TelemetryHistory, error) {
			return server.TelemetryHistory{
				ServerID:      id,
				Range:         "24h",
				BucketSeconds: 900,
				From:          time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC),
				To:            time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC),
			}, nil
		},
	})
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers/1/telemetry/history", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec = httptest.NewRecorder()
	emptyHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"points":[]`) || !strings.Contains(body, `"alerts":[]`) {
		t.Fatalf("points/alerts must serialize as [], got %s", body)
	}
}
