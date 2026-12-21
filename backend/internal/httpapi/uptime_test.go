package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/server"
)

type fakeUptimeReader struct {
	server.Service
	gotServerID int64
	gotDays     int
	gotLimit    int
}

func (f *fakeUptimeReader) GetServerUptime(_ context.Context, serverID int64, days, limit int) (server.UptimeSummary, error) {
	f.gotServerID = serverID
	f.gotDays = days
	f.gotLimit = limit
	now := time.Now().UTC()
	return server.UptimeSummary{
		ServerID:      serverID,
		SLA24h:        99.95,
		SLA7d:         99.99,
		SLA30d:        100,
		IncidentCount: 0,
		Incidents: []server.UptimeIncident{
			{ID: 1, ServerID: serverID, Status: "offline", StartedAt: now.Add(-time.Hour), CreatedAt: now},
		},
	}, nil
}

func TestServerUptimeHandler(t *testing.T) {
	fake := &fakeUptimeReader{}
	d := Deps{Servers: fake}
	h := handleServerUptime(d)

	// Out-of-scope user -> 403 Forbidden
	req := httptest.NewRequest(http.MethodGet, "/api/v1/servers/42/uptime", nil)
	req.SetPathValue("id", "42")
	req = req.WithContext(auth.WithScopeFilter(req.Context(), auth.AccessScopeFilter{Unrestricted: false}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope user, got %d", rr.Code)
	}

	// Invalid days parameter -> 400
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers/42/uptime?days=999", nil)
	req.SetPathValue("id", "42")
	req = req.WithContext(auth.WithScopeFilter(req.Context(), auth.AccessScopeFilter{Unrestricted: true}))
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for days=999, got %d", rr.Code)
	}

	// Valid request -> 200 OK
	req = httptest.NewRequest(http.MethodGet, "/api/v1/servers/42/uptime?days=7&limit=10", nil)
	req.SetPathValue("id", "42")
	req = req.WithContext(auth.WithScopeFilter(req.Context(), auth.AccessScopeFilter{Unrestricted: true}))
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%s", rr.Code, rr.Body.String())
	}
	if fake.gotServerID != 42 || fake.gotDays != 7 || fake.gotLimit != 10 {
		t.Fatalf("unexpected args: id=%d days=%d limit=%d", fake.gotServerID, fake.gotDays, fake.gotLimit)
	}
	var payload server.UptimeSummary
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
	if payload.ServerID != 42 || payload.SLA24h != 99.95 {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}
