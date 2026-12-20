package httpapi

import (
	"bytes"
	"context"
	"database/sql"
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

type radarTestEnv struct {
	handler http.Handler
	db      *sql.DB
	store   *server.Store
	authSvc *fakeAuth
	grpA    int64
	grpB    int64
	srv1    int64
	srv2    int64
	srv3    int64
	srv4    int64
}

func newRadarTestEnv(t *testing.T, id auth.Identity) *radarTestEnv {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := server.NewStore(db)
	var grpA, grpB, tagProd int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('Core', 'core') RETURNING id`).Scan(&grpA); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('Edge', 'edge') RETURNING id`).Scan(&grpB); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key) VALUES ('prod', 'prod') RETURNING id`).Scan(&tagProd); err != nil {
		t.Fatal(err)
	}

	makeSrv := func(name, host string) int64 {
		s, err := store.Create(ctx, nil, server.Server{
			Name: name, Hostname: host, Port: 22,
			Username: "deploy", AuthMethod: server.AuthMethodPassword,
			Status: server.StatusUnknown,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE servers SET credential_ciphertext = $1 WHERE id = $2`, []byte("super-secret-ciphertext"), s.ID); err != nil {
			t.Fatal(err)
		}
		return s.ID
	}

	srv1 := makeSrv("bastion-1", "10.0.1.1")
	srv2 := makeSrv("bastion-2", "10.0.1.2")
	srv3 := makeSrv("app-core-1", "10.0.1.10")
	srv4 := makeSrv("edge-warn-1", "10.0.2.10")

	// Multi-hop jump host chain for srv3: bastion-1 -> bastion-2 -> app-core-1
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_jump_hosts (server_id, jump_host_id, position)
		VALUES ($1, $2, 1), ($1, $3, 2)`, srv3, srv1, srv2); err != nil {
		t.Fatal(err)
	}

	// Memberships
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2), ($3, $4)`, srv3, grpA, srv4, grpB); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id) VALUES ($1, $2)`, srv3, tagProd); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	diskJSON := `{"root":{"mount":"/","usedPercent":42.5}}`
	// srv3: online with metrics
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots
			(server_id, operational_status, checked_at, last_success_at, latency_ms, cpu_percent, memory_used_percent, disk_data, net_rx_bps, net_tx_bps)
		VALUES ($1, 'online', $2, $2, 18, 25.5, 60.0, $3::jsonb, 1024.5, 512.25)`,
		srv3, now, diskJSON); err != nil {
		t.Fatal(err)
	}
	// srv4: degraded (-> warning)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots
			(server_id, operational_status, checked_at, last_success_at, latency_ms, cpu_percent, memory_used_percent)
		VALUES ($1, 'degraded', $2, $2, 95, 88.0, 91.0)`,
		srv4, now); err != nil {
		t.Fatal(err)
	}
	// srv1: offline
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots
			(server_id, operational_status, checked_at)
		VALUES ($1, 'offline', $2)`,
		srv1, now); err != nil {
		t.Fatal(err)
	}
	// srv2: no snapshot (unknown / null metrics)

	// Active firing alert on srv3 (critical)
	var ruleID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO alert_rules (name, enabled, severity, condition, scope_type)
		VALUES ('High CPU Test', TRUE, 'critical', 'cpu_high', 'all')
		RETURNING id`).Scan(&ruleID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_states (rule_id, server_id, status, breach_count, summary, fired_at)
		VALUES ($1, $2, 'firing', 2, 'CPU high', $3)`, ruleID, srv3, now); err != nil {
		t.Fatal(err)
	}

	fleet := server.NewFleetService(store, nil, 2*time.Minute)
	fleet.SetClock(func() time.Time { return now })
	authSvc := &fakeAuth{loginUser: id}
	handler := NewHandler(Deps{
		Log:   slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:  authSvc,
		Fleet: fleet,
		PollerStatus: func() RadarPollerStatus {
			return RadarPollerStatus{
				Enabled:           true,
				Status:            "running",
				IntervalSeconds:   30,
				StaleAfterSeconds: 120,
				Inflight:          1,
			}
		},
	})
	return &radarTestEnv{
		handler: handler, db: db, store: store, authSvc: authSvc,
		grpA: grpA, grpB: grpB, srv1: srv1, srv2: srv2, srv3: srv3, srv4: srv4,
	}
}

func (e *radarTestEnv) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func TestRadarSnapshotHappyPathAndNoSecrets(t *testing.T) {
	env := newRadarTestEnv(t, auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll})
	rec := env.get("/api/v1/radar/snapshot")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	for _, forbidden := range []string{"credentialCiphertext", "super-secret-ciphertext", "hostKey", "privateKey"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("response leaked sensitive token %q", forbidden)
		}
	}

	var resp radarSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if resp.GeneratedAt != "2026-12-20T12:00:00Z" {
		t.Fatalf("generatedAt = %q", resp.GeneratedAt)
	}
	if !resp.Poller.Enabled || resp.Poller.Status != "running" || resp.Poller.IntervalSeconds != 30 {
		t.Fatalf("unexpected poller: %+v", resp.Poller)
	}
	if resp.Summary.Total != 4 || resp.Summary.Online != 1 || resp.Summary.Warning != 1 || resp.Summary.Offline != 1 || resp.Summary.Unknown != 1 || resp.Summary.Paused != 0 {
		t.Fatalf("unexpected summary: %+v", resp.Summary)
	}
	if len(resp.Groups) != 2 {
		t.Fatalf("expected 2 groups, got %+v", resp.Groups)
	}

	byID := make(map[int64]radarNodeDTO, len(resp.Nodes))
	for _, n := range resp.Nodes {
		byID[n.ID] = n
	}

	app := byID[env.srv3]
	if app.Status != "online" || app.JumpHopCount != 2 {
		t.Fatalf("app node status/hops mismatch: %+v", app)
	}
	if app.PrimaryGroup == nil || app.PrimaryGroup.Name != "Core" {
		t.Fatalf("app primaryGroup mismatch: %+v", app.PrimaryGroup)
	}
	if app.SSHLatencyMS == nil || *app.SSHLatencyMS != 18 {
		t.Fatalf("app latency mismatch: %+v", app.SSHLatencyMS)
	}
	if app.DiskPercent == nil || *app.DiskPercent != 42.5 {
		t.Fatalf("app diskPercent mismatch: %+v", app.DiskPercent)
	}
	if app.NetRXBps == nil || *app.NetRXBps != 1024.5 || app.NetTXBps == nil || *app.NetTXBps != 512.25 {
		t.Fatalf("app net bps mismatch: rx=%v tx=%v", app.NetRXBps, app.NetTXBps)
	}
	if app.ActiveAlertsCount != 1 || app.MaxAlertSeverity == nil || *app.MaxAlertSeverity != "critical" {
		t.Fatalf("app alerts mismatch: count=%d max=%v", app.ActiveAlertsCount, app.MaxAlertSeverity)
	}

	unknownNode := byID[env.srv2]
	if unknownNode.Status != "unknown" || unknownNode.SSHLatencyMS != nil || unknownNode.LastSeenAt != nil {
		t.Fatalf("expected null metrics on unknown node, got %+v", unknownNode)
	}
}

func TestRadarSnapshotScopeIsolation(t *testing.T) {
	// First seed using admin env so we can get grpA id cleanly.
	env := newRadarTestEnv(t, auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll})
	env.authSvc.loginUser = auth.Identity{
		ID:            2,
		Username:      "viewer-core",
		Role:          auth.RoleViewer,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: env.grpA, Name: "Core"}},
	}

	rec := env.get("/api/v1/radar/snapshot")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp radarSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Summary.Total != 1 || resp.Summary.Online != 1 {
		t.Fatalf("restricted summary leaked out-of-scope servers: %+v", resp.Summary)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].ID != env.srv3 {
		t.Fatalf("restricted nodes leaked out-of-scope servers: %+v", resp.Nodes)
	}
	if len(resp.Groups) != 1 || resp.Groups[0].ID != env.grpA {
		t.Fatalf("restricted groups leaked out-of-scope groups: %+v", resp.Groups)
	}
}

func TestRadarSnapshotFiltersAndValidation(t *testing.T) {
	env := newRadarTestEnv(t, auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll})

	// Filter by groupId
	rec := env.get("/api/v1/radar/snapshot?groupId=" + strconv.FormatInt(env.grpB, 10))
	if rec.Code != http.StatusOK {
		t.Fatalf("groupId filter status = %d: %s", rec.Code, rec.Body.String())
	}
	var resp radarSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].ID != env.srv4 {
		t.Fatalf("groupId filter nodes = %+v", resp.Nodes)
	}
	// Summary reflects full scoped fleet
	if resp.Summary.Total != 4 {
		t.Fatalf("expected summary total 4, got %+v", resp.Summary)
	}

	// Filter by tag
	rec = env.get("/api/v1/radar/snapshot?tag=prod")
	if rec.Code != http.StatusOK {
		t.Fatalf("tag filter status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].ID != env.srv3 {
		t.Fatalf("tag filter nodes = %+v", resp.Nodes)
	}

	// Filter by status=issues (srv1 offline, srv3 online-with-critical-alert, srv4 warning)
	rec = env.get("/api/v1/radar/snapshot?status=issues")
	if rec.Code != http.StatusOK {
		t.Fatalf("issues filter status = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 3 {
		t.Fatalf("expected 3 issue nodes (offline + warning + active alert), got %d: %+v", len(resp.Nodes), resp.Nodes)
	}

	// Invalid query parameters
	for _, bad := range []string{
		"/api/v1/radar/snapshot?groupId=abc",
		"/api/v1/radar/snapshot?groupId=-1",
		"/api/v1/radar/snapshot?status=bogus",
		"/api/v1/radar/snapshot?status=online&status=offline",
	} {
		rec = env.get(bad)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s status = %d, want 400", bad, rec.Code)
		}
	}
}
