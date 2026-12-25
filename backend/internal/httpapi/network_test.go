package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/network"
	"suar/internal/server"
)

type fakeNetworkRefresher struct {
	fn func(ctx context.Context, serverID int64) (*network.CollectedResult, error)
}

func (f fakeNetworkRefresher) RefreshServer(ctx context.Context, serverID int64) (*network.CollectedResult, error) {
	return f.fn(ctx, serverID)
}

type fakeNetworkAlertEval struct {
	mu      sync.Mutex
	results []network.CollectedResult
}

func (f *fakeNetworkAlertEval) EvaluateNetworkSnapshot(_ context.Context, res network.CollectedResult) error {
	f.mu.Lock()
	f.results = append(f.results, res)
	f.mu.Unlock()
	return nil
}

type fakeNetworkAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (f *fakeNetworkAudit) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.events = append(f.events, e)
	return nil
}

func seedNetworkTestFixture(t *testing.T) (db *sql.DB, s1, s2, s3, g1, t1 int64) {
	t.Helper()
	ctx := context.Background()
	db = database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'op', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}
	st := server.NewStore(db)
	mk := func(name, host string) int64 {
		s, err := st.Create(ctx, nil, server.Server{
			Name: name, Hostname: host, Port: 22, Username: "ops",
			AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	s1 = mk("net-1", "10.0.10.1")
	s2 = mk("net-2", "10.0.10.2")
	s3 = mk("net-3", "10.0.20.1")

	g, err := st.CreateGroup(ctx, nil, server.Group{Name: "net-g1"})
	if err != nil {
		t.Fatal(err)
	}
	g1 = g.ID
	tg, err := st.CreateTag(ctx, nil, server.Tag{Name: "net-t1"})
	if err != nil {
		t.Fatal(err)
	}
	t1 = tg.ID
	if _, err := st.ReplaceServerGroups(ctx, nil, s1, []int64{g1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceServerTags(ctx, nil, s2, []int64{t1}); err != nil {
		t.Fatal(err)
	}
	return db, s1, s2, s3, g1, t1
}

func TestNetworkEndpointsRBACSummaryAndNotCollected(t *testing.T) {
	ctx := context.Background()
	db, s1, s2, s3, g1, t1 := seedNetworkTestFixture(t)
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	eval := &fakeNetworkAlertEval{}
	aud := &fakeNetworkAudit{}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	h := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(db),
		Network: &NetworkDeps{
			DB:             db,
			AlertEvaluator: eval,
			Audit:          aud,
			Now:            func() time.Time { return now },
		},
	})

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Missing server -> 404; never-scanned server -> 200 collected=false.
	if rec := doReq(http.MethodGet, "/api/v1/servers/999999/network", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("missing server expected 404, got %d", rec.Code)
	}
	rec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("uncollected GET expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var uncol networkSnapshotResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &uncol); err != nil {
		t.Fatal(err)
	}
	if uncol.Collected || uncol.OverallStatus != "unknown" || uncol.Baseline.Initialized {
		t.Fatalf("unexpected uncollected response: %+v", uncol)
	}

	// 2. Seed drift snapshot on s1 (in g1), healthy on s2 (in t1), firewall_inactive on s3 (out of scope).
	driftPayload, _ := json.Marshal(network.SnapshotPayload{
		SchemaVersion:               network.SchemaVersion,
		SocketsCapability:           network.CapabilityAvailable,
		ProcessAttributionAvailable: true,
		Sockets: []network.ListeningSocket{
			{Protocol: "tcp", Address: "0.0.0.0", Port: 22, Scope: network.BindScopeWildcard, Process: "sshd"},
			{Protocol: "tcp", Address: "0.0.0.0", Port: 6379, Scope: network.BindScopeWildcard, SensitiveLabel: "Redis", Unacknowledged: true},
		},
		DriftPorts: []network.DriftPort{
			{Protocol: "tcp", Port: 6379, Scope: network.BindScopeWildcard, Address: "0.0.0.0", SensitiveLabel: "Redis"},
		},
		Firewall: network.FirewallInfo{Capability: network.CapabilityAvailable, Backend: network.FirewallBackendUFW, Status: network.FirewallStatusActive, RuleCount: 2},
	})
	if err := database.UpsertServerNetworkSnapshot(ctx, db, database.ServerNetworkSnapshotRecord{
		ServerID:              s1,
		OverallStatus:         string(network.StatusDrift),
		SocketsCapability:     string(network.CapabilityAvailable),
		FirewallCapability:    string(network.CapabilityAvailable),
		FirewallBackend:       string(network.FirewallBackendUFW),
		FirewallStatus:        string(network.FirewallStatusActive),
		TotalListeningCount:   2,
		WildcardPortCount:     2,
		DriftPortCount:        1,
		SensitiveExposedCount: 1,
		PayloadJSON:           driftPayload,
		CollectedAt:           now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpsertServerNetworkSnapshot(ctx, db, database.ServerNetworkSnapshotRecord{
		ServerID: s2, OverallStatus: string(network.StatusHealthy),
		SocketsCapability: string(network.CapabilityAvailable), FirewallCapability: string(network.CapabilityAvailable),
		FirewallBackend: string(network.FirewallBackendUFW), FirewallStatus: string(network.FirewallStatusActive),
		CollectedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := database.UpsertServerNetworkSnapshot(ctx, db, database.ServerNetworkSnapshotRecord{
		ServerID: s3, OverallStatus: string(network.StatusFirewallInactive),
		SocketsCapability: string(network.CapabilityAvailable), FirewallCapability: string(network.CapabilityAvailable),
		FirewallBackend: string(network.FirewallBackendUFW), FirewallStatus: string(network.FirewallStatusInactive),
		CollectedAt: now,
	}); err != nil {
		t.Fatal(err)
	}

	// Admin GET collected=true on s1 verifies payload + counts.
	getCollected := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network", "")
	if getCollected.Code != http.StatusOK {
		t.Fatalf("collected GET expected 200, got %d: %s", getCollected.Code, getCollected.Body.String())
	}
	var colResp networkSnapshotResponse
	if err := json.Unmarshal(getCollected.Body.Bytes(), &colResp); err != nil {
		t.Fatal(err)
	}
	if !colResp.Collected || colResp.OverallStatus != "drift" || colResp.DriftPortCount != 1 {
		t.Fatalf("unexpected collected GET response: %+v", colResp)
	}

	// Admin summary sees all 3.
	sumRec := doReq(http.MethodGet, "/api/v1/network/summary", "")
	if sumRec.Code != http.StatusOK {
		t.Fatalf("admin summary expected 200, got %d", sumRec.Code)
	}
	var sumAdmin networkSummaryResponse
	if err := json.Unmarshal(sumRec.Body.Bytes(), &sumAdmin); err != nil {
		t.Fatal(err)
	}
	if sumAdmin.Counts.Total != 3 || sumAdmin.Counts.Drift != 1 || sumAdmin.Counts.Healthy != 1 || sumAdmin.Counts.FirewallInactive != 1 {
		t.Fatalf("unexpected admin summary counts: %+v", sumAdmin.Counts)
	}

	// Restricted operator (g1 + t1) sees s1 & s2 only, gets 404 on s3 (no existence leak).
	authSvc.loginUser = auth.Identity{
		ID: 2, Username: "op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: g1, Name: "net-g1"}},
		AllowedTags:   []auth.ScopeRef{{ID: t1, Name: "net-t1"}},
	}
	if rec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(s3, 10)+"/network", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope GET expected 404, got %d", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network", ""); rec.Code != http.StatusOK {
		t.Fatalf("in-scope restricted GET expected 200, got %d", rec.Code)
	}
	sumOpRec := doReq(http.MethodGet, "/api/v1/network/summary", "")
	var sumOp networkSummaryResponse
	if err := json.Unmarshal(sumOpRec.Body.Bytes(), &sumOp); err != nil {
		t.Fatal(err)
	}
	if sumOp.Counts.Total != 2 || sumOp.Counts.FirewallInactive != 0 {
		t.Fatalf("restricted summary leaked s3: %+v", sumOp)
	}

	// Restricted user with empty scope gets 404 on {id} and empty summary.
	authSvc.loginUser = auth.Identity{ID: 2, Username: "op", Role: auth.RoleOperator, AccessScope: auth.AccessScopeRestricted}
	if rec := doReq(http.MethodGet, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("empty-scope GET expected 404, got %d", rec.Code)
	}
	sumEmptyRec := doReq(http.MethodGet, "/api/v1/network/summary", "")
	var sumEmpty networkSummaryResponse
	_ = json.Unmarshal(sumEmptyRec.Body.Bytes(), &sumEmpty)
	if sumEmpty.Counts.Total != 0 {
		t.Fatalf("empty-scope summary expected 0, got %+v", sumEmpty)
	}

	// Viewer cannot PUT baseline or POST refresh -> 403.
	authSvc.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/refresh", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer refresh expected 403, got %d", rec.Code)
	}
	if rec := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/baseline", `{"entries":[]}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer baseline expected 403, got %d", rec.Code)
	}

	// Baseline validation errors -> 400.
	authSvc.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	for _, bad := range []string{
		`{bad`,
		`{"entries":[{"protocol":"icmp","port":22}]}`,
		`{"entries":[{"protocol":"tcp","port":0}]}`,
		`{"entries":[{"protocol":"tcp","port":70000}]}`,
		`{"entries":[{"protocol":"tcp","port":22,"note":"` + strings.Repeat("a", 121) + `"}]}`,
	} {
		if rec := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/baseline", bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d: %s", bad, rec.Code, rec.Body.String())
		}
	}

	// PUT baseline acknowledging tcp/22 + tcp/6379 -> immediate re-eval clears drift & triggers alert evaluator + audit!
	putRec := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/baseline",
		`{"entries":[{"protocol":"TCP","port":6379,"note":"Redis internal"},{"protocol":"tcp","port":22,"note":"SSH"},{"protocol":"tcp","port":22,"note":"dup"}]}`)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT baseline expected 200, got %d: %s", putRec.Code, putRec.Body.String())
	}
	var updated networkSnapshotResponse
	if err := json.Unmarshal(putRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.OverallStatus != "healthy" || updated.DriftPortCount != 0 || updated.Baseline.Source != "manual" || len(updated.Baseline.Entries) != 2 {
		t.Fatalf("unexpected re-evaluated baseline response: %+v", updated)
	}
	if len(eval.results) != 1 || eval.results[0].Snapshot.DriftPortCount != 0 {
		t.Fatalf("expected alert evaluator invoked with drift=0, got %+v", eval.results)
	}
	if len(aud.events) != 1 || aud.events[0].Action != audit.ActionNetworkBaselineUpdated {
		t.Fatalf("expected audit event network.baseline.updated, got %+v", aud.events)
	}

	// PUT baseline on a server with NO snapshot yet -> 200 collected=false with updated baseline.
	sUncol := seedExtraServerForNetworkTest(t, db, "net-uncol", "10.0.30.1")
	putUncol := doReq(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(sUncol, 10)+"/network/baseline",
		`{"entries":[{"protocol":"udp","port":53},{"protocol":"tcp","port":53}]}`)
	if putUncol.Code != http.StatusOK {
		t.Fatalf("PUT baseline without snapshot expected 200, got %d: %s", putUncol.Code, putUncol.Body.String())
	}
	var uncolUpdated networkSnapshotResponse
	if err := json.Unmarshal(putUncol.Body.Bytes(), &uncolUpdated); err != nil {
		t.Fatal(err)
	}
	if uncolUpdated.Collected || len(uncolUpdated.Baseline.Entries) != 2 || uncolUpdated.Baseline.Entries[0].Protocol != "tcp" {
		t.Fatalf("unexpected uncollected baseline response: %+v", uncolUpdated)
	}

	// >500 baseline entries rejected with 400.
	tooMany := make([]networkBaselineEntryDTO, maxNetworkBaselineRows+1)
	for i := range tooMany {
		tooMany[i] = networkBaselineEntryDTO{Protocol: "tcp", Port: (i % 65535) + 1}
	}
	if _, err := normalizeNetworkBaselineEntries(tooMany); err == nil {
		t.Fatal("expected error for >500 baseline entries")
	}

	// decodeNetworkPayload handles corrupt JSON & empty JSON object cleanly.
	if p := decodeNetworkPayload(json.RawMessage(`{bad`)); p.SocketsCapability != network.CapabilityUnsupported {
		t.Fatalf("corrupt payload expected default unsupported, got %+v", p)
	}
	if p := decodeNetworkPayload(json.RawMessage(`{}`)); p.Firewall.Backend != network.FirewallBackendNone || p.Sockets == nil || p.DriftPorts == nil {
		t.Fatalf("empty object payload expected filled defaults, got %+v", p)
	}
	if toNetworkBaselineResponse(nil).Initialized {
		t.Fatal("nil baseline should not be initialized")
	}

	// Summary counts cover permission_denied, unsupported, error, unknown statuses.
	for i, st := range []string{"permission_denied", "unsupported", "error", "unknown"} {
		sid := seedExtraServerForNetworkTest(t, db, "net-st-"+st, "10.0.40."+strconv.Itoa(i+1))
		if err := database.UpsertServerNetworkSnapshot(ctx, db, database.ServerNetworkSnapshotRecord{
			ServerID: sid, OverallStatus: st,
			SocketsCapability: string(network.CapabilityUnsupported), FirewallCapability: string(network.CapabilityUnsupported),
			FirewallBackend: string(network.FirewallBackendNone), FirewallStatus: string(network.FirewallStatusUnknown),
			CollectedAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	sumAllRec := doReq(http.MethodGet, "/api/v1/network/summary", "")
	var sumAll networkSummaryResponse
	if err := json.Unmarshal(sumAllRec.Body.Bytes(), &sumAll); err != nil {
		t.Fatal(err)
	}
	if sumAll.Counts.PermissionDenied != 1 || sumAll.Counts.Unsupported != 1 || sumAll.Counts.Error != 1 || sumAll.Counts.Unknown != 1 {
		t.Fatalf("unexpected extended summary counts: %+v", sumAll.Counts)
	}
}

func seedExtraServerForNetworkTest(t *testing.T, db *sql.DB, name, host string) int64 {
	t.Helper()
	s, err := server.NewStore(db).Create(context.Background(), nil, server.Server{
		Name: name, Hostname: host, Port: 22, Username: "ops",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s.ID
}

func TestNetworkRefreshRateLimitsAndErrors(t *testing.T) {
	db, s1, s2, _, _, _ := seedNetworkTestFixture(t)
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	now := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)

	// Nil refresher -> 503.
	hNil := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(db),
		Network:      &NetworkDeps{DB: db, Now: func() time.Time { return now }},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/refresh", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec := httptest.NewRecorder()
	hNil.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil refresher expected 503, got %d", rec.Code)
	}

	failSSH := false
	h := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(db),
		Network: &NetworkDeps{
			DB:  db,
			Now: func() time.Time { return now },
			Refresher: fakeNetworkRefresher{
				fn: func(_ context.Context, serverID int64) (*network.CollectedResult, error) {
					if failSSH {
						return nil, errors.New("ssh dial failed")
					}
					return &network.CollectedResult{
						ServerID: serverID,
						Snapshot: database.ServerNetworkSnapshotRecord{
							ServerID: serverID, OverallStatus: string(network.StatusHealthy),
							SocketsCapability: string(network.CapabilityAvailable), FirewallCapability: string(network.CapabilityUnsupported),
							FirewallBackend: string(network.FirewallBackendNone), FirewallStatus: string(network.FirewallStatusUnsupported),
							CollectedAt: now,
						},
					}, nil
				},
			},
		},
	})

	refresh := func(id int64) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(id, 10)+"/network/refresh", nil)
		r.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// 1. Success -> 200.
	if w := refresh(s1); w.Code != http.StatusOK {
		t.Fatalf("refresh s1 expected 200, got %d: %s", w.Code, w.Body.String())
	}
	// 2. Immediate retry same server -> 429 + Retry-After + retryAfterSeconds.
	rl := refresh(s1)
	if rl.Code != http.StatusTooManyRequests || rl.Header().Get("Retry-After") == "" || !strings.Contains(rl.Body.String(), `"retryAfterSeconds"`) {
		t.Fatalf("per-server cooldown expected 429 with Retry-After, got %d hdr=%v body=%s", rl.Code, rl.Header(), rl.Body.String())
	}
	// 3. SSH error on s2 -> 502 Bad Gateway.
	failSSH = true
	if w := refresh(s2); w.Code != http.StatusBadGateway {
		t.Fatalf("SSH error expected 502, got %d", w.Code)
	}
	failSSH = false

	// 4. Advance clock 31s -> per-server cooldown resets on s1.
	now = now.Add(31 * time.Second)
	if w := refresh(s1); w.Code != http.StatusOK {
		t.Fatalf("post-cooldown refresh s1 expected 200, got %d: %s", w.Code, w.Body.String())
	}
	burstNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	bh := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(db),
		Network: &NetworkDeps{
			DB:  db,
			Now: func() time.Time { return burstNow },
			Refresher: fakeNetworkRefresher{
				fn: func(_ context.Context, serverID int64) (*network.CollectedResult, error) {
					return &network.CollectedResult{
						ServerID: serverID,
						Snapshot: database.ServerNetworkSnapshotRecord{ServerID: serverID, OverallStatus: string(network.StatusHealthy), CollectedAt: burstNow},
					}, nil
				},
			},
		},
	})
	st := server.NewStore(db)
	burstIDs := make([]int64, 7)
	for i := range burstIDs {
		s, err := st.Create(context.Background(), nil, server.Server{
			Name: "burst-" + strconv.Itoa(i), Hostname: "10.9.0." + strconv.Itoa(i+1), Port: 22, Username: "ops",
			AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
		})
		if err != nil {
			t.Fatal(err)
		}
		burstIDs[i] = s.ID
	}
	for i := 0; i < networkRefreshMaxBurst; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(burstIDs[i], 10)+"/network/refresh", nil)
		r.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		w := httptest.NewRecorder()
		bh.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("burst %d expected 200, got %d", i+1, w.Code)
		}
	}
	r7 := httptest.NewRequest(http.MethodPost, "/api/v1/servers/"+strconv.FormatInt(burstIDs[6], 10)+"/network/refresh", nil)
	r7.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	w7 := httptest.NewRecorder()
	bh.ServeHTTP(w7, r7)
	if w7.Code != http.StatusTooManyRequests {
		t.Fatalf("7th burst req expected 429, got %d", w7.Code)
	}
}

func TestAlertRulesAcceptNetworkConditions(t *testing.T) {
	db, _, _, _, _, _ := seedNetworkTestFixture(t)
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	alertsSvc := alerts.NewService(alerts.ServiceOptions{
		DB:    db,
		Audit: audit.NewStore(db),
	})
	h := NewHandler(Deps{
		Log:    slog.New(slog.DiscardHandler),
		Auth:   authSvc,
		Alerts: alertsSvc,
	})

	postRule := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/alerts/rules", bytes.NewBufferString(body))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{"public_port_drift", `{"name":"Port Drift","severity":"warning","condition":"public_port_drift","scopeType":"all","channelIds":[]}`, http.StatusCreated},
		{"firewall_inactive", `{"name":"FW Down","severity":"critical","condition":"firewall_inactive","scopeType":"all","channelIds":[]}`, http.StatusCreated},
		{"threshold_rejected", `{"name":"Bad Threshold","severity":"warning","condition":"public_port_drift","threshold":1,"scopeType":"all","channelIds":[]}`, http.StatusBadRequest},
		{"invalid_condition", `{"name":"Unknown","severity":"info","condition":"not_a_real_condition","scopeType":"all","channelIds":[]}`, http.StatusBadRequest},
	} {
		rec := postRule(tc.body)
		if rec.Code != tc.want {
			t.Fatalf("%s: expected %d, got %d: %s", tc.name, tc.want, rec.Code, rec.Body.String())
		}
	}
}

func TestNetworkBaselineFailClosedAudit(t *testing.T) {
	ctx := context.Background()
	db, s1, _, _, _, _ := seedNetworkTestFixture(t)
	authSvc := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)

	t.Run("nil audit returns 503 and leaves baseline unchanged", func(t *testing.T) {
		h := NewHandler(Deps{
			Log:          slog.New(slog.DiscardHandler),
			Auth:         authSvc,
			ScopeChecker: server.NewStore(db),
			Network: &NetworkDeps{
				DB:    db,
				Audit: nil,
				Now:   func() time.Time { return now },
			},
		})
		req := httptest.NewRequest(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/baseline",
			strings.NewReader(`{"entries":[{"protocol":"tcp","port":443,"note":"https"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 with nil audit, got %d: %s", rec.Code, rec.Body.String())
		}
		base, err := database.GetServerNetworkBaseline(ctx, db, s1)
		if err != nil {
			t.Fatal(err)
		}
		if base.Initialized || len(base.Entries) != 0 {
			t.Fatalf("expected baseline untouched on nil audit, got %+v", base)
		}
	})

	t.Run("failing InsertTx returns 503 and rolls back baseline", func(t *testing.T) {
		h := NewHandler(Deps{
			Log:          slog.New(slog.DiscardHandler),
			Auth:         authSvc,
			ScopeChecker: server.NewStore(db),
			Network: &NetworkDeps{
				DB:    db,
				Audit: &fakeNetworkAudit{err: errors.New("audit disk full")},
				Now:   func() time.Time { return now },
			},
		})
		req := httptest.NewRequest(http.MethodPut, "/api/v1/servers/"+strconv.FormatInt(s1, 10)+"/network/baseline",
			strings.NewReader(`{"entries":[{"protocol":"tcp","port":443,"note":"https"}]}`))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on failing InsertTx, got %d: %s", rec.Code, rec.Body.String())
		}
		base, err := database.GetServerNetworkBaseline(ctx, db, s1)
		if err != nil {
			t.Fatal(err)
		}
		if base.Initialized || len(base.Entries) != 0 {
			t.Fatalf("expected baseline rolled back on InsertTx failure, got %+v", base)
		}
	})
}
