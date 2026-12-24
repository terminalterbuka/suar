package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/probes"
	"suar/internal/server"
)

type probeTestAudit struct {
	mu     sync.Mutex
	fail   bool
	events []audit.Event
}

func (a *probeTestAudit) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit unavailable")
	}
	a.events = append(a.events, e)
	return nil
}

func (a *probeTestAudit) count(action string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, ev := range a.events {
		if ev.Action == action {
			n++
		}
	}
	return n
}

type probeAPIFixture struct {
	db       *sql.DB
	handler  http.Handler
	auth     *fakeAuth
	audit    *probeTestAudit
	prodSrv  int64
	stgSrv   int64
	prodGrp  int64
	stgGrp   int64
	now      time.Time
	nowMu    sync.Mutex
	observed int
	obsMu    sync.Mutex
	httpSrv  *httptest.Server
}

func (f *probeAPIFixture) clock() time.Time {
	f.nowMu.Lock()
	defer f.nowMu.Unlock()
	return f.now
}

func (f *probeAPIFixture) advance(d time.Duration) {
	f.nowMu.Lock()
	f.now = f.now.Add(d)
	f.nowMu.Unlock()
}

func (f *probeAPIFixture) observedCount() int {
	f.obsMu.Lock()
	defer f.obsMu.Unlock()
	return f.observed
}

func newProbeAPIFixture(t *testing.T, useTestDialer bool) *probeAPIFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'op-prod', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW()),
			(4, 'admin-scoped', 'x', 'admin', NOW(), NOW()),
			(5, 'viewer-scoped', 'x', 'viewer', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}

	srvStore := server.NewStore(db)
	prodSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "prod-01", Hostname: "10.0.1.10", Port: 22, Username: "ops",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	stgSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "stg-01", Hostname: "10.0.2.10", Port: 22, Username: "ops",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodGrp, err := srvStore.CreateGroup(ctx, nil, server.Group{Name: "production"})
	if err != nil {
		t.Fatal(err)
	}
	stgGrp, err := srvStore.CreateGroup(ctx, nil, server.Group{Name: "staging"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.ReplaceServerGroups(ctx, nil, prodSrv.ID, []int64{prodGrp.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.ReplaceServerGroups(ctx, nil, stgSrv.ID, []int64{stgGrp.ID}); err != nil {
		t.Fatal(err)
	}

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(httpSrv.Close)

	f := &probeAPIFixture{
		db:      db,
		auth:    &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}},
		audit:   &probeTestAudit{},
		prodSrv: prodSrv.ID,
		stgSrv:  stgSrv.ID,
		prodGrp: prodGrp.ID,
		stgGrp:  stgGrp.ID,
		now:     time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		httpSrv: httpSrv,
	}

	var dialer *probes.SafeDialer
	if useTestDialer {
		targetAddr := httpSrv.Listener.Addr().String()
		dialer = &probes.SafeDialer{
			Policy:   &probes.IPPolicy{},
			Resolver: staticCertTestResolver{addr: netip.MustParseAddr("93.184.216.34")},
			DialFunc: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
			},
		}
	} else {
		dialer = probes.NewSafeDialer(nil)
	}

	exec := probes.NewExecutor(dialer)
	exec.Now = f.clock

	f.handler = NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         f.auth,
		ScopeChecker: srvStore,
		Probes: &ProbesDeps{
			DB:       db,
			Executor: exec,
			Audit:    f.audit,
			Now:      f.clock,
			OnResult: func(_ context.Context, _ database.EndpointProbe, _ database.EndpointProbeResult) {
				f.obsMu.Lock()
				f.observed++
				f.obsMu.Unlock()
			},
		},
	})
	return f
}

func (f *probeAPIFixture) do(method, path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestProbesCRUDValidationHistoryAndAudit(t *testing.T) {
	f := newProbeAPIFixture(t, true)

	// Invalid payloads -> 400
	badBodies := []map[string]any{
		{"name": "", "probeType": "https", "target": "https://example.com"},
		{"name": "bad-type", "probeType": "icmp", "target": "example.com"},
		{"name": "bad-scheme", "probeType": "https", "target": "http://example.com"},
		{"name": "bad-url", "probeType": "http", "target": "ftp://example.com"},
		{"name": "bad-tcp", "probeType": "tcp", "target": "no-port"},
		{"name": "both-scope", "probeType": "tcp", "target": "example.com:443", "serverId": f.prodSrv, "groupId": f.prodGrp},
		{"name": "bad-interval", "probeType": "tcp", "target": "example.com:443", "intervalSec": 10},
		{"name": "bad-timeout", "probeType": "tcp", "target": "example.com:443", "timeoutMs": 500},
		{"name": "bad-method", "probeType": "http", "target": "http://example.com", "httpMethod": "POST"},
		{"name": "bad-status", "probeType": "http", "target": "http://example.com", "expectedStatusMin": 400, "expectedStatusMax": 200},
		{"name": "bad-tls-days", "probeType": "tls", "target": "example.com:443", "tlsWarnDays": 7, "tlsCritDays": 14},
	}
	for _, body := range badBodies {
		if rec := f.do(http.MethodPost, "/api/v1/probes", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d: %s", body["name"], rec.Code, rec.Body.String())
		}
	}

	// Create valid probe
	createRec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name":      "Public HTTP",
		"probeType": "http",
		"target":    "http://app.example.com/healthz",
		"serverId":  f.prodSrv,
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created probeItemResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	probeID := created.Probe.ID
	if probeID <= 0 || created.Probe.IntervalSec != 300 || created.Probe.HTTPMethod != "GET" {
		t.Fatalf("unexpected created probe: %+v", created.Probe)
	}
	if f.audit.count(audit.ActionProbeCreated) != 1 {
		t.Fatalf("expected probe.created audit event")
	}

	// Duplicate name (case-insensitive) -> 409 Conflict
	dupRec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name":      "public http",
		"probeType": "http",
		"target":    "http://other.example.com",
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate name, got %d: %s", dupRec.Code, dupRec.Body.String())
	}

	// Run probe now -> 200, up, observer called, history persisted
	runRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", probeID), nil)
	if runRec.Code != http.StatusOK {
		t.Fatalf("run failed: %d %s", runRec.Code, runRec.Body.String())
	}
	var runResp probeRunResponse
	if err := json.Unmarshal(runRec.Body.Bytes(), &runResp); err != nil {
		t.Fatal(err)
	}
	if runResp.Result.Status != probes.StatusUp || runResp.Probe.LastStatus != probes.StatusUp {
		t.Fatalf("expected up result, got %+v", runResp)
	}
	if f.observedCount() != 1 {
		t.Fatalf("expected OnResult observer called once, got %d", f.observedCount())
	}

	// List with history_limit and filter by server_id
	listRec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes?history_limit=10&server_id=%d", f.prodSrv), nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp probeListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Probes) != 1 || len(listResp.Probes[0].History) != 1 {
		t.Fatalf("expected 1 probe with 1 history entry, got %+v", listResp.Probes)
	}

	// Get detail
	getRec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d?limit=5", probeID), nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get failed: %d %s", getRec.Code, getRec.Body.String())
	}

	// Update via PUT and PATCH
	updRec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", probeID), map[string]any{
		"name":        "Public HTTP Updated",
		"intervalSec": 120,
	})
	if updRec.Code != http.StatusOK {
		t.Fatalf("patch failed: %d %s", updRec.Code, updRec.Body.String())
	}
	if f.audit.count(audit.ActionProbeUpdated) != 1 {
		t.Fatalf("expected probe.updated audit event")
	}

	// Fail-closed audit on create/update/delete rolls back DB mutation
	f.audit.fail = true
	failCreate := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name":      "Should Rollback",
		"probeType": "tcp",
		"target":    "example.com:443",
	})
	if failCreate.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when audit fails, got %d", failCreate.Code)
	}
	if _, err := database.GetEndpointProbeByName(context.Background(), f.db, "Should Rollback"); !errors.Is(err, database.ErrEndpointProbeNotFound) {
		t.Fatalf("expected rolled-back create, got err=%v", err)
	}
	if failDel := f.do(http.MethodDelete, fmt.Sprintf("/api/v1/probes/%d", probeID), nil); failDel.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on delete audit failure, got %d", failDel.Code)
	}
	f.audit.fail = false

	// Delete succeeds when audit is healthy
	delRec := f.do(http.MethodDelete, fmt.Sprintf("/api/v1/probes/%d", probeID), nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("delete failed: %d %s", delRec.Code, delRec.Body.String())
	}
	if f.audit.count(audit.ActionProbeDeleted) != 1 {
		t.Fatalf("expected probe.deleted audit event")
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", probeID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rec.Code)
	}
}

func TestProbesRBACMatrixAndGlobalIsolation(t *testing.T) {
	f := newProbeAPIFixture(t, true)

	// Admin (all) seeds 1 global, 1 prod-group, 1 staging-server probe.
	mk := func(name string, extra map[string]any) int64 {
		body := map[string]any{
			"name":      name,
			"probeType": "tcp",
			"target":    "example.com:443",
		}
		for k, v := range extra {
			body[k] = v
		}
		rec := f.do(http.MethodPost, "/api/v1/probes", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed %s failed: %d %s", name, rec.Code, rec.Body.String())
		}
		var out probeItemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Probe.ID
	}
	globalID := mk("global-probe", nil)
	prodGrpID := mk("prod-group-probe", map[string]any{"groupId": f.prodGrp})
	stgSrvID := mk("stg-server-probe", map[string]any{"serverId": f.stgSrv})

	// Restricted operator (prod group only)
	f.auth.loginUser = auth.Identity{
		ID:            2,
		Username:      "op-prod",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: f.prodGrp, Name: "production"}},
	}

	// List must include ONLY prod-group-probe (no global, no staging)
	listRec := f.do(http.MethodGet, "/api/v1/probes", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("restricted list failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp probeListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Probes) != 1 || listResp.Probes[0].ID != prodGrpID {
		t.Fatalf("expected only prod-group probe (%d), got %+v", prodGrpID, listResp.Probes)
	}

	// Global & out-of-scope access denied (403)
	for _, id := range []int64{globalID, stgSrvID} {
		if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", id), nil); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 GET probe %d, got %d", id, rec.Code)
		}
		if rec := f.do(http.MethodDelete, fmt.Sprintf("/api/v1/probes/%d", id), nil); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 DELETE probe %d, got %d", id, rec.Code)
		}
		if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", id), nil); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 RUN probe %d, got %d", id, rec.Code)
		}
	}

	// Restricted operator cannot create global probe or move allowed probe out of scope
	if rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name": "forbidden-global", "probeType": "tcp", "target": "example.com:443",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 creating global probe, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", prodGrpID), map[string]any{
		"groupId": f.stgGrp,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 moving probe to disallowed group, got %d", rec.Code)
	}

	// Viewer (restricted) can read in-scope, denied mutation & run
	f.auth.loginUser = auth.Identity{
		ID:            5,
		Username:      "viewer-scoped",
		Role:          auth.RoleViewer,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: f.prodGrp, Name: "production"}},
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", prodGrpID), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 viewer read in-scope, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", globalID), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 viewer read global, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", prodGrpID), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 viewer run probe, got %d", rec.Code)
	}
}

func TestProbesRunRateLimitAndSSRFResponse(t *testing.T) {
	t.Run("per-probe cooldown and per-user burst", func(t *testing.T) {
		f := newProbeAPIFixture(t, true)
		var ids []int64
		for i := range 7 {
			rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
				"name":      fmt.Sprintf("rl-probe-%d", i),
				"probeType": "http",
				"target":    "http://app.example.com/healthz",
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("create rl-probe-%d: %d %s", i, rec.Code, rec.Body.String())
			}
			var out probeItemResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, out.Probe.ID)
		}

		// First run on probe 0 succeeds.
		if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", ids[0]), nil); rec.Code != http.StatusOK {
			t.Fatalf("first run failed: %d %s", rec.Code, rec.Body.String())
		}
		// Immediate rerun hits 10s per-probe cooldown.
		rl := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", ids[0]), nil)
		if rl.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 cooldown, got %d", rl.Code)
		}
		if retry, _ := strconv.Atoi(rl.Header().Get("Retry-After")); retry <= 0 {
			t.Fatalf("expected positive Retry-After header, got %q", rl.Header().Get("Retry-After"))
		}

		// 5 more distinct probes allowed (total 6/min), 7th hits per-user burst limit.
		for i := 1; i <= 5; i++ {
			f.advance(time.Second)
			if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", ids[i]), nil); rec.Code != http.StatusOK {
				t.Fatalf("run %d failed: %d %s", i, rec.Code, rec.Body.String())
			}
		}
		burst := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", ids[6]), nil)
		if burst.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 user burst, got %d", burst.Code)
		}
		if retry, _ := strconv.Atoi(burst.Header().Get("Retry-After")); retry <= 0 {
			t.Fatalf("expected positive Retry-After on burst, got %q", burst.Header().Get("Retry-After"))
		}

		// Advancing past window permits running again.
		f.advance(time.Minute)
		if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", ids[6]), nil); rec.Code != http.StatusOK {
			t.Fatalf("run after window failed: %d %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("ssrf_blocked returns structured 200 down result", func(t *testing.T) {
		f := newProbeAPIFixture(t, false)
		rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
			"name":      "ssrf-test",
			"probeType": "http",
			"target":    "http://127.0.0.1:8080/health",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("create ssrf probe failed: %d %s", rec.Code, rec.Body.String())
		}
		var out probeItemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}

		runRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", out.Probe.ID), nil)
		if runRec.Code != http.StatusOK {
			t.Fatalf("expected 200 structured ssrf result, got %d: %s", runRec.Code, runRec.Body.String())
		}
		var runResp probeRunResponse
		if err := json.Unmarshal(runRec.Body.Bytes(), &runResp); err != nil {
			t.Fatal(err)
		}
		if runResp.Result.Status != probes.StatusDown || runResp.Result.ErrorCode != "ssrf_blocked" {
			t.Fatalf("expected down/ssrf_blocked, got %+v", runResp.Result)
		}
		if !strings.Contains(runResp.Result.ErrorMessage, "SUAR_PROBE_ALLOWED_CIDRS") {
			t.Fatalf("expected SUAR_PROBE_ALLOWED_CIDRS guidance, got %q", runResp.Result.ErrorMessage)
		}
	})
}
