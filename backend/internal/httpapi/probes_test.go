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
	"suar/internal/maintenance"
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
	maint    *maintenance.Service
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
	f.maint = maintenance.NewService(db, audit.NewStore(db), f.clock)
	exec.Maintenance = f.maint
	exec.Log = slog.New(slog.DiscardHandler)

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

	// Global & out-of-scope per-ID access returns 404 (anti-enumeration)
	for _, id := range []int64{globalID, stgSrvID} {
		if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", id), nil); rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 GET probe %d, got %d", id, rec.Code)
		}
		if rec := f.do(http.MethodDelete, fmt.Sprintf("/api/v1/probes/%d", id), nil); rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 DELETE probe %d, got %d", id, rec.Code)
		}
		if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", id), nil); rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 RUN probe %d, got %d", id, rec.Code)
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
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", globalID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 viewer read global, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", prodGrpID), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 viewer run probe, got %d", rec.Code)
	}
}

func TestProbesTagIDsRestrictedScopeIsolation(t *testing.T) {
	f := newProbeAPIFixture(t, true)
	ctx := context.Background()

	// Create tag "canary" and assign it ONLY to stgSrv (no groups assigned to caller).
	srvStore := server.NewStore(f.db)
	canaryTag, err := srvStore.CreateTag(ctx, nil, server.Tag{Name: "canary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.ReplaceServerTags(ctx, nil, f.stgSrv, []int64{canaryTag.ID}); err != nil {
		t.Fatal(err)
	}

	mk := func(name string, extra map[string]any) int64 {
		body := map[string]any{
			"name":      name,
			"probeType": "http",
			"target":    "http://app.example.com/healthz",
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
	globalID := mk("tag-test-global", nil)
	prodGrpID := mk("tag-test-prod-group", map[string]any{"groupId": f.prodGrp})
	prodSrvID := mk("tag-test-prod-server", map[string]any{"serverId": f.prodSrv})
	taggedSrvID := mk("tag-test-canary-server", map[string]any{"serverId": f.stgSrv})

	// Restricted operator whose ONLY grant is TagIDs = [canaryTag.ID].
	f.auth.loginUser = auth.Identity{
		ID:          2,
		Username:    "op-canary",
		Role:        auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted,
		AllowedTags: []auth.ScopeRef{{ID: canaryTag.ID, Name: "canary"}},
	}

	listRec := f.do(http.MethodGet, "/api/v1/probes?history_limit=5", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tag-scoped list failed: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp probeListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Probes) != 1 || listResp.Probes[0].ID != taggedSrvID {
		t.Fatalf("expected only tagged server probe (%d), got %+v", taggedSrvID, listResp.Probes)
	}

	// Filtering by forbidden server_id or group_id returns 403.
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes?server_id=%d", f.prodSrv), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 filtering by out-of-scope server_id, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes?group_id=%d", f.prodGrp), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 filtering by out-of-scope group_id, got %d", rec.Code)
	}

	// Global and out-of-scope probes return 404 (anti-enumeration).
	for _, id := range []int64{globalID, prodGrpID, prodSrvID} {
		if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", id), nil); rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 GET out-of-scope probe %d, got %d", id, rec.Code)
		}
	}

	// Allowed tagged server probe supports GET, PATCH, RUN, and DELETE.
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d", taggedSrvID), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 GET tagged probe, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", taggedSrvID), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 RUN tagged probe, got %d", rec.Code)
	}
	// Moving tagged probe to global (serverId: null) is forbidden (403).
	if rec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", taggedSrvID), map[string]any{"serverId": nil}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 making tagged probe global, got %d", rec.Code)
	}
}

func TestProbesErrorPathsAndEdgeCases(t *testing.T) {
	f := newProbeAPIFixture(t, true)

	doRaw := func(method, path, rawBody string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(rawBody))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}

	// decodeProbeJSON error paths: malformed, trailing garbage, unknown field, wrong type, too large.
	badJSONs := []struct {
		body string
		want int
	}{
		{"{not-json", http.StatusBadRequest},
		{`{"name":"a"} {"extra":1}`, http.StatusBadRequest},
		{`{"name":"a","unknownField":true}`, http.StatusBadRequest},
		{`{"name":123}`, http.StatusBadRequest},
		{`{"name":"` + strings.Repeat("x", maxProbeBody) + `"}`, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range badJSONs {
		if rec := doRaw(http.MethodPost, "/api/v1/probes", tc.body); rec.Code != tc.want {
			t.Fatalf("expected %d for raw body len=%d, got %d: %s", tc.want, len(tc.body), rec.Code, rec.Body.String())
		}
	}

	// Invalid query parameters on list & get.
	for _, q := range []string{
		"/api/v1/probes?history_limit=abc",
		"/api/v1/probes?server_id=0",
		"/api/v1/probes?server_id=1&server_id=2",
		"/api/v1/probes?group_id=-1",
		"/api/v1/probes?group_id=abc",
	} {
		if rec := f.do(http.MethodGet, q, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d", q, rec.Code)
		}
	}
	// Clamped history_limit (0 and >50) succeed.
	for _, q := range []string{"/api/v1/probes?history_limit=-5", "/api/v1/probes?history_limit=999"} {
		if rec := f.do(http.MethodGet, q, nil); rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for clamped %s, got %d", q, rec.Code)
		}
	}

	// Non-numeric & missing IDs across GET/PUT/PATCH/DELETE/RUN.
	for _, tc := range []struct {
		method string
		path   string
		body   any
		want   int
	}{
		{http.MethodGet, "/api/v1/probes/not-a-number", nil, http.StatusNotFound},
		{http.MethodGet, "/api/v1/probes/999999", nil, http.StatusNotFound},
		{http.MethodGet, "/api/v1/probes/1?limit=abc", nil, http.StatusBadRequest},
		{http.MethodPut, "/api/v1/probes/not-a-number", map[string]any{"name": "x"}, http.StatusNotFound},
		{http.MethodPut, "/api/v1/probes/999999", map[string]any{"name": "x"}, http.StatusNotFound},
		{http.MethodDelete, "/api/v1/probes/not-a-number", nil, http.StatusNotFound},
		{http.MethodDelete, "/api/v1/probes/999999", nil, http.StatusNotFound},
		{http.MethodPost, "/api/v1/probes/not-a-number/run", nil, http.StatusNotFound},
		{http.MethodPost, "/api/v1/probes/999999/run", nil, http.StatusNotFound},
	} {
		if rec := f.do(tc.method, tc.path, tc.body); rec.Code != tc.want {
			t.Fatalf("expected %d for %s %s, got %d: %s", tc.want, tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}

	// Invalid IDs inside body (serverId<=0, groupId<=0) & invalid range checks.
	for _, body := range []map[string]any{
		{"name": "neg-srv", "probeType": "tcp", "target": "example.com:443", "serverId": -1},
		{"name": "neg-grp", "probeType": "tcp", "target": "example.com:443", "groupId": 0},
		{"name": "bad-smin", "probeType": "http", "target": "http://example.com", "expectedStatusMin": 99},
		{"name": "bad-smax", "probeType": "http", "target": "http://example.com", "expectedStatusMax": 600},
		{"name": "bad-warn", "probeType": "tls", "target": "example.com:443", "tlsWarnDays": 0},
		{"name": "bad-crit", "probeType": "tls", "target": "example.com:443", "tlsCritDays": -1},
	} {
		if rec := f.do(http.MethodPost, "/api/v1/probes", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %v, got %d", body["name"], rec.Code)
		}
	}

	// Foreign key violation (serverId / groupId not found in DB) -> 400.
	if rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name": "fk-srv", "probeType": "tcp", "target": "example.com:443", "serverId": 999999,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing server FK, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name": "fk-grp", "probeType": "tcp", "target": "example.com:443", "groupId": 999999,
	}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing group FK, got %d: %s", rec.Code, rec.Body.String())
	}

	// Seed two probes to exercise PATCH 409/400/update-all-fields/audit-fail and GET limit clamping.
	mk := func(name string) int64 {
		rec := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
			"name": name, "probeType": "http", "target": "http://app.example.com/healthz",
		})
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed %s: %d %s", name, rec.Code, rec.Body.String())
		}
		var out probeItemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Probe.ID
	}
	id1 := mk("edge-p1")
	id2 := mk("edge-p2")

	// Update with malformed JSON -> 400, duplicate name -> 409, invalid field -> 400.
	if rec := doRaw(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", id1), "{bad"); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 malformed PATCH, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", id1), map[string]any{"name": "edge-p2"}); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 duplicate PATCH name, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", id1), map[string]any{"timeoutMs": 100}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid PATCH timeoutMs, got %d", rec.Code)
	}
	// Full field update via PUT.
	if rec := f.do(http.MethodPut, fmt.Sprintf("/api/v1/probes/%d", id1), map[string]any{
		"name":              "edge-p1-updated",
		"probeType":         "https",
		"target":            "https://app.example.com/ready",
		"intervalSec":       180,
		"timeoutMs":         3000,
		"httpMethod":        "HEAD",
		"expectedStatusMin": 200,
		"expectedStatusMax": 299,
		"followRedirects":   false,
		"tlsVerify":         false,
		"tlsWarnDays":       21,
		"tlsCritDays":       5,
		"sniServerName":     "app.example.com",
		"enabled":           false,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 full PUT update, got %d: %s", rec.Code, rec.Body.String())
	}
	// Clamped detail limits (0 -> 1, 999 -> 200).
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d?limit=0", id2), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 clamped limit=0, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d?limit=999", id2), nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 clamped limit=999, got %d", rec.Code)
	}
	// Audit failure on PATCH returns 503.
	f.audit.fail = true
	if rec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", id1), map[string]any{"enabled": true}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on PATCH audit failure, got %d", rec.Code)
	}
	f.audit.fail = false

	// Nil Audit dependency returns 503 on create/update/delete.
	noAuditHandler := NewHandler(Deps{
		Log:  slog.New(slog.DiscardHandler),
		Auth: f.auth,
		Probes: &ProbesDeps{
			DB: f.db,
		},
	})
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, "/api/v1/probes", `{"name":"no-audit","probeType":"tcp","target":"example.com:443"}`},
		{http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", id1), `{"enabled":true}`},
		{http.MethodDelete, fmt.Sprintf("/api/v1/probes/%d", id1), ``},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		noAuditHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 with nil audit on %s %s, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Default helpers (nil ProbesDeps clock/executor & retryAfterSecs<=0).
	var nilDeps *ProbesDeps
	if nilDeps.clock().IsZero() || nilDeps.executor() == nil {
		t.Fatal("expected non-zero default clock and non-nil executor")
	}
	if got := ceilSeconds(0); got != 1 {
		t.Fatalf("expected ceilSeconds(0) == 1, got %d", got)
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

func TestProbesSLAAndPauseResumeAPI(t *testing.T) {
	f := newProbeAPIFixture(t, true)
	ctx := context.Background()

	// Create two probes: prod server-scoped and staging server-scoped.
	createProd := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name":      "Prod SLA API",
		"probeType": "http",
		"target":    "http://prod.example.com/health",
		"serverId":  f.prodSrv,
	})
	if createProd.Code != http.StatusCreated {
		t.Fatalf("create prod probe: %d %s", createProd.Code, createProd.Body.String())
	}
	var prodResp probeItemResponse
	if err := json.Unmarshal(createProd.Body.Bytes(), &prodResp); err != nil {
		t.Fatal(err)
	}
	prodID := prodResp.Probe.ID

	createStg := f.do(http.MethodPost, "/api/v1/probes", map[string]any{
		"name":      "Stage SLA API",
		"probeType": "http",
		"target":    "http://stg.example.com/health",
		"serverId":  f.stgSrv,
	})
	if createStg.Code != http.StatusCreated {
		t.Fatalf("create stg probe: %d %s", createStg.Code, createStg.Body.String())
	}
	var stgResp probeItemResponse
	if err := json.Unmarshal(createStg.Body.Bytes(), &stgResp); err != nil {
		t.Fatal(err)
	}
	stgID := stgResp.Probe.ID

	// 1. Fresh probe with 0 checks has null SLA values (never fake 100%).
	emptySLA := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla", prodID), nil)
	if emptySLA.Code != http.StatusOK {
		t.Fatalf("GET empty sla: %d %s", emptySLA.Code, emptySLA.Body.String())
	}
	var emptySLAResp probeSLAResponse
	if err := json.Unmarshal(emptySLA.Body.Bytes(), &emptySLAResp); err != nil {
		t.Fatal(err)
	}
	if emptySLAResp.SLA24h != nil || emptySLAResp.SLA7d != nil || emptySLAResp.SLA30d != nil ||
		emptySLAResp.Window24h.UptimePct != nil || len(emptySLAResp.HourlyBuckets) != 0 || !emptySLAResp.Enabled {
		t.Fatalf("expected null SLA and empty buckets for fresh probe, got %+v", emptySLAResp)
	}

	// Invalid hours query param -> 400; invalid/missing ID -> 404.
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla?hours=bad", prodID), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid hours param, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/api/v1/probes/not-an-id/sla", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for invalid probe id on sla, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, "/api/v1/probes/999999/sla", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent probe id on sla, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/api/v1/probes/not-an-id/pause", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for invalid probe id on pause, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/api/v1/probes/999999/pause", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent probe id on pause, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/api/v1/probes/999999/resume", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for nonexistent probe id on resume, got %d", rec.Code)
	}

	// 2. Seed historical results across 24h, 7d, and 30d windows for prodID.
	now := f.clock()
	seed := []database.EndpointProbeResult{
		{ProbeID: prodID, Status: "down", LatencyMS: 500, CheckedAt: now.Add(-12 * 24 * time.Hour)},
		{ProbeID: prodID, Status: "up", LatencyMS: 80, CheckedAt: now.Add(-3 * 24 * time.Hour)},
		{ProbeID: prodID, Status: "up", LatencyMS: 100, CheckedAt: now.Add(-2 * time.Hour)},
		{ProbeID: prodID, Status: "degraded", LatencyMS: 200, CheckedAt: now.Add(-90 * time.Minute)},
		{ProbeID: prodID, Status: "down", LatencyMS: 300, CheckedAt: now.Add(-30 * time.Minute)},
		{ProbeID: prodID, Status: "down", LatencyMS: 4000, InMaintenance: true, CheckedAt: now.Add(-15 * time.Minute)},
	}
	for _, r := range seed {
		if _, err := database.RecordEndpointProbeResult(ctx, f.db, r); err != nil {
			t.Fatalf("seed probe result: %v", err)
		}
	}

	// GET /api/v1/probes returns batch SLA summaries alongside enabled flag.
	listRec := f.do(http.MethodGet, "/api/v1/probes?history_limit=5", nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list probes: %d %s", listRec.Code, listRec.Body.String())
	}
	var listResp probeListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	byID := map[int64]probeDTO{}
	for _, p := range listResp.Probes {
		byID[p.ID] = p
	}
	pProd := byID[prodID]
	if pProd.SLA24h == nil || *pProd.SLA24h != 66.67 ||
		pProd.SLA7d == nil || *pProd.SLA7d != 75.0 ||
		pProd.SLA30d == nil || *pProd.SLA30d != 60.0 || !pProd.Enabled {
		t.Fatalf("unexpected list SLA for prodID: 24h=%v 7d=%v 30d=%v enabled=%v", pProd.SLA24h, pProd.SLA7d, pProd.SLA30d, pProd.Enabled)
	}
	pStg := byID[stgID]
	if pStg.SLA24h != nil || pStg.SLA7d != nil || pStg.SLA30d != nil {
		t.Fatalf("expected nil SLA for unchecked stgID, got %+v", pStg)
	}

	// GET /api/v1/probes/{id}/sla returns detailed breakdowns and hourly buckets.
	slaRec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla?hours=168", prodID), nil)
	if slaRec.Code != http.StatusOK {
		t.Fatalf("GET sla: %d %s", slaRec.Code, slaRec.Body.String())
	}
	var slaResp probeSLAResponse
	if err := json.Unmarshal(slaRec.Body.Bytes(), &slaResp); err != nil {
		t.Fatal(err)
	}
	if slaResp.Window24h.TotalChecks != 4 || slaResp.Window24h.UpChecks != 1 ||
		slaResp.Window24h.DegradedChecks != 1 || slaResp.Window24h.DownChecks != 1 ||
		slaResp.Window24h.MaintenanceChecks != 1 ||
		slaResp.Window24h.AvgLatencyMS == nil || *slaResp.Window24h.AvgLatencyMS != 200 ||
		slaResp.Window24h.MaxLatencyMS == nil || *slaResp.Window24h.MaxLatencyMS != 300 {
		t.Fatalf("unexpected window_24h: %+v", slaResp.Window24h)
	}
	if slaResp.Window7d.UptimePct == nil || *slaResp.Window7d.UptimePct != 75.0 ||
		slaResp.Window30d.UptimePct == nil || *slaResp.Window30d.UptimePct != 60.0 {
		t.Fatalf("unexpected 7d/30d SLA: 7d=%+v 30d=%+v", slaResp.Window7d, slaResp.Window30d)
	}
	if len(slaResp.HourlyBuckets) < 2 {
		t.Fatalf("expected hourly buckets in 168h range, got %+v", slaResp.HourlyBuckets)
	}

	// 3. Pause probe -> 200, enabled=false, audit probe.paused.
	pauseRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/pause", prodID), nil)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("pause probe: %d %s", pauseRec.Code, pauseRec.Body.String())
	}
	var pauseResp probeItemResponse
	if err := json.Unmarshal(pauseRec.Body.Bytes(), &pauseResp); err != nil {
		t.Fatal(err)
	}
	if pauseResp.Probe.Enabled {
		t.Fatalf("expected enabled=false after pause, got %+v", pauseResp.Probe)
	}
	if f.audit.count(audit.ActionProbePaused) != 1 {
		t.Fatalf("expected 1 probe.paused audit event, got %d", f.audit.count(audit.ActionProbePaused))
	}

	// Manual run ("Check now") still works cleanly while paused and keeps enabled=false.
	runPausedRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", prodID), nil)
	if runPausedRec.Code != http.StatusOK {
		t.Fatalf("manual run while paused failed: %d %s", runPausedRec.Code, runPausedRec.Body.String())
	}
	var runPausedResp probeRunResponse
	if err := json.Unmarshal(runPausedRec.Body.Bytes(), &runPausedResp); err != nil {
		t.Fatal(err)
	}
	if runPausedResp.Probe.Enabled || runPausedResp.Result.Status != probes.StatusUp {
		t.Fatalf("expected manual run while paused to stay paused and succeed, got %+v", runPausedResp)
	}

	// Fail-closed audit on resume rolls back DB mutation and returns 503.
	f.audit.fail = true
	failResume := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/resume", prodID), nil)
	if failResume.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on resume audit failure, got %d", failResume.Code)
	}
	f.audit.fail = false
	stillPaused, err := database.GetEndpointProbeByID(ctx, f.db, prodID)
	if err != nil || stillPaused.Enabled {
		t.Fatalf("expected probe to stay paused after failed audit rollback: %+v err=%v", stillPaused, err)
	}

	// Resume probe -> 200, enabled=true, audit probe.resumed.
	resumeRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/resume", prodID), nil)
	if resumeRec.Code != http.StatusOK {
		t.Fatalf("resume probe: %d %s", resumeRec.Code, resumeRec.Body.String())
	}
	var resumeResp probeItemResponse
	if err := json.Unmarshal(resumeRec.Body.Bytes(), &resumeResp); err != nil {
		t.Fatal(err)
	}
	if !resumeResp.Probe.Enabled {
		t.Fatalf("expected enabled=true after resume, got %+v", resumeResp.Probe)
	}
	if f.audit.count(audit.ActionProbeResumed) != 1 {
		t.Fatalf("expected 1 probe.resumed audit event, got %d", f.audit.count(audit.ActionProbeResumed))
	}

	// 4. Active maintenance window marks manual probe run with inMaintenance=true.
	adminID := int64(1)
	startsAt := f.clock().Add(-10 * time.Minute)
	endsAt := f.clock().Add(30 * time.Minute)
	if _, err := f.maint.Create(ctx, &adminID, maintenance.UpsertInput{
		Name:           "Stage Maintenance",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &startsAt,
		EndsAt:         &endsAt,
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &f.stgSrv,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("create maintenance window: %v", err)
	}
	stgRunRec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", stgID), nil)
	if stgRunRec.Code != http.StatusOK {
		t.Fatalf("run stg probe under maintenance: %d %s", stgRunRec.Code, stgRunRec.Body.String())
	}
	var stgRunResp probeRunResponse
	if err := json.Unmarshal(stgRunRec.Body.Bytes(), &stgRunResp); err != nil {
		t.Fatal(err)
	}
	if !stgRunResp.Result.InMaintenance {
		t.Fatalf("expected result.inMaintenance=true during maintenance window, got %+v", stgRunResp.Result)
	}
	if stgRunResp.Probe.SLA24h != nil {
		t.Fatalf("expected null SLA when only maintenance check exists, got %v", *stgRunResp.Probe.SLA24h)
	}

	// 5. RBAC & AccessScope checks:
	// Viewer (unrestricted) can read SLA (200) but cannot pause/resume (403).
	f.auth.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla", prodID), nil); rec.Code != http.StatusOK {
		t.Fatalf("viewer GET sla expected 200, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/pause", prodID), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST pause expected 403, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/resume", prodID), nil); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST resume expected 403, got %d", rec.Code)
	}

	// Scoped operator limited to prodGrp gets 404 (anti-enumeration) on stgID SLA/pause/resume,
	// and 200 on prodID SLA/pause/resume.
	f.auth.loginUser = auth.Identity{
		ID:            2,
		Username:      "op-prod",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: f.prodGrp, Name: "production"}},
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla", stgID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope operator GET sla expected 404, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/pause", stgID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope operator POST pause expected 404, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/resume", stgID), nil); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope operator POST resume expected 404, got %d", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/sla", prodID), nil); rec.Code != http.StatusOK {
		t.Fatalf("in-scope operator GET sla expected 200, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/pause", prodID), nil); rec.Code != http.StatusOK {
		t.Fatalf("in-scope operator POST pause expected 200, got %d", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/resume", prodID), nil); rec.Code != http.StatusOK {
		t.Fatalf("in-scope operator POST resume expected 200, got %d", rec.Code)
	}
}
