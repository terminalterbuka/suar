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
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

type bulkTestAudit struct {
	mu     sync.Mutex
	fail   bool
	events []audit.Event
}

func (a *bulkTestAudit) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return errors.New("audit down")
	}
	a.events = append(a.events, e)
	return nil
}

func (a *bulkTestAudit) hasAction(action string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ev := range a.events {
		if ev.Action == action {
			return true
		}
	}
	return false
}

type bulkServerFixture struct {
	db      *sql.DB
	handler http.Handler
	auth    *fakeAuth
	audit   *bulkTestAudit
	s1, s2  int64
	s3      int64
	g1, g2  int64
	t1, t2  int64
}

func newBulkServerFixture(t *testing.T) *bulkServerFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'op-scoped', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}

	st := server.NewStore(db)
	mkSrv := func(name, host string) int64 {
		s, err := st.Create(ctx, nil, server.Server{
			Name: name, Hostname: host, Port: 22, Username: "ops",
			AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	s1 := mkSrv("bulk-1", "10.0.1.1")
	s2 := mkSrv("bulk-2", "10.0.1.2")
	s3 := mkSrv("bulk-3", "10.0.2.1")

	g1, err := st.CreateGroup(ctx, nil, server.Group{Name: "grp-1"})
	if err != nil {
		t.Fatal(err)
	}
	g2, err := st.CreateGroup(ctx, nil, server.Group{Name: "grp-2"})
	if err != nil {
		t.Fatal(err)
	}
	t1, err := st.CreateTag(ctx, nil, server.Tag{Name: "tag-1"})
	if err != nil {
		t.Fatal(err)
	}
	t2, err := st.CreateTag(ctx, nil, server.Tag{Name: "tag-2"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := st.ReplaceServerGroups(ctx, nil, s1, []int64{g1.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceServerTags(ctx, nil, s2, []int64{t1.ID}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ReplaceServerGroups(ctx, nil, s3, []int64{g2.ID}); err != nil {
		t.Fatal(err)
	}

	f := &bulkServerFixture{
		db:    db,
		auth:  &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}},
		audit: &bulkTestAudit{},
		s1:    s1, s2: s2, s3: s3,
		g1: g1.ID, g2: g2.ID,
		t1: t1.ID, t2: t2.ID,
	}
	f.handler = NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         f.auth,
		ScopeChecker: st,
		ServerBulk: &ServerBulkDeps{
			DB:    db,
			Audit: f.audit,
			Now:   func() time.Time { return time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC) },
		},
	})
	return f
}

func (f *bulkServerFixture) post(path string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(body)
	req := httptest.NewRequest(http.MethodPost, path, &buf)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestServerBulkEndpointsLifecycleRBACAndAudit(t *testing.T) {
	f := newBulkServerFixture(t)
	ctx := context.Background()

	// 1. Validation errors -> 400 (empty, negative ID, >200 IDs, missing tags, invalid duration, invalid group)
	tooMany := make([]int64, 201)
	for i := range tooMany {
		tooMany[i] = int64(i + 1)
	}
	for _, tc := range []struct {
		path string
		body any
	}{
		{"/api/v1/servers/bulk/fleet-visibility", map[string]any{"serverIds": []int64{}, "hiddenFromFleet": true}},
		{"/api/v1/servers/bulk/fleet-visibility", map[string]any{"serverIds": []int64{-1}, "hiddenFromFleet": true}},
		{"/api/v1/servers/bulk/fleet-visibility", map[string]any{"serverIds": tooMany, "hiddenFromFleet": true}},
		{"/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1}, "groupId": 0}},
		{"/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}}},
		{"/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}, "addTagIds": []int64{-2}}},
		{"/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "durationMinutes": 0}},
		{"/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{}}},
	} {
		if rec := f.post(tc.path, tc.body); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s %v, got %d: %s", tc.path, tc.body, rec.Code, rec.Body.String())
		}
	}

	// Missing server / group / tag -> 404
	if rec := f.post("/api/v1/servers/bulk/fleet-visibility", map[string]any{"serverIds": []int64{999999}, "hiddenFromFleet": true}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing server, got %d", rec.Code)
	}
	if rec := f.post("/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1}, "groupId": 999999}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing group, got %d", rec.Code)
	}
	if rec := f.post("/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}, "addTagIds": []int64{999999}}); rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 missing tag, got %d", rec.Code)
	}

	// 2. Viewer denied -> 403 on all 5 endpoints
	f.auth.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	for _, p := range []string{
		"/api/v1/servers/bulk/fleet-visibility",
		"/api/v1/servers/bulk/group",
		"/api/v1/servers/bulk/tags",
		"/api/v1/servers/bulk/snooze",
		"/api/v1/servers/bulk/delete",
	} {
		if rec := f.post(p, map[string]any{"serverIds": []int64{f.s1}}); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 viewer on %s, got %d", p, rec.Code)
		}
	}

	// 3. Restricted operator (g1 + t1 -> can access s1 & s2, NOT s3):
	//    all-or-nothing 403 when s3 is included (zero partial mutation!).
	f.auth.loginUser = auth.Identity{
		ID:            2,
		Username:      "op-scoped",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: f.g1, Name: "grp-1"}},
		AllowedTags:   []auth.ScopeRef{{ID: f.t1, Name: "tag-1"}},
	}
	if rec := f.post("/api/v1/servers/bulk/fleet-visibility", map[string]any{
		"serverIds":       []int64{f.s1, f.s2, f.s3},
		"hiddenFromFleet": true,
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 all-or-nothing when s3 out of scope, got %d", rec.Code)
	}
	var hiddenCount int
	if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers WHERE hidden_from_fleet = TRUE`).Scan(&hiddenCount); err != nil {
		t.Fatal(err)
	}
	if hiddenCount != 0 {
		t.Fatalf("expected 0 hidden servers after rejected batch, got %d", hiddenCount)
	}

	// Allowed batch [s1 (via GroupIDs), s2 (via TagIDs)] with duplicate ID succeeds & dedups.
	if rec := f.post("/api/v1/servers/bulk/fleet-visibility", map[string]any{
		"serverIds":       []int64{f.s1, f.s2, f.s1},
		"hiddenFromFleet": true,
	}); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 scoped visibility batch, got %d: %s", rec.Code, rec.Body.String())
	} else {
		var out bulkServerResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if out.Affected != 2 || len(out.ServerIDs) != 2 {
			t.Fatalf("expected 2 deduped servers, got %+v", out)
		}
	}
	if !f.audit.hasAction(audit.ActionServerBulkVisibilityUpdated) {
		t.Fatal("expected bulk visibility audit event")
	}

	// HIGH-04: operator receives 403 on bulk/snooze (requires alerts.manage).
	if rec := f.post("/api/v1/servers/bulk/snooze", map[string]any{
		"serverIds":       []int64{f.s1},
		"durationMinutes": 30,
		"reason":          "operator attempt",
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("operator bulk/snooze = %d, want 403", rec.Code)
	}

	// HIGH-04: scoped operator receives 404 when assigning out-of-scope group or tag in bulk/group & bulk/tags.
	if rec := f.post("/api/v1/servers/bulk/group", map[string]any{
		"serverIds": []int64{f.s1},
		"groupId":   f.g2,
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped operator bulk/group out-of-scope group = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec := f.post("/api/v1/servers/bulk/tags", map[string]any{
		"serverIds": []int64{f.s1},
		"addTagIds": []int64{f.t2},
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped operator bulk/tags out-of-scope addTag = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}
	if rec := f.post("/api/v1/servers/bulk/tags", map[string]any{
		"serverIds":    []int64{f.s1},
		"removeTagIds": []int64{f.t2},
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped operator bulk/tags out-of-scope removeTag = %d, want 404 (body=%s)", rec.Code, rec.Body.String())
	}

	// HIGH-04: scoped bulk/group clear preserves out-of-scope group memberships on s1.
	if _, err := f.db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, f.s1, f.g2); err != nil {
		t.Fatal(err)
	}
	if rec := f.post("/api/v1/servers/bulk/group", map[string]any{
		"serverIds": []int64{f.s1},
		"groupId":   nil,
	}); rec.Code != http.StatusOK {
		t.Fatalf("scoped operator bulk/group clear = %d %s", rec.Code, rec.Body.String())
	}
	var g2StillPresent bool
	if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM server_group_members WHERE server_id = $1 AND group_id = $2)`, f.s1, f.g2).Scan(&g2StillPresent); err != nil || !g2StillPresent {
		t.Fatalf("scoped bulk/group must preserve out-of-scope group g2: present=%v err=%v", g2StillPresent, err)
	}
	// Restore s1 in g1 so subsequent scoped operator assertions on s1 remain in scope.
	if _, err := f.db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, f.s1, f.g1); err != nil {
		t.Fatal(err)
	}

	// 4. Audit failure rolls back transaction -> 503 audit_unavailable
	f.audit.fail = true
	if rec := f.post("/api/v1/servers/bulk/fleet-visibility", map[string]any{
		"serverIds":       []int64{f.s1},
		"hiddenFromFleet": false,
	}); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on audit failure, got %d", rec.Code)
	}
	f.audit.fail = false
	var s1Hidden bool
	if err := f.db.QueryRowContext(ctx, `SELECT hidden_from_fleet FROM servers WHERE id = $1`, f.s1).Scan(&s1Hidden); err != nil {
		t.Fatal(err)
	}
	if !s1Hidden {
		t.Fatal("expected rolled-back visibility update to remain hidden=true")
	}

	// 5. Admin completes group, tags, snooze (duration + until cleared), and delete batches.
	f.auth.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}

	if rec := f.post("/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1, f.s2}, "groupId": f.g2}); rec.Code != http.StatusOK {
		t.Fatalf("bulk group assign failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.post("/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1}, "groupId": nil}); rec.Code != http.StatusOK {
		t.Fatalf("bulk group clear failed: %d %s", rec.Code, rec.Body.String())
	}
	if !f.audit.hasAction(audit.ActionServerBulkGroupUpdated) {
		t.Fatal("expected bulk group audit event")
	}

	if rec := f.post("/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1, f.s2}, "addTagIds": []int64{f.t2}, "removeTagIds": []int64{f.t1}}); rec.Code != http.StatusOK {
		t.Fatalf("bulk tags failed: %d %s", rec.Code, rec.Body.String())
	}
	if !f.audit.hasAction(audit.ActionServerBulkTagsUpdated) {
		t.Fatal("expected bulk tags audit event")
	}

	mins := 60
	if rec := f.post("/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1, f.s2}, "durationMinutes": mins, "reason": "patching"}); rec.Code != http.StatusOK {
		t.Fatalf("bulk snooze timed failed: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.post("/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "durationMinutes": nil, "reason": "manual"}); rec.Code != http.StatusOK {
		t.Fatalf("bulk snooze until-cleared failed: %d %s", rec.Code, rec.Body.String())
	}
	if !f.audit.hasAction(audit.ActionServerBulkSnoozed) {
		t.Fatal("expected bulk snooze audit event")
	}

	if rec := f.post("/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{f.s1, f.s2}}); rec.Code != http.StatusOK {
		t.Fatalf("bulk delete failed: %d %s", rec.Code, rec.Body.String())
	}
	if !f.audit.hasAction(audit.ActionServerBulkDeleted) {
		t.Fatal("expected bulk delete audit event")
	}
	var remaining int
	if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("expected 1 server remaining (s3), got %d", remaining)
	}
}

func TestServerBulkErrorBranchesAndAuditRollback(t *testing.T) {
	f := newBulkServerFixture(t)
	ctx := context.Background()

	postRaw := func(path, raw string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewBufferString(raw))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		return rec
	}

	// decodeBulkServerJSON error paths: malformed, trailing garbage, unknown field, oversized body.
	for _, tc := range []struct {
		body string
		want int
	}{
		{"{bad", http.StatusBadRequest},
		{`{"serverIds":[1]} {"extra":1}`, http.StatusBadRequest},
		{`{"serverIds":[1],"unknown":true}`, http.StatusBadRequest},
		{`{"serverIds":[` + string(bytes.Repeat([]byte("1,"), maxBulkServerBody/2)) + `1]}`, http.StatusRequestEntityTooLarge},
	} {
		if rec := postRaw("/api/v1/servers/bulk/delete", tc.body); rec.Code != tc.want {
			t.Fatalf("expected %d for raw body len=%d, got %d", tc.want, len(tc.body), rec.Code)
		}
	}

	// Invalid JSON on all remaining handlers + invalid removeTagIds + snooze reason too long + duration too large.
	for _, p := range []string{
		"/api/v1/servers/bulk/fleet-visibility",
		"/api/v1/servers/bulk/group",
		"/api/v1/servers/bulk/tags",
		"/api/v1/servers/bulk/snooze",
	} {
		if rec := postRaw(p, "{bad"); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 malformed JSON on %s, got %d", p, rec.Code)
		}
	}
	if rec := f.post("/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}, "removeTagIds": []int64{-1}}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 bad removeTagIds, got %d", rec.Code)
	}
	if rec := f.post("/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "durationMinutes": 99999}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 duration > max, got %d", rec.Code)
	}
	if rec := f.post("/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "reason": string(bytes.Repeat([]byte("r"), maxBulkSnoozeReason+1))}); rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 reason > max, got %d", rec.Code)
	}

	// Missing server (404) & scope denial (403) across group, tags, snooze, delete.
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{999999}, "groupId": f.g1}},
		{"/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{999999}, "addTagIds": []int64{f.t1}}},
		{"/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{999999}, "durationMinutes": 30}},
		{"/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{999999}}},
	} {
		if rec := f.post(tc.path, tc.body); rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 missing server on %s, got %d", tc.path, rec.Code)
		}
	}

	// Empty restricted scope -> 403 immediately.
	f.auth.loginUser = auth.Identity{
		ID:          2,
		Username:    "op-empty",
		Role:        auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted,
	}
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1}, "groupId": f.g1}},
		{"/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}, "addTagIds": []int64{f.t1}}},
		{"/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "durationMinutes": 30}},
		{"/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{f.s1}}},
	} {
		if rec := f.post(tc.path, tc.body); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 empty scope on %s, got %d", tc.path, rec.Code)
		}
	}

	// Admin + failing audit -> 503 rollback across group, tags, snooze, delete.
	f.auth.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	f.audit.fail = true
	for _, tc := range []struct {
		path string
		body map[string]any
	}{
		{"/api/v1/servers/bulk/group", map[string]any{"serverIds": []int64{f.s1}, "groupId": f.g2}},
		{"/api/v1/servers/bulk/tags", map[string]any{"serverIds": []int64{f.s1}, "addTagIds": []int64{f.t2}}},
		{"/api/v1/servers/bulk/snooze", map[string]any{"serverIds": []int64{f.s1}, "durationMinutes": 30}},
		{"/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{f.s1}}},
	} {
		if rec := f.post(tc.path, tc.body); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 audit rollback on %s, got %d", tc.path, rec.Code)
		}
	}
	f.audit.fail = false

	// Confirm delete rollback preserved all 3 servers.
	var count int
	if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("expected 3 servers after rolled-back bulk delete, got %d", count)
	}

	// Nil audit writer returns 503 immediately.
	nilAuditHandler := NewHandler(Deps{
		Log:        slog.New(slog.DiscardHandler),
		Auth:       f.auth,
		ServerBulk: &ServerBulkDeps{DB: f.db},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers/bulk/delete", bytes.NewBufferString(`{"serverIds":[1]}`))
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	nilAuditHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 nil audit writer, got %d", rec.Code)
	}

	// Default nil clock helper.
	var nilDeps *ServerBulkDeps
	if nilDeps.clock().IsZero() {
		t.Fatal("expected non-zero default clock")
	}
}

func TestServerBulkDeleteJumpHostConflictAndSameBatch(t *testing.T) {
	f := newBulkServerFixture(t)
	ctx := context.Background()

	// Make s1 a jump host for s3 (outside g1/t1 scope) via both legacy and multi-hop table.
	if _, err := f.db.ExecContext(ctx, `UPDATE servers SET jump_host_id = $1 WHERE id = $2`, f.s1, f.s3); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ExecContext(ctx, `INSERT INTO server_jump_hosts (server_id, jump_host_id, position) VALUES ($1, $2, 1)`, f.s3, f.s1); err != nil {
		t.Fatal(err)
	}

	// 1. Admin bulk-delete of [s1] -> 409 jump_host_in_use naming bulk-3, DB untouched, no delete audit.
	rec := f.post("/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{f.s1}})
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting in-use jump host, got %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"jump_host_in_use"`) || !strings.Contains(body, "bulk-3") {
		t.Fatalf("expected jump_host_in_use naming bulk-3, got %s", body)
	}
	if f.audit.hasAction(audit.ActionServerBulkDeleted) {
		t.Fatal("unexpected bulk delete audit event on 409 conflict")
	}

	// 2. Restricted ScopeFilter (can access s1 in g1, NOT s3 in g2) -> 409 WITHOUT leaking s3 name/IP.
	restrictedReq := httptest.NewRequest(http.MethodPost, "/api/v1/servers/bulk/delete", nil)
	restrictedReq = restrictedReq.WithContext(auth.WithScopeFilter(restrictedReq.Context(), auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     []int64{f.g1},
	}))
	restrictedRec := httptest.NewRecorder()
	writeJumpHostInUseConflict(restrictedRec, restrictedReq, Deps{
		Log:          slog.New(slog.DiscardHandler),
		ScopeChecker: server.NewStore(f.db),
	}, []database.JumpHostDependency{{
		JumpHostID:    f.s1,
		JumpHostName:  "bulk-1",
		JumpHostHost:  "10.0.1.1",
		DependentID:   f.s3,
		DependentName: "bulk-3",
		DependentHost: "10.0.2.1",
	}})
	if restrictedRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 for restricted scope, got %d: %s", restrictedRec.Code, restrictedRec.Body.String())
	}
	restrictedBody := restrictedRec.Body.String()
	if !strings.Contains(restrictedBody, `"jump_host_in_use"`) {
		t.Fatalf("expected jump_host_in_use, got %s", restrictedBody)
	}
	if strings.Contains(restrictedBody, "bulk-3") || strings.Contains(restrictedBody, "10.0.2.1") {
		t.Fatalf("RBAC leak: out-of-scope dependent leaked in %s", restrictedBody)
	}
	if !strings.Contains(restrictedBody, "1 other server") {
		t.Fatalf("expected generic count message, got %s", restrictedBody)
	}

	// 3. Admin smart same-batch delete of [s1, s3] -> 200 OK, atomic deletion.
	f.auth.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	rec = f.post("/api/v1/servers/bulk/delete", map[string]any{"serverIds": []int64{f.s1, f.s3}})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 smart same-batch delete, got %d: %s", rec.Code, rec.Body.String())
	}
	if !f.audit.hasAction(audit.ActionServerBulkDeleted) {
		t.Fatal("expected bulk delete audit event after smart same-batch delete")
	}
	var remaining int
	if err := f.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM servers`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("expected 1 server remaining (s2), got %d", remaining)
	}
}
