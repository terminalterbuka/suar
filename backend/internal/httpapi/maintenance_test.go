package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/maintenance"
	"suar/internal/server"
)

type maintTestAuth struct {
	identities map[string]auth.Identity
	scopes     map[int64]auth.AccessScopeFilter
}

func (a *maintTestAuth) Login(_ context.Context, _, _, _ string) (auth.Identity, string, error) {
	return auth.Identity{}, "", nil
}
func (a *maintTestAuth) Logout(_ context.Context, _ string) error { return nil }
func (a *maintTestAuth) Identity(_ context.Context, token string) (auth.Identity, error) {
	id, ok := a.identities[token]
	if !ok {
		return auth.Identity{}, auth.ErrUnauthenticated
	}
	return id, nil
}
func (a *maintTestAuth) LoadAccessScope(_ context.Context, userID int64) (auth.AccessScopeFilter, error) {
	if f, ok := a.scopes[userID]; ok {
		return f, nil
	}
	return auth.AccessScopeFilter{Unrestricted: false}, nil
}

func doMaintReq(h http.Handler, token, method, target, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: token})
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestMaintenanceWindowsHTTPAPI_RBACScopeAuditAndBodyCap(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 10, 15, 2, 30, 0, 0, time.UTC)

	var adminID, scopedOpID, viewerID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('mw-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&adminID); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, access_scope, created_at, updated_at)
		VALUES ('mw-scoped', 'h', 'operator', 'restricted', $1, $1) RETURNING id`, now).Scan(&scopedOpID); err != nil {
		t.Fatalf("seed scoped operator: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('mw-viewer', 'h', 'viewer', $1, $1) RETURNING id`, now).Scan(&viewerID); err != nil {
		t.Fatalf("seed viewer: %v", err)
	}

	var srvIn, srvOut, grpIn, grpOut, tagIn int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-in', '10.1.0.1', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvIn); err != nil {
		t.Fatalf("seed srvIn: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-out', '10.1.0.2', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvOut); err != nil {
		t.Fatalf("seed srvOut: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('grp-in', 'grp-in', $1, $1) RETURNING id`, now).Scan(&grpIn); err != nil {
		t.Fatalf("seed grpIn: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('grp-out', 'grp-out', $1, $1) RETURNING id`, now).Scan(&grpOut); err != nil {
		t.Fatalf("seed grpOut: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_tags (name, name_key, created_at)
		VALUES ('tag-in', 'tag-in', $1) RETURNING id`, now).Scan(&tagIn); err != nil {
		t.Fatalf("seed tagIn: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`, srvIn, grpIn, now); err != nil {
		t.Fatalf("seed member in: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`, srvOut, grpOut, now); err != nil {
		t.Fatalf("seed member out: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_tag_members (server_id, tag_id, created_at) VALUES ($1, $2, $3)`, srvIn, tagIn, now); err != nil {
		t.Fatalf("seed tag member: %v", err)
	}

	auditStore := audit.NewStore(db)
	srvStore := server.NewStore(db)
	maintSvc := maintenance.NewService(db, auditStore, func() time.Time { return now })

	authStub := &maintTestAuth{
		identities: map[string]auth.Identity{
			"admin-tok": {ID: adminID, Username: "mw-admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
			"scoped-tok": {
				ID:            scopedOpID,
				Username:      "mw-scoped",
				Role:          auth.RoleOperator,
				AccessScope:   auth.AccessScopeRestricted,
				AllowedGroups: []auth.ScopeRef{{ID: grpIn, Name: "grp-in"}},
				AllowedTags:   []auth.ScopeRef{{ID: tagIn, Name: "tag-in"}},
			},
			"viewer-tok": {ID: viewerID, Username: "mw-viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll},
		},
	}

	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	deps := Deps{
		Log:          discardLog,
		Auth:         authStub,
		Maintenance:  maintSvc,
		ScopeChecker: srvStore,
	}
	h := NewHandler(deps)

	scopedFilter := auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     []int64{grpIn},
		TagIDs:       []int64{tagIn},
	}
	doScopedDirect := func(handler http.HandlerFunc, method, target, pathID, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if pathID != "" {
			req.SetPathValue("id", pathID)
		}
		ctxWith := auth.WithScopeFilter(req.Context(), scopedFilter)
		ctxWith = context.WithValue(ctxWith, identityKey{}, auth.Identity{ID: scopedOpID, Username: "mw-scoped", Role: auth.RoleOperator})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req.WithContext(ctxWith))
		return rec
	}

	startStr := now.Add(-30 * time.Minute).Format(time.RFC3339)
	endStr := now.Add(30 * time.Minute).Format(time.RFC3339)

	// 1. Unauthenticated -> 401
	if rec := doMaintReq(h, "", http.MethodGet, "/api/v1/maintenance-windows", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET status = %d, want 401", rec.Code)
	}

	// 2. Viewer and Operator cannot POST through router (lacks alerts.manage) -> 403
	if rec := doMaintReq(h, "viewer-tok", http.MethodPost, "/api/v1/maintenance-windows",
		fmt.Sprintf(`{"name":"v","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, startStr, endStr)); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST status = %d, want 403", rec.Code)
	}
	if rec := doMaintReq(h, "scoped-tok", http.MethodPost, "/api/v1/maintenance-windows",
		fmt.Sprintf(`{"name":"op","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"group","target_id":%d}`, startStr, endStr, grpIn)); rec.Code != http.StatusForbidden {
		t.Fatalf("operator POST status = %d, want 403", rec.Code)
	}

	// 3. Defense-in-depth handler scope enforcement: restricted caller cannot create target_type='all' -> 403
	if rec := doScopedDirect(handleCreateMaintenanceWindow(deps), http.MethodPost, "/api/v1/maintenance-windows", "",
		fmt.Sprintf(`{"name":"all-win","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, startStr, endStr)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST all status = %d, want 403 body=%s", rec.Code, rec.Body.String())
	}

	// 4. Restricted caller cannot create out-of-scope group/server -> 403
	if rec := doScopedDirect(handleCreateMaintenanceWindow(deps), http.MethodPost, "/api/v1/maintenance-windows", "",
		fmt.Sprintf(`{"name":"out-grp","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"group","target_id":%d}`, startStr, endStr, grpOut)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST out-of-scope group status = %d, want 403", rec.Code)
	}
	if rec := doScopedDirect(handleCreateMaintenanceWindow(deps), http.MethodPost, "/api/v1/maintenance-windows", "",
		fmt.Sprintf(`{"name":"out-srv","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"server","target_id":%d}`, startStr, endStr, srvOut)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST out-of-scope server status = %d, want 403", rec.Code)
	}

	// 5. Unrestricted admin creates target_type='all' window -> 201
	recAll := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/maintenance-windows",
		fmt.Sprintf(`{"name":"Global Patch","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, startStr, endStr))
	if recAll.Code != http.StatusCreated {
		t.Fatalf("admin POST all status = %d, body = %s", recAll.Code, recAll.Body.String())
	}
	var createdAll struct {
		Window maintenance.WindowView `json:"window"`
	}
	if err := json.Unmarshal(recAll.Body.Bytes(), &createdAll); err != nil {
		t.Fatalf("decode createdAll: %v", err)
	}

	// 6. Restricted caller creates in-scope group window -> 201
	recGrp := doScopedDirect(handleCreateMaintenanceWindow(deps), http.MethodPost, "/api/v1/maintenance-windows", "",
		fmt.Sprintf(`{"name":"Scoped Group Patch","schedule_type":"recurring","cron_expr":"0 2 * * *","duration_minutes":60,"timezone":"UTC","target_type":"group","target_id":%d}`, grpIn))
	if recGrp.Code != http.StatusCreated {
		t.Fatalf("scoped POST in-scope group status = %d, body = %s", recGrp.Code, recGrp.Body.String())
	}
	var createdGrp struct {
		Window maintenance.WindowView `json:"window"`
	}
	if err := json.Unmarshal(recGrp.Body.Bytes(), &createdGrp); err != nil {
		t.Fatalf("decode createdGrp: %v", err)
	}

	// 7. Scoped operator GET /{id} on global 'all' window -> uniform 404 (anti-enumeration)
	if rec := doMaintReq(h, "scoped-tok", http.MethodGet, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdAll.Window.ID), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped GET all window status = %d, want 404", rec.Code)
	}
	// Scoped operator GET /{id} on in-scope group window -> 200
	if rec := doMaintReq(h, "scoped-tok", http.MethodGet, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdGrp.Window.ID), ""); rec.Code != http.StatusOK {
		t.Fatalf("scoped GET in-scope window status = %d, want 200", rec.Code)
	}

	// 8. Scoped operator GET list -> only sees in-scope group window
	recList := doMaintReq(h, "scoped-tok", http.MethodGet, "/api/v1/maintenance-windows", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("scoped GET list status = %d", recList.Code)
	}
	var listResp struct {
		Windows []maintenance.WindowView `json:"windows"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listResp.Windows) != 1 || listResp.Windows[0].ID != createdGrp.Window.ID {
		t.Fatalf("scoped list = %+v, want only ID %d", listResp.Windows, createdGrp.Window.ID)
	}

	// 9. GET /active for scoped operator only reports srvIn in affected_server_ids
	recActive := doMaintReq(h, "scoped-tok", http.MethodGet, "/api/v1/maintenance-windows/active", "")
	if recActive.Code != http.StatusOK {
		t.Fatalf("scoped GET active status = %d body=%s", recActive.Code, recActive.Body.String())
	}
	var activeResp maintenance.ActiveSummary
	if err := json.Unmarshal(recActive.Body.Bytes(), &activeResp); err != nil {
		t.Fatalf("decode active: %v", err)
	}
	if len(activeResp.AffectedServerIDs) != 1 || activeResp.AffectedServerIDs[0] != srvIn {
		t.Fatalf("scoped active affected_server_ids = %v, want [%d]", activeResp.AffectedServerIDs, srvIn)
	}

	// 10. Restricted caller PUT on global window -> 404; PUT escalating in-scope window to 'all' -> 403
	if rec := doScopedDirect(handleUpdateMaintenanceWindow(deps), http.MethodPut, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdAll.Window.ID), fmt.Sprintf("%d", createdAll.Window.ID),
		fmt.Sprintf(`{"name":"Hack","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"group","target_id":%d}`, startStr, endStr, grpIn)); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped PUT all window status = %d, want 404", rec.Code)
	}
	if rec := doScopedDirect(handleUpdateMaintenanceWindow(deps), http.MethodPut, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdGrp.Window.ID), fmt.Sprintf("%d", createdGrp.Window.ID),
		fmt.Sprintf(`{"name":"Escalate","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, startStr, endStr)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped PUT escalate to all status = %d, want 403", rec.Code)
	}

	// 11. Restricted caller PUT staying in scope (switch to tagIn) -> 200
	if rec := doScopedDirect(handleUpdateMaintenanceWindow(deps), http.MethodPut, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdGrp.Window.ID), fmt.Sprintf("%d", createdGrp.Window.ID),
		fmt.Sprintf(`{"name":"Updated Tag Window","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"tag","target_id":%d}`, startStr, endStr, tagIn)); rec.Code != http.StatusOK {
		t.Fatalf("scoped PUT in-scope tag status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// 12. Restricted caller DELETE on global window -> 404; DELETE on in-scope window -> 204
	if rec := doScopedDirect(handleDeleteMaintenanceWindow(deps), http.MethodDelete, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdAll.Window.ID), fmt.Sprintf("%d", createdAll.Window.ID), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped DELETE all window status = %d, want 404", rec.Code)
	}
	if rec := doScopedDirect(handleDeleteMaintenanceWindow(deps), http.MethodDelete, fmt.Sprintf("/api/v1/maintenance-windows/%d", createdGrp.Window.ID), fmt.Sprintf("%d", createdGrp.Window.ID), ""); rec.Code != http.StatusNoContent {
		t.Fatalf("scoped DELETE in-scope window status = %d, want 204", rec.Code)
	}

	// 13. Oversized body (> 64 KiB) rejected by MaxBytesReader -> 413
	hugeDesc := strings.Repeat("x", maxMaintenanceBody+1024)
	if rec := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/maintenance-windows",
		fmt.Sprintf(`{"name":"Huge","description":%q,"schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, hugeDesc, startStr, endStr)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status = %d, want 413", rec.Code)
	}

	// 14. Invalid RFC3339 timestamp -> 400
	if rec := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/maintenance-windows",
		`{"name":"BadTime","schedule_type":"one_time","starts_at":"not-a-time","ends_at":"2026-10-15T04:00:00Z","target_type":"all"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid timestamp status = %d, want 400", rec.Code)
	}

	// 15. Fail-closed audit (audit == nil) -> 503 audit_unavailable
	nilAuditHandler := NewHandler(Deps{
		Log:          discardLog,
		Auth:         authStub,
		Maintenance:  maintenance.NewService(db, nil, func() time.Time { return now }),
		ScopeChecker: srvStore,
	})
	rec503 := doMaintReq(nilAuditHandler, "admin-tok", http.MethodPost, "/api/v1/maintenance-windows",
		fmt.Sprintf(`{"name":"NoAudit","schedule_type":"one_time","starts_at":%q,"ends_at":%q,"target_type":"all"}`, startStr, endStr))
	if rec503.Code != http.StatusServiceUnavailable || !strings.Contains(rec503.Body.String(), "audit_unavailable") {
		t.Fatalf("nil audit status = %d body = %s, want 503 audit_unavailable", rec503.Code, rec503.Body.String())
	}
}
