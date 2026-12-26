package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/forensics"
	"suar/internal/server"
)

func TestForensicsAndPostmortemHTTPAPI_RBACScopeAuditAndExport(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

	var adminID, scopedOpID, viewerID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('fn-http-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&adminID); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, access_scope, created_at, updated_at)
		VALUES ('fn-http-scoped', 'h', 'operator', 'restricted', $1, $1) RETURNING id`, now).Scan(&scopedOpID); err != nil {
		t.Fatalf("seed scoped op: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('fn-http-viewer', 'h', 'viewer', $1, $1) RETURNING id`, now).Scan(&viewerID); err != nil {
		t.Fatalf("seed viewer: %v", err)
	}

	var srvIn, srvOut, grpIn int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('fn-in', '10.7.0.1', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvIn); err != nil {
		t.Fatalf("seed srvIn: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('fn-out', '10.7.0.2', 22, 'ops', 'password', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvOut); err != nil {
		t.Fatalf("seed srvOut: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('fn-grp-in', 'fn-grp-in', $1, $1) RETURNING id`, now).Scan(&grpIn); err != nil {
		t.Fatalf("seed grpIn: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`, srvIn, grpIn, now); err != nil {
		t.Fatalf("seed group member: %v", err)
	}

	auditStore := audit.NewStore(db)
	srvStore := server.NewStore(db)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	col := forensics.NewCollector(forensics.CollectorOptions{
		DB:    db,
		Audit: auditStore,
		Log:   discardLog,
		Clock: func() time.Time { return now },
	})

	evIn, err := col.Store().CreateEvent(ctx, nil, "CPU High", "cpu_high", "critical", srvIn, "fn-in", "CPU 99%", now)
	if err != nil {
		t.Fatalf("create evIn: %v", err)
	}
	evOut, err := col.Store().CreateEvent(ctx, nil, "Disk Full", "disk_high", "warning", srvOut, "fn-out", "Disk 95%", now)
	if err != nil {
		t.Fatalf("create evOut: %v", err)
	}
	if _, err := col.Store().SaveSnapshot(ctx, forensics.Snapshot{
		EventID:    evIn,
		ServerID:   srvIn,
		RuleName:   "CPU High",
		Severity:   "critical",
		Status:     forensics.StatusCaptured,
		CapturedAt: now,
		DurationMS: 180,
		Summary:    "Captured diagnostic snapshot",
		Sections:   []forensics.Section{{Key: "uptime_load", Title: "Load & Uptime", Output: "load 8.5"}},
	}); err != nil {
		t.Fatalf("save snapshot: %v", err)
	}

	authStub := &maintTestAuth{
		identities: map[string]auth.Identity{
			"admin-tok": {ID: adminID, Username: "fn-http-admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
			"scoped-tok": {
				ID:            scopedOpID,
				Username:      "fn-http-scoped",
				Role:          auth.RoleOperator,
				AccessScope:   auth.AccessScopeRestricted,
				AllowedGroups: []auth.ScopeRef{{ID: grpIn, Name: "fn-grp-in"}},
			},
			"viewer-tok": {ID: viewerID, Username: "fn-http-viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll},
		},
	}

	h := NewHandler(Deps{
		Log:          discardLog,
		Auth:         authStub,
		Forensics:    &ForensicsDeps{Service: col, DB: db},
		ScopeChecker: srvStore,
	})

	// 1. Unauthenticated -> 401
	if rec := doMaintReq(h, "", http.MethodGet, "/api/v1/alerts/events", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", rec.Code)
	}

	// 2. Scoped operator GET /alerts/events only sees evIn (with has_forensics=true)
	recList := doMaintReq(h, "scoped-tok", http.MethodGet, "/api/v1/alerts/events", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("scoped list status = %d body=%s", recList.Code, recList.Body.String())
	}
	var listResp struct {
		Events []forensics.AlertEvent `json:"events"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(listResp.Events) != 1 || listResp.Events[0].ID != evIn || !listResp.Events[0].HasForensics {
		t.Fatalf("unexpected scoped events: %+v", listResp.Events)
	}

	// 3. Scoped operator gets uniform 404 on out-of-scope evOut across forensics, postmortem, and export
	for _, path := range []string{
		fmt.Sprintf("/api/v1/alerts/events/%d/forensics", evOut),
		fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evOut),
		fmt.Sprintf("/api/v1/alerts/events/%d/postmortem/export", evOut),
	} {
		if rec := doMaintReq(h, "scoped-tok", http.MethodGet, path, ""); rec.Code != http.StatusNotFound {
			t.Fatalf("scoped GET %s status = %d, want 404", path, rec.Code)
		}
	}

	// 4. Viewer / Operator cannot PUT postmortem -> 403
	if rec := doMaintReq(h, "viewer-tok", http.MethodPut, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn),
		`{"status":"draft","summary":"nope"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT status = %d, want 403", rec.Code)
	}
	if rec := doMaintReq(h, "scoped-tok", http.MethodPut, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn),
		`{"status":"draft","summary":"nope"}`); rec.Code != http.StatusForbidden {
		t.Fatalf("operator PUT status = %d, want 403", rec.Code)
	}

	// 5. Admin PUT postmortem -> 200 and audit event persisted
	recPut := doMaintReq(h, "admin-tok", http.MethodPut, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn),
		`{"status":"final","summary":"CPU runaway fixed","root_cause":"Infinite loop","impact":"5m spike","remediation":"Patched","notes":"Verified"}`)
	if recPut.Code != http.StatusOK {
		t.Fatalf("admin PUT status = %d body=%s", recPut.Code, recPut.Body.String())
	}

	// 6. GET /forensics and GET /postmortem return snapshot & postmortem
	recForensics := doMaintReq(h, "scoped-tok", http.MethodGet, fmt.Sprintf("/api/v1/alerts/events/%d/forensics", evIn), "")
	if recForensics.Code != http.StatusOK || !strings.Contains(recForensics.Body.String(), "load 8.5") {
		t.Fatalf("GET forensics: code=%d body=%s", recForensics.Code, recForensics.Body.String())
	}
	recPM := doMaintReq(h, "scoped-tok", http.MethodGet, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn), "")
	if recPM.Code != http.StatusOK || !strings.Contains(recPM.Body.String(), "CPU runaway fixed") {
		t.Fatalf("GET postmortem: code=%d body=%s", recPM.Code, recPM.Body.String())
	}

	// 7. Markdown export headers & content
	recExp := doMaintReq(h, "scoped-tok", http.MethodGet, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem/export", evIn), "")
	if recExp.Code != http.StatusOK {
		t.Fatalf("export status = %d", recExp.Code)
	}
	if ct := recExp.Header().Get("Content-Type"); ct != "text/markdown; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/markdown; charset=utf-8", ct)
	}
	wantDisp := fmt.Sprintf(`attachment; filename="suar-incident-%d-postmortem.md"`, evIn)
	if disp := recExp.Header().Get("Content-Disposition"); disp != wantDisp {
		t.Fatalf("Content-Disposition = %q, want %q", disp, wantDisp)
	}
	if nosniff := recExp.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
	if !strings.Contains(recExp.Body.String(), "CPU runaway fixed") || !strings.Contains(recExp.Body.String(), "load 8.5") {
		t.Fatalf("export body missing content:\n%s", recExp.Body.String())
	}

	// 8. Oversized body (> 64 KiB) rejected by MaxBytesReader -> 413
	huge := strings.Repeat("a", maxPostmortemBody+1024)
	if rec := doMaintReq(h, "admin-tok", http.MethodPut, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn),
		fmt.Sprintf(`{"status":"draft","notes":%q}`, huge)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized PUT status = %d, want 413", rec.Code)
	}

	// 9. Fail-closed audit (audit == nil) -> 503 audit_unavailable
	nilAuditCol := forensics.NewCollector(forensics.CollectorOptions{DB: db, Audit: nil, Log: discardLog})
	hNoAudit := NewHandler(Deps{
		Log:          discardLog,
		Auth:         authStub,
		Forensics:    &ForensicsDeps{Service: nilAuditCol, DB: db},
		ScopeChecker: srvStore,
	})
	rec503 := doMaintReq(hNoAudit, "admin-tok", http.MethodPut, fmt.Sprintf("/api/v1/alerts/events/%d/postmortem", evIn),
		`{"status":"draft","summary":"audit down"}`)
	if rec503.Code != http.StatusServiceUnavailable || !strings.Contains(rec503.Body.String(), "audit_unavailable") {
		t.Fatalf("nil audit status = %d body=%s, want 503 audit_unavailable", rec503.Code, rec503.Body.String())
	}
}
