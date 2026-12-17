package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
)

func TestGetServerTriageSummaryTool(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	seed := seedMCPWorld(t, db)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)

	def := TriageSummaryToolDefinition()
	if def.Name != "get_server_triage_summary" || def.RequiredPermission != authz.ServersRead || !def.Annotations.ReadOnlyHint {
		t.Fatalf("unexpected tool definition: %+v", def)
	}

	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Clock:        func() time.Time { return seed.now },
	})

	adminRes, err := svc.CreateToken(ctx, seed.admin.ToIdentity(), CreateTokenInput{Name: "triage-admin-tok", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	adminTok, err := svc.AuthenticateToken(ctx, adminRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	opRes, err := svc.CreateToken(ctx, seed.restrictedOp.ToIdentity(), CreateTokenInput{Name: "triage-op-tok", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	opTok, err := svc.AuthenticateToken(ctx, opRes.Token)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Strict argument validation.
	for _, bad := range []string{
		`{}`,
		`{"server_id":"../1"}`,
		`{"server_id":1,"unknown":true}`,
		`{"server_id":1,"limit":0}`,
		`{"server_id":1,"limit":21}`,
	} {
		if _, err := svc.execGetServerTriageSummary(ctx, adminTok, json.RawMessage(bad)); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("args %s: err = %v, want ErrInvalidInput", bad, err)
		}
	}

	// 2. Scope denial for restricted operator on out-of-scope server.
	outScopeArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvOtherID})
	if _, err := svc.execGetServerTriageSummary(ctx, opTok, outScopeArgs); !errors.Is(err, ErrForbidden) {
		t.Fatalf("out-of-scope err = %v, want ErrForbidden", err)
	}

	// 3. Missing server returns ErrNotFound for unrestricted admin.
	if _, err := svc.execGetServerTriageSummary(ctx, adminTok, json.RawMessage(`{"server_id":999999}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing server err = %v, want ErrNotFound", err)
	}

	// 4. Empty runs returns latest_run=nil, runs=[].
	prodArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvProdID})
	emptyRes, err := svc.execGetServerTriageSummary(ctx, opTok, prodArgs)
	if err != nil {
		t.Fatalf("empty execGetServerTriageSummary: %v", err)
	}
	emptyMap := emptyRes.(map[string]any)
	if emptyMap["total_returned"] != 0 || emptyMap["latest_run"].(*mcpTriageRunDTO) != nil {
		t.Fatalf("unexpected empty response: %+v", emptyMap)
	}

	// 5. Seed two triage runs and verify ordering, limit, and details.
	t1 := seed.now.Add(-2 * time.Hour)
	t2 := seed.now.Add(-10 * time.Minute)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO triage_runs (server_id, trigger_source, triggered_by_user_id, overall_status, window_hours, checks_requested, results, summary_text, started_at, completed_at, duration_ms)
		VALUES
			($1, 'manual', $2, 'clean', 24, '["dmesg","bruteforce"]'::jsonb, '[{"checkId":"dmesg","status":"clean","findingsCount":0}]'::jsonb, 'prod-web-01 triage clean', $3, $3, 500),
			($1, 'scheduled', NULL, 'critical', 12, '["dmesg","failed_services"]'::jsonb, '[{"checkId":"dmesg","status":"critical","findingsCount":2,"details":{"criticalMatches":2}}]'::jsonb, 'prod-web-01 triage critical', $4, $4, 850)`,
		seed.srvProdID, seed.admin.ID, t1, t2); err != nil {
		t.Fatalf("seed triage runs: %v", err)
	}

	limitedArgs, _ := json.Marshal(map[string]any{"server_id": seed.srvProdID, "limit": 1})
	popRes, err := svc.execGetServerTriageSummary(ctx, opTok, limitedArgs)
	if err != nil {
		t.Fatalf("populated execGetServerTriageSummary: %v", err)
	}
	popMap := popRes.(map[string]any)
	if popMap["total_returned"] != 1 || popMap["server_name"] != "prod-web-01" {
		t.Fatalf("unexpected summary header: %+v", popMap)
	}
	latest := popMap["latest_run"].(*mcpTriageRunDTO)
	if latest == nil || latest.OverallStatus != "critical" || latest.TriggerSource != "scheduled" || latest.WindowHours != 12 {
		t.Fatalf("unexpected latest_run: %+v", latest)
	}
	if len(latest.Results) != 1 || latest.Results[0]["checkId"] != "dmesg" {
		t.Fatalf("unexpected decoded results: %+v", latest.Results)
	}
}
