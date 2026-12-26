package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/vault"
)

func TestAlertChannelsNtfySMTPAndRoutingHTTPAPI(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Date(2026, 12, 26, 13, 0, 0, 0, time.UTC)

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	v := vault.New(key)
	auditStore := audit.NewStore(db)
	discardLog := slog.New(slog.NewTextHandler(io.Discard, nil))

	var adminID, scopedOpID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('rt-http-admin', 'h', 'admin', $1, $1) RETURNING id`, now).Scan(&adminID); err != nil {
		t.Fatalf("seed admin: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, access_scope, created_at, updated_at)
		VALUES ('rt-http-scoped', 'h', 'operator', 'restricted', $1, $1) RETURNING id`, now).Scan(&scopedOpID); err != nil {
		t.Fatalf("seed scoped: %v", err)
	}

	var grpIn, grpOut int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('rt-grp-in', 'rt-grp-in', $1, $1) RETURNING id`, now).Scan(&grpIn); err != nil {
		t.Fatalf("seed grpIn: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('rt-grp-out', 'rt-grp-out', $1, $1) RETURNING id`, now).Scan(&grpOut); err != nil {
		t.Fatalf("seed grpOut: %v", err)
	}

	alertsSvc := alerts.NewService(alerts.ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		Log:               discardLog,
		AllowInsecureHTTP: true,
		Clock:             func() time.Time { return now },
	})

	authStub := &maintTestAuth{
		identities: map[string]auth.Identity{
			"admin-tok": {ID: adminID, Username: "rt-http-admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
			"scoped-tok": {
				ID:            scopedOpID,
				Username:      "rt-http-scoped",
				Role:          auth.RoleOperator,
				AccessScope:   auth.AccessScopeRestricted,
				AllowedGroups: []auth.ScopeRef{{ID: grpIn, Name: "rt-grp-in"}},
			},
		},
	}

	deps := Deps{Log: discardLog, Auth: authStub, Alerts: alertsSvc}
	h := NewHandler(deps)

	// 1. Create ntfy channel via POST and confirm secret is masked in response.
	recNtfy := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/alerts/channels",
		`{"name":"Ntfy Ops","kind":"ntfy","ntfy":{"server_url":"https://ntfy.sh","topic":"suar-test","auth_mode":"bearer","secret":"TOP_SECRET_NTFY"}}`)
	if recNtfy.Code != http.StatusCreated {
		t.Fatalf("POST ntfy channel status=%d body=%s", recNtfy.Code, recNtfy.Body.String())
	}
	if strings.Contains(recNtfy.Body.String(), "TOP_SECRET_NTFY") {
		t.Fatal("ntfy secret leaked in POST response")
	}
	var chResp struct {
		Channel channelDTO `json:"channel"`
	}
	if err := json.Unmarshal(recNtfy.Body.Bytes(), &chResp); err != nil {
		t.Fatalf("decode channel: %v", err)
	}
	if chResp.Channel.Ntfy == nil || !chResp.Channel.Ntfy.HasSecret {
		t.Fatalf("expected masked ntfy DTO with has_secret=true, got %+v", chResp.Channel)
	}

	// 2. Create SMTP channel via POST and confirm password is masked.
	recSMTP := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/alerts/channels",
		`{"name":"SMTP Ops","kind":"smtp","smtp":{"host":"smtp.example.com","port":587,"tls_mode":"starttls","username":"u@ex.com","password":"TOP_SECRET_SMTP","from_address":"u@ex.com","to_addresses":["ops@ex.com"]}}`)
	if recSMTP.Code != http.StatusCreated || strings.Contains(recSMTP.Body.String(), "TOP_SECRET_SMTP") {
		t.Fatalf("POST smtp channel status=%d body=%s", recSMTP.Code, recSMTP.Body.String())
	}

	// 3. Admin creates global routing rule (group_id=null) and scoped routing rule (group_id=grpIn).
	recGlobal := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/alerts/routing-rules",
		fmt.Sprintf(`{"name":"Global Crit","priority":10,"channel_id":%d,"severities":["critical"],"group_id":null,"stop_on_match":true}`, chResp.Channel.ID))
	if recGlobal.Code != http.StatusCreated {
		t.Fatalf("POST global routing rule status=%d body=%s", recGlobal.Code, recGlobal.Body.String())
	}
	var rrGlobal struct {
		Rule alerts.RoutingRule `json:"rule"`
	}
	_ = json.Unmarshal(recGlobal.Body.Bytes(), &rrGlobal)

	recScoped := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/alerts/routing-rules",
		fmt.Sprintf(`{"name":"GrpIn Warn","priority":20,"channel_id":%d,"severities":["warning"],"group_id":%d}`, chResp.Channel.ID, grpIn))
	if recScoped.Code != http.StatusCreated {
		t.Fatalf("POST scoped routing rule status=%d body=%s", recScoped.Code, recScoped.Body.String())
	}

	// 4. Scoped operator GET /routing-rules only sees grpIn rule (not global rule).
	recList := doMaintReq(h, "scoped-tok", http.MethodGet, "/api/v1/alerts/routing-rules", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("scoped GET routing-rules status=%d", recList.Code)
	}
	var rrList struct {
		Rules []alerts.RoutingRule `json:"rules"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &rrList)
	if len(rrList.Rules) != 1 || rrList.Rules[0].Name != "GrpIn Warn" {
		t.Fatalf("unexpected scoped routing rules: %+v", rrList.Rules)
	}

	// 5. Defense-in-depth scope checks on direct write handlers for restricted caller:
	//    group_id=null -> 403, out-of-scope group -> 403, PUT/DELETE on global rule -> 404.
	scopedFilter := auth.AccessScopeFilter{Unrestricted: false, GroupIDs: []int64{grpIn}}
	doDirect := func(fn http.HandlerFunc, method, target, pathID, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if pathID != "" {
			req.SetPathValue("id", pathID)
		}
		ctxWith := auth.WithScopeFilter(req.Context(), scopedFilter)
		ctxWith = context.WithValue(ctxWith, identityKey{}, auth.Identity{ID: scopedOpID, Role: auth.RoleOperator})
		rec := httptest.NewRecorder()
		fn.ServeHTTP(rec, req.WithContext(ctxWith))
		return rec
	}
	if rec := doDirect(handleCreateAlertRoutingRule(deps), http.MethodPost, "/api/v1/alerts/routing-rules", "",
		fmt.Sprintf(`{"name":"Bad Global","channel_id":%d,"group_id":null}`, chResp.Channel.ID)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST global status=%d, want 403", rec.Code)
	}
	if rec := doDirect(handleCreateAlertRoutingRule(deps), http.MethodPost, "/api/v1/alerts/routing-rules", "",
		fmt.Sprintf(`{"name":"Bad Grp","channel_id":%d,"group_id":%d}`, chResp.Channel.ID, grpOut)); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped POST out-of-scope group status=%d, want 403", rec.Code)
	}
	if rec := doDirect(handleDeleteAlertRoutingRule(deps), http.MethodDelete, fmt.Sprintf("/api/v1/alerts/routing-rules/%d", rrGlobal.Rule.ID),
		fmt.Sprintf("%d", rrGlobal.Rule.ID), ""); rec.Code != http.StatusNotFound {
		t.Fatalf("scoped DELETE global rule status=%d, want 404", rec.Code)
	}

	// 6. Oversized body rejected by MaxBytesReader -> 413
	huge := strings.Repeat("x", maxAlertsBody+1024)
	if rec := doMaintReq(h, "admin-tok", http.MethodPost, "/api/v1/alerts/routing-rules",
		fmt.Sprintf(`{"name":%q,"channel_id":%d}`, huge, chResp.Channel.ID)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized routing rule status=%d, want 413", rec.Code)
	}

	// 7. Fail-closed audit (audit == nil) -> 503 audit_unavailable
	hNoAudit := NewHandler(Deps{
		Log:  discardLog,
		Auth: authStub,
		Alerts: alerts.NewService(alerts.ServiceOptions{
			DB:                db,
			Vault:             v,
			Audit:             nil,
			AllowInsecureHTTP: true,
		}),
	})
	rec503 := doMaintReq(hNoAudit, "admin-tok", http.MethodPost, "/api/v1/alerts/routing-rules",
		fmt.Sprintf(`{"name":"NoAudit","channel_id":%d}`, chResp.Channel.ID))
	if rec503.Code != http.StatusServiceUnavailable || !strings.Contains(rec503.Body.String(), "audit_unavailable") {
		t.Fatalf("nil audit status=%d body=%s, want 503 audit_unavailable", rec503.Code, rec503.Body.String())
	}
}
