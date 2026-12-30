package httpapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/auth"
)

type fakeAlertsService struct {
	overviewResult alerts.Overview
	overviewErr    error

	deliveriesResult alerts.DeliveryPage
	deliveriesErr    error
	lastDelivQuery   alerts.DeliveryQuery

	ackResult     alerts.AlertStateItem
	ackErr        error
	lastAckRuleID int64
	lastAckSrvID  int64

	channelsResult []alerts.Channel
	channelsErr    error

	createChResult alerts.Channel
	createChErr    error
	lastCreateCh   alerts.CreateChannelInput

	updateChResult alerts.Channel
	updateChErr    error
	lastUpdateCh   alerts.UpdateChannelInput

	deleteChErr error

	testChResult alerts.TestChannelResult
	testChErr    error

	rulesResult []alerts.Rule
	rulesErr    error

	createRuleResult alerts.Rule
	createRuleErr    error
	lastCreateRule   alerts.CreateRuleInput

	updateRuleResult alerts.Rule
	updateRuleErr    error
	lastUpdateRule   alerts.UpdateRuleInput

	deleteRuleErr error

	lastActorID int64
}

func (f *fakeAlertsService) Overview(context.Context) (alerts.Overview, error) {
	return f.overviewResult, f.overviewErr
}

func (f *fakeAlertsService) CreateSnooze(context.Context, alerts.CreateSnoozeInput) (alerts.AlertSnooze, error) {
	return alerts.AlertSnooze{}, nil
}

func (f *fakeAlertsService) GetSnooze(context.Context, int64) (alerts.AlertSnooze, error) {
	return alerts.AlertSnooze{}, nil
}

func (f *fakeAlertsService) ClearSnooze(context.Context, int64, *int64) (alerts.AlertSnooze, error) {
	return alerts.AlertSnooze{}, nil
}

func (f *fakeAlertsService) ListActiveSnoozes(context.Context, auth.AccessScopeFilter) ([]alerts.AlertSnooze, error) {
	return []alerts.AlertSnooze{}, nil
}

func (f *fakeAlertsService) ListDeliveries(_ context.Context, q alerts.DeliveryQuery) (alerts.DeliveryPage, error) {
	f.lastDelivQuery = q
	return f.deliveriesResult, f.deliveriesErr
}

func (f *fakeAlertsService) AcknowledgeState(_ context.Context, actorID, ruleID, serverID int64) (alerts.AlertStateItem, error) {
	f.lastActorID = actorID
	f.lastAckRuleID = ruleID
	f.lastAckSrvID = serverID
	return f.ackResult, f.ackErr
}

func (f *fakeAlertsService) ListChannels(context.Context) ([]alerts.Channel, error) {
	return f.channelsResult, f.channelsErr
}

func (f *fakeAlertsService) CreateChannel(_ context.Context, actorID int64, in alerts.CreateChannelInput) (alerts.Channel, error) {
	f.lastActorID = actorID
	f.lastCreateCh = in
	return f.createChResult, f.createChErr
}

func (f *fakeAlertsService) UpdateChannel(_ context.Context, actorID, _ int64, in alerts.UpdateChannelInput) (alerts.Channel, error) {
	f.lastActorID = actorID
	f.lastUpdateCh = in
	return f.updateChResult, f.updateChErr
}

func (f *fakeAlertsService) DeleteChannel(_ context.Context, actorID, _ int64) error {
	f.lastActorID = actorID
	return f.deleteChErr
}

func (f *fakeAlertsService) TestChannel(_ context.Context, actorID, _ int64) (alerts.TestChannelResult, error) {
	f.lastActorID = actorID
	return f.testChResult, f.testChErr
}

func (f *fakeAlertsService) ListRules(context.Context) ([]alerts.Rule, error) {
	return f.rulesResult, f.rulesErr
}

func (f *fakeAlertsService) CreateRule(_ context.Context, actorID int64, in alerts.CreateRuleInput) (alerts.Rule, error) {
	f.lastActorID = actorID
	f.lastCreateRule = in
	return f.createRuleResult, f.createRuleErr
}

func (f *fakeAlertsService) UpdateRule(_ context.Context, actorID, _ int64, in alerts.UpdateRuleInput) (alerts.Rule, error) {
	f.lastActorID = actorID
	f.lastUpdateRule = in
	return f.updateRuleResult, f.updateRuleErr
}

func (f *fakeAlertsService) DeleteRule(_ context.Context, actorID, _ int64) error {
	f.lastActorID = actorID
	return f.deleteRuleErr
}

func newAlertsHandler(role auth.Role, svc AlertsService) http.Handler {
	authSvc := &fakeAuth{
		loginUser: auth.Identity{ID: 7, Username: "actor", Role: role},
	}
	return NewHandler(Deps{
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:   authSvc,
		Alerts: svc,
	})
}

func TestAlertRoutesRBACAndOrigin(t *testing.T) {
	svc := &fakeAlertsService{}

	// Unauthenticated -> 401.
	h := newAlertsHandler(auth.RoleAdmin, svc)
	rec := doAuthReq(h, http.MethodGet, "/api/v1/alerts/overview", "", "", false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET overview = %d, want 401", rec.Code)
	}

	// Viewer & operator can read, cannot mutate.
	for _, role := range []auth.Role{auth.RoleViewer, auth.RoleOperator} {
		rh := newAlertsHandler(role, svc)
		for _, path := range []string{
			"/api/v1/alerts/overview",
			"/api/v1/alerts/deliveries",
			"/api/v1/alerts/channels",
			"/api/v1/alerts/rules",
		} {
			r := doAuthReq(rh, http.MethodGet, path, "", "", true)
			if r.Code != http.StatusOK {
				t.Fatalf("role %s GET %s = %d, want 200", role, path, r.Code)
			}
		}
		for _, tc := range []struct {
			method string
			path   string
			body   string
		}{
			{http.MethodPost, "/api/v1/alerts/channels", `{"name":"x","kind":"telegram","telegram":{"botToken":"t","chatId":"c"}}`},
			{http.MethodPatch, "/api/v1/alerts/channels/1", `{"name":"y"}`},
			{http.MethodDelete, "/api/v1/alerts/channels/1", ""},
			{http.MethodPost, "/api/v1/alerts/channels/1/test", ""},
			{http.MethodPost, "/api/v1/alerts/rules", `{"name":"r","severity":"info","condition":"server_offline","scopeType":"all"}`},
			{http.MethodPatch, "/api/v1/alerts/rules/1", `{"enabled":false}`},
			{http.MethodDelete, "/api/v1/alerts/rules/1", ""},
			{http.MethodPost, "/api/v1/alerts/states/1/2/acknowledge", ""},
		} {
			r := doAuthReq(rh, tc.method, tc.path, tc.body, "http://suar.example", true)
			if r.Code != http.StatusForbidden {
				t.Fatalf("role %s %s %s = %d, want 403", role, tc.method, tc.path, r.Code)
			}
		}
	}

	// Cross-origin rejection on mutating requests.
	adminH := newAlertsHandler(auth.RoleAdmin, svc)
	rec = doAuthReq(adminH, http.MethodPost, "/api/v1/alerts/channels", `{"name":"x"}`, "https://evil.example", true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST = %d, want 403", rec.Code)
	}
}

func TestAlertHandlersContractsAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	th := 85.0
	val := 91.5
	scopeID := int64(3)
	scopeName := "prod"
	httpCode := 200
	ackUser := "actor"
	ackBy := int64(7)

	svc := &fakeAlertsService{
		overviewResult: alerts.Overview{
			Summary: alerts.OverviewSummary{
				FiringCount: 1, EnabledRules: 2, TotalRules: 3, EnabledChannels: 1, TotalChannels: 1, Deliveries24h: 4, Failed24h: 1,
			},
			Firing: []alerts.AlertStateItem{
				{
					RuleID: 1, RuleName: "High CPU", Severity: alerts.SeverityCritical, Condition: alerts.ConditionCPUHigh, Threshold: &th,
					ServerID: 2, ServerName: "web-1", Status: alerts.StateFiring, BreachCount: 2, LastValue: &val,
					Summary: "CPU usage 91.5% >= 85.0%", FiredAt: &now, UpdatedAt: now,
				},
			},
		},
		deliveriesResult: alerts.DeliveryPage{
			Items: []alerts.DeliveryRecord{
				{
					ID: 10, RuleName: "High CPU", ServerName: "web-1", ChannelName: "Hook", ChannelKind: alerts.KindWebhook,
					EventType: alerts.EventFiring, Severity: alerts.SeverityCritical, Summary: "CPU high",
					DeliveryStatus: alerts.DeliverySent, HTTPStatus: &httpCode, CreatedAt: now,
				},
			},
			Pagination: alerts.Pagination{Page: 2, PageSize: 10, Total: 11, TotalPages: 2},
		},
		ackResult: alerts.AlertStateItem{
			RuleID: 1, RuleName: "High CPU", Severity: alerts.SeverityCritical, Condition: alerts.ConditionCPUHigh,
			ServerID: 2, ServerName: "web-1", Status: alerts.StateFiring, BreachCount: 2,
			AcknowledgedAt: &now, AcknowledgedBy: &ackBy, AcknowledgedByUsername: &ackUser, UpdatedAt: now,
		},
		createChResult: alerts.Channel{
			ID: 5, Name: "TG", Kind: alerts.KindTelegram, Enabled: true, TargetHint: "chat:****6789", HasSecret: true,
			CreatedAt: now, UpdatedAt: now,
		},
		testChResult: alerts.TestChannelResult{
			OK: true, Status: alerts.DeliverySent, HTTPStatus: &httpCode, LatencyMS: 12,
		},
		createRuleResult: alerts.Rule{
			ID: 9, Name: "Disk Alert", Enabled: true, Severity: alerts.SeverityWarning, Condition: alerts.ConditionDiskHigh,
			Threshold: &th, ConsecutiveSamples: 1, CooldownMinutes: 15, NotifyOnResolve: true,
			ScopeType: alerts.ScopeGroup, ScopeID: &scopeID, ScopeName: &scopeName,
			ChannelIDs: []int64{5}, Channels: []alerts.RuleChannelSummary{{ID: 5, Name: "TG", Kind: alerts.KindTelegram, Enabled: true}},
			CreatedAt: now, UpdatedAt: now,
		},
	}

	h := newAlertsHandler(auth.RoleAdmin, svc)

	// Overview JSON shape.
	rec := doAuthReq(h, http.MethodGet, "/api/v1/alerts/overview", "", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview = %d: %s", rec.Code, rec.Body.String())
	}
	var ovResp alertsOverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ovResp); err != nil {
		t.Fatal(err)
	}
	if ovResp.Summary.FiringCount != 1 || len(ovResp.Firing) != 1 || ovResp.Firing[0].FiredAt == nil || *ovResp.Firing[0].FiredAt != "2026-12-10T14:00:00Z" {
		t.Fatalf("unexpected overview json: %+v", ovResp)
	}

	// Deliveries query validation + response.
	badDeliv := doAuthReq(h, http.MethodGet, "/api/v1/alerts/deliveries?status=bogus", "", "", true)
	if badDeliv.Code != http.StatusBadRequest {
		t.Fatalf("invalid status = %d, want 400", badDeliv.Code)
	}
	badPage := doAuthReq(h, http.MethodGet, "/api/v1/alerts/deliveries?pageSize=500", "", "", true)
	if badPage.Code != http.StatusBadRequest {
		t.Fatalf("oversized pageSize = %d, want 400", badPage.Code)
	}
	rec = doAuthReq(h, http.MethodGet, "/api/v1/alerts/deliveries?page=2&pageSize=10&status=sent&eventType=firing&ruleId=1&serverId=2", "", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("deliveries = %d: %s", rec.Code, rec.Body.String())
	}
	if svc.lastDelivQuery.Page != 2 || svc.lastDelivQuery.PageSize != 10 || svc.lastDelivQuery.RuleID != 1 || svc.lastDelivQuery.ServerID != 2 {
		t.Fatalf("unexpected delivery query: %+v", svc.lastDelivQuery)
	}

	// Acknowledge state.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/alerts/states/1/2/acknowledge", "", "http://suar.example", true)
	if rec.Code != http.StatusOK || svc.lastAckRuleID != 1 || svc.lastAckSrvID != 2 || svc.lastActorID != 7 {
		t.Fatalf("acknowledge = %d: %s", rec.Code, rec.Body.String())
	}

	// Create channel + test channel.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/alerts/channels", `{"name":"TG","kind":"telegram","telegram":{"botToken":"tok","chatId":"123456789"}}`, "http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create channel = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "botToken") {
		t.Fatal("channel response must never contain botToken")
	}
	rec = doAuthReq(h, http.MethodPost, "/api/v1/alerts/channels/5/test", "", "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("test channel = %d: %s", rec.Code, rec.Body.String())
	}

	// Create rule & PATCH rule with explicit null threshold.
	rec = doAuthReq(h, http.MethodPost, "/api/v1/alerts/rules", `{"name":"Disk Alert","severity":"warning","condition":"disk_high","threshold":85,"scopeType":"group","scopeId":3,"channelIds":[5]}`, "http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create rule = %d: %s", rec.Code, rec.Body.String())
	}
	svc.updateRuleResult = svc.createRuleResult
	rec = doAuthReq(h, http.MethodPatch, "/api/v1/alerts/rules/9", `{"condition":"server_offline","threshold":null,"scopeType":"all","scopeId":null}`, "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch rule = %d: %s", rec.Code, rec.Body.String())
	}
	if !svc.lastUpdateRule.ThresholdSet || svc.lastUpdateRule.Threshold != nil || !svc.lastUpdateRule.ScopeIDSet || svc.lastUpdateRule.ScopeID != nil {
		t.Fatalf("nullable patch fields not decoded properly: %+v", svc.lastUpdateRule)
	}

	// Delete channel/rule -> 204.
	if rec := doAuthReq(h, http.MethodDelete, "/api/v1/alerts/channels/5", "", "http://suar.example", true); rec.Code != http.StatusNoContent {
		t.Fatalf("delete channel = %d, want 204: %s", rec.Code, rec.Body.String())
	}
	if rec := doAuthReq(h, http.MethodDelete, "/api/v1/alerts/rules/9", "", "http://suar.example", true); rec.Code != http.StatusNoContent {
		t.Fatalf("delete rule = %d, want 204: %s", rec.Code, rec.Body.String())
	}
}

func TestAlertsErrorMapping(t *testing.T) {
	cases := []struct {
		err      error
		wantHTTP int
		wantCode string
	}{
		{alerts.ErrNotFound, http.StatusNotFound, "not_found"},
		{alerts.ErrDuplicateName, http.StatusConflict, "already_exists"},
		{alerts.ErrVaultUnavailable, http.StatusServiceUnavailable, "key_unavailable"},
		{alerts.ErrAuditUnavailable, http.StatusServiceUnavailable, "audit_unavailable"},
		{alerts.ErrKindImmutable, http.StatusBadRequest, "invalid_request"},
		{alerts.ErrInvalidReference, http.StatusBadRequest, "invalid_request"},
		{alerts.ErrUnsafeTarget, http.StatusBadRequest, "invalid_request"},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		writeAlertsError(rec, slog.New(slog.NewTextHandler(io.Discard, nil)), tc.err)
		if rec.Code != tc.wantHTTP {
			t.Fatalf("%v -> HTTP %d, want %d", tc.err, rec.Code, tc.wantHTTP)
		}
		code, _ := errorBody(t, rec)
		if code != tc.wantCode {
			t.Fatalf("%v -> code %q, want %q", tc.err, code, tc.wantCode)
		}
	}
}

func TestAlertsOverviewAndDeliveriesTopProcessesDTO(t *testing.T) {
	now := time.Now().UTC()
	rid := int64(10)
	sid := int64(20)
	procs := []alerts.TopProcess{
		{PID: 1234, User: "mysql", Comm: "mysqld", CPUPct: 84.2, MemPct: 12.1},
	}
	svc := &fakeAlertsService{
		overviewResult: alerts.Overview{
			Summary: alerts.OverviewSummary{FiringCount: 2},
			Firing: []alerts.AlertStateItem{
				{
					RuleID:       rid,
					RuleName:     "High CPU",
					Severity:     alerts.SeverityCritical,
					Condition:    alerts.ConditionCPUHigh,
					ServerID:     sid,
					ServerName:   "db-01",
					Status:       alerts.StateFiring,
					Summary:      "CPU usage 94.0% >= 90.0%",
					TopProcesses: procs,
					UpdatedAt:    now,
				},
				{
					RuleID:     11,
					RuleName:   "Disk High",
					Severity:   alerts.SeverityWarning,
					Condition:  alerts.ConditionDiskHigh,
					ServerID:   sid,
					ServerName: "db-01",
					Status:     alerts.StateFiring,
					Summary:    "Disk usage 91.0% >= 85.0%",
					UpdatedAt:  now,
				},
			},
		},
		deliveriesResult: alerts.DeliveryPage{
			Items: []alerts.DeliveryRecord{
				{
					ID:             1,
					RuleID:         &rid,
					RuleName:       "High CPU",
					ServerID:       &sid,
					ServerName:     "db-01",
					ChannelName:    "Ops Webhook",
					ChannelKind:    alerts.KindWebhook,
					EventType:      alerts.EventFiring,
					Severity:       alerts.SeverityCritical,
					Summary:        "CPU usage 94.0% >= 90.0%",
					DeliveryStatus: alerts.DeliverySent,
					TopProcesses:   procs,
					CreatedAt:      now,
				},
				{
					ID:             2,
					RuleName:       "Disk High",
					ServerName:     "db-01",
					ChannelName:    "Ops Webhook",
					ChannelKind:    alerts.KindWebhook,
					EventType:      alerts.EventFiring,
					Severity:       alerts.SeverityWarning,
					Summary:        "Disk usage 91.0% >= 85.0%",
					DeliveryStatus: alerts.DeliverySent,
					CreatedAt:      now,
				},
			},
			Pagination: alerts.Pagination{Page: 1, PageSize: 25, Total: 2, TotalPages: 1},
		},
	}

	h := newAlertsHandler(auth.RoleViewer, svc)

	ovRec := doAuthReq(h, http.MethodGet, "/api/v1/alerts/overview", "", "", true)
	if ovRec.Code != http.StatusOK {
		t.Fatalf("GET overview = %d: %s", ovRec.Code, ovRec.Body.String())
	}
	var ovResp struct {
		Firing []map[string]any `json:"firing"`
	}
	if err := json.Unmarshal(ovRec.Body.Bytes(), &ovResp); err != nil {
		t.Fatalf("decode overview: %v", err)
	}
	if len(ovResp.Firing) != 2 {
		t.Fatalf("got %d firing items, want 2", len(ovResp.Firing))
	}
	if _, present := ovResp.Firing[0]["top_processes"]; !present {
		t.Fatalf("expected top_processes on CPU alert state: %s", ovRec.Body.String())
	}
	if _, present := ovResp.Firing[1]["top_processes"]; present {
		t.Fatalf("expected top_processes omitted on non-CPU alert state: %s", ovRec.Body.String())
	}

	delRec := doAuthReq(h, http.MethodGet, "/api/v1/alerts/deliveries", "", "", true)
	if delRec.Code != http.StatusOK {
		t.Fatalf("GET deliveries = %d: %s", delRec.Code, delRec.Body.String())
	}
	var delResp struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(delRec.Body.Bytes(), &delResp); err != nil {
		t.Fatalf("decode deliveries: %v", err)
	}
	if len(delResp.Items) != 2 {
		t.Fatalf("got %d delivery items, want 2", len(delResp.Items))
	}
	if _, present := delResp.Items[0]["top_processes"]; !present {
		t.Fatalf("expected top_processes on CPU delivery: %s", delRec.Body.String())
	}
	if _, present := delResp.Items[1]["top_processes"]; present {
		t.Fatalf("expected top_processes omitted on Disk delivery: %s", delRec.Body.String())
	}
}
