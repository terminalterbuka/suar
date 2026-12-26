package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/maintenance"
)

func TestEvaluatorMaintenanceWindowSuppression(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditStore := audit.NewStore(db)

	current := time.Date(2026, 11, 5, 2, 15, 0, 0, time.UTC)
	clock := func() time.Time { return current }

	var webhookCalls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webhookCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	maintSvc := maintenance.NewService(db, auditStore, clock)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		AllowInsecureHTTP: true,
		HTTPTimeout:       2 * time.Second,
		Clock:             clock,
		Maintenance:       maintSvc,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('mw-eval-admin', 'x', 'admin', $1, $1) RETURNING id`, current).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('mw-eval-srv', '10.50.0.1', 22, 'deploy', 'ssh_key', 'unreachable', $1, $1) RETURNING id`, current).Scan(&srvID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at, updated_at)
		VALUES ($1, 'offline', $2, $2)`, srvID, current); err != nil {
		t.Fatalf("insert offline snapshot: %v", err)
	}

	enabled := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "mw-hook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: ts.URL},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	_, err = svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "mw offline rule",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionServerOffline,
		ScopeType:       ScopeAll,
		ChannelIDs:      []int64{ch.ID},
		CooldownMinutes: 1,
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}

	// 1. Active maintenance window with suppress_alerts=true -> alert firing is suppressed.
	start := current.Add(-15 * time.Minute)
	end := current.Add(45 * time.Minute)
	win, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Active Suppress Window",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &start,
		EndsAt:         &end,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	})
	if err != nil {
		t.Fatalf("create window: %v", err)
	}

	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle during active suppress window: %v", err)
	}
	if got := webhookCalls.Load(); got != 0 {
		t.Fatalf("expected 0 webhook calls while suppressed by maintenance, got %d", got)
	}

	// 2. Update window to suppress_alerts=false -> next evaluation fires (after cooldown or state reset).
	// Reset alert_states so firing transition occurs cleanly.
	if _, err := db.ExecContext(ctx, `DELETE FROM alert_states`); err != nil {
		t.Fatalf("reset alert_states: %v", err)
	}
	if _, err := maintSvc.Update(ctx, &userID, win.ID, maintenance.UpsertInput{
		Name:           "No Suppress Window",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &start,
		EndsAt:         &end,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: false,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("update window suppress_alerts=false: %v", err)
	}

	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle with suppress_alerts=false: %v", err)
	}
	if got := webhookCalls.Load(); got != 1 {
		t.Fatalf("expected 1 webhook call when suppress_alerts=false, got %d", got)
	}

	// 3. Re-enable suppress_alerts=true, disable window -> fires normally.
	if _, err := db.ExecContext(ctx, `DELETE FROM alert_states`); err != nil {
		t.Fatalf("reset alert_states: %v", err)
	}
	if _, err := maintSvc.Update(ctx, &userID, win.ID, maintenance.UpsertInput{
		Name:           "Disabled Window",
		Enabled:        false,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &start,
		EndsAt:         &end,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("disable window: %v", err)
	}
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle with disabled window: %v", err)
	}
	if got := webhookCalls.Load(); got != 2 {
		t.Fatalf("expected 2 webhook calls when window is disabled, got %d", got)
	}

	// 4. Re-enable window and advance clock past window end -> fires normally.
	if _, err := db.ExecContext(ctx, `DELETE FROM alert_states`); err != nil {
		t.Fatalf("reset alert_states: %v", err)
	}
	if _, err := maintSvc.Update(ctx, &userID, win.ID, maintenance.UpsertInput{
		Name:           "Expired Window",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &start,
		EndsAt:         &end,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("re-enable window: %v", err)
	}
	current = end.Add(5 * time.Minute)
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle after window ended: %v", err)
	}
	if got := webhookCalls.Load(); got != 3 {
		t.Fatalf("expected 3 webhook calls after window ended, got %d", got)
	}
}
