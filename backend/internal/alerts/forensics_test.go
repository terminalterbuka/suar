package alerts

import (
	"context"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
	"suar/internal/maintenance"
)

type spyForensicsTrigger struct {
	mu       sync.Mutex
	fired    []string
	resolved []int64
}

func (s *spyForensicsTrigger) RecordEventAndTrigger(_ context.Context, _ *int64, ruleName, _ string, _ string, serverID int64, _ string, _ string, _ time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fired = append(s.fired, ruleName)
	return serverID, nil
}

func (s *spyForensicsTrigger) ResolveOpenEvents(_ context.Context, _ int64, serverID int64, _ time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resolved = append(s.resolved, serverID)
	return nil
}

func TestEvaluatorForensicsTriggerOnTransitionOnly(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditStore := audit.NewStore(db)
	now := time.Date(2026, 12, 26, 5, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	spy := &spyForensicsTrigger{}
	maintSvc := maintenance.NewService(db, auditStore, clock)
	svc := NewService(ServiceOptions{
		DB:          db,
		Vault:       v,
		Audit:       auditStore,
		Clock:       clock,
		Maintenance: maintSvc,
		Forensics:   spy,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('fn-alert-admin', 'x', 'admin', $1, $1) RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('fn-alert-srv', '10.60.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvID); err != nil {
		t.Fatalf("seed server: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, cpu_percent, checked_at, updated_at)
		VALUES ($1, 'online', 96.0, $2, $2)`, srvID, now); err != nil {
		t.Fatalf("seed snapshot: %v", err)
	}

	enabled := true
	thresh := 90.0
	_, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "High CPU Forensics",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionCPUHigh,
		Threshold:       &thresh,
		ScopeType:       ScopeAll,
		NotifyOnResolve: &enabled,
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}

	// 1. First cycle: OK -> Firing triggers forensics once.
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle 1: %v", err)
	}
	if len(spy.fired) != 1 {
		t.Fatalf("expected 1 forensics trigger on OK->Firing, got %d", len(spy.fired))
	}

	// 2. Repeated firing cycle does NOT re-trigger forensics.
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle 2: %v", err)
	}
	if len(spy.fired) != 1 {
		t.Fatalf("repeated firing should not re-trigger forensics, got %d", len(spy.fired))
	}

	// 3. Recovery triggers ResolveOpenEvents.
	if _, err := db.ExecContext(ctx, `
		UPDATE server_monitoring_snapshots SET cpu_percent = 12.0 WHERE server_id = $1`, srvID); err != nil {
		t.Fatalf("update snapshot to ok: %v", err)
	}
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle 3: %v", err)
	}
	if len(spy.resolved) != 1 {
		t.Fatalf("expected 1 resolve call, got %d", len(spy.resolved))
	}

	// 4. Active maintenance window suppresses forensics trigger on next OK->Firing.
	wStart := now.Add(-10 * time.Minute)
	wEnd := now.Add(30 * time.Minute)
	if _, err := maintSvc.Create(ctx, &userID, maintenance.UpsertInput{
		Name:           "Suppress Forensics Maint",
		Enabled:        true,
		ScheduleType:   maintenance.ScheduleTypeOneTime,
		StartsAt:       &wStart,
		EndsAt:         &wEnd,
		Timezone:       "UTC",
		TargetType:     maintenance.TargetTypeServer,
		TargetID:       &srvID,
		SuppressAlerts: true,
		ExcludeFromSLA: true,
	}); err != nil {
		t.Fatalf("create maint window: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		UPDATE server_monitoring_snapshots SET cpu_percent = 99.0 WHERE server_id = $1`, srvID); err != nil {
		t.Fatalf("update snapshot to firing: %v", err)
	}
	if err := svc.EvaluateCycle(ctx); err != nil {
		t.Fatalf("EvaluateCycle 4: %v", err)
	}
	if len(spy.fired) != 1 {
		t.Fatalf("maintenance-suppressed firing should not trigger forensics, got %d", len(spy.fired))
	}
}
