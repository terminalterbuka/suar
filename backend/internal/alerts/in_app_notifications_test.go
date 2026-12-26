package alerts

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
	"suar/internal/network"
)

type recordingInAppNotifier struct {
	mu     sync.Mutex
	events []InAppEvent
	err    error
}

func (r *recordingInAppNotifier) NotifyInApp(_ context.Context, ev InAppEvent) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
	return r.err
}

func (r *recordingInAppNotifier) snapshot() []InAppEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]InAppEvent, len(r.events))
	copy(out, r.events)
	return out
}

func TestInAppAlertTransitionsSnoozeDedupAndLinks(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}
	rec := &recordingInAppNotifier{}

	now := time.Now().UTC()
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditW,
		AllowInsecureHTTP: true,
		Clock:             func() time.Time { return now },
		InApp:             rec,
	})

	var userID, srvID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('admin', 'x', 'admin', NOW(), NOW()) RETURNING id`,
	).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx,
		`INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at) VALUES ('app-1', '10.0.10.1', 22, 'ops', 'password', 'reachable', NOW(), NOW()) RETURNING id`,
	).Scan(&srvID); err != nil {
		t.Fatal(err)
	}

	// Insert offline monitoring snapshot.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at)
		VALUES ($1, 'offline', NOW())`, srvID); err != nil {
		t.Fatal(err)
	}

	enabled := true
	notifyResolve := true
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "offline-rule",
		Enabled:         &enabled,
		Severity:        SeverityCritical,
		Condition:       ConditionServerOffline,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeAll,
	}); err != nil {
		t.Fatalf("CreateRule offline: %v", err)
	}

	// 1. OK -> Firing emits 1 in-app notification with telemetry link.
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer 1: %v", err)
	}
	evs := rec.snapshot()
	if len(evs) != 1 {
		t.Fatalf("events after OK->Firing = %d, want 1", len(evs))
	}
	if evs[0].Kind != inAppKindFiring || evs[0].Severity != SeverityCritical {
		t.Fatalf("event[0] kind/sev = %s/%s, want alert.firing/critical", evs[0].Kind, evs[0].Severity)
	}
	wantLink := inAppAlertLinkPath(ConditionServerOffline, &srvID)
	if evs[0].LinkPath != wantLink || evs[0].ServerID == nil || *evs[0].ServerID != srvID {
		t.Fatalf("event[0] link/server = %q/%v, want %q/%d", evs[0].LinkPath, evs[0].ServerID, wantLink, srvID)
	}

	// 2. Re-evaluating while still firing (even after cooldown) does NOT duplicate in-app notification.
	now = now.Add(30 * time.Minute)
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer 2: %v", err)
	}
	if got := len(rec.snapshot()); got != 1 {
		t.Fatalf("events after re-eval while firing = %d, want 1", got)
	}

	// 3. Firing -> OK with NotifyOnResolve emits alert.resolved.
	if _, err := db.ExecContext(ctx, `UPDATE server_monitoring_snapshots SET operational_status = 'online' WHERE server_id = $1`, srvID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer 3: %v", err)
	}
	evs = rec.snapshot()
	if len(evs) != 2 {
		t.Fatalf("events after Firing->OK = %d, want 2", len(evs))
	}
	if evs[1].Kind != inAppKindResolved || evs[1].Severity != inAppSeverityResolved {
		t.Fatalf("event[1] kind/sev = %s/%s, want alert.resolved/resolved", evs[1].Kind, evs[1].Severity)
	}

	// 4. Active snooze suppresses in-app notification on OK -> Firing.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO alert_snoozes (scope_type, target_id, reason, created_by, created_at, expires_at)
		VALUES ('server', $1, 'maint', $2, $3, $4)`, srvID, userID, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE server_monitoring_snapshots SET operational_status = 'offline' WHERE server_id = $1`, srvID); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := svc.EvaluateServer(ctx, srvID); err != nil {
		t.Fatalf("EvaluateServer snoozed: %v", err)
	}
	if got := len(rec.snapshot()); got != 2 {
		t.Fatalf("snoozed transition must not emit in-app notification: got %d, want 2", got)
	}

	// 5. Clear snooze, test notifier failure does not break alert evaluation/state persistence.
	if _, err := db.ExecContext(ctx, `UPDATE alert_snoozes SET cleared_at = $1`, now); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:            "port-drift",
		Enabled:         &enabled,
		Severity:        SeverityWarning,
		Condition:       ConditionPublicPortDrift,
		NotifyOnResolve: &notifyResolve,
		ScopeType:       ScopeAll,
	}); err != nil {
		t.Fatalf("CreateRule port-drift: %v", err)
	}
	rec.mu.Lock()
	rec.err = errors.New("simulated hub error")
	rec.mu.Unlock()
	if err := svc.EvaluateNetworkSnapshot(ctx, network.CollectedResult{
		ServerID: srvID,
		Snapshot: database.ServerNetworkSnapshotRecord{ServerID: srvID, DriftPortCount: 1},
		Payload: network.SnapshotPayload{
			SocketsCapability: network.CapabilityAvailable,
			DriftPorts:        []network.DriftPort{{Protocol: "tcp", Port: 8080}},
		},
	}); err != nil {
		t.Fatalf("EvaluateNetworkSnapshot must not fail on InAppNotifier error: %v", err)
	}
	evs = rec.snapshot()
	if len(evs) != 3 {
		t.Fatalf("events after network drift = %d, want 3", len(evs))
	}
	if evs[2].Severity != SeverityWarning || evs[2].LinkPath != inAppAlertLinkPath(ConditionPublicPortDrift, &srvID) {
		t.Fatalf("network event = %+v, want warning + posture#card-network", evs[2])
	}

	// 6. Verify all link path mappings.
	if got := inAppAlertLinkPath(ConditionZFSDegraded, &srvID); got != "/servers/1?tab=posture#card-storage" {
		t.Fatalf("storage link = %q", got)
	}
	if got := inAppAlertLinkPath(ConditionServiceDown, &srvID); got != "/servers/1?tab=services#card-watchlist" {
		t.Fatalf("watchlist link = %q", got)
	}
	if got := inAppAlertLinkPath(ConditionProbeDown, &srvID); got != "/servers/1?tab=services#card-probes" {
		t.Fatalf("probe server link = %q", got)
	}
	if got := inAppAlertLinkPath(ConditionProbeDown, nil); got != "/alerts" {
		t.Fatalf("probe global link = %q", got)
	}
}
