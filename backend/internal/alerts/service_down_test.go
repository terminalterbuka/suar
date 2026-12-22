package alerts

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/database"
)

func TestEvaluatorServiceDownLifecycleAndSnooze(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}
	now := time.Date(2026, 12, 23, 5, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	var bodies []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditW,
		AllowInsecureHTTP: true,
		HTTPTimeout:       2 * time.Second,
	})
	svc.store.now = func() time.Time { return now }

	var userID, srvID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('sd-admin', 'x', 'admin', $1, $1)
		RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('sd-web-01', '10.60.0.1', 22, 'deploy', 'ssh_key', 'reachable', $1, $1)
		RETURNING id`, now).Scan(&srvID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at)
		VALUES ($1, 'online', $2)`, srvID, now); err != nil {
		t.Fatal(err)
	}

	enabled := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "sd-hook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: ts.URL},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	if _, err := svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "service down rule",
		Enabled:    &enabled,
		ScopeType:  ScopeAll,
		Condition:  ConditionServiceDown,
		Severity:   SeverityCritical,
		ChannelIDs: []int64{ch.ID},
	}); err != nil {
		t.Fatalf("create service_down rule: %v", err)
	}

	// Register two watched items.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO service_watchlist_items (scope_type, target_id, runtime, unit_name, display_name, enabled, created_at, updated_at)
		VALUES
			('server', $1, 'systemd', 'nginx.service', 'Nginx', TRUE, $2, $2),
			('server', $1, 'docker', 'redis', 'Redis', TRUE, $2, $2)`, srvID, now); err != nil {
		t.Fatal(err)
	}

	// 1. Active + unknown must NOT fire.
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_service_statuses (server_id, runtime, unit_name, status, detail, checked_at, changed_at)
		VALUES
			($1, 'systemd', 'nginx.service', 'active', 'active/running', $2, $2),
			($1, 'docker', 'redis', 'unknown', '', $2, $2)`, srvID, now); err != nil {
		t.Fatal(err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	got := len(bodies)
	mu.Unlock()
	if got != 0 {
		t.Fatalf("expected 0 deliveries for active/unknown, got %d", got)
	}

	// 2. Failing units MUST fire with unit names in summary.
	if _, err := db.ExecContext(ctx, `UPDATE server_service_statuses SET status = 'failed' WHERE server_id = $1 AND unit_name = 'nginx.service'`, srvID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE server_service_statuses SET status = 'inactive' WHERE server_id = $1 AND unit_name = 'redis'`, srvID); err != nil {
		t.Fatal(err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 1 {
		t.Fatalf("expected 1 firing delivery, got %d", len(bodies))
	}
	firePayload := bodies[0]
	mu.Unlock()
	if !strings.Contains(firePayload, "nginx.service (failed)") || !strings.Contains(firePayload, "redis (inactive)") {
		t.Fatalf("expected failing units in payload, got %s", firePayload)
	}

	// 3. Recovery to active MUST resolve and notify.
	if _, err := db.ExecContext(ctx, `
		UPDATE server_service_statuses SET status = 'active' WHERE server_id = $1`, srvID); err != nil {
		t.Fatal(err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 2 {
		t.Fatalf("expected 2 deliveries (firing + resolved), got %d", len(bodies))
	}
	mu.Unlock()

	// 4. Snoozed server MUST suppress notification.
	if _, err := svc.store.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType: SnoozeScopeServer,
		TargetID:  srvID,
		Reason:    "maint",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		UPDATE server_service_statuses SET status = 'not_found' WHERE server_id = $1 AND unit_name = 'nginx.service'`, srvID); err != nil {
		t.Fatal(err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(bodies) != 2 {
		t.Fatalf("expected notification suppressed while snoozed, got %d deliveries", len(bodies))
	}
	mu.Unlock()
}
