package alerts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
)

func TestAlertSnoozeStoreLifecycleAndLookup(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db, nil, nil)
	now := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	var serverID, groupID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('snz-srv-1', '10.30.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1)
		RETURNING id`, now).Scan(&serverID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('prod', 'prod', $1, $1)
		RETURNING id`, now).Scan(&groupID); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`,
		serverID, groupID, now); err != nil {
		t.Fatalf("insert group member: %v", err)
	}

	grpSnooze, err := store.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType: SnoozeScopeGroup,
		TargetID:  groupID,
		Reason:    "  group maintenance  ",
	})
	if err != nil {
		t.Fatalf("create group snooze: %v", err)
	}
	if grpSnooze.ExpiresAt != nil {
		t.Fatalf("expected nil ExpiresAt, got %v", grpSnooze.ExpiresAt)
	}
	if grpSnooze.Reason != "group maintenance" {
		t.Fatalf("reason = %q, want trimmed", grpSnooze.Reason)
	}

	inherited, err := store.ActiveSnoozeForServer(ctx, serverID)
	if err != nil || inherited == nil || inherited.ID != grpSnooze.ID {
		t.Fatalf("inherited = %+v err = %v, want group snooze %d", inherited, err, grpSnooze.ID)
	}

	d60 := 60
	srvSnooze, err := store.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType:       SnoozeScopeServer,
		TargetID:        serverID,
		DurationMinutes: &d60,
		Reason:          "os reboot",
	})
	if err != nil {
		t.Fatalf("create server snooze: %v", err)
	}
	active, err := store.ActiveSnoozeForServer(ctx, serverID)
	if err != nil || active == nil || active.ID != srvSnooze.ID {
		t.Fatalf("active = %+v err = %v, want direct snooze %d", active, err, srvSnooze.ID)
	}

	d30 := 30
	superseded, err := store.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType:       SnoozeScopeServer,
		TargetID:        serverID,
		DurationMinutes: &d30,
		Reason:          "updated window",
	})
	if err != nil {
		t.Fatalf("supersede server snooze: %v", err)
	}
	if superseded.ID == srvSnooze.ID {
		t.Fatal("expected new snooze row when superseding")
	}

	if _, err := store.ClearSnooze(ctx, srvSnooze.ID, nil); err != ErrSnoozeNotFound {
		t.Fatalf("expected ErrSnoozeNotFound for superseded snooze, got %v", err)
	}

	store.now = func() time.Time { return now.Add(31 * time.Minute) }
	afterExpiry, err := store.ActiveSnoozeForServer(ctx, serverID)
	if err != nil || afterExpiry == nil || afterExpiry.ID != grpSnooze.ID {
		t.Fatalf("afterExpiry = %+v err = %v, want group snooze %d", afterExpiry, err, grpSnooze.ID)
	}

	if _, err := store.ClearSnooze(ctx, grpSnooze.ID, nil); err != nil {
		t.Fatalf("clear group snooze: %v", err)
	}
	none, err := store.ActiveSnoozeForServer(ctx, serverID)
	if err != nil || none != nil {
		t.Fatalf("expected nil after clearing all snoozes, got %+v err=%v", none, err)
	}

	// Cover GetSnooze, ListActiveSnoozes, Service wrappers, and validation error paths.
	svc := NewService(ServiceOptions{DB: db})
	svc.store.now = func() time.Time { return now }
	if _, err := svc.CreateSnooze(ctx, CreateSnoozeInput{ScopeType: "bad", TargetID: serverID}); err == nil {
		t.Fatal("expected invalid scope error")
	}
	if _, err := svc.CreateSnooze(ctx, CreateSnoozeInput{ScopeType: SnoozeScopeServer, TargetID: 0}); err == nil {
		t.Fatal("expected invalid targetId error")
	}
	zero := 0
	if _, err := svc.CreateSnooze(ctx, CreateSnoozeInput{ScopeType: SnoozeScopeServer, TargetID: serverID, DurationMinutes: &zero}); err == nil {
		t.Fatal("expected invalid duration error")
	}
	createdViaSvc, err := svc.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType: SnoozeScopeServer,
		TargetID:  serverID,
		Reason:    strings.Repeat("a", 300),
	})
	if err != nil {
		t.Fatalf("svc.CreateSnooze: %v", err)
	}
	if got, err := svc.GetSnooze(ctx, createdViaSvc.ID); err != nil || got.ID != createdViaSvc.ID {
		t.Fatalf("svc.GetSnooze = %+v err=%v", got, err)
	}
	if _, err := svc.GetSnooze(ctx, 999999); err != ErrSnoozeNotFound {
		t.Fatalf("expected ErrSnoozeNotFound, got %v", err)
	}
	if activeList, err := svc.ListActiveSnoozes(ctx, auth.AccessScopeFilter{Unrestricted: true}); err != nil || len(activeList) != 1 {
		t.Fatalf("svc.ListActiveSnoozes = %+v err=%v", activeList, err)
	}
	if got, err := svc.ActiveSnoozeForServer(ctx, serverID); err != nil || got == nil || got.ID != createdViaSvc.ID {
		t.Fatalf("svc.ActiveSnoozeForServer = %+v err=%v", got, err)
	}
	if _, err := svc.ClearSnooze(ctx, createdViaSvc.ID, nil); err != nil {
		t.Fatalf("svc.ClearSnooze: %v", err)
	}
	// Cover empty scope, nil serverIDs, and CreatedBy/ClearedBy scan paths.
	if empty, err := svc.ListActiveSnoozes(ctx, auth.AccessScopeFilter{}); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty list for empty scope, got %+v err=%v", empty, err)
	}
	if m, err := store.ActiveSnoozesByServerIDs(ctx, nil); err != nil || len(m) != 0 {
		t.Fatalf("expected empty map for nil serverIDs, got %+v err=%v", m, err)
	}
	var uid int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('snz-actor', 'x', 'admin', $1, $1)
		RETURNING id`, now).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	d10 := 10
	withActor, err := svc.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType:       SnoozeScopeServer,
		TargetID:        serverID,
		DurationMinutes: &d10,
		CreatedBy:       &uid,
	})
	if err != nil || withActor.CreatedBy == nil || *withActor.CreatedBy != uid {
		t.Fatalf("expected CreatedBy=%d, got %+v err=%v", uid, withActor, err)
	}
	if got, err := svc.ActiveSnoozeForServer(ctx, serverID); err != nil || got == nil || got.CreatedBy == nil || got.ExpiresAt == nil {
		t.Fatalf("expected active snooze with CreatedBy and ExpiresAt, got %+v err=%v", got, err)
	}
	if cleared, err := svc.ClearSnooze(ctx, withActor.ID, &uid); err != nil || cleared.ClearedBy == nil || cleared.ClearedAt == nil {
		t.Fatalf("expected ClearedBy/ClearedAt populated, got %+v err=%v", cleared, err)
	}
}

func TestEvaluatorSuppressesNotificationsWhenSnoozed(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	v := newTestVault(t)
	auditW := &failingAuditWriter{}
	store := NewStore(db, v, auditW)
	now := time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }

	var sent atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		sent.Add(1)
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

	var userID, srvID, grpID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('snz-admin', 'x', 'admin', $1, $1)
		RETURNING id`, now).Scan(&userID); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('snz-eval-1', '10.40.0.1', 22, 'deploy', 'ssh_key', 'unreachable', $1, $1)
		RETURNING id`, now).Scan(&srvID); err != nil {
		t.Fatalf("insert server: %v", err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('snz-grp', 'snz-grp', $1, $1)
		RETURNING id`, now).Scan(&grpID); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`,
		srvID, grpID, now); err != nil {
		t.Fatalf("insert member: %v", err)
	}

	enabled := true
	ch, err := svc.CreateChannel(ctx, userID, CreateChannelInput{
		Name:    "hook",
		Kind:    KindWebhook,
		Enabled: &enabled,
		Webhook: &WebhookChannelInput{URL: ts.URL},
	})
	if err != nil {
		t.Fatalf("create channel: %v", err)
	}
	_, err = svc.CreateRule(ctx, userID, CreateRuleInput{
		Name:       "offline rule",
		Enabled:    &enabled,
		ScopeType:  ScopeAll,
		Condition:  ConditionServerOffline,
		Severity:   SeverityCritical,
		ChannelIDs: []int64{ch.ID},
	})
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}

	// Create active group snooze -> evaluation must suppress notifications.
	grpSnooze, err := store.CreateSnooze(ctx, CreateSnoozeInput{
		ScopeType: SnoozeScopeGroup,
		TargetID:  grpID,
		Reason:    "maint",
	})
	if err != nil {
		t.Fatalf("create group snooze: %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_monitoring_snapshots (server_id, operational_status, checked_at)
		VALUES ($1, 'offline', $2)`, srvID, now); err != nil {
		t.Fatalf("insert monitoring snapshot: %v", err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatalf("evaluateServers while snoozed: %v", err)
	}
	if got := sent.Load(); got != 0 {
		t.Fatalf("sent while group-snoozed = %d, want 0", got)
	}

	// Clear group snooze and reset state so next evaluation notifies normally.
	if _, err := store.ClearSnooze(ctx, grpSnooze.ID, nil); err != nil {
		t.Fatalf("clear group snooze: %v", err)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM alert_states WHERE server_id = $1`, srvID); err != nil {
		t.Fatalf("reset alert_states: %v", err)
	}
	if err := svc.evaluateServers(ctx, []int64{srvID}); err != nil {
		t.Fatalf("evaluateServers after unsnooze: %v", err)
	}
	if got := sent.Load(); got == 0 {
		t.Fatal("expected notification after snooze cleared, got 0")
	}
}

func TestCreateSnoozeEnforcesScopeFilter(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db, nil, nil)
	now := time.Now().UTC()
	store.now = func() time.Time { return now }

	var srvIn, srvOut, grpIn, grpOut int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('snz-in', '10.31.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvIn); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('snz-out', '10.31.0.2', 22, 'deploy', 'ssh_key', 'unknown', $1, $1) RETURNING id`, now).Scan(&srvOut); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('snz-grp-in', 'snz-grp-in', $1, $1) RETURNING id`, now).Scan(&grpIn); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('snz-grp-out', 'snz-grp-out', $1, $1) RETURNING id`, now).Scan(&grpOut); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3), ($4, $5, $3)`,
		srvIn, grpIn, now, srvOut, grpOut); err != nil {
		t.Fatal(err)
	}

	scopedCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{
		Unrestricted: false,
		GroupIDs:     []int64{grpIn},
	})
	if _, err := store.CreateSnooze(scopedCtx, CreateSnoozeInput{ScopeType: SnoozeScopeServer, TargetID: srvOut}); err != ErrSnoozeNotFound {
		t.Fatalf("out-of-scope server snooze err = %v, want ErrSnoozeNotFound", err)
	}
	if _, err := store.CreateSnooze(scopedCtx, CreateSnoozeInput{ScopeType: SnoozeScopeGroup, TargetID: grpOut}); err != ErrSnoozeNotFound {
		t.Fatalf("out-of-scope group snooze err = %v, want ErrSnoozeNotFound", err)
	}
	if _, err := store.CreateSnooze(scopedCtx, CreateSnoozeInput{ScopeType: SnoozeScopeServer, TargetID: srvIn}); err != nil {
		t.Fatalf("in-scope server snooze failed: %v", err)
	}
	if _, err := store.CreateSnooze(scopedCtx, CreateSnoozeInput{ScopeType: SnoozeScopeGroup, TargetID: grpIn}); err != nil {
		t.Fatalf("in-scope group snooze failed: %v", err)
	}
}
