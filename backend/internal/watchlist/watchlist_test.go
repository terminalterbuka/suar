package watchlist

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type spyWLAudit struct {
	events []audit.Event
	err    error
}

func (s *spyWLAudit) InsertTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	if s.err != nil {
		return s.err
	}
	s.events = append(s.events, e)
	return nil
}

func TestValidateUnitNameAndItems(t *testing.T) {
	valid := []string{"nginx.service", "php8.3-fpm", "suar-db_1", "user@1000.service"}
	for _, u := range valid {
		if err := ValidateUnitName(u); err != nil {
			t.Fatalf("expected valid unit %q, got error: %v", u, err)
		}
	}

	invalid := []string{"", "nginx;rm -rf /", "$(id)", "a b", "../x", strings.Repeat("a", 129)}
	for _, u := range invalid {
		if err := ValidateUnitName(u); err == nil {
			t.Fatalf("expected error for invalid unit %q", u)
		}
	}

	tooMany := make([]WatchlistItem, MaxWatchlistItems+1)
	for i := range tooMany {
		tooMany[i] = WatchlistItem{Runtime: RuntimeSystemd, UnitName: "svc", Enabled: true}
	}
	if _, err := ValidateItems(tooMany); err == nil {
		t.Fatal("expected error for >30 items")
	}
}

func TestParsersSystemdAndContainers(t *testing.T) {
	now := time.Date(2026, 12, 23, 3, 0, 0, 0, time.UTC)

	stdout := strings.Join([]string{
		"Id=nginx.service\nLoadState=loaded\nActiveState=active\nSubState=running",
		"Id=mysql.service\nLoadState=loaded\nActiveState=failed\nSubState=failed",
		"Id=ghost.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead",
	}, "\n\n")
	res := ParseSystemdShowOutput([]string{"nginx.service", "mysql.service", "ghost.service"}, stdout, true, now)
	if res[0].Status != StatusActive || res[1].Status != StatusFailed || res[2].Status != StatusNotFound {
		t.Fatalf("unexpected systemd statuses: %+v", res)
	}

	unavail := ParseSystemdShowOutput([]string{"nginx.service"}, "", false, now)
	if unavail[0].Status != StatusUnavailable {
		t.Fatalf("expected unavailable, got %+v", unavail)
	}

	cOut := "web\trunning\tUp 2 hours\ncrashed\trestarting\tRestarting (1)\nstopped\texited\tExited (0)\n"
	cRes := ParseContainerListOutput(RuntimeDocker, []string{"web", "crashed", "stopped", "missing"}, cOut, true, "", now)
	if cRes[0].Status != StatusActive || cRes[1].Status != StatusFailed || cRes[2].Status != StatusInactive || cRes[3].Status != StatusNotFound {
		t.Fatalf("unexpected docker statuses: %+v", cRes)
	}
}

func TestStoreInheritanceOverrideAndChangedAt(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db, nil)
	t1 := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return t1 }

	var srvID, grpID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('wl-srv-1', '10.50.0.1', 22, 'deploy', 'ssh_key', 'unknown', $1, $1)
		RETURNING id`, t1).Scan(&srvID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('wl-grp', 'wl-grp', $1, $1)
		RETURNING id`, t1).Scan(&grpID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`,
		srvID, grpID, t1); err != nil {
		t.Fatal(err)
	}

	if _, err := store.ReplaceGroupWatchlist(ctx, grpID, []WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", DisplayName: "Group Nginx", Enabled: true},
		{Runtime: RuntimeDocker, UnitName: "redis", DisplayName: "Group Redis", Enabled: true},
	}, nil); err != nil {
		t.Fatalf("ReplaceGroupWatchlist: %v", err)
	}

	// Inherit merges group + server; server wins for display_name.
	sw, err := store.ReplaceServerWatchlist(ctx, srvID, ModeInherit, []WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", DisplayName: "Server Nginx", Enabled: true},
	}, nil)
	if err != nil {
		t.Fatalf("ReplaceServerWatchlist inherit: %v", err)
	}
	if len(sw.EffectiveItems) != 2 {
		t.Fatalf("effectiveItems = %d, want 2", len(sw.EffectiveItems))
	}

	// Override keeps only server items.
	sw, err = store.ReplaceServerWatchlist(ctx, srvID, ModeOverride, []WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", DisplayName: "Only Nginx", Enabled: true},
	}, nil)
	if err != nil {
		t.Fatalf("ReplaceServerWatchlist override: %v", err)
	}
	if len(sw.EffectiveItems) != 1 || sw.EffectiveItems[0].DisplayName != "Only Nginx" {
		t.Fatalf("unexpected override effectiveItems: %+v", sw.EffectiveItems)
	}

	// UpsertStatuses preserves changed_at when status is unchanged.
	if err := store.UpsertStatuses(ctx, srvID, []ServiceStatus{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", Status: StatusActive, Detail: "active/running", CheckedAt: t1, ChangedAt: t1},
	}); err != nil {
		t.Fatal(err)
	}
	t2 := t1.Add(5 * time.Minute)
	if err := store.UpsertStatuses(ctx, srvID, []ServiceStatus{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", Status: StatusActive, Detail: "active/running", CheckedAt: t2, ChangedAt: t2},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetServerWatchlist(ctx, srvID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Statuses[0].ChangedAt.Equal(t1) {
		t.Fatalf("changedAt updated unexpectedly: got %v want %v", got.Statuses[0].ChangedAt, t1)
	}

	// Summary counts.
	sums, err := store.LoadServiceSummaries(ctx, []int64{srvID})
	if err != nil {
		t.Fatal(err)
	}
	if sums[srvID].Total != 1 || sums[srvID].Active != 1 || sums[srvID].Down != 0 {
		t.Fatalf("unexpected summary: %+v", sums[srvID])
	}

	// Command builders & validation edge cases.
	if cmd, err := BuildSystemdCommand([]string{"nginx.service"}); err != nil || !strings.Contains(cmd, "systemctl show") {
		t.Fatalf("BuildSystemdCommand = %q err=%v", cmd, err)
	}
	if _, err := BuildSystemdCommand([]string{"nginx;id"}); err == nil {
		t.Fatal("expected error for unsafe systemd unit")
	}
	if cmd, err := BuildContainerCommand(RuntimeDocker); err != nil || !strings.Contains(cmd, "docker ps -a") {
		t.Fatalf("BuildContainerCommand(docker) = %q err=%v", cmd, err)
	}
	if _, err := BuildContainerCommand(RuntimeSystemd); err == nil {
		t.Fatal("expected error for non-container runtime")
	}
	if err := ValidateRuntime("unknown"); err == nil {
		t.Fatal("expected error for unknown runtime")
	}
	if err := ValidateMode("custom"); err == nil {
		t.Fatal("expected error for invalid mode")
	}
	if _, err := store.GetServerWatchlist(ctx, 999999); err != ErrTargetNotFound {
		t.Fatalf("expected ErrTargetNotFound for missing server, got %v", err)
	}
	if _, err := store.GetGroupWatchlist(ctx, 999999); err != ErrTargetNotFound {
		t.Fatalf("expected ErrTargetNotFound for missing group, got %v", err)
	}
	if _, err := store.ReplaceServerWatchlist(ctx, 999999, ModeInherit, nil, nil); err != ErrTargetNotFound {
		t.Fatalf("expected ErrTargetNotFound for replace missing server, got %v", err)
	}
	if _, err := store.ReplaceGroupWatchlist(ctx, 999999, nil, nil); err != ErrTargetNotFound {
		t.Fatalf("expected ErrTargetNotFound for replace missing group, got %v", err)
	}

	// Cover audit writer branches, empty slices, parser fallbacks, and duplicate/invalid items.
	spy := &spyWLAudit{}
	auditedStore := NewStore(db, spy)
	if _, err := auditedStore.ReplaceGroupWatchlist(ctx, grpID, []WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", Enabled: true},
	}, nil); err != nil {
		t.Fatalf("audited ReplaceGroupWatchlist: %v", err)
	}
	if _, err := auditedStore.ReplaceServerWatchlist(ctx, srvID, ModeInherit, []WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "nginx.service", Enabled: true},
	}, nil); err != nil {
		t.Fatalf("audited ReplaceServerWatchlist: %v", err)
	}
	if len(spy.events) != 2 {
		t.Fatalf("expected 2 audit events, got %d", len(spy.events))
	}
	if _, err := ValidateItems([]WatchlistItem{{Runtime: "bad", UnitName: "ok"}}); err == nil {
		t.Fatal("expected invalid runtime error")
	}
	if _, err := ValidateItems([]WatchlistItem{{Runtime: RuntimeSystemd, UnitName: "bad;id"}}); err == nil {
		t.Fatal("expected invalid unit error")
	}
	dedup, err := ValidateItems([]WatchlistItem{
		{Runtime: RuntimeSystemd, UnitName: "dup.service", Enabled: true},
		{Runtime: RuntimeSystemd, UnitName: "dup.service", Enabled: false},
	})
	if err != nil || len(dedup) != 1 {
		t.Fatalf("expected dedup len 1, got %+v err=%v", dedup, err)
	}
	if cmd, err := BuildSystemdCommand(nil); err != nil || cmd != "" {
		t.Fatalf("expected empty cmd for nil units, got %q err=%v", cmd, err)
	}
	if got := ParseSystemdShowOutput([]string{"nginx"}, "Id=nginx.service\nLoadState=loaded\nActiveState=inactive\nSubState=dead\n\nLoadState=loaded", true, t1); got[0].Status != StatusInactive {
		t.Fatalf("expected inactive .service fallback, got %+v", got)
	}
	if got := ParseSystemdShowOutput([]string{"absent"}, "", true, t1); got[0].Status != StatusNotFound {
		t.Fatalf("expected not_found for absent unit, got %+v", got)
	}
	if got := ParseContainerListOutput(RuntimeDocker, []string{"web"}, "", false, "", t1); got[0].Status != StatusUnavailable {
		t.Fatalf("expected unavailable for docker unavailable, got %+v", got)
	}
	if got := ParseContainerListOutput(RuntimeDocker, []string{"web"}, "\n\nweb\trunning\tUp 1m\n", true, "", t1); got[0].Status != StatusActive {
		t.Fatalf("expected active skipping blank lines, got %+v", got)
	}
	if m, err := store.ResolveEffectiveItemsByServerIDs(ctx, nil); err != nil || len(m) != 0 {
		t.Fatalf("expected empty map for nil serverIDs")
	}
	if err := store.UpsertStatuses(ctx, srvID, nil); err != nil {
		t.Fatalf("expected nil error for empty UpsertStatuses")
	}
	if m, err := store.LoadServiceSummaries(ctx, nil); err != nil || len(m) != 0 {
		t.Fatalf("expected empty summaries for nil serverIDs")
	}
}
