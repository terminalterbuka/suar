package server

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"suar/internal/database"
)

var fleetBase = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

func newFleetStore(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	db := openFleetDB(t, filepath.Join(t.TempDir(), "fleet.db"))
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatal(err)
	}
	return NewStore(db)
}

func addFleetServer(t *testing.T, s *Store, name, status string) int64 {
	t.Helper()
	created, err := s.Create(context.Background(), nil, Server{
		Name: name, Hostname: name + ".internal", Port: 22,
		Username: "root", AuthMethod: "password", Status: StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	return created.ID
}

func addFleetSnapshot(t *testing.T, s *Store, id int64, status string, checked *time.Time) {
	t.Helper()
	patch := MonitoringSnapshotPatch{
		ServerID: id, OperationalStatus: status,
		CheckedAt:      fleetBase.Add(-time.Minute),
		ErrorCodeStage: ErrorStageFullSuccess, ErrorCode: Clear[string](),
	}
	if checked != nil {
		patch.CheckedAt = *checked
	}
	if err := s.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
		t.Fatal(err)
	}
}

func TestFreshnessOfCases(t *testing.T) {
	staleAfter := 2 * time.Minute
	freshAt := fleetBase.Add(-time.Minute)
	staleAt := fleetBase.Add(-3 * time.Minute)
	cases := []struct {
		name     string
		snapshot *MonitoringSnapshot
		want     Freshness
	}{
		{"no snapshot", nil, FreshnessUnknown},
		{"nil checked", &MonitoringSnapshot{}, FreshnessUnknown},
		{"fresh", &MonitoringSnapshot{CheckedAt: &freshAt}, FreshnessFresh},
		{"before boundary", &MonitoringSnapshot{CheckedAt: func() *time.Time { v := fleetBase.Add(-2*time.Minute + time.Second); return &v }()}, FreshnessFresh},
		{"exact boundary", &MonitoringSnapshot{CheckedAt: func() *time.Time { v := fleetBase.Add(-2 * time.Minute); return &v }()}, FreshnessStale},
		{"after boundary", &MonitoringSnapshot{CheckedAt: &staleAt}, FreshnessStale},
		{"future", &MonitoringSnapshot{CheckedAt: func() *time.Time { v := fleetBase.Add(time.Hour); return &v }()}, FreshnessFresh},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := FreshnessOf(tc.snapshot, fleetBase, staleAfter); got != tc.want {
				t.Fatalf("freshness = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStaleCutoffMatchesFreshness(t *testing.T) {
	for _, staleAfter := range []time.Duration{2 * time.Minute, 1500 * time.Millisecond, 90 * time.Second} {
		cutoff := fromTime(StaleCutoff(fleetBase, staleAfter))
		before := fleetBase.Add(-staleAfter).Add(time.Second)
		after := fleetBase.Add(-staleAfter).Add(-time.Second)
		for _, tc := range []struct {
			checked time.Time
			want    Freshness
		}{
			{before, FreshnessFresh},
			{after, FreshnessStale},
			{fleetBase.Add(time.Hour), FreshnessFresh},
		} {
			checked := tc.checked.UTC().Truncate(time.Second)
			sqlStale := fromTime(checked) <= cutoff
			wantStale := tc.want == FreshnessStale
			if sqlStale != wantStale {
				t.Fatalf("staleAfter=%v checked=%v sqlStale=%v want=%v", staleAfter, checked, sqlStale, tc.want)
			}
			got := FreshnessOf(&MonitoringSnapshot{CheckedAt: &checked}, fleetBase, staleAfter)
			if got != tc.want {
				t.Fatalf("staleAfter=%v checked=%v freshness=%v want=%v", staleAfter, checked, got, tc.want)
			}
		}
	}
}

func TestFleetOverviewFiltersSummaryAndPagination(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })

	online := addFleetServer(t, s, "alpha", StatusUnknown)
	degraded := addFleetServer(t, s, "bravo", StatusUnknown)
	offline := addFleetServer(t, s, "charlie", StatusUnknown)
	noSnapshot := addFleetServer(t, s, "delta", StatusUnknown)
	addFleetSnapshot(t, s, online, "online", nil)
	addFleetSnapshot(t, s, degraded, "degraded", func() *time.Time { v := fleetBase.Add(-3 * time.Minute); return &v }())
	addFleetSnapshot(t, s, offline, "offline", nil)

	ctx := context.Background()
	groupID := int64(7)
	if _, err := s.db.ExecContext(ctx, `INSERT INTO server_groups (id, name, name_key, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		groupID, "prod", "prod", fromTime(fleetBase), fromTime(fleetBase)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{online, degraded} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id, created_at) VALUES (?, ?, ?)`,
			id, groupID, fromTime(fleetBase)); err != nil {
			t.Fatal(err)
		}
	}

	page, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Page: 1, PageSize: 2}))
	if err != nil {
		t.Fatal(err)
	}
	if page.Summary.Total != 4 || page.Summary.Online != 1 || page.Summary.Degraded != 1 ||
		page.Summary.Offline != 1 || page.Summary.Unknown != 1 || page.Summary.Stale != 1 {
		t.Fatalf("summary = %+v", page.Summary)
	}
	if page.Pagination.Total != 4 || page.Pagination.TotalPages != 2 || len(page.Servers) != 2 {
		t.Fatalf("pagination = %+v rows=%d", page.Pagination, len(page.Servers))
	}
	if page.Servers[0].Name != "alpha" || page.Servers[1].Name != "bravo" {
		t.Fatalf("default sort wrong: %q %q", page.Servers[0].Name, page.Servers[1].Name)
	}
	for _, row := range page.Servers {
		if len(row.Groups) > 1 {
			t.Fatalf("duplicate group rows for %s: %+v", row.Name, row.Groups)
		}
	}

	filtered, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{GroupID: groupID}))
	if err != nil {
		t.Fatal(err)
	}
	if filtered.Summary.Total != 2 || len(filtered.Servers) != 2 {
		t.Fatalf("group filter = %+v rows=%d", filtered.Summary, len(filtered.Servers))
	}
	fresh, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Freshness: string(FreshnessFresh)}))
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Summary.Total != 2 || fresh.Summary.Stale != 0 {
		t.Fatalf("fresh filter = %+v", fresh.Summary)
	}
	missing, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{GroupID: 999999}))
	if err != nil {
		t.Fatal(err)
	}
	if missing.Summary.Total != 0 || len(missing.Servers) != 0 {
		t.Fatal("missing group id must yield empty result")
	}
	_ = noSnapshot
}

func TestFleetSortDeterministic(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })
	a := addFleetServer(t, s, "alpha", StatusUnknown)
	b := addFleetServer(t, s, "bravo", StatusUnknown)
	addFleetSnapshot(t, s, a, "offline", func() *time.Time { v := fleetBase.Add(-3 * time.Minute); return &v }())
	addFleetSnapshot(t, s, b, "online", func() *time.Time { v := fleetBase.Add(-time.Minute); return &v }())

	ctx := context.Background()
	page, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Sort: SortHealth, Dir: DirAsc}))
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Servers) != 2 || page.Servers[0].Health != "online" || page.Servers[1].Health != "offline" {
		t.Fatalf("health asc = %+v", page.Servers)
	}
	desc, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Sort: SortHealth, Dir: DirDesc}))
	if err != nil {
		t.Fatal(err)
	}
	if desc.Servers[0].Health != "offline" || desc.Servers[1].Health != "online" {
		t.Fatalf("health desc = %+v", desc.Servers)
	}
	page, err = svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Sort: SortCheckedAt, Dir: DirAsc}))
	if err != nil {
		t.Fatal(err)
	}
	if page.Servers[0].Freshness != FreshnessStale || page.Servers[1].Freshness != FreshnessFresh {
		t.Fatalf("checkedAt asc order = %+v", page.Servers)
	}
}

type countingExec struct {
	dbExecer
	count int
}

func (c *countingExec) QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	c.count++
	return c.dbExecer.QueryContext(ctx, q, args...)
}

func (c *countingExec) QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row {
	c.count++
	return c.dbExecer.QueryRowContext(ctx, q, args...)
}

func TestFleetStoreQueryCountIsConstant(t *testing.T) {
	s := newFleetStore(t)
	ctx := context.Background()
	for i := 0; i < 12; i++ {
		addFleetServer(t, s, "srv"+string(rune('a'+i)), StatusUnknown)
	}
	cutoff := fromTime(StaleCutoff(fleetBase, 2*time.Minute))
	q := NormalizeFleetQuery(FleetQuery{PageSize: 100})
	c := &countingExec{dbExecer: s.db}
	if _, err := s.CountFleet(ctx, c, q, cutoff); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SummarizeFleet(ctx, c, q, cutoff); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListFleet(ctx, c, q, cutoff, fleetBase, 2*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.LoadFleetMemberships(ctx, c, rows); err != nil {
		t.Fatal(err)
	}
	if c.count != 5 {
		t.Fatalf("queries = %d, want 5 (constant, not N+1)", c.count)
	}
}

func TestFleetDiskUsedPercentUsesPrimaryWithLegacyFallback(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })

	modern := addFleetServer(t, s, "modern-disk", StatusUnknown)
	legacy := addFleetServer(t, s, "legacy-disk", StatusUnknown)
	checked := fleetBase.Add(-time.Minute)
	for id, data := range map[int64]DiskData{
		modern: {
			Root:    &DiskRoot{Filesystem: "composefs", MountPoint: "/", TotalBytes: 100, UsedBytes: 100, AvailableBytes: 0, UsedPercent: 100},
			Primary: &DiskRoot{Filesystem: "/dev/sda4", Type: "xfs", MountPoint: "/var", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40},
		},
		legacy: {
			Root: &DiskRoot{Filesystem: "/dev/root", MountPoint: "/", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60},
		},
	} {
		patch := MonitoringSnapshotPatch{
			ServerID:          id,
			OperationalStatus: "online",
			CheckedAt:         checked,
			ErrorCodeStage:    ErrorStageFullSuccess,
			ErrorCode:         Clear[string](),
			DiskData:          SetValue(data),
		}
		if err := s.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
			t.Fatal(err)
		}
	}

	page, err := svc.Overview(context.Background(), NormalizeFleetQuery(FleetQuery{Page: 1, PageSize: 10}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*float64{}
	for _, row := range page.Servers {
		got[row.Name] = row.DiskUsedPercent
	}
	assertPct := func(name string, want float64) {
		v, ok := got[name]
		if !ok || v == nil || *v != want {
			t.Fatalf("%s diskUsedPercent = %v, want %v", name, v, want)
		}
	}
	assertPct("modern-disk", 40)
	assertPct("legacy-disk", 60)
}

func TestFleetDetailWithSnapshotAndCollectorFailure(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })
	id := addFleetServer(t, s, "detailed", StatusUnknown)

	code := "required_collector_failed"
	failedCode := "collector_failed"
	patch := MonitoringSnapshotPatch{
		ServerID:          id,
		OperationalStatus: "degraded",
		CheckedAt:         fleetBase.Add(-30 * time.Second),
		LatencyMS:         SetValue[int64](120),
		CPUPercent:        SetValue(12.5),
		MemoryUsedPercent: SetValue(55.1),
		ErrorCodeStage:    ErrorStageCollectorEvaluation,
		ErrorCode:         SetValue(code),
		CollectorStatus:   SetValue(CollectorStatus{"disk": {State: "failed", Code: &failedCode}, "cpu": {State: "ok"}}),
		DiskData: SetValue(DiskData{Root: &DiskRoot{
			Filesystem: "ext4", MountPoint: "/", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 40, UsedPercent: 60,
		}}),
	}
	if err := s.UpsertMonitoringSnapshot(context.Background(), nil, patch); err != nil {
		t.Fatal(err)
	}

	view, err := svc.Monitoring(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if view.Snapshot == nil || view.Freshness != FreshnessFresh {
		t.Fatalf("monitoring view = %+v", view)
	}
	if view.Snapshot.OperationalStatus != "degraded" || view.Snapshot.CollectorStatus == nil {
		t.Fatalf("snapshot = %+v", view.Snapshot)
	}
	overview, err := svc.ServerOverview(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if overview.Health != "degraded" || overview.Freshness != FreshnessFresh || overview.CheckedAt == nil {
		t.Fatalf("overview = %+v", overview)
	}
}

func TestOverviewRollsBackOnFailureAndPropagatesCancellation(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })
	addFleetServer(t, s, "alpha", StatusUnknown)

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.Overview(canceled, NormalizeFleetQuery(FleetQuery{})); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled context error = %v, want context.Canceled", err)
	}

	if _, err := s.db.Exec(`DROP TABLE server_groups`); err != nil {
		t.Fatal(err)
	}
	page, err := svc.Overview(context.Background(), NormalizeFleetQuery(FleetQuery{}))
	if err == nil {
		t.Fatal("expected membership query failure")
	}
	if page.Servers != nil || page.Summary != (FleetSummary{}) || page.Pagination != (FleetPagination{}) {
		t.Fatalf("partial result returned after failure: %+v", page)
	}

	if _, err := s.db.Exec(`CREATE TABLE server_groups (
		id INTEGER PRIMARY KEY, name TEXT NOT NULL, name_key TEXT NOT NULL,
		description TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := svc.Overview(context.Background(), NormalizeFleetQuery(FleetQuery{}))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("overview after rollback: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("connection was not released: read transaction was not rolled back")
	}
}

func TestFleetOverviewAndServerOverviewSurfaceSnapshotSystemMetadata(t *testing.T) {
	s := newFleetStore(t)
	svc := NewFleetService(s, nil, 2*time.Minute)
	svc.SetClock(func() time.Time { return fleetBase })
	ctx := context.Background()

	// Create server with empty OS, Kernel, Architecture, RemoteHostname (before manual Test Connection).
	srv, err := s.Create(ctx, nil, Server{
		Name: "fresh-node", Hostname: "10.0.0.10", Port: 22,
		Username: "root", AuthMethod: "password", Status: StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Create a second server with stale metadata on the servers row to verify snapshot precedence.
	staleSrv, err := s.Create(ctx, nil, Server{
		Name: "stale-node", Hostname: "10.0.0.11", Port: 22,
		Username: "root", AuthMethod: "password", Status: StatusReachable,
		OS: "Old OS", Kernel: "5.0.0", Architecture: "i386", RemoteHostname: "old-host.local",
	})
	if err != nil {
		t.Fatal(err)
	}

	checked := fleetBase.Add(-30 * time.Second)
	for _, tc := range []struct {
		id       int64
		osName   string
		kernel   string
		arch     string
		hostname string
	}{
		{srv.ID, "Ubuntu 24.04 LTS", "6.8.0-generic", "x86_64", "detected-fresh.internal"},
		{staleSrv.ID, "Debian 13", "6.12.0", "arm64", "detected-updated.internal"},
	} {
		patch := MonitoringSnapshotPatch{
			ServerID:          tc.id,
			OperationalStatus: "online",
			CheckedAt:         checked,
			OSName:            SetValue(tc.osName),
			KernelVersion:     SetValue(tc.kernel),
			Architecture:      SetValue(tc.arch),
			DetectedHostname:  SetValue(tc.hostname),
			ErrorCodeStage:    ErrorStageFullSuccess,
			ErrorCode:         Clear[string](),
		}
		if err := s.UpsertMonitoringSnapshot(ctx, nil, patch); err != nil {
			t.Fatal(err)
		}
	}

	// Overview must surface snapshot OS, Architecture, RemoteHostname.
	page, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Servers) != 2 {
		t.Fatalf("rows = %d, want 2", len(page.Servers))
	}
	byID := map[int64]FleetRow{}
	for _, row := range page.Servers {
		byID[row.ID] = row
	}
	assertPtr := func(field string, got *string, want string) {
		t.Helper()
		if got == nil || *got != want {
			t.Fatalf("%s = %v, want %q", field, got, want)
		}
	}
	assertPtr("fresh row OS", byID[srv.ID].OS, "Ubuntu 24.04 LTS")
	assertPtr("fresh row Arch", byID[srv.ID].Architecture, "x86_64")
	assertPtr("fresh row RemoteHostname", byID[srv.ID].RemoteHostname, "detected-fresh.internal")
	assertPtr("stale row OS", byID[staleSrv.ID].OS, "Debian 13")
	assertPtr("stale row Arch", byID[staleSrv.ID].Architecture, "arm64")
	assertPtr("stale row RemoteHostname", byID[staleSrv.ID].RemoteHostname, "detected-updated.internal")

	// ServerOverview must coalesce OS, Kernel, Architecture, RemoteHostname from snapshot.
	ov, err := svc.ServerOverview(ctx, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertPtr("ServerOverview OS", ov.OS, "Ubuntu 24.04 LTS")
	assertPtr("ServerOverview Kernel", ov.Kernel, "6.8.0-generic")
	assertPtr("ServerOverview Arch", ov.Architecture, "x86_64")
	assertPtr("ServerOverview RemoteHostname", ov.RemoteHostname, "detected-fresh.internal")

	staleOv, err := svc.ServerOverview(ctx, staleSrv.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertPtr("stale ServerOverview OS", staleOv.OS, "Debian 13")
	assertPtr("stale ServerOverview Kernel", staleOv.Kernel, "6.12.0")
	assertPtr("stale ServerOverview Arch", staleOv.Architecture, "arm64")
	assertPtr("stale ServerOverview RemoteHostname", staleOv.RemoteHostname, "detected-updated.internal")

	// Search q must match m.detected_hostname even when s.remote_hostname is empty.
	searchPage, err := svc.Overview(ctx, NormalizeFleetQuery(FleetQuery{Q: "detected-fresh"}))
	if err != nil {
		t.Fatal(err)
	}
	if searchPage.Summary.Total != 1 || len(searchPage.Servers) != 1 || searchPage.Servers[0].ID != srv.ID {
		t.Fatalf("search detected_hostname = %+v, want server %d", searchPage, srv.ID)
	}
}
