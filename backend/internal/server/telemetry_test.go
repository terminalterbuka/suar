package server

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestParseTelemetryRange(t *testing.T) {
	cases := []struct {
		raw        string
		wantName   string
		wantWindow time.Duration
		wantBucket int64
		wantErr    bool
	}{
		{"", "24h", 24 * time.Hour, 900, false},
		{"15m", "15m", 15 * time.Minute, 15, false},
		{"30m", "30m", 30 * time.Minute, 30, false},
		{"1h", "1h", 1 * time.Hour, 60, false},
		{"6h", "6h", 6 * time.Hour, 300, false},
		{"24h", "24h", 24 * time.Hour, 900, false},
		{"7d", "7d", 7 * 24 * time.Hour, 3600, false},
		{"30d", "30d", 30 * 24 * time.Hour, 21600, false},
		{"2h", "", 0, 0, true},
		{"24H", "", 0, 0, true},
		{" 1h ", "", 0, 0, true},
		{"bogus", "", 0, 0, true},
	}

	for _, tc := range cases {
		got, err := ParseTelemetryRange(tc.raw)
		if tc.wantErr {
			if err == nil || !errors.Is(err, ErrInvalidTelemetryRange) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("ParseTelemetryRange(%q) err = %v, want ErrInvalidTelemetryRange + ErrInvalid", tc.raw, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseTelemetryRange(%q) unexpected err: %v", tc.raw, err)
		}
		if got.Name != tc.wantName || got.Window != tc.wantWindow || got.BucketSeconds != tc.wantBucket {
			t.Fatalf("ParseTelemetryRange(%q) = %+v, want (%q, %v, %d)", tc.raw, got, tc.wantName, tc.wantWindow, tc.wantBucket)
		}
	}
}

func TestExtractDiskPercent(t *testing.T) {
	if got := extractDiskPercent(nil); got != nil {
		t.Fatalf("nil DiskData = %v, want nil", *got)
	}
	if got := extractDiskPercent(&DiskData{}); got != nil {
		t.Fatalf("empty DiskData = %v, want nil", *got)
	}
	rootWins := extractDiskPercent(&DiskData{
		Root:        &DiskRoot{UsedPercent: 42.5},
		Primary:     &DiskRoot{UsedPercent: 80.0},
		Filesystems: []DiskEntry{{UsedPercent: 95.0}},
	})
	if rootWins == nil || *rootWins != 42.5 {
		t.Fatalf("rootWins = %v, want 42.5", rootWins)
	}

	primaryFallback := extractDiskPercent(&DiskData{
		Primary:     &DiskRoot{UsedPercent: 61.0},
		Filesystems: []DiskEntry{{UsedPercent: 90.0}},
	})
	if primaryFallback == nil || *primaryFallback != 61.0 {
		t.Fatalf("primaryFallback = %v, want 61.0", primaryFallback)
	}

	fsMax := extractDiskPercent(&DiskData{
		Filesystems: []DiskEntry{
			{MountPoint: "/boot", UsedPercent: 30.0},
			{MountPoint: "/var", UsedPercent: 77.5},
			{MountPoint: "/home", UsedPercent: 55.0},
		},
	})
	if fsMax == nil || *fsMax != 77.5 {
		t.Fatalf("fsMax = %v, want 77.5", fsMax)
	}
}

func TestTelemetrySampleCaptureAndOfflineNulls(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("telemetry-cap-01"))
	if err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 12, 10, 14, 0, 12, 0, time.UTC)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(srv.ID, t1)); err != nil {
		t.Fatalf("online upsert: %v", err)
	}

	// Degraded with Primary disk only (Root == nil)
	t2 := t1.Add(time.Minute)
	code := "required_collector_failed"
	if err := store.UpsertMonitoringSnapshot(ctx, nil, MonitoringSnapshotPatch{
		ServerID:          srv.ID,
		OperationalStatus: "degraded",
		CheckedAt:         t2,
		LatencyMS:         SetValue[int64](30),
		CPUPercent:        SetValue(25.0),
		MemoryUsedPercent: SetValue(64.0),
		Load1:             SetValue(0.8),
		DiskData: SetValue(DiskData{
			Primary: &DiskRoot{
				Filesystem: "/dev/vda1", MountPoint: "/var",
				TotalBytes: 1000, UsedBytes: 550, AvailableBytes: 450, UsedPercent: 55.0,
			},
		}),
		ErrorCode:      SetValue(code),
		ErrorCodeStage: ErrorStageCollectorEvaluation,
	}); err != nil {
		t.Fatalf("degraded upsert: %v", err)
	}

	// Offline using Keep() on metrics so snapshot preserves old metrics while sample stores NULLs
	t3 := t2.Add(time.Minute)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, MonitoringSnapshotPatch{
		ServerID:          srv.ID,
		OperationalStatus: "offline",
		CheckedAt:         t3,
		LatencyMS:         SetValue[int64](999),
		ErrorCode:         SetValue("connection_timeout"),
		ErrorCodeStage:    ErrorStageSSHFailure,
	}); err != nil {
		t.Fatalf("offline upsert: %v", err)
	}

	rows, err := store.db.QueryContext(ctx, `
		SELECT sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms
		FROM server_metric_samples
		WHERE server_id = $1
		ORDER BY sampled_at ASC`, srv.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	type sampleRow struct {
		at     time.Time
		status string
		cpu    sql.NullFloat64
		mem    sql.NullFloat64
		disk   sql.NullFloat64
		load1  sql.NullFloat64
		lat    sql.NullFloat64
	}
	var got []sampleRow
	for rows.Next() {
		var r sampleRow
		if err := rows.Scan(&r.at, &r.status, &r.cpu, &r.mem, &r.disk, &r.load1, &r.lat); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("sample count = %d, want 3", len(got))
	}

	if got[0].status != "online" || !got[0].cpu.Valid || got[0].cpu.Float64 != 12.5 ||
		!got[0].disk.Valid || got[0].disk.Float64 != 60.0 || !got[0].lat.Valid || got[0].lat.Float64 != 12.0 {
		t.Fatalf("row 0 = %+v", got[0])
	}
	if got[1].status != "degraded" || !got[1].disk.Valid || got[1].disk.Float64 != 55.0 ||
		!got[1].cpu.Valid || got[1].cpu.Float64 != 25.0 || !got[1].lat.Valid || got[1].lat.Float64 != 30.0 {
		t.Fatalf("row 1 = %+v", got[1])
	}
	if got[2].status != "offline" || got[2].cpu.Valid || got[2].mem.Valid || got[2].disk.Valid || got[2].load1.Valid || got[2].lat.Valid {
		t.Fatalf("offline row must store NULL for all metrics, got %+v", got[2])
	}
}

func TestTelemetryHistoryBucketingSummaryAndAlerts(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("telemetry-hist-01"))
	if err != nil {
		t.Fatal(err)
	}
	emptySrv, err := store.Create(ctx, nil, sampleServer("telemetry-hist-empty"))
	if err != nil {
		t.Fatal(err)
	}

	to := time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)
	from := to.Add(-24 * time.Hour)

	insertSample := func(at time.Time, status string, cpu, mem, disk, load1, lat *float64) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO server_metric_samples (
				server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms
			) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			srv.ID, at, status, nullFloatPtr(cpu), nullFloatPtr(mem), nullFloatPtr(disk), nullFloatPtr(load1), nullFloatPtr(lat),
		); err != nil {
			t.Fatal(err)
		}
	}
	f64 := func(v float64) *float64 { return &v }

	// Out-of-window sample (25h ago) must be excluded.
	insertSample(to.Add(-25*time.Hour), "online", f64(99), f64(99), f64(99), f64(9), f64(999))

	// Bucket 1: [14:00, 14:15) -> 2 online samples
	insertSample(time.Date(2026, 12, 10, 14, 1, 0, 0, time.UTC), "online", f64(10), f64(40), f64(30), f64(0.2), f64(10))
	insertSample(time.Date(2026, 12, 10, 14, 10, 0, 0, time.UTC), "online", f64(20), f64(50), f64(32), f64(0.6), f64(20))

	// Bucket 2: [14:15, 14:30) -> 1 online + 1 degraded -> bucket status "degraded"
	insertSample(time.Date(2026, 12, 10, 14, 16, 0, 0, time.UTC), "online", f64(30), f64(60), f64(34), f64(1.0), f64(30))
	insertSample(time.Date(2026, 12, 10, 14, 25, 0, 0, time.UTC), "degraded", f64(40), f64(70), f64(36), f64(1.4), f64(40))

	// Bucket 3: [14:30, 14:45) -> 1 online + 1 offline (null metrics) -> bucket status "offline", latest non-null = 50
	insertSample(time.Date(2026, 12, 10, 14, 32, 0, 0, time.UTC), "online", f64(50), f64(80), f64(38), f64(1.8), f64(50))
	insertSample(time.Date(2026, 12, 10, 14, 40, 0, 0, time.UTC), "offline", nil, nil, nil, nil, nil)

	// Alert rule & deliveries: 2 deliveries in same second for same rule/event -> deduplicated to 1;
	// plus 1 'test' delivery (excluded), 1 out-of-window (excluded), and 1 resolved with rule_id=NULL.
	var ruleID int64
	if err := store.db.QueryRowContext(ctx, `
		INSERT INTO alert_rules (name, severity, condition, scope_type)
		VALUES ('Host Offline', 'critical', 'server_offline', 'all')
		RETURNING id`).Scan(&ruleID); err != nil {
		t.Fatal(err)
	}
	var ch1ID, ch2ID int64
	if err := store.db.QueryRowContext(ctx, `
		INSERT INTO alert_channels (name, kind, encrypted_config)
		VALUES ('tg', 'telegram', '\x01')
		RETURNING id`).Scan(&ch1ID); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `
		INSERT INTO alert_channels (name, kind, encrypted_config)
		VALUES ('wh', 'webhook', '\x01')
		RETURNING id`).Scan(&ch2ID); err != nil {
		t.Fatal(err)
	}

	fireAt := time.Date(2026, 12, 10, 14, 40, 5, 0, time.UTC)
	resolveAt := time.Date(2026, 12, 10, 14, 45, 5, 0, time.UTC)
	insertDelivery := func(rID *int64, rName string, chID int64, evType, sev, summary string, at time.Time) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO alert_deliveries (
				rule_id, rule_name, server_id, server_name, channel_id, channel_name, channel_kind,
				event_type, severity, summary, delivery_status, created_at
			) VALUES ($1, $2, $3, $4, $5, 'ch', 'webhook', $6, $7, $8, 'sent', $9)`,
			rID, rName, srv.ID, srv.Name, chID, evType, sev, summary, at,
		); err != nil {
			t.Fatal(err)
		}
	}
	insertDelivery(&ruleID, "Host Offline", ch1ID, "firing", "critical", "Server is offline", fireAt)
	insertDelivery(&ruleID, "Host Offline", ch2ID, "firing", "critical", "Server is offline", fireAt)
	insertDelivery(&ruleID, "Host Offline", ch1ID, "test", "info", "Test alert", fireAt)
	insertDelivery(&ruleID, "Host Offline", ch1ID, "firing", "critical", "Too old", to.Add(-25*time.Hour))
	insertDelivery(nil, "Deleted Rule", ch1ID, "resolved", "critical", "Recovered", resolveAt)

	tr, err := ParseTelemetryRange("24h")
	if err != nil {
		t.Fatal(err)
	}
	hist, err := store.QueryTelemetryHistory(ctx, srv.ID, tr, from, to)
	if err != nil {
		t.Fatalf("QueryTelemetryHistory: %v", err)
	}

	if hist.ServerID != srv.ID || hist.Range != "24h" || hist.BucketSeconds != 900 {
		t.Fatalf("meta = %+v", hist)
	}
	if hist.Summary.TotalSamples != 6 {
		t.Fatalf("totalSamples = %d, want 6", hist.Summary.TotalSamples)
	}
	// 5 up out of 6 = 83.33%
	if hist.Summary.UptimePercent == nil || *hist.Summary.UptimePercent != 83.33 {
		t.Fatalf("uptimePercent = %v, want 83.33", hist.Summary.UptimePercent)
	}
	if hist.Summary.CPUPercent.Min == nil || *hist.Summary.CPUPercent.Min != 10 ||
		hist.Summary.CPUPercent.Avg == nil || *hist.Summary.CPUPercent.Avg != 30 ||
		hist.Summary.CPUPercent.Max == nil || *hist.Summary.CPUPercent.Max != 50 ||
		hist.Summary.CPUPercent.Latest == nil || *hist.Summary.CPUPercent.Latest != 50 {
		t.Fatalf("cpu summary = %+v", hist.Summary.CPUPercent)
	}

	if len(hist.Points) != 3 {
		t.Fatalf("points len = %d, want 3", len(hist.Points))
	}
	if hist.Points[0].Status != "online" || hist.Points[0].SampleCount != 2 ||
		*hist.Points[0].CPUPercentAvg != 15 || *hist.Points[0].CPUPercentMax != 20 {
		t.Fatalf("point[0] = %+v", hist.Points[0])
	}
	if hist.Points[1].Status != "degraded" || hist.Points[1].SampleCount != 2 ||
		*hist.Points[1].CPUPercentAvg != 35 || *hist.Points[1].CPUPercentMax != 40 {
		t.Fatalf("point[1] = %+v", hist.Points[1])
	}
	if hist.Points[2].Status != "offline" || hist.Points[2].SampleCount != 2 ||
		*hist.Points[2].CPUPercentAvg != 50 || *hist.Points[2].CPUPercentMax != 50 {
		t.Fatalf("point[2] = %+v", hist.Points[2])
	}

	if len(hist.Alerts) != 2 {
		t.Fatalf("alerts len = %d, want 2: %+v", len(hist.Alerts), hist.Alerts)
	}
	if hist.Alerts[0].EventType != "firing" || hist.Alerts[0].RuleID == nil || *hist.Alerts[0].RuleID != ruleID {
		t.Fatalf("alert[0] = %+v", hist.Alerts[0])
	}
	if hist.Alerts[1].EventType != "resolved" || hist.Alerts[1].RuleID != nil || hist.Alerts[1].RuleName != "Deleted Rule" {
		t.Fatalf("alert[1] = %+v", hist.Alerts[1])
	}

	// Empty server returns zero stats and non-nil empty slices.
	emptyHist, err := store.QueryTelemetryHistory(ctx, emptySrv.ID, tr, from, to)
	if err != nil {
		t.Fatal(err)
	}
	if emptyHist.Summary.TotalSamples != 0 || emptyHist.Summary.UptimePercent != nil ||
		emptyHist.Summary.CPUPercent.Min != nil || emptyHist.Summary.CPUPercent.Latest != nil {
		t.Fatalf("empty summary = %+v", emptyHist.Summary)
	}
	if emptyHist.Points == nil || len(emptyHist.Points) != 0 || emptyHist.Alerts == nil || len(emptyHist.Alerts) != 0 {
		t.Fatalf("empty slices must be non-nil empty: points=%#v alerts=%#v", emptyHist.Points, emptyHist.Alerts)
	}

	// Missing server returns ErrNoServer.
	if _, err := store.QueryTelemetryHistory(ctx, 999999, tr, from, to); !errors.Is(err, ErrNoServer) {
		t.Fatalf("missing server err = %v, want ErrNoServer", err)
	}
}

func TestPruneMetricSamplesBatched(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("telemetry-prune-01"))
	if err != nil {
		t.Fatal(err)
	}

	cutoff := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO server_metric_samples (server_id, sampled_at, status)
			VALUES ($1, $2, 'online')`,
			srv.ID, cutoff.Add(-time.Duration(i)*time.Hour),
		); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO server_metric_samples (server_id, sampled_at, status)
			VALUES ($1, $2, 'online')`,
			srv.ID, cutoff.Add(time.Duration(i)*time.Hour),
		); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := store.PruneMetricSamples(ctx, cutoff, 2)
	if err != nil {
		t.Fatalf("PruneMetricSamples: %v", err)
	}
	if deleted != 5 {
		t.Fatalf("deleted = %d, want 5", deleted)
	}

	var remaining int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_metric_samples WHERE server_id = $1`, srv.ID).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 2 {
		t.Fatalf("remaining = %d, want 2", remaining)
	}

	again, err := store.PruneMetricSamples(ctx, cutoff, 2)
	if err != nil || again != 0 {
		t.Fatalf("second prune = %d, %v; want 0, nil", again, err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := store.PruneMetricSamples(canceledCtx, cutoff, 2); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled prune err = %v, want context.Canceled", err)
	}
}

func TestTelemetryObservabilityFieldsAndLegacyNulls(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("telemetry-obs-01"))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 10, 14, 0, 0, 0, time.UTC)
	t1 := t0.Add(60 * time.Second)
	t2 := t1.Add(60 * time.Second)

	// Legacy-style row without new columns.
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO server_metric_samples (server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent, load_1, latency_ms)
		VALUES ($1, $2, 'online', 10.0, 40.0, 30.0, 0.2, 10.0)`, srv.ID, t0); err != nil {
		t.Fatal(err)
	}

	// Two polls through UpsertMonitoringSnapshot to verify sample capture + network delta.
	p1 := successPatch(srv.ID, t1)
	p1.CPUUserPct = SetValue(10.0)
	p1.CPUSystemPct = SetValue(4.0)
	p1.CPUIowaitPct = SetValue(1.0)
	p1.CPUIRQPct = SetValue(0.5)
	p1.CPUOtherPct = SetValue(0.5)
	p1.CPUIdlePct = SetValue(84.0)
	p1.RunqSize = SetValue(2)
	p1.ProcsTotal = SetValue(150)
	p1.ProcsBlocked = SetValue(1)
	p1.CPUCores = SetValue(8)
	p1.NetInterface = SetValue("ens3")
	p1.NetRXBytesRaw = SetValue(int64(10000))
	p1.NetTXBytesRaw = SetValue(int64(20000))
	p1.NetRXErrors = SetValue(int64(2))
	p1.NetTXErrors = SetValue(int64(1))
	p1.NetSampledAt = SetValue(t1)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p1); err != nil {
		t.Fatal(err)
	}

	p2 := successPatch(srv.ID, t2)
	p2.CPUUserPct = SetValue(20.0)
	p2.CPUSystemPct = SetValue(6.0)
	p2.CPUIowaitPct = SetValue(2.0)
	p2.CPUIRQPct = SetValue(0.5)
	p2.CPUOtherPct = SetValue(0.5)
	p2.CPUIdlePct = SetValue(71.0)
	p2.RunqSize = SetValue(4)
	p2.ProcsTotal = SetValue(152)
	p2.ProcsBlocked = SetValue(3)
	p2.CPUCores = SetValue(8)
	p2.NetInterface = SetValue("ens3")
	p2.NetRXBytesRaw = SetValue(int64(70000))
	p2.NetTXBytesRaw = SetValue(int64(50000))
	p2.NetRXErrors = SetValue(int64(5))
	p2.NetTXErrors = SetValue(int64(2))
	p2.NetSampledAt = SetValue(t2)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p2); err != nil {
		t.Fatal(err)
	}

	tr, err := ParseTelemetryRange("1h")
	if err != nil {
		t.Fatal(err)
	}
	hist, err := store.QueryTelemetryHistory(ctx, srv.ID, tr, t0.Add(-time.Minute), t2.Add(time.Minute))
	if err != nil {
		t.Fatalf("QueryTelemetryHistory: %v", err)
	}
	if hist.Summary.CPUCores == nil || *hist.Summary.CPUCores != 8 ||
		hist.Summary.NetInterface == nil || *hist.Summary.NetInterface != "ens3" {
		t.Fatalf("summary cores/iface = %+v", hist.Summary)
	}
	if hist.Summary.NetRXBps.Latest == nil || *hist.Summary.NetRXBps.Latest != 1000 ||
		hist.Summary.NetTXBps.Latest == nil || *hist.Summary.NetTXBps.Latest != 500 {
		t.Fatalf("summary net bps = rx:%+v tx:%+v", hist.Summary.NetRXBps, hist.Summary.NetTXBps)
	}
	if len(hist.Points) == 0 {
		t.Fatal("expected telemetry points")
	}
	lastPt := hist.Points[len(hist.Points)-1]
	if lastPt.CPUUserPctAvg == nil || lastPt.Load5Avg == nil || lastPt.RunqSizeMax == nil ||
		lastPt.ProcsBlockedMax == nil || lastPt.NetRXErrorsSum == nil || *lastPt.NetRXErrorsSum != 0 ||
		lastPt.NetTXErrorsSum == nil || *lastPt.NetTXErrorsSum != 0 {
		t.Fatalf("unexpected point observability fields: %+v", lastPt)
	}
}

func TestTelemetryTemperatureSummaryAndBuckets(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("telemetry-temp-01"))
	if err != nil {
		t.Fatal(err)
	}
	vpsSrv, err := store.Create(ctx, nil, sampleServer("telemetry-temp-vps"))
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	t1 := t0.Add(20 * time.Second)
	p1 := successPatch(srv.ID, t0)
	p1.TempCPUC = SetValue(50.0)
	p1.TempMaxC = SetValue(60.0)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p1); err != nil {
		t.Fatal(err)
	}
	p2 := successPatch(srv.ID, t1)
	p2.TempCPUC = SetValue(70.0)
	p2.TempMaxC = SetValue(80.0)
	if err := store.UpsertMonitoringSnapshot(ctx, nil, p2); err != nil {
		t.Fatal(err)
	}
	// VPS sample with nil temperatures.
	if err := store.UpsertMonitoringSnapshot(ctx, nil, successPatch(vpsSrv.ID, t0)); err != nil {
		t.Fatal(err)
	}

	tr, err := ParseTelemetryRange("1h")
	if err != nil {
		t.Fatal(err)
	}
	hist, err := store.QueryTelemetryHistory(ctx, srv.ID, tr, t0.Add(-time.Minute), t1.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if hist.Summary.TempCPUC == nil || *hist.Summary.TempCPUC.Min != 50 || *hist.Summary.TempCPUC.Avg != 60 || *hist.Summary.TempCPUC.Max != 70 || *hist.Summary.TempCPUC.Latest != 70 {
		t.Fatalf("summary TempCPUC = %+v", hist.Summary.TempCPUC)
	}
	if hist.Summary.TempMaxC == nil || *hist.Summary.TempMaxC.Min != 60 || *hist.Summary.TempMaxC.Avg != 70 || *hist.Summary.TempMaxC.Max != 80 || *hist.Summary.TempMaxC.Latest != 80 {
		t.Fatalf("summary TempMaxC = %+v", hist.Summary.TempMaxC)
	}
	if len(hist.Points) != 1 || hist.Points[0].TempCPUCAvg == nil || *hist.Points[0].TempCPUCAvg != 60 ||
		hist.Points[0].TempCPUCMax == nil || *hist.Points[0].TempCPUCMax != 70 ||
		hist.Points[0].TempMaxCAvg == nil || *hist.Points[0].TempMaxCAvg != 70 ||
		hist.Points[0].TempMaxCMax == nil || *hist.Points[0].TempMaxCMax != 80 {
		t.Fatalf("point thermal = %+v", hist.Points)
	}

	vpsHist, err := store.QueryTelemetryHistory(ctx, vpsSrv.ID, tr, t0.Add(-time.Minute), t1.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if vpsHist.Summary.TempCPUC != nil || vpsHist.Summary.TempMaxC != nil {
		t.Fatalf("expected nil thermal summary for VPS, got cpu=%+v max=%+v", vpsHist.Summary.TempCPUC, vpsHist.Summary.TempMaxC)
	}
}

func TestTelemetryNetworkErrorDeltaAndCounterReset(t *testing.T) {
	ctx := context.Background()
	_, store := testDB(t)
	srv, err := store.Create(ctx, nil, sampleServer("net-delta-host"))
	if err != nil {
		t.Fatal(err)
	}

	base := time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC)
	samples := []struct {
		at    time.Time
		rxErr int64
		txErr int64
	}{
		{base, 73607600, 100},                      // baseline: delta 0
		{base.Add(2 * time.Minute), 73607605, 102}, // +5 rx, +2 tx
		{base.Add(4 * time.Minute), 3, 1},          // reboot/counter reset: +3 rx, +1 tx
	}
	for _, s := range samples {
		p := successPatch(srv.ID, s.at)
		p.NetInterface = SetValue("eth0")
		p.NetRXBps = SetValue(1000.0)
		p.NetTXBps = SetValue(500.0)
		p.NetRXErrors = SetValue(s.rxErr)
		p.NetTXErrors = SetValue(s.txErr)
		if err := store.UpsertMonitoringSnapshot(ctx, nil, p); err != nil {
			t.Fatalf("UpsertMonitoringSnapshot: %v", err)
		}
	}

	tr, err := ParseTelemetryRange("1h")
	if err != nil {
		t.Fatal(err)
	}
	hist, err := store.QueryTelemetryHistory(ctx, srv.ID, tr, base.Add(-time.Minute), base.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("QueryTelemetryHistory: %v", err)
	}
	var totalRx, totalTx int64
	for _, pt := range hist.Points {
		if pt.NetRXErrorsSum != nil {
			totalRx += *pt.NetRXErrorsSum
		}
		if pt.NetTXErrorsSum != nil {
			totalTx += *pt.NetTXErrorsSum
		}
	}
	if totalRx != 8 || totalTx != 3 {
		t.Fatalf("expected delta rx=8 tx=3 (not cumulative), got rx=%d tx=%d", totalRx, totalTx)
	}
}
