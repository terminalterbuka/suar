package httpapi

import (
	"testing"
	"time"

	"suar/internal/server"
)

func validSnapshot() *server.MonitoringSnapshot {
	cpu, used, l := 42.5, 25.0, 0.3
	total, available, uptime := int64(8_000_000_000), int64(6_000_000_000), int64(12345)
	return &server.MonitoringSnapshot{
		OperationalStatus:    "online",
		CPUPercent:           &cpu,
		MemoryTotalBytes:     &total,
		MemoryAvailableBytes: &available,
		MemoryUsedPercent:    &used,
		DiskData: &server.DiskData{Root: &server.DiskRoot{
			Filesystem: "/dev/root", MountPoint: "/", TotalBytes: 1000, UsedBytes: 400, AvailableBytes: 600, UsedPercent: 40,
		}},
		Load1: &l, Load5: &l, Load15: &l,
		UptimeSeconds: &uptime,
		CollectorStatus: &server.CollectorStatus{
			"cpu": {State: "ok"}, "memory": {State: "ok"}, "disk": {State: "ok"},
		},
	}
}

func TestMetricValidityStructuralChecks(t *testing.T) {
	t.Run("collector ok and valid metrics", func(t *testing.T) {
		got := evaluateMetricValidity(validSnapshot())
		if !got.Valid || got.CriticalInvalid || len(got.Issues) != 0 {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("collector ok but invalid cpu", func(t *testing.T) {
		s := validSnapshot()
		bad := 140.0
		s.CPUPercent = &bad
		got := evaluateMetricValidity(s)
		if got.Valid || !got.CriticalInvalid || !got.Metrics["cpu"].Available || got.Metrics["cpu"].Valid {
			t.Fatalf("validity = %+v", got)
		}
		if (*s.CollectorStatus)["cpu"].State != "ok" {
			t.Fatal("test precondition: collector status must stay ok")
		}
	})
	t.Run("invalid memory and disk are critical", func(t *testing.T) {
		s := validSnapshot()
		total, available := int64(100), int64(200)
		s.MemoryTotalBytes, s.MemoryAvailableBytes = &total, &available
		s.DiskData.Root.UsedBytes = 5000
		got := evaluateMetricValidity(s)
		if got.Valid || !got.CriticalInvalid || got.Metrics["memory"].Valid || got.Metrics["disk"].Valid {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("nil is unavailable not zero", func(t *testing.T) {
		s := validSnapshot()
		s.CPUPercent = nil
		got := evaluateMetricValidity(s)
		if got.Metrics["cpu"].Available || got.Metrics["cpu"].Valid || got.Metrics["cpu"].Reason != "unavailable" {
			t.Fatalf("cpu check = %+v", got.Metrics["cpu"])
		}
		if got.CriticalInvalid {
			t.Fatal("unavailable metric must not be reported as invalid")
		}
	})
	t.Run("nil snapshot", func(t *testing.T) {
		got := evaluateMetricValidity(nil)
		if got.Valid || got.Metrics["snapshot"].Available {
			t.Fatalf("nil snapshot validity = %+v", got)
		}
	})
	t.Run("missing disk is unavailable", func(t *testing.T) {
		s := validSnapshot()
		s.DiskData = nil
		got := evaluateMetricValidity(s)
		if got.Metrics["disk"].Available || got.CriticalInvalid {
			t.Fatalf("disk check = %+v", got.Metrics["disk"])
		}
	})
}

func TestExplicitCriticalMetricPolicy(t *testing.T) {
	t.Run("cpu invalid", func(t *testing.T) {
		s := validSnapshot()
		bad := -1.0
		s.CPUPercent = &bad
		got := evaluateMetricValidity(s)
		if !got.CriticalInvalid || !got.Metrics["cpu"].Critical || got.Valid {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("memory invalid", func(t *testing.T) {
		s := validSnapshot()
		total := int64(0)
		s.MemoryTotalBytes = &total
		got := evaluateMetricValidity(s)
		if !got.CriticalInvalid || !got.Metrics["memory"].Critical {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("disk invalid", func(t *testing.T) {
		s := validSnapshot()
		s.DiskData.Root.UsedBytes = 99999
		got := evaluateMetricValidity(s)
		if !got.CriticalInvalid || !got.Metrics["disk"].Critical {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("load invalid stays non-critical", func(t *testing.T) {
		s := validSnapshot()
		bad := -0.5
		s.Load1 = &bad
		got := evaluateMetricValidity(s)
		if got.CriticalInvalid || got.Valid || got.Metrics["load1"].Critical || got.Metrics["load1"].Valid {
			t.Fatalf("validity = %+v", got)
		}
		if len(got.Issues) == 0 {
			t.Fatal("non-critical invalid must still be reported in issues")
		}
	})
	t.Run("uptime invalid stays non-critical", func(t *testing.T) {
		s := validSnapshot()
		bad := int64(-5)
		s.UptimeSeconds = &bad
		got := evaluateMetricValidity(s)
		if got.CriticalInvalid || got.Metrics["uptime"].Critical || got.Metrics["uptime"].Valid {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("critical unavailable is not invalid", func(t *testing.T) {
		s := validSnapshot()
		s.CPUPercent = nil
		s.MemoryTotalBytes = nil
		s.MemoryAvailableBytes = nil
		s.MemoryUsedPercent = nil
		s.DiskData = nil
		got := evaluateMetricValidity(s)
		if got.CriticalInvalid || got.Metrics["cpu"].Critical != true || got.Metrics["cpu"].Available {
			t.Fatalf("validity = %+v", got)
		}
		if got.Metrics["cpu"].Reason != "unavailable" {
			t.Fatalf("reason = %q", got.Metrics["cpu"].Reason)
		}
	})
	t.Run("critical plus non-critical invalid", func(t *testing.T) {
		s := validSnapshot()
		badCPU, badLoad := 101.0, -1.0
		s.CPUPercent, s.Load5 = &badCPU, &badLoad
		got := evaluateMetricValidity(s)
		if !got.CriticalInvalid || got.Valid || len(got.Issues) != 2 {
			t.Fatalf("validity = %+v", got)
		}
	})
	t.Run("zero is valid not unavailable", func(t *testing.T) {
		s := validSnapshot()
		zero := 0.0
		s.CPUPercent, s.MemoryUsedPercent, s.Load1 = &zero, &zero, &zero
		uptime := int64(0)
		s.UptimeSeconds = &uptime
		got := evaluateMetricValidity(s)
		if !got.Valid || got.CriticalInvalid {
			t.Fatalf("validity = %+v", got)
		}
		for _, name := range []string{"cpu", "memory", "load1", "uptime"} {
			if !got.Metrics[name].Available || !got.Metrics[name].Valid {
				t.Fatalf("%s = %+v", name, got.Metrics[name])
			}
		}
	})
}

func TestMonitoringSnapshotLogicalCPUs(t *testing.T) {
	s := validSnapshot()
	count := 2
	s.CapabilityData = &server.CapabilityData{CollectedAt: "2026-11-21T00:00:00Z", CPUCount: &count}
	out := toMonitoringDTO(server.MonitoringView{
		ServerID:   1,
		Freshness:  "fresh",
		StaleAfter: 2 * time.Minute,
		Snapshot:   s,
	})
	if out.Snapshot == nil || out.Snapshot.System.LogicalCPUs == nil || *out.Snapshot.System.LogicalCPUs != 2 {
		t.Fatalf("logical cpus = %+v, want 2", out.Snapshot)
	}
	missing := toMonitoringDTO(server.MonitoringView{ServerID: 1, Snapshot: validSnapshot()})
	if missing.Snapshot.System.LogicalCPUs != nil {
		t.Fatalf("unavailable cpu count must stay null, got %v", *missing.Snapshot.System.LogicalCPUs)
	}
}
