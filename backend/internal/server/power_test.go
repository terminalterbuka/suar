package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"suar/internal/auth"
	"suar/internal/database"
)

func TestComputeEnergyKWh(t *testing.T) {
	t.Run("empty or nil samples", func(t *testing.T) {
		if got := ComputeEnergyKWh(nil, 15*time.Minute); got != nil {
			t.Fatalf("got %v, want nil", *got)
		}
		if got := ComputeEnergyKWh([]PowerSample{{SampledAt: time.Now(), PowerWatts: nil}}, 15*time.Minute); got != nil {
			t.Fatalf("got %v, want nil", *got)
		}
	})

	t.Run("constant 100W over 1h at 1m intervals equals 0.1 kWh", func(t *testing.T) {
		base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		w := 100.0
		var samples []PowerSample
		for i := 0; i <= 60; i++ {
			samples = append(samples, PowerSample{
				SampledAt:  base.Add(time.Duration(i) * time.Minute),
				PowerWatts: &w,
			})
		}
		got := ComputeEnergyKWh(samples, 15*time.Minute)
		if got == nil || *got != 0.1 {
			t.Fatalf("got %v, want 0.1", got)
		}
	})

	t.Run("long downtime gap capped at 15m", func(t *testing.T) {
		base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		w := 100.0
		samples := []PowerSample{
			{SampledAt: base, PowerWatts: &w},
			{SampledAt: base.Add(2 * time.Hour), PowerWatts: &w},
		}
		got := ComputeEnergyKWh(samples, 15*time.Minute)
		// 100W * 0.25h / 1000 = 0.025 kWh
		if got == nil || *got != 0.025 {
			t.Fatalf("got %v, want 0.025", got)
		}
	})
}

func TestPowerConfigValidation(t *testing.T) {
	neg := -5.0
	low, high := 50.0, 200.0

	if _, err := ValidatePowerConfig("invalid_mode", nil, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for invalid mode, got %v", err)
	}
	if _, err := ValidatePowerConfig(PowerModeAuto, &neg, &high); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for negative idleWatts, got %v", err)
	}
	if _, err := ValidatePowerConfig(PowerModeAuto, &high, &low); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected ErrInvalid for maxWatts < idleWatts, got %v", err)
	}
	mode, err := ValidatePowerConfig("", &low, &high)
	if err != nil || mode != PowerModeAuto {
		t.Fatalf("got (%q, %v), want (auto, nil)", mode, err)
	}
}

func TestPowerTelemetryAndFleetAggregation(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })

	svc := NewService(store, nil, nil, nil)
	idle, maxW := 40.0, 200.0
	s1, err := svc.Create(ctx, CreateInput{
		Name: "srv-power-1", Hostname: "10.0.0.1", Port: 22, Username: "root",
		AuthMethod: AuthMethodPassword, PowerMode: PowerModeAuto, IdleWatts: &idle, MaxWatts: &maxW,
	})
	if err != nil {
		t.Fatalf("Create s1: %v", err)
	}
	if s1.PowerMode != PowerModeAuto || s1.IdleWatts == nil || *s1.IdleWatts != 40 || s1.MaxWatts == nil || *s1.MaxWatts != 200 {
		t.Fatalf("s1 power config = %+v", s1)
	}

	s2, err := svc.Create(ctx, CreateInput{
		Name: "srv-power-2", Hostname: "10.0.0.2", Port: 22, Username: "root",
		AuthMethod: AuthMethodPassword, PowerMode: PowerModeManualEstimate,
	})
	if err != nil {
		t.Fatalf("Create s2: %v", err)
	}

	// Insert snapshots & samples for s1 (100W at -15m and now -> 0.025 kWh) and s2 (200W at -15m and now -> 0.05 kWh).
	for _, tc := range []struct {
		id  int64
		w   float64
		src string
	}{
		{s1.ID, 100, PowerSourceIPMI},
		{s2.ID, 200, PowerSourceEstimated},
	} {
		for _, offset := range []time.Duration{-15 * time.Minute, 0} {
			ts := now.Add(offset)
			store.SetClock(func() time.Time { return ts })
			err := store.UpsertMonitoringSnapshot(ctx, nil, MonitoringSnapshotPatch{
				ServerID:          tc.id,
				OperationalStatus: "online",
				CheckedAt:         ts,
				LastSuccessAt:     SetValue(ts),
				LatencyMS:         SetValue(int64(12)),
				PowerWatts:        SetValue(tc.w),
				PowerSource:       SetValue(tc.src),
				ErrorCode:         Clear[string](),
				ErrorCodeStage:    ErrorStageFullSuccess,
			})
			if err != nil {
				t.Fatalf("UpsertMonitoringSnapshot: %v", err)
			}
		}
	}

	fleetSvc := NewFleetService(store, nil, 5*time.Minute)
	fleetSvc.SetClock(func() time.Time { return now })

	page, err := fleetSvc.Overview(ctx, FleetQuery{})
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	if page.Summary.TotalPowerWatts == nil || *page.Summary.TotalPowerWatts != 300 {
		t.Fatalf("TotalPowerWatts = %v, want 300", page.Summary.TotalPowerWatts)
	}
	if page.Summary.TotalEnergyKWh24h == nil || *page.Summary.TotalEnergyKWh24h != 0.075 {
		t.Fatalf("TotalEnergyKWh24h = %v, want 0.075", page.Summary.TotalEnergyKWh24h)
	}

	// Scoped RBAC: restrict to s1 via group -> TotalPowerWatts should be 100, TotalEnergyKWh24h 0.025.
	var groupID int64
	if err := db.QueryRowContext(ctx,
		`INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('power-scope', 'power-scope', $1, $1) RETURNING id`,
		now).Scan(&groupID); err != nil {
		t.Fatalf("insert group: %v", err)
	}
	if _, err := db.ExecContext(ctx,
		`INSERT INTO server_group_members (server_id, group_id, created_at) VALUES ($1, $2, $3)`,
		s1.ID, groupID, now); err != nil {
		t.Fatalf("assign group: %v", err)
	}
	scopedCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{
		GroupIDs: []int64{groupID},
	})
	scopedPage, err := fleetSvc.Overview(scopedCtx, FleetQuery{})
	if err != nil {
		t.Fatalf("scoped Overview: %v", err)
	}
	if scopedPage.Summary.TotalPowerWatts == nil || *scopedPage.Summary.TotalPowerWatts != 100 {
		t.Fatalf("scoped TotalPowerWatts = %v, want 100", scopedPage.Summary.TotalPowerWatts)
	}
	if scopedPage.Summary.TotalEnergyKWh24h == nil || *scopedPage.Summary.TotalEnergyKWh24h != 0.025 {
		t.Fatalf("scoped TotalEnergyKWh24h = %v, want 0.025", scopedPage.Summary.TotalEnergyKWh24h)
	}

	ov, err := fleetSvc.ServerOverview(ctx, s1.ID)
	if err != nil {
		t.Fatalf("ServerOverview: %v", err)
	}
	if ov.PowerWatts == nil || *ov.PowerWatts != 100 || ov.PowerSource == nil || *ov.PowerSource != PowerSourceIPMI {
		t.Fatalf("ov power = (%v, %v), want (100, ipmi)", ov.PowerWatts, ov.PowerSource)
	}
	if ov.EnergyKWh24h == nil || *ov.EnergyKWh24h != 0.025 {
		t.Fatalf("ov EnergyKWh24h = %v, want 0.025", ov.EnergyKWh24h)
	}

	hist, err := store.QueryTelemetryHistory(ctx, s1.ID, TelemetryRange{Name: "24h", Window: 24 * time.Hour, BucketSeconds: 900}, now.Add(-24*time.Hour), now)
	if err != nil {
		t.Fatalf("QueryTelemetryHistory: %v", err)
	}
	if hist.Summary.PowerWatts.Latest == nil || *hist.Summary.PowerWatts.Latest != 100 {
		t.Fatalf("hist PowerWatts.Latest = %v, want 100", hist.Summary.PowerWatts.Latest)
	}
	if hist.Summary.EnergyKWh24h == nil || *hist.Summary.EnergyKWh24h != 0.025 {
		t.Fatalf("hist EnergyKWh24h = %v, want 0.025", hist.Summary.EnergyKWh24h)
	}
}
