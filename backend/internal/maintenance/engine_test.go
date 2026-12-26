package maintenance

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func strPtr(s string) *string        { return &s }
func intPtr(i int) *int              { return &i }
func int64Ptr(i int64) *int64        { return &i }
func timePtr(t time.Time) *time.Time { u := t.UTC(); return &u }

func TestValidateInput(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)

	t.Run("valid one_time", func(t *testing.T) {
		got, err := ValidateInput(UpsertInput{
			Name:           "  Patch Window  ",
			Description:    "  OS updates  ",
			Enabled:        true,
			ScheduleType:   ScheduleTypeOneTime,
			StartsAt:       &t0,
			EndsAt:         &t1,
			Timezone:       "",
			TargetType:     TargetTypeAll,
			SuppressAlerts: true,
			ExcludeFromSLA: true,
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if got.Name != "Patch Window" || got.Description != "OS updates" || got.Timezone != "UTC" {
			t.Fatalf("unexpected normalized fields: %+v", got)
		}
	})

	t.Run("valid recurring", func(t *testing.T) {
		got, err := ValidateInput(UpsertInput{
			Name:            "Nightly Backup",
			Enabled:         true,
			ScheduleType:    ScheduleTypeRecurring,
			CronExpr:        strPtr("30 23 * * *"),
			DurationMinutes: intPtr(120),
			Timezone:        "Asia/Jakarta",
			TargetType:      TargetTypeGroup,
			TargetID:        int64Ptr(7),
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if *got.CronExpr != "30 23 * * *" || *got.DurationMinutes != 120 || *got.TargetID != 7 {
			t.Fatalf("unexpected normalized recurring: %+v", got)
		}
	})

	cases := []struct {
		name string
		in   UpsertInput
	}{
		{
			name: "empty name",
			in:   UpsertInput{Name: "   ", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: TargetTypeAll},
		},
		{
			name: "name too long",
			in:   UpsertInput{Name: strings.Repeat("a", MaxNameRunes+1), ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: TargetTypeAll},
		},
		{
			name: "description too long",
			in:   UpsertInput{Name: "ok", Description: strings.Repeat("d", MaxDescriptionRunes+1), ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: TargetTypeAll},
		},
		{
			name: "invalid timezone",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, Timezone: "Mars/Olympus", TargetType: TargetTypeAll},
		},
		{
			name: "invalid schedule type",
			in:   UpsertInput{Name: "ok", ScheduleType: "weekly", TargetType: TargetTypeAll},
		},
		{
			name: "one_time missing starts_at",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, EndsAt: &t1, TargetType: TargetTypeAll},
		},
		{
			name: "one_time ends_at equal starts_at",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t0, TargetType: TargetTypeAll},
		},
		{
			name: "one_time ends_at before starts_at",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t1, EndsAt: &t0, TargetType: TargetTypeAll},
		},
		{
			name: "recurring missing cron",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, DurationMinutes: intPtr(60), TargetType: TargetTypeAll},
		},
		{
			name: "recurring 6-field cron rejected",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, CronExpr: strPtr("0 30 23 * * *"), DurationMinutes: intPtr(60), TargetType: TargetTypeAll},
		},
		{
			name: "recurring descriptor rejected",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, CronExpr: strPtr("@daily"), DurationMinutes: intPtr(60), TargetType: TargetTypeAll},
		},
		{
			name: "recurring invalid cron syntax",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, CronExpr: strPtr("99 25 * * *"), DurationMinutes: intPtr(60), TargetType: TargetTypeAll},
		},
		{
			name: "recurring duration 0",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, CronExpr: strPtr("0 2 * * *"), DurationMinutes: intPtr(0), TargetType: TargetTypeAll},
		},
		{
			name: "recurring duration > 10080",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeRecurring, CronExpr: strPtr("0 2 * * *"), DurationMinutes: intPtr(10081), TargetType: TargetTypeAll},
		},
		{
			name: "invalid target type",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: "cluster"},
		},
		{
			name: "server target missing id",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: TargetTypeServer},
		},
		{
			name: "group target non-positive id",
			in:   UpsertInput{Name: "ok", ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1, TargetType: TargetTypeGroup, TargetID: int64Ptr(0)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateInput(tc.in); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
		})
	}
}

func TestMergeIntervals(t *testing.T) {
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	h := func(hrs int) time.Time { return base.Add(time.Duration(hrs) * time.Hour) }

	if got := MergeIntervals(nil); got != nil {
		t.Fatalf("expected nil for empty input, got %v", got)
	}
	if got := MergeIntervals([]Interval{{Start: h(2), End: h(2)}, {Start: h(3), End: h(1)}}); got != nil {
		t.Fatalf("expected nil for invalid/empty intervals, got %v", got)
	}

	input := []Interval{
		{Start: h(10), End: h(12)},
		{Start: h(1), End: h(3)},
		{Start: h(3), End: h(5)},   // adjacent to [1,3]
		{Start: h(4), End: h(6)},   // overlaps [1,5]
		{Start: h(11), End: h(11)}, // zero length dropped
		{Start: h(10), End: h(11)}, // contained in [10,12]
		{Start: h(15), End: h(16)}, // disjoint
	}
	got := MergeIntervals(input)
	want := []Interval{
		{Start: h(1), End: h(6)},
		{Start: h(10), End: h(12)},
		{Start: h(15), End: h(16)},
	}
	if len(got) != len(want) {
		t.Fatalf("len=%d want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !got[i].Start.Equal(want[i].Start) || !got[i].End.Equal(want[i].End) {
			t.Fatalf("idx %d: got [%v, %v], want [%v, %v]", i, got[i].Start, got[i].End, want[i].Start, want[i].End)
		}
	}
}

func TestSubtractIntervals(t *testing.T) {
	base := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	h := func(hrs int) time.Time { return base.Add(time.Duration(hrs) * time.Hour) }

	// Empty base
	if got := SubtractIntervals(nil, []Interval{{Start: h(0), End: h(5)}}); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	// Empty exclusions
	got := SubtractIntervals([]Interval{{Start: h(2), End: h(6)}}, nil)
	if len(got) != 1 || !got[0].Start.Equal(h(2)) || !got[0].End.Equal(h(6)) {
		t.Fatalf("unexpected %+v", got)
	}

	// Disjoint exclusions
	got = SubtractIntervals(
		[]Interval{{Start: h(4), End: h(8)}},
		[]Interval{{Start: h(0), End: h(4)}, {Start: h(8), End: h(12)}},
	)
	if len(got) != 1 || !got[0].Start.Equal(h(4)) || !got[0].End.Equal(h(8)) {
		t.Fatalf("disjoint failed: %+v", got)
	}

	// Partial left & right overlap
	got = SubtractIntervals(
		[]Interval{{Start: h(4), End: h(10)}},
		[]Interval{{Start: h(2), End: h(5)}, {Start: h(9), End: h(12)}},
	)
	if len(got) != 1 || !got[0].Start.Equal(h(5)) || !got[0].End.Equal(h(9)) {
		t.Fatalf("left/right overlap failed: %+v", got)
	}

	// Full containment
	got = SubtractIntervals(
		[]Interval{{Start: h(4), End: h(8)}},
		[]Interval{{Start: h(3), End: h(9)}},
	)
	if got != nil {
		t.Fatalf("full containment should return nil, got %+v", got)
	}

	// Middle split & multi-interval splits
	got = SubtractIntervals(
		[]Interval{{Start: h(0), End: h(10)}, {Start: h(12), End: h(20)}},
		[]Interval{{Start: h(2), End: h(4)}, {Start: h(6), End: h(7)}, {Start: h(9), End: h(15)}},
	)
	want := []Interval{
		{Start: h(0), End: h(2)},
		{Start: h(4), End: h(6)},
		{Start: h(7), End: h(9)},
		{Start: h(15), End: h(20)},
	}
	if len(got) != len(want) {
		t.Fatalf("splits len=%d want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if !got[i].Start.Equal(want[i].Start) || !got[i].End.Equal(want[i].End) {
			t.Fatalf("split[%d]: got [%v,%v], want [%v,%v]", i, got[i].Start, got[i].End, want[i].Start, want[i].End)
		}
	}
}

func TestOneTimeWindowActivityAndMeta(t *testing.T) {
	start := time.Date(2026, 7, 10, 2, 0, 0, 0, time.UTC)
	end := time.Date(2026, 7, 10, 4, 0, 0, 0, time.UTC)
	w := Window{
		Enabled:      true,
		ScheduleType: ScheduleTypeOneTime,
		StartsAt:     &start,
		EndsAt:       &end,
		Timezone:     "UTC",
		TargetType:   TargetTypeAll,
	}

	// Before start
	active, until, err := IsActiveAt(w, start.Add(-time.Second))
	if err != nil || active || until != nil {
		t.Fatalf("before start: active=%v until=%v err=%v", active, until, err)
	}
	st, au, ns := ComputeWindowMeta(w, start.Add(-time.Minute))
	if st != StatusScheduled || au != nil || ns == nil || !ns.Equal(start) {
		t.Fatalf("scheduled meta mismatch: status=%s au=%v ns=%v", st, au, ns)
	}

	// Exact start (inclusive)
	active, until, err = IsActiveAt(w, start)
	if err != nil || !active || until == nil || !until.Equal(end) {
		t.Fatalf("exact start: active=%v until=%v err=%v", active, until, err)
	}

	// During
	st, au, ns = ComputeWindowMeta(w, start.Add(time.Hour))
	if st != StatusActive || au == nil || !au.Equal(end) || ns != nil {
		t.Fatalf("active meta mismatch: status=%s au=%v ns=%v", st, au, ns)
	}

	// Exact end (exclusive)
	active, until, err = IsActiveAt(w, end)
	if err != nil || active || until != nil {
		t.Fatalf("exact end: active=%v until=%v err=%v", active, until, err)
	}

	// After end
	st, au, ns = ComputeWindowMeta(w, end.Add(time.Second))
	if st != StatusExpired || au != nil || ns != nil {
		t.Fatalf("expired meta mismatch: status=%s au=%v ns=%v", st, au, ns)
	}

	// Disabled
	w.Enabled = false
	active, _, err = IsActiveAt(w, start.Add(time.Hour))
	if err != nil || active {
		t.Fatalf("disabled should not be active: active=%v err=%v", active, err)
	}
	st, au, ns = ComputeWindowMeta(w, start.Add(time.Hour))
	if st != StatusDisabled || au != nil || ns != nil {
		t.Fatalf("disabled meta mismatch: status=%s au=%v ns=%v", st, au, ns)
	}
}

func TestRecurringMidnightCrossingAndTimezones(t *testing.T) {
	t.Run("midnight crossing UTC", func(t *testing.T) {
		w := Window{
			Enabled:         true,
			ScheduleType:    ScheduleTypeRecurring,
			CronExpr:        strPtr("30 23 * * *"),
			DurationMinutes: intPtr(120),
			Timezone:        "UTC",
			TargetType:      TargetTypeAll,
		}
		// 00:45 next day must be active (until 01:30)
		atActive := time.Date(2026, 8, 2, 0, 45, 0, 0, time.UTC)
		wantUntil := time.Date(2026, 8, 2, 1, 30, 0, 0, time.UTC)
		active, until, err := IsActiveAt(w, atActive)
		if err != nil || !active || until == nil || !until.Equal(wantUntil) {
			t.Fatalf("at 00:45: active=%v until=%v err=%v", active, until, err)
		}

		// 01:30 next day must be inactive
		active, _, err = IsActiveAt(w, wantUntil)
		if err != nil || active {
			t.Fatalf("at 01:30: expected inactive, got active=%v err=%v", active, err)
		}

		// ExpandWindow over [00:00, 06:00] on Aug 2 must include [00:00, 01:30] from Aug 1 23:30 trigger
		ivs, err := ExpandWindow(w, time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC), time.Date(2026, 8, 2, 6, 0, 0, 0, time.UTC))
		if err != nil {
			t.Fatalf("ExpandWindow: %v", err)
		}
		if len(ivs) != 1 || !ivs[0].Start.Equal(time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)) || !ivs[0].End.Equal(wantUntil) {
			t.Fatalf("unexpected midnight expansion: %+v", ivs)
		}
	})

	t.Run("Asia/Jakarta UTC+7", func(t *testing.T) {
		w := Window{
			Enabled:         true,
			ScheduleType:    ScheduleTypeRecurring,
			CronExpr:        strPtr("0 2 * * *"),
			DurationMinutes: intPtr(60),
			Timezone:        "Asia/Jakarta",
			TargetType:      TargetTypeAll,
		}
		// 02:30 WIB == 19:30 UTC previous day
		atWIB := time.Date(2026, 8, 1, 19, 30, 0, 0, time.UTC)
		active, until, err := IsActiveAt(w, atWIB)
		wantUntil := time.Date(2026, 8, 1, 20, 0, 0, 0, time.UTC)
		if err != nil || !active || until == nil || !until.Equal(wantUntil) {
			t.Fatalf("Asia/Jakarta active check failed: active=%v until=%v err=%v", active, until, err)
		}
	})

	t.Run("America/New_York DST spring-forward and fall-back", func(t *testing.T) {
		// 2026-03-08 02:00 EST springs forward to 03:00 EDT.
		// Window at 01:30 local for 120 minutes starts at 06:30 UTC and ends at 08:30 UTC (2 real hours).
		w := Window{
			Enabled:         true,
			ScheduleType:    ScheduleTypeRecurring,
			CronExpr:        strPtr("30 1 * * *"),
			DurationMinutes: intPtr(120),
			Timezone:        "America/New_York",
			TargetType:      TargetTypeAll,
		}
		springStartUTC := time.Date(2026, 3, 8, 6, 30, 0, 0, time.UTC) // 01:30 EST
		ivs, err := ExpandWindow(w, springStartUTC.Add(-time.Hour), springStartUTC.Add(4*time.Hour))
		if err != nil {
			t.Fatalf("spring ExpandWindow: %v", err)
		}
		if len(ivs) != 1 || !ivs[0].Start.Equal(springStartUTC) || !ivs[0].End.Equal(springStartUTC.Add(2*time.Hour)) {
			t.Fatalf("spring DST expansion unexpected: %+v", ivs)
		}

		// 2026-11-01 02:00 EDT falls back to 01:00 EST.
		// Window at 00:30 EDT (04:30 UTC) for 180 minutes ends at 07:30 UTC (02:30 EST).
		wFall := Window{
			Enabled:         true,
			ScheduleType:    ScheduleTypeRecurring,
			CronExpr:        strPtr("30 0 * * *"),
			DurationMinutes: intPtr(180),
			Timezone:        "America/New_York",
			TargetType:      TargetTypeAll,
		}
		fallCheckUTC := time.Date(2026, 11, 1, 6, 45, 0, 0, time.UTC) // 01:45 EST (after fall-back)
		active, until, err := IsActiveAt(wFall, fallCheckUTC)
		wantFallUntil := time.Date(2026, 11, 1, 7, 30, 0, 0, time.UTC)
		if err != nil || !active || until == nil || !until.Equal(wantFallUntil) {
			t.Fatalf("fall-back DST active check failed: active=%v until=%v err=%v", active, until, err)
		}
	})
}

func TestMatchesServer(t *testing.T) {
	srv := ServerTarget{ServerID: 10, GroupIDs: []int64{2, 5}, TagIDs: []int64{9}}
	if !MatchesServer(Window{TargetType: TargetTypeAll}, srv) {
		t.Fatal("all should match")
	}
	if !MatchesServer(Window{TargetType: TargetTypeServer, TargetID: int64Ptr(10)}, srv) {
		t.Fatal("matching server should match")
	}
	if MatchesServer(Window{TargetType: TargetTypeServer, TargetID: int64Ptr(11)}, srv) {
		t.Fatal("non-matching server should not match")
	}
	if !MatchesServer(Window{TargetType: TargetTypeGroup, TargetID: int64Ptr(5)}, srv) {
		t.Fatal("matching group should match")
	}
	if MatchesServer(Window{TargetType: TargetTypeGroup, TargetID: int64Ptr(3)}, srv) {
		t.Fatal("non-matching group should not match")
	}
	if !MatchesServer(Window{TargetType: TargetTypeTag, TargetID: int64Ptr(9)}, srv) {
		t.Fatal("matching tag should match")
	}
	if MatchesServer(Window{TargetType: TargetTypeTag, TargetID: int64Ptr(8)}, srv) {
		t.Fatal("non-matching tag should not match")
	}
	if MatchesServer(Window{TargetType: "unknown"}, srv) {
		t.Fatal("unknown target type should not match")
	}
}

func TestExpandAndActiveEdgeCases(t *testing.T) {
	t0 := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(2 * time.Hour)

	// Disabled or empty range -> nil
	if ivs, err := ExpandWindow(Window{Enabled: false}, t0, t1); err != nil || ivs != nil {
		t.Fatalf("disabled expand: %v %v", ivs, err)
	}
	if ivs, err := ExpandWindow(Window{Enabled: true, ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1}, t1, t0); err != nil || ivs != nil {
		t.Fatalf("empty range expand: %v %v", ivs, err)
	}

	// One-time outside range -> nil
	if ivs, err := ExpandWindow(Window{Enabled: true, ScheduleType: ScheduleTypeOneTime, StartsAt: timePtr(t1.Add(time.Hour)), EndsAt: timePtr(t1.Add(2 * time.Hour))}, t0, t1); err != nil || ivs != nil {
		t.Fatalf("outside range expand: %v %v", ivs, err)
	}

	// Missing fields & unsupported schedule_type errors
	if _, err := ExpandWindow(Window{Enabled: true, ScheduleType: ScheduleTypeOneTime}, t0, t1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing one_time bounds, got %v", err)
	}
	if _, err := ExpandWindow(Window{Enabled: true, ScheduleType: ScheduleTypeRecurring}, t0, t1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for missing recurring fields, got %v", err)
	}
	if _, err := ExpandWindow(Window{Enabled: true, ScheduleType: "bogus"}, t0, t1); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for bogus schedule_type, got %v", err)
	}
	if _, _, err := IsActiveAt(Window{Enabled: true, ScheduleType: ScheduleTypeOneTime}, t0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for IsActiveAt missing one_time bounds, got %v", err)
	}
	if _, _, err := IsActiveAt(Window{Enabled: true, ScheduleType: ScheduleTypeRecurring}, t0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for IsActiveAt missing recurring fields, got %v", err)
	}
	if _, _, err := IsActiveAt(Window{Enabled: true, ScheduleType: "bogus"}, t0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for IsActiveAt bogus schedule_type, got %v", err)
	}

	// ComputeWindowMeta for recurring scheduled & active (with next_start_at populated)
	recWin := Window{
		Enabled:         true,
		ScheduleType:    ScheduleTypeRecurring,
		CronExpr:        strPtr("0 2 * * *"),
		DurationMinutes: intPtr(60),
		Timezone:        "",
		TargetType:      TargetTypeAll,
	}
	st, au, ns := ComputeWindowMeta(recWin, time.Date(2026, 8, 1, 1, 0, 0, 0, time.UTC))
	if st != StatusScheduled || au != nil || ns == nil {
		t.Fatalf("recurring scheduled meta: st=%s au=%v ns=%v", st, au, ns)
	}
	st, au, ns = ComputeWindowMeta(recWin, time.Date(2026, 8, 1, 2, 30, 0, 0, time.UTC))
	if st != StatusActive || au == nil || ns == nil {
		t.Fatalf("recurring active meta: st=%s au=%v ns=%v", st, au, ns)
	}

	// ExpandWindows merging two overlapping windows
	ivs, err := ExpandWindows([]Window{
		{Enabled: true, ScheduleType: ScheduleTypeOneTime, StartsAt: &t0, EndsAt: &t1},
		{Enabled: true, ScheduleType: ScheduleTypeOneTime, StartsAt: timePtr(t0.Add(time.Hour)), EndsAt: timePtr(t1.Add(time.Hour))},
	}, t0.Add(-time.Hour), t1.Add(2*time.Hour))
	if err != nil || len(ivs) != 1 || !ivs[0].Start.Equal(t0) || !ivs[0].End.Equal(t1.Add(time.Hour)) {
		t.Fatalf("ExpandWindows merge failed: %+v err=%v", ivs, err)
	}
}
