package runbooks

import (
	"errors"
	"testing"
	"time"
)

func TestParseCronValidation(t *testing.T) {
	valid := []string{
		"* * * * *",
		"0 2 * * *",
		"*/15 * * * *",
		"0 9-17/2 * * 1-5",
		"30 4 1,15 * *",
		"0 0 * * 7",
		"0 0 * * 0",
	}
	for _, expr := range valid {
		if _, err := ParseCron(expr); err != nil {
			t.Fatalf("ParseCron(%q) unexpected error: %v", expr, err)
		}
	}

	invalid := []string{
		"",
		"@daily",
		"@hourly",
		"0 0 * * * *",    // 6-field rejected
		"*/10 * * * * *", // sub-minute rejected
		"60 * * * *",     // minute out of range
		"* 24 * * *",     // hour out of range
		"* * 0 * *",      // dom 0 invalid
		"* * 32 * *",     // dom 32 invalid
		"* * * 13 *",     // month 13 invalid
		"* * * * 8",      // dow 8 invalid
		"*/0 * * * *",    // zero step invalid
		"5-2 * * * *",    // reversed range invalid
		"0, * * * *",     // empty list item
		"abc * * * *",    // non-numeric
	}
	for _, expr := range invalid {
		if _, err := ParseCron(expr); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ParseCron(%q) = %v, want ErrInvalidInput", expr, err)
		}
	}
}

func TestComputeNextRunTimezonesAndDST(t *testing.T) {
	// Asia/Jakarta (UTC+7, no DST): 02:00 WIB == 19:00 UTC previous day.
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC) // 17:00 WIB
	next, err := ComputeNextRun(ScheduleSpec{
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     "0 2 * * *",
		Timezone:     "Asia/Jakarta",
	}, now)
	if err != nil {
		t.Fatalf("ComputeNextRun Asia/Jakarta: %v", err)
	}
	want := time.Date(2026, 12, 20, 19, 0, 0, 0, time.UTC)
	if next == nil || !next.Equal(want) {
		t.Fatalf("next = %v, want %v", next, want)
	}

	// DST spring-forward in America/New_York (2026-03-08 02:00 -> 03:00 EDT).
	// 02:30 does not exist on Mar 8, so it must skip cleanly to Mar 9 02:30 EDT (06:30 UTC).
	springNow := time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC) // 00:00 EST
	springNext, err := ComputeNextRun(ScheduleSpec{
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     "30 2 * * *",
		Timezone:     "America/New_York",
	}, springNow)
	if err != nil {
		t.Fatalf("ComputeNextRun spring-forward: %v", err)
	}
	wantSpring := time.Date(2026, 3, 9, 6, 30, 0, 0, time.UTC)
	if springNext == nil || !springNext.Equal(wantSpring) {
		t.Fatalf("springNext = %v, want %v", springNext, wantSpring)
	}

	// DST fall-back in America/New_York (2026-11-01 02:00 EDT -> 01:00 EST).
	// After the first 01:30 EDT (05:30 UTC), the next run must be 2026-11-02 01:30 EST (06:30 UTC),
	// NOT the repeated 01:30 EST on 2026-11-01 (06:30 UTC).
	firstFallBack := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC) // 01:30 EDT
	nextAfterFirst, err := ComputeNextRun(ScheduleSpec{
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     "30 1 * * *",
		Timezone:     "America/New_York",
	}, firstFallBack)
	if err != nil {
		t.Fatalf("ComputeNextRun fall-back: %v", err)
	}
	wantFallBack := time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC)
	if nextAfterFirst == nil || !nextAfterFirst.Equal(wantFallBack) {
		t.Fatalf("nextAfterFirst = %v, want %v", nextAfterFirst, wantFallBack)
	}

	// Invalid timezone rejected.
	if _, err := ValidateTimezone("Mars/Olympus"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ValidateTimezone invalid = %v, want ErrInvalidInput", err)
	}
}

func TestPreviewNextRunsAndOncePastRejected(t *testing.T) {
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	runs, err := PreviewNextRuns(ScheduleSpec{
		ScheduleType: ScheduleTypeRecurring,
		CronExpr:     "0 * * * *",
		Timezone:     "Asia/Jakarta",
	}, now, 5)
	if err != nil {
		t.Fatalf("PreviewNextRuns: %v", err)
	}
	if len(runs) != 5 {
		t.Fatalf("len(runs) = %d, want 5", len(runs))
	}
	if runs[0].UTC != time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC) {
		t.Fatalf("runs[0].UTC = %v, want 11:00Z", runs[0].UTC)
	}
	if runs[0].Local != "2026-12-20T18:00:00+07:00" {
		t.Fatalf("runs[0].Local = %q, want 2026-12-20T18:00:00+07:00", runs[0].Local)
	}

	past := now.Add(-time.Hour)
	if _, err := PreviewNextRuns(ScheduleSpec{
		ScheduleType: ScheduleTypeOnce,
		RunAt:        &past,
		Timezone:     "UTC",
	}, now, 3); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("PreviewNextRuns past once = %v, want ErrInvalidInput", err)
	}
}
