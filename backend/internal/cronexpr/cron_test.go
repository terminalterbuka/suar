package cronexpr

import (
	"errors"
	"testing"
	"time"
)

func TestValidateTimezone(t *testing.T) {
	if _, err := ValidateTimezone("UTC"); err != nil {
		t.Fatalf("UTC failed: %v", err)
	}
	if _, err := ValidateTimezone("Asia/Jakarta"); err != nil {
		t.Fatalf("Asia/Jakarta failed: %v", err)
	}
	if _, err := ValidateTimezone(""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty tz: got %v, want ErrInvalid", err)
	}
	if _, err := ValidateTimezone("Invalid/Zone"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid tz: got %v, want ErrInvalid", err)
	}
}

func TestParseAndNext(t *testing.T) {
	valid := []string{
		"0 2 * * *",
		"*/15 0-6 1,15 1-12 0,7",
		"5/10 * 10-20/2 * 1-5",
		"30 23 * * 6",
	}
	for _, expr := range valid {
		if _, err := Parse(expr); err != nil {
			t.Fatalf("Parse(%q) failed: %v", expr, err)
		}
	}

	invalid := []string{
		"",
		"@daily",
		"* * * *",
		"0 0 2 * * *",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"5-2 * * * *",
		"1, * * * *",
		"a * * * *",
		"1/2/3 * * * *",
		"1-2-3 * * * *",
		"a-5 * * * *",
		"1-b * * * *",
	}
	for _, expr := range invalid {
		if _, err := Parse(expr); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Parse(%q): got %v, want ErrInvalid", expr, err)
		}
	}

	// Next with nil loc defaults to UTC and matches dom OR dow when both restricted.
	s, err := Parse("0 3 15 6 1")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	next, err := s.Next(time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC), nil)
	if err != nil {
		t.Fatalf("Next: %v", err)
	}
	if next.Month() != time.June || next.Hour() != 3 || next.Minute() != 0 {
		t.Fatalf("unexpected next: %v", next)
	}

	// Impossible calendar date (Feb 31) returns ErrInvalid.
	impossible, err := Parse("0 0 31 2 *")
	if err != nil {
		t.Fatalf("Parse Feb 31: %v", err)
	}
	if _, err := impossible.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), time.UTC); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Feb 31 Next: got %v, want ErrInvalid", err)
	}

	// DST spring-forward skip in America/New_York (2026-03-08 02:30 does not exist).
	loc, err := ValidateTimezone("America/New_York")
	if err != nil {
		t.Fatalf("load NY: %v", err)
	}
	sDST, err := Parse("30 2 * * *")
	if err != nil {
		t.Fatalf("Parse DST: %v", err)
	}
	nextDST, err := sDST.Next(time.Date(2026, 3, 8, 5, 0, 0, 0, time.UTC), loc)
	if err != nil {
		t.Fatalf("Next DST: %v", err)
	}
	if nextDST.In(loc).Day() != 9 || nextDST.In(loc).Hour() != 2 || nextDST.In(loc).Minute() != 30 {
		t.Fatalf("expected skip to Mar 9 02:30 EDT, got %v", nextDST.In(loc))
	}

	// Year rollover (Dec -> Jan), minute wrap, and hour wrap.
	sDec, err := Parse("55 23 31 12 *")
	if err != nil {
		t.Fatalf("Parse Dec: %v", err)
	}
	nextYear, err := sDec.Next(time.Date(2026, 12, 31, 23, 55, 0, 0, time.UTC), time.UTC)
	if err != nil || nextYear.Year() != 2027 || nextYear.Month() != time.December || nextYear.Day() != 31 {
		t.Fatalf("year rollover: got %v err=%v", nextYear, err)
	}

	// DOW-only and DOM-only matching + DST fall-back (repeated 01:30 triggers once).
	sDOW, err := Parse("30 1 * * 0")
	if err != nil {
		t.Fatalf("Parse DOW: %v", err)
	}
	// First 01:30 EDT on 2026-11-01 is 05:30 UTC; calling Next(05:30 UTC) must skip the repeated 01:30 EST (06:30 UTC) and go to next Sunday Nov 8.
	nextFall, err := sDOW.Next(time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC), loc)
	if err != nil {
		t.Fatalf("Next fall-back: %v", err)
	}
	if nextFall.In(loc).Day() != 8 || nextFall.In(loc).Hour() != 1 || nextFall.In(loc).Minute() != 30 {
		t.Fatalf("expected Nov 8 01:30 EST, got %v", nextFall.In(loc))
	}
}
