package updates

import "testing"

func TestParseAndCompareSemver(t *testing.T) {
	validCases := []struct {
		raw   string
		major int
		minor int
		patch int
		pre   string
		build string
	}{
		{"2.8.1", 2, 8, 1, "", ""},
		{"v2.8.1", 2, 8, 1, "", ""},
		{"  v2.9.0-rc.1+build.42 ", 2, 9, 0, "rc.1", "build.42"},
		{"0.0.1", 0, 0, 1, "", ""},
	}
	for _, tc := range validCases {
		got, ok := ParseSemver(tc.raw)
		if !ok {
			t.Fatalf("ParseSemver(%q) failed", tc.raw)
		}
		if got.Major != tc.major || got.Minor != tc.minor || got.Patch != tc.patch || got.PreRelease != tc.pre || got.Build != tc.build {
			t.Fatalf("ParseSemver(%q) = %+v, want %d.%d.%d-%s+%s", tc.raw, got, tc.major, tc.minor, tc.patch, tc.pre, tc.build)
		}
	}

	invalidCases := []string{
		"",
		"dev",
		"2.8",
		"2.8.1.0",
		"02.8.1",
		"2.08.1",
		"2.8.01",
		"2.8.a",
		"2.8.1-",
		"2.8.1+",
		"2.8.-1",
	}
	for _, raw := range invalidCases {
		if _, ok := ParseSemver(raw); ok {
			t.Fatalf("ParseSemver(%q) unexpectedly succeeded", raw)
		}
	}

	cmpCases := []struct {
		a, b string
		want int
	}{
		{"2.8.1", "2.8.1", 0},
		{"v2.8.1", "2.8.1", 0},
		{"2.8.1", "2.9.0", -1},
		{"2.10.0", "2.9.9", 1},
		{"3.0.0", "2.99.99", 1},
		{"2.8.1", "2.8.2", -1},
		{"2.9.0-rc.1", "2.9.0", -1},
		{"2.9.0", "2.9.0-rc.1", 1},
		{"2.9.0-rc.1", "2.9.0-rc.2", -1},
		{"2.9.0-rc.2", "2.9.0-rc.10", -1},
		{"2.9.0-1", "2.9.0-alpha", -1},
		{"2.9.0-alpha", "2.9.0-1", 1},
		{"2.9.0-alpha", "2.9.0-beta", -1},
		{"2.9.0-beta", "2.9.0-alpha", 1},
		{"2.9.0-rc.1", "2.9.0-rc.1.1", -1},
		{"2.9.0-rc.1", "2.9.0-rc.1", 0},
	}
	for _, tc := range cmpCases {
		a, okA := ParseSemver(tc.a)
		b, okB := ParseSemver(tc.b)
		if !okA || !okB {
			t.Fatalf("parse failed for %q / %q", tc.a, tc.b)
		}
		if got := CompareSemver(a, b); got != tc.want {
			t.Fatalf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		current string
		latest  string
		want    bool
	}{
		{"2.8.1", "2.9.0", true},
		{"v2.8.1", "v2.9.0", true},
		{"v2.8.1", "2.8.1", false},
		{"2.10.0", "2.9.9", false},
		{"2.9.9", "2.10.0", true},
		// Stable must NOT be offered a prerelease.
		{"2.8.1", "2.9.0-rc.1", false},
		{"2.9.0", "2.9.1-beta.1", false},
		// Prerelease CAN upgrade to stable or newer prerelease.
		{"2.9.0-rc.1", "2.9.0", true},
		{"2.9.0-rc.1", "2.9.0-rc.2", true},
		// Invalid versions return false.
		{"dev", "2.9.0", false},
		{"2.8.1", "not-a-version", false},
		{"", "2.9.0", false},
	}
	for _, tc := range cases {
		if got := IsNewerVersion(tc.current, tc.latest); got != tc.want {
			t.Fatalf("IsNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}
