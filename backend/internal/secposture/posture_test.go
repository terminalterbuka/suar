package secposture

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestScoreFindingsHardCapsAndWaivers(t *testing.T) {
	highCaps := []string{"ssh", "accounts", "firewall"}

	if s, g := ScoreFindings(nil, highCaps); s != 100 || g != GradeA {
		t.Fatalf("empty findings = %d/%s, want 100/A", s, g)
	}

	// Single critical caps at 39/F.
	crit := []Finding{{Code: "ssh.empty_passwords_allowed", Category: "ssh", Severity: SeverityCritical, Status: FindingStatusOpen}}
	if s, g := ScoreFindings(crit, highCaps); s != 39 || g != GradeF {
		t.Fatalf("single critical = %d/%s, want 39/F", s, g)
	}

	// Waiving the critical finding removes both penalty and hard cap.
	waivedCrit := ApplyWaivers(crit, map[string]struct{}{"ssh.empty_passwords_allowed": {}})
	if waivedCrit[0].Status != FindingStatusWaived {
		t.Fatalf("expected waived status, got %q", waivedCrit[0].Status)
	}
	if s, g := ScoreFindings(waivedCrit, highCaps); s != 100 || g != GradeA {
		t.Fatalf("waived critical = %d/%s, want 100/A", s, g)
	}

	// High in highCapCategories caps at 74/C; high outside highCapCategories scores 80/B.
	highSSH := []Finding{{Code: "ssh.permit_root_login_yes", Category: "ssh", Severity: SeverityHigh}}
	if s, g := ScoreFindings(highSSH, highCaps); s != 74 || g != GradeC {
		t.Fatalf("high ssh = %d/%s, want 74/C", s, g)
	}
	highPatch := []Finding{{Code: "patches.security_updates_pending", Category: "patches", Severity: SeverityHigh}}
	if s, g := ScoreFindings(highPatch, highCaps); s != 80 || g != GradeB {
		t.Fatalf("high patches = %d/%s, want 80/B", s, g)
	}

	// Clamping at 0/F and grade D band.
	dBand := []Finding{
		{Category: "patches", Severity: SeverityHigh},
		{Category: "patches", Severity: SeverityHigh},
		{Category: "kernel", Severity: SeverityMedium},
	}
	if s, g := ScoreFindings(dBand, highCaps); s != 50 || g != GradeD {
		t.Fatalf("D band = %d/%s, want 50/D", s, g)
	}
	zeroBand := []Finding{
		{Severity: SeverityCritical},
		{Severity: SeverityCritical},
		{Severity: SeverityCritical},
	}
	if s, g := ScoreFindings(zeroBand, highCaps); s != 0 || g != GradeF {
		t.Fatalf("zero band = %d/%s, want 0/F", s, g)
	}

	// Open counts exclude waived findings.
	mixed := ApplyWaivers([]Finding{
		{Code: "c1", Severity: SeverityCritical},
		{Code: "c2", Severity: SeverityCritical},
		{Code: "h1", Severity: SeverityHigh},
		{Code: "m1", Severity: SeverityMedium},
		{Code: "l1", Severity: SeverityLow},
		{Code: "i1", Severity: SeverityInfo},
	}, map[string]struct{}{"c1": {}})
	openCrit, openHigh := CountOpenBySeverity(mixed)
	if openCrit != 1 || openHigh != 1 {
		t.Fatalf("CountOpenBySeverity = (%d, %d), want (1, 1)", openCrit, openHigh)
	}
	// Open findings must sort before waived findings.
	if mixed[0].Code != "c2" || mixed[len(mixed)-1].Code != "c1" {
		t.Fatalf("unexpected sort order with waivers: %+v", mixed)
	}
}

func TestFindingJSONCompatibilityAndSanitizeSingleLine(t *testing.T) {
	// Empty Status must be omitted in JSON to preserve v3.2.0 probe contract.
	raw, err := json.Marshal(Finding{
		Code:        "headers.hsts_missing",
		Category:    "headers",
		Severity:    SeverityHigh,
		Title:       "Missing HSTS",
		Detail:      "Missing header",
		Remediation: "Enable HSTS",
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(raw), `"status"`) {
		t.Fatalf("empty status must be omitted in JSON, got %s", string(raw))
	}

	// SanitizeSingleLine strips control chars and truncates on UTF-8 rune boundaries.
	dirty := "  Debian 12\r\n\x00\x1f\x7f" + strings.Repeat("é", 40)
	clean := SanitizeSingleLine(dirty, 32)
	if len(clean) > 32 || !utf8.ValidString(clean) {
		t.Fatalf("invalid sanitized output len=%d valid=%v: %q", len(clean), utf8.ValidString(clean), clean)
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] <= 0x1f || clean[i] == 0x7f {
			t.Fatalf("control byte 0x%02x survived sanitization", clean[i])
		}
	}
	if SanitizeSingleLine("", 32) != "" || SanitizeSingleLine("abc", 0) != "" {
		t.Fatal("empty/zero maxBytes must return empty string")
	}
	if SeverityRank("unknown") != 5 {
		t.Fatal("unknown severity rank must be 5")
	}
}
