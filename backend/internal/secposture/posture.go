// Package secposture provides shared, zero-DB, zero-SSH security posture
// contracts, deterministic 0-100 scoring with hard caps, waiver application,
// deterministic finding sorting, and UTF-8-safe string sanitization reused by
// both endpoint probe audits and agentless Linux hardening audits.
package secposture

import (
	"slices"
	"sort"
	"strings"
	"unicode/utf8"
)

// Finding severity levels.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// Optional finding lifecycle status (omitempty preserves v3.2.0 probe JSON compatibility).
const (
	FindingStatusOpen   = "open"
	FindingStatusWaived = "waived"
)

// Security posture letter grades.
const (
	GradeA = "A"
	GradeB = "B"
	GradeC = "C"
	GradeD = "D"
	GradeF = "F"
)

const (
	scoreInitial     = 100
	scoreCapCritical = 39
	scoreCapHighCat  = 74
	penaltyCritical  = 40
	penaltyHigh      = 20
	penaltyMedium    = 10
	penaltyLow       = 5
	penaltyInfo      = 0
	gradeThresholdA  = 90
	gradeThresholdB  = 75
	gradeThresholdC  = 60
	gradeThresholdD  = 40
)

// Finding represents one deterministic security audit finding shared across
// probe security audits and Linux server hardening audits.
type Finding struct {
	Code        string `json:"code"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`         // "critical" | "high" | "medium" | "low" | "info"
	Status      string `json:"status,omitempty"` // "" | "open" | "waived"
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// SeverityRank maps a severity string to a deterministic sort priority
// (critical=0 .. info=4).
func SeverityRank(sev string) int {
	switch sev {
	case SeverityCritical:
		return 0
	case SeverityHigh:
		return 1
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 3
	case SeverityInfo:
		return 4
	default:
		return 5
	}
}

func findingStatusRank(status string) int {
	if status == FindingStatusWaived {
		return 1
	}
	return 0
}

// SortFindings sorts findings deterministically: open/active findings before
// waived findings, then severity priority (critical -> high -> medium -> low
// -> info), then Code ascending, then Title ascending.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		si := findingStatusRank(findings[i].Status)
		sj := findingStatusRank(findings[j].Status)
		if si != sj {
			return si < sj
		}
		ri := SeverityRank(findings[i].Severity)
		rj := SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Code != findings[j].Code {
			return findings[i].Code < findings[j].Code
		}
		return findings[i].Title < findings[j].Title
	})
}

// ScoreFindings computes the deterministic security score (0-100) and letter
// grade (A-F) from findings, enforcing mandatory hard caps:
//   - Waived findings (Status == "waived") incur 0 penalty and do not trigger hard caps.
//   - Any non-waived critical finding caps score <= 39 and grade to F.
//   - Any non-waived high finding whose Category is in highCapCategories caps score <= 74 and grade <= C.
func ScoreFindings(findings []Finding, highCapCategories []string) (score int, grade string) {
	score = scoreInitial
	hasCritical := false
	hasHighCapped := false

	for _, f := range findings {
		if f.Status == FindingStatusWaived {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			score -= penaltyCritical
			hasCritical = true
		case SeverityHigh:
			score -= penaltyHigh
			if slices.Contains(highCapCategories, f.Category) {
				hasHighCapped = true
			}
		case SeverityMedium:
			score -= penaltyMedium
		case SeverityLow:
			score -= penaltyLow
		case SeverityInfo:
			score -= penaltyInfo
		}
	}

	if score < 0 {
		score = 0
	}
	if score > scoreInitial {
		score = scoreInitial
	}

	if hasCritical && score > scoreCapCritical {
		score = scoreCapCritical
	} else if hasHighCapped && score > scoreCapHighCat {
		score = scoreCapHighCat
	}

	return score, GradeFromScore(score)
}

// GradeFromScore maps a 0-100 score to its letter grade A-F.
func GradeFromScore(score int) string {
	switch {
	case score >= gradeThresholdA:
		return GradeA
	case score >= gradeThresholdB:
		return GradeB
	case score >= gradeThresholdC:
		return GradeC
	case score >= gradeThresholdD:
		return GradeD
	default:
		return GradeF
	}
}

// ApplyWaivers returns a new sorted slice of findings with Status marked as
// "waived" when finding.Code is present in activeWaivedCodes, or "open"
// otherwise.
func ApplyWaivers(findings []Finding, activeWaivedCodes map[string]struct{}) []Finding {
	out := make([]Finding, len(findings))
	for i, f := range findings {
		if _, waived := activeWaivedCodes[f.Code]; waived {
			f.Status = FindingStatusWaived
		} else {
			f.Status = FindingStatusOpen
		}
		out[i] = f
	}
	SortFindings(out)
	return out
}

// CountOpenBySeverity returns the counts of non-waived critical and high findings.
func CountOpenBySeverity(findings []Finding) (openCritical, openHigh int) {
	for _, f := range findings {
		if f.Status == FindingStatusWaived {
			continue
		}
		switch f.Severity {
		case SeverityCritical:
			openCritical++
		case SeverityHigh:
			openHigh++
		}
	}
	return openCritical, openHigh
}

// SanitizeSingleLine removes ASCII control characters (\x00-\x1f, \x7f),
// trims surrounding whitespace, and truncates safely at a UTF-8 rune boundary
// within maxBytes.
func SanitizeSingleLine(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(raw), maxBytes))
	for _, r := range raw {
		if (r >= 0x00 && r <= 0x1f) || r == 0x7f {
			continue
		}
		if !utf8.ValidRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if len(cleaned) <= maxBytes {
		return cleaned
	}
	cut := 0
	for idx := range cleaned {
		if idx > maxBytes {
			break
		}
		cut = idx
	}
	return strings.TrimSpace(cleaned[:cut])
}
