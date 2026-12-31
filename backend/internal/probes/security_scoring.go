package probes

const (
	scoreInitial        = 100
	scoreCapCritical    = 39
	scoreCapHighTLSCert = 74
	penaltyCritical     = 40
	penaltyHigh         = 20
	penaltyMedium       = 10
	penaltyLow          = 5
	penaltyInfo         = 0
	gradeThresholdA     = 90
	gradeThresholdB     = 75
	gradeThresholdC     = 60
	gradeThresholdD     = 40
)

// ScoreFindings computes the deterministic security score (0-100) and letter
// grade (A-F) from findings, enforcing mandatory hard caps:
//   - Any critical finding caps score <= 39 and grade to F.
//   - Any high finding in category "tls" or "certificate" caps score <= 74 and grade <= C.
func ScoreFindings(findings []Finding) (score int, grade string) {
	score = scoreInitial
	hasCritical := false
	hasHighTLSCert := false

	for _, f := range findings {
		switch f.Severity {
		case SeverityCritical:
			score -= penaltyCritical
			hasCritical = true
		case SeverityHigh:
			score -= penaltyHigh
			if f.Category == FindingCategoryTLS || f.Category == FindingCategoryCertificate {
				hasHighTLSCert = true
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
	} else if hasHighTLSCert && score > scoreCapHighTLSCert {
		score = scoreCapHighTLSCert
	}

	return score, gradeFromScore(score)
}

func gradeFromScore(score int) string {
	switch {
	case score >= gradeThresholdA:
		return "A"
	case score >= gradeThresholdB:
		return "B"
	case score >= gradeThresholdC:
		return "C"
	case score >= gradeThresholdD:
		return "D"
	default:
		return "F"
	}
}
