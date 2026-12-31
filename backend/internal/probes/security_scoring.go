package probes

import "suar/internal/secposture"

var probeHighCapCategories = []string{
	FindingCategoryTLS,
	FindingCategoryCertificate,
}

// ScoreFindings computes the deterministic security score (0-100) and letter
// grade (A-F) from findings using the shared secposture engine, enforcing
// mandatory hard caps:
//   - Any critical finding caps score <= 39 and grade to F.
//   - Any high finding in category "tls" or "certificate" caps score <= 74 and grade <= C.
func ScoreFindings(findings []Finding) (score int, grade string) {
	return secposture.ScoreFindings(findings, probeHighCapCategories)
}
