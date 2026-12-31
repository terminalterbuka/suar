package probes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const (
	postureNA        = "na"
	postureStrong    = "strong"
	postureWeak      = "weak"
	postureStrict    = "strict"
	postureUnsafe    = "unsafe"
	postureMissing   = "missing"
	posturePass      = "pass"
	posturePresent   = "present"
	postureClean     = "clean"
	postureDisclosed = "disclosed"
)

// BuildBaselinePosture constructs a canonical, deterministic BaselinePosture
// directly from TLSSummary and HeaderSummary.
func BuildBaselinePosture(tlsSummary TLSSummary, headerSummary HeaderSummary) BaselinePosture {
	posture := BaselinePosture{
		TLSApplicable:       tlsSummary.Applicable,
		TLSVersion:          tlsSummary.NegotiatedVersion,
		WeakCipher:          tlsSummary.WeakCipher,
		LegacyTLSChecked:    tlsSummary.LegacyTLSChecked,
		LegacyTLSAccepted:   tlsSummary.LegacyTLSAccepted,
		CertVerified:        tlsSummary.Verified,
		VerificationSkipped: tlsSummary.VerificationSkipped,
		ChainComplete:       tlsSummary.ChainComplete,
		WeakKeyOrSignature:  tlsSummary.Applicable && (IsWeakKeyAlgorithm(tlsSummary.KeyAlgorithm) || IsWeakSignatureAlgorithmName(tlsSummary.SignatureAlgorithm)),
		HeadersApplicable:   headerSummary.Applicable,
		Headers: HeaderBaselinePosture{
			HSTS:              postureNA,
			CSP:               postureNA,
			XFrameOptions:     postureNA,
			XContentType:      postureNA,
			ReferrerPolicy:    postureNA,
			PermissionsPolicy: postureNA,
			ServerDisclosure:  postureNA,
		},
	}

	if headerSummary.HTTPSUpgraded != nil {
		v := *headerSummary.HTTPSUpgraded
		posture.HTTPSUpgraded = &v
	}

	if headerSummary.Applicable {
		for _, chk := range headerSummary.Checks {
			switch chk.Name {
			case headerNameHSTS:
				posture.Headers.HSTS = normalizeHSTSBucket(chk.Status)
			case headerNameCSP:
				posture.Headers.CSP = normalizeCSPBucket(chk.Status)
			case headerNameXFO:
				posture.Headers.XFrameOptions = normalizePassOrMissing(chk.Status)
			case headerNameXCTO:
				posture.Headers.XContentType = normalizePassOrMissing(chk.Status)
			case headerNameReferrerPolicy:
				posture.Headers.ReferrerPolicy = normalizeReferrerBucket(chk.Status)
			case headerNamePermissionsPolicy:
				posture.Headers.PermissionsPolicy = normalizePermissionsBucket(chk.Status)
			case headerNameServerDisclosure:
				posture.Headers.ServerDisclosure = normalizeServerDisclosureBucket(chk.Status)
			}
		}
	}

	return posture
}

func normalizeHSTSBucket(status string) string {
	switch status {
	case HeaderStatusPass:
		return postureStrong
	case HeaderStatusWarn:
		return postureWeak
	case HeaderStatusFail:
		return postureMissing
	default:
		return postureNA
	}
}

func normalizeCSPBucket(status string) string {
	switch status {
	case HeaderStatusPass:
		return postureStrict
	case HeaderStatusWarn:
		return postureUnsafe
	case HeaderStatusFail:
		return postureMissing
	default:
		return postureNA
	}
}

func normalizePassOrMissing(status string) string {
	if status == HeaderStatusPass {
		return posturePass
	}
	return postureMissing
}

func normalizeReferrerBucket(status string) string {
	switch status {
	case HeaderStatusPass:
		return posturePass
	case HeaderStatusWarn:
		return postureWeak
	default:
		return postureMissing
	}
}

func normalizePermissionsBucket(status string) string {
	if status == HeaderStatusPass {
		return posturePresent
	}
	return postureMissing
}

func normalizeServerDisclosureBucket(status string) string {
	if status == HeaderStatusPass {
		return postureClean
	}
	return postureDisclosed
}

// CanonicalBaselineHash computes the deterministic SHA-256 hex digest over the
// canonical JSON encoding of posture. Because BaselinePosture contains only
// structs and primitive fields (no Go maps), json.Marshal output order is fixed.
func CanonicalBaselineHash(posture BaselinePosture) (string, error) {
	raw, err := json.Marshal(posture)
	if err != nil {
		return "", fmt.Errorf("marshal canonical baseline posture: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// DetectPostureDrift compares current against baseline and reports ONLY security
// regressions. Security improvements (such as adding a missing header or
// upgrading TLS 1.2 -> TLS 1.3) never trigger drift.
func DetectPostureDrift(baseline, current BaselinePosture) (bool, []DriftEntry) {
	entries := make([]DriftEntry, 0)

	if baseline.TLSApplicable && current.TLSApplicable {
		baseRank := tlsVersionRank(baseline.TLSVersion)
		currRank := tlsVersionRank(current.TLSVersion)
		if baseRank > 0 && currRank > 0 && currRank < baseRank {
			sev := SeverityMedium
			if currRank <= 2 {
				sev = SeverityHigh
			}
			entries = append(entries, DriftEntry{
				Field:    "tls.negotiated_version",
				Previous: baseline.TLSVersion,
				Current:  current.TLSVersion,
				Severity: sev,
			})
		}

		if !baseline.WeakCipher && current.WeakCipher {
			entries = append(entries, DriftEntry{
				Field:    "tls.weak_cipher",
				Previous: postureStrong,
				Current:  postureWeak,
				Severity: SeverityMedium,
			})
		}

		if current.LegacyTLSChecked && !baseline.LegacyTLSAccepted && current.LegacyTLSAccepted {
			entries = append(entries, DriftEntry{
				Field:    "tls.legacy_tls_accepted",
				Previous: "rejected",
				Current:  "accepted",
				Severity: SeverityHigh,
			})
		}

		if baseline.CertVerified && !current.CertVerified {
			entries = append(entries, DriftEntry{
				Field:    "certificate.verified",
				Previous: "verified",
				Current:  "unverified",
				Severity: SeverityHigh,
			})
		}

		if !baseline.VerificationSkipped && current.VerificationSkipped {
			entries = append(entries, DriftEntry{
				Field:    "certificate.verification_skipped",
				Previous: "false",
				Current:  "true",
				Severity: SeverityHigh,
			})
		}

		if baseline.ChainComplete && !current.ChainComplete {
			entries = append(entries, DriftEntry{
				Field:    "certificate.chain_complete",
				Previous: "complete",
				Current:  "incomplete",
				Severity: SeverityHigh,
			})
		}

		if !baseline.WeakKeyOrSignature && current.WeakKeyOrSignature {
			entries = append(entries, DriftEntry{
				Field:    "certificate.weak_key_or_signature",
				Previous: postureStrong,
				Current:  postureWeak,
				Severity: SeverityHigh,
			})
		}
	}

	if baseline.HeadersApplicable && current.HeadersApplicable {
		if baseline.HTTPSUpgraded != nil && current.HTTPSUpgraded != nil && *baseline.HTTPSUpgraded && !*current.HTTPSUpgraded {
			entries = append(entries, DriftEntry{
				Field:    "redirect.https_upgraded",
				Previous: "true",
				Current:  "false",
				Severity: SeverityHigh,
			})
		}

		checkHeaderDrift(&entries, "headers.strict_transport_security",
			baseline.Headers.HSTS, current.Headers.HSTS,
			hstsRank, func(curr string) string {
				if curr == postureMissing {
					return SeverityHigh
				}
				return SeverityMedium
			})

		checkHeaderDrift(&entries, "headers.content_security_policy",
			baseline.Headers.CSP, current.Headers.CSP,
			cspRank, func(curr string) string {
				if curr == postureMissing {
					return SeverityMedium
				}
				return SeverityLow
			})

		checkHeaderDrift(&entries, "headers.x_frame_options",
			baseline.Headers.XFrameOptions, current.Headers.XFrameOptions,
			passMissingRank, func(string) string { return SeverityMedium })

		checkHeaderDrift(&entries, "headers.x_content_type_options",
			baseline.Headers.XContentType, current.Headers.XContentType,
			passMissingRank, func(string) string { return SeverityLow })

		checkHeaderDrift(&entries, "headers.referrer_policy",
			baseline.Headers.ReferrerPolicy, current.Headers.ReferrerPolicy,
			referrerRank, func(string) string { return SeverityLow })

		checkHeaderDrift(&entries, "headers.permissions_policy",
			baseline.Headers.PermissionsPolicy, current.Headers.PermissionsPolicy,
			presentMissingRank, func(string) string { return SeverityLow })

		checkHeaderDrift(&entries, "headers.server_disclosure",
			baseline.Headers.ServerDisclosure, current.Headers.ServerDisclosure,
			cleanDisclosedRank, func(string) string { return SeverityLow })
	}

	SortDriftEntries(entries)
	return len(entries) > 0, entries
}

func checkHeaderDrift(
	entries *[]DriftEntry,
	field string,
	prev string,
	curr string,
	rankFn func(string) int,
	severityFn func(curr string) string,
) {
	if prev == "" || prev == postureNA || curr == "" || curr == postureNA {
		return
	}
	pr := rankFn(prev)
	cr := rankFn(curr)
	if pr >= 0 && cr >= 0 && cr < pr {
		*entries = append(*entries, DriftEntry{
			Field:    field,
			Previous: prev,
			Current:  curr,
			Severity: severityFn(curr),
		})
	}
}

func tlsVersionRank(v string) int {
	switch v {
	case "TLS 1.0":
		return 1
	case "TLS 1.1":
		return 2
	case "TLS 1.2":
		return 3
	case "TLS 1.3":
		return 4
	default:
		return 0
	}
}

func hstsRank(s string) int {
	switch s {
	case postureMissing:
		return 0
	case postureWeak:
		return 1
	case postureStrong:
		return 2
	default:
		return -1
	}
}

func cspRank(s string) int {
	switch s {
	case postureMissing:
		return 0
	case postureUnsafe:
		return 1
	case postureStrict:
		return 2
	default:
		return -1
	}
}

func passMissingRank(s string) int {
	switch s {
	case postureMissing:
		return 0
	case posturePass:
		return 1
	default:
		return -1
	}
}

func referrerRank(s string) int {
	switch s {
	case postureMissing:
		return 0
	case postureWeak:
		return 1
	case posturePass:
		return 2
	default:
		return -1
	}
}

func presentMissingRank(s string) int {
	switch s {
	case postureMissing:
		return 0
	case posturePresent:
		return 1
	default:
		return -1
	}
}

func cleanDisclosedRank(s string) int {
	switch s {
	case postureDisclosed:
		return 0
	case postureClean:
		return 1
	default:
		return -1
	}
}

// ApplyBaselineAndDrift populates baseline_posture, baseline_hash, drift_detected,
// and drift_summary on current. On the first audit (previous == nil or empty
// BaselineHash), current's posture is automatically recorded as the baseline with
// zero drift. On subsequent audits, previous's baseline is preserved and compared
// against current's posture for regressions only.
func ApplyBaselineAndDrift(previous *ProbeSecuritySnapshot, current *ProbeSecuritySnapshot) error {
	currentPosture := BuildBaselinePosture(current.TLSSummary, current.HeaderSummary)
	currentHash, err := CanonicalBaselineHash(currentPosture)
	if err != nil {
		return err
	}

	if previous == nil || previous.BaselineHash == "" {
		current.BaselinePosture = currentPosture
		current.BaselineHash = currentHash
		current.DriftDetected = false
		current.DriftSummary = []DriftEntry{}
		return nil
	}

	current.BaselinePosture = previous.BaselinePosture
	current.BaselineHash = previous.BaselineHash
	drifted, summary := DetectPostureDrift(previous.BaselinePosture, currentPosture)
	current.DriftDetected = drifted
	current.DriftSummary = summary
	return nil
}
