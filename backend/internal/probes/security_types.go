package probes

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Probe type constants matching endpoint_probes.probe_type CHECK constraint.
const (
	ProbeTypeHTTP  = "http"
	ProbeTypeHTTPS = "https"
	ProbeTypeTLS   = "tls"
	ProbeTypeTCP   = "tcp"
)

// SecurityAuditMode controls whether and how security auditing runs for a probe.
type SecurityAuditMode string

const (
	SecurityAuditModeOff     SecurityAuditMode = "off"
	SecurityAuditModePassive SecurityAuditMode = "passive"
	SecurityAuditModeFull    SecurityAuditMode = "full"
)

// Finding categories.
const (
	FindingCategoryTLS         = "tls"
	FindingCategoryCertificate = "certificate"
	FindingCategoryHeaders     = "headers"
	FindingCategoryRedirect    = "redirect"
)

// Finding and drift severities.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// HeaderCheck statuses.
const (
	HeaderStatusPass = "pass"
	HeaderStatusWarn = "warn"
	HeaderStatusFail = "fail"
	HeaderStatusInfo = "info"
)

// Finding codes.
const (
	FindingTLSNegotiatedLegacy         = "tls.negotiated_legacy_version"
	FindingTLSWeakCipherSuite          = "tls.weak_cipher_suite"
	FindingTLSLegacyProtocolAccepted   = "tls.legacy_protocol_accepted"
	FindingCertVerificationSkipped     = "cert.verification_skipped"
	FindingCertExpired                 = "cert.expired"
	FindingCertHostnameMismatch        = "cert.hostname_mismatch"
	FindingCertUntrustedCA             = "cert.untrusted_ca"
	FindingCertInvalid                 = "cert.invalid"
	FindingCertIncompleteChain         = "cert.incomplete_chain"
	FindingCertWeakKeyOrSignature      = "cert.weak_key_or_signature"
	FindingCertExpiringSoon            = "cert.expiring_soon"
	FindingCertExpiringWarning         = "cert.expiring_warning"
	FindingHeadersHSTSMissing          = "headers.hsts_missing"
	FindingHeadersHSTSWeak             = "headers.hsts_weak"
	FindingHeadersCSPMissing           = "headers.csp_missing"
	FindingHeadersCSPUnsafe            = "headers.csp_unsafe"
	FindingHeadersXFOMissing           = "headers.xfo_missing"
	FindingHeadersXCTOMissing          = "headers.xcto_missing"
	FindingHeadersReferrerPolicyWeak   = "headers.referrer_policy_weak"
	FindingHeadersPermissionsMissing   = "headers.permissions_policy_missing"
	FindingHeadersServerVersionDisclos = "headers.server_version_disclosed"
	FindingRedirectNoHTTPSUpgrade      = "redirect.no_https_upgrade"
)

const (
	maxCertStringBytes  = 256
	maxHeaderValueBytes = 512
)

var (
	// ErrInvalidSecurityAuditMode is returned when a security_audit_mode is
	// unknown or incompatible with the probe type.
	ErrInvalidSecurityAuditMode = errors.New("invalid security audit mode")
	// ErrProbeSecuritySnapshotNotFound is returned when a probe has no stored security snapshot.
	ErrProbeSecuritySnapshotNotFound = errors.New("probe security snapshot not found")
)

// ValidateSecurityAuditMode verifies that mode is valid and compatible with probeType.
func ValidateSecurityAuditMode(probeType string, mode SecurityAuditMode) error {
	pt := strings.ToLower(strings.TrimSpace(probeType))
	switch pt {
	case ProbeTypeHTTP, ProbeTypeHTTPS, ProbeTypeTLS, ProbeTypeTCP:
	default:
		return fmt.Errorf("%w: unsupported probe type %q", ErrInvalidSecurityAuditMode, probeType)
	}

	switch mode {
	case SecurityAuditModeOff:
		return nil
	case SecurityAuditModePassive:
		if pt == ProbeTypeHTTP || pt == ProbeTypeHTTPS || pt == ProbeTypeTLS {
			return nil
		}
		return fmt.Errorf("%w: mode %q is not supported for probe type %q", ErrInvalidSecurityAuditMode, mode, pt)
	case SecurityAuditModeFull:
		if pt == ProbeTypeHTTPS || pt == ProbeTypeTLS {
			return nil
		}
		return fmt.Errorf("%w: mode %q is only supported for https and tls probes, got %q", ErrInvalidSecurityAuditMode, mode, pt)
	default:
		return fmt.Errorf("%w: unknown mode %q", ErrInvalidSecurityAuditMode, mode)
	}
}

// Finding represents one deterministic security audit finding.
type Finding struct {
	Code        string `json:"code"`
	Category    string `json:"category"` // "tls" | "certificate" | "headers" | "redirect"
	Severity    string `json:"severity"` // "critical" | "high" | "medium" | "low" | "info"
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// TLSSummary captures passive and optional active TLS/certificate audit observations.
type TLSSummary struct {
	Applicable          bool       `json:"applicable"`
	NegotiatedVersion   string     `json:"negotiated_version,omitempty"` // e.g. "TLS 1.3"
	CipherSuite         string     `json:"cipher_suite,omitempty"`
	WeakCipher          bool       `json:"weak_cipher"`
	LegacyTLSChecked    bool       `json:"legacy_tls_checked"`
	LegacyTLSAccepted   bool       `json:"legacy_tls_accepted"`
	LegacyTLSVersion    string     `json:"legacy_tls_version,omitempty"` // e.g. "TLS 1.1"
	LegacyTLSCipher     string     `json:"legacy_tls_cipher,omitempty"`
	Verified            bool       `json:"verified"`
	VerificationSkipped bool       `json:"verification_skipped"`
	ChainComplete       bool       `json:"chain_complete"`
	SubjectCN           string     `json:"subject_cn,omitempty"`
	IssuerCN            string     `json:"issuer_cn,omitempty"`
	KeyAlgorithm        string     `json:"key_algorithm,omitempty"` // e.g. "RSA-2048", "ECDSA-P256"
	SignatureAlgorithm  string     `json:"signature_algorithm,omitempty"`
	NotAfter            *time.Time `json:"not_after,omitempty"`
	DaysRemaining       *int       `json:"days_remaining,omitempty"`
}

// HeaderCheck represents the evaluation of one allowlisted HTTP security header.
type HeaderCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`          // "pass" | "warn" | "fail" | "info"
	Value  string `json:"value,omitempty"` // sanitized, <= 512 bytes
	Note   string `json:"note,omitempty"`
}

// HeaderSummary aggregates the strict 7-header security allowlist evaluation.
type HeaderSummary struct {
	Applicable    bool          `json:"applicable"`
	HTTPSUpgraded *bool         `json:"https_upgraded,omitempty"` // relevant for http:// probes
	Checks        []HeaderCheck `json:"checks"`                   // fixed order of 7 allowlisted headers
}

// DriftEntry records a single security regression compared to the stored baseline.
type DriftEntry struct {
	Field    string `json:"field"`
	Previous string `json:"previous"`
	Current  string `json:"current"`
	Severity string `json:"severity"` // "high" | "medium" | "low"
}

// HeaderBaselinePosture captures normalized header posture buckets for canonical baseline hashing.
type HeaderBaselinePosture struct {
	HSTS              string `json:"hsts"`               // "strong" | "weak" | "missing" | "na"
	CSP               string `json:"csp"`                // "strict" | "unsafe" | "missing" | "na"
	XFrameOptions     string `json:"x_frame_options"`    // "pass" | "missing" | "na"
	XContentType      string `json:"x_content_type"`     // "pass" | "missing" | "na"
	ReferrerPolicy    string `json:"referrer_policy"`    // "pass" | "weak" | "missing" | "na"
	PermissionsPolicy string `json:"permissions_policy"` // "present" | "missing" | "na"
	ServerDisclosure  string `json:"server_disclosure"`  // "clean" | "disclosed" | "na"
}

// BaselinePosture is the canonical, deterministic security posture used to compute
// baseline_hash and detect security regressions.
type BaselinePosture struct {
	TLSApplicable       bool                  `json:"tls_applicable"`
	TLSVersion          string                `json:"tls_version"`
	WeakCipher          bool                  `json:"weak_cipher"`
	LegacyTLSChecked    bool                  `json:"legacy_tls_checked"`
	LegacyTLSAccepted   bool                  `json:"legacy_tls_accepted"`
	CertVerified        bool                  `json:"cert_verified"`
	VerificationSkipped bool                  `json:"verification_skipped"`
	ChainComplete       bool                  `json:"chain_complete"`
	WeakKeyOrSignature  bool                  `json:"weak_key_or_signature"`
	HeadersApplicable   bool                  `json:"headers_applicable"`
	HTTPSUpgraded       *bool                 `json:"https_upgraded,omitempty"`
	Headers             HeaderBaselinePosture `json:"headers"`
}

// ProbeSecuritySnapshot mirrors a row in probe_security_snapshots.
type ProbeSecuritySnapshot struct {
	ProbeID         int64           `json:"probe_id"`
	Grade           string          `json:"grade"`
	Score           int             `json:"score"`
	TLSSummary      TLSSummary      `json:"tls_summary"`
	HeaderSummary   HeaderSummary   `json:"header_summary"`
	Findings        []Finding       `json:"findings"`
	BaselineHash    string          `json:"baseline_hash"`
	BaselinePosture BaselinePosture `json:"baseline_posture"`
	DriftDetected   bool            `json:"drift_detected"`
	DriftSummary    []DriftEntry    `json:"drift_summary"`
	AuditedAt       time.Time       `json:"audited_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

func severityRank(sev string) int {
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

// SortFindings sorts findings deterministically by severity priority
// (critical -> high -> medium -> low -> info) and then code ascending.
func SortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri := severityRank(findings[i].Severity)
		rj := severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].Code != findings[j].Code {
			return findings[i].Code < findings[j].Code
		}
		return findings[i].Title < findings[j].Title
	})
}

// SortDriftEntries sorts drift entries deterministically by severity priority
// (high -> medium -> low) and then field ascending.
func SortDriftEntries(entries []DriftEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		ri := severityRank(entries[i].Severity)
		rj := severityRank(entries[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return entries[i].Field < entries[j].Field
	})
}

// stripControlAndTruncate removes ASCII control characters (\x00-\x1f, \x7f),
// trims surrounding whitespace, and truncates safely at a UTF-8 rune boundary
// within maxBytes.
func stripControlAndTruncate(raw string, maxBytes int) string {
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
	// Truncate on valid UTF-8 rune boundary.
	cut := 0
	for idx := range cleaned {
		if idx > maxBytes {
			break
		}
		cut = idx
	}
	return strings.TrimSpace(cleaned[:cut])
}

// SanitizeCertificateString strips control chars and truncates to 256 UTF-8 bytes.
func SanitizeCertificateString(raw string) string {
	return stripControlAndTruncate(raw, maxCertStringBytes)
}

// SanitizeHeaderValue strips control chars (\x00-\x1f, \x7f) and truncates to 512 UTF-8 bytes.
func SanitizeHeaderValue(raw string) string {
	return stripControlAndTruncate(raw, maxHeaderValueBytes)
}
