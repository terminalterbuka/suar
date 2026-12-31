package probes

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

const (
	// MinHSTSMaxAgeSeconds is the minimum acceptable HSTS max-age (180 days).
	MinHSTSMaxAgeSeconds int64 = 15552000

	headerNameHSTS              = "Strict-Transport-Security"
	headerNameCSP               = "Content-Security-Policy"
	headerNameXFO               = "X-Frame-Options"
	headerNameXCTO              = "X-Content-Type-Options"
	headerNameReferrerPolicy    = "Referrer-Policy"
	headerNamePermissionsPolicy = "Permissions-Policy"
	headerNameServerDisclosure  = "Server / X-Powered-By"
)

var serverVersionPattern = regexp.MustCompile(`(?i)[a-z][a-z0-9._-]{1,}[/ ]\d+(?:\.\d+)*`)

// HeaderEvaluationOptions configures how EvaluateHeaders interprets transport context.
type HeaderEvaluationOptions struct {
	// IsHTTPS indicates whether the inspected HTTP response was received over HTTPS.
	IsHTTPS bool
	// HTTPProbe indicates whether the probe's configured scheme is plain http://.
	HTTPProbe bool
	// HTTPSUpgraded reports whether an http:// probe redirected via 301/308 to https://.
	HTTPSUpgraded bool
}

// EvaluateHeaders inspects ONLY the strict 7-header security allowlist from headers.
// Sensitive headers (Set-Cookie, Authorization, Cookie, Proxy-Authenticate, custom
// headers) are never read, stored, or logged.
func EvaluateHeaders(headers http.Header, opts HeaderEvaluationOptions) (HeaderSummary, []Finding) {
	summary := HeaderSummary{
		Applicable: true,
		Checks:     make([]HeaderCheck, 0, 7),
	}
	findings := make([]Finding, 0)

	if opts.HTTPProbe {
		upgraded := opts.HTTPSUpgraded
		summary.HTTPSUpgraded = &upgraded
		if !upgraded {
			findings = append(findings, Finding{
				Code:        FindingRedirectNoHTTPSUpgrade,
				Category:    FindingCategoryRedirect,
				Severity:    SeverityHigh,
				Title:       "HTTP endpoint does not upgrade to HTTPS",
				Detail:      "HTTP probe did not receive a 301 or 308 redirect to an https:// target.",
				Remediation: "Configure a permanent 301 or 308 redirect from HTTP to HTTPS.",
			})
		}
	}

	// Strict allowlist reads only — never iterate over headers map.
	hstsRaw := firstHeaderJoined(headers, "Strict-Transport-Security")
	cspRaw := firstHeaderJoined(headers, "Content-Security-Policy")
	xfoRaw := firstHeaderJoined(headers, "X-Frame-Options")
	xctoRaw := firstHeaderJoined(headers, "X-Content-Type-Options")
	refRaw := firstHeaderJoined(headers, "Referrer-Policy")
	permRaw := firstHeaderJoined(headers, "Permissions-Policy")
	serverRaw := firstHeaderJoined(headers, "Server")
	poweredRaw := firstHeaderJoined(headers, "X-Powered-By")

	// 1. Strict-Transport-Security
	summary.Checks = append(summary.Checks, evalHSTS(hstsRaw, opts.IsHTTPS, &findings))

	// 2. Content-Security-Policy
	cspCheck, hasFrameAncestors := evalCSP(cspRaw, &findings)
	summary.Checks = append(summary.Checks, cspCheck)

	// 3. X-Frame-Options
	summary.Checks = append(summary.Checks, evalXFO(xfoRaw, hasFrameAncestors, &findings))

	// 4. X-Content-Type-Options
	summary.Checks = append(summary.Checks, evalXCTO(xctoRaw, &findings))

	// 5. Referrer-Policy
	summary.Checks = append(summary.Checks, evalReferrerPolicy(refRaw, &findings))

	// 6. Permissions-Policy
	summary.Checks = append(summary.Checks, evalPermissionsPolicy(permRaw, &findings))

	// 7. Server / X-Powered-By
	summary.Checks = append(summary.Checks, evalServerDisclosure(serverRaw, poweredRaw, &findings))

	SortFindings(findings)
	return summary, findings
}

func firstHeaderJoined(h http.Header, canonicalKey string) string {
	if h == nil {
		return ""
	}
	vals := h.Values(canonicalKey)
	if len(vals) == 0 {
		return ""
	}
	if len(vals) == 1 {
		return SanitizeHeaderValue(vals[0])
	}
	return SanitizeHeaderValue(strings.Join(vals, ", "))
}

func evalHSTS(val string, isHTTPS bool, findings *[]Finding) HeaderCheck {
	if !isHTTPS {
		return HeaderCheck{
			Name:   headerNameHSTS,
			Status: HeaderStatusInfo,
			Value:  val,
			Note:   "HSTS is only enforced on HTTPS responses",
		}
	}
	if val == "" {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersHSTSMissing,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityHigh,
			Title:       "Missing Strict-Transport-Security header",
			Detail:      "HTTPS response does not send a Strict-Transport-Security (HSTS) header.",
			Remediation: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains over HTTPS.",
		})
		return HeaderCheck{
			Name:   headerNameHSTS,
			Status: HeaderStatusFail,
			Note:   "missing on HTTPS response",
		}
	}

	maxAge, ok := parseHSTSMaxAge(val)
	if !ok || maxAge < MinHSTSMaxAgeSeconds {
		note := "invalid HSTS max-age directive"
		detail := "Strict-Transport-Security header has an invalid or missing max-age directive."
		if ok {
			note = fmt.Sprintf("max-age=%d is below 180 days (%d)", maxAge, MinHSTSMaxAgeSeconds)
			detail = fmt.Sprintf("Strict-Transport-Security max-age=%d is below the 180-day minimum (%d).", maxAge, MinHSTSMaxAgeSeconds)
		}
		*findings = append(*findings, Finding{
			Code:        FindingHeadersHSTSWeak,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityMedium,
			Title:       "Weak Strict-Transport-Security header",
			Detail:      detail,
			Remediation: "Set Strict-Transport-Security max-age to at least 15552000 (180 days), ideally 31536000.",
		})
		return HeaderCheck{
			Name:   headerNameHSTS,
			Status: HeaderStatusWarn,
			Value:  val,
			Note:   note,
		}
	}

	return HeaderCheck{
		Name:   headerNameHSTS,
		Status: HeaderStatusPass,
		Value:  val,
	}
}

func parseHSTSMaxAge(val string) (int64, bool) {
	for _, part := range strings.Split(val, ";") {
		directive := strings.TrimSpace(part)
		if directive == "" {
			continue
		}
		eq := strings.IndexByte(directive, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(directive[:eq]))
		if key != "max-age" {
			continue
		}
		rawNum := strings.TrimSpace(directive[eq+1:])
		if len(rawNum) >= 2 && rawNum[0] == '"' && rawNum[len(rawNum)-1] == '"' {
			rawNum = rawNum[1 : len(rawNum)-1]
		}
		if rawNum == "" {
			return 0, false
		}
		for i := 0; i < len(rawNum); i++ {
			if rawNum[i] < '0' || rawNum[i] > '9' {
				return 0, false
			}
		}
		n, err := strconv.ParseInt(rawNum, 10, 64)
		if err != nil || n < 0 {
			return 0, false
		}
		return n, true
	}
	return 0, false
}

func evalCSP(val string, findings *[]Finding) (HeaderCheck, bool) {
	if val == "" {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersCSPMissing,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityMedium,
			Title:       "Missing Content-Security-Policy header",
			Detail:      "Response does not include a Content-Security-Policy header.",
			Remediation: "Define a Content-Security-Policy restricting script, object, and frame sources.",
		})
		return HeaderCheck{
			Name:   headerNameCSP,
			Status: HeaderStatusFail,
			Note:   "missing",
		}, false
	}

	hasFrameAncestors := false
	hasUnsafe := false
	for _, rawDir := range strings.Split(val, ";") {
		tokens := strings.Fields(strings.ToLower(strings.TrimSpace(rawDir)))
		if len(tokens) == 0 {
			continue
		}
		name := tokens[0]
		if name == "frame-ancestors" && len(tokens) > 1 {
			hasFrameAncestors = true
		}
		if name == "default-src" || name == "script-src" {
			for _, tok := range tokens[1:] {
				if tok == "'unsafe-inline'" || tok == "'unsafe-eval'" {
					hasUnsafe = true
				}
			}
		}
	}

	if hasUnsafe {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersCSPUnsafe,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityLow,
			Title:       "Content-Security-Policy permits unsafe script execution",
			Detail:      "CSP default-src or script-src contains 'unsafe-inline' or 'unsafe-eval'.",
			Remediation: "Replace 'unsafe-inline' and 'unsafe-eval' with cryptographic nonces or hashes.",
		})
		return HeaderCheck{
			Name:   headerNameCSP,
			Status: HeaderStatusWarn,
			Value:  val,
			Note:   "default-src or script-src contains unsafe-inline/unsafe-eval",
		}, hasFrameAncestors
	}

	return HeaderCheck{
		Name:   headerNameCSP,
		Status: HeaderStatusPass,
		Value:  val,
	}, hasFrameAncestors
}

func evalXFO(val string, hasCSPFrameAncestors bool, findings *[]Finding) HeaderCheck {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if upper == "DENY" || upper == "SAMEORIGIN" {
		return HeaderCheck{
			Name:   headerNameXFO,
			Status: HeaderStatusPass,
			Value:  val,
		}
	}
	if hasCSPFrameAncestors {
		return HeaderCheck{
			Name:   headerNameXFO,
			Status: HeaderStatusPass,
			Value:  val,
			Note:   "clickjacking protection provided by CSP frame-ancestors",
		}
	}
	*findings = append(*findings, Finding{
		Code:        FindingHeadersXFOMissing,
		Category:    FindingCategoryHeaders,
		Severity:    SeverityMedium,
		Title:       "Missing clickjacking protection",
		Detail:      "Neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors is configured.",
		Remediation: "Send X-Frame-Options: DENY (or SAMEORIGIN) or set CSP frame-ancestors.",
	})
	return HeaderCheck{
		Name:   headerNameXFO,
		Status: HeaderStatusFail,
		Value:  val,
		Note:   "must be DENY or SAMEORIGIN (or set CSP frame-ancestors)",
	}
}

func evalXCTO(val string, findings *[]Finding) HeaderCheck {
	if strings.EqualFold(strings.TrimSpace(val), "nosniff") {
		return HeaderCheck{
			Name:   headerNameXCTO,
			Status: HeaderStatusPass,
			Value:  val,
		}
	}
	*findings = append(*findings, Finding{
		Code:        FindingHeadersXCTOMissing,
		Category:    FindingCategoryHeaders,
		Severity:    SeverityLow,
		Title:       "Missing or invalid X-Content-Type-Options header",
		Detail:      "Response does not set X-Content-Type-Options: nosniff.",
		Remediation: "Send X-Content-Type-Options: nosniff on all HTTP responses.",
	})
	return HeaderCheck{
		Name:   headerNameXCTO,
		Status: HeaderStatusFail,
		Value:  val,
		Note:   "expected nosniff",
	}
}

func evalReferrerPolicy(val string, findings *[]Finding) HeaderCheck {
	if val == "" {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersReferrerPolicyWeak,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityLow,
			Title:       "Missing Referrer-Policy header",
			Detail:      "Response does not define a Referrer-Policy header.",
			Remediation: "Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
		})
		return HeaderCheck{
			Name:   headerNameReferrerPolicy,
			Status: HeaderStatusFail,
			Note:   "missing",
		}
	}

	isUnsafe := false
	for _, tok := range strings.Split(val, ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "unsafe-url") {
			isUnsafe = true
			break
		}
	}
	if isUnsafe {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersReferrerPolicyWeak,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityLow,
			Title:       "Weak Referrer-Policy header",
			Detail:      "Referrer-Policy uses unsafe-url, leaking full URLs across origins.",
			Remediation: "Replace unsafe-url with strict-origin-when-cross-origin or no-referrer.",
		})
		return HeaderCheck{
			Name:   headerNameReferrerPolicy,
			Status: HeaderStatusWarn,
			Value:  val,
			Note:   "unsafe-url leaks full URLs",
		}
	}

	return HeaderCheck{
		Name:   headerNameReferrerPolicy,
		Status: HeaderStatusPass,
		Value:  val,
	}
}

func evalPermissionsPolicy(val string, findings *[]Finding) HeaderCheck {
	if val == "" {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersPermissionsMissing,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityInfo,
			Title:       "Permissions-Policy header not set",
			Detail:      "Response does not restrict browser feature APIs via Permissions-Policy.",
			Remediation: "Consider adding a Permissions-Policy header disabling unused browser features.",
		})
		return HeaderCheck{
			Name:   headerNamePermissionsPolicy,
			Status: HeaderStatusInfo,
			Note:   "not configured",
		}
	}
	return HeaderCheck{
		Name:   headerNamePermissionsPolicy,
		Status: HeaderStatusPass,
		Value:  val,
	}
}

func evalServerDisclosure(serverVal, poweredVal string, findings *[]Finding) HeaderCheck {
	parts := make([]string, 0, 2)
	if serverVal != "" {
		parts = append(parts, "Server: "+serverVal)
	}
	if poweredVal != "" {
		parts = append(parts, "X-Powered-By: "+poweredVal)
	}
	combined := SanitizeHeaderValue(strings.Join(parts, "; "))

	if serverVersionPattern.MatchString(serverVal) || serverVersionPattern.MatchString(poweredVal) {
		*findings = append(*findings, Finding{
			Code:        FindingHeadersServerVersionDisclos,
			Category:    FindingCategoryHeaders,
			Severity:    SeverityInfo,
			Title:       "Server or runtime version disclosed in headers",
			Detail:      fmt.Sprintf("Response discloses specific software version information (%s).", combined),
			Remediation: "Disable version banners (e.g. nginx server_tokens off, remove X-Powered-By).",
		})
		return HeaderCheck{
			Name:   headerNameServerDisclosure,
			Status: HeaderStatusInfo,
			Value:  combined,
			Note:   "discloses specific software version",
		}
	}
	return HeaderCheck{
		Name:   headerNameServerDisclosure,
		Status: HeaderStatusPass,
		Value:  combined,
	}
}
