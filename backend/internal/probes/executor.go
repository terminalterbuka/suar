package probes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"suar/internal/database"
)

const (
	// Probe status values matching endpoint_probes / endpoint_probe_results CHECK constraints.
	StatusUp       = "up"
	StatusDegraded = "degraded"
	StatusDown     = "down"

	maxSANEntries = 64
)

// MaintenanceChecker reports whether a probe is covered by an active
// SLA-excluding maintenance window at timestamp at.
type MaintenanceChecker interface {
	IsProbeInMaintenance(ctx context.Context, serverID, groupID *int64, at time.Time) (bool, error)
}

// Executor runs individual HTTP, HTTPS, TLS, and TCP endpoint probes through
// an SSRF-safe dialer and classifies status, latency, and TLS metadata.
type Executor struct {
	Dialer      *SafeDialer
	RootCAs     *x509.CertPool
	Now         func() time.Time
	Maintenance MaintenanceChecker
	Log         *slog.Logger
}

// NewExecutor builds an Executor backed by dialer (or default SafeDialer when nil).
func NewExecutor(dialer *SafeDialer) *Executor {
	if dialer == nil {
		dialer = NewSafeDialer(nil)
	}
	return &Executor{
		Dialer: dialer,
		Now:    time.Now,
	}
}

func (e *Executor) clock() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Executor) safeDialer() *SafeDialer {
	if e != nil && e.Dialer != nil {
		return e.Dialer
	}
	return NewSafeDialer(nil)
}

func (e *Executor) probeTimeout(p database.EndpointProbe) time.Duration {
	if p.TimeoutMS <= 0 {
		return 5 * time.Second
	}
	return time.Duration(p.TimeoutMS) * time.Millisecond
}

// ProbeSecurityObservation captures passive TLS connection state, redirect
// upgrade status, and strictly allowlisted security headers from a single main
// probe execution (zero extra HTTP RTT).
type ProbeSecurityObservation struct {
	Captured      bool
	TLSState      *tls.ConnectionState
	TLSVerifyErr  error
	Headers       http.Header
	FinalIsHTTPS  bool
	HTTPProbe     bool
	HTTPSUpgraded bool
}

// Execute runs one probe and returns a structured EndpointProbeResult.
func (e *Executor) Execute(ctx context.Context, p database.EndpointProbe) database.EndpointProbeResult {
	res, _ := e.ExecuteWithObservation(ctx, p)
	return res
}

// ExecuteWithObservation runs one probe and returns both the availability result
// and any passively observed security audit telemetry (without issuing an extra
// HTTP request).
func (e *Executor) ExecuteWithObservation(ctx context.Context, p database.EndpointProbe) (database.EndpointProbeResult, ProbeSecurityObservation) {
	checkedAt := e.clock()
	timeout := e.probeTimeout(p)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var res database.EndpointProbeResult
	var obs ProbeSecurityObservation
	switch p.ProbeType {
	case "tcp":
		res = e.execTCP(runCtx, p)
	case "tls":
		res, obs = e.execTLS(runCtx, p, checkedAt)
	case "http", "https":
		res, obs = e.execHTTP(runCtx, p, checkedAt)
	default:
		res = database.EndpointProbeResult{
			Status:       StatusDown,
			ErrorCode:    "invalid_target",
			ErrorMessage: fmt.Sprintf("unsupported probe type %q", p.ProbeType),
		}
	}

	res.ProbeID = p.ID
	res.CheckedAt = checkedAt
	res.LatencyMS = int(time.Since(start).Milliseconds())
	if res.LatencyMS < 0 {
		res.LatencyMS = 0
	}
	if res.TLSSANs == nil {
		res.TLSSANs = []string{}
	}
	if e != nil && e.Maintenance != nil {
		inMaint, err := e.Maintenance.IsProbeInMaintenance(ctx, p.ServerID, p.GroupID, checkedAt)
		if err != nil {
			if ctx.Err() == nil {
				log := e.Log
				if log == nil {
					log = slog.Default()
				}
				log.WarnContext(ctx, "endpoint probe maintenance check failed", "probe_id", p.ID, "error", err)
			}
		} else {
			res.InMaintenance = inMaint
		}
	}
	return res, obs
}

func (e *Executor) execTCP(ctx context.Context, p database.EndpointProbe) database.EndpointProbeResult {
	host, port, err := ValidateHostPortTarget(p.Target)
	if err != nil {
		return failureResult(err)
	}
	conn, err := e.safeDialer().DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return failureResult(err)
	}
	_ = conn.Close()
	return database.EndpointProbeResult{Status: StatusUp}
}

func isSecurityAuditActive(mode string) bool {
	return mode == string(SecurityAuditModePassive) || mode == string(SecurityAuditModeFull)
}

func extractAllowlistedHeaders(h http.Header) http.Header {
	out := make(http.Header, 8)
	if h == nil {
		return out
	}
	for _, key := range []string{
		"Strict-Transport-Security",
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
		"Permissions-Policy",
		"Server",
		"X-Powered-By",
	} {
		vals := h.Values(key)
		if len(vals) > 0 {
			copied := make([]string, len(vals))
			copy(copied, vals)
			out[key] = copied
		}
	}
	return out
}

func (e *Executor) execTLS(ctx context.Context, p database.EndpointProbe, now time.Time) (database.EndpointProbeResult, ProbeSecurityObservation) {
	host, port, err := ValidateHostPortTarget(p.Target)
	if err != nil {
		return failureResult(err), ProbeSecurityObservation{}
	}
	serverName := strings.TrimSpace(p.SNIServerName)
	if serverName == "" {
		serverName = host
	}
	addr := net.JoinHostPort(host, port)
	auditEnabled := isSecurityAuditActive(p.SecurityAuditMode)

	state, err := e.dialTLSState(ctx, addr, serverName, !p.TLSVerify, auditEnabled)
	if err == nil && state != nil && len(state.PeerCertificates) > 0 {
		res := database.EndpointProbeResult{Status: StatusUp}
		populateCertMetadata(&res, state.PeerCertificates[0], now)
		applyTLSExpiryPolicy(&res, p)
		var obs ProbeSecurityObservation
		if auditEnabled {
			cs := *state
			obs = ProbeSecurityObservation{
				Captured:     true,
				TLSState:     &cs,
				FinalIsHTTPS: true,
			}
		}
		return res, obs
	}

	res := failureResult(err)
	var obs ProbeSecurityObservation
	if shouldFallbackTLS(p.TLSVerify, err) {
		if fbState, fbErr := e.dialTLSState(ctx, addr, serverName, true, true); fbErr == nil && fbState != nil && len(fbState.PeerCertificates) > 0 {
			populateCertMetadata(&res, fbState.PeerCertificates[0], now)
			if auditEnabled {
				cs := *fbState
				obs = ProbeSecurityObservation{
					Captured:     true,
					TLSState:     &cs,
					TLSVerifyErr: err,
					FinalIsHTTPS: true,
				}
			}
		}
	}
	return res, obs
}

func (e *Executor) execHTTP(ctx context.Context, p database.EndpointProbe, now time.Time) (database.EndpointProbeResult, ProbeSecurityObservation) {
	u, err := ValidateHTTPTargetURL(p.Target)
	if err != nil {
		return failureResult(err), ProbeSecurityObservation{}
	}
	scheme := strings.ToLower(u.Scheme)
	if p.ProbeType == "https" && scheme != "https" {
		return database.EndpointProbeResult{
			Status:       StatusDown,
			ErrorCode:    "invalid_target",
			ErrorMessage: "https probe target must use https:// scheme",
		}, ProbeSecurityObservation{}
	}

	auditEnabled := isSecurityAuditActive(p.SecurityAuditMode)
	serverName := strings.TrimSpace(p.SNIServerName)
	if serverName == "" {
		serverName = u.Hostname()
	}
	minVersion := uint16(tls.VersionTLS12)
	if auditEnabled {
		minVersion = tls.VersionTLS10
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		RootCAs:            e.RootCAs,
		Time:               e.Now,
		InsecureSkipVerify: !p.TLSVerify, //nolint:gosec // Operator-configured tls_verify=false probe option.
		MinVersion:         minVersion,
	}

	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       e.safeDialer().DialContext,
		DisableKeepAlives: true,
		TLSClientConfig:   tlsCfg,
	}
	defer transport.CloseIdleConnections()

	baseCheckRedirect := SafeCheckRedirect(p.FollowRedirects)
	httpsUpgraded := false
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) == 1 && req.Response != nil &&
				strings.EqualFold(via[0].URL.Scheme, "http") &&
				strings.EqualFold(req.URL.Scheme, "https") &&
				(req.Response.StatusCode == http.StatusMovedPermanently ||
					req.Response.StatusCode == http.StatusPermanentRedirect) {
				httpsUpgraded = true
			}
			return baseCheckRedirect(req, via)
		},
	}

	method := p.HTTPMethod
	if method != http.MethodHead {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return failureResult(err), ProbeSecurityObservation{}
	}

	resp, err := client.Do(req)
	if err != nil {
		res := failureResult(err)
		var obs ProbeSecurityObservation
		if scheme == "https" && shouldFallbackTLS(p.TLSVerify, err) {
			port := u.Port()
			if port == "" {
				port = "443"
			}
			addr := net.JoinHostPort(u.Hostname(), port)
			if fbState, fbErr := e.dialTLSState(ctx, addr, serverName, true, true); fbErr == nil && fbState != nil && len(fbState.PeerCertificates) > 0 {
				populateCertMetadata(&res, fbState.PeerCertificates[0], now)
				if auditEnabled {
					cs := *fbState
					obs = ProbeSecurityObservation{
						Captured:     true,
						TLSState:     &cs,
						TLSVerifyErr: err,
						FinalIsHTTPS: true,
					}
				}
			}
		}
		return res, obs
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxResponseBytes))

	statusCode := resp.StatusCode
	res := database.EndpointProbeResult{
		Status:     StatusUp,
		HTTPStatus: &statusCode,
	}

	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		populateCertMetadata(&res, resp.TLS.PeerCertificates[0], now)
	}

	var obs ProbeSecurityObservation
	if auditEnabled {
		if !httpsUpgraded && p.ProbeType == ProbeTypeHTTP &&
			(statusCode == http.StatusMovedPermanently || statusCode == http.StatusPermanentRedirect) {
			if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
				if parsedLoc, parseErr := url.Parse(loc); parseErr == nil {
					resolved := u.ResolveReference(parsedLoc)
					if strings.EqualFold(resolved.Scheme, "https") {
						httpsUpgraded = true
					}
				}
			}
		}
		finalIsHTTPS := resp.TLS != nil || (resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Scheme, "https"))
		obs = ProbeSecurityObservation{
			Captured:      true,
			Headers:       extractAllowlistedHeaders(resp.Header),
			FinalIsHTTPS:  finalIsHTTPS,
			HTTPProbe:     p.ProbeType == ProbeTypeHTTP,
			HTTPSUpgraded: httpsUpgraded,
		}
		if resp.TLS != nil {
			cs := *resp.TLS
			obs.TLSState = &cs
		}
	}

	if statusCode < p.ExpectedStatusMin || statusCode > p.ExpectedStatusMax {
		res.Status = StatusDown
		res.ErrorCode = "http_status_mismatch"
		res.ErrorMessage = fmt.Sprintf("HTTP status %d outside expected range %d-%d", statusCode, p.ExpectedStatusMin, p.ExpectedStatusMax)
		return res, obs
	}

	if res.TLSNotAfter != nil {
		applyTLSExpiryPolicy(&res, p)
	}
	return res, obs
}

func (e *Executor) dialTLSState(ctx context.Context, addr, serverName string, insecureSkipVerify, allowLegacy bool) (*tls.ConnectionState, error) {
	rawConn, err := e.safeDialer().DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	minVersion := uint16(tls.VersionTLS12)
	if insecureSkipVerify || allowLegacy {
		minVersion = tls.VersionTLS10
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         serverName,
		RootCAs:            e.RootCAs,
		Time:               e.Now,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Fallback metadata inspection or explicit tls_verify=false.
		MinVersion:         minVersion,
	})
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, errors.New("server presented no TLS certificates")
	}
	return &state, nil
}

func populateCertMetadata(res *database.EndpointProbeResult, leaf *x509.Certificate, now time.Time) {
	nb := leaf.NotBefore.UTC()
	na := leaf.NotAfter.UTC()
	days := int(math.Floor(na.Sub(now.UTC()).Hours() / 24))
	res.TLSNotBefore = &nb
	res.TLSNotAfter = &na
	res.TLSDaysRemaining = &days
	res.TLSIssuer = certName(leaf.Issuer.CommonName, leaf.Issuer.String())
	res.TLSSubject = certName(leaf.Subject.CommonName, leaf.Subject.String())
	res.TLSSANs = extractSANs(leaf)
}

func applyTLSExpiryPolicy(res *database.EndpointProbeResult, p database.EndpointProbe) {
	if res.TLSDaysRemaining == nil {
		return
	}
	days := *res.TLSDaysRemaining
	if days < 0 || (res.TLSNotAfter != nil && !res.TLSNotAfter.After(res.CheckedAt) && !res.CheckedAt.IsZero()) {
		res.Status = StatusDown
		res.ErrorCode = "tls_cert_expired"
		res.ErrorMessage = "TLS certificate has expired"
		return
	}
	if days <= p.TLSCritDays {
		res.Status = StatusDegraded
		res.ErrorCode = "tls_expiring_critical"
		res.ErrorMessage = fmt.Sprintf("TLS certificate expires in %d days (critical threshold %d)", days, p.TLSCritDays)
		return
	}
	if days <= p.TLSWarnDays {
		res.Status = StatusDegraded
		res.ErrorCode = "tls_expiring_warning"
		res.ErrorMessage = fmt.Sprintf("TLS certificate expires in %d days (warning threshold %d)", days, p.TLSWarnDays)
	}
}

func certName(cn, full string) string {
	if v := strings.TrimSpace(cn); v != "" {
		return v
	}
	return strings.TrimSpace(full)
}

func extractSANs(leaf *x509.Certificate) []string {
	seen := make(map[string]struct{}, len(leaf.DNSNames)+len(leaf.IPAddresses))
	out := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || len(out) >= maxSANEntries {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	for _, d := range leaf.DNSNames {
		add(d)
	}
	for _, ip := range leaf.IPAddresses {
		add(ip.String())
	}
	return out
}

func shouldFallbackTLS(tlsVerify bool, err error) bool {
	if !tlsVerify || err == nil {
		return false
	}
	if errors.Is(err, ErrIPBlocked) || errors.Is(err, ErrInvalidTarget) || errors.Is(err, ErrNoResolvedIPs) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	var certInvalid x509.CertificateInvalidError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	return errors.As(err, &certInvalid) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &recErr) ||
		strings.Contains(strings.ToLower(err.Error()), "x509:") ||
		strings.Contains(strings.ToLower(err.Error()), "tls:")
}

func failureResult(err error) database.EndpointProbeResult {
	code, msg := classifyProbeError(err)
	return database.EndpointProbeResult{
		Status:       StatusDown,
		ErrorCode:    code,
		ErrorMessage: msg,
	}
}

func classifyProbeError(err error) (code, msg string) {
	if err == nil {
		return "connect_failed", "probe failed"
	}
	var certInvalid x509.CertificateInvalidError
	var unknownAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var dnsErr *net.DNSError
	var netErr net.Error

	switch {
	case errors.Is(err, ErrIPBlocked):
		return "ssrf_blocked", sanitizeMsg(err.Error()) + " (private/CGNAT ranges can be opted in via SUAR_PROBE_ALLOWED_CIDRS; loopback and link-local remain blocked)"
	case errors.Is(err, ErrInvalidTarget):
		return "invalid_target", sanitizeMsg(err.Error())
	case errors.Is(err, ErrTooManyRedirects):
		return "too_many_redirects", fmt.Sprintf("exceeded redirect limit (%d)", MaxRedirects)
	case errors.Is(err, ErrNoResolvedIPs), errors.As(err, &dnsErr):
		return "dns_failed", sanitizeMsg(err.Error())
	case errors.As(err, &certInvalid):
		if certInvalid.Reason == x509.Expired {
			return "tls_cert_expired", "TLS certificate has expired"
		}
		return "tls_handshake_failed", sanitizeMsg(err.Error())
	case errors.As(err, &unknownAuth):
		return "tls_untrusted", "TLS certificate signed by untrusted authority"
	case errors.As(err, &hostErr):
		return "tls_hostname_mismatch", "TLS certificate hostname mismatch"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout", "probe timed out"
	case strings.Contains(strings.ToLower(err.Error()), "tls:"):
		return "tls_handshake_failed", sanitizeMsg(err.Error())
	default:
		return "connect_failed", sanitizeMsg(err.Error())
	}
}

func sanitizeMsg(raw string) string {
	clean := strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return ' '
		}
		return r
	}, strings.TrimSpace(raw))
	runes := []rune(clean)
	if len(runes) > 280 {
		return string(runes[:280])
	}
	return clean
}
