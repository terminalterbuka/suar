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

// Execute runs one probe and returns a structured EndpointProbeResult.
func (e *Executor) Execute(ctx context.Context, p database.EndpointProbe) database.EndpointProbeResult {
	checkedAt := e.clock()
	timeout := e.probeTimeout(p)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	var res database.EndpointProbeResult
	switch p.ProbeType {
	case "tcp":
		res = e.execTCP(runCtx, p)
	case "tls":
		res = e.execTLS(runCtx, p, checkedAt)
	case "http", "https":
		res = e.execHTTP(runCtx, p, checkedAt)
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
	return res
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

func (e *Executor) execTLS(ctx context.Context, p database.EndpointProbe, now time.Time) database.EndpointProbeResult {
	host, port, err := ValidateHostPortTarget(p.Target)
	if err != nil {
		return failureResult(err)
	}
	serverName := strings.TrimSpace(p.SNIServerName)
	if serverName == "" {
		serverName = host
	}
	addr := net.JoinHostPort(host, port)

	leaf, err := e.dialTLSLeaf(ctx, addr, serverName, !p.TLSVerify)
	if err == nil && leaf != nil {
		res := database.EndpointProbeResult{Status: StatusUp}
		populateCertMetadata(&res, leaf, now)
		applyTLSExpiryPolicy(&res, p)
		return res
	}

	res := failureResult(err)
	if shouldFallbackTLS(p.TLSVerify, err) {
		if fbLeaf, fbErr := e.dialTLSLeaf(ctx, addr, serverName, true); fbErr == nil && fbLeaf != nil {
			populateCertMetadata(&res, fbLeaf, now)
		}
	}
	return res
}

func (e *Executor) execHTTP(ctx context.Context, p database.EndpointProbe, now time.Time) database.EndpointProbeResult {
	u, err := ValidateHTTPTargetURL(p.Target)
	if err != nil {
		return failureResult(err)
	}
	scheme := strings.ToLower(u.Scheme)
	if p.ProbeType == "https" && scheme != "https" {
		return database.EndpointProbeResult{
			Status:       StatusDown,
			ErrorCode:    "invalid_target",
			ErrorMessage: "https probe target must use https:// scheme",
		}
	}

	serverName := strings.TrimSpace(p.SNIServerName)
	if serverName == "" {
		serverName = u.Hostname()
	}
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		RootCAs:            e.RootCAs,
		Time:               e.Now,
		InsecureSkipVerify: !p.TLSVerify, //nolint:gosec // Operator-configured tls_verify=false probe option.
		MinVersion:         tls.VersionTLS12,
	}

	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       e.safeDialer().DialContext,
		DisableKeepAlives: true,
		TLSClientConfig:   tlsCfg,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport:     transport,
		CheckRedirect: SafeCheckRedirect(p.FollowRedirects),
	}

	method := p.HTTPMethod
	if method != http.MethodHead {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return failureResult(err)
	}

	resp, err := client.Do(req)
	if err != nil {
		res := failureResult(err)
		if scheme == "https" && shouldFallbackTLS(p.TLSVerify, err) {
			port := u.Port()
			if port == "" {
				port = "443"
			}
			addr := net.JoinHostPort(u.Hostname(), port)
			if fbLeaf, fbErr := e.dialTLSLeaf(ctx, addr, serverName, true); fbErr == nil && fbLeaf != nil {
				populateCertMetadata(&res, fbLeaf, now)
			}
		}
		return res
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

	if statusCode < p.ExpectedStatusMin || statusCode > p.ExpectedStatusMax {
		res.Status = StatusDown
		res.ErrorCode = "http_status_mismatch"
		res.ErrorMessage = fmt.Sprintf("HTTP status %d outside expected range %d-%d", statusCode, p.ExpectedStatusMin, p.ExpectedStatusMax)
		return res
	}

	if res.TLSNotAfter != nil {
		applyTLSExpiryPolicy(&res, p)
	}
	return res
}

func (e *Executor) dialTLSLeaf(ctx context.Context, addr, serverName string, insecureSkipVerify bool) (*x509.Certificate, error) {
	rawConn, err := e.safeDialer().DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	minVersion := uint16(tls.VersionTLS12)
	if insecureSkipVerify {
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
	return state.PeerCertificates[0], nil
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
