package probes

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// SecurityAuditorOptions configures the standalone probe security audit engine.
type SecurityAuditorOptions struct {
	// Policy optionally reuses the existing CIDR opt-in policy (SUAR_PROBE_ALLOWED_CIDRS).
	Policy *IPPolicy
	// AllowPrivateIPs allows RFC1918/ULA/CGNAT targets when true. Immutable deny
	// ranges (loopback, link-local/metadata, unspecified, multicast, broadcast)
	// remain unconditionally blocked.
	AllowPrivateIPs bool
	// RootCAs optionally overrides system root CAs for TLS verification.
	RootCAs *x509.CertPool
	// Now optionally overrides the clock for deterministic testing.
	Now func() time.Time
	// DialContext optionally overrides the underlying dialer (e.g. for unit tests).
	// When nil, NewSecurityDialer with dial-time SSRF Control is always used.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// LegacyProber optionally overrides the active TLS 1.0/1.1 prober.
	LegacyProber *LegacyTLSProber
}

// SecurityAuditRequest describes a single security audit execution against a probe target.
type SecurityAuditRequest struct {
	ProbeID           int64
	ProbeType         string
	Target            string
	SNIServerName     string
	TLSVerify         bool
	Timeout           time.Duration
	Mode              SecurityAuditMode
	Manual            bool
	LastLegacyCheckAt *time.Time
	PreviousSnapshot  *ProbeSecuritySnapshot
}

// SecurityAuditResult bundles the computed snapshot and whether an active legacy
// TLS 1.0/1.1 check was performed during this audit.
type SecurityAuditResult struct {
	Snapshot           ProbeSecuritySnapshot
	LegacyTLSCheckedAt *time.Time
}

// SecurityAuditor orchestrates passive TLS/header inspection, bounded active
// legacy TLS 1.0/1.1 probing, deterministic scoring, and drift detection.
type SecurityAuditor struct {
	policy          *IPPolicy
	allowPrivateIPs bool
	rootCAs         *x509.CertPool
	now             func() time.Time
	dialContext     func(ctx context.Context, network, address string) (net.Conn, error)
	legacyProber    *LegacyTLSProber
}

// NewSecurityAuditor constructs a SecurityAuditor with SSRF guardrails enabled by default.
func NewSecurityAuditor(opts SecurityAuditorOptions) *SecurityAuditor {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	prober := opts.LegacyProber
	if prober == nil {
		prober = &LegacyTLSProber{
			Policy:          opts.Policy,
			AllowPrivateIPs: opts.AllowPrivateIPs,
			Timeout:         LegacyTLSHandshakeTimeout,
			DialContext:     opts.DialContext,
			Sem:             defaultLegacyTLSSem,
		}
	}
	return &SecurityAuditor{
		policy:          opts.Policy,
		allowPrivateIPs: opts.AllowPrivateIPs,
		rootCAs:         opts.RootCAs,
		now:             nowFn,
		dialContext:     opts.DialContext,
		legacyProber:    prober,
	}
}

func (a *SecurityAuditor) dialFunc(timeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	if a.dialContext != nil {
		return a.dialContext
	}
	return NewSecurityDialer(SecurityDialerOptions{
		Policy:          a.policy,
		AllowPrivateIPs: a.allowPrivateIPs,
		Timeout:         timeout,
	}).DialContext
}

// Audit executes a security audit according to req.Mode ("passive" or "full").
func (a *SecurityAuditor) Audit(ctx context.Context, req SecurityAuditRequest) (SecurityAuditResult, error) {
	if err := ValidateSecurityAuditMode(req.ProbeType, req.Mode); err != nil {
		return SecurityAuditResult{}, err
	}
	if req.Mode == SecurityAuditModeOff {
		return SecurityAuditResult{}, fmt.Errorf("%w: cannot audit when mode is off", ErrInvalidSecurityAuditMode)
	}

	now := a.now().UTC()
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultAuditDialTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		tlsSummary         TLSSummary
		headerSummary      HeaderSummary
		findings           []Finding
		legacyTLSCheckedAt *time.Time
		err                error
	)

	pt := strings.ToLower(strings.TrimSpace(req.ProbeType))
	switch pt {
	case ProbeTypeTLS:
		tlsSummary, findings, legacyTLSCheckedAt, err = a.auditTLS(runCtx, req, now, timeout)
		if err != nil {
			return SecurityAuditResult{}, err
		}
		headerSummary = HeaderSummary{Applicable: false, Checks: []HeaderCheck{}}
	case ProbeTypeHTTP, ProbeTypeHTTPS:
		tlsSummary, headerSummary, findings, legacyTLSCheckedAt, err = a.auditHTTP(runCtx, req, now, timeout)
		if err != nil {
			return SecurityAuditResult{}, err
		}
	default:
		return SecurityAuditResult{}, fmt.Errorf("%w: unsupported probe type %q", ErrInvalidSecurityAuditMode, req.ProbeType)
	}

	SortFindings(findings)
	score, grade := ScoreFindings(findings)

	snap := ProbeSecuritySnapshot{
		ProbeID:       req.ProbeID,
		Grade:         grade,
		Score:         score,
		TLSSummary:    tlsSummary,
		HeaderSummary: headerSummary,
		Findings:      findings,
		AuditedAt:     now,
		UpdatedAt:     now,
	}
	if err := ApplyBaselineAndDrift(req.PreviousSnapshot, &snap); err != nil {
		return SecurityAuditResult{}, err
	}

	return SecurityAuditResult{
		Snapshot:           snap,
		LegacyTLSCheckedAt: legacyTLSCheckedAt,
	}, nil
}

func (a *SecurityAuditor) auditTLS(
	ctx context.Context,
	req SecurityAuditRequest,
	now time.Time,
	timeout time.Duration,
) (TLSSummary, []Finding, *time.Time, error) {
	host, port, err := ValidateHostPortTarget(req.Target)
	if err != nil {
		return TLSSummary{}, nil, nil, err
	}
	serverName := strings.TrimSpace(req.SNIServerName)
	if serverName == "" {
		serverName = host
	}
	addr := net.JoinHostPort(host, port)

	state, verifyErr, dialErr := a.dialTLSState(ctx, addr, serverName, !req.TLSVerify, timeout)
	if dialErr != nil {
		return TLSSummary{}, nil, nil, dialErr
	}

	legacyRes, legacyCheckedAt, err := a.maybeRunLegacyCheck(ctx, req, addr, serverName, now)
	if err != nil {
		return TLSSummary{}, nil, nil, err
	}

	summary, findings := EvaluateTLS(TLSInspectionInput{
		State:               state,
		VerifyErr:           verifyErr,
		VerificationSkipped: !req.TLSVerify,
		Now:                 now,
		LegacyCheck:         legacyRes,
	})
	return summary, findings, legacyCheckedAt, nil
}

func (a *SecurityAuditor) auditHTTP(
	ctx context.Context,
	req SecurityAuditRequest,
	now time.Time,
	timeout time.Duration,
) (TLSSummary, HeaderSummary, []Finding, *time.Time, error) {
	u, err := ValidateHTTPTargetURL(req.Target)
	if err != nil {
		return TLSSummary{}, HeaderSummary{}, nil, nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	isHTTPSProbe := strings.EqualFold(req.ProbeType, ProbeTypeHTTPS)
	if isHTTPSProbe && scheme != "https" {
		return TLSSummary{}, HeaderSummary{}, nil, nil, fmt.Errorf("%w: https probe target must use https:// scheme", ErrInvalidTarget)
	}

	serverName := strings.TrimSpace(req.SNIServerName)
	if serverName == "" {
		serverName = u.Hostname()
	}

	resp, httpsUpgraded, verifyErr, err := a.doAuditHTTPRequest(ctx, u.String(), serverName, !req.TLSVerify, timeout)
	if err != nil {
		return TLSSummary{}, HeaderSummary{}, nil, nil, err
	}
	defer func() { _ = DrainLimitedBody(resp.Body, MaxAuditResponseBytes) }()

	finalIsHTTPS := resp.TLS != nil || (resp.Request != nil && resp.Request.URL != nil && strings.EqualFold(resp.Request.URL.Scheme, "https"))

	findings := make([]Finding, 0)
	var tlsSummary TLSSummary
	var legacyCheckedAt *time.Time

	if finalIsHTTPS || isHTTPSProbe {
		var state *tls.ConnectionState
		if resp.TLS != nil {
			cs := *resp.TLS
			state = &cs
		}

		var legacyRes *LegacyTLSCheckResult
		if isHTTPSProbe {
			port := u.Port()
			if port == "" {
				port = "443"
			}
			addr := net.JoinHostPort(u.Hostname(), port)
			legacyRes, legacyCheckedAt, err = a.maybeRunLegacyCheck(ctx, req, addr, serverName, now)
			if err != nil {
				return TLSSummary{}, HeaderSummary{}, nil, nil, err
			}
		}

		var tlsFindings []Finding
		tlsSummary, tlsFindings = EvaluateTLS(TLSInspectionInput{
			State:               state,
			VerifyErr:           verifyErr,
			VerificationSkipped: !req.TLSVerify,
			Now:                 now,
			LegacyCheck:         legacyRes,
		})
		findings = append(findings, tlsFindings...)
	}

	headerSummary, headerFindings := EvaluateHeaders(resp.Header, HeaderEvaluationOptions{
		IsHTTPS:       finalIsHTTPS,
		HTTPProbe:     strings.EqualFold(req.ProbeType, ProbeTypeHTTP),
		HTTPSUpgraded: httpsUpgraded,
	})
	findings = append(findings, headerFindings...)

	return tlsSummary, headerSummary, findings, legacyCheckedAt, nil
}

func (a *SecurityAuditor) maybeRunLegacyCheck(
	ctx context.Context,
	req SecurityAuditRequest,
	addr string,
	serverName string,
	now time.Time,
) (*LegacyTLSCheckResult, *time.Time, error) {
	if req.Mode != SecurityAuditModeFull {
		return nil, nil, nil
	}
	if !ShouldRunLegacyTLSCheck(req.LastLegacyCheckAt, now, req.Manual) {
		return nil, nil, nil
	}
	res, err := a.legacyProber.Check(ctx, addr, serverName)
	if err != nil {
		return nil, nil, err
	}
	ts := now
	return &res, &ts, nil
}

func (a *SecurityAuditor) dialTLSState(
	ctx context.Context,
	addr string,
	serverName string,
	insecureSkipVerify bool,
	timeout time.Duration,
) (*tls.ConnectionState, error, error) {
	state, err := a.singleTLSDial(ctx, addr, serverName, insecureSkipVerify, timeout)
	if err == nil {
		return state, nil, nil
	}
	if !shouldFallbackTLS(!insecureSkipVerify, err) {
		return nil, nil, err
	}
	// Verification failed on a TLS/x509 error; inspect certificate metadata via fallback handshake.
	fbState, fbErr := a.singleTLSDial(ctx, addr, serverName, true, timeout)
	if fbErr != nil {
		return nil, err, nil
	}
	return fbState, err, nil
}

func (a *SecurityAuditor) singleTLSDial(
	ctx context.Context,
	addr string,
	serverName string,
	insecureSkipVerify bool,
	timeout time.Duration,
) (*tls.ConnectionState, error) {
	rawConn, err := a.dialFunc(timeout)(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rawConn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		if dlErr := rawConn.SetDeadline(deadline); dlErr != nil {
			return nil, dlErr
		}
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         serverName,
		RootCAs:            a.rootCAs,
		Time:               a.now,
		InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Explicit probe option or post-verify-failure cert inspection.
		MinVersion:         tls.VersionTLS12,
	})
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	state := tlsConn.ConnectionState()
	return &state, nil
}

func (a *SecurityAuditor) doAuditHTTPRequest(
	ctx context.Context,
	rawURL string,
	serverName string,
	insecureSkipVerify bool,
	timeout time.Duration,
) (*http.Response, bool, error, error) {
	resp, upgraded, err := a.singleHTTPRequest(ctx, rawURL, serverName, insecureSkipVerify, timeout)
	if err == nil {
		return resp, upgraded, nil, nil
	}
	if !shouldFallbackTLS(!insecureSkipVerify, err) {
		return nil, false, nil, err
	}
	// Cert verification failed: re-fetch with InsecureSkipVerify solely to inspect
	// certificate metadata and response security headers while preserving verifyErr.
	fbResp, fbUpgraded, fbErr := a.singleHTTPRequest(ctx, rawURL, serverName, true, timeout)
	if fbErr != nil {
		return nil, false, nil, err
	}
	return fbResp, fbUpgraded, err, nil
}

func (a *SecurityAuditor) singleHTTPRequest(
	ctx context.Context,
	rawURL string,
	serverName string,
	insecureSkipVerify bool,
	timeout time.Duration,
) (*http.Response, bool, error) {
	transport := &http.Transport{
		Proxy:             nil,
		DialContext:       a.dialFunc(timeout),
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			ServerName:         serverName,
			RootCAs:            a.rootCAs,
			Time:               a.now,
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // Explicit probe option or post-verify-failure inspection.
			MinVersion:         tls.VersionTLS12,
		},
	}
	defer transport.CloseIdleConnections()

	baseCheckRedirect := AuditCheckRedirect(MaxAuditRedirects)
	httpsUpgraded := false

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if err := baseCheckRedirect(req, via); err != nil {
				return err
			}
			if len(via) == 1 && req.Response != nil &&
				strings.EqualFold(via[0].URL.Scheme, "http") &&
				strings.EqualFold(req.URL.Scheme, "https") &&
				(req.Response.StatusCode == http.StatusMovedPermanently ||
					req.Response.StatusCode == http.StatusPermanentRedirect) {
				httpsUpgraded = true
			}
			return nil
		},
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, false, err
	}
	return resp, httpsUpgraded, nil
}
