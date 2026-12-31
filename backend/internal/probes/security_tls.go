package probes

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	// ScheduledLegacyTLSCooldown is the minimum interval between scheduled active
	// TLS 1.0/1.1 handshakes for a probe.
	ScheduledLegacyTLSCooldown = 6 * time.Hour
	// ManualLegacyTLSCooldown is the minimum interval between manually triggered
	// active TLS 1.0/1.1 handshakes for a probe.
	ManualLegacyTLSCooldown = 60 * time.Second
	// MaxLegacyTLSConcurrency bounds simultaneous active legacy TLS probes globally.
	MaxLegacyTLSConcurrency = 4
	// LegacyTLSHandshakeTimeout caps each active legacy TLS 1.0/1.1 handshake.
	LegacyTLSHandshakeTimeout = 4 * time.Second

	certExpiringSoonDays    = 14
	certExpiringWarningDays = 30
)

// defaultLegacyTLSSem bounds global concurrency for active legacy TLS checks
// when a LegacyTLSProber does not supply its own semaphore.
var defaultLegacyTLSSem = make(chan struct{}, MaxLegacyTLSConcurrency)

// insecureCipherIDSet is an immutable lookup set populated once at startup from
// crypto/tls.InsecureCipherSuites().
var insecureCipherIDSet = func() map[uint16]struct{} {
	suites := tls.InsecureCipherSuites()
	m := make(map[uint16]struct{}, len(suites))
	for _, s := range suites {
		m[s.ID] = struct{}{}
	}
	return m
}()

// ShouldRunLegacyTLSCheck reports whether an active TLS 1.0/1.1 probe is eligible
// to run given lastCheckedAt, current time now, and whether the trigger is manual.
func ShouldRunLegacyTLSCheck(lastCheckedAt *time.Time, now time.Time, manual bool) bool {
	if lastCheckedAt == nil || lastCheckedAt.IsZero() {
		return true
	}
	cooldown := ScheduledLegacyTLSCooldown
	if manual {
		cooldown = ManualLegacyTLSCooldown
	}
	return now.UTC().Sub(lastCheckedAt.UTC()) >= cooldown
}

// FormatTLSVersion returns the canonical human-readable TLS protocol version string.
func FormatTLSVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	case 0:
		return ""
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// IsWeakCipherSuite reports whether cipherID is insecure, lacks forward secrecy,
// or relies on RC4/3DES/CBC constructions.
func IsWeakCipherSuite(cipherID uint16) bool {
	if cipherID == 0 {
		return false
	}
	if _, insecure := insecureCipherIDSet[cipherID]; insecure {
		return true
	}
	// TLS 1.3 cipher suites always provide forward secrecy and AEAD.
	switch cipherID {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
		return false
	}
	name := strings.ToUpper(tls.CipherSuiteName(cipherID))
	if name == "" {
		return true
	}
	for _, weakToken := range []string{"RC4", "3DES", "DES", "NULL", "EXPORT", "ANON", "MD5", "_CBC_"} {
		if strings.Contains(name, weakToken) {
			return true
		}
	}
	if !strings.Contains(name, "ECDHE") && !strings.Contains(name, "DHE") {
		return true
	}
	return false
}

// LegacyTLSCheckResult holds the outcome of an active TLS 1.0/1.1 handshake test.
type LegacyTLSCheckResult struct {
	Checked  bool
	Accepted bool
	Version  string
	Cipher   string
}

// TLSInspectionInput provides the observed TLS connection state and verification
// outcome to EvaluateTLS.
type TLSInspectionInput struct {
	State               *tls.ConnectionState
	VerifyErr           error
	VerificationSkipped bool
	Now                 time.Time
	LegacyCheck         *LegacyTLSCheckResult
}

// EvaluateTLS performs passive TLS & certificate analysis (and merges an optional
// active legacy TLS check result), returning a TLSSummary and sorted findings.
func EvaluateTLS(in TLSInspectionInput) (TLSSummary, []Finding) {
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	summary := TLSSummary{
		Applicable:          true,
		VerificationSkipped: in.VerificationSkipped,
	}
	findings := make([]Finding, 0)
	emitted := make(map[string]struct{})
	addFinding := func(f Finding) {
		if _, dup := emitted[f.Code]; dup {
			return
		}
		emitted[f.Code] = struct{}{}
		findings = append(findings, f)
	}

	if in.State != nil {
		summary.NegotiatedVersion = FormatTLSVersion(in.State.Version)
		if in.State.CipherSuite != 0 {
			summary.CipherSuite = tls.CipherSuiteName(in.State.CipherSuite)
		}
		if in.State.Version == tls.VersionTLS10 || in.State.Version == tls.VersionTLS11 {
			addFinding(Finding{
				Code:        FindingTLSNegotiatedLegacy,
				Category:    FindingCategoryTLS,
				Severity:    SeverityCritical,
				Title:       "Legacy TLS protocol negotiated",
				Detail:      fmt.Sprintf("Server negotiated deprecated protocol %s.", summary.NegotiatedVersion),
				Remediation: "Disable TLS 1.0 and TLS 1.1 on the server and enforce TLS 1.2 or TLS 1.3.",
			})
		}
		if IsWeakCipherSuite(in.State.CipherSuite) {
			summary.WeakCipher = true
			addFinding(Finding{
				Code:        FindingTLSWeakCipherSuite,
				Category:    FindingCategoryTLS,
				Severity:    SeverityMedium,
				Title:       "Weak TLS cipher suite negotiated",
				Detail:      fmt.Sprintf("Negotiated cipher suite %s lacks forward secrecy or uses a weak primitive.", summary.CipherSuite),
				Remediation: "Configure modern AEAD cipher suites with ECDHE forward secrecy (TLS 1.3 or ECDHE+GCM/CHACHA20).",
			})
		}
	}

	// Certificate verification checks.
	if in.VerificationSkipped {
		summary.Verified = false
		addFinding(Finding{
			Code:        FindingCertVerificationSkipped,
			Category:    FindingCategoryCertificate,
			Severity:    SeverityHigh,
			Title:       "TLS certificate verification disabled",
			Detail:      "Probe is configured with insecure_skip_verify (tls_verify=false), bypassing trust validation.",
			Remediation: "Enable TLS certificate verification and deploy a valid certificate signed by a trusted CA.",
		})
	} else if in.VerifyErr != nil {
		summary.Verified = false
		addFinding(classifyCertVerifyError(in.VerifyErr))
	} else if in.State != nil && len(in.State.PeerCertificates) > 0 {
		summary.Verified = true
	}

	// Leaf certificate metadata, key strength, signature, chain, and expiry.
	if in.State != nil && len(in.State.PeerCertificates) > 0 {
		leaf := in.State.PeerCertificates[0]
		summary.SubjectCN = SanitizeCertificateString(certName(leaf.Subject.CommonName, leaf.Subject.String()))
		summary.IssuerCN = SanitizeCertificateString(certName(leaf.Issuer.CommonName, leaf.Issuer.String()))

		keyAlg, weakKey := inspectPublicKey(leaf)
		summary.KeyAlgorithm = keyAlg
		summary.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
		weakSig := IsWeakSignatureAlgorithm(leaf.SignatureAlgorithm)
		if weakKey || weakSig {
			addFinding(Finding{
				Code:        FindingCertWeakKeyOrSignature,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityHigh,
				Title:       "Weak certificate key or signature algorithm",
				Detail:      fmt.Sprintf("Certificate uses key %s and signature %s.", summary.KeyAlgorithm, summary.SignatureAlgorithm),
				Remediation: "Reissue the certificate with RSA >= 2048-bit or ECDSA P-256+/Ed25519 and SHA-256 or stronger.",
			})
		}

		selfSigned := isSelfSignedCert(leaf)
		if !selfSigned && len(in.State.PeerCertificates) == 1 {
			summary.ChainComplete = false
			addFinding(Finding{
				Code:        FindingCertIncompleteChain,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityHigh,
				Title:       "Incomplete TLS certificate chain",
				Detail:      "Server sent only the leaf certificate without intermediate CA certificates.",
				Remediation: "Serve the full certificate chain (e.g. fullchain.pem) including required intermediates.",
			})
		} else {
			summary.ChainComplete = true
		}

		notAfter := leaf.NotAfter.UTC()
		daysRemaining := int(math.Floor(notAfter.Sub(now).Hours() / 24))
		summary.NotAfter = &notAfter
		summary.DaysRemaining = &daysRemaining

		switch {
		case !notAfter.After(now):
			summary.Verified = false
			addFinding(Finding{
				Code:        FindingCertExpired,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate has expired",
				Detail:      fmt.Sprintf("Certificate expired on %s.", notAfter.Format(time.RFC3339)),
				Remediation: "Renew and deploy a valid TLS certificate immediately.",
			})
		case now.Before(leaf.NotBefore.UTC()):
			summary.Verified = false
			addFinding(Finding{
				Code:        FindingCertInvalid,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate is not yet valid",
				Detail:      fmt.Sprintf("Certificate validity starts at %s.", leaf.NotBefore.UTC().Format(time.RFC3339)),
				Remediation: "Verify server clock synchronization and reissue a currently valid certificate.",
			})
		case daysRemaining < certExpiringSoonDays:
			addFinding(Finding{
				Code:        FindingCertExpiringSoon,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityHigh,
				Title:       "TLS certificate expiring soon",
				Detail:      fmt.Sprintf("Certificate expires in %d day(s) (%s).", daysRemaining, notAfter.Format(time.RFC3339)),
				Remediation: "Renew the TLS certificate before expiration and verify automated renewal.",
			})
		case daysRemaining < certExpiringWarningDays:
			addFinding(Finding{
				Code:        FindingCertExpiringWarning,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityMedium,
				Title:       "TLS certificate expiring within 30 days",
				Detail:      fmt.Sprintf("Certificate expires in %d day(s) (%s).", daysRemaining, notAfter.Format(time.RFC3339)),
				Remediation: "Schedule certificate renewal before it enters the 14-day critical window.",
			})
		}
	}

	// Merge optional active legacy TLS 1.0/1.1 check result.
	if in.LegacyCheck != nil && in.LegacyCheck.Checked {
		summary.LegacyTLSChecked = true
		summary.LegacyTLSAccepted = in.LegacyCheck.Accepted
		summary.LegacyTLSVersion = in.LegacyCheck.Version
		summary.LegacyTLSCipher = in.LegacyCheck.Cipher
		if in.LegacyCheck.Accepted {
			addFinding(Finding{
				Code:        FindingTLSLegacyProtocolAccepted,
				Category:    FindingCategoryTLS,
				Severity:    SeverityHigh,
				Title:       "Server accepts deprecated TLS 1.0/1.1",
				Detail:      fmt.Sprintf("Active handshake succeeded using %s (%s).", in.LegacyCheck.Version, in.LegacyCheck.Cipher),
				Remediation: "Disable TLS 1.0 and TLS 1.1 in the server TLS configuration and require TLS 1.2+.",
			})
		}
	}

	SortFindings(findings)
	return summary, findings
}

func classifyCertVerifyError(err error) Finding {
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var unknownAuth x509.UnknownAuthorityError

	switch {
	case errors.As(err, &certInvalid):
		if certInvalid.Reason == x509.Expired {
			return Finding{
				Code:        FindingCertExpired,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate has expired",
				Detail:      sanitizeMsg(err.Error()),
				Remediation: "Renew and deploy a valid TLS certificate immediately.",
			}
		}
		return Finding{
			Code:        FindingCertInvalid,
			Category:    FindingCategoryCertificate,
			Severity:    SeverityCritical,
			Title:       "TLS certificate failed validation",
			Detail:      sanitizeMsg(err.Error()),
			Remediation: "Deploy a valid server certificate with proper usage and validity window.",
		}
	case errors.As(err, &hostErr):
		detail := fmt.Sprintf("TLS certificate is not valid for host %q.", hostErr.Host)
		if hostErr.Certificate != nil {
			detail = sanitizeMsg(err.Error())
		}
		return Finding{
			Code:        FindingCertHostnameMismatch,
			Category:    FindingCategoryCertificate,
			Severity:    SeverityCritical,
			Title:       "TLS certificate hostname mismatch",
			Detail:      detail,
			Remediation: "Issue a certificate whose Subject Alternative Names (SANs) include the target hostname.",
		}
	case errors.As(err, &unknownAuth):
		return Finding{
			Code:        FindingCertUntrustedCA,
			Category:    FindingCategoryCertificate,
			Severity:    SeverityHigh,
			Title:       "TLS certificate signed by untrusted authority",
			Detail:      sanitizeMsg(err.Error()),
			Remediation: "Use a certificate signed by a publicly or organizationally trusted CA and serve its full chain.",
		}
	default:
		lower := strings.ToLower(err.Error())
		switch {
		case strings.Contains(lower, "expired"):
			return Finding{
				Code:        FindingCertExpired,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate has expired",
				Detail:      sanitizeMsg(err.Error()),
				Remediation: "Renew and deploy a valid TLS certificate immediately.",
			}
		case strings.Contains(lower, "hostname") || strings.Contains(lower, "valid for"):
			return Finding{
				Code:        FindingCertHostnameMismatch,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate hostname mismatch",
				Detail:      sanitizeMsg(err.Error()),
				Remediation: "Issue a certificate whose Subject Alternative Names (SANs) include the target hostname.",
			}
		case strings.Contains(lower, "unknown authority") || strings.Contains(lower, "self-signed"):
			return Finding{
				Code:        FindingCertUntrustedCA,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityHigh,
				Title:       "TLS certificate signed by untrusted authority",
				Detail:      sanitizeMsg(err.Error()),
				Remediation: "Use a certificate signed by a trusted CA and include intermediate certificates.",
			}
		default:
			return Finding{
				Code:        FindingCertInvalid,
				Category:    FindingCategoryCertificate,
				Severity:    SeverityCritical,
				Title:       "TLS certificate verification failed",
				Detail:      sanitizeMsg(err.Error()),
				Remediation: "Inspect server TLS configuration and deploy a valid, trusted certificate.",
			}
		}
	}
}

func inspectPublicKey(leaf *x509.Certificate) (alg string, weak bool) {
	switch pub := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		return fmt.Sprintf("RSA-%d", bits), bits < 2048
	case *ecdsa.PublicKey:
		bits := pub.Curve.Params().BitSize
		return fmt.Sprintf("ECDSA-P%d", bits), bits < 256
	case ed25519.PublicKey:
		return "Ed25519", false
	case *ecdh.PublicKey:
		switch pub.Curve() {
		case ecdh.P256():
			return "ECDH-P256", false
		case ecdh.P384():
			return "ECDH-P384", false
		case ecdh.P521():
			return "ECDH-P521", false
		case ecdh.X25519():
			return "X25519", false
		default:
			return "ECDH", true
		}
	default:
		return leaf.PublicKeyAlgorithm.String(), false
	}
}

// IsWeakKeyAlgorithm reports whether a formatted KeyAlgorithm string (such as
// "RSA-1024" or "ECDSA-P224") falls below minimum strength requirements.
func IsWeakKeyAlgorithm(keyAlg string) bool {
	s := strings.TrimSpace(strings.ToUpper(keyAlg))
	if strings.HasPrefix(s, "RSA-") {
		bits, err := strconv.Atoi(strings.TrimPrefix(s, "RSA-"))
		return err == nil && bits < 2048
	}
	if strings.HasPrefix(s, "ECDSA-P") {
		bits, err := strconv.Atoi(strings.TrimPrefix(s, "ECDSA-P"))
		return err == nil && bits < 256
	}
	return false
}

// IsWeakSignatureAlgorithm reports whether an x509.SignatureAlgorithm uses MD2, MD5, or SHA-1.
func IsWeakSignatureAlgorithm(sig x509.SignatureAlgorithm) bool {
	switch sig {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

// IsWeakSignatureAlgorithmName reports whether a stringified x509 signature
// algorithm uses MD2, MD5, or SHA-1.
func IsWeakSignatureAlgorithmName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "" {
		return false
	}
	return strings.Contains(upper, "MD2") || strings.Contains(upper, "MD5") || strings.Contains(upper, "SHA1")
}

func isSelfSignedCert(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return false
	}
	return leaf.CheckSignatureFrom(leaf) == nil
}

func allLegacyAndStandardCipherSuites() []uint16 {
	std := tls.CipherSuites()
	insec := tls.InsecureCipherSuites()
	seen := make(map[uint16]struct{}, len(std)+len(insec))
	out := make([]uint16, 0, len(std)+len(insec))
	for _, s := range std {
		if _, dup := seen[s.ID]; !dup {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	for _, s := range insec {
		if _, dup := seen[s.ID]; !dup {
			seen[s.ID] = struct{}{}
			out = append(out, s.ID)
		}
	}
	return out
}

// LegacyTLSProber performs bounded, SSRF-safe active TLS 1.0/1.1 handshakes
// without transmitting any HTTP payload.
type LegacyTLSProber struct {
	Policy          *IPPolicy
	AllowPrivateIPs bool
	Timeout         time.Duration
	// DialContext optionally overrides the underlying dialer (e.g. for loopback unit tests).
	// When nil, NewSecurityDialer with dial-time SSRF Control is always used.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
	// Sem optionally overrides the concurrency semaphore (defaults to defaultLegacyTLSSem, capacity 4).
	Sem chan struct{}
}

// NewLegacyTLSProber builds a LegacyTLSProber using dial-time SSRF guardrails.
func NewLegacyTLSProber(policy *IPPolicy, allowPrivateIPs bool) *LegacyTLSProber {
	return &LegacyTLSProber{
		Policy:          policy,
		AllowPrivateIPs: allowPrivateIPs,
		Timeout:         LegacyTLSHandshakeTimeout,
		Sem:             defaultLegacyTLSSem,
	}
}

// Check attempts a TLS 1.0/1.1-only handshake against addr (host:port) using
// serverName for SNI. It immediately closes the socket after the handshake and
// never sends any application payload.
func (p *LegacyTLSProber) Check(ctx context.Context, addr, serverName string) (LegacyTLSCheckResult, error) {
	if _, _, err := ValidateHostPortTarget(addr); err != nil {
		return LegacyTLSCheckResult{}, err
	}

	sem := p.Sem
	if sem == nil {
		sem = defaultLegacyTLSSem
	}

	timeout := p.Timeout
	if timeout <= 0 {
		timeout = LegacyTLSHandshakeTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-runCtx.Done():
		return LegacyTLSCheckResult{}, runCtx.Err()
	}

	dialFn := p.DialContext
	if dialFn == nil {
		dialer := NewSecurityDialer(SecurityDialerOptions{
			Policy:          p.Policy,
			AllowPrivateIPs: p.AllowPrivateIPs,
			Timeout:         timeout,
		})
		dialFn = dialer.DialContext
	}

	rawConn, err := dialFn(runCtx, "tcp", addr)
	if err != nil {
		return LegacyTLSCheckResult{}, err
	}
	defer func() { _ = rawConn.Close() }()

	if deadline, ok := runCtx.Deadline(); ok {
		if dlErr := rawConn.SetDeadline(deadline); dlErr != nil {
			return LegacyTLSCheckResult{}, dlErr
		}
	}

	// Intentionally negotiate TLS 1.0/1.1 without certificate/hostname verification
	// solely to detect deprecated protocol support on the target. No HTTP payload or
	// credentials are ever sent on this socket and the connection is closed immediately.
	tlsCfg := &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         tls.VersionTLS11,
		InsecureSkipVerify: true, //nolint:gosec // Isolated legacy TLS version probe; no application data is sent.
		CipherSuites:       allLegacyAndStandardCipherSuites(),
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	defer func() { _ = tlsConn.Close() }()

	if err := tlsConn.HandshakeContext(runCtx); err != nil {
		if errors.Is(err, context.Canceled) {
			return LegacyTLSCheckResult{}, err
		}
		// Handshake rejection means the server refused TLS 1.0/1.1.
		return LegacyTLSCheckResult{
			Checked:  true,
			Accepted: false,
		}, nil
	}

	state := tlsConn.ConnectionState()
	accepted := state.Version == tls.VersionTLS10 || state.Version == tls.VersionTLS11
	res := LegacyTLSCheckResult{
		Checked:  true,
		Accepted: accepted,
	}
	if accepted {
		res.Version = FormatTLSVersion(state.Version)
		res.Cipher = tls.CipherSuiteName(state.CipherSuite)
	}
	return res, nil
}
