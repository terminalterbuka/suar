package probes

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func makeRSATestCert(
	t *testing.T,
	bits int,
	cn string,
	dnsNames []string,
	notBefore, notAfter time.Time,
	signer *x509.Certificate,
	signerKey any,
) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  signer == nil,
	}
	parent := tmpl
	var parentKey any = key
	if signer != nil {
		parent = signer
		parentKey = signerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	certs := [][]byte{der}
	if signer != nil {
		certs = append(certs, signer.Raw)
	}
	return tls.Certificate{
		Certificate: certs,
		PrivateKey:  key,
		Leaf:        parsed,
	}, parsed
}

func makeSignedECDSACert(
	t *testing.T,
	curve elliptic.Curve,
	cn string,
	dnsNames []string,
	notBefore, notAfter time.Time,
	signer *x509.Certificate,
	signerKey *ecdsa.PrivateKey,
	includeChain bool,
) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  signer == nil,
	}
	parent := tmpl
	parentKey := key
	if signer != nil {
		parent = signer
		parentKey = signerKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	chain := [][]byte{der}
	if signer != nil && includeChain {
		chain = append(chain, signer.Raw)
	}
	return tls.Certificate{
		Certificate: chain,
		PrivateKey:  key,
		Leaf:        parsed,
	}, parsed
}

func TestValidateSecurityAuditMode(t *testing.T) {
	valid := []struct {
		probeType string
		mode      SecurityAuditMode
	}{
		{ProbeTypeHTTP, SecurityAuditModeOff},
		{ProbeTypeHTTPS, SecurityAuditModeOff},
		{ProbeTypeTLS, SecurityAuditModeOff},
		{ProbeTypeTCP, SecurityAuditModeOff},
		{ProbeTypeHTTP, SecurityAuditModePassive},
		{ProbeTypeHTTPS, SecurityAuditModePassive},
		{ProbeTypeTLS, SecurityAuditModePassive},
		{ProbeTypeHTTPS, SecurityAuditModeFull},
		{ProbeTypeTLS, SecurityAuditModeFull},
	}
	for _, tc := range valid {
		if err := ValidateSecurityAuditMode(tc.probeType, tc.mode); err != nil {
			t.Fatalf("ValidateSecurityAuditMode(%q, %q) = %v, want nil", tc.probeType, tc.mode, err)
		}
	}

	invalid := []struct {
		probeType string
		mode      SecurityAuditMode
	}{
		{ProbeTypeTCP, SecurityAuditModePassive},
		{ProbeTypeTCP, SecurityAuditModeFull},
		{ProbeTypeHTTP, SecurityAuditModeFull},
		{ProbeTypeHTTPS, SecurityAuditMode("strict")},
		{ProbeTypeHTTPS, SecurityAuditMode("")},
		{"udp", SecurityAuditModeOff},
	}
	for _, tc := range invalid {
		if err := ValidateSecurityAuditMode(tc.probeType, tc.mode); !errors.Is(err, ErrInvalidSecurityAuditMode) {
			t.Fatalf("ValidateSecurityAuditMode(%q, %q) = %v, want ErrInvalidSecurityAuditMode", tc.probeType, tc.mode, err)
		}
	}
}

func TestEvaluateNegotiatedLegacyTLS11GradeF(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	caCert, caX509 := makeRSATestCert(t, 2048, "Legacy Test CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	_, leafX509 := makeRSATestCert(t, 2048, "legacy.example.com", []string{"legacy.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caX509, caCert.PrivateKey)

	// Passive evaluation of a negotiated TLS 1.1 state MUST flag critical legacy TLS -> grade F (<= 39).
	passiveTLS, passiveTLSFindings := EvaluateTLS(TLSInspectionInput{
		State: &tls.ConnectionState{
			Version:          tls.VersionTLS11,
			CipherSuite:      tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{leafX509},
		},
		Now: now,
	})
	passiveScore, passiveGrade := ScoreFindings(passiveTLSFindings)
	if !passiveTLS.Applicable || passiveTLS.NegotiatedVersion != "TLS 1.1" {
		t.Fatalf("expected negotiated TLS 1.1 summary, got %+v", passiveTLS)
	}
	if passiveGrade != "F" || passiveScore > 39 {
		t.Fatalf("expected grade F (score <= 39) for negotiated TLS 1.1, got %s (%d)", passiveGrade, passiveScore)
	}
	if !hasFindingCode(passiveTLSFindings, FindingTLSNegotiatedLegacy) {
		t.Fatalf("expected %s finding, got %+v", FindingTLSNegotiatedLegacy, passiveTLSFindings)
	}
}

func TestLegacyTLSCooldownAndSemaphoreConcurrency(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	if !ShouldRunLegacyTLSCheck(nil, now, false) {
		t.Fatal("nil lastCheckedAt must allow scheduled check")
	}
	zero := time.Time{}
	if !ShouldRunLegacyTLSCheck(&zero, now, true) {
		t.Fatal("zero lastCheckedAt must allow manual check")
	}

	fiveHoursAgo := now.Add(-5 * time.Hour)
	sixHoursAgo := now.Add(-6 * time.Hour)
	if ShouldRunLegacyTLSCheck(&fiveHoursAgo, now, false) {
		t.Fatal("scheduled check must respect 6h cooldown")
	}
	if !ShouldRunLegacyTLSCheck(&sixHoursAgo, now, false) {
		t.Fatal("scheduled check must run at 6h boundary")
	}

	thirtySecAgo := now.Add(-30 * time.Second)
	sixtySecAgo := now.Add(-60 * time.Second)
	if ShouldRunLegacyTLSCheck(&thirtySecAgo, now, true) {
		t.Fatal("manual check must respect 60s cooldown")
	}
	if !ShouldRunLegacyTLSCheck(&sixtySecAgo, now, true) {
		t.Fatal("manual check must run at 60s boundary")
	}

	// Verify semaphore caps concurrent active handshakes at MaxLegacyTLSConcurrency (4).
	const totalWorkers = 8
	sem := make(chan struct{}, MaxLegacyTLSConcurrency)
	var active atomic.Int32
	var maxSeen atomic.Int32
	started := make(chan struct{}, totalWorkers)
	release := make(chan struct{})

	prober := &LegacyTLSProber{
		Timeout: 2 * time.Second,
		Sem:     sem,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			cur := active.Add(1)
			for {
				prev := maxSeen.Load()
				if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
					break
				}
			}
			started <- struct{}{}
			<-release
			active.Add(-1)
			return nil, errors.New("controlled dial stop")
		},
	}

	var wg sync.WaitGroup
	for i := 0; i < totalWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = prober.Check(context.Background(), "example.com:443", "example.com")
		}()
	}

	// Wait until exactly MaxLegacyTLSConcurrency workers enter DialContext.
	for i := 0; i < MaxLegacyTLSConcurrency; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for semaphore slots to fill")
		}
	}
	// Verify a 5th worker cannot enter while 4 are active.
	select {
	case <-started:
		t.Fatal("more than MaxLegacyTLSConcurrency workers entered simultaneously")
	default:
	}

	close(release)
	wg.Wait()

	if got := maxSeen.Load(); got != MaxLegacyTLSConcurrency {
		t.Fatalf("max concurrent active checks = %d, want %d", got, MaxLegacyTLSConcurrency)
	}
}

func TestEvaluateTLSCertificateEdgeCasesAndHardCaps(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	caCert, caX509 := makeSignedECDSACert(t, elliptic.P256(), "Root CA", nil, now.Add(-365*24*time.Hour), now.Add(365*24*time.Hour), nil, nil, false)
	caKey := caCert.PrivateKey.(*ecdsa.PrivateKey)

	t.Run("expired certificate caps at F/39", func(t *testing.T) {
		expired, _ := makeSignedECDSACert(t, elliptic.P256(), "exp.example.com", []string{"exp.example.com"}, now.Add(-60*24*time.Hour), now.Add(-1*time.Hour), caX509, caKey, true)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{expired.Leaf, caX509},
		}
		summary, findings := EvaluateTLS(TLSInspectionInput{State: state, Now: now})
		score, grade := ScoreFindings(findings)
		if summary.Verified || !hasFindingCode(findings, FindingCertExpired) {
			t.Fatalf("expected expired cert finding, summary=%+v findings=%+v", summary, findings)
		}
		if grade != "F" || score != 39 {
			t.Fatalf("expected F/39, got %s/%d", grade, score)
		}
	})

	t.Run("expiring < 14 days caps at C/74", func(t *testing.T) {
		soon, _ := makeSignedECDSACert(t, elliptic.P256(), "soon.example.com", []string{"soon.example.com"}, now.Add(-30*24*time.Hour), now.Add(10*24*time.Hour), caX509, caKey, true)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{soon.Leaf, caX509},
		}
		_, findings := EvaluateTLS(TLSInspectionInput{State: state, Now: now})
		score, grade := ScoreFindings(findings)
		if !hasFindingCode(findings, FindingCertExpiringSoon) || grade != "C" || score != 74 {
			t.Fatalf("expected expiring_soon C/74, got %s/%d findings=%+v", grade, score, findings)
		}
	})

	t.Run("expiring < 30 days gives medium finding", func(t *testing.T) {
		warn, _ := makeSignedECDSACert(t, elliptic.P256(), "warn.example.com", []string{"warn.example.com"}, now.Add(-30*24*time.Hour), now.Add(20*24*time.Hour), caX509, caKey, true)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{warn.Leaf, caX509},
		}
		_, findings := EvaluateTLS(TLSInspectionInput{State: state, Now: now})
		score, grade := ScoreFindings(findings)
		if !hasFindingCode(findings, FindingCertExpiringWarning) || score != 90 || grade != "A" {
			t.Fatalf("expected expiring_warning A/90, got %s/%d findings=%+v", grade, score, findings)
		}
	})

	t.Run("RSA 1024-bit weak key caps at C/74", func(t *testing.T) {
		rsaCA, rsaCAX509 := makeRSATestCert(t, 2048, "RSA CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
		weakLeaf, _ := makeRSATestCert(t, 1024, "weak.example.com", []string{"weak.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), rsaCAX509, rsaCA.PrivateKey)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{weakLeaf.Leaf, rsaCAX509},
		}
		summary, findings := EvaluateTLS(TLSInspectionInput{State: state, Now: now})
		score, grade := ScoreFindings(findings)
		if summary.KeyAlgorithm != "RSA-1024" || !hasFindingCode(findings, FindingCertWeakKeyOrSignature) || grade != "C" || score != 74 {
			t.Fatalf("expected RSA-1024 weak key C/74, got alg=%q %s/%d findings=%+v", summary.KeyAlgorithm, grade, score, findings)
		}
	})

	t.Run("incomplete chain caps at C/74", func(t *testing.T) {
		leafOnly, _ := makeSignedECDSACert(t, elliptic.P256(), "chain.example.com", []string{"chain.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caX509, caKey, false)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS13,
			CipherSuite:      tls.TLS_AES_128_GCM_SHA256,
			PeerCertificates: []*x509.Certificate{leafOnly.Leaf},
		}
		summary, findings := EvaluateTLS(TLSInspectionInput{State: state, Now: now})
		score, grade := ScoreFindings(findings)
		if summary.ChainComplete || !hasFindingCode(findings, FindingCertIncompleteChain) || grade != "C" || score != 74 {
			t.Fatalf("expected incomplete_chain C/74, got chain=%v %s/%d findings=%+v", summary.ChainComplete, grade, score, findings)
		}
	})

	t.Run("insecure_skip_verify caps at C/74", func(t *testing.T) {
		validLeaf, _ := makeSignedECDSACert(t, elliptic.P256(), "skip.example.com\r\n\x00evil", []string{"skip.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caX509, caKey, true)
		state := &tls.ConnectionState{
			Version:          tls.VersionTLS12,
			CipherSuite:      tls.TLS_RSA_WITH_AES_128_GCM_SHA256, // no forward secrecy -> weak cipher
			PeerCertificates: []*x509.Certificate{validLeaf.Leaf, caX509},
		}
		summary, findings := EvaluateTLS(TLSInspectionInput{State: state, VerificationSkipped: true, Now: now})
		score, grade := ScoreFindings(findings)
		if !summary.VerificationSkipped || summary.Verified || !summary.WeakCipher {
			t.Fatalf("unexpected summary: %+v", summary)
		}
		if strings.ContainsAny(summary.SubjectCN, "\r\n\x00") {
			t.Fatalf("SubjectCN was not sanitized: %q", summary.SubjectCN)
		}
		if !hasFindingCode(findings, FindingCertVerificationSkipped) || !hasFindingCode(findings, FindingTLSWeakCipherSuite) {
			t.Fatalf("expected verification_skipped + weak_cipher_suite, got %+v", findings)
		}
		if grade != "C" || score != 70 {
			t.Fatalf("expected C/70 (100 - 20 - 10), got %s/%d", grade, score)
		}
	})

	t.Run("verify error classifications", func(t *testing.T) {
		_, fHost := EvaluateTLS(TLSInspectionInput{VerifyErr: x509.HostnameError{Host: "wrong.example.com", Certificate: caX509}, Now: now})
		if !hasFindingCode(fHost, FindingCertHostnameMismatch) {
			t.Fatalf("expected hostname mismatch, got %+v", fHost)
		}
		if s, g := ScoreFindings(fHost); g != "F" || s != 39 {
			t.Fatalf("hostname mismatch must cap at F/39, got %s/%d", g, s)
		}

		_, fUntrusted := EvaluateTLS(TLSInspectionInput{VerifyErr: x509.UnknownAuthorityError{}, Now: now})
		if !hasFindingCode(fUntrusted, FindingCertUntrustedCA) {
			t.Fatalf("expected untrusted_ca, got %+v", fUntrusted)
		}
		if s, g := ScoreFindings(fUntrusted); g != "C" || s != 74 {
			t.Fatalf("untrusted_ca must cap at C/74, got %s/%d", g, s)
		}

		_, fCertExp := EvaluateTLS(TLSInspectionInput{VerifyErr: x509.CertificateInvalidError{Reason: x509.Expired}, Now: now})
		if !hasFindingCode(fCertExp, FindingCertExpired) {
			t.Fatalf("expected cert.expired, got %+v", fCertExp)
		}
		_, fCertInv := EvaluateTLS(TLSInspectionInput{VerifyErr: x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign}, Now: now})
		if !hasFindingCode(fCertInv, FindingCertInvalid) {
			t.Fatalf("expected cert.invalid, got %+v", fCertInv)
		}
		_, fStrHost := EvaluateTLS(TLSInspectionInput{VerifyErr: errors.New("x509: certificate is valid for a.com, not b.com"), Now: now})
		if !hasFindingCode(fStrHost, FindingCertHostnameMismatch) {
			t.Fatalf("expected hostname mismatch from error string, got %+v", fStrHost)
		}
		_, fStrSelf := EvaluateTLS(TLSInspectionInput{VerifyErr: errors.New("x509: self-signed certificate"), Now: now})
		if !hasFindingCode(fStrSelf, FindingCertUntrustedCA) {
			t.Fatalf("expected untrusted_ca from self-signed string, got %+v", fStrSelf)
		}
		_, fStrOther := EvaluateTLS(TLSInspectionInput{VerifyErr: errors.New("x509: malformed certificate"), Now: now})
		if !hasFindingCode(fStrOther, FindingCertInvalid) {
			t.Fatalf("expected cert.invalid fallback, got %+v", fStrOther)
		}
	})
}

func TestEvaluateHeadersStrictAllowlistSanitizationAndRedirects(t *testing.T) {
	// 1. Strict allowlist: sensitive headers MUST NEVER leak into HeaderSummary, BaselinePosture, or Findings.
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
	// X-Frame-Options intentionally omitted -> covered by CSP frame-ancestors (zero false positive!)
	h.Set("X-Content-Type-Options", "NOSNIFF")
	h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	h.Set("Permissions-Policy", "geolocation=()")
	h.Set("Server", "cloudflare")
	h.Set("Set-Cookie", "sid=SUPER_SECRET_COOKIE_VALUE; HttpOnly; Secure")
	h.Set("Authorization", "Bearer SUPER_SECRET_BEARER_TOKEN")
	h.Set("Proxy-Authenticate", "Basic realm=secret")
	h.Set("X-Custom-Secret", "DO_NOT_STORE_ME")

	summary, findings := EvaluateHeaders(h, HeaderEvaluationOptions{IsHTTPS: true})
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings with CSP frame-ancestors covering XFO, got %+v", findings)
	}
	if len(summary.Checks) != 7 {
		t.Fatalf("expected 7 allowlisted checks, got %d", len(summary.Checks))
	}
	if summary.Checks[2].Name != "X-Frame-Options" || summary.Checks[2].Status != HeaderStatusPass {
		t.Fatalf("expected X-Frame-Options pass via CSP frame-ancestors, got %+v", summary.Checks[2])
	}

	posture := BuildBaselinePosture(TLSSummary{Applicable: true, NegotiatedVersion: "TLS 1.3", Verified: true, ChainComplete: true}, summary)
	rawBytes, err := json.Marshal(struct {
		Summary  HeaderSummary
		Posture  BaselinePosture
		Findings []Finding
	}{summary, posture, findings})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	encoded := string(rawBytes)
	for _, secret := range []string{"Set-Cookie", "SUPER_SECRET_COOKIE_VALUE", "Authorization", "SUPER_SECRET_BEARER_TOKEN", "Proxy-Authenticate", "DO_NOT_STORE_ME"} {
		if strings.Contains(encoded, secret) {
			t.Fatalf("sensitive header content %q leaked into snapshot JSON: %s", secret, encoded)
		}
	}

	// 2. XSS + CRLF sanitization and 512-byte truncation.
	dirty := http.Header{}
	dirtyPayload := "<script>alert(1)</script>\r\nInjected: 1\x00\x1f\x7f" + strings.Repeat("é", 400)
	dirty.Set("Strict-Transport-Security", "max-age=600")
	dirty.Set("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; script-src 'unsafe-eval' "+dirtyPayload)
	dirty.Set("Referrer-Policy", "unsafe-url")
	dirty.Set("Server", "nginx/1.24.0")
	dirty.Set("X-Powered-By", "PHP/8.2")

	dirtySummary, dirtyFindings := EvaluateHeaders(dirty, HeaderEvaluationOptions{IsHTTPS: true})
	cspCheck := dirtySummary.Checks[1]
	if len(cspCheck.Value) > 512 {
		t.Fatalf("sanitized header value exceeded 512 bytes: len=%d", len(cspCheck.Value))
	}
	for i := 0; i < len(cspCheck.Value); i++ {
		b := cspCheck.Value[i]
		if b <= 0x1f || b == 0x7f {
			t.Fatalf("control character 0x%02x survived sanitization in %q", b, cspCheck.Value)
		}
	}
	for _, wantCode := range []string{
		FindingHeadersHSTSWeak,
		FindingHeadersCSPUnsafe,
		FindingHeadersXFOMissing,
		FindingHeadersXCTOMissing,
		FindingHeadersReferrerPolicyWeak,
		FindingHeadersPermissionsMissing,
		FindingHeadersServerVersionDisclos,
	} {
		if !hasFindingCode(dirtyFindings, wantCode) {
			t.Fatalf("missing expected finding %s in %+v", wantCode, dirtyFindings)
		}
	}

	// 3. HTTP probe without HTTPS upgrade vs with 301 upgrade.
	noUpgradeSummary, noUpgradeFindings := EvaluateHeaders(http.Header{}, HeaderEvaluationOptions{
		IsHTTPS:       false,
		HTTPProbe:     true,
		HTTPSUpgraded: false,
	})
	if noUpgradeSummary.HTTPSUpgraded == nil || *noUpgradeSummary.HTTPSUpgraded {
		t.Fatalf("expected HTTPSUpgraded=false, got %+v", noUpgradeSummary.HTTPSUpgraded)
	}
	if !hasFindingCode(noUpgradeFindings, FindingRedirectNoHTTPSUpgrade) {
		t.Fatalf("expected %s finding, got %+v", FindingRedirectNoHTTPSUpgrade, noUpgradeFindings)
	}
	if hasFindingCode(noUpgradeFindings, FindingHeadersHSTSMissing) {
		t.Fatalf("HSTS missing must not double-penalize plain HTTP responses")
	}
}

func TestSecurityEngineHelperCoverageAndAllDriftRegressions(t *testing.T) {
	// FormatTLSVersion & IsWeakCipherSuite & IsWeakSignatureAlgorithm & Ed25519 key.
	if FormatTLSVersion(tls.VersionTLS10) != "TLS 1.0" ||
		FormatTLSVersion(tls.VersionTLS11) != "TLS 1.1" ||
		FormatTLSVersion(tls.VersionTLS12) != "TLS 1.2" ||
		FormatTLSVersion(tls.VersionTLS13) != "TLS 1.3" ||
		FormatTLSVersion(0) != "" ||
		FormatTLSVersion(0x0305) != "0x0305" {
		t.Fatal("FormatTLSVersion mismatch")
	}
	if IsWeakCipherSuite(0) ||
		IsWeakCipherSuite(tls.TLS_AES_256_GCM_SHA384) ||
		IsWeakCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) ||
		!IsWeakCipherSuite(tls.TLS_RSA_WITH_AES_128_GCM_SHA256) ||
		!IsWeakCipherSuite(tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA) ||
		!IsWeakCipherSuite(tls.TLS_RSA_WITH_RC4_128_SHA) {
		t.Fatal("IsWeakCipherSuite classification mismatch")
	}
	if !IsWeakSignatureAlgorithm(x509.SHA1WithRSA) || IsWeakSignatureAlgorithm(x509.SHA256WithRSA) {
		t.Fatal("IsWeakSignatureAlgorithm mismatch")
	}
	if !IsWeakKeyAlgorithm("ECDSA-P224") || IsWeakKeyAlgorithm("ECDSA-P256") || IsWeakKeyAlgorithm("Ed25519") {
		t.Fatal("IsWeakKeyAlgorithm mismatch")
	}

	// Ed25519 public key inspection.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	edTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject:      pkix.Name{CommonName: "ed.example.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
	}
	edDER, err := x509.CreateCertificate(rand.Reader, edTmpl, edTmpl, pub, priv)
	if err != nil {
		t.Fatalf("CreateCertificate ed25519: %v", err)
	}
	edLeaf, err := x509.ParseCertificate(edDER)
	if err != nil {
		t.Fatalf("ParseCertificate ed25519: %v", err)
	}
	if alg, weak := inspectPublicKey(edLeaf); alg != "Ed25519" || weak {
		t.Fatalf("inspectPublicKey(ed25519) = (%q, %v), want (Ed25519, false)", alg, weak)
	}

	// Quoted & malformed HSTS max-age parsing.
	if n, ok := parseHSTSMaxAge(`max-age="31536000"; includeSubDomains`); !ok || n != 31536000 {
		t.Fatalf("quoted HSTS max-age failed: n=%d ok=%v", n, ok)
	}
	if _, ok := parseHSTSMaxAge(`max-age=notanumber`); ok {
		t.Fatal("malformed HSTS max-age must fail")
	}
	if _, ok := parseHSTSMaxAge(`includeSubDomains`); ok {
		t.Fatal("missing HSTS max-age must fail")
	}

	// Grade D band (score 50 -> D).
	if s, g := ScoreFindings([]Finding{
		{Severity: SeverityHigh, Category: FindingCategoryHeaders},
		{Severity: SeverityHigh, Category: FindingCategoryHeaders},
		{Severity: SeverityMedium, Category: FindingCategoryHeaders},
	}); s != 50 || g != "D" {
		t.Fatalf("expected 50/D, got %d/%s", s, g)
	}

	// All drift regression dimensions.
	tr := true
	fa := false
	base := BaselinePosture{
		TLSApplicable:       true,
		TLSVersion:          "TLS 1.3",
		WeakCipher:          false,
		LegacyTLSChecked:    true,
		LegacyTLSAccepted:   false,
		CertVerified:        true,
		VerificationSkipped: false,
		ChainComplete:       true,
		WeakKeyOrSignature:  false,
		HeadersApplicable:   true,
		HTTPSUpgraded:       &tr,
		Headers: HeaderBaselinePosture{
			HSTS:              postureStrong,
			CSP:               postureStrict,
			XFrameOptions:     posturePass,
			XContentType:      posturePass,
			ReferrerPolicy:    posturePass,
			PermissionsPolicy: posturePresent,
			ServerDisclosure:  postureClean,
		},
	}
	curr := BaselinePosture{
		TLSApplicable:       true,
		TLSVersion:          "TLS 1.0",
		WeakCipher:          true,
		LegacyTLSChecked:    true,
		LegacyTLSAccepted:   true,
		CertVerified:        false,
		VerificationSkipped: true,
		ChainComplete:       false,
		WeakKeyOrSignature:  true,
		HeadersApplicable:   true,
		HTTPSUpgraded:       &fa,
		Headers: HeaderBaselinePosture{
			HSTS:              postureWeak,
			CSP:               postureUnsafe,
			XFrameOptions:     postureMissing,
			XContentType:      postureMissing,
			ReferrerPolicy:    postureWeak,
			PermissionsPolicy: postureMissing,
			ServerDisclosure:  postureDisclosed,
		},
	}
	drifted, entries := DetectPostureDrift(base, curr)
	if !drifted || len(entries) != 15 {
		t.Fatalf("expected 15 drift regressions across all dimensions, got drifted=%v len=%d entries=%+v", drifted, len(entries), entries)
	}

	// Invalid dial control strings and CheckAuditIP invalid addr.
	ctrl := SecurityDialControl(nil, false)
	if err := ctrl("tcp", "not-host-port", nil); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked for malformed addr, got %v", err)
	}
	if err := ctrl("tcp", "hostname.example.com:443", nil); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked for non-IP addr in Control, got %v", err)
	}
	if err := CheckAuditIP(netip.Addr{}, nil, false); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked for invalid netip.Addr, got %v", err)
	}
}

func TestDriftDetectionBaselineAndRegressionsOnly(t *testing.T) {
	strongTLS := TLSSummary{
		Applicable:        true,
		NegotiatedVersion: "TLS 1.3",
		Verified:          true,
		ChainComplete:     true,
		LegacyTLSChecked:  true,
		LegacyTLSAccepted: false,
	}
	strongHeaders, _ := EvaluateHeaders(http.Header{
		"Strict-Transport-Security": {"max-age=31536000"},
		"Content-Security-Policy":   {"default-src 'self'; frame-ancestors 'none'"},
		"X-Content-Type-Options":    {"nosniff"},
		"Referrer-Policy":           {"strict-origin-when-cross-origin"},
		"Permissions-Policy":        {"camera=()"},
	}, HeaderEvaluationOptions{IsHTTPS: true})

	first := ProbeSecuritySnapshot{
		ProbeID:       1,
		Grade:         "A",
		Score:         100,
		TLSSummary:    strongTLS,
		HeaderSummary: strongHeaders,
	}
	if err := ApplyBaselineAndDrift(nil, &first); err != nil {
		t.Fatalf("ApplyBaselineAndDrift first: %v", err)
	}
	if first.BaselineHash == "" || first.DriftDetected || len(first.DriftSummary) != 0 {
		t.Fatalf("first audit must auto-set baseline without drift: %+v", first)
	}

	// Deterministic hash check.
	hashAgain, err := CanonicalBaselineHash(first.BaselinePosture)
	if err != nil || hashAgain != first.BaselineHash {
		t.Fatalf("CanonicalBaselineHash not deterministic: %q vs %q (err=%v)", hashAgain, first.BaselineHash, err)
	}

	// Regression: HSTS & CSP removed, TLS downgraded to 1.2, legacy TLS newly accepted.
	regressedTLS := strongTLS
	regressedTLS.NegotiatedVersion = "TLS 1.2"
	regressedTLS.LegacyTLSAccepted = true
	regressedHeaders, _ := EvaluateHeaders(http.Header{
		"X-Frame-Options":        {"DENY"},
		"X-Content-Type-Options": {"nosniff"},
		"Referrer-Policy":        {"strict-origin-when-cross-origin"},
		"Permissions-Policy":     {"camera=()"},
	}, HeaderEvaluationOptions{IsHTTPS: true})

	second := ProbeSecuritySnapshot{
		ProbeID:       1,
		TLSSummary:    regressedTLS,
		HeaderSummary: regressedHeaders,
	}
	if err := ApplyBaselineAndDrift(&first, &second); err != nil {
		t.Fatalf("ApplyBaselineAndDrift regression: %v", err)
	}
	if !second.DriftDetected {
		t.Fatal("expected drift_detected=true on regression")
	}
	if second.BaselineHash != first.BaselineHash {
		t.Fatal("baseline_hash must be preserved across audits until explicitly accepted")
	}
	fields := make(map[string]DriftEntry, len(second.DriftSummary))
	for _, d := range second.DriftSummary {
		fields[d.Field] = d
	}
	for _, wantField := range []string{
		"headers.strict_transport_security",
		"headers.content_security_policy",
		"tls.negotiated_version",
		"tls.legacy_tls_accepted",
	} {
		if _, ok := fields[wantField]; !ok {
			t.Fatalf("missing expected drift field %q in %+v", wantField, second.DriftSummary)
		}
	}

	// Improvement: start from weak baseline (TLS 1.2, no HSTS/CSP) and upgrade to TLS 1.3 + full headers -> NO drift!
	weakBaselineSnap := ProbeSecuritySnapshot{
		ProbeID:       2,
		TLSSummary:    regressedTLS,
		HeaderSummary: regressedHeaders,
	}
	if err := ApplyBaselineAndDrift(nil, &weakBaselineSnap); err != nil {
		t.Fatalf("weak baseline: %v", err)
	}
	improved := ProbeSecuritySnapshot{
		ProbeID:       2,
		TLSSummary:    strongTLS,
		HeaderSummary: strongHeaders,
	}
	if err := ApplyBaselineAndDrift(&weakBaselineSnap, &improved); err != nil {
		t.Fatalf("ApplyBaselineAndDrift improvement: %v", err)
	}
	if improved.DriftDetected || len(improved.DriftSummary) != 0 {
		t.Fatalf("security improvements must NOT trigger drift, got %+v", improved.DriftSummary)
	}
}

func TestSSRFControlGuardrailsAndRedirectLimits(t *testing.T) {
	// Immutable deny addresses MUST be blocked regardless of AllowPrivateIPs.
	immutableBlocked := []string{
		"127.0.0.1:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:443",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"0.0.0.0:443",
		"[::]:443",
		"[fe80::1]:443",
		"[fe80::1%eth0]:443",
		"224.0.0.1:443",
		"255.255.255.255:443",
		"[ff02::1]:443",
	}
	strictCtrl := SecurityDialControl(nil, false)
	privCtrl := SecurityDialControl(nil, true)
	for _, addr := range immutableBlocked {
		if err := strictCtrl("tcp", addr, nil); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("strict Control must block %s, got %v", addr, err)
		}
		if err := privCtrl("tcp", addr, nil); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("AllowPrivateIPs=true Control must STILL block %s, got %v", addr, err)
		}
	}

	// Private / CGNAT / ULA addresses: blocked when AllowPrivateIPs=false, allowed when AllowPrivateIPs=true.
	privateAddrs := []string{
		"10.0.0.1:443",
		"172.16.0.1:443",
		"192.168.1.1:443",
		"100.64.0.1:443",
		"[fc00::1]:443",
		"[::ffff:10.0.0.1]:443",
	}
	for _, addr := range privateAddrs {
		if err := strictCtrl("tcp", addr, nil); !errors.Is(err, ErrIPBlocked) {
			t.Fatalf("strict Control must block private %s, got %v", addr, err)
		}
		if err := privCtrl("tcp", addr, nil); err != nil {
			t.Fatalf("AllowPrivateIPs=true Control must allow private %s, got %v", addr, err)
		}
	}

	// Existing SUAR_PROBE_ALLOWED_CIDRS IPPolicy reuse works when AllowPrivateIPs=false.
	cidrPolicy, err := NewIPPolicy([]string{"10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	policyCtrl := SecurityDialControl(cidrPolicy, false)
	if err := policyCtrl("tcp", "10.0.0.1:443", nil); err != nil {
		t.Fatalf("expected CIDR policy to allow 10.0.0.1, got %v", err)
	}
	if err := policyCtrl("tcp", "127.0.0.1:443", nil); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("CIDR policy must never bypass loopback block, got %v", err)
	}

	// Public IP allowed.
	if err := CheckAuditIP(netip.MustParseAddr("93.184.216.34"), nil, false); err != nil {
		t.Fatalf("public IP must be allowed, got %v", err)
	}

	// Real net.Dialer with Control blocks dialing a local loopback listener at dial time.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	secDialer := NewSecurityDialer(SecurityDialerOptions{AllowPrivateIPs: true, Timeout: 2 * time.Second})
	if _, err := secDialer.DialContext(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("NewSecurityDialer must block loopback at dial time, got %v", err)
	}

	// Default NewLegacyTLSProber blocks loopback via dial-time SSRF Control.
	defaultProber := NewLegacyTLSProber(nil, false)
	if _, err := defaultProber.Check(context.Background(), "127.0.0.1:443", "127.0.0.1"); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("NewLegacyTLSProber must block loopback, got %v", err)
	}
}

func TestScoreFindingsHardCapsAndDeterministicSorting(t *testing.T) {
	findings := []Finding{
		{Code: "b.info", Category: FindingCategoryHeaders, Severity: SeverityInfo},
		{Code: "z.low", Category: FindingCategoryHeaders, Severity: SeverityLow},
		{Code: "a.high", Category: FindingCategoryHeaders, Severity: SeverityHigh},
		{Code: "c.medium", Category: FindingCategoryHeaders, Severity: SeverityMedium},
		{Code: "a.critical", Category: FindingCategoryTLS, Severity: SeverityCritical},
	}
	SortFindings(findings)
	wantOrder := []string{"a.critical", "a.high", "c.medium", "z.low", "b.info"}
	for i, code := range wantOrder {
		if findings[i].Code != code {
			t.Fatalf("SortFindings[%d] = %q, want %q (all=%+v)", i, findings[i].Code, code, findings)
		}
	}

	// High header finding (not tls/certificate) is NOT capped to 74 -> 100 - 20 = 80 (B).
	s, g := ScoreFindings([]Finding{{Code: FindingHeadersHSTSMissing, Category: FindingCategoryHeaders, Severity: SeverityHigh}})
	if s != 80 || g != "B" {
		t.Fatalf("high header finding = %d/%s, want 80/B", s, g)
	}

	// Extreme penalties clamp at 0/F.
	s, g = ScoreFindings([]Finding{
		{Severity: SeverityCritical, Category: FindingCategoryTLS},
		{Severity: SeverityCritical, Category: FindingCategoryCertificate},
		{Severity: SeverityCritical, Category: FindingCategoryCertificate},
	})
	if s != 0 || g != "F" {
		t.Fatalf("clamped score = %d/%s, want 0/F", s, g)
	}
}

func hasFindingCode(findings []Finding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}
