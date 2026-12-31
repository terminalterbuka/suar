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
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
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

func loopbackBridgeDialContext(targetAddr string) func(ctx context.Context, network, _ string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, targetAddr)
	}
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

func TestAuditStrongTLS13AndFullHeadersGradeA(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	caTLSCert, caCert := makeSignedECDSACert(t, elliptic.P256(), "Suar Test CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil, false)
	leafCert, _ := makeSignedECDSACert(t, elliptic.P256(), "secure.example.com", []string{"secure.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caCert, caTLSCert.PrivateKey.(*ecdsa.PrivateKey), true)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "geolocation=(), microphone=()")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
	}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	auditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs:     roots,
		Now:         func() time.Time { return now },
		DialContext: loopbackBridgeDialContext(srv.Listener.Addr().String()),
	})

	res, err := auditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   42,
		ProbeType: ProbeTypeHTTPS,
		Target:    "https://secure.example.com/health",
		TLSVerify: true,
		Mode:      SecurityAuditModeFull,
		Manual:    true,
	})
	if err != nil {
		t.Fatalf("Audit failed: %v", err)
	}

	snap := res.Snapshot
	if snap.Grade != "A" || snap.Score != 100 {
		t.Fatalf("grade=%s score=%d findings=%+v, want A / 100", snap.Grade, snap.Score, snap.Findings)
	}
	if len(snap.Findings) != 0 {
		t.Fatalf("expected 0 findings, got %+v", snap.Findings)
	}
	if !snap.TLSSummary.Applicable || snap.TLSSummary.NegotiatedVersion != "TLS 1.3" || !snap.TLSSummary.Verified || !snap.TLSSummary.ChainComplete {
		t.Fatalf("unexpected TLS summary: %+v", snap.TLSSummary)
	}
	if !snap.TLSSummary.LegacyTLSChecked || snap.TLSSummary.LegacyTLSAccepted {
		t.Fatalf("expected legacy TLS checked=true accepted=false, got %+v", snap.TLSSummary)
	}
	if res.LegacyTLSCheckedAt == nil || !res.LegacyTLSCheckedAt.Equal(now) {
		t.Fatalf("expected LegacyTLSCheckedAt=%v, got %v", now, res.LegacyTLSCheckedAt)
	}
	if !snap.HeaderSummary.Applicable || len(snap.HeaderSummary.Checks) != 7 {
		t.Fatalf("unexpected header summary: %+v", snap.HeaderSummary)
	}
	if snap.DriftDetected || len(snap.DriftSummary) != 0 || snap.BaselineHash == "" {
		t.Fatalf("unexpected baseline/drift on first audit: hash=%q drift=%v summary=%+v", snap.BaselineHash, snap.DriftDetected, snap.DriftSummary)
	}
}

func TestAuditLegacyTLS10And11PassiveAndActive(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	caCert, caX509 := makeRSATestCert(t, 2048, "Legacy Test CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	leafCert, leafX509 := makeRSATestCert(t, 2048, "legacy.example.com", []string{"legacy.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caX509, caCert.PrivateKey)
	roots := x509.NewCertPool()
	roots.AddCert(caX509)

	// 1. Passive evaluation of a negotiated TLS 1.1 state MUST flag critical legacy TLS -> grade F (<= 39).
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

	// Standard passive audit client enforces MinVersion TLS 1.2 (refusing legacy-only TLS 1.1 servers);
	// active detection of TLS 1.0/1.1 is handled in isolation by LegacyTLSProber below.
	legacyOnlySrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	legacyOnlySrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS11,
		Certificates: []tls.Certificate{leafCert},
		CipherSuites: allLegacyAndStandardCipherSuites(),
	}
	legacyOnlySrv.StartTLS()
	defer legacyOnlySrv.Close()

	passiveAuditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs:     roots,
		Now:         func() time.Time { return now },
		DialContext: loopbackBridgeDialContext(legacyOnlySrv.Listener.Addr().String()),
	})
	if _, err := passiveAuditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   10,
		ProbeType: ProbeTypeHTTPS,
		Target:    "https://legacy.example.com/",
		TLSVerify: true,
		Mode:      SecurityAuditModePassive,
	}); err == nil {
		t.Fatalf("expected TLS 1.2+ passive auditor to reject TLS 1.1-only server")
	}

	// 2. Server supporting TLS 1.0..1.3: passive negotiates TLS 1.3, active check detects TLS 1.1 accepted -> high -> grade C cap.
	dualSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.WriteHeader(http.StatusOK)
	}))
	dualSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
		CipherSuites: allLegacyAndStandardCipherSuites(),
	}
	dualSrv.StartTLS()
	defer dualSrv.Close()

	fullAuditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs:     roots,
		Now:         func() time.Time { return now },
		DialContext: loopbackBridgeDialContext(dualSrv.Listener.Addr().String()),
	})
	fullRes, err := fullAuditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   11,
		ProbeType: ProbeTypeHTTPS,
		Target:    "https://legacy.example.com/",
		TLSVerify: true,
		Mode:      SecurityAuditModeFull,
		Manual:    true,
	})
	if err != nil {
		t.Fatalf("full legacy audit failed: %v", err)
	}
	if fullRes.Snapshot.TLSSummary.NegotiatedVersion != "TLS 1.3" {
		t.Fatalf("expected passive negotiated TLS 1.3, got %q", fullRes.Snapshot.TLSSummary.NegotiatedVersion)
	}
	if !fullRes.Snapshot.TLSSummary.LegacyTLSChecked || !fullRes.Snapshot.TLSSummary.LegacyTLSAccepted || fullRes.Snapshot.TLSSummary.LegacyTLSVersion != "TLS 1.1" {
		t.Fatalf("expected active legacy TLS 1.1 detected, got %+v", fullRes.Snapshot.TLSSummary)
	}
	if !hasFindingCode(fullRes.Snapshot.Findings, FindingTLSLegacyProtocolAccepted) {
		t.Fatalf("expected %s finding, got %+v", FindingTLSLegacyProtocolAccepted, fullRes.Snapshot.Findings)
	}
	if fullRes.Snapshot.Grade != "C" || fullRes.Snapshot.Score != 74 {
		t.Fatalf("expected hard cap grade C / score 74 for high TLS finding, got %s / %d", fullRes.Snapshot.Grade, fullRes.Snapshot.Score)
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

	// End-to-end HTTP -> HTTPS 301 redirect check.
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/app", http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	auditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs: httpsSrv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	})
	redirRes, err := auditor.Audit(context.Background(), SecurityAuditRequest{
		ProbeID:   55,
		ProbeType: ProbeTypeHTTP,
		Target:    httpSrv.URL,
		TLSVerify: true,
		Mode:      SecurityAuditModePassive,
	})
	if err != nil {
		t.Fatalf("HTTP->HTTPS upgrade audit failed: %v", err)
	}
	if redirRes.Snapshot.HeaderSummary.HTTPSUpgraded == nil || !*redirRes.Snapshot.HeaderSummary.HTTPSUpgraded {
		t.Fatalf("expected HTTPSUpgraded=true, got %+v", redirRes.Snapshot.HeaderSummary)
	}
	if hasFindingCode(redirRes.Snapshot.Findings, FindingRedirectNoHTTPSUpgrade) {
		t.Fatalf("unexpected no_https_upgrade finding after 301 redirect: %+v", redirRes.Snapshot.Findings)
	}
}

func TestAuditTLSProbeAndUntrustedHTTPSFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	caTLSCert, caCert := makeSignedECDSACert(t, elliptic.P256(), "TLS Probe CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil, false)
	leafCert, _ := makeSignedECDSACert(t, elliptic.P256(), "tls.example.com", []string{"tls.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caCert, caTLSCert.PrivateKey.(*ecdsa.PrivateKey), true)

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{leafCert},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	// 1. ProbeTypeTLS full audit succeeds with HeaderSummary.Applicable == false.
	auditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs:     roots,
		Now:         func() time.Time { return now },
		DialContext: loopbackBridgeDialContext(tlsSrv.Listener.Addr().String()),
	})
	tlsRes, err := auditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   77,
		ProbeType: ProbeTypeTLS,
		Target:    "tls.example.com:443",
		TLSVerify: true,
		Mode:      SecurityAuditModeFull,
		Manual:    true,
	})
	if err != nil {
		t.Fatalf("TLS probe audit failed: %v", err)
	}
	if tlsRes.Snapshot.Grade != "A" || tlsRes.Snapshot.Score != 100 || tlsRes.Snapshot.HeaderSummary.Applicable {
		t.Fatalf("unexpected TLS probe audit result: %+v", tlsRes.Snapshot)
	}
	if tlsRes.LegacyTLSCheckedAt == nil {
		t.Fatal("expected LegacyTLSCheckedAt on full TLS probe audit")
	}

	// 2. Second full audit within 60s manual cooldown skips active legacy check.
	tlsRes2, err := auditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:           77,
		ProbeType:         ProbeTypeTLS,
		Target:            "tls.example.com:443",
		TLSVerify:         true,
		Mode:              SecurityAuditModeFull,
		Manual:            true,
		LastLegacyCheckAt: tlsRes.LegacyTLSCheckedAt,
		PreviousSnapshot:  &tlsRes.Snapshot,
	})
	if err != nil {
		t.Fatalf("second TLS probe audit failed: %v", err)
	}
	if tlsRes2.LegacyTLSCheckedAt != nil || tlsRes2.Snapshot.TLSSummary.LegacyTLSChecked {
		t.Fatalf("expected active legacy TLS check skipped within cooldown, got %+v", tlsRes2)
	}

	// 3. Untrusted HTTPS server (empty RootCAs) triggers fallback inspection preserving VerifyErr + cert metadata.
	untrustedAuditor := NewSecurityAuditor(SecurityAuditorOptions{
		RootCAs:     x509.NewCertPool(),
		Now:         func() time.Time { return now },
		DialContext: loopbackBridgeDialContext(tlsSrv.Listener.Addr().String()),
	})
	untrustedRes, err := untrustedAuditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   78,
		ProbeType: ProbeTypeHTTPS,
		Target:    "https://tls.example.com/",
		TLSVerify: true,
		Mode:      SecurityAuditModePassive,
	})
	if err != nil {
		t.Fatalf("untrusted HTTPS fallback audit failed: %v", err)
	}
	if !hasFindingCode(untrustedRes.Snapshot.Findings, FindingCertUntrustedCA) {
		t.Fatalf("expected %s finding, got %+v", FindingCertUntrustedCA, untrustedRes.Snapshot.Findings)
	}
	if untrustedRes.Snapshot.TLSSummary.SubjectCN != "tls.example.com" || untrustedRes.Snapshot.Grade != "C" {
		t.Fatalf("expected fallback cert metadata and C grade cap, got %+v", untrustedRes.Snapshot)
	}

	// 4. Mode off / invalid probe type / invalid scheme rejected.
	if _, err := auditor.Audit(ctx, SecurityAuditRequest{ProbeType: ProbeTypeHTTPS, Target: "https://tls.example.com/", Mode: SecurityAuditModeOff}); !errors.Is(err, ErrInvalidSecurityAuditMode) {
		t.Fatalf("expected ErrInvalidSecurityAuditMode for mode off, got %v", err)
	}
	if _, err := auditor.Audit(ctx, SecurityAuditRequest{ProbeType: ProbeTypeHTTPS, Target: "http://tls.example.com/", Mode: SecurityAuditModePassive}); !errors.Is(err, ErrInvalidTarget) {
		t.Fatalf("expected ErrInvalidTarget for http:// on https probe, got %v", err)
	}

	// 5. Untrusted TLS probe triggers dialTLSState fallback preserving VerifyErr + cert metadata.
	untrustedTLSRes, err := untrustedAuditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   79,
		ProbeType: ProbeTypeTLS,
		Target:    "tls.example.com:443",
		TLSVerify: true,
		Mode:      SecurityAuditModePassive,
	})
	if err != nil {
		t.Fatalf("untrusted TLS probe audit failed: %v", err)
	}
	if !hasFindingCode(untrustedTLSRes.Snapshot.Findings, FindingCertUntrustedCA) || untrustedTLSRes.Snapshot.TLSSummary.SubjectCN != "tls.example.com" {
		t.Fatalf("expected fallback TLS metadata + untrusted_ca, got %+v", untrustedTLSRes.Snapshot)
	}

	// 6. Default NewLegacyTLSProber and default SecurityAuditor block loopback via dial-time SSRF Control.
	defaultProber := NewLegacyTLSProber(nil, false)
	if _, err := defaultProber.Check(ctx, "127.0.0.1:443", "127.0.0.1"); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("NewLegacyTLSProber must block loopback, got %v", err)
	}
	defaultAuditor := NewSecurityAuditor(SecurityAuditorOptions{})
	if _, err := defaultAuditor.Audit(ctx, SecurityAuditRequest{
		ProbeID:   80,
		ProbeType: ProbeTypeTLS,
		Target:    "127.0.0.1:443",
		TLSVerify: true,
		Mode:      SecurityAuditModePassive,
	}); !errors.Is(err, ErrIPBlocked) {
		t.Fatalf("default SecurityAuditor must block loopback, got %v", err)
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

	// Redirect limit > 5 hops rejected & non-http(s) schemes rejected.
	checkRedir := AuditCheckRedirect(MaxAuditRedirects)
	mkReq := func(raw string) *http.Request {
		u, parseErr := url.Parse(raw)
		if parseErr != nil {
			t.Fatalf("url.Parse(%q): %v", raw, parseErr)
		}
		return &http.Request{URL: u}
	}
	if err := checkRedir(mkReq("https://example.com/5"), make([]*http.Request, 4)); err != nil {
		t.Fatalf("expected 5th hop allowed, got %v", err)
	}
	if err := checkRedir(mkReq("https://example.com/6"), make([]*http.Request, 5)); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("expected ErrTooManyRedirects on >5 hops, got %v", err)
	}
	for _, badURL := range []string{"file:///etc/passwd", "gopher://127.0.0.1:6379/_INFO"} {
		if err := checkRedir(mkReq(badURL), nil); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("expected ErrInvalidTarget for %q, got %v", badURL, err)
		}
	}

	// Body draining is strictly bounded by io.LimitReader.
	bigBody := io.NopCloser(strings.NewReader(strings.Repeat("a", MaxAuditResponseBytes*2)))
	if err := DrainLimitedBody(bigBody, MaxAuditResponseBytes); err != nil {
		t.Fatalf("DrainLimitedBody: %v", err)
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
