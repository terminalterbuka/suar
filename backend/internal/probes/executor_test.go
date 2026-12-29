package probes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"suar/internal/database"
)

func testBridgeDialer(t *testing.T, targetAddr string) *SafeDialer {
	t.Helper()
	policy, err := NewIPPolicy(nil)
	if err != nil {
		t.Fatalf("NewIPPolicy: %v", err)
	}
	return &SafeDialer{
		Policy: policy,
		Resolver: stubResolver{
			addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")},
		},
		DialFunc: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
	}
}

func makeTestCert(t *testing.T, cn string, dnsNames []string, notBefore, notAfter time.Time, signer *x509.Certificate, signerKey *ecdsa.PrivateKey) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              dnsNames,
		IPAddresses:           []net.IP{net.ParseIP("93.184.216.34")},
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
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        parsed,
	}, parsed
}

func startCustomTLSListener(t *testing.T, cert tls.Certificate) (addr string, closeFn func()) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestExecutorTCPAndSSRF(t *testing.T) {
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	exec := NewExecutor(testBridgeDialer(t, ln.Addr().String()))
	res := exec.Execute(ctx, database.EndpointProbe{
		ID:        1,
		ProbeType: "tcp",
		Target:    "tcp.example.com:5432",
		TimeoutMS: 2000,
	})
	if res.Status != StatusUp || res.ErrorCode != "" {
		t.Fatalf("tcp up failed: %+v", res)
	}

	// Default SafeDialer MUST block loopback with operator guidance.
	strictExec := NewExecutor(NewSafeDialer(nil))
	blocked := strictExec.Execute(ctx, database.EndpointProbe{
		ID:        2,
		ProbeType: "tcp",
		Target:    "127.0.0.1:8080",
		TimeoutMS: 2000,
	})
	if blocked.Status != StatusDown || blocked.ErrorCode != "ssrf_blocked" || !strings.Contains(blocked.ErrorMessage, "SUAR_PROBE_ALLOWED_CIDRS") {
		t.Fatalf("expected ssrf_blocked with hint, got %+v", blocked)
	}

	// Invalid probe type and invalid target
	badType := exec.Execute(ctx, database.EndpointProbe{ID: 3, ProbeType: "udp", Target: "x:1"})
	if badType.Status != StatusDown || badType.ErrorCode != "invalid_target" {
		t.Fatalf("expected invalid_target for unsupported type, got %+v", badType)
	}
	badTarget := exec.Execute(ctx, database.EndpointProbe{ID: 4, ProbeType: "tcp", Target: "not-host-port"})
	if badTarget.Status != StatusDown || badTarget.ErrorCode != "invalid_target" {
		t.Fatalf("expected invalid_target, got %+v", badTarget)
	}
}

func TestExecutorTLSThresholdsAndFallback(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	caTLSCert, caCert := makeTestCert(t, "Test CA", nil, now.Add(-30*24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	caKey := caTLSCert.PrivateKey.(*ecdsa.PrivateKey)

	cases := []struct {
		name       string
		dns        []string
		notAfter   time.Time
		trusted    bool
		tlsVerify  bool
		sni        string
		wantStatus string
		wantCode   string
	}{
		{"valid_90d", []string{"app.example.com"}, now.Add(90 * 24 * time.Hour), true, true, "app.example.com", StatusUp, ""},
		{"warning_15d", []string{"app.example.com"}, now.Add(15*24*time.Hour + time.Hour), true, true, "app.example.com", StatusDegraded, "tls_expiring_warning"},
		{"critical_3d", []string{"app.example.com"}, now.Add(3*24*time.Hour + time.Hour), true, true, "app.example.com", StatusDegraded, "tls_expiring_critical"},
		{"expired_fallback", []string{"app.example.com"}, now.Add(-48 * time.Hour), true, true, "app.example.com", StatusDown, "tls_cert_expired"},
		{"untrusted_fallback", []string{"app.example.com"}, now.Add(60 * 24 * time.Hour), false, true, "app.example.com", StatusDown, "tls_untrusted"},
		{"hostname_mismatch_fallback", []string{"other.example.com"}, now.Add(60 * 24 * time.Hour), true, true, "app.example.com", StatusDown, "tls_hostname_mismatch"},
		{"unverified_mode_valid_cert", []string{"other.example.com"}, now.Add(60 * 24 * time.Hour), false, false, "app.example.com", StatusUp, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var cert tls.Certificate
			if tc.trusted {
				cert, _ = makeTestCert(t, tc.dns[0], tc.dns, now.Add(-72*time.Hour), tc.notAfter, caCert, caKey)
			} else {
				cert, _ = makeTestCert(t, tc.dns[0], tc.dns, now.Add(-72*time.Hour), tc.notAfter, nil, nil)
			}
			addr, stop := startCustomTLSListener(t, cert)
			defer stop()

			exec := &Executor{
				Dialer:  testBridgeDialer(t, addr),
				RootCAs: caPool,
				Now:     func() time.Time { return now },
			}
			res := exec.Execute(ctx, database.EndpointProbe{
				ID:            10,
				ProbeType:     "tls",
				Target:        "app.example.com:443",
				TimeoutMS:     3000,
				TLSVerify:     tc.tlsVerify,
				TLSWarnDays:   30,
				TLSCritDays:   7,
				SNIServerName: tc.sni,
			})
			if res.Status != tc.wantStatus || res.ErrorCode != tc.wantCode {
				t.Fatalf("%s: got status=%q code=%q msg=%q, want (%q, %q)", tc.name, res.Status, res.ErrorCode, res.ErrorMessage, tc.wantStatus, tc.wantCode)
			}
			if res.TLSNotAfter == nil || res.TLSSubject == "" || len(res.TLSSANs) == 0 {
				t.Fatalf("%s: missing x509 metadata (fallback failed): %+v", tc.name, res)
			}
		})
	}
}

func TestExecutorHTTPAndHTTPS(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("healthy"))
		case "/mismatch":
			w.WriteHeader(http.StatusInternalServerError)
		case "/redir":
			http.Redirect(w, r, "http://app.example.com/ok", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "http://app.example.com/loop", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	exec := &Executor{
		Dialer: testBridgeDialer(t, srv.Listener.Addr().String()),
		Now:    func() time.Time { return now },
	}

	// GET 200 up
	okRes := exec.Execute(ctx, database.EndpointProbe{
		ID: 1, ProbeType: "http", Target: "http://app.example.com/ok",
		HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 399,
		FollowRedirects: true, TimeoutMS: 3000,
	})
	if okRes.Status != StatusUp || okRes.HTTPStatus == nil || *okRes.HTTPStatus != 200 {
		t.Fatalf("http GET ok failed: %+v", okRes)
	}

	// HEAD 500 mismatch
	badRes := exec.Execute(ctx, database.EndpointProbe{
		ID: 2, ProbeType: "http", Target: "http://app.example.com/mismatch",
		HTTPMethod: "HEAD", ExpectedStatusMin: 200, ExpectedStatusMax: 299,
		TimeoutMS: 3000,
	})
	if badRes.Status != StatusDown || badRes.ErrorCode != "http_status_mismatch" {
		t.Fatalf("http mismatch failed: %+v", badRes)
	}

	// Redirect follow vs no-follow vs too many redirects
	redirRes := exec.Execute(ctx, database.EndpointProbe{
		ID: 3, ProbeType: "http", Target: "http://app.example.com/redir",
		HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 299,
		FollowRedirects: true, TimeoutMS: 3000,
	})
	if redirRes.Status != StatusUp || redirRes.HTTPStatus == nil || *redirRes.HTTPStatus != 200 {
		t.Fatalf("redirect follow failed: %+v", redirRes)
	}

	noFollowRes := exec.Execute(ctx, database.EndpointProbe{
		ID: 4, ProbeType: "http", Target: "http://app.example.com/redir",
		HTTPMethod: "GET", ExpectedStatusMin: 300, ExpectedStatusMax: 399,
		FollowRedirects: false, TimeoutMS: 3000,
	})
	if noFollowRes.Status != StatusUp || noFollowRes.HTTPStatus == nil || *noFollowRes.HTTPStatus != 302 {
		t.Fatalf("redirect no-follow failed: %+v", noFollowRes)
	}

	loopRes := exec.Execute(ctx, database.EndpointProbe{
		ID: 5, ProbeType: "http", Target: "http://app.example.com/loop",
		HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 299,
		FollowRedirects: true, TimeoutMS: 3000,
	})
	if loopRes.Status != StatusDown || loopRes.ErrorCode != "too_many_redirects" {
		t.Fatalf("expected too_many_redirects, got %+v", loopRes)
	}

	// https probe rejects http:// scheme
	wrongScheme := exec.Execute(ctx, database.EndpointProbe{
		ID: 6, ProbeType: "https", Target: "http://app.example.com/ok",
		HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 299,
	})
	if wrongScheme.Status != StatusDown || wrongScheme.ErrorCode != "invalid_target" {
		t.Fatalf("expected invalid_target for https with http://, got %+v", wrongScheme)
	}

	// HTTPS untrusted fallback extracts x509 metadata
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	httpsExec := &Executor{
		Dialer:  testBridgeDialer(t, tlsSrv.Listener.Addr().String()),
		RootCAs: x509.NewCertPool(),
		Now:     func() time.Time { return now },
	}
	httpsRes := httpsExec.Execute(ctx, database.EndpointProbe{
		ID: 7, ProbeType: "https", Target: "https://app.example.com/ok",
		HTTPMethod: "GET", ExpectedStatusMin: 200, ExpectedStatusMax: 299,
		TLSVerify: true, TLSWarnDays: 30, TLSCritDays: 7, TimeoutMS: 3000,
	})
	if httpsRes.Status != StatusDown || httpsRes.ErrorCode != "tls_untrusted" || httpsRes.TLSNotAfter == nil {
		t.Fatalf("expected tls_untrusted with fallback cert metadata, got %+v", httpsRes)
	}
}

type stubMaintChecker struct {
	inMaint bool
	err     error
	calls   int
}

func (s *stubMaintChecker) IsProbeInMaintenance(_ context.Context, _, _ *int64, _ time.Time) (bool, error) {
	s.calls++
	return s.inMaint, s.err
}

func TestExecutorMaintenanceWindowFlag(t *testing.T) {
	ctx := context.Background()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	now := time.Now().UTC().Truncate(time.Second)
	maint := &stubMaintChecker{inMaint: true}
	exec := &Executor{
		Dialer:      testBridgeDialer(t, srv.Listener.Addr().String()),
		Now:         func() time.Time { return now },
		Maintenance: maint,
		Log:         slog.New(slog.DiscardHandler),
	}

	srvID := int64(42)
	res := exec.Execute(ctx, database.EndpointProbe{
		ID: 10, ProbeType: "http", Target: "http://app.example.com/health",
		ServerID: &srvID, HTTPMethod: "GET",
		ExpectedStatusMin: 200, ExpectedStatusMax: 299, TimeoutMS: 3000,
	})
	if res.Status != StatusDown || !res.InMaintenance || maint.calls != 1 {
		t.Fatalf("expected down + InMaintenance=true, got %+v (calls=%d)", res, maint.calls)
	}

	// Maintenance lookup errors fail open to InMaintenance=false without failing execution.
	exec.Maintenance = &stubMaintChecker{err: errors.New("maint query failed")}
	resErr := exec.Execute(ctx, database.EndpointProbe{
		ID: 10, ProbeType: "http", Target: "http://app.example.com/health",
		ServerID: &srvID, HTTPMethod: "GET",
		ExpectedStatusMin: 200, ExpectedStatusMax: 299, TimeoutMS: 3000,
	})
	if resErr.InMaintenance {
		t.Fatalf("expected InMaintenance=false on maintenance lookup error, got %+v", resErr)
	}
}
