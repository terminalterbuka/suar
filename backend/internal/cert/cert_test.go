package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"suar/internal/alerts"
	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/probes"
	"suar/internal/server"
)

type staticTestResolver struct{ addr netip.Addr }

func (r staticTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}

func testLocalDialer(targetAddr string) DialContextFunc {
	d := &probes.SafeDialer{
		Policy:   &probes.IPPolicy{},
		Resolver: staticTestResolver{addr: netip.MustParseAddr("93.184.216.34")},
		DialFunc: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
	}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, "test.example.com:443")
	}
}

type recordingBroadcaster struct {
	payloads []alerts.NotificationPayload
}

func (r *recordingBroadcaster) BroadcastNotification(_ context.Context, payload alerts.NotificationPayload) error {
	r.payloads = append(r.payloads, payload)
	return nil
}

func TestEvaluateStatus(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	status, days := EvaluateStatus(now, nil, true, 30)
	if status != StatusError || days != nil {
		t.Fatalf("nil expiry = (%q, %v), want (error, nil)", status, days)
	}

	validExpiry := now.Add(45*24*time.Hour + 2*time.Hour)
	status, days = EvaluateStatus(now, &validExpiry, true, 30)
	if status != StatusValid || days == nil || *days != 45 {
		t.Fatalf("valid = (%q, %v), want (valid, 45)", status, days)
	}

	expiringExpiry := now.Add(15*24*time.Hour + time.Hour)
	status, days = EvaluateStatus(now, &expiringExpiry, true, 30)
	if status != StatusExpiring || days == nil || *days != 15 {
		t.Fatalf("expiring = (%q, %v), want (expiring, 15)", status, days)
	}

	untrustedFuture := now.Add(60 * 24 * time.Hour)
	status, days = EvaluateStatus(now, &untrustedFuture, false, 30)
	if status != StatusError || days == nil || *days != 60 {
		t.Fatalf("untrusted = (%q, %v), want (error, 60)", status, days)
	}

	expiredPast := now.Add(-36 * time.Hour)
	status, days = EvaluateStatus(now, &expiredPast, false, 30)
	if status != StatusExpired || days == nil || *days >= 0 {
		t.Fatalf("expired = (%q, %v), want (expired, <0)", status, days)
	}
}

func TestInspectorLocalTLSServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Trusted chain via server leaf cert pool routed through SafeDialer bridge.
	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(srv.Certificate())
	insp := &Inspector{Timeout: 5 * time.Second, RootCAs: trustedPool, DialContext: testLocalDialer(srv.Listener.Addr().String())}
	res := insp.Inspect(context.Background(), host, port, "", 30)
	if res.Status != StatusValid || !res.ChainValid || res.LastError != nil {
		t.Fatalf("trusted inspect = %+v", res)
	}
	if res.FingerprintSHA256 == nil || *res.FingerprintSHA256 == "" {
		t.Fatalf("missing fingerprint: %+v", res)
	}
	if res.DaysRemaining == nil || *res.DaysRemaining <= 0 {
		t.Fatalf("unexpected daysRemaining: %v", res.DaysRemaining)
	}

	// 2. Untrusted self-signed cert triggers fallback metadata extraction with chainValid=false.
	emptyPool := x509.NewCertPool()
	untrustedInsp := &Inspector{Timeout: 5 * time.Second, RootCAs: emptyPool, DialContext: testLocalDialer(srv.Listener.Addr().String())}
	untrustedRes := untrustedInsp.Inspect(context.Background(), host, port, "", 30)
	if untrustedRes.Status != StatusError || untrustedRes.ChainValid {
		t.Fatalf("untrusted inspect = %+v, want status=error chainValid=false", untrustedRes)
	}
	if untrustedRes.LastError == nil || *untrustedRes.LastError == "" {
		t.Fatal("expected lastError for untrusted cert")
	}
	if untrustedRes.FingerprintSHA256 == nil || untrustedRes.NotAfter == nil {
		t.Fatalf("fallback failed to extract leaf metadata: %+v", untrustedRes)
	}

	// 3. Expired self-signed certificate reports StatusExpired with negative days.
	expiredListener, expiredStop := startExpiredTLSServer(t)
	defer expiredStop()
	expHost, expPortStr, err := net.SplitHostPort(expiredListener)
	if err != nil {
		t.Fatal(err)
	}
	expPort, err := strconv.Atoi(expPortStr)
	if err != nil {
		t.Fatal(err)
	}
	expInsp := &Inspector{Timeout: 5 * time.Second, RootCAs: emptyPool, DialContext: testLocalDialer(expiredListener)}
	expRes := expInsp.Inspect(context.Background(), expHost, expPort, "", 30)
	if expRes.Status != StatusExpired || expRes.ChainValid {
		t.Fatalf("expired inspect = %+v, want status=expired chainValid=false", expRes)
	}
	if expRes.DaysRemaining == nil || *expRes.DaysRemaining >= 0 {
		t.Fatalf("expired daysRemaining = %v, want < 0", expRes.DaysRemaining)
	}

	// 4. Default Inspector blocks loopback, metadata, and private IPs with operator guidance.
	strictInsp := NewInspector(2 * time.Second)
	for _, blockedHost := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1"} {
		bRes := strictInsp.Inspect(context.Background(), blockedHost, 443, "", 30)
		if bRes.Status != StatusError || bRes.ChainValid || bRes.LastError == nil || !strings.Contains(*bRes.LastError, "SUAR_PROBE_ALLOWED_CIDRS") {
			t.Fatalf("expected SSRF block guidance for %s, got %+v", blockedHost, bRes)
		}
	}
}

func startExpiredTLSServer(t *testing.T) (string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "expired.local"},
		NotBefore:    now.Add(-10 * 24 * time.Hour),
		NotAfter:     now.Add(-48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func TestAlertTransitionDeduplicationAndRecovery(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	c := Certificate{ID: 1, Name: "api.example.com", Host: "api.example.com", Port: 443, WarningDays: 30, CriticalDays: 7}
	d20, d5, d60 := 20, 5, 60

	// First healthy check initializes valid state with zero alerts.
	st, payload := computeAlertTransition("", c, InspectionResult{Status: StatusValid, DaysRemaining: &d60, CheckedAt: now})
	if st != AlertStateValid || payload != nil {
		t.Fatalf("initial valid = (%q, %v), want (valid, nil)", st, payload)
	}

	// Transition valid -> warning fires once.
	st, payload = computeAlertTransition(st, c, InspectionResult{Status: StatusExpiring, DaysRemaining: &d20, CheckedAt: now})
	if st != AlertStateWarning || payload == nil || payload.Event != alerts.EventFiring || payload.Severity != alerts.SeverityWarning {
		t.Fatalf("warning transition = (%q, %+v)", st, payload)
	}

	// Repeated warning is deduplicated.
	st, payload = computeAlertTransition(st, c, InspectionResult{Status: StatusExpiring, DaysRemaining: &d20, CheckedAt: now})
	if st != AlertStateWarning || payload != nil {
		t.Fatalf("duplicate warning = (%q, %+v), want nil payload", st, payload)
	}

	// Escalation warning -> critical fires once.
	st, payload = computeAlertTransition(st, c, InspectionResult{Status: StatusExpiring, DaysRemaining: &d5, CheckedAt: now})
	if st != AlertStateCritical || payload == nil || payload.Event != alerts.EventFiring || payload.Severity != alerts.SeverityCritical {
		t.Fatalf("critical escalation = (%q, %+v)", st, payload)
	}

	// Recovery critical -> valid emits resolved alert.
	st, payload = computeAlertTransition(st, c, InspectionResult{Status: StatusValid, DaysRemaining: &d60, CheckedAt: now})
	if st != AlertStateValid || payload == nil || payload.Event != alerts.EventResolved || payload.Severity != alerts.SeverityInfo {
		t.Fatalf("recovery transition = (%q, %+v)", st, payload)
	}
}

func TestServiceCRUDCheckAndScopedRBAC(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'op-prod', 'x', 'operator', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}
	auditStore := audit.NewStore(db)
	srvStore := server.NewStore(db)
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	prodSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "prod-web", Hostname: "10.0.0.10", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	stgSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "staging-web", Hostname: "10.0.0.20", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	grp, err := srvStore.CreateGroup(ctx, nil, server.Group{Name: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.ReplaceServerGroups(ctx, nil, prodSrv.ID, []int64{grp.ID}); err != nil {
		t.Fatal(err)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	tlsHost, tlsPortStr, _ := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	tlsPort, _ := strconv.Atoi(tlsPortStr)
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())

	broadcaster := &recordingBroadcaster{}
	svc := NewService(ServiceOptions{
		DB:        db,
		Audit:     auditStore,
		Alerts:    broadcaster,
		Inspector: &Inspector{Timeout: 5 * time.Second, RootCAs: pool, Now: func() time.Time { return now }, DialContext: testLocalDialer(tlsSrv.Listener.Addr().String())},
		Clock:     func() time.Time { return now },
	})

	enabledFalse := false
	prodCert, err := svc.Create(ctx, 1, CreateInput{
		Name: "prod-tls", Host: tlsHost, Port: tlsPort, ServerID: &prodSrv.ID, Enabled: &enabledFalse,
	})
	if err != nil {
		t.Fatalf("create prod cert: %v", err)
	}
	stgCert, err := svc.Create(ctx, 1, CreateInput{
		Name: "staging-tls", Host: tlsHost, Port: tlsPort, ServerID: &stgSrv.ID, Enabled: &enabledFalse,
	})
	if err != nil {
		t.Fatalf("create staging cert: %v", err)
	}
	standaloneCert, err := svc.Create(ctx, 1, CreateInput{
		Name: "edge-tls", Host: tlsHost, Port: tlsPort, Enabled: &enabledFalse,
	})
	if err != nil {
		t.Fatalf("create standalone cert: %v", err)
	}

	// On-demand check succeeds and updates status to valid.
	checked, err := svc.Check(ctx, 1, prodCert.ID)
	if err != nil {
		t.Fatalf("check prod cert: %v", err)
	}
	if checked.Status != StatusValid || checked.ChainValid == nil || !*checked.ChainValid {
		t.Fatalf("checked = %+v", checked)
	}

	// Restricted operator in prod group sees standalone + prod cert, never staging cert.
	prodCtx := auth.WithScopeFilter(ctx, auth.AccessScopeFilter{GroupIDs: []int64{grp.ID}})
	listed, err := svc.List(prodCtx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if listed.Summary.Total != 2 {
		t.Fatalf("restricted summary = %+v, want total=2", listed.Summary)
	}
	if _, err := svc.Get(prodCtx, stgCert.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("restricted Get staging = %v, want ErrForbidden", err)
	}
	if _, err := svc.Check(prodCtx, 2, stgCert.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("restricted Check staging = %v, want ErrForbidden", err)
	}
	if _, err := svc.Create(prodCtx, 2, CreateInput{
		Name: "forbidden", Host: tlsHost, Port: tlsPort, ServerID: &stgSrv.ID, Enabled: &enabledFalse,
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("restricted Create on staging server = %v, want ErrForbidden", err)
	}

	if err := svc.Delete(ctx, 1, standaloneCert.ID); err != nil {
		t.Fatalf("delete standalone: %v", err)
	}
	var auditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE resource_type = $1`, audit.ResourceTypeCertificate).Scan(&auditCount); err != nil || auditCount < 5 {
		t.Fatalf("certificate audit count = %d, err = %v", auditCount, err)
	}
}
