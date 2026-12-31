package probes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"suar/internal/database"
)

func TestExecutorAndSchedulerPassiveZeroExtraRTT(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)

	caTLSCert, caCert := makeSignedECDSACert(t, elliptic.P256(), "Runner Test CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil, false)
	leafCert, _ := makeSignedECDSACert(t, elliptic.P256(), "app.example.com", []string{"app.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caCert, caTLSCert.PrivateKey.(*ecdsa.PrivateKey), true)

	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.Header().Set("Set-Cookie", "session=MUST_NOT_BE_STORED")
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
	}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	probe, err := database.CreateEndpointProbe(ctx, db, database.EndpointProbeInput{
		Name:              "Passive Zero RTT",
		ProbeType:         ProbeTypeHTTPS,
		Target:            "https://app.example.com/health",
		IntervalSec:       60,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 299,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
		SecurityAuditMode: string(SecurityAuditModePassive),
	})
	if err != nil {
		t.Fatalf("CreateEndpointProbe: %v", err)
	}

	exec := NewExecutor(testBridgeDialer(t, srv.Listener.Addr().String()))
	exec.RootCAs = roots
	exec.Now = func() time.Time { return now }

	secStore := NewSecurityStore(db)
	var observedMu sync.Mutex
	var observedSnaps []ProbeSecuritySnapshot

	sched := NewScheduler(SchedulerOptions{
		Store:         SQLProbeStore{DB: db},
		SecurityStore: secStore,
		Executor:      exec,
		Concurrency:   2,
		Now:           func() time.Time { return now },
		OnSecurityResult: func(_ context.Context, _ database.EndpointProbe, snap ProbeSecuritySnapshot, _ bool) {
			observedMu.Lock()
			observedSnaps = append(observedSnaps, snap)
			observedMu.Unlock()
		},
	})

	sched.RunTickOnce(ctx)
	if err := sched.Stop(ctx); err != nil {
		t.Fatalf("sched.Stop: %v", err)
	}

	// Zero extra RTT: exactly ONE HTTP request hit the server for both availability + passive security audit!
	if got := hits.Load(); got != 1 {
		t.Fatalf("server hits = %d, want exactly 1 (zero extra RTT)", got)
	}

	snap, err := secStore.GetProbeSecuritySnapshot(ctx, probe.ID)
	if err != nil {
		t.Fatalf("GetProbeSecuritySnapshot: %v", err)
	}
	if snap.Grade != "A" || snap.Score != 100 || len(snap.Findings) != 0 || len(snap.HeaderSummary.Checks) != 7 {
		t.Fatalf("unexpected passive snapshot: %+v", snap)
	}

	refreshed, err := database.GetEndpointProbeByID(ctx, db, probe.ID)
	if err != nil {
		t.Fatalf("GetEndpointProbeByID: %v", err)
	}
	if refreshed.SecurityGrade == nil || *refreshed.SecurityGrade != "A" || refreshed.SecurityScore == nil || *refreshed.SecurityScore != 100 {
		t.Fatalf("unexpected probe summary after passive audit: %+v", refreshed)
	}

	observedMu.Lock()
	obsCount := len(observedSnaps)
	observedMu.Unlock()
	if obsCount != 1 {
		t.Fatalf("expected 1 OnSecurityResult callback, got %d", obsCount)
	}
}

func TestSchedulerFullModeCooldownPreservesLegacyTLSAndUnreachablePreservesSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)

	caCert, caX509 := makeRSATestCert(t, 2048, "Full Mode CA", nil, now.Add(-24*time.Hour), now.Add(365*24*time.Hour), nil, nil)
	leafCert, _ := makeRSATestCert(t, 2048, "full.example.com", []string{"full.example.com"}, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), caX509, caCert.PrivateKey)
	roots := x509.NewCertPool()
	roots.AddCert(caX509)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{leafCert},
		CipherSuites: allLegacyAndStandardCipherSuites(),
	}
	srv.StartTLS()
	defer srv.Close()

	probe, err := database.CreateEndpointProbe(ctx, db, database.EndpointProbeInput{
		Name:              "Full Legacy Cooldown Probe",
		ProbeType:         ProbeTypeHTTPS,
		Target:            "https://full.example.com/health",
		IntervalSec:       60,
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 299,
		FollowRedirects:   true,
		TLSVerify:         true,
		TLSWarnDays:       30,
		TLSCritDays:       7,
		Enabled:           true,
		SecurityAuditMode: string(SecurityAuditModeFull),
	})
	if err != nil {
		t.Fatalf("CreateEndpointProbe: %v", err)
	}

	var legacyDialCount atomic.Int32
	prober := &LegacyTLSProber{
		Timeout: 3 * time.Second,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			legacyDialCount.Add(1)
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dctx, network, srv.Listener.Addr().String())
		},
	}

	exec := NewExecutor(testBridgeDialer(t, srv.Listener.Addr().String()))
	exec.RootCAs = roots
	exec.Now = func() time.Time { return now }
	secStore := NewSecurityStore(db)

	// 1. First scheduled run: active legacy TLS check executes and detects TLS 1.1.
	res1, obs1 := exec.ExecuteWithObservation(ctx, probe)
	snap1, persisted1, err := RunSecurityAuditFromObservation(ctx, secStore, prober, nil, probe, obs1, false, res1.CheckedAt)
	if err != nil || !persisted1 || snap1 == nil {
		t.Fatalf("first full audit failed: persisted=%v err=%v", persisted1, err)
	}
	if legacyDialCount.Load() != 1 {
		t.Fatalf("expected 1 legacy dial on first run, got %d", legacyDialCount.Load())
	}
	if !snap1.TLSSummary.LegacyTLSChecked || !snap1.TLSSummary.LegacyTLSAccepted || snap1.Grade != "C" || snap1.Score != 74 {
		t.Fatalf("expected legacy TLS accepted C/74 on first run, got %+v", snap1)
	}

	// Reload probe so SecurityLegacyTLSCheckedAt is populated.
	probeAfter1, err := database.GetEndpointProbeByID(ctx, db, probe.ID)
	if err != nil {
		t.Fatalf("reload probe: %v", err)
	}
	if probeAfter1.SecurityLegacyTLSCheckedAt == nil {
		t.Fatal("expected SecurityLegacyTLSCheckedAt set after first full audit")
	}

	// 2. Second scheduled run 1 minute later (inside 6h cooldown):
	//    MUST NOT re-dial active legacy TLS check AND MUST preserve legacy_tls_accepted=true (no flapping!).
	t2 := now.Add(1 * time.Minute)
	exec.Now = func() time.Time { return t2 }
	res2, obs2 := exec.ExecuteWithObservation(ctx, probeAfter1)
	snap2, persisted2, err := RunSecurityAuditFromObservation(ctx, secStore, prober, nil, probeAfter1, obs2, false, res2.CheckedAt)
	if err != nil || !persisted2 || snap2 == nil {
		t.Fatalf("second full audit failed: persisted=%v err=%v", persisted2, err)
	}
	if legacyDialCount.Load() != 1 {
		t.Fatalf("cooldown violated: legacyDialCount=%d, want 1", legacyDialCount.Load())
	}
	if !snap2.TLSSummary.LegacyTLSChecked || !snap2.TLSSummary.LegacyTLSAccepted || snap2.Grade != "C" || snap2.Score != 74 {
		t.Fatalf("cooldown must preserve legacy TLS status without flapping, got %+v", snap2)
	}

	// 3. Unreachable probe (network error) MUST NOT overwrite the last valid snapshot with 0/F!
	unreachableDialer := &SafeDialer{
		Policy:   &IPPolicy{},
		Resolver: stubResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34")}},
		DialFunc: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("connection refused")
		},
	}
	downExec := NewExecutor(unreachableDialer)
	downRes, downObs := downExec.ExecuteWithObservation(ctx, probeAfter1)
	if downRes.Status != StatusDown || downObs.Captured {
		t.Fatalf("expected unreachable down result with Captured=false, got status=%s obs=%+v", downRes.Status, downObs)
	}
	snap3, persisted3, err := RunSecurityAuditFromObservation(ctx, secStore, prober, nil, probeAfter1, downObs, false, t2.Add(time.Minute))
	if err != nil || persisted3 || snap3 != nil {
		t.Fatalf("unreachable probe must skip snapshot overwrite: persisted=%v snap=%+v err=%v", persisted3, snap3, err)
	}

	// Stored snapshot remains intact from run 2!
	stored, err := secStore.GetProbeSecuritySnapshot(ctx, probe.ID)
	if err != nil || stored.Grade != "C" || stored.Score != 74 || !stored.TLSSummary.LegacyTLSAccepted {
		t.Fatalf("stored snapshot was unexpectedly altered after unreachable run: %+v err=%v", stored, err)
	}
}

func TestExecutorHTTPPassiveRedirectUpgradeDetection(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Plain HTTP server with no HTTPS redirect -> HTTPSUpgraded=false -> redirect.no_https_upgrade.
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()

	plainExec := NewExecutor(testBridgeDialer(t, plainSrv.Listener.Addr().String()))
	plainExec.Now = func() time.Time { return now }
	plainProbe := database.EndpointProbe{
		ID:                201,
		ProbeType:         ProbeTypeHTTP,
		Target:            "http://plain.example.com/",
		TimeoutMS:         5000,
		HTTPMethod:        "GET",
		ExpectedStatusMin: 200,
		ExpectedStatusMax: 399,
		FollowRedirects:   true,
		SecurityAuditMode: string(SecurityAuditModePassive),
	}
	_, obsPlain := plainExec.ExecuteWithObservation(ctx, plainProbe)
	if !obsPlain.Captured || !obsPlain.HTTPProbe || obsPlain.HTTPSUpgraded {
		t.Fatalf("expected Captured=true, HTTPProbe=true, HTTPSUpgraded=false, got %+v", obsPlain)
	}
	hdrPlain, fPlain := EvaluateHeaders(obsPlain.Headers, HeaderEvaluationOptions{
		IsHTTPS:       obsPlain.FinalIsHTTPS,
		HTTPProbe:     obsPlain.HTTPProbe,
		HTTPSUpgraded: obsPlain.HTTPSUpgraded,
	})
	if hdrPlain.HTTPSUpgraded == nil || *hdrPlain.HTTPSUpgraded || !hasFindingCode(fPlain, FindingRedirectNoHTTPSUpgrade) {
		t.Fatalf("expected redirect.no_https_upgrade, got summary=%+v findings=%+v", hdrPlain, fPlain)
	}

	// 2. HTTP server with 301 redirect to HTTPS (FollowRedirects=false still detects 301 Location -> https://).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://secure.example.com/app", http.StatusMovedPermanently)
	}))
	defer redirSrv.Close()

	redirExec := NewExecutor(testBridgeDialer(t, redirSrv.Listener.Addr().String()))
	redirProbe := plainProbe
	redirProbe.ID = 202
	redirProbe.FollowRedirects = false
	_, obsRedir := redirExec.ExecuteWithObservation(ctx, redirProbe)
	if !obsRedir.Captured || !obsRedir.HTTPSUpgraded {
		t.Fatalf("expected HTTPSUpgraded=true on 301 to https://, got %+v", obsRedir)
	}
}
