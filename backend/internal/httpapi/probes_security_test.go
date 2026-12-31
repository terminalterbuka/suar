package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/probes"
)

type probeSecBridgeResolver struct{}

func (probeSecBridgeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
}

func makeProbeSecTestCert(t *testing.T, cn string, now time.Time) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		DNSNames:              []string{cn},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(90 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, parsed
}

func TestProbesSecurityAuditAPIRBACValidationAndBaseline(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	cert, x509Cert := makeProbeSecTestCert(t, "sec.example.com", now)
	roots := x509.NewCertPool()
	roots.AddCert(x509Cert)

	var hstsEnabled bool
	var headerMu sync.Mutex
	hstsEnabled = true

	tlsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		headerMu.Lock()
		sendHSTS := hstsEnabled
		headerMu.Unlock()
		if sendHSTS {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.Header().Set("Set-Cookie", "sid=SUPER_SECRET_SHOULD_NOT_LEAK")
		w.WriteHeader(http.StatusOK)
	}))
	tlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	db := database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'operator', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}

	fakeA := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	aud := &probeTestAudit{}
	policy, _ := probes.NewIPPolicy(nil)
	dialer := &probes.SafeDialer{
		Policy:   policy,
		Resolver: probeSecBridgeResolver{},
		DialFunc: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(dctx, network, tlsSrv.Listener.Addr().String())
		},
	}
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	exec := probes.NewExecutor(dialer)
	exec.RootCAs = roots
	exec.Now = clock
	exec.Log = slog.New(slog.DiscardHandler)

	var secEventsMu sync.Mutex
	var secEvents []probes.ProbeSecuritySnapshot
	var disabledCount int

	h := NewHandler(Deps{
		Log:  slog.New(slog.DiscardHandler),
		Auth: fakeA,
		Probes: &ProbesDeps{
			DB:            db,
			Executor:      exec,
			SecurityStore: probes.NewSecurityStore(db),
			Audit:         aud,
			Now:           clock,
			OnSecurityResult: func(_ context.Context, _ database.EndpointProbe, snap probes.ProbeSecuritySnapshot, _ bool) {
				secEventsMu.Lock()
				secEvents = append(secEvents, snap)
				secEventsMu.Unlock()
			},
			OnSecurityDisabled: func(_ context.Context, _ database.EndpointProbe) {
				secEventsMu.Lock()
				disabledCount++
				secEventsMu.Unlock()
			},
		},
	})

	doRaw := func(method, path, rawBody string, authed bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(rawBody))
		if authed {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "ok"})
		}
		if rawBody != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Validation: reject incompatible modes and trailing/unknown JSON with 400.
	badPayloads := []string{
		`{"name":"bad-tcp-full","probeType":"tcp","target":"example.com:443","security_audit_mode":"full"}`,
		`{"name":"bad-tcp-passive","probeType":"tcp","target":"example.com:443","security_audit_mode":"passive"}`,
		`{"name":"bad-http-full","probeType":"http","target":"http://example.com","security_audit_mode":"full"}`,
		`{"name":"bad-icmp-passive","probeType":"icmp","target":"example.com","security_audit_mode":"passive"}`,
		`{"name":"bad-mode","probeType":"https","target":"https://example.com","security_audit_mode":"ultra"}`,
		`{"name":"trailing","probeType":"https","target":"https://example.com","security_audit_mode":"passive"}{"extra":1}`,
		`{"name":"unknown","probeType":"https","target":"https://example.com","unknown_field":true}`,
	}
	for _, body := range badPayloads {
		if rec := doRaw(http.MethodPost, "/api/v1/probes", body, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	// 2. Create HTTPS probe with security_audit_mode = "passive".
	createRec := doRaw(http.MethodPost, "/api/v1/probes", `{
		"name": "Secure API",
		"probeType": "https",
		"target": "https://sec.example.com/health",
		"security_audit_mode": "passive"
	}`, true)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create probe expected 201, got %d: %s", createRec.Code, createRec.Body.String())
	}
	var created probeItemResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode create: %v", err)
	}
	probeID := created.Probe.ID
	if created.Probe.SecurityAuditMode != "passive" || created.Probe.SecurityGrade != nil || created.Probe.SecurityScore != nil || created.Probe.SecurityDriftDetected {
		t.Fatalf("unexpected initial security fields: %+v", created.Probe)
	}

	// 3. Reject changing probeType to tcp while security_audit_mode remains passive.
	badTypeUpdate := doRaw(http.MethodPut, fmt.Sprintf("/api/v1/probes/%d", probeID), `{
		"probeType": "tcp",
		"target": "sec.example.com:443"
	}`, true)
	if badTypeUpdate.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when changing to tcp with passive audit mode, got %d: %s", badTypeUpdate.Code, badTypeUpdate.Body.String())
	}

	// 4. GET /api/v1/probes/{id}/security before audit: 401 unauth, 200 audited=false for viewer/operator/admin.
	if rec := doRaw(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/security", probeID), "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /security expected 401, got %d", rec.Code)
	}
	if rec := doRaw(http.MethodGet, "/api/v1/probes/999999/security", "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("nonexistent GET /security expected 404, got %d", rec.Code)
	}

	for _, id := range []auth.Identity{
		{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll},
		{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll},
		{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
	} {
		fakeA.loginUser = id
		rec := doRaw(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/security", probeID), "", true)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GET /security expected 200, got %d: %s", id.Role, rec.Code, rec.Body.String())
		}
		var secResp probeSecurityResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &secResp); err != nil {
			t.Fatalf("decode security resp: %v", err)
		}
		if secResp.ProbeID != probeID || secResp.SecurityAuditMode != "passive" || secResp.Audited || secResp.Snapshot != nil {
			t.Fatalf("unexpected unaudited response: %+v", secResp)
		}
	}

	// Baseline acceptance before any snapshot -> 409 Conflict.
	fakeA.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	if rec := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/security/baseline", probeID), "", true); rec.Code != http.StatusConflict {
		t.Fatalf("accept baseline before audit expected 409, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Run probe manually -> captures passive security audit -> Grade A / 100.
	run1 := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", probeID), "", true)
	if run1.Code != http.StatusOK {
		t.Fatalf("run 1 expected 200, got %d: %s", run1.Code, run1.Body.String())
	}
	var runResp1 probeRunResponse
	if err := json.Unmarshal(run1.Body.Bytes(), &runResp1); err != nil {
		t.Fatalf("decode run1: %v", err)
	}
	if runResp1.Probe.SecurityGrade == nil || *runResp1.Probe.SecurityGrade != "A" ||
		runResp1.Probe.SecurityScore == nil || *runResp1.Probe.SecurityScore != 100 ||
		runResp1.Probe.SecurityDriftDetected || runResp1.Probe.SecurityAuditedAt == nil {
		t.Fatalf("unexpected probe summary after run 1: %+v", runResp1.Probe)
	}

	// Verify GET /api/v1/probes list includes security_* fields.
	listRec := doRaw(http.MethodGet, "/api/v1/probes", "", true)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list probes expected 200, got %d", listRec.Code)
	}
	var listResp probeListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || len(listResp.Probes) != 1 {
		t.Fatalf("decode list: %v len=%d", err, len(listResp.Probes))
	}
	if listResp.Probes[0].SecurityGrade == nil || *listResp.Probes[0].SecurityGrade != "A" {
		t.Fatalf("list probes missing security_grade: %+v", listResp.Probes[0])
	}

	// Verify GET /security returns audited=true and zero secret header leaks.
	secAfter1 := doRaw(http.MethodGet, fmt.Sprintf("/api/v1/probes/%d/security", probeID), "", true)
	if secAfter1.Code != http.StatusOK {
		t.Fatalf("GET /security after run 1 expected 200, got %d", secAfter1.Code)
	}
	if strings.Contains(secAfter1.Body.String(), "SUPER_SECRET_SHOULD_NOT_LEAK") || strings.Contains(secAfter1.Body.String(), "Set-Cookie") {
		t.Fatalf("secret header leaked in GET /security response: %s", secAfter1.Body.String())
	}

	// 6. Remove HSTS header and run again (advance clock past run cooldown) -> triggers drift!
	headerMu.Lock()
	hstsEnabled = false
	headerMu.Unlock()
	nowMu.Lock()
	now = now.Add(30 * time.Second)
	nowMu.Unlock()

	run2 := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/run", probeID), "", true)
	if run2.Code != http.StatusOK {
		t.Fatalf("run 2 expected 200, got %d: %s", run2.Code, run2.Body.String())
	}
	var runResp2 probeRunResponse
	if err := json.Unmarshal(run2.Body.Bytes(), &runResp2); err != nil {
		t.Fatalf("decode run2: %v", err)
	}
	if !runResp2.Probe.SecurityDriftDetected || runResp2.Probe.SecurityGrade == nil || *runResp2.Probe.SecurityGrade != "B" {
		t.Fatalf("expected drift_detected=true grade=B after removing HSTS, got %+v", runResp2.Probe)
	}

	// 7. POST /api/v1/probes/{id}/security/baseline RBAC & strict JSON:
	//    - viewer MUST get 403 Forbidden
	//    - trailing/unknown JSON MUST get 400 Bad Request
	//    - operator succeeds 200 OK, resets drift_detected=false, writes audit_logs, and notifies alert resolve!
	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/security/baseline", probeID), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST /security/baseline expected 403, got %d", rec.Code)
	}

	fakeA.loginUser = auth.Identity{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	if rec := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/security/baseline", probeID), `{"unknown":1}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field on POST /security/baseline expected 400, got %d", rec.Code)
	}
	if rec := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/security/baseline", probeID), `{}{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON on POST /security/baseline expected 400, got %d", rec.Code)
	}

	acceptRec := doRaw(http.MethodPost, fmt.Sprintf("/api/v1/probes/%d/security/baseline", probeID), `{}`, true)
	if acceptRec.Code != http.StatusOK {
		t.Fatalf("operator POST /security/baseline expected 200, got %d: %s", acceptRec.Code, acceptRec.Body.String())
	}
	var acceptedResp probeSecurityResponse
	if err := json.Unmarshal(acceptRec.Body.Bytes(), &acceptedResp); err != nil {
		t.Fatalf("decode accepted baseline: %v", err)
	}
	if !acceptedResp.Audited || acceptedResp.Snapshot == nil || acceptedResp.Snapshot.DriftDetected || len(acceptedResp.Snapshot.DriftSummary) != 0 {
		t.Fatalf("expected drift cleared after baseline accept, got %+v", acceptedResp)
	}
	if aud.count(audit.ActionProbeSecurityBaselineAccepted) != 1 {
		t.Fatalf("expected 1 %s audit log, got %d", audit.ActionProbeSecurityBaselineAccepted, aud.count(audit.ActionProbeSecurityBaselineAccepted))
	}

	// 8. Disabling security_audit_mode -> "off" fires OnSecurityDisabled to resolve any active alerts.
	disableRec := doRaw(http.MethodPatch, fmt.Sprintf("/api/v1/probes/%d", probeID), `{"security_audit_mode":"off"}`, true)
	if disableRec.Code != http.StatusOK {
		t.Fatalf("PATCH security_audit_mode=off expected 200, got %d: %s", disableRec.Code, disableRec.Body.String())
	}
	secEventsMu.Lock()
	gotDisabled := disabledCount
	gotSecEvents := len(secEvents)
	secEventsMu.Unlock()
	if gotDisabled != 1 {
		t.Fatalf("expected OnSecurityDisabled called once, got %d", gotDisabled)
	}
	if gotSecEvents != 3 { // run1 + run2 + acceptBaseline
		t.Fatalf("expected 3 OnSecurityResult notifications, got %d", gotSecEvents)
	}
}
