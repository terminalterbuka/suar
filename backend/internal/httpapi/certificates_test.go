package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/cert"
	"suar/internal/database"
	"suar/internal/probes"
	"suar/internal/server"
)

type staticCertTestResolver struct{ addr netip.Addr }

func (r staticCertTestResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}

func testCertLocalDialer(targetAddr string) cert.DialContextFunc {
	d := &probes.SafeDialer{
		Policy:   &probes.IPPolicy{},
		Resolver: staticCertTestResolver{addr: netip.MustParseAddr("93.184.216.34")},
		DialFunc: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
	}
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, "test.example.com:443")
	}
}

type certAPIFixture struct {
	handler  http.Handler
	auth     *fakeAuth
	store    *server.Store
	prodSrv  int64
	stgSrv   int64
	prodGrp  int64
	tlsHost  string
	tlsPort  int
	tlsClose func()
}

func newCertAPIFixture(t *testing.T) *certAPIFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'op-prod', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}
	auditStore := audit.NewStore(db)
	srvStore := server.NewStore(db)

	prodSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "prod-01", Hostname: "10.0.1.10", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	stgSrv, err := srvStore.Create(ctx, nil, server.Server{
		Name: "stg-01", Hostname: "10.0.2.10", Port: 22, Username: "root",
		AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodGrp, err := srvStore.CreateGroup(ctx, nil, server.Group{Name: "production"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srvStore.ReplaceServerGroups(ctx, nil, prodSrv.ID, []int64{prodGrp.ID}); err != nil {
		t.Fatal(err)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	tlsHost, tlsPortStr, err := net.SplitHostPort(tlsSrv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tlsPort, err := strconv.Atoi(tlsPortStr)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(tlsSrv.Certificate())

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	certSvc := cert.NewService(cert.ServiceOptions{
		DB:        db,
		Audit:     auditStore,
		Inspector: &cert.Inspector{Timeout: 5 * time.Second, RootCAs: pool, Now: func() time.Time { return now }, DialContext: testCertLocalDialer(tlsSrv.Listener.Addr().String())},
		Clock:     func() time.Time { return now },
	})

	authSvc := &fakeAuth{
		loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
	}
	handler := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil)),
		Auth:         authSvc,
		ScopeChecker: srvStore,
		Certificates: certSvc,
	})

	t.Cleanup(tlsSrv.Close)
	return &certAPIFixture{
		handler:  handler,
		auth:     authSvc,
		store:    srvStore,
		prodSrv:  prodSrv.ID,
		stgSrv:   stgSrv.ID,
		prodGrp:  prodGrp.ID,
		tlsHost:  tlsHost,
		tlsPort:  tlsPort,
		tlsClose: tlsSrv.Close,
	}
}

func (f *certAPIFixture) do(method, path, body string, authed bool) *httptest.ResponseRecorder {
	var rBody *strings.Reader
	if body != "" {
		rBody = strings.NewReader(body)
	} else {
		rBody = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, rBody)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", "https://suar.example")
		req.Host = "suar.example"
	}
	if authed {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestCertificatesCRUDCheckAndRBAC(t *testing.T) {
	f := newCertAPIFixture(t)

	// Unauthenticated request returns 401.
	if rec := f.do(http.MethodGet, "/api/v1/certificates", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET = %d, want 401", rec.Code)
	}

	// Bad inputs return 400.
	badPayloads := []string{
		`{"name":"bad","host":"","port":443}`,
		`{"name":"bad","host":"example.com","port":70000}`,
		`{"name":"bad","host":"example.com","port":443,"warningDays":7,"criticalDays":10}`,
	}
	for _, body := range badPayloads {
		if rec := f.do(http.MethodPost, "/api/v1/certificates", body, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST %s = %d, want 400: %s", body, rec.Code, rec.Body.String())
		}
	}

	// Create linked certificate (disabled initial background poll so Check tests synchronous execution cleanly).
	createBody := fmt.Sprintf(
		`{"name":"Prod Ingress","host":%q,"port":%d,"serverId":%d,"enabled":false,"warningDays":30,"criticalDays":7}`,
		f.tlsHost, f.tlsPort, f.prodSrv,
	)
	createRec := f.do(http.MethodPost, "/api/v1/certificates", createBody, true)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /certificates = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created certificateItemResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Certificate.Status != "pending" || created.Certificate.ServerID == nil || *created.Certificate.ServerID != f.prodSrv {
		t.Fatalf("created = %+v", created.Certificate)
	}

	// Trigger on-demand check and verify metadata + valid status.
	checkPath := fmt.Sprintf("/api/v1/certificates/%d/check", created.Certificate.ID)
	checkRec := f.do(http.MethodPost, checkPath, "", true)
	if checkRec.Code != http.StatusOK {
		t.Fatalf("POST %s = %d: %s", checkPath, checkRec.Code, checkRec.Body.String())
	}
	var checked certificateItemResponse
	if err := json.Unmarshal(checkRec.Body.Bytes(), &checked); err != nil {
		t.Fatal(err)
	}
	if checked.Certificate.Status != "valid" || checked.Certificate.ChainValid == nil || !*checked.Certificate.ChainValid {
		t.Fatalf("checked = %+v", checked.Certificate)
	}
	if checked.Certificate.FingerprintSHA256 == nil || *checked.Certificate.FingerprintSHA256 == "" {
		t.Fatalf("expected fingerprint after check: %+v", checked.Certificate)
	}

	// Viewer can read list & item, but cannot mutate or trigger checks.
	f.auth.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := f.do(http.MethodGet, "/api/v1/certificates", "", true); rec.Code != http.StatusOK {
		t.Fatalf("viewer GET = %d: %s", rec.Code, rec.Body.String())
	}
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/certificates", `{"name":"x","host":"example.com","port":443}`},
		{http.MethodPatch, fmt.Sprintf("/api/v1/certificates/%d", created.Certificate.ID), `{"name":"y"}`},
		{http.MethodPost, checkPath, ""},
		{http.MethodDelete, fmt.Sprintf("/api/v1/certificates/%d", created.Certificate.ID), ""},
	} {
		if rec := f.do(tc.method, tc.path, tc.body, true); rec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	// Admin updates and deletes cleanly.
	f.auth.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	patchRec := f.do(http.MethodPatch, fmt.Sprintf("/api/v1/certificates/%d", created.Certificate.ID), `{"name":"Prod Ingress Updated","serverId":null}`, true)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH = %d: %s", patchRec.Code, patchRec.Body.String())
	}
	var patched certificateItemResponse
	if err := json.Unmarshal(patchRec.Body.Bytes(), &patched); err != nil {
		t.Fatal(err)
	}
	if patched.Certificate.Name != "Prod Ingress Updated" || patched.Certificate.ServerID != nil {
		t.Fatalf("patched = %+v", patched.Certificate)
	}

	delRec := f.do(http.MethodDelete, fmt.Sprintf("/api/v1/certificates/%d", created.Certificate.ID), "", true)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d: %s", delRec.Code, delRec.Body.String())
	}
}

func TestCertificatesScopedRBAC(t *testing.T) {
	f := newCertAPIFixture(t)

	// Admin seeds one prod-linked cert, one staging-linked cert, and one standalone cert.
	seed := func(name string, serverID *int64) int64 {
		t.Helper()
		srvField := "null"
		if serverID != nil {
			srvField = strconv.FormatInt(*serverID, 10)
		}
		body := fmt.Sprintf(`{"name":%q,"host":%q,"port":%d,"serverId":%s,"enabled":false}`,
			name, f.tlsHost, f.tlsPort, srvField)
		rec := f.do(http.MethodPost, "/api/v1/certificates", body, true)
		if rec.Code != http.StatusCreated {
			t.Fatalf("seed %s = %d: %s", name, rec.Code, rec.Body.String())
		}
		var item certificateItemResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
			t.Fatal(err)
		}
		return item.Certificate.ID
	}

	prodCertID := seed("prod-cert", &f.prodSrv)
	stgCertID := seed("staging-cert", &f.stgSrv)
	_ = seed("standalone-cert", nil)

	// Restricted operator in production group.
	f.auth.loginUser = auth.Identity{
		ID:            2,
		Username:      "op-prod",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: f.prodGrp, Name: "production"}},
	}

	listRec := f.do(http.MethodGet, "/api/v1/certificates", "", true)
	if listRec.Code != http.StatusOK {
		t.Fatalf("restricted GET /certificates = %d: %s", listRec.Code, listRec.Body.String())
	}
	var listed certificateListResponse
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if listed.Summary.Total != 2 || len(listed.Certificates) != 2 {
		t.Fatalf("restricted list = %+v, want 2 certs (prod + standalone)", listed)
	}
	if strings.Contains(listRec.Body.String(), "staging-cert") {
		t.Fatalf("restricted list leaked staging-cert: %s", listRec.Body.String())
	}

	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/certificates?serverId=%d", f.stgSrv), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("restricted GET ?serverId=staging = %d, want 403", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/certificates/%d", prodCertID), "", true); rec.Code != http.StatusOK {
		t.Fatalf("restricted GET prod cert = %d, want 200", rec.Code)
	}
	if rec := f.do(http.MethodGet, fmt.Sprintf("/api/v1/certificates/%d", stgCertID), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("restricted GET staging cert = %d, want 403", rec.Code)
	}
	if rec := f.do(http.MethodPost, fmt.Sprintf("/api/v1/certificates/%d/check", stgCertID), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("restricted check staging cert = %d, want 403", rec.Code)
	}
	if rec := f.do(http.MethodPost, "/api/v1/certificates", fmt.Sprintf(`{"name":"x","host":"ex.com","port":443,"serverId":%d}`, f.stgSrv), true); rec.Code != http.StatusForbidden {
		t.Fatalf("restricted create on staging server = %d, want 403", rec.Code)
	}
}
