package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/vault"
)

// newServersFixture builds the full production handler stack over a real
// server service, a disposable database and mocked SSH collaborators.
type serversFixture struct {
	handler  http.Handler
	svc      *server.Service
	auth     *fakeAuth
	scanner  *fakeScanResult
	conn     *fakeTestResult
	log      bytes.Buffer
	vaultKey []byte
}

// fakeScanResult lets tests adjust the scan outcome.
type fakeScanResult struct {
	server.Scanner
	res server.ScanResult
	err error
}

func (f *fakeScanResult) ScanHostKey(context.Context, server.TestRequest) (server.ScanResult, error) {
	return f.res, f.err
}

type fakeTestResult struct {
	server.Connector
	res server.TestResult
	err error
}

func (f *fakeTestResult) Test(context.Context, server.TestRequest) (server.TestResult, error) {
	return f.res, f.err
}

var scanCandidate = server.ScanResult{
	Reason:      server.ScanReasonFound,
	Key:         "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeExample",
	KeyType:     "ssh-ed25519",
	Fingerprint: "SHA256:CANDIDATE",
}

func newServersFixture(t *testing.T, role auth.Role) *serversFixture {
	t.Helper()
	db := database.OpenTestDB(t)
	key := bytes.Repeat([]byte{0x5a}, 32)
	v := vault.New(key)
	scanner := &fakeScanResult{res: scanCandidate}
	conn := &fakeTestResult{}
	store := server.NewStore(db)
	svc := server.NewService(store, v, scanner, conn)

	f := &serversFixture{svc: svc, scanner: scanner, conn: conn, vaultKey: key}
	f.auth = &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "tester", Role: role}}
	f.handler = NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         f.auth,
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      svc,
	})
	return f
}

var _ sql.DB = sql.DB{} // keep import when tests change

// do is an authenticated request helper.
func (f *serversFixture) do(t *testing.T, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestServersRBACMatrix(t *testing.T) {
	cases := []struct {
		method, target, body string
		perm                 authz.Permission
	}{
		{http.MethodGet, "/api/v1/servers", "", authz.ServersRead},
		{http.MethodPost, "/api/v1/servers", `{"name":"a","hostname":"a.internal","username":"u","authMethod":"password"}`, authz.ServersCreate},
		{http.MethodGet, "/api/v1/servers/1", "", authz.ServersRead},
		{http.MethodPatch, "/api/v1/servers/1", `{"username":"u2"}`, authz.ServersUpdate},
		{http.MethodDelete, "/api/v1/servers/1", "", authz.ServersDelete},
		{http.MethodPost, "/api/v1/servers/1/scan", "", authz.ServersConnect},
		{http.MethodPost, "/api/v1/servers/1/host-key", `{"fingerprint":"SHA256:CANDIDATE"}`, authz.ServersUpdate},
		{http.MethodDelete, "/api/v1/servers/1/host-key", "", authz.ServersUpdate},
		{http.MethodPost, "/api/v1/servers/1/test", "", authz.ServersConnect},
		{http.MethodGet, "/api/v1/servers/1/capabilities", "", authz.ServersRead},
	}

	for _, c := range cases {
		for _, tc := range []struct {
			role auth.Role
		}{
			{auth.RoleAdmin},
			{auth.RoleOperator},
			{auth.RoleViewer},
		} {
			f := newServersFixture(t, tc.role)
			rec := f.do(t, c.method, c.target, c.body)
			if authz.HasPermission(tc.role, c.perm) {
				// Granted: any outcome except 401/403 (a 404 for an
				// endpoint on a missing server is a valid outcome).
				if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
					t.Errorf("%s %s as %s: granted but code = %d (%s)",
						c.method, c.target, tc.role, rec.Code, rec.Body.String())
				}
			} else if rec.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: denied role got code = %d, want 403 (%s)",
					c.method, c.target, tc.role, rec.Code, rec.Body.String())
			}
		}
		// Anonymous requests are rejected by authentication everywhere.
		f := newServersFixture(t, auth.RoleAdmin)
		req := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
		rec := httptest.NewRecorder()
		f.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s anonymous: code = %d, want 401", c.method, c.target, rec.Code)
		}
	}
}

func TestServersCreateContract(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)

	// Without credential → unset.
	rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-01","hostname":"Web.internal","username":"root","authMethod":"ssh_key"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["credentialStatus"] != "unset" || out["hostKeyStatus"] != "untrusted" ||
		out["hostname"] != "web.internal" || out["port"] != float64(22) {
		t.Fatalf("unexpected projection: %v", out)
	}

	// With password credential → ok.
	rec = f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-02","hostname":"web-02.internal","username":"root","authMethod":"password","credential":{"password":"hunter2"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with credential: %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"credentialStatus":"ok"`) {
		t.Fatalf("credentialStatus not ok: %s", body)
	}
	if strings.Contains(body, "hunter2") {
		t.Fatal("password leaked in response")
	}

	// Duplicate → 409.
	rec = f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-01","hostname":"other.internal","username":"root","authMethod":"password"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate: %d %s", rec.Code, rec.Body.String())
	}

	// Invalid hostname → 400.
	rec = f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"x","hostname":"http://evil","username":"root","authMethod":"password"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid hostname: %d %s", rec.Code, rec.Body.String())
	}

	// Method/credential mismatch → 400.
	rec = f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"x2","hostname":"x2.internal","username":"root","authMethod":"ssh_key","credential":{"password":"p"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatch: %d %s", rec.Code, rec.Body.String())
	}

	// Missing server → 404.
	rec = f.do(t, http.MethodGet, "/api/v1/servers/999", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersPatchRules(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-01","hostname":"web-01.internal","username":"root","authMethod":"password","credential":{"password":"hunter2"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	// Method change without credential → 400.
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/1", `{"authMethod":"ssh_key"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("method change without credential: %d %s", rec.Code, rec.Body.String())
	}

	// Metadata-only PATCH keeps the credential.
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/1", `{"port":2222}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("metadata patch: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["port"] != float64(2222) || out["credentialStatus"] != "ok" {
		t.Fatalf("patch projection: %v", out)
	}

	// Method change with matching credential → allowed.
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/1",
		`{"authMethod":"ssh_key","credential":{"privateKeyPEM":"-----BEGIN OPENSSH PRIVATE KEY----- fake fake fake fake fake fake fake fake fake fake fake fake END-----"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("method change with credential: %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out["authMethod"] != "ssh_key" || out["credentialStatus"] != "ok" {
		t.Fatalf("method change projection: %v", out)
	}

	// Contradicting method+credential → 400.
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/1",
		`{"authMethod":"password","credential":{"privateKeyPEM":"-----BEGIN OPENSSH PRIVATE KEY----- fake fake fake fake fake fake fake fake fake fake fake fake END-----"}}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("contradicting patch: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersHostKeyFlow(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	if rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-01","hostname":"web-01.internal","username":"root","authMethod":"password","credential":{"password":"hunter2"}}`); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	// Test before trust → outcome host_key_untrusted, 200.
	rec := f.do(t, http.MethodPost, "/api/v1/servers/1/test", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "host_key_untrusted") {
		t.Fatalf("test untrusted: %d %s", rec.Code, rec.Body.String())
	}

	// Scan → fingerprint, no DB write.
	rec = f.do(t, http.MethodPost, "/api/v1/servers/1/scan", "")
	if rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "SHA256:CANDIDATE") ||
		!strings.Contains(rec.Body.String(), "ssh-ed25519") {
		t.Fatalf("scan: %d %s", rec.Code, rec.Body.String())
	}

	// Trust with wrong fingerprint → 409, still untrusted.
	rec = f.do(t, http.MethodPost, "/api/v1/servers/1/host-key", `{"fingerprint":"SHA256:WRONG"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("wrong fingerprint: %d %s", rec.Code, rec.Body.String())
	}
	rec = f.do(t, http.MethodGet, "/api/v1/servers/1", "")
	if strings.Contains(rec.Body.String(), `"hostKeyStatus":"trusted"`) {
		t.Fatal("trusted after rejected fingerprint")
	}

	// Trust with the verified fingerprint → stored from the wire.
	rec = f.do(t, http.MethodPost, "/api/v1/servers/1/host-key", `{"fingerprint":"SHA256:CANDIDATE"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hostKeyStatus":"trusted"`) {
		t.Fatalf("trust: %d %s", rec.Code, rec.Body.String())
	}

	// Connected test now succeeds and reports capabilities.
	f.conn.res = server.TestResult{
		Reachable: true, Reason: server.OutcomeConnected,
		System: server.SystemInfo{OS: "fedora", Kernel: "6.12", Arch: "x86_64", Hostname: "srv1"},
		Capabilities: []server.Capability{
			{Capability: "systemctl", Available: true},
			{Capability: "sftp", Available: true},
		},
	}
	rec = f.do(t, http.MethodPost, "/api/v1/servers/1/test", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"reachable":true`) {
		t.Fatalf("test connected: %d %s", rec.Code, rec.Body.String())
	}

	// Capabilities endpoint mirrors the stored set.
	rec = f.do(t, http.MethodGet, "/api/v1/servers/1/capabilities", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "systemctl") {
		t.Fatalf("capabilities: %d %s", rec.Code, rec.Body.String())
	}

	// Host key changed: DB keeps the old key, outcome reports both
	// fingerprints.
	f.scanner.res.Fingerprint = "SHA256:NEWKEY"
	f.conn.res = server.TestResult{
		Reachable: false, Reason: server.OutcomeKeyChanged,
		StoredFingerprint: "SHA256:CANDIDATE", CandidateFingerprint: "SHA256:NEWKEY",
	}
	rec = f.do(t, http.MethodPost, "/api/v1/servers/1/test", "")
	if !strings.Contains(rec.Body.String(), `"reason":"host_key_changed"`) ||
		!strings.Contains(rec.Body.String(), "SHA256:CANDIDATE") ||
		!strings.Contains(rec.Body.String(), "SHA256:NEWKEY") {
		t.Fatalf("changed outcome: %s", rec.Body.String())
	}
	rec = f.do(t, http.MethodGet, "/api/v1/servers/1", "")
	if strings.Contains(rec.Body.String(), "NEWKEY") {
		t.Fatal("stored host key changed automatically")
	}

	// Revoke trust via DELETE.
	rec = f.do(t, http.MethodDelete, "/api/v1/servers/1/host-key", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"hostKeyStatus":"untrusted"`) {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersVaultUnavailable(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	f.svc = nil // not used after handler construction

	// Rebuild the handler with a nil-key vault.
	db := database.OpenTestDB(t)
	svc := server.NewService(server.NewStore(db), vault.New(nil), f.scanner, f.conn)
	handler := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "tester", Role: auth.RoleAdmin}},
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      svc,
	})
	do := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Inventory readable and manageable without the vault.
	if rec := do(http.MethodGet, "/api/v1/servers", ""); rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/v1/servers",
		`{"name":"a","hostname":"a.internal","username":"u","authMethod":"password"}`); rec.Code != http.StatusCreated {
		t.Fatalf("create without credential: %d %s", rec.Code, rec.Body.String())
	}
	// Credential-carrying create → 503 key_unavailable.
	if rec := do(http.MethodPost, "/api/v1/servers",
		`{"name":"b","hostname":"b.internal","username":"u","authMethod":"password","credential":{"password":"p"}}`); rec.Code != http.StatusServiceUnavailable ||
		!strings.Contains(rec.Body.String(), "key_unavailable") {
		t.Fatalf("create with credential: %d %s", rec.Code, rec.Body.String())
	}
	// Test on a server without credential → outcome credential_missing.
	if rec := do(http.MethodPost, "/api/v1/servers/1/host-key", `{"fingerprint":"SHA256:CANDIDATE"}`); rec.Code != http.StatusOK {
		t.Fatalf("trust: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(http.MethodPost, "/api/v1/servers/1/test", ""); rec.Code != http.StatusOK ||
		!strings.Contains(rec.Body.String(), "credential_missing") {
		t.Fatalf("test unset credential: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersSecretLeak(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	password := "sup3r-secret-password"
	secretBody := `{"name":"web-01","hostname":"web-01.internal","username":"root","authMethod":"password","credential":{"password":"` + password + `"}}`
	rec := f.do(t, http.MethodPost, "/api/v1/servers", secretBody)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}

	// The response, the request log, and every other response carry no
	// password, no ciphertext and no key material.
	if strings.Contains(rec.Body.String(), password) {
		t.Fatal("password leaked in create response")
	}
	if strings.Contains(f.log.String(), password) {
		t.Fatal("password leaked in logs")
	}
	if strings.Contains(f.log.String(), string(f.vaultKey)) {
		t.Fatal("vault key leaked in logs")
	}
	// Ciphertext format marker must not appear in any response.
	for _, path := range []string{"/api/v1/servers", "/api/v1/servers/1"} {
		rec := f.do(t, http.MethodGet, path, "")
		if strings.Contains(rec.Body.String(), "v1.") {
			t.Fatalf("ciphertext format leaked in %s: %s", path, rec.Body.String())
		}
	}
	// Error responses from a failed create also carry no secrets.
	rec = f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"web-01","hostname":"other.internal","username":"root","authMethod":"password","credential":{"password":"`+password+`"}}`)
	if rec.Code != http.StatusConflict || strings.Contains(rec.Body.String(), password) {
		t.Fatalf("duplicate create leaked secret: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersCrossOriginRejected(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/servers",
		strings.NewReader(`{"name":"a","hostname":"a.internal","username":"u","authMethod":"password"}`))
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin create: %d %s", rec.Code, rec.Body.String())
	}
}

func TestServersInvalidBodyAndUnknownFields(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	if rec := f.do(t, http.MethodPost, "/api/v1/servers", `{invalid`); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid JSON: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"a","hostname":"a.internal","username":"u","authMethod":"password","bogus":1}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, http.MethodPatch, "/api/v1/servers/notanumber", `{}`); rec.Code != http.StatusNotFound {
		t.Fatalf("bad id: %d", rec.Code)
	}
}

func TestServersJumpHostHTTPContract(t *testing.T) {
	f := newServersFixture(t, auth.RoleAdmin)
	rec := f.do(t, http.MethodPost, "/api/v1/servers",
		`{"name":"bastion-http","hostname":"bastion.local","username":"ops","authMethod":"password","credential":{"password":"secret"}}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bastion: %d %s", rec.Code, rec.Body.String())
	}
	var bastion serverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &bastion); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{
		"name":       "priv-http",
		"hostname":   "10.0.5.10",
		"port":       22,
		"username":   "ubuntu",
		"authMethod": "password",
		"jumpHostId": bastion.ID,
		"credential": map[string]string{"password": "secret"},
	})
	rec = f.do(t, http.MethodPost, "/api/v1/servers", string(body))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create with jumpHostId: %d %s", rec.Code, rec.Body.String())
	}
	var created serverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.JumpHostID == nil || *created.JumpHostID != bastion.ID || created.JumpHostName != "bastion-http" {
		t.Fatalf("created jumpHost = (%v, %q), want (%d, bastion-http)", created.JumpHostID, created.JumpHostName, bastion.ID)
	}

	rec = f.do(t, http.MethodDelete, "/api/v1/servers/"+strconv.FormatInt(bastion.ID, 10), "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("delete in-use bastion: %d %s, want 409", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "jump_host_in_use") || !strings.Contains(rec.Body.String(), "priv-http") {
		t.Fatalf("expected jump_host_in_use + priv-http, got %s", rec.Body.String())
	}

	selfPatch, _ := json.Marshal(map[string]any{"jumpHostId": bastion.ID})
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/"+strconv.FormatInt(bastion.ID, 10), string(selfPatch))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("self jumpHostId patch: %d %s, want 400", rec.Code, rec.Body.String())
	}

	rec = f.do(t, http.MethodPatch, "/api/v1/servers/"+strconv.FormatInt(created.ID, 10), `{"jumpHostId":null}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear jumpHostId: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.JumpHostID != nil {
		t.Fatalf("expected nil jumpHostId after clear, got %v", created.JumpHostID)
	}

	rec = f.do(t, http.MethodDelete, "/api/v1/servers/"+strconv.FormatInt(bastion.ID, 10), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("delete cleared bastion: %d %s", rec.Code, rec.Body.String())
	}
}
