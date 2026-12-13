package httpapi

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/database"
	"suar/internal/server"
	"suar/internal/vault"
)

type sshKeyFixture struct {
	handler  http.Handler
	db       *sql.DB
	auth     *fakeAuth
	svc      *server.SSHKeyService
	srvSvc   *server.Service
	log      bytes.Buffer
	vaultKey []byte
}

func insertHTTPTestUser(t *testing.T, db *sql.DB, username string, role auth.Role) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(
		`INSERT INTO users (username, password_hash, role) VALUES ($1, 'hash', $2) RETURNING id`,
		username, string(role),
	).Scan(&id); err != nil {
		t.Fatalf("insert test user: %v", err)
	}
	return id
}

func newSSHKeyFixture(t *testing.T, role auth.Role, key []byte, auditWriter interface {
	InsertTx(context.Context, *sql.Tx, audit.Event) error
}) *sshKeyFixture {
	t.Helper()
	db := database.OpenTestDB(t)
	userID := insertHTTPTestUser(t, db, "http-tester", role)
	v := vault.New(key)
	store := server.NewStore(db)
	scanner := &fakeScanResult{res: scanCandidate}
	conn := &fakeTestResult{}
	srvSvc := server.NewService(store, v, scanner, conn)
	if auditWriter == nil {
		auditWriter = audit.NewStore(db)
	}
	sshKeySvc := server.NewSSHKeyService(store, v, auditWriter)

	f := &sshKeyFixture{
		db:       db,
		svc:      sshKeySvc,
		srvSvc:   srvSvc,
		vaultKey: key,
		auth: &fakeAuth{
			loginUser: auth.Identity{ID: userID, Username: "http-tester", Role: role},
		},
	}
	f.handler = NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(&f.log, nil)),
		Auth:         f.auth,
		SessionTTL:   3600,
		CookieSecure: false,
		Servers:      srvSvc,
		SSHKeys:      sshKeySvc,
	})
	return f
}

func (f *sshKeyFixture) do(t *testing.T, method, target, body, origin string, withCookie bool) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	req.Host = "suar.example"
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if withCookie {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

type failingAuditTx struct{}

func (failingAuditTx) InsertTx(context.Context, *sql.Tx, audit.Event) error {
	return errors.New("audit store unavailable")
}

func TestSSHKeysRBACAndOrigin(t *testing.T) {
	vaultKey := bytes.Repeat([]byte{0x42}, 32)
	cases := []struct {
		method, target, body string
		perm                 authz.Permission
	}{
		{http.MethodGet, "/api/v1/ssh-keys", "", authz.SSHKeysRead},
		{http.MethodGet, "/api/v1/ssh-keys/1", "", authz.SSHKeysRead},
		{http.MethodPost, "/api/v1/ssh-keys", `{"name":"k1","privateKey":"bad"}`, authz.SSHKeysManage},
		{http.MethodPost, "/api/v1/ssh-keys/generate", `{"name":"k2"}`, authz.SSHKeysManage},
		{http.MethodPatch, "/api/v1/ssh-keys/1", `{"name":"k3"}`, authz.SSHKeysManage},
		{http.MethodPost, "/api/v1/ssh-keys/1/rotate", `{"mode":"generate"}`, authz.SSHKeysManage},
		{http.MethodDelete, "/api/v1/ssh-keys/1", "", authz.SSHKeysManage},
	}

	for _, c := range cases {
		for _, role := range []auth.Role{auth.RoleAdmin, auth.RoleOperator, auth.RoleViewer} {
			f := newSSHKeyFixture(t, role, vaultKey, nil)
			rec := f.do(t, c.method, c.target, c.body, "http://suar.example", true)
			if authz.HasPermission(role, c.perm) {
				if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
					t.Fatalf("%s %s as %s: granted but got %d (%s)", c.method, c.target, role, rec.Code, rec.Body.String())
				}
			} else if rec.Code != http.StatusForbidden {
				t.Fatalf("%s %s as %s: denied got %d, want 403 (%s)", c.method, c.target, role, rec.Code, rec.Body.String())
			}
		}

		// Anonymous -> 401.
		f := newSSHKeyFixture(t, auth.RoleAdmin, vaultKey, nil)
		rec := f.do(t, c.method, c.target, c.body, "http://suar.example", false)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s anonymous: got %d, want 401", c.method, c.target, rec.Code)
		}
	}

	// Cross-origin CSRF rejection on state-changing routes -> 403.
	f := newSSHKeyFixture(t, auth.RoleAdmin, vaultKey, nil)
	for _, tc := range []struct {
		method, target, body string
	}{
		{http.MethodPost, "/api/v1/ssh-keys", `{"name":"k","privateKey":"x"}`},
		{http.MethodPost, "/api/v1/ssh-keys/generate", `{"name":"k"}`},
		{http.MethodPatch, "/api/v1/ssh-keys/1", `{"name":"k"}`},
		{http.MethodPost, "/api/v1/ssh-keys/1/rotate", `{"mode":"generate"}`},
		{http.MethodDelete, "/api/v1/ssh-keys/1", ""},
	} {
		rec := f.do(t, tc.method, tc.target, tc.body, "https://evil.example", true)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("cross-origin %s %s = %d, want 403", tc.method, tc.target, rec.Code)
		}
	}
}

func TestSSHKeysLifecycleServersAndSecretRedaction(t *testing.T) {
	vaultKey := bytes.Repeat([]byte{0x77}, 32)
	f := newSSHKeyFixture(t, auth.RoleAdmin, vaultKey, nil)

	passphrase := "super-secret-passphrase"
	plainPEM, _, err := server.GenerateEd25519Key("plain-import", "")
	if err != nil {
		t.Fatal(err)
	}
	encPEM, _, err := server.GenerateEd25519Key("enc-import", passphrase)
	if err != nil {
		t.Fatal(err)
	}

	// Generate key via API -> 201.
	rec := f.do(t, http.MethodPost, "/api/v1/ssh-keys/generate",
		`{"name":"deploy-ed25519","description":"Generated key","passphrase":"`+passphrase+`"}`,
		"http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("generate: %d %s", rec.Code, rec.Body.String())
	}
	var genResp sshKeyResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &genResp); err != nil {
		t.Fatal(err)
	}
	if genResp.Name != "deploy-ed25519" || !genResp.HasPassphrase || genResp.KeyType != "ssh-ed25519" ||
		!strings.HasPrefix(genResp.FingerprintSHA256, "SHA256:") {
		t.Fatalf("unexpected generate response: %+v", genResp)
	}

	// Import plain & encrypted PEM -> 201.
	importReq, _ := json.Marshal(map[string]string{
		"name":        "imported-plain",
		"description": "Imported key",
		"privateKey":  plainPEM,
	})
	rec = f.do(t, http.MethodPost, "/api/v1/ssh-keys", string(importReq), "http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("import plain: %d %s", rec.Code, rec.Body.String())
	}

	encReq, _ := json.Marshal(map[string]string{
		"name":       "imported-enc",
		"privateKey": encPEM,
		"passphrase": passphrase,
	})
	rec = f.do(t, http.MethodPost, "/api/v1/ssh-keys", string(encReq), "http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("import encrypted: %d %s", rec.Code, rec.Body.String())
	}

	// Create server with vault_key + sshKeyId -> 201.
	srvBody, _ := json.Marshal(map[string]any{
		"name":       "vault-node-1",
		"hostname":   "vault-node-1.internal",
		"username":   "root",
		"authMethod": "vault_key",
		"credential": map[string]any{"sshKeyId": genResp.ID},
	})
	rec = f.do(t, http.MethodPost, "/api/v1/servers", string(srvBody), "http://suar.example", true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create vault_key server: %d %s", rec.Code, rec.Body.String())
	}
	var srvOut serverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &srvOut); err != nil {
		t.Fatal(err)
	}
	if srvOut.AuthMethod != "vault_key" || srvOut.CredentialStatus != "ok" ||
		srvOut.SSHKeyID == nil || *srvOut.SSHKeyID != genResp.ID ||
		srvOut.SSHKeyName != "deploy-ed25519" || srvOut.SSHKeyFingerprint != genResp.FingerprintSHA256 {
		t.Fatalf("unexpected server response: %+v", srvOut)
	}

	// Create server with missing sshKeyId -> 404 not_found.
	missingSrvBody, _ := json.Marshal(map[string]any{
		"name":       "missing-ref",
		"hostname":   "missing-ref.internal",
		"username":   "root",
		"authMethod": "vault_key",
		"credential": map[string]any{"sshKeyId": 99999},
	})
	rec = f.do(t, http.MethodPost, "/api/v1/servers", string(missingSrvBody), "http://suar.example", true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing sshKeyId server create: %d %s", rec.Code, rec.Body.String())
	}

	// GET /api/v1/ssh-keys/{id} shows attached server.
	rec = f.do(t, http.MethodGet, "/api/v1/ssh-keys/"+strconv.FormatInt(genResp.ID, 10), "", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("get detail: %d %s", rec.Code, rec.Body.String())
	}
	var detail sshKeyDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.AttachedServerCount != 1 || len(detail.AttachedServers) != 1 ||
		detail.AttachedServers[0].ID != srvOut.ID || detail.AttachedServers[0].Host != "vault-node-1.internal" {
		t.Fatalf("detail attachedServers = %+v", detail)
	}

	// PATCH metadata -> 200.
	rec = f.do(t, http.MethodPatch, "/api/v1/ssh-keys/"+strconv.FormatInt(genResp.ID, 10),
		`{"name":"deploy-primary","description":"Renamed"}`, "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("patch ssh key: %d %s", rec.Code, rec.Body.String())
	}

	// Rotate -> 200, updates fingerprint.
	rec = f.do(t, http.MethodPost, "/api/v1/ssh-keys/"+strconv.FormatInt(genResp.ID, 10)+"/rotate",
		`{"mode":"generate","passphrase":"`+passphrase+`"}`, "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate ssh key: %d %s", rec.Code, rec.Body.String())
	}
	var rotated sshKeyResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &rotated)
	if rotated.FingerprintSHA256 == genResp.FingerprintSHA256 || rotated.AttachedServerCount != 1 {
		t.Fatalf("rotated = %+v", rotated)
	}

	// Delete while attached -> 409 key_in_use.
	rec = f.do(t, http.MethodDelete, "/api/v1/ssh-keys/"+strconv.FormatInt(genResp.ID, 10), "", "http://suar.example", true)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "key_in_use" {
		t.Fatalf("delete in use: %d %s", rec.Code, rec.Body.String())
	}

	// Switch server from vault_key to password -> 200, then delete key -> 200 {"ok": true}.
	rec = f.do(t, http.MethodPatch, "/api/v1/servers/"+strconv.FormatInt(srvOut.ID, 10),
		`{"authMethod":"password","credential":{"password":"pw-123"}}`, "http://suar.example", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("switch server to password: %d %s", rec.Code, rec.Body.String())
	}
	rec = f.do(t, http.MethodDelete, "/api/v1/ssh-keys/"+strconv.FormatInt(genResp.ID, 10), "", "http://suar.example", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("delete after detach: %d %s", rec.Code, rec.Body.String())
	}

	// List keys and inspect all HTTP responses + audit_events.metadata for secret leakage.
	listRec := f.do(t, http.MethodGet, "/api/v1/ssh-keys", "", "", true)
	if listRec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", listRec.Code, listRec.Body.String())
	}
	for _, body := range []string{listRec.Body.String(), rec.Body.String(), f.log.String()} {
		for _, forbidden := range []string{"BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", passphrase, plainPEM, encPEM} {
			if strings.Contains(body, forbidden) {
				t.Fatalf("secret leaked (%q): %s", forbidden, body)
			}
		}
	}

	rows, err := f.db.Query(`SELECT COALESCE(metadata::text, '') FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var meta string
		if err := rows.Scan(&meta); err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY", passphrase, plainPEM, encPEM} {
			if strings.Contains(meta, forbidden) {
				t.Fatalf("audit_events.metadata leaked %q: %s", forbidden, meta)
			}
		}
	}
}

func TestSSHKeysErrorCodes(t *testing.T) {
	vaultKey := bytes.Repeat([]byte{0x11}, 32)
	f := newSSHKeyFixture(t, auth.RoleAdmin, vaultKey, nil)

	// Invalid private key -> 400 invalid_private_key.
	rec := f.do(t, http.MethodPost, "/api/v1/ssh-keys",
		`{"name":"bad-key","privateKey":"not-a-valid-key"}`, "http://suar.example", true)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_private_key" {
		t.Fatalf("invalid key: %d %s", rec.Code, rec.Body.String())
	}

	// Wrong passphrase -> 400 invalid_private_key.
	encPEM, _, err := server.GenerateEd25519Key("enc", "right-pass")
	if err != nil {
		t.Fatal(err)
	}
	wrongBody, _ := json.Marshal(map[string]string{
		"name":       "wrong-pass-key",
		"privateKey": encPEM,
		"passphrase": "wrong-pass",
	})
	rec = f.do(t, http.MethodPost, "/api/v1/ssh-keys", string(wrongBody), "http://suar.example", true)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_private_key" {
		t.Fatalf("wrong passphrase: %d %s", rec.Code, rec.Body.String())
	}

	// Vault unavailable -> 503 key_unavailable.
	noVault := newSSHKeyFixture(t, auth.RoleAdmin, nil, nil)
	rec = noVault.do(t, http.MethodPost, "/api/v1/ssh-keys/generate",
		`{"name":"no-vault"}`, "http://suar.example", true)
	if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec) != "key_unavailable" {
		t.Fatalf("vault unavailable: %d %s", rec.Code, rec.Body.String())
	}

	// Audit unavailable -> 503 audit_unavailable.
	noAudit := newSSHKeyFixture(t, auth.RoleAdmin, vaultKey, failingAuditTx{})
	rec = noAudit.do(t, http.MethodPost, "/api/v1/ssh-keys/generate",
		`{"name":"no-audit"}`, "http://suar.example", true)
	if rec.Code != http.StatusServiceUnavailable || errorCode(t, rec) != "audit_unavailable" {
		t.Fatalf("audit unavailable: %d %s", rec.Code, rec.Body.String())
	}
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	code, _ := errorBody(t, rec)
	return code
}
