package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/probes"
	"suar/internal/vault"
)

func init() {
	// Fast test KDF so auto-provisioned user password hashing stays instantaneous.
	testing.Init()
	auth.EnableFastTestKDF()
}

type mockIDP struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	kid    string

	mu              sync.Mutex
	expectedCode    string
	expectedChal    string
	nextSubject     string
	nextEmail       string
	nextUsername    string
	nextGroups      []string
	omitIDGroups    bool
	userinfoGroups  []string
	overrideUISub   string
	overrideNonce   string
	overrideAud     string
	overrideIss     string
	tamperSignature bool
	now             func() time.Time
}

func newMockIDP(t *testing.T, nowFn func() time.Time) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	m := &mockIDP{
		key:          key,
		kid:          "test-key-1",
		expectedCode: "valid-auth-code",
		nextSubject:  "sub-alice-001",
		nextEmail:    "alice@example.com",
		nextUsername: "alice",
		nextGroups:   []string{"sre-ops"},
		now:          nowFn,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                m.server.URL,
			"authorization_endpoint":                m.server.URL + "/authorize",
			"token_endpoint":                        m.server.URL + "/token",
			"jwks_uri":                              m.server.URL + "/jwks",
			"userinfo_endpoint":                     m.server.URL + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		n := base64.RawURLEncoding.EncodeToString(m.key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(m.key.PublicKey.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{
					"kty": "RSA",
					"use": "sig",
					"alg": "RS256",
					"kid": m.kid,
					"n":   n,
					"e":   e,
				},
			},
		})
	})

	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		code := m.expectedCode
		chal := m.expectedChal
		sub := m.nextSubject
		email := m.nextEmail
		uname := m.nextUsername
		groups := append([]string(nil), m.nextGroups...)
		omitGroups := m.omitIDGroups
		nonce := m.overrideNonce
		aud := m.overrideAud
		iss := m.overrideIss
		tamper := m.tamperSignature
		now := m.now()
		m.mu.Unlock()

		if r.FormValue("code") != code {
			http.Error(w, "invalid_grant", http.StatusBadRequest)
			return
		}
		verifier := r.FormValue("code_verifier")
		if chal != "" && pkceS256Challenge(verifier) != chal {
			http.Error(w, "pkce_mismatch", http.StatusBadRequest)
			return
		}
		if aud == "" {
			aud = "suar-client"
		}
		if iss == "" {
			iss = m.server.URL
		}

		claims := map[string]any{
			"iss":                iss,
			"sub":                sub,
			"aud":                aud,
			"iat":                now.Add(-10 * time.Second).Unix(),
			"exp":                now.Add(5 * time.Minute).Unix(),
			"nonce":              nonce,
			"email":              email,
			"preferred_username": uname,
		}
		if !omitGroups {
			claims["groups"] = groups
		}
		idToken := m.signJWT(t, claims, tamper)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock-access-token",
			"token_type":   "Bearer",
			"expires_in":   300,
			"id_token":     idToken,
		})
	})

	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		sub := m.nextSubject
		if m.overrideUISub != "" {
			sub = m.overrideUISub
		}
		email := m.nextEmail
		uname := m.nextUsername
		groups := append([]string(nil), m.userinfoGroups...)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":                sub,
			"email":              email,
			"preferred_username": uname,
			"groups":             groups,
		})
	})

	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockIDP) signJWT(t *testing.T, claims map[string]any, tamper bool) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": m.kid})
	payBytes, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payBytes)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, m.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	if tamper {
		sig[0] ^= 0xff
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func testVault(t *testing.T) *vault.Vault {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return vault.New(key)
}

func TestEvaluateMappings_FailClosedAndPrecedence(t *testing.T) {
	mappings := []GroupMapping{
		{ID: 1, GroupName: "team-a", Priority: 200, Role: auth.RoleViewer, ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{10}, TargetTagIDs: []int64{1}},
		{ID: 2, GroupName: "team-b", Priority: 100, Role: auth.RoleOperator, ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{20, 10}, TargetTagIDs: []int64{2}},
		{ID: 3, GroupName: "global-ops", Priority: 50, Role: auth.RoleOperator, ScopeMode: ScopeModeUnrestricted},
		{ID: 4, GroupName: "admins", Priority: 10, Role: auth.RoleAdmin, ScopeMode: ScopeModeUnrestricted},
	}

	// Fail-closed: empty or unmatched groups are denied.
	if _, err := EvaluateMappings(nil, mappings); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("nil groups err = %v, want ErrAccessDenied", err)
	}
	if _, err := EvaluateMappings([]string{"unrelated"}, mappings); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("unmatched groups err = %v, want ErrAccessDenied", err)
	}
	if _, err := EvaluateMappings([]string{"admins"}, nil); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("empty mappings err = %v, want ErrAccessDenied", err)
	}

	// Multiple scoped mappings: highest role wins, union of group/tag IDs, stays restricted.
	acc, err := EvaluateMappings([]string{"team-a", "team-b"}, mappings)
	if err != nil {
		t.Fatalf("EvaluateMappings scoped error: %v", err)
	}
	if acc.Role != auth.RoleOperator || acc.Unrestricted {
		t.Fatalf("unexpected scoped access: %+v", acc)
	}
	if len(acc.GroupIDs) != 2 || acc.GroupIDs[0] != 10 || acc.GroupIDs[1] != 20 {
		t.Fatalf("GroupIDs = %v, want [10 20]", acc.GroupIDs)
	}
	if len(acc.TagIDs) != 2 || acc.TagIDs[0] != 1 || acc.TagIDs[1] != 2 {
		t.Fatalf("TagIDs = %v, want [1 2]", acc.TagIDs)
	}

	// Unrestricted operator mapping grants unrestricted scope.
	accUnr, err := EvaluateMappings([]string{"team-a", "global-ops"}, mappings)
	if err != nil || !accUnr.Unrestricted || accUnr.Role != auth.RoleOperator {
		t.Fatalf("unrestricted operator = %+v, err=%v", accUnr, err)
	}

	// Admin mapping grants admin + unrestricted.
	accAdmin, err := EvaluateMappings([]string{"team-a", "admins"}, mappings)
	if err != nil || !accAdmin.Unrestricted || accAdmin.Role != auth.RoleAdmin {
		t.Fatalf("admin = %+v, err=%v", accAdmin, err)
	}
}

func TestSanitizeReturnTo_BlocksOpenRedirects(t *testing.T) {
	cases := map[string]string{
		"":                    "/",
		"/":                   "/",
		"/servers":            "/servers",
		"/alerts?tab=rules":   "/alerts?tab=rules",
		"https://evil.com":    "/",
		"http://evil.com/x":   "/",
		"//evil.com":          "/",
		"/\\evil.com":         "/",
		"javascript:alert(1)": "/",
		"/ok\r\nSet-Cookie":   "/",
	}
	for raw, want := range cases {
		if got := SanitizeReturnTo(raw); got != want {
			t.Errorf("SanitizeReturnTo(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestValidateUpdateInput(t *testing.T) {
	// Rejects http:// when allowInsecureHTTP is false.
	_, err := ValidateUpdateInput(UpdateConfigInput{
		Enabled:   true,
		IssuerURL: "http://idp.example.com",
		ClientID:  "cid",
	}, false)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for http:// issuer, got %v", err)
	}

	// Rejects missing openid scope.
	_, err = ValidateUpdateInput(UpdateConfigInput{
		Enabled:   true,
		IssuerURL: "https://idp.example.com",
		ClientID:  "cid",
		Scopes:    "profile email",
	}, false)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for missing openid scope, got %v", err)
	}

	// Rejects disable_local_login without an admin mapping.
	_, err = ValidateUpdateInput(UpdateConfigInput{
		Enabled:           true,
		IssuerURL:         "https://idp.example.com",
		ClientID:          "cid",
		DisableLocalLogin: true,
		Mappings: []GroupMappingInput{
			{GroupName: "ops", Priority: 100, Role: "operator", ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{1}},
		},
	}, false)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for disable_local_login without admin mapping, got %v", err)
	}

	// Rejects duplicate group_name.
	_, err = ValidateUpdateInput(UpdateConfigInput{
		Enabled:   true,
		IssuerURL: "https://idp.example.com",
		ClientID:  "cid",
		Mappings: []GroupMappingInput{
			{GroupName: "ops", Priority: 10, Role: "operator", ScopeMode: ScopeModeScoped},
			{GroupName: "ops", Priority: 20, Role: "viewer", ScopeMode: ScopeModeScoped},
		},
	}, false)
	if !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for duplicate group_name, got %v", err)
	}

	// Valid config with admin mapping passes and normalizes defaults.
	clean, err := ValidateUpdateInput(UpdateConfigInput{
		Enabled:           true,
		IssuerURL:         "https://idp.example.com/",
		ClientID:          "cid",
		DisableLocalLogin: true,
		Mappings: []GroupMappingInput{
			{GroupName: "admins", Priority: 10, Role: "admin", ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{5}},
		},
	}, false)
	if err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	if clean.IssuerURL != "https://idp.example.com" || clean.ProviderName != "SSO" || clean.Mappings[0].ScopeMode != ScopeModeUnrestricted {
		t.Fatalf("unexpected normalized config: %+v", clean)
	}
}

func TestNewSafeHTTPClient_BlocksLoopbackSSRF(t *testing.T) {
	idp := newMockIDP(t, time.Now)
	client := NewSafeHTTPClient(nil)
	resp, err := client.Get(idp.server.URL + "/.well-known/openid-configuration")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected SafeDialer to block loopback httptest server")
	}
	if !errors.Is(err, probes.ErrIPBlocked) {
		t.Fatalf("expected ErrIPBlocked, got %v", err)
	}
}

func TestMigration0035AndFullPKCEFlow(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()

	// Verify DB check constraints on oidc_config and oidc_group_mappings.
	if _, err := db.ExecContext(ctx, `INSERT INTO oidc_config (id) VALUES (2)`); err == nil {
		t.Fatal("expected oidc_config singleton CHECK (id = 1) failure")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO oidc_group_mappings (group_name, priority, role, scope_mode) VALUES ('g', 10, 'superadmin', 'scoped')`); err == nil {
		t.Fatal("expected oidc_group_mappings role CHECK failure")
	}

	// Seed a server group and a bootstrap admin user.
	var groupID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key, created_at, updated_at) VALUES ('Production', 'production', NOW(), NOW()) RETURNING id`).Scan(&groupID); err != nil {
		t.Fatalf("seed group: %v", err)
	}
	authStore := auth.NewStore(db)
	adminHash, _ := auth.HashPassword("admin-secret-pass")
	adminUser, err := authStore.CreateUser(ctx, auth.User{
		Username:     "admin",
		PasswordHash: adminHash,
		Role:         auth.RoleAdmin,
		AccessScope:  auth.AccessScopeAll,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	idp := newMockIDP(t, clock)
	auditStore := audit.NewStore(db)
	v := testVault(t)

	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             v,
		Audit:             auditStore,
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
		Now:               clock,
	})

	// Update settings with client_secret + mappings.
	saved, err := svc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled:      true,
		ProviderName: "Authentik",
		IssuerURL:    idp.server.URL,
		ClientID:     "suar-client",
		ClientSecret: "super-secret-value",
		Scopes:       "openid profile email groups",
		Mappings: []GroupMappingInput{
			{GroupName: "sre-ops", Priority: 100, Role: "operator", ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{groupID}},
			{GroupName: "suar-admins", Priority: 10, Role: "admin", ScopeMode: ScopeModeUnrestricted},
		},
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	if !saved.Config.HasClientSecret || len(saved.Mappings) != 2 {
		t.Fatalf("unexpected saved settings: %+v", saved)
	}

	// Verify client_secret is stored encrypted (not plaintext).
	var rawEnc string
	if err := db.QueryRowContext(ctx, `SELECT client_secret_enc FROM oidc_config WHERE id = 1`).Scan(&rawEnc); err != nil {
		t.Fatalf("read secret_enc: %v", err)
	}
	if !strings.HasPrefix(rawEnc, "v1.") || strings.Contains(rawEnc, "super-secret-value") {
		t.Fatalf("client_secret_enc not properly encrypted: %q", rawEnc)
	}

	// Blank client_secret update preserves existing encrypted secret.
	saved2, err := svc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled:      true,
		ProviderName: "Authentik",
		IssuerURL:    idp.server.URL,
		ClientID:     "suar-client",
		Scopes:       "openid profile email groups",
		Mappings: []GroupMappingInput{
			{GroupName: "sre-ops", Priority: 100, Role: "operator", ScopeMode: ScopeModeScoped, TargetGroupIDs: []int64{groupID}},
			{GroupName: "suar-admins", Priority: 10, Role: "admin", ScopeMode: ScopeModeUnrestricted},
		},
	})
	if err != nil || !saved2.Config.HasClientSecret {
		t.Fatalf("blank update should preserve secret: %+v, err=%v", saved2, err)
	}

	// Discovery test succeeds.
	disc, err := svc.TestDiscovery(ctx, adminUser.ID, "")
	if err != nil || !disc.OK || disc.TokenEndpoint == "" || disc.JWKSURI == "" {
		t.Fatalf("TestDiscovery failed: %+v, err=%v", disc, err)
	}

	// BeginAuth + PKCE S256 callback provisions scoped operator.
	startRes, err := svc.BeginAuth(ctx, "http://suar.local/api/v1/auth/oidc/callback", "/servers")
	if err != nil {
		t.Fatalf("BeginAuth: %v", err)
	}
	parsedAuth, err := url.Parse(startRes.AuthURL)
	if err != nil {
		t.Fatalf("parse AuthURL: %v", err)
	}
	q := parsedAuth.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE/state/nonce params in AuthURL: %s", startRes.AuthURL)
	}
	idp.mu.Lock()
	idp.expectedChal = q.Get("code_challenge")
	idp.overrideNonce = q.Get("nonce")
	idp.nextSubject = "sub-alice-001"
	idp.nextUsername = "admin" // Intentionally collides with bootstrap admin to prove NO hijacking!
	idp.nextGroups = []string{"sre-ops"}
	idp.mu.Unlock()

	cbRes, err := svc.HandleCallback(ctx, q.Get("state"), "valid-auth-code", "http://suar.local/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if cbRes.UserID == adminUser.ID {
		t.Fatal("OIDC login MUST NOT hijack existing local admin account")
	}
	if cbRes.Role != auth.RoleOperator || cbRes.RedirectAfter != "/servers" {
		t.Fatalf("unexpected callback result: %+v", cbRes)
	}
	provisionedUser, err := authStore.UserByID(ctx, cbRes.UserID)
	if err != nil {
		t.Fatalf("load provisioned user: %v", err)
	}
	if provisionedUser.AccessScope != auth.AccessScopeRestricted || len(provisionedUser.AllowedGroups) != 1 || provisionedUser.AllowedGroups[0].ID != groupID {
		t.Fatalf("unexpected provisioned user scope: %+v", provisionedUser)
	}

	// Replay of exact same state MUST fail with ErrInvalidState.
	if _, err := svc.HandleCallback(ctx, q.Get("state"), "valid-auth-code", "http://suar.local/api/v1/auth/oidc/callback"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("replayed state err = %v, want ErrInvalidState", err)
	}

	// Second login for same subject with upgraded group syncs role to admin + unrestricted.
	start2, err := svc.BeginAuth(ctx, "http://suar.local/api/v1/auth/oidc/callback", "https://evil.example")
	if err != nil {
		t.Fatalf("BeginAuth 2: %v", err)
	}
	q2 := mustParseQuery(t, start2.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = q2.Get("code_challenge")
	idp.overrideNonce = q2.Get("nonce")
	idp.nextGroups = []string{"suar-admins"}
	idp.mu.Unlock()

	cbRes2, err := svc.HandleCallback(ctx, q2.Get("state"), "valid-auth-code", "http://suar.local/api/v1/auth/oidc/callback")
	if err != nil {
		t.Fatalf("HandleCallback 2: %v", err)
	}
	if cbRes2.UserID != cbRes.UserID || cbRes2.Role != auth.RoleAdmin || cbRes2.RedirectAfter != "/" {
		t.Fatalf("expected synced same user as admin with sanitized /, got %+v", cbRes2)
	}
}

func TestCallback_SecurityRejectionsAndUserInfoFallback(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()
	authStore := auth.NewStore(db)
	adminHash, _ := auth.HashPassword("admin-secret-pass")
	adminUser, _ := authStore.CreateUser(ctx, auth.User{
		Username: "admin", PasswordHash: adminHash, Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})

	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	idp := newMockIDP(t, clock)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             testVault(t),
		Audit:             audit.NewStore(db),
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
		Now:               clock,
	})
	_, err := svc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled:      true,
		ProviderName: "Keycloak",
		IssuerURL:    idp.server.URL,
		ClientID:     "suar-client",
		Mappings: []GroupMappingInput{
			{GroupName: "viewers", Priority: 100, Role: "viewer", ScopeMode: ScopeModeScoped},
		},
	})
	if err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	// 1. Expired state rejected via injected clock.
	stExp, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qExp := mustParseQuery(t, stExp.AuthURL)
	now = now.Add(11 * time.Minute)
	if _, err := svc.HandleCallback(ctx, qExp.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("expired state err = %v, want ErrInvalidState", err)
	}

	// 2. Nonce mismatch rejected.
	stNonce, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qNonce := mustParseQuery(t, stNonce.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qNonce.Get("code_challenge")
	idp.overrideNonce = "wrong-nonce"
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qNonce.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("nonce mismatch err = %v, want ErrInvalidNonce", err)
	}

	// 3. Tampered JWT signature rejected.
	stSig, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qSig := mustParseQuery(t, stSig.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qSig.Get("code_challenge")
	idp.overrideNonce = qSig.Get("nonce")
	idp.tamperSignature = true
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qSig.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrTokenVerify) {
		t.Fatalf("tampered sig err = %v, want ErrTokenVerify", err)
	}
	idp.mu.Lock()
	idp.tamperSignature = false
	idp.mu.Unlock()

	// 4. Unmatched groups -> ErrAccessDenied (fail-closed) + audit event logged.
	stDeny, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qDeny := mustParseQuery(t, stDeny.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qDeny.Get("code_challenge")
	idp.overrideNonce = qDeny.Get("nonce")
	idp.nextGroups = []string{"unmapped-group"}
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qDeny.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("unmapped groups err = %v, want ErrAccessDenied", err)
	}

	// 5. Groups omitted from ID token -> falls back to /userinfo and succeeds.
	stUI, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qUI := mustParseQuery(t, stUI.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qUI.Get("code_challenge")
	idp.overrideNonce = qUI.Get("nonce")
	idp.omitIDGroups = true
	idp.userinfoGroups = []string{"viewers"}
	idp.nextSubject = "sub-userinfo-user"
	idp.mu.Unlock()
	cbUI, err := svc.HandleCallback(ctx, qUI.Get("state"), "valid-auth-code", "http://suar.local/cb")
	if err != nil || cbUI.Role != auth.RoleViewer {
		t.Fatalf("userinfo fallback failed: %+v, err=%v", cbUI, err)
	}

	// 6. Disabled user denied.
	if _, err := db.ExecContext(ctx, `UPDATE users SET disabled_at = NOW() WHERE id = $1`, cbUI.UserID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	stDis, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qDis := mustParseQuery(t, stDis.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qDis.Get("code_challenge")
	idp.overrideNonce = qDis.Get("nonce")
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qDis.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrUserDisabled) {
		t.Fatalf("disabled user err = %v, want ErrUserDisabled", err)
	}

	// 7. Fail-closed audit when Audit == nil.
	noAuditSvc := NewService(ServiceOptions{
		DB:                db,
		Vault:             testVault(t),
		Audit:             nil,
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
		Now:               clock,
	})
	if _, err := noAuditSvc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{Enabled: false}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable on UpdateSettings, got %v", err)
	}
	if _, err := noAuditSvc.TestDiscovery(ctx, adminUser.ID, idp.server.URL); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable on TestDiscovery, got %v", err)
	}
}

func mustParseQuery(t *testing.T, rawURL string) url.Values {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse url %q: %v", rawURL, err)
	}
	return u.Query()
}

func TestOIDC_EdgeCasesAndHelpersCoverage(t *testing.T) {
	db := database.OpenTestDB(t)
	ctx := context.Background()

	// Seed a server tag and admin user.
	var tagID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key, created_at) VALUES ('prod', 'prod', NOW()) RETURNING id`).Scan(&tagID); err != nil {
		t.Fatalf("seed tag: %v", err)
	}
	authStore := auth.NewStore(db)
	adminHash, _ := auth.HashPassword("admin-pass")
	adminUser, _ := authStore.CreateUser(ctx, auth.User{
		Username: "admin", PasswordHash: adminHash, Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll, CreatedAt: time.Now().UTC(),
	})

	now := time.Now().UTC().Truncate(time.Second)
	clock := func() time.Time { return now }
	idp := newMockIDP(t, clock)
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             testVault(t),
		Audit:             audit.NewStore(db),
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
		Now:               clock,
	})

	// Default PublicStatus, LocalLoginDisabled, GetSettings on empty/default config.
	st, err := svc.PublicStatus(ctx)
	if err != nil || st.Enabled || st.DisableLocalLogin || st.ProviderName != "SSO" {
		t.Fatalf("default PublicStatus = %+v, err=%v", st, err)
	}
	disabled, err := svc.LocalLoginDisabled(ctx)
	if err != nil || disabled {
		t.Fatalf("default LocalLoginDisabled = %v, err=%v", disabled, err)
	}
	gs, err := svc.GetSettings(ctx)
	if err != nil || gs.Config.Enabled || len(gs.Mappings) != 0 {
		t.Fatalf("default GetSettings = %+v, err=%v", gs, err)
	}

	// BeginAuth & HandleCallback when disabled.
	if _, err := svc.BeginAuth(ctx, "http://suar.local/cb", "/"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("BeginAuth disabled = %v, want ErrDisabled", err)
	}
	if _, err := svc.HandleCallback(ctx, "", "", "http://suar.local/cb"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("HandleCallback empty = %v, want ErrInvalidState", err)
	}
	if _, err := svc.HandleCallback(ctx, "s", "c", "http://suar.local/cb"); !errors.Is(err, ErrDisabled) {
		t.Fatalf("HandleCallback disabled = %v, want ErrDisabled", err)
	}

	// UpdateSettings with vault == nil when client_secret provided -> ErrVaultUnavailable.
	noVaultSvc := NewService(ServiceOptions{
		DB: db, Vault: nil, Audit: audit.NewStore(db), HTTPClient: idp.server.Client(), AllowInsecureHTTP: true, Now: clock,
	})
	if _, err := noVaultSvc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled: true, IssuerURL: idp.server.URL, ClientID: "c", ClientSecret: "sec",
	}); !errors.Is(err, ErrVaultUnavailable) {
		t.Fatalf("expected ErrVaultUnavailable, got %v", err)
	}

	// Save with tag-scoped mapping, then clear client secret.
	if _, err := svc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled: true, IssuerURL: idp.server.URL, ClientID: "suar-client", ClientSecret: "s1",
		Mappings: []GroupMappingInput{
			{GroupName: "tag-ops", Priority: 50, Role: "operator", ScopeMode: ScopeModeScoped, TargetTagIDs: []int64{tagID}},
		},
	}); err != nil {
		t.Fatalf("UpdateSettings tag mapping: %v", err)
	}
	cleared, err := svc.UpdateSettings(ctx, adminUser.ID, UpdateConfigInput{
		Enabled: true, IssuerURL: idp.server.URL, ClientID: "suar-client", ClearClientSecret: true,
		Mappings: []GroupMappingInput{
			{GroupName: "tag-ops", Priority: 50, Role: "operator", ScopeMode: ScopeModeScoped, TargetTagIDs: []int64{tagID}},
		},
	})
	if err != nil || cleared.Config.HasClientSecret {
		t.Fatalf("ClearClientSecret failed: %+v, err=%v", cleared, err)
	}
	// BeginAuth with empty callback URL -> ErrInvalidConfig.
	if _, err := svc.BeginAuth(ctx, "", "/"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("empty callbackURL err = %v, want ErrInvalidConfig", err)
	}

	// Login with tag-scoped mapping to cover user_server_tags sync.
	stTag, err := svc.BeginAuth(ctx, "http://suar.local/cb", "/servers")
	if err != nil {
		t.Fatalf("BeginAuth tag: %v", err)
	}
	qTag := mustParseQuery(t, stTag.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qTag.Get("code_challenge")
	idp.overrideNonce = qTag.Get("nonce")
	idp.nextSubject = "sub-tag-user"
	idp.nextUsername = ""
	idp.nextEmail = "tag.user@example.com"
	idp.nextGroups = []string{"tag-ops"}
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qTag.Get("state"), "valid-auth-code", "http://suar.local/cb"); err != nil {
		t.Fatalf("HandleCallback tag user: %v", err)
	}

	// TestDiscovery failure against closed/unreachable endpoint.
	discFail, err := svc.TestDiscovery(ctx, adminUser.ID, idp.server.URL+"/nonexistent-issuer")
	if err != nil || discFail.OK || discFail.Error == "" {
		t.Fatalf("expected failed discovery result, got %+v err=%v", discFail, err)
	}

	// ValidateUpdateInput additional error branches.
	badInputs := []UpdateConfigInput{
		{ProviderName: strings.Repeat("a", 65)},
		{IssuerURL: "https://" + strings.Repeat("a", 510)},
		{IssuerURL: "https://bad host.example"},
		{IssuerURL: "https://user:pass@idp.example.com"},
		{ClientID: strings.Repeat("c", 257)},
		{ClientSecret: strings.Repeat("s", 4097)},
		{Scopes: "openid " + strings.Repeat("x", 260)},
		{GroupsClaim: strings.Repeat("g", 129)},
		{UsernameClaim: strings.Repeat("u", 129)},
		{Enabled: true, ClientID: "c"},
		{Enabled: true, IssuerURL: "https://idp.example.com"},
		{Mappings: []GroupMappingInput{{GroupName: "", Role: "viewer"}}},
		{Mappings: []GroupMappingInput{{GroupName: "g", Priority: -1, Role: "viewer"}}},
		{Mappings: []GroupMappingInput{{GroupName: "g", Priority: 10, Role: "invalid"}}},
		{Mappings: []GroupMappingInput{{GroupName: "g", Priority: 10, Role: "viewer", ScopeMode: "weird"}}},
		{Mappings: []GroupMappingInput{{GroupName: "g", Priority: 10, Role: "viewer", ScopeMode: "scoped", TargetGroupIDs: []int64{0}}}},
		{DisableLocalLogin: true, Enabled: false},
	}
	for i, bi := range badInputs {
		if _, err := ValidateUpdateInput(bi, false); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("badInputs[%d]: expected ErrInvalidConfig, got %v", i, err)
		}
	}

	// Helper unit coverage: sanitizeOIDCError, stringClaim, stringSliceClaim, sanitizeUsernameBase.
	if sanitizeOIDCError(nil) != "" {
		t.Error("sanitizeOIDCError(nil) should be empty")
	}
	if !strings.Contains(sanitizeOIDCError(probes.ErrIPBlocked), "network safety policy") {
		t.Error("expected IPBlocked message")
	}
	if !strings.Contains(sanitizeOIDCError(probes.ErrTooManyRedirects), "redirect") {
		t.Error("expected redirect message")
	}
	if !strings.Contains(sanitizeOIDCError(context.DeadlineExceeded), "timed out") {
		t.Error("expected timeout message")
	}
	if stringClaim(map[string]any{"k": 123}, "k") != "" || stringClaim(map[string]any{}, "") != "" {
		t.Error("unexpected stringClaim result")
	}
	if g, ok := stringSliceClaim(map[string]any{"g": []string{"a", " "}}, "g"); !ok || len(g) != 1 {
		t.Errorf("stringSliceClaim []string = %v %v", g, ok)
	}
	if g, ok := stringSliceClaim(map[string]any{"g": "solo"}, "g"); !ok || len(g) != 1 || g[0] != "solo" {
		t.Errorf("stringSliceClaim string = %v %v", g, ok)
	}
	if _, ok := stringSliceClaim(map[string]any{"g": 42}, "g"); ok {
		t.Error("expected false for int groups claim")
	}
	if got := sanitizeUsernameBase("", "", "sub-1"); !strings.HasPrefix(got, "oidc-") {
		t.Errorf("sanitizeUsernameBase subject fallback = %q", got)
	}
	if got := sanitizeUsernameBase("a", "", ""); got != "sso_user" {
		t.Errorf("sanitizeUsernameBase short fallback = %q", got)
	}
	if got := sanitizeUsernameBase(strings.Repeat("x", 60), "", ""); len(got) != 48 {
		t.Errorf("sanitizeUsernameBase max len = %d", len(got))
	}

	// Default NewService wiring (nil Now, nil HTTPClient) and invalid TestDiscovery URL.
	defSvc := NewService(ServiceOptions{DB: db, Vault: testVault(t), Audit: audit.NewStore(db)})
	if _, err := defSvc.TestDiscovery(ctx, adminUser.ID, "http://insecure.example.com"); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for http:// in prod mode, got %v", err)
	}
	// Wrong audience and wrong issuer rejected on callback.
	stAud, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qAud := mustParseQuery(t, stAud.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qAud.Get("code_challenge")
	idp.overrideNonce = qAud.Get("nonce")
	idp.overrideAud = "wrong-client-id"
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qAud.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrTokenVerify) {
		t.Fatalf("wrong aud err = %v, want ErrTokenVerify", err)
	}
	idp.mu.Lock()
	idp.overrideAud = ""
	idp.overrideIss = "https://other-issuer.example.com"
	idp.mu.Unlock()
	stIss, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qIss := mustParseQuery(t, stIss.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = qIss.Get("code_challenge")
	idp.overrideNonce = qIss.Get("nonce")
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, qIss.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrTokenVerify) {
		t.Fatalf("wrong iss err = %v, want ErrTokenVerify", err)
	}
	idp.mu.Lock()
	idp.overrideIss = ""
	idp.mu.Unlock()

	// Invalid authorization code fails code exchange cleanly.
	stBadCode, _ := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	qBadCode := mustParseQuery(t, stBadCode.AuthURL)
	if _, err := svc.HandleCallback(ctx, qBadCode.Get("state"), "wrong-code", "http://suar.local/cb"); !errors.Is(err, ErrTokenVerify) {
		t.Fatalf("wrong code err = %v, want ErrTokenVerify", err)
	}
	// Duplicate IDs normalized and empty stringSliceClaim handled cleanly.
	if g, ok := stringSliceClaim(map[string]any{"g": "   "}, "g"); !ok || len(g) != 0 {
		t.Errorf("blank stringSliceClaim = %v %v", g, ok)
	}
	if _, ok := stringSliceClaim(map[string]any{}, ""); ok {
		t.Error("empty key stringSliceClaim should be false")
	}
	if ids, err := normalizeIDSlice([]int64{3, 1, 3}); err != nil || len(ids) != 2 {
		t.Errorf("normalizeIDSlice = %v, %v", ids, err)
	}
}

func TestValidateEndpointURLRejectsIPv6Zone(t *testing.T) {
	badURLs := []string{
		"https://[fe80::1%25eth0]/oidc",
		"https://[fe80::1%eth0]/oidc",
		"https://[::1%25lo]:8443/jwks",
		"https://host%25zone.example.com/oidc",
	}
	for _, raw := range badURLs {
		if _, err := validateEndpointURL(raw, true, "issuer_url"); err == nil {
			t.Errorf("validateEndpointURL(%q, allowHTTP=true) = nil, want error", raw)
		}
		if _, err := validateEndpointURL(raw, false, "issuer_url"); err == nil {
			t.Errorf("validateEndpointURL(%q, allowHTTP=false) = nil, want error", raw)
		}
	}
	if _, err := validateEndpointURL("https://idp.example.com/.well-known/openid-configuration", false, "issuer_url"); err != nil {
		t.Fatalf("clean https endpoint rejected: %v", err)
	}
}

func TestOIDCUserInfoSubjectMismatchAndSecretClearedOnIssuerOrClientChange(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC().Truncate(time.Second)
	idp := newMockIDP(t, func() time.Time { return now })
	svc := NewService(ServiceOptions{
		DB:                db,
		Vault:             testVault(t),
		Audit:             audit.NewStore(db),
		HTTPClient:        idp.server.Client(),
		AllowInsecureHTTP: true,
		Now:               func() time.Time { return now },
	})
	var adminID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO users (username, password_hash, role, created_at, updated_at) VALUES ('oidc-sec-adm','x','admin',$1,$1) RETURNING id`, now).Scan(&adminID); err != nil {
		t.Fatal(err)
	}

	// Save initial OIDC config with client_secret.
	updated, err := svc.UpdateSettings(ctx, adminID, UpdateConfigInput{
		Enabled:      true,
		ProviderName: "Corp",
		IssuerURL:    idp.server.URL,
		ClientID:     "suar-client",
		ClientSecret: "initial-secret-xyz",
		Scopes:       "openid profile email groups",
		GroupsClaim:  "groups",
		Mappings:     []GroupMappingInput{{GroupName: "admins", Role: string(auth.RoleAdmin), ScopeMode: ScopeModeUnrestricted, Priority: 1}},
	})
	if err != nil || !updated.Config.HasClientSecret {
		t.Fatalf("initial UpdateSettings = (%+v, %v)", updated, err)
	}

	// 1. UserInfo fallback with mismatched sub MUST fail closed with ErrTokenVerify!
	idp.mu.Lock()
	idp.omitIDGroups = true
	idp.userinfoGroups = []string{"admins"}
	idp.overrideUISub = "different-subject-evil"
	idp.mu.Unlock()

	st, err := svc.BeginAuth(ctx, "http://suar.local/cb", "/")
	if err != nil {
		t.Fatal(err)
	}
	q := mustParseQuery(t, st.AuthURL)
	idp.mu.Lock()
	idp.expectedChal = q.Get("code_challenge")
	idp.overrideNonce = q.Get("nonce")
	idp.mu.Unlock()
	if _, err := svc.HandleCallback(ctx, q.Get("state"), "valid-auth-code", "http://suar.local/cb"); !errors.Is(err, ErrTokenVerify) {
		t.Fatalf("UserInfo subject mismatch err = %v, want ErrTokenVerify", err)
	}

	// 2. Changing client_id without supplying a new client_secret MUST clear stored ClientSecretEnc!
	changed, err := svc.UpdateSettings(ctx, adminID, UpdateConfigInput{
		Enabled:      true,
		ProviderName: "Corp",
		IssuerURL:    idp.server.URL,
		ClientID:     "different-client-id",
		Scopes:       "openid profile email groups",
		GroupsClaim:  "groups",
		Mappings:     []GroupMappingInput{{GroupName: "admins", Role: string(auth.RoleAdmin), ScopeMode: ScopeModeUnrestricted, Priority: 1}},
	})
	if err != nil {
		t.Fatalf("UpdateSettings changed client_id: %v", err)
	}
	if changed.Config.HasClientSecret {
		t.Fatal("expected ClientSecretEnc to be cleared when client_id changed without new client_secret")
	}
}
