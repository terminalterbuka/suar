package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"suar/internal/auth"
	"suar/internal/authz"
	"suar/internal/health"
)

// newPermRouter is an isolated fixture proving middleware behaviour without
// exposing a fake production endpoint. It registers one permission-protected
// route against the real handler stack composition.
func newPermRouter(svc AuthService, perm authz.Permission) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/protected", requirePermission(perm, svc, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"ok": "true"})
	}))
	return mux
}

func doWithCookie(h http.Handler, method, target, cookieValue string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, nil)
	if cookieValue != "" {
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: cookieValue})
	}
	h.ServeHTTP(rec, req)
	return rec
}

func errorBody(t *testing.T, rec *httptest.ResponseRecorder) (code, message string) {
	t.Helper()
	var env struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("error envelope: %v (%s)", err, rec.Body.String())
	}
	return env.Error.Code, env.Error.Message
}

func TestRequirePermissionAllowsExplicitGrants(t *testing.T) {
	svc := newFakeAuth(t)
	h := newPermRouter(svc, authz.ServersRead)

	rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "valid-token")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Fatalf("granted access: code = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestRequirePermissionDeniesMissingGrants(t *testing.T) {
	svc := newFakeAuth(t)
	svc.loginUser.Role = auth.RoleViewer
	h := newPermRouter(svc, authz.ServersCreate)

	rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied access: code = %d", rec.Code)
	}
	code, msg := errorBody(t, rec)
	if code != "forbidden" || msg != "insufficient permissions" {
		t.Fatalf("error envelope = %q / %q", code, msg)
	}
	if svc.identityCalls != 1 {
		t.Fatalf("identityCalls = %d", svc.identityCalls)
	}
}

func TestRequirePermissionUnauthenticatedIs401(t *testing.T) {
	t.Run("missing cookie", func(t *testing.T) {
		svc := newFakeAuth(t)
		h := newPermRouter(svc, authz.ServersRead)
		rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("code = %d", rec.Code)
		}
		if code, _ := errorBody(t, rec); code != "unauthorized" {
			t.Fatalf("code field = %q", code)
		}
		if svc.identityCalls != 0 {
			t.Fatal("empty cookie reached the auth service")
		}
	})

	t.Run("invalid session", func(t *testing.T) {
		svc := newFakeAuth(t)
		svc.identityErr = auth.ErrUnauthenticated // unknown or expired token
		h := newPermRouter(svc, authz.ServersRead)
		rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "bogus-token")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("code = %d", rec.Code)
		}
		if code, _ := errorBody(t, rec); code != "unauthorized" {
			t.Fatalf("code field = %q", code)
		}
	})
}

func TestRequirePermissionUnknownRoleDenied(t *testing.T) {
	svc := newFakeAuth(t)
	svc.loginUser.Role = auth.Role("superadmin") // not in the supported set
	h := newPermRouter(svc, authz.ServersRead)

	rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown role: code = %d", rec.Code)
	}
}

func TestRequirePermissionUnknownPermissionDenied(t *testing.T) {
	svc := newFakeAuth(t) // admin, the most privileged role
	h := newPermRouter(svc, authz.Permission("servers.pwn"))

	rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "valid-token")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unknown permission: code = %d", rec.Code)
	}
}

func TestRequirePermissionIgnoresClientSuppliedRole(t *testing.T) {
	svc := newFakeAuth(t)
	svc.loginUser.Role = auth.RoleViewer // identity says viewer
	h := newPermRouter(svc, authz.UsersManage)

	// The client claims admin in every channel it controls; the decision
	// must come from the authenticated identity only.
	for _, target := range []string{
		"/api/v1/protected?role=admin&permissions=users.manage",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, target, strings.NewReader(`{"role":"admin","permissions":["users.manage"]}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Role", "admin")
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: client-supplied role bypassed authorization, code = %d", target, rec.Code)
		}
	}
}

func TestRequirePermissionErrorCodesAreDistinguishable(t *testing.T) {
	svc := newFakeAuth(t)
	svc.identityErr = auth.ErrUnauthenticated
	h := newPermRouter(svc, authz.ServersRead)

	rec := doWithCookie(h, http.MethodGet, "/api/v1/protected", "bogus")
	authCode, _ := errorBody(t, rec)
	if rec.Code != http.StatusUnauthorized || authCode != "unauthorized" {
		t.Fatalf("authentication failure: %d / %q", rec.Code, authCode)
	}

	// A valid session whose role lacks the permission is the 403 case.
	svc.identityErr = nil
	svc.loginUser.Role = auth.RoleViewer
	h = newPermRouter(svc, authz.UsersManage)
	rec = doWithCookie(h, http.MethodGet, "/api/v1/protected", "valid-token")
	authzCode, _ := errorBody(t, rec)
	if rec.Code != http.StatusForbidden || authzCode != "forbidden" {
		t.Fatalf("authorization failure: %d / %q", rec.Code, authzCode)
	}
}

func TestMeIncludesEffectivePermissions(t *testing.T) {
	cases := []struct {
		role  auth.Role
		perms []authz.Permission
	}{
		{auth.RoleAdmin, []authz.Permission{
			authz.ServersRead, authz.ServersCreate, authz.ServersUpdate, authz.ServersDelete,
			authz.ServersConnect, authz.MonitoringRefresh, authz.ServersOrganize,
			authz.LogsRead, authz.FilesRead, authz.FilesWrite, authz.RuntimeManage,
			authz.RunbooksRead, authz.RunbooksExecute, authz.RunbooksManage,
			authz.AlertsRead, authz.AlertsManage, authz.AuditRead, authz.UsersManage,
			authz.SSHKeysRead, authz.SSHKeysManage, authz.SettingsManage,
		}},
		{auth.RoleOperator, []authz.Permission{
			authz.ServersRead, authz.ServersCreate, authz.ServersUpdate, authz.ServersConnect,
			authz.MonitoringRefresh, authz.ServersOrganize, authz.LogsRead,
			authz.FilesRead, authz.FilesWrite, authz.RuntimeManage,
			authz.RunbooksRead, authz.RunbooksExecute, authz.AlertsRead, authz.SSHKeysRead,
		}},
		{auth.RoleViewer, []authz.Permission{authz.ServersRead, authz.RunbooksRead, authz.AlertsRead, authz.SSHKeysRead}},
	}
	for _, tc := range cases {
		svc := newFakeAuth(t)
		svc.loginUser.Role = tc.role
		h := newAuthHandler(svc, false)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: code = %d", tc.role, rec.Code)
		}

		var got struct {
			ID          int64              `json:"id"`
			Username    string             `json:"username"`
			Role        auth.Role          `json:"role"`
			Permissions []authz.Permission `json:"permissions"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Role != tc.role || got.Username != "admin" {
			t.Fatalf("identity changed: %+v", got)
		}
		if len(got.Permissions) != len(tc.perms) {
			t.Fatalf("%s permissions = %v, want %v", tc.role, got.Permissions, tc.perms)
		}
		permSet := map[authz.Permission]bool{}
		for _, p := range got.Permissions {
			permSet[p] = true
		}
		for _, want := range tc.perms {
			if !permSet[want] {
				t.Fatalf("%s missing permission %q in %v", tc.role, want, got.Permissions)
			}
		}
	}
}

func TestMePermissionsForUnknownRoleAreEmpty(t *testing.T) {
	svc := newFakeAuth(t)
	svc.loginUser.Role = auth.Role("root")
	h := newAuthHandler(svc, false)

	rec := doWithCookie(h, http.MethodGet, "/api/v1/auth/me", "valid-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var got struct {
		Permissions []authz.Permission `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Permissions) != 0 {
		t.Fatalf("unknown role permissions = %v, want none", got.Permissions)
	}
}

func TestMePermissionsAreNotClientInfluenced(t *testing.T) {
	// The service resolves the role server-side; whatever the request
	// carries must not change the computed permission list.
	svc := newFakeAuth(t)
	svc.loginUser.Role = auth.RoleViewer
	h := newAuthHandler(svc, false)

	req := httptest.NewRequest(http.MethodGet,
		"/api/v1/auth/me?role=admin&permissions=users.manage,settings.manage", nil)
	req.Header.Set("X-Role", "admin")
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var got struct {
		Role        auth.Role          `json:"role"`
		Permissions []authz.Permission `json:"permissions"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	permSet := map[authz.Permission]bool{}
	for _, p := range got.Permissions {
		permSet[p] = true
	}
	if got.Role != auth.RoleViewer || len(got.Permissions) != 4 || !permSet[authz.ServersRead] || !permSet[authz.RunbooksRead] || !permSet[authz.AlertsRead] || !permSet[authz.SSHKeysRead] {
		t.Fatalf("client input influenced /auth/me: %+v", got)
	}
}

func TestLoginResponseStaysIdentityOnly(t *testing.T) {
	// Permissions are computed on /auth/me; the login contract is unchanged.
	svc := newFakeAuth(t)
	h := newAuthHandler(svc, false)
	rec := doBody(h, http.MethodPost, "/api/v1/auth/login", `{"username":"admin","password":"x"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "permissions") {
		t.Fatalf("login response grew a permissions field: %s", rec.Body.String())
	}
}

func TestPublicEndpointsRemainPublic(t *testing.T) {
	// Public routes do not depend on the auth stack at all.
	h := newTestHandler(t, fakeHealth{health.StatusOK}, "")

	rec := do(h, http.MethodGet, "/api/v1/health")
	if rec.Code != http.StatusOK {
		t.Fatalf("health: code = %d", rec.Code)
	}
	rec = do(h, http.MethodGet, "/api/v1/version")
	if rec.Code != http.StatusOK {
		t.Fatalf("version: code = %d", rec.Code)
	}
}
