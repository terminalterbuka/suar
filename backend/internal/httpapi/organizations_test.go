package httpapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/server"
)

func organizationHandler(t *testing.T, role auth.Role) (http.Handler, *server.Store, *sql.DB) {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "org-api.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatal(err)
	}
	store := server.NewStore(db)
	auditStore := audit.NewStore(db)
	orgService := server.NewOrganizationService(store, auditStore)
	authSvc := newFakeAuth(t)
	authSvc.loginUser.Role = role
	serverSvc := server.NewService(store, nil, nil, nil)
	h := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         authSvc,
		Servers:      serverSvc,
		Organization: orgService,
	})
	return h, store, db
}

func doOrg(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, target, reader)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "valid-token"})
	h.ServeHTTP(rec, req)
	return rec
}

// organizationHandlerWithFixtures builds an isolated handler and returns the
// IDs of a real server, group and tag so route tests assert real outcomes.
func organizationHandlerWithFixtures(t *testing.T, role auth.Role) (http.Handler, int64, int64, int64) {
	t.Helper()
	h, store, _ := organizationHandler(t, role)
	ctx := context.Background()
	srv, err := store.Create(ctx, nil, server.Server{
		Name: "rbac-server", Hostname: "rbac.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, nil, server.Group{Name: "rbac-group"})
	if err != nil {
		t.Fatal(err)
	}
	tag, err := store.CreateTag(ctx, nil, server.Tag{Name: "rbac-tag"})
	if err != nil {
		t.Fatal(err)
	}
	return h, srv.ID, group.ID, tag.ID
}

func TestOrganizationRoutesRegisteredAndRBAC(t *testing.T) {
	routes := []struct {
		method string
		path   string
		body   string
		want   int // exact status for roles allowed to use the route
	}{
		{http.MethodGet, "/api/v1/server-groups", "", http.StatusOK},
		{http.MethodPost, "/api/v1/server-groups", `{"name":"new-group"}`, http.StatusCreated},
		{http.MethodGet, "/api/v1/server-groups/GID", "", http.StatusOK},
		{http.MethodPatch, "/api/v1/server-groups/GID", `{"name":"renamed-group"}`, http.StatusOK},
		{http.MethodDelete, "/api/v1/server-groups/GID", "", http.StatusNoContent},
		{http.MethodGet, "/api/v1/server-groups/GID/servers", "", http.StatusOK},
		{http.MethodPut, "/api/v1/server-groups/GID/servers", `{"serverIds":[SID]}`, http.StatusOK},
		{http.MethodGet, "/api/v1/server-tags", "", http.StatusOK},
		{http.MethodPost, "/api/v1/server-tags", `{"name":"new-tag"}`, http.StatusCreated},
		{http.MethodGet, "/api/v1/server-tags/TID", "", http.StatusOK},
		{http.MethodPatch, "/api/v1/server-tags/TID", `{"name":"renamed-tag"}`, http.StatusOK},
		{http.MethodDelete, "/api/v1/server-tags/TID", "", http.StatusNoContent},
		{http.MethodGet, "/api/v1/server-tags/TID/servers", "", http.StatusOK},
		{http.MethodGet, "/api/v1/servers/SID/groups", "", http.StatusOK},
		{http.MethodPut, "/api/v1/servers/SID/groups", `{"groupIds":[GID]}`, http.StatusOK},
		{http.MethodGet, "/api/v1/servers/SID/tags", "", http.StatusOK},
		{http.MethodPut, "/api/v1/servers/SID/tags", `{"tagIds":[TID]}`, http.StatusOK},
	}

	for _, tc := range routes {
		tc := tc
		// Viewer: reads are allowed, every mutation must be forbidden.
		vh, srvID, groupID, tagID := organizationHandlerWithFixtures(t, auth.RoleViewer)
		replacer := strings.NewReplacer(
			"SID", strconv.FormatInt(srvID, 10),
			"GID", strconv.FormatInt(groupID, 10),
			"TID", strconv.FormatInt(tagID, 10))
		vRec := doOrg(vh, tc.method, replacer.Replace(tc.path), replacer.Replace(tc.body))
		if tc.method == http.MethodGet {
			if vRec.Code != http.StatusOK {
				t.Fatalf("viewer %s %s = %d, want 200", tc.method, tc.path, vRec.Code)
			}
		} else if vRec.Code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, vRec.Code)
		}

		// Operator: every in-scope route is allowed and must reach the exact
		// expected outcome, never an internal error.
		oh, srvID, groupID, tagID := organizationHandlerWithFixtures(t, auth.RoleOperator)
		replacer = strings.NewReplacer(
			"SID", strconv.FormatInt(srvID, 10),
			"GID", strconv.FormatInt(groupID, 10),
			"TID", strconv.FormatInt(tagID, 10))
		oRec := doOrg(oh, tc.method, replacer.Replace(tc.path), replacer.Replace(tc.body))
		if oRec.Code != tc.want {
			t.Fatalf("operator %s %s = %d, want %d: %s",
				tc.method, tc.path, oRec.Code, tc.want, oRec.Body.String())
		}
	}
}

func TestOrganizationOperatorCannotDeleteServer(t *testing.T) {
	h, store, _ := organizationHandler(t, auth.RoleOperator)
	created, err := store.Create(context.Background(), nil, server.Server{
		Name: "op-delete", Hostname: "op-delete.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := doOrg(h, http.MethodDelete, "/api/v1/servers/"+strconv.FormatInt(created.ID, 10), "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator delete server = %d, want 403", rec.Code)
	}
}

func TestOrganizationCreateGroupContractAndAudit(t *testing.T) {
	h, _, db := organizationHandler(t, auth.RoleAdmin)
	rec := doOrg(h, http.MethodPost, "/api/v1/server-groups", `{"name":" Ops ","description":"production"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d: %s", rec.Code, rec.Body.String())
	}
	var group struct {
		ID          int64   `json:"id"`
		Name        string  `json:"name"`
		Description *string `json:"description"`
		CreatedAt   string  `json:"createdAt"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &group); err != nil {
		t.Fatal(err)
	}
	if group.ID <= 0 || group.Name != "Ops" || group.Description == nil || group.CreatedAt == "" {
		t.Fatalf("group response = %+v", group)
	}
	if strings.Contains(rec.Body.String(), "credential") || strings.Contains(rec.Body.String(), "ciphertext") {
		t.Fatalf("sensitive field leaked: %s", rec.Body.String())
	}
	var audits int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = ?`, audit.ActionGroupCreated).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit count = %d, err = %v", audits, err)
	}

	dup := doOrg(h, http.MethodPost, "/api/v1/server-groups", `{"name":"OPS"}`)
	if dup.Code != http.StatusConflict || !strings.Contains(dup.Body.String(), "group_conflict") {
		t.Fatalf("duplicate group = %d: %s", dup.Code, dup.Body.String())
	}

	unknown := doOrg(h, http.MethodPost, "/api/v1/server-groups", `{"name":"x","bogus":true}`)
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown field = %d: %s", unknown.Code, unknown.Body.String())
	}
}

func TestOrganizationNoopPatchAndDuplicateIDs(t *testing.T) {
	h, _, _ := organizationHandler(t, auth.RoleAdmin)
	create := doOrg(h, http.MethodPost, "/api/v1/server-groups", `{"name":"ops"}`)
	if create.Code != http.StatusCreated {
		t.Fatal(create.Body.String())
	}
	var group struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(create.Body.Bytes(), &group); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/server-groups/" + strconv.FormatInt(group.ID, 10)

	patch := doOrg(h, http.MethodPatch, path, `{"name":"ops"}`)
	if patch.Code != http.StatusOK {
		t.Fatalf("noop patch = %d: %s", patch.Code, patch.Body.String())
	}
	emptyPatch := doOrg(h, http.MethodPatch, path, `{}`)
	if emptyPatch.Code != http.StatusBadRequest {
		t.Fatalf("empty patch = %d: %s", emptyPatch.Code, emptyPatch.Body.String())
	}
	dupIDs := doOrg(h, http.MethodPut, path+"/servers", `{"serverIds":[1,1]}`)
	if dupIDs.Code != http.StatusBadRequest || !strings.Contains(dupIDs.Body.String(), "invalid_request") {
		t.Fatalf("duplicate ids = %d: %s", dupIDs.Code, dupIDs.Body.String())
	}
}

func TestOrganizationUnauthenticated(t *testing.T) {
	h, _, _ := organizationHandler(t, auth.RoleAdmin)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/server-groups", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d", rec.Code)
	}
}

func TestOrganizationGroupAndTagCRUD(t *testing.T) {
	h, _, _ := organizationHandler(t, auth.RoleAdmin)

	group := doOrg(h, http.MethodPost, "/api/v1/server-groups", `{"name":"ops"}`)
	if group.Code != http.StatusCreated {
		t.Fatal(group.Body.String())
	}
	var g struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(group.Body.Bytes(), &g)

	tag := doOrg(h, http.MethodPost, "/api/v1/server-tags", `{"name":"prod"}`)
	if tag.Code != http.StatusCreated {
		t.Fatal(tag.Body.String())
	}
	var tg struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(tag.Body.Bytes(), &tg)

	for _, path := range []string{
		"/api/v1/server-groups/" + strconv.FormatInt(g.ID, 10),
		"/api/v1/server-tags/" + strconv.FormatInt(tg.ID, 10),
	} {
		if got := doOrg(h, http.MethodGet, path, ""); got.Code != http.StatusOK {
			t.Fatalf("GET %s = %d", path, got.Code)
		}
		if got := doOrg(h, http.MethodDelete, path, ""); got.Code != http.StatusNoContent {
			t.Fatalf("DELETE %s = %d: %s", path, got.Code, got.Body.String())
		}
	}
}

func TestOrganizationMissingReferenceIs404(t *testing.T) {
	h, _, _ := organizationHandler(t, auth.RoleAdmin)
	rec := doOrg(h, http.MethodPut, "/api/v1/server-groups/999/servers", `{"serverIds":[12345]}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing reference = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOrganizationAuditMetadataHasNoMembershipIDs(t *testing.T) {
	h, store, db := organizationHandler(t, auth.RoleAdmin)
	ctx := context.Background()

	srv, err := store.Create(ctx, nil, server.Server{
		Name: "audit-meta-server", Hostname: "audit-meta.internal", Port: 22,
		Username: "root", AuthMethod: server.AuthMethodPassword, Status: server.StatusUnknown,
	})
	if err != nil {
		t.Fatal(err)
	}
	group, err := store.CreateGroup(ctx, nil, server.Group{Name: "audit-meta-group"})
	if err != nil {
		t.Fatal(err)
	}

	rec := doOrg(h, http.MethodPut,
		"/api/v1/servers/"+strconv.FormatInt(srv.ID, 10)+"/groups",
		`{"groupIds":[`+strconv.FormatInt(group.ID, 10)+`]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("membership replacement = %d: %s", rec.Code, rec.Body.String())
	}

	var (
		actor, resourceID                        int64
		action, resourceType, outcome, corr, raw string
	)
	err = db.QueryRow(`SELECT user_id, action, resource_type, resource_id, outcome, correlation_id, metadata
		FROM audit_events WHERE action = ?`, audit.ActionServerGroupsReplaced).Scan(
		&actor, &action, &resourceType, &resourceID, &outcome, &corr, &raw)
	if err != nil {
		t.Fatalf("audit event not found: %v", err)
	}
	var total int
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE action = ?`,
		audit.ActionServerGroupsReplaced).Scan(&total); err != nil || total != 1 {
		t.Fatalf("audit events = %d, want 1: %v", total, err)
	}
	if actor != 1 || action != audit.ActionServerGroupsReplaced ||
		resourceType != audit.ResourceTypeServer || resourceID != srv.ID ||
		outcome != "success" || len(corr) != 32 {
		t.Fatalf("audit event = actor=%d action=%s type=%s id=%d outcome=%s corr=%s",
			actor, action, resourceType, resourceID, outcome, corr)
	}

	var metadata map[string]any
	if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
		t.Fatalf("metadata = %q: %v", raw, err)
	}
	if len(metadata) != 2 || metadata["action"] != "replace_groups" || metadata["count"] != float64(1) {
		t.Fatalf("unexpected metadata: %v", metadata)
	}
	for _, key := range []string{"groupIds", "serverIds", "groupId", "serverId", "members", "ids"} {
		if _, ok := metadata[key]; ok {
			t.Fatalf("metadata leaks membership ids via %q: %v", key, metadata)
		}
	}
	for key, value := range metadata {
		if _, ok := value.([]any); ok {
			t.Fatalf("metadata contains an id list under %q: %v", key, metadata)
		}
	}
}
