package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/notifications"
	"suar/internal/updates"
)

func TestReleaseNotesGetAckAndPreservesLastReadID(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC()

	var viewerID int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('rn_viewer', 'x', 'viewer', $1, $1) RETURNING id`, now).Scan(&viewerID); err != nil {
		t.Fatal(err)
	}

	notifStore := notifications.NewStore(db)
	if _, err := notifStore.MarkReadUpTo(ctx, viewerID, 77); err != nil {
		t.Fatal(err)
	}

	cat, err := updates.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}

	authSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:          viewerID,
			Username:    "rn_viewer",
			Role:        auth.RoleViewer,
			AccessScope: auth.AccessScopeAll,
		},
	}
	h := NewHandler(Deps{
		Log:  slog.New(slog.DiscardHandler),
		Auth: authSvc,
		Notifications: &NotificationsDeps{
			DB:    db,
			Store: notifStore,
		},
		Updates: &UpdatesDeps{
			Catalog:        cat,
			CurrentVersion: "2.8.1",
		},
	})

	// 1. Anonymous returns 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/system/release-notes"},
		{http.MethodPost, "/api/v1/system/release-notes/ack"},
		{http.MethodGet, "/api/v1/system/update-status"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous %s %s = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	doAuth := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. Upgraded viewer (last_seen_version == "") sees hasUnseen = true.
	rec := doAuth(http.MethodGet, "/api/v1/system/release-notes", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET release-notes = %d: %s", rec.Code, rec.Body.String())
	}
	var rn updates.ReleaseNotesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rn); err != nil {
		t.Fatal(err)
	}
	if !rn.HasUnseen || rn.CurrentVersion != "2.8.1" || rn.Current == nil || len(rn.Releases) < 2 {
		t.Fatalf("initial release notes = %+v", rn)
	}

	// 3. Invalid JSON -> 400; oversized body -> 413.
	if r := doAuth(http.MethodPost, "/api/v1/system/release-notes/ack", `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON ack = %d, want 400", r.Code)
	}
	if r := doAuth(http.MethodPost, "/api/v1/system/release-notes/ack", `{"unknown":1}`); r.Code != http.StatusBadRequest {
		t.Fatalf("unknown field ack = %d, want 400", r.Code)
	}
	big := `{"x":"` + strings.Repeat("a", 1500) + `"}`
	if r := doAuth(http.MethodPost, "/api/v1/system/release-notes/ack", big); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized ack = %d, want 413", r.Code)
	}

	// 4. Ack with empty body succeeds and preserves last_read_notification_id (77).
	rec = doAuth(http.MethodPost, "/api/v1/system/release-notes/ack", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("POST ack = %d: %s", rec.Code, rec.Body.String())
	}
	var ackResp releaseNotesAckResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &ackResp); err != nil {
		t.Fatal(err)
	}
	if ackResp.LastSeenVersion != "2.8.1" || ackResp.HasUnseen {
		t.Fatalf("ackResp = %+v, want 2.8.1 / false", ackResp)
	}

	// Verify GET now returns hasUnseen = false and last_read_notification_id is still 77.
	rec = doAuth(http.MethodGet, "/api/v1/system/release-notes", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &rn); err != nil {
		t.Fatal(err)
	}
	if rn.HasUnseen || rn.LastSeenVersion != "2.8.1" {
		t.Fatalf("post-ack release notes = %+v, want hasUnseen=false", rn)
	}
	prefs, err := notifStore.GetPrefs(ctx, viewerID)
	if err != nil {
		t.Fatal(err)
	}
	if prefs.LastReadNotificationID != 77 {
		t.Fatalf("last_read_notification_id overwritten: got %d, want 77", prefs.LastReadNotificationID)
	}

	// Ack with "{}" also succeeds.
	if r := doAuth(http.MethodPost, "/api/v1/system/release-notes/ack", `{}`); r.Code != http.StatusOK {
		t.Fatalf("ack {} = %d, want 200", r.Code)
	}
}

func TestUpdateStatusAdminOnlyAndModes(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tag_name":"v2.9.0","html_url":"https://github.com/terminalterbuka/suar/releases/tag/v2.9.0"}`))
	}))
	t.Cleanup(upstream.Close)

	cat, err := updates.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enabledChecker := updates.NewChecker(updates.CheckerConfig{
		Enabled:        true,
		CurrentVersion: "2.8.1",
		EndpointURL:    upstream.URL,
	})
	disabledChecker := updates.NewChecker(updates.CheckerConfig{
		Enabled:        false,
		CurrentVersion: "2.8.1",
		EndpointURL:    upstream.URL,
	})

	authSvc := &fakeAuth{}
	makeHandler := func(chk *updates.Checker) http.Handler {
		return NewHandler(Deps{
			Log:  slog.New(slog.DiscardHandler),
			Auth: authSvc,
			Updates: &UpdatesDeps{
				Catalog:        cat,
				Checker:        chk,
				CurrentVersion: "2.8.1",
			},
		})
	}

	hEnabled := makeHandler(enabledChecker)
	doReq := func(h http.Handler, role auth.Role) *httptest.ResponseRecorder {
		authSvc.loginUser = auth.Identity{ID: 1, Username: "u", Role: role, AccessScope: auth.AccessScopeAll}
		req := httptest.NewRequest(http.MethodGet, "/api/v1/system/update-status", nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Viewer and operator MUST receive 403 Forbidden.
	if r := doReq(hEnabled, auth.RoleViewer); r.Code != http.StatusForbidden {
		t.Fatalf("viewer update-status = %d, want 403", r.Code)
	}
	if r := doReq(hEnabled, auth.RoleOperator); r.Code != http.StatusForbidden {
		t.Fatalf("operator update-status = %d, want 403", r.Code)
	}

	// Admin receives 200 with update_available.
	r := doReq(hEnabled, auth.RoleAdmin)
	if r.Code != http.StatusOK {
		t.Fatalf("admin update-status = %d: %s", r.Code, r.Body.String())
	}
	var st updates.UpdateStatus
	if err := json.Unmarshal(r.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Enabled || st.Status != updates.StatusUpdateAvailable || !st.UpdateAvailable || st.LatestVersion != "2.9.0" {
		t.Fatalf("admin enabled status = %+v", st)
	}

	// Disabled checker returns 200 with status="disabled".
	hDisabled := makeHandler(disabledChecker)
	r = doReq(hDisabled, auth.RoleAdmin)
	if r.Code != http.StatusOK {
		t.Fatalf("admin disabled update-status = %d", r.Code)
	}
	if err := json.Unmarshal(r.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Enabled || st.Status != updates.StatusDisabled {
		t.Fatalf("admin disabled status = %+v", st)
	}
}

func TestUpdatesFreshInstallBootstrapAndCreateUserSeeding(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	notifStore := notifications.NewStore(db)
	auditStore := audit.NewStore(db)
	authStore := auth.NewStore(db)
	authSvc := auth.NewService(authStore, time.Hour, slog.New(slog.DiscardHandler))
	userSvc := auth.NewUserService(authStore, auditStore)

	cat, err := updates.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh install bootstrap seeds last_seen_version for the initial admin.
	authSvc.SetOnBootstrapAdmin(func(c context.Context, userID int64) {
		if err := notifStore.SetLastSeenVersion(c, userID, "2.8.1"); err != nil {
			t.Errorf("seed bootstrap admin: %v", err)
		}
	})
	if err := authSvc.Bootstrap(ctx, "freshadmin", "StrongPass123!"); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	var adminID int64
	if err := db.QueryRowContext(ctx, `SELECT id FROM users WHERE username = 'freshadmin'`).Scan(&adminID); err != nil {
		t.Fatal(err)
	}

	fakeAuthSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:          adminID,
			Username:    "freshadmin",
			Role:        auth.RoleAdmin,
			AccessScope: auth.AccessScopeAll,
		},
	}
	h := NewHandler(Deps{
		Log:   slog.New(slog.DiscardHandler),
		Auth:  fakeAuthSvc,
		Users: userSvc,
		Notifications: &NotificationsDeps{
			DB:    db,
			Store: notifStore,
		},
		Updates: &UpdatesDeps{
			Catalog:        cat,
			CurrentVersion: "2.8.1",
		},
	})

	// Freshly bootstrapped admin sees hasUnseen = false.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/release-notes", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET release-notes freshadmin = %d", rec.Code)
	}
	var rn updates.ReleaseNotesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &rn); err != nil {
		t.Fatal(err)
	}
	if rn.HasUnseen || rn.LastSeenVersion != "2.8.1" {
		t.Fatalf("freshadmin release notes = %+v, want hasUnseen=false lastSeen=2.8.1", rn)
	}

	// 2. Newly created user via POST /api/v1/users is also seeded to currentVersion.
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/users",
		bytes.NewBufferString(`{"username":"newviewer","password":"ViewerPass123!","role":"viewer"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users = %d: %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}

	fakeAuthSvc.loginUser = auth.Identity{
		ID:          created.ID,
		Username:    "newviewer",
		Role:        auth.RoleViewer,
		AccessScope: auth.AccessScopeAll,
	}
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/system/release-notes", nil)
	req2.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET release-notes newviewer = %d", rec2.Code)
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &rn); err != nil {
		t.Fatal(err)
	}
	if rn.HasUnseen || rn.LastSeenVersion != "2.8.1" {
		t.Fatalf("newviewer release notes = %+v, want hasUnseen=false lastSeen=2.8.1", rn)
	}
}

func TestUpdatesUnavailableAndDirectHandlerGuards(t *testing.T) {
	authSvc := &fakeAuth{
		loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll},
	}
	hNil := NewHandler(Deps{
		Log:     slog.New(slog.DiscardHandler),
		Auth:    authSvc,
		Updates: &UpdatesDeps{},
	})
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/system/release-notes"},
		{http.MethodPost, "/api/v1/system/release-notes/ack"},
		{http.MethodGet, "/api/v1/system/update-status"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		hNil.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil updates %s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}

	// Direct handler calls without identity return 401.
	cat, _ := updates.NewCatalog()
	db := database.OpenTestDB(t)
	deps := Deps{
		Log:           slog.New(slog.DiscardHandler),
		Auth:          authSvc,
		Notifications: &NotificationsDeps{DB: db, Store: notifications.NewStore(db)},
		Updates:       &UpdatesDeps{Catalog: cat, Checker: updates.NewChecker(updates.CheckerConfig{Enabled: false})},
	}
	for _, fn := range []http.HandlerFunc{
		handleGetReleaseNotes(deps),
		handleAckReleaseNotes(deps),
		requireAdminRole(handleGetUpdateStatus(deps)),
	} {
		rec := httptest.NewRecorder()
		fn.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing identity = %d, want 401", rec.Code)
		}
	}
}
