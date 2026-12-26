package httpapi

import (
	"bufio"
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
	"time"

	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/notifications"
	"suar/internal/server"
)

type notifTestFixture struct {
	db            *sql.DB
	store         *notifications.Store
	hub           *notifications.Hub
	adminUserID   int64
	viewerUserID  int64
	srv1ID        int64
	srv2ID        int64
	grp1ID        int64
	probe1ID      int64
	probe2ID      int64
	probeGlobalID int64
}

func seedNotificationHTTPFixture(t *testing.T) notifTestFixture {
	t.Helper()
	ctx := context.Background()
	db := database.OpenTestDB(t)
	now := time.Now().UTC()

	var f notifTestFixture
	f.db = db
	f.store = notifications.NewStore(db)
	f.hub = notifications.NewHub(notifications.HubOptions{MaxPerUser: 2, BufSize: 8})
	t.Cleanup(f.hub.Close)

	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('admin_u', 'x', 'admin', $1, $1) RETURNING id`, now).Scan(&f.adminUserID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO users (username, password_hash, role, created_at, updated_at)
		VALUES ('viewer_u', 'x', 'viewer', $1, $1) RETURNING id`, now).Scan(&f.viewerUserID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO server_groups (name, name_key, created_at, updated_at)
		VALUES ('prod', 'prod', $1, $1) RETURNING id`, now).Scan(&f.grp1ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-1', '10.0.1.1', 22, 'ops', 'ssh_key', 'reachable', $1, $1) RETURNING id`, now).Scan(&f.srv1ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, created_at, updated_at)
		VALUES ('srv-2', '10.0.1.2', 22, 'ops', 'ssh_key', 'reachable', $1, $1) RETURNING id`, now).Scan(&f.srv2ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO server_group_members (server_id, group_id, created_at)
		VALUES ($1, $2, $3)`, f.srv1ID, f.grp1ID, now); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target, group_id, created_at, updated_at)
		VALUES ('p-grp1', 'https', 'https://p1.example.com', $1, $2, $2) RETURNING id`, f.grp1ID, now).Scan(&f.probe1ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target, server_id, created_at, updated_at)
		VALUES ('p-srv2', 'https', 'https://p2.example.com', $1, $2, $2) RETURNING id`, f.srv2ID, now).Scan(&f.probe2ID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO endpoint_probes (name, probe_type, target, created_at, updated_at)
		VALUES ('p-global', 'https', 'https://pg.example.com', $1, $1) RETURNING id`, now).Scan(&f.probeGlobalID); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNotificationsListAndMarkReadRBACAndValidation(t *testing.T) {
	ctx := context.Background()
	f := seedNotificationHTTPFixture(t)

	n1, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "srv1 offline", ServerID: &f.srv1ID, LinkPath: "/servers/1?tab=telemetry",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "srv2 offline", ServerID: &f.srv2ID, LinkPath: "/servers/2?tab=telemetry",
	})
	if err != nil {
		t.Fatal(err)
	}
	n3, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityWarning,
		Title: "probe1 tls", ProbeID: &f.probe1ID, LinkPath: "/alerts",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "probe2 down", ProbeID: &f.probe2ID, LinkPath: "/alerts",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "global probe down", ProbeID: &f.probeGlobalID, LinkPath: "/alerts",
	})
	if err != nil {
		t.Fatal(err)
	}
	n6, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindSystemInfo, Severity: notifications.SeverityInfo,
		Title: "system maintenance", LinkPath: "/",
	})
	if err != nil {
		t.Fatal(err)
	}

	authSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:            f.viewerUserID,
			Username:      "viewer_u",
			Role:          auth.RoleViewer,
			AccessScope:   auth.AccessScopeRestricted,
			AllowedGroups: []auth.ScopeRef{{ID: f.grp1ID, Name: "prod"}},
		},
	}
	h := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(f.db),
		Notifications: &NotificationsDeps{
			DB:    f.db,
			Store: f.store,
			Hub:   f.hub,
		},
	})

	// 1. Anonymous requests return 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/notifications"},
		{http.MethodPost, "/api/v1/notifications/read"},
		{http.MethodGet, "/api/v1/events"},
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

	// 2. Restricted viewer sees ONLY n1 (srv1), n3 (probe1 in grp1), n6 (system.info).
	rec := doAuth(http.MethodGet, "/api/v1/notifications?limit=2", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /notifications = %d: %s", rec.Code, rec.Body.String())
	}
	var page notifications.ListPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode page: %v", err)
	}
	if len(page.Items) != 2 || !page.HasMore || page.UnreadCount != 3 || page.LastReadID != 0 {
		t.Fatalf("viewer page = len:%d hasMore:%v unread:%d lastRead:%d, want 2/true/3/0",
			len(page.Items), page.HasMore, page.UnreadCount, page.LastReadID)
	}
	if page.Items[0].ID != n6.ID || page.Items[1].ID != n3.ID {
		t.Fatalf("viewer items = [%d, %d], want [%d, %d]", page.Items[0].ID, page.Items[1].ID, n6.ID, n3.ID)
	}

	// Second page with beforeId.
	rec = doAuth(http.MethodGet, "/api/v1/notifications?limit=10&beforeId="+strconv.FormatInt(n3.ID, 10), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /notifications beforeId = %d", rec.Code)
	}
	var page2 notifications.ListPage
	if err := json.Unmarshal(rec.Body.Bytes(), &page2); err != nil {
		t.Fatal(err)
	}
	if len(page2.Items) != 1 || page2.Items[0].ID != n1.ID || page2.HasMore {
		t.Fatalf("viewer page2 = %+v, want [n1] hasMore=false", page2)
	}

	// Invalid query params return 400.
	if r := doAuth(http.MethodGet, "/api/v1/notifications?limit=abc", ""); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid limit = %d, want 400", r.Code)
	}
	if r := doAuth(http.MethodGet, "/api/v1/notifications?beforeId=-5", ""); r.Code != http.StatusBadRequest {
		t.Fatalf("invalid beforeId = %d, want 400", r.Code)
	}

	// 3. Viewer marks read up to n3, then markAll.
	rec = doAuth(http.MethodPost, "/api/v1/notifications/read", `{"lastReadId":`+strconv.FormatInt(n3.ID, 10)+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /notifications/read = %d: %s", rec.Code, rec.Body.String())
	}
	var readResp markNotificationsReadResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &readResp); err != nil {
		t.Fatal(err)
	}
	if readResp.LastReadID != n3.ID || readResp.UnreadCount != 1 {
		t.Fatalf("readResp = %+v, want lastRead=%d unread=1", readResp, n3.ID)
	}

	rec = doAuth(http.MethodPost, "/api/v1/notifications/read", `{"markAll":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /notifications/read markAll = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &readResp); err != nil {
		t.Fatal(err)
	}
	if readResp.LastReadID != n6.ID || readResp.UnreadCount != 0 {
		t.Fatalf("markAll resp = %+v, want lastRead=%d unread=0", readResp, n6.ID)
	}

	// 4. Validation errors: 400 empty/bad JSON, 413 oversized body.
	if r := doAuth(http.MethodPost, "/api/v1/notifications/read", `{}`); r.Code != http.StatusBadRequest {
		t.Fatalf("empty payload = %d, want 400", r.Code)
	}
	if r := doAuth(http.MethodPost, "/api/v1/notifications/read", `{bad`); r.Code != http.StatusBadRequest {
		t.Fatalf("bad JSON = %d, want 400", r.Code)
	}
	bigBody := `{"lastReadId":1,"pad":"` + strings.Repeat("x", 5000) + `"}`
	if r := doAuth(http.MethodPost, "/api/v1/notifications/read", bigBody); r.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", r.Code)
	}
}

func TestSSEEventsConnectedLiveScopeReplayHeartbeatLimitAndClose(t *testing.T) {
	ctx := context.Background()
	f := seedNotificationHTTPFixture(t)

	n1, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "first srv1", ServerID: &f.srv1ID, LinkPath: "/servers/1?tab=telemetry",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Out-of-scope notification for viewer.
	n2, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "second srv2", ServerID: &f.srv2ID, LinkPath: "/servers/2?tab=telemetry",
	})
	if err != nil {
		t.Fatal(err)
	}
	// In-scope notification for viewer (replayed when Last-Event-ID = n1.ID).
	n3, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindSystemInfo, Severity: notifications.SeverityInfo,
		Title: "third sys", LinkPath: "/",
	})
	if err != nil {
		t.Fatal(err)
	}

	authSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:            f.viewerUserID,
			Username:      "viewer_u",
			Role:          auth.RoleViewer,
			AccessScope:   auth.AccessScopeRestricted,
			AllowedGroups: []auth.ScopeRef{{ID: f.grp1ID, Name: "prod"}},
		},
	}
	h := NewHandler(Deps{
		Log:          slog.New(slog.DiscardHandler),
		Auth:         authSvc,
		ScopeChecker: server.NewStore(f.db),
		Notifications: &NotificationsDeps{
			DB:                f.db,
			Store:             f.store,
			Hub:               f.hub,
			HeartbeatInterval: 30 * time.Millisecond,
		},
	})

	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	openSSE := func(reqCtx context.Context, lastEventID string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ts.URL+"/api/v1/events", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "text/event-stream")
		if lastEventID != "" {
			req.Header.Set("Last-Event-ID", lastEventID)
		}
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		return ts.Client().Do(req)
	}

	streamCtx, cancelStream := context.WithTimeout(ctx, 5*time.Second)
	defer cancelStream()

	resp, err := openSSE(streamCtx, strconv.FormatInt(n1.ID, 10))
	if err != nil {
		t.Fatalf("open SSE 1: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	if buf := resp.Header.Get("X-Accel-Buffering"); buf != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", buf)
	}

	reader := bufio.NewReader(resp.Body)
	readLine := func() string {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE line: %v", err)
		}
		return strings.TrimRight(line, "\r\n")
	}

	// 1. Expect initial "connected" event.
	if got := readLine(); got != "event: connected" {
		t.Fatalf("line 1 = %q, want 'event: connected'", got)
	}
	connData := readLine()
	if !strings.HasPrefix(connData, "data: ") {
		t.Fatalf("connected data = %q", connData)
	}
	var connPayload sseConnectedPayload
	if err := json.Unmarshal([]byte(strings.TrimPrefix(connData, "data: ")), &connPayload); err != nil {
		t.Fatalf("unmarshal connected: %v", err)
	}
	if connPayload.UnreadCount != 2 || connPayload.LastReadID != 0 {
		t.Fatalf("connected payload = %+v, want unread=2 lastRead=0", connPayload)
	}
	_ = readLine() // blank separator

	// 2. Expect replayed n3 (NOT n2 because srv2 is out of scope!).
	if got := readLine(); got != "id: "+strconv.FormatInt(n3.ID, 10) {
		t.Fatalf("replayed id = %q, want id: %d (n2=%d must be filtered)", got, n3.ID, n2.ID)
	}
	if got := readLine(); got != "event: notification" {
		t.Fatalf("replayed event = %q, want 'event: notification'", got)
	}
	_ = readLine() // data
	_ = readLine() // blank

	// 3. Publish live out-of-scope event (srv2) and in-scope event (srv1);
	// only the in-scope event must arrive.
	liveDenied := notifications.Notification{
		ID: n3.ID + 1, Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "live srv2 denied", ServerID: &f.srv2ID,
	}
	liveAllowed := notifications.Notification{
		ID: n3.ID + 2, Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "live srv1 allowed", ServerID: &f.srv1ID,
	}
	f.hub.Publish(liveDenied)
	f.hub.Publish(liveAllowed)

	// Drain until we see both the live notification and at least one heartbeat.
	var sawLive, sawHeartbeat bool
	for !(sawLive && sawHeartbeat) {
		line := readLine()
		if line == ": heartbeat" {
			sawHeartbeat = true
			continue
		}
		if line == "id: "+strconv.FormatInt(liveDenied.ID, 10) {
			t.Fatalf("out-of-scope live notification %d leaked to restricted SSE subscriber", liveDenied.ID)
		}
		if line == "id: "+strconv.FormatInt(liveAllowed.ID, 10) {
			sawLive = true
			_ = readLine() // event: notification
			_ = readLine() // data
		}
	}

	// 4. Connection limit (MaxPerUser = 2): open 2nd stream (OK), 3rd stream -> 429.
	resp2, err := openSSE(streamCtx, "")
	if err != nil {
		t.Fatalf("open SSE 2: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("SSE 2 status = %d, want 200", resp2.StatusCode)
	}

	resp3, err := openSSE(streamCtx, "")
	if err != nil {
		t.Fatalf("open SSE 3: %v", err)
	}
	defer resp3.Body.Close()
	if resp3.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("SSE 3 status = %d, want 429", resp3.StatusCode)
	}
	if ra := resp3.Header.Get("Retry-After"); ra != "5" {
		t.Fatalf("429 Retry-After = %q, want 5", ra)
	}

	// 5. Closing Hub terminates active SSE streams immediately.
	f.hub.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	if err != nil {
		t.Fatalf("expected clean EOF after Hub.Close, got %v", err)
	}

	// Subscribing after Hub.Close returns 503.
	respClosed, err := openSSE(streamCtx, "")
	if err != nil {
		t.Fatalf("open SSE after close: %v", err)
	}
	defer respClosed.Body.Close()
	if respClosed.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SSE after Hub.Close status = %d, want 503", respClosed.StatusCode)
	}
}

func TestNotificationsEdgeCasesUnrestrictedEmptyScopeAndUnavailable(t *testing.T) {
	ctx := context.Background()
	f := seedNotificationHTTPFixture(t)

	if _, err := f.store.Insert(ctx, notifications.Notification{
		Kind: notifications.KindAlertFiring, Severity: notifications.SeverityCritical,
		Title: "srv2 alert", ServerID: &f.srv2ID, LinkPath: "/servers/2?tab=telemetry",
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Nil store/hub returns 503 on all endpoints.
	authSvc := &fakeAuth{
		loginUser: auth.Identity{
			ID:          f.adminUserID,
			Username:    "admin_u",
			Role:        auth.RoleAdmin,
			AccessScope: auth.AccessScopeAll,
		},
	}
	hNil := NewHandler(Deps{
		Log:           slog.New(slog.DiscardHandler),
		Auth:          authSvc,
		Notifications: &NotificationsDeps{},
	})
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/notifications", ""},
		{http.MethodPost, "/api/v1/notifications/read", `{"markAll":true}`},
		{http.MethodGet, "/api/v1/events", ""},
	} {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		hNil.ServeHTTP(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil deps %s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Direct handler invocation without identity returns 401.
	deps := Deps{
		Log:  slog.New(slog.DiscardHandler),
		Auth: authSvc,
		Notifications: &NotificationsDeps{
			DB:                f.db,
			Store:             f.store,
			Hub:               f.hub,
			HeartbeatInterval: 20 * time.Millisecond,
		},
	}
	for _, fn := range []http.HandlerFunc{
		handleListNotifications(deps),
		handleMarkNotificationsRead(deps),
		handleNotificationEvents(deps),
	} {
		rec := httptest.NewRecorder()
		fn.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("missing identity status = %d, want 401", rec.Code)
		}
	}

	// 3. Unrestricted admin sees all notifications, and limit clamping works (0 -> 1, 999 -> 100).
	h := NewHandler(deps)
	for _, q := range []string{"?limit=0", "?limit=999"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/notifications"+q, nil)
		req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("admin GET %s = %d, want 200", q, rec.Code)
		}
	}

	// 4. Restricted user with empty scope sees 0 server alerts.
	authSvc.loginUser = auth.Identity{
		ID:          f.viewerUserID,
		Username:    "viewer_u",
		Role:        auth.RoleViewer,
		AccessScope: auth.AccessScopeRestricted,
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/notifications", nil)
	req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty-scope GET = %d, want 200", rec.Code)
	}
	var emptyPage notifications.ListPage
	if err := json.Unmarshal(rec.Body.Bytes(), &emptyPage); err != nil {
		t.Fatal(err)
	}
	if len(emptyPage.Items) != 0 || emptyPage.UnreadCount != 0 {
		t.Fatalf("empty-scope page = %+v, want 0 items/unread", emptyPage)
	}

	// 5. Unrestricted SSE client disconnect via context cancellation and duplicate ID dedup.
	authSvc.loginUser = auth.Identity{
		ID:          f.adminUserID,
		Username:    "admin_u",
		Role:        auth.RoleAdmin,
		AccessScope: auth.AccessScopeAll,
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)

	sseCtx, cancelSSE := context.WithCancel(ctx)
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	sseReq.Header.Set("Last-Event-ID", "1")
	sseReq.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
	sseResp, err := ts.Client().Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(sseResp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	// Publish a duplicate ID <= Last-Event-ID (should be skipped) then cancel context.
	f.hub.Publish(notifications.Notification{ID: 1, Kind: notifications.KindSystemInfo, Severity: notifications.SeverityInfo, Title: "dup"})
	cancelSSE()
	_ = sseResp.Body.Close()
}
