package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/authwatch"
	"suar/internal/database"
	"suar/internal/server"
)

type stubHTTPAuthExec struct {
	mu  sync.Mutex
	out string
	err error
}

func (s *stubHTTPAuthExec) Run(_ context.Context, _ int64, _ string, _ int) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.out, s.err
}

const httpAuthWatchBaselineFixture = `SUAR_AUTH_BEGIN
SUAR_AUTH_NOW_EPOCH=1767225600
SUAR_AUTH_LOG_SOURCE=journalctl
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	failed	198.51.100.10
SUAR_AUTH_ACC	1767225000	ops	publickey	198.51.100.20
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
ops	1000	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=fail2ban
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=3
SUAR_AUTH_GUARD_JAILS=sshd
SUAR_AUTH_END`

const httpAuthWatchAnomalousFixture = `SUAR_AUTH_BEGIN
SUAR_AUTH_NOW_EPOCH=1767225600
SUAR_AUTH_LOG_SOURCE=journalctl
SUAR_AUTH_LOG_RESTRICTED=no
SUAR_AUTH_FAIL	1h	failed	198.51.100.10
SUAR_AUTH_FAIL	1h	failed	198.51.100.10
SUAR_AUTH_ACC	1767225300	root	publickey	100.64.55.9
SUAR_AUTH_PASSWD_BEGIN
root	0	/bin/bash
ops	1000	/bin/bash
SUAR_AUTH_PASSWD_END
SUAR_AUTH_GUARD_ENGINE=fail2ban
SUAR_AUTH_GUARD_ACTIVE=yes
SUAR_AUTH_GUARD_RESTRICTED=no
SUAR_AUTH_GUARD_BANNED=3
SUAR_AUTH_GUARD_JAILS=sshd
SUAR_AUTH_END`

func TestAuthWatchAndTrustedCIDRsHTTPAPI(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)

	if _, err := db.ExecContext(ctx, `
		INSERT INTO users (id, username, password_hash, role, created_at, updated_at) VALUES
			(1, 'admin', 'x', 'admin', NOW(), NOW()),
			(2, 'operator', 'x', 'operator', NOW(), NOW()),
			(3, 'viewer', 'x', 'viewer', NOW(), NOW()),
			(4, 'scoped-op', 'x', 'operator', NOW(), NOW())
	`); err != nil {
		t.Fatal(err)
	}

	var srv1, srv2, srvUnaud, grp1 int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('prod-01', '10.97.0.1', 22, 'suar', 'ssh_key', 'reachable', 'Debian 12')
		RETURNING id`).Scan(&srv1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('stage-02', '10.97.0.2', 22, 'suar', 'ssh_key', 'reachable', 'Ubuntu 24.04')
		RETURNING id`).Scan(&srv2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('fresh-03', '10.97.0.3', 22, 'suar', 'ssh_key', 'reachable', 'Debian 12')
		RETURNING id`).Scan(&srvUnaud); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('prod', 'prod') RETURNING id`).Scan(&grp1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2)`, srv1, grp1); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var muClock sync.Mutex
	clock := func() time.Time {
		muClock.Lock()
		defer muClock.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		muClock.Lock()
		now = now.Add(d)
		muClock.Unlock()
	}

	awStore := authwatch.NewStore(db)
	auditStore := audit.NewStore(db)
	execStub := &stubHTTPAuthExec{out: httpAuthWatchBaselineFixture}

	var obsMu sync.Mutex
	var obsSnaps []authwatch.ServerAuthSnapshot
	onResult := func(_ context.Context, snap authwatch.ServerAuthSnapshot) {
		obsMu.Lock()
		obsSnaps = append(obsSnaps, snap)
		obsMu.Unlock()
	}

	runner := authwatch.NewRunner(authwatch.RunnerOptions{
		Store:          awStore,
		Exec:           execStub,
		OnResult:       onResult,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ManualCooldown: 60 * time.Second,
		Now:            clock,
	})

	// Seed srv2 with baseline + anomaly (outside scoped-op's group).
	if _, err := runner.ScanServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	execStub.mu.Lock()
	execStub.out = httpAuthWatchAnomalousFixture
	execStub.mu.Unlock()
	if _, err := runner.ScanServer(ctx, srv2); err != nil {
		t.Fatal(err)
	}
	// Reset stub to baseline for srv1 manual scan.
	execStub.mu.Lock()
	execStub.out = httpAuthWatchBaselineFixture
	execStub.mu.Unlock()
	obsMu.Lock()
	obsSnaps = nil
	obsMu.Unlock()

	fakeA := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}
	h := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         fakeA,
		ScopeChecker: server.NewStore(db),
		AuthWatch: &AuthWatchDeps{
			DB:                db,
			Store:             awStore,
			Runner:            runner,
			Audit:             auditStore,
			OnAuthWatchResult: onResult,
			Now:               clock,
		},
	})

	doReq := func(method, path, body string, withCookie bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCookie {
			req.AddCookie(&http.Cookie{Name: auth.SessionCookieName, Value: "tok"})
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Server DTO exposes all 4 auth watch summary fields.
	srvRec, err := server.NewStore(db).GetByID(ctx, srv2)
	if err != nil {
		t.Fatal(err)
	}
	rawDTO, err := json.Marshal(toServerResponse(srvRec, server.CredentialOK))
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{
		`"auth_anomaly_detected":true`,
		`"auth_failed_logins_1h":2`,
		`"auth_guard_engine":"fail2ban"`,
		`"auth_audited_at":"`,
	} {
		if !strings.Contains(string(rawDTO), needle) {
			t.Fatalf("ServerResponse JSON missing %s: %s", needle, string(rawDTO))
		}
	}

	// 2. Unauthenticated requests -> 401.
	for _, path := range []string{
		"/api/v1/security/auth-watch",
		fmt.Sprintf("/api/v1/servers/%d/security/auth-watch", srv1),
		"/api/v1/security/trusted-cidrs",
	} {
		if rec := doReq(http.MethodGet, path, "", false); rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauth GET %s = %d, want 401", path, rec.Code)
		}
	}

	// 3. GET /api/v1/servers/{id}/security/auth-watch for unaudited server -> 200 audited=false.
	rec := doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch", srvUnaud), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("unaudited GET = %d: %s", rec.Code, rec.Body.String())
	}
	var unaudResp ServerAuthWatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &unaudResp); err != nil {
		t.Fatal(err)
	}
	if unaudResp.Audited || unaudResp.Snapshot != nil || len(unaudResp.KnownLoginIPs) != 0 {
		t.Fatalf("unexpected unaudited payload: %+v", unaudResp)
	}

	// 4. POST .../auth-watch/ack on unaudited server -> 409 Conflict.
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/ack", srvUnaud), `{}`, true); rec.Code != http.StatusConflict {
		t.Fatalf("ack unaudited = %d, want 409: %s", rec.Code, rec.Body.String())
	}

	// 5. POST .../auth-watch/scan: trailing JSON -> 400; viewer -> 403; operator -> 200 + audit log;
	// repeat < 60s -> 429 + Retry-After; SSH failure -> 502 preserving old snapshot.
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/scan", srv1), `{}{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON scan = %d, want 400", rec.Code)
	}

	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/scan", srv1), `{}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer scan = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/ack", srv2), `{}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer ack = %d, want 403", rec.Code)
	}

	fakeA.loginUser = auth.Identity{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/scan", srv1), `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator manual scan = %d: %s", rec.Code, rec.Body.String())
	}
	// Cooldown < 60s -> 429 + Retry-After header.
	advanceClock(10 * time.Second)
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/scan", srv1), `{}`, true)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("cooldown scan = %d Retry-After=%q, want 429 + Retry-After", rec.Code, rec.Header().Get("Retry-After"))
	}

	// Advance past cooldown -> SSH failure returns 502 and preserves existing srv1 snapshot.
	advanceClock(65 * time.Second)
	execStub.mu.Lock()
	execStub.err = errors.New("connection reset by peer")
	execStub.mu.Unlock()
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/scan", srv1), `{}`, true)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("ssh failure scan = %d, want 502", rec.Code)
	}
	execStub.mu.Lock()
	execStub.err = nil
	execStub.mu.Unlock()
	// Confirm srv1 snapshot still exists and is intact.
	rec = doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch", srv1), "", true)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"audited":true`) {
		t.Fatalf("snapshot should be preserved after 502: %d %s", rec.Code, rec.Body.String())
	}

	// 6. Scoped operator (group prod = srv1 only):
	// - GET /api/v1/security/auth-watch sees ONLY srv1 (srv2 anomaly MUST NOT leak into summary!)
	// - GET /api/v1/servers/{srv2}/security/auth-watch -> 404 (anti-enumeration)
	// - POST & DELETE /api/v1/security/trusted-cidrs -> 403 Forbidden
	fakeA.loginUser = auth.Identity{
		ID:            4,
		Username:      "scoped-op",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: grp1, Name: "prod"}},
	}
	rec = doReq(http.MethodGet, "/api/v1/security/auth-watch", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped fleet auth-watch = %d: %s", rec.Code, rec.Body.String())
	}
	var scopedFleet authwatch.FleetAuthWatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &scopedFleet); err != nil {
		t.Fatal(err)
	}
	if scopedFleet.Summary.TotalServers != 1 || scopedFleet.Summary.ServersWithAnomalies != 0 || len(scopedFleet.Servers) != 1 || scopedFleet.Servers[0].ServerID != srv1 {
		t.Fatalf("scoped fleet leaked out-of-scope srv2: %+v", scopedFleet)
	}
	if rec := doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch", srv2), "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope server auth-watch = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, "/api/v1/security/trusted-cidrs", `{"cidr":"100.64.0.0/10","label":"NetBird"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped operator POST trusted-cidrs = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/security/trusted-cidrs/1", "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped operator DELETE trusted-cidrs = %d, want 403", rec.Code)
	}
	// GET trusted-cidrs is readable by scoped users & viewers.
	if rec := doReq(http.MethodGet, "/api/v1/security/trusted-cidrs", "", true); rec.Code != http.StatusOK {
		t.Fatalf("scoped operator GET trusted-cidrs = %d, want 200", rec.Code)
	}

	// Viewer cannot POST/DELETE trusted-cidrs either.
	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, "/api/v1/security/trusted-cidrs", `{"cidr":"100.64.0.0/10","label":"NetBird"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST trusted-cidrs = %d, want 403", rec.Code)
	}

	// 7. Unrestricted admin: POST trusted-cidrs resolves srv2 anomaly + invokes alert observer + records audit log.
	fakeA.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	// Unknown field -> 400
	if rec := doReq(http.MethodPost, "/api/v1/security/trusted-cidrs", `{"cidr":"100.64.0.0/10","label":"NetBird","extra":true}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field POST trusted-cidrs = %d, want 400", rec.Code)
	}
	obsMu.Lock()
	obsSnaps = nil
	obsMu.Unlock()

	rec = doReq(http.MethodPost, "/api/v1/security/trusted-cidrs", `{"cidr":"100.64.55.9/10","label":"NetBird Mesh"}`, true)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin POST trusted-cidrs = %d, want 201: %s", rec.Code, rec.Body.String())
	}
	var createdResp createTrustedCIDRResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &createdResp); err != nil {
		t.Fatal(err)
	}
	if createdResp.CIDR.CIDR != "100.64.0.0/10" || len(createdResp.AffectedServerIDs) != 1 || createdResp.AffectedServerIDs[0] != srv2 {
		t.Fatalf("unexpected create trusted CIDR response: %+v", createdResp)
	}
	obsMu.Lock()
	if len(obsSnaps) != 1 || obsSnaps[0].ServerID != srv2 || obsSnaps[0].AnomalyDetected {
		t.Fatalf("expected observer called for resolved srv2, got %+v", obsSnaps)
	}
	obsMu.Unlock()

	// Duplicate CIDR -> 409 Conflict.
	if rec := doReq(http.MethodPost, "/api/v1/security/trusted-cidrs", `{"cidr":"100.64.0.0/10","label":"Dup"}`, true); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate trusted-cidr = %d, want 409", rec.Code)
	}

	// 8. POST .../auth-watch/ack on srv2 -> 200 OK, calls observer, records audit_logs.
	obsMu.Lock()
	obsSnaps = nil
	obsMu.Unlock()
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/auth-watch/ack", srv2), `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin ack srv2 = %d: %s", rec.Code, rec.Body.String())
	}
	obsMu.Lock()
	if len(obsSnaps) != 1 || obsSnaps[0].ServerID != srv2 {
		t.Fatalf("expected observer called on ack, got %+v", obsSnaps)
	}
	obsMu.Unlock()

	// 9. DELETE /api/v1/security/trusted-cidrs/{id}: 200 then 404.
	rec = doReq(http.MethodDelete, fmt.Sprintf("/api/v1/security/trusted-cidrs/%d", createdResp.CIDR.ID), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete trusted CIDR = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodDelete, fmt.Sprintf("/api/v1/security/trusted-cidrs/%d", createdResp.CIDR.ID), "", true)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing trusted CIDR = %d, want 404", rec.Code)
	}

	// 10. Confirm all 4 audit actions were written durably to audit_events.
	var auditCount int
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM audit_events
		WHERE action IN (
			'server.auth_watch_scanned',
			'server.auth_watch_acknowledged',
			'security.trusted_cidr_created',
			'security.trusted_cidr_deleted'
		)`).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 4 {
		t.Fatalf("audit_logs count for auth watch actions = %d, want 4", auditCount)
	}
}
