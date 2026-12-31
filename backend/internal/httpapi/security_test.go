package httpapi

import (
	"bytes"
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
	"suar/internal/database"
	"suar/internal/hardening"
	"suar/internal/secposture"
	"suar/internal/server"
)

type testHardeningExec struct {
	mu      sync.Mutex
	outputs map[int64]string
	err     error
}

func (e *testHardeningExec) Run(_ context.Context, serverID int64, _ string, _ int) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.err != nil {
		return "", e.err
	}
	return e.outputs[serverID], nil
}

const httpTestFixtureInsecure = `
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=AlmaLinux 9.4
SUAR_SEC_PROC_RESTRICTED=no
SUAR_SEC_SSH_PERMIT_ROOT=no
SUAR_SEC_SSH_PASSWORD_AUTH=no
SUAR_SEC_SSH_EMPTY_PASSWORDS=yes
SUAR_SEC_SSH_MAX_AUTH_TRIES=4
SUAR_SEC_SSH_X11_FORWARDING=no
SUAR_SEC_EXTRA_UID0_COUNT=0
SUAR_SEC_EXTRA_UID0_USERS=
SUAR_SEC_SHADOW_EMPTY=0
SUAR_SEC_SUDO_NOPASSWD_ALL=no
SUAR_SEC_FIREWALL=active:firewalld
SUAR_SEC_SYSCTL_SYNCOOKIES=1
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=0
SUAR_SEC_SYSCTL_DMESG_RESTRICT=1
SUAR_SEC_SYSCTL_KPTR_RESTRICT=1
SUAR_SEC_MAC=selinux:enforcing
SUAR_SEC_RUNNING_KERNEL=5.14.0-1
SUAR_SEC_LATEST_KERNEL=5.14.0-1
SUAR_SEC_REBOOT_REQUIRED=no
SUAR_SEC_PKG_MANAGER=dnf
SUAR_SEC_SECURITY_UPDATES=0
SUAR_SEC_TOTAL_UPDATES=0
SUAR_SEC_AUTO_UPDATES=enabled:dnf-automatic
SUAR_SEC_BRUTEFORCE_GUARD=fail2ban
SUAR_SEC_END
`

const httpTestFixtureHardened = `
SUAR_SEC_BEGIN
SUAR_SEC_OS_PRETTY=Debian GNU/Linux 12
SUAR_SEC_PROC_RESTRICTED=no
SUAR_SEC_SSH_PERMIT_ROOT=no
SUAR_SEC_SSH_PASSWORD_AUTH=no
SUAR_SEC_SSH_EMPTY_PASSWORDS=no
SUAR_SEC_SSH_MAX_AUTH_TRIES=4
SUAR_SEC_SSH_X11_FORWARDING=no
SUAR_SEC_EXTRA_UID0_COUNT=0
SUAR_SEC_EXTRA_UID0_USERS=
SUAR_SEC_SHADOW_EMPTY=0
SUAR_SEC_SUDO_NOPASSWD_ALL=no
SUAR_SEC_FIREWALL=active:ufw
SUAR_SEC_SYSCTL_SYNCOOKIES=1
SUAR_SEC_SYSCTL_ACCEPT_REDIRECTS=0
SUAR_SEC_SYSCTL_DMESG_RESTRICT=1
SUAR_SEC_SYSCTL_KPTR_RESTRICT=1
SUAR_SEC_MAC=apparmor:enabled
SUAR_SEC_RUNNING_KERNEL=6.1.0-28-amd64
SUAR_SEC_LATEST_KERNEL=6.1.0-28-amd64
SUAR_SEC_REBOOT_REQUIRED=no
SUAR_SEC_PKG_MANAGER=apt
SUAR_SEC_SECURITY_UPDATES=0
SUAR_SEC_TOTAL_UPDATES=0
SUAR_SEC_AUTO_UPDATES=enabled:unattended-upgrades
SUAR_SEC_BRUTEFORCE_GUARD=fail2ban
SUAR_SEC_END
`

func TestServerSecurityPostureAPIScopeRBACWaiversAndAuditLogs(t *testing.T) {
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

	var srv1, srv2, grp1 int64
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('prod-01', '10.50.0.1', 22, 'suar', 'ssh_key', 'reachable', 'AlmaLinux 9.4')
		RETURNING id`).Scan(&srv1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('other-02', '10.50.0.2', 22, 'suar', 'ssh_key', 'reachable', 'Debian 12')
		RETURNING id`).Scan(&srv2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('prod', 'prod') RETURNING id`).Scan(&grp1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO server_group_members (server_id, group_id) VALUES ($1, $2)`, srv1, grp1); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	secStore := hardening.NewStore(db)
	exec := &testHardeningExec{
		outputs: map[int64]string{
			srv1: httpTestFixtureInsecure, // critical ssh.empty_passwords_allowed -> F/39
			srv2: httpTestFixtureHardened, // A/100
		},
	}

	var obsMu sync.Mutex
	var obsSnaps []hardening.ServerSecuritySnapshot
	obsFn := func(_ context.Context, snap hardening.ServerSecuritySnapshot) {
		obsMu.Lock()
		obsSnaps = append(obsSnaps, snap)
		obsMu.Unlock()
	}

	runner := hardening.NewRunner(hardening.RunnerOptions{
		Store:          secStore,
		Exec:           exec,
		Fallback:       hardening.SQLMonitoringFallbackReader{DB: db},
		OnResult:       obsFn,
		ManualCooldown: 60 * time.Second,
		Log:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:            clock,
	})

	aud := &probeTestAudit{}
	fakeA := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}

	h := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         fakeA,
		ScopeChecker: server.NewStore(db),
		Security: &SecurityDeps{
			DB:               db,
			Store:            secStore,
			Runner:           runner,
			Audit:            aud,
			OnSecurityResult: obsFn,
			Now:              clock,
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

	// 1. Unauthenticated requests MUST return 401.
	if rec := doReq(http.MethodGet, "/api/v1/security/posture", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth posture = %d, want 401", rec.Code)
	}
	if rec := doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security", srv1), "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth server security = %d, want 401", rec.Code)
	}

	// 2. Before audit, GET /api/v1/servers/{id}/security returns 200 with audited=false, snapshot=null.
	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	rec := doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security", srv1), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer get unaudited = %d: %s", rec.Code, rec.Body.String())
	}
	var unauditedResp ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&unauditedResp); err != nil {
		t.Fatal(err)
	}
	if unauditedResp.Audited || unauditedResp.Snapshot != nil || unauditedResp.ServerID != srv1 {
		t.Fatalf("unexpected unaudited response: %+v", unauditedResp)
	}

	// 3. Viewer MUST get 403 on audit, waiver upsert, and waiver delete.
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), `{}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer audit = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/waivers", srv1), `{"finding_code":"firewall.inactive","reason":"test waiver"}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer waiver post = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/security/waivers/firewall.inactive", srv1), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer waiver delete = %d, want 403", rec.Code)
	}

	// 4. Operator runs audit on srv1 (rejects trailing JSON & unknown fields with 400).
	fakeA.loginUser = auth.Identity{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), `{}{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing JSON audit = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), `{"unknown":true}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field audit = %d, want 400", rec.Code)
	}

	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), `{}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator audit srv1 = %d: %s", rec.Code, rec.Body.String())
	}
	var auditResp ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&auditResp); err != nil {
		t.Fatal(err)
	}
	if !auditResp.Audited || auditResp.Snapshot == nil || auditResp.Snapshot.Grade != secposture.GradeF || auditResp.Snapshot.Score != 39 {
		t.Fatalf("unexpected audit response: %+v", auditResp)
	}

	// 5. Immediate repeat audit < 60s MUST return 429 with Retry-After header!
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), "", true)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After, got code=%d retry=%q body=%s", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}

	// Also audit srv2 (grade A / 100) so fleet posture has 2 distinct servers.
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv2), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator audit srv2 = %d: %s", rec.Code, rec.Body.String())
	}

	// 6. ScopeFilter isolation on GET /api/v1/security/posture and GET /api/v1/servers/{id}/security!
	//    scoped-op only has access to grp1 (srv1), NOT srv2.
	fakeA.loginUser = auth.Identity{
		ID:            4,
		Username:      "scoped-op",
		Role:          auth.RoleOperator,
		AccessScope:   auth.AccessScopeRestricted,
		AllowedGroups: []auth.ScopeRef{{ID: grp1, Name: "prod"}},
	}
	rec = doReq(http.MethodGet, "/api/v1/security/posture", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped posture = %d: %s", rec.Code, rec.Body.String())
	}
	var scopedPosture hardening.FleetSecurityPosture
	if err := json.NewDecoder(rec.Body).Decode(&scopedPosture); err != nil {
		t.Fatal(err)
	}
	if scopedPosture.Summary.TotalServers != 1 || scopedPosture.Summary.AuditedServers != 1 || len(scopedPosture.Servers) != 1 || scopedPosture.Servers[0].ServerID != srv1 {
		t.Fatalf("scoped fleet posture leaked out-of-scope server: %+v", scopedPosture)
	}
	if scopedPosture.Summary.AverageScore == nil || *scopedPosture.Summary.AverageScore != 39.0 {
		t.Fatalf("scoped average score = %v, want 39.0 (must not average srv2)", scopedPosture.Summary.AverageScore)
	}
	// Out-of-scope server MUST return uniform 404 on GET/POST/DELETE.
	if rec := doReq(http.MethodGet, fmt.Sprintf("/api/v1/servers/%d/security", srv2), "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope GET security = %d, want 404", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv2), `{}`, true); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope POST audit = %d, want 404", rec.Code)
	}

	// 7. Waivers validation (400 on invalid code, short reason, past expires_at, trailing JSON).
	fakeA.loginUser = auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}
	pastStr := now.Add(-time.Hour).Format(time.RFC3339)
	badWaivers := []string{
		`{"finding_code":"invalid.code","reason":"Valid reason here"}`,
		`{"finding_code":"ssh.empty_passwords_allowed","reason":"no"}`,
		fmt.Sprintf(`{"finding_code":"ssh.empty_passwords_allowed","reason":"Past expiry","expires_at":"%s"}`, pastStr),
		`{"finding_code":"ssh.empty_passwords_allowed","reason":"Valid reason","extra":1}`,
		`{"finding_code":"ssh.empty_passwords_allowed","reason":"Valid reason"}{}`,
	}
	for i, body := range badWaivers {
		if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/waivers", srv1), body, true); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad waiver case %d = %d, want 400 (body=%s)", i, rec.Code, rec.Body.String())
		}
	}

	// 8. Valid waiver on critical finding immediately lifts score 39/F -> 100/A and triggers alert observer!
	futureStr := now.Add(24 * time.Hour).Format(time.RFC3339)
	waiverBody := fmt.Sprintf(`{"finding_code":"ssh.empty_passwords_allowed","reason":"Accepted lab host","expires_at":"%s"}`, futureStr)
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/waivers", srv1), waiverBody, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("upsert waiver = %d: %s", rec.Code, rec.Body.String())
	}
	var afterWaiver ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&afterWaiver); err != nil {
		t.Fatal(err)
	}
	if !afterWaiver.Audited || afterWaiver.Snapshot == nil || afterWaiver.Snapshot.Score != 100 || afterWaiver.Snapshot.Grade != secposture.GradeA {
		t.Fatalf("expected 100/A after waiver, got %+v", afterWaiver.Snapshot)
	}

	// 9. Delete waiver immediately drops score back 100/A -> 39/F; deleting again returns 404.
	rec = doReq(http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/security/waivers/%s", srv1, hardening.CodeSSHEmptyPasswordsAllowed), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete waiver = %d: %s", rec.Code, rec.Body.String())
	}
	var afterDel ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&afterDel); err != nil {
		t.Fatal(err)
	}
	if afterDel.Snapshot == nil || afterDel.Snapshot.Score != 39 || afterDel.Snapshot.Grade != secposture.GradeF {
		t.Fatalf("expected 39/F after waiver delete, got %+v", afterDel.Snapshot)
	}
	if rec := doReq(http.MethodDelete, fmt.Sprintf("/api/v1/servers/%d/security/waivers/%s", srv1, hardening.CodeSSHEmptyPasswordsAllowed), "", true); rec.Code != http.StatusNotFound {
		t.Fatalf("repeat delete waiver = %d, want 404", rec.Code)
	}

	// 10. SSH error during manual audit returns 502 Bad Gateway without clobbering snapshot.
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()
	exec.mu.Lock()
	exec.err = errors.New("connection refused")
	exec.mu.Unlock()
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/audit", srv1), "", true); rec.Code != http.StatusBadGateway {
		t.Fatalf("ssh failure audit = %d, want 502 (body=%s)", rec.Code, rec.Body.String())
	}

	// Verify audit logs recorded for audit trigger, waiver set, and waiver removed.
	var sawAudit, sawWaiverSet, sawWaiverDel bool
	for _, ev := range aud.events {
		switch ev.Action {
		case audit.ActionServerSecurityAuditTriggered:
			sawAudit = true
		case audit.ActionServerSecurityWaiverSet:
			sawWaiverSet = true
		case audit.ActionServerSecurityWaiverRemoved:
			sawWaiverDel = true
		}
	}
	if !sawAudit || !sawWaiverSet || !sawWaiverDel {
		t.Fatalf("missing audit events: audit=%v waiverSet=%v waiverDel=%v", sawAudit, sawWaiverSet, sawWaiverDel)
	}

	// Verify observer received updates for audits + waiver set + waiver delete (4 total).
	obsMu.Lock()
	gotObs := len(obsSnaps)
	obsMu.Unlock()
	if gotObs != 4 {
		t.Fatalf("observer snapshots = %d, want 4", gotObs)
	}

	// Verify server DTO projection includes security_* fields from server.Store.
	srvRec, err := server.NewStore(db).GetByID(ctx, srv1)
	if err != nil {
		t.Fatalf("server.Store.GetByID: %v", err)
	}
	dto := toServerResponse(srvRec, server.CredentialOK)
	rawDTO, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		`"security_grade":"F"`,
		`"security_score":39`,
		`"security_open_critical":1`,
		`"security_open_high":0`,
		`"security_restricted_checks":0`,
		`"security_updates_pending":0`,
		`"reboot_required_since":null`,
		`"security_audited_at":`,
	} {
		if !bytes.Contains(rawDTO, []byte(key)) {
			t.Fatalf("serverResponse JSON missing %s: %s", key, string(rawDTO))
		}
	}
}
