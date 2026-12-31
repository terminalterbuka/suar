package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
	"suar/internal/hardening"
	"suar/internal/secposture"
	"suar/internal/server"
)

func genTestEd25519KeyLine(t *testing.T, comment string) (line, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " " + comment, ssh.FingerprintSHA256(sshPub)
}

func TestSecurityDriftBaselineAndFleetAuthorizedKeysAPI(t *testing.T) {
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
		VALUES ('prod-01', '10.80.0.1', 22, 'suar', 'ssh_key', 'reachable', 'Debian 12')
		RETURNING id`).Scan(&srv1); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('stage-02', '10.80.0.2', 22, 'suar', 'ssh_key', 'reachable', 'Ubuntu 24.04')
		RETURNING id`).Scan(&srv2); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
		INSERT INTO servers (name, hostname, port, username, auth_method, status, os)
		VALUES ('fresh-03', '10.80.0.3', 22, 'suar', 'ssh_key', 'reachable', 'Debian 12')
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
	clock := func() time.Time { return now }
	secStore := hardening.NewStore(db)

	ed1, fp1 := genTestEd25519KeyLine(t, "ops-primary")
	ed2, _ := genTestEd25519KeyLine(t, "stage-only-root")

	// Seed srv1 audit 1 (baseline) + audit 2 (posture + persistence drift).
	baseFixture := strings.Replace(httpTestFixtureHardened, "SUAR_SEC_END", fmt.Sprintf(`
SUAR_SEC_SSHD_CONFIG_HASH=1111111111111111
SUAR_SEC_SUDOERS_HASH=2222222222222222
SUAR_SEC_LOGIN_USERS=root,suar
SUAR_SEC_AUTHKEYS_BEGIN
suar	/home/suar/.ssh/authorized_keys	%s
SUAR_SEC_AUTHKEYS_END
SUAR_SEC_PERSIST_BEGIN
cron	/etc/cron.d/backup	root	aaaa	
SUAR_SEC_PERSIST_END
SUAR_SEC_END`, ed1), 1)

	driftedFixture := strings.Replace(httpTestFixtureHardened, "SUAR_SEC_SSH_PERMIT_ROOT=no", "SUAR_SEC_SSH_PERMIT_ROOT=yes", 1)
	driftedFixture = strings.Replace(driftedFixture, "SUAR_SEC_END", fmt.Sprintf(`
SUAR_SEC_SSHD_CONFIG_HASH=9999999999999999
SUAR_SEC_SUDOERS_HASH=2222222222222222
SUAR_SEC_LOGIN_USERS=root,suar
SUAR_SEC_AUTHKEYS_BEGIN
suar	/home/suar/.ssh/authorized_keys	%s
SUAR_SEC_AUTHKEYS_END
SUAR_SEC_PERSIST_BEGIN
cron	/etc/cron.d/backup	root	aaaa	
cron	/etc/cron.d/rogue	root	bbbb	
SUAR_SEC_PERSIST_END
SUAR_SEC_END`, ed1), 1)

	s1Base, err := hardening.EvaluateOutput(baseFixture, hardening.EvaluateOptions{ServerID: srv1, Now: now.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secStore.UpsertServerSecuritySnapshot(ctx, s1Base); err != nil {
		t.Fatal(err)
	}
	s1Drift, err := hardening.EvaluateOutput(driftedFixture, hardening.EvaluateOptions{ServerID: srv1, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secStore.UpsertServerSecuritySnapshot(ctx, s1Drift); err != nil {
		t.Fatal(err)
	}

	// Seed srv2 with fp1 + fp2 (root key only on srv2).
	s2Fixture := strings.Replace(httpTestFixtureHardened, "SUAR_SEC_END", fmt.Sprintf(`
SUAR_SEC_AUTHKEYS_BEGIN
suar	/home/suar/.ssh/authorized_keys	%s
root	/root/.ssh/authorized_keys	%s
SUAR_SEC_AUTHKEYS_END
SUAR_SEC_END`, ed1, ed2), 1)
	s2Snap, err := hardening.EvaluateOutput(s2Fixture, hardening.EvaluateOptions{ServerID: srv2, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secStore.UpsertServerSecuritySnapshot(ctx, s2Snap); err != nil {
		t.Fatal(err)
	}

	var obsMu sync.Mutex
	var obsSnaps []hardening.ServerSecuritySnapshot
	aud := &probeTestAudit{}
	fakeA := &fakeAuth{loginUser: auth.Identity{ID: 1, Username: "admin", Role: auth.RoleAdmin, AccessScope: auth.AccessScopeAll}}

	h := NewHandler(Deps{
		Log:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Auth:         fakeA,
		ScopeChecker: server.NewStore(db),
		Security: &SecurityDeps{
			DB:    db,
			Store: secStore,
			Audit: aud,
			OnSecurityResult: func(_ context.Context, snap hardening.ServerSecuritySnapshot) {
				obsMu.Lock()
				obsSnaps = append(obsSnaps, snap)
				obsMu.Unlock()
			},
			Now: clock,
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

	// 1. Server DTO projection includes v3.4.0 summary fields.
	srvRec, err := server.NewStore(db).GetByID(ctx, srv1)
	if err != nil {
		t.Fatal(err)
	}
	rawDTO, err := json.Marshal(toServerResponse(srvRec, server.CredentialOK))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"security_drift_detected":true`,
		`"security_persistence_drift":true`,
		`"authorized_keys_count":1`,
	} {
		if !bytes.Contains(rawDTO, []byte(want)) {
			t.Fatalf("server DTO missing %s: %s", want, string(rawDTO))
		}
	}

	// 2. POST /api/v1/servers/{id}/security/baseline RBAC, scope, validation & selective scopes.
	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv1), `{}`, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer baseline = %d, want 403", rec.Code)
	}

	fakeA.loginUser = auth.Identity{
		ID: 4, Username: "scoped-op", Role: auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted, AllowedGroups: []auth.ScopeRef{{ID: grp1}},
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv2), `{}`, true); rec.Code != http.StatusNotFound {
		t.Fatalf("out-of-scope baseline = %d, want 404", rec.Code)
	}

	fakeA.loginUser = auth.Identity{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srvUnaud), `{}`, true); rec.Code != http.StatusConflict {
		t.Fatalf("unaudited baseline = %d, want 409", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv1), `{"scope":"bad"}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid scope baseline = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv1), `{"scope":"all"}{}`, true); rec.Code != http.StatusBadRequest {
		t.Fatalf("trailing json baseline = %d, want 400", rec.Code)
	}

	// Accept posture scope only -> clears drift_detected while keeping persistence_drift_detected=true!
	rec := doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv1), `{"scope":"posture"}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("accept posture baseline = %d: %s", rec.Code, rec.Body.String())
	}
	var baseResp ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&baseResp); err != nil {
		t.Fatal(err)
	}
	if baseResp.Snapshot == nil || baseResp.Snapshot.DriftDetected || !baseResp.Snapshot.PersistenceDriftDetected {
		t.Fatalf("posture baseline response mismatch: %+v", baseResp.Snapshot)
	}

	// Accept persistence scope -> clears persistence_drift_detected too!
	rec = doReq(http.MethodPost, fmt.Sprintf("/api/v1/servers/%d/security/baseline", srv1), `{"scope":"persistence"}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("accept persistence baseline = %d: %s", rec.Code, rec.Body.String())
	}
	var baseResp2 ServerSecurityResponse
	if err := json.NewDecoder(rec.Body).Decode(&baseResp2); err != nil {
		t.Fatal(err)
	}
	if baseResp2.Snapshot == nil || baseResp2.Snapshot.PersistenceDriftDetected {
		t.Fatalf("expected persistence drift cleared: %+v", baseResp2.Snapshot)
	}

	// 3. GET /api/v1/security/authorized-keys scoping & query param validation.
	if rec := doReq(http.MethodGet, "/api/v1/security/authorized-keys?status=bogus", "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status query = %d, want 400", rec.Code)
	}
	if rec := doReq(http.MethodGet, "/api/v1/security/authorized-keys?root_only=maybe", "", true); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid root_only query = %d, want 400", rec.Code)
	}

	// Scoped operator only has srv1 -> must see ONLY fp1 with 1 location (srv1), NEVER fp2 or srv2!
	fakeA.loginUser = auth.Identity{
		ID: 4, Username: "scoped-op", Role: auth.RoleOperator,
		AccessScope: auth.AccessScopeRestricted, AllowedGroups: []auth.ScopeRef{{ID: grp1}},
	}
	rec = doReq(http.MethodGet, "/api/v1/security/authorized-keys", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("scoped authorized-keys = %d: %s", rec.Code, rec.Body.String())
	}
	var scopedKeys hardening.FleetAuthorizedKeysResponse
	if err := json.NewDecoder(rec.Body).Decode(&scopedKeys); err != nil {
		t.Fatal(err)
	}
	if scopedKeys.Summary.TotalUniqueKeys != 1 || len(scopedKeys.Keys) != 1 || scopedKeys.Keys[0].FingerprintSHA256 != fp1 || len(scopedKeys.Keys[0].Locations) != 1 || scopedKeys.Keys[0].Locations[0].ServerID != srv1 {
		t.Fatalf("scoped authorized-keys leaked out-of-scope server: %+v", scopedKeys)
	}

	// 4. Global catalog mutations (PUT & DELETE /api/v1/security/authorized-keys):
	//    Scoped operator AND viewer MUST get 403 Forbidden!
	slashPlusFP := "SHA256:ab/cd+ef1234567890ABCDEFGHIJKLMN"
	putBody := fmt.Sprintf(`{"fingerprint_sha256":%q,"label":"Laptop Key","owner":"Ravi","status":"trusted","notes":"Primary"}`, slashPlusFP)
	if rec := doReq(http.MethodPut, "/api/v1/security/authorized-keys", putBody, true); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped-op PUT known key = %d, want 403", rec.Code)
	}
	if rec := doReq(http.MethodDelete, "/api/v1/security/authorized-keys?fingerprint="+url.QueryEscape(slashPlusFP), "", true); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped-op DELETE known key = %d, want 403", rec.Code)
	}

	fakeA.loginUser = auth.Identity{ID: 3, Username: "viewer", Role: auth.RoleViewer, AccessScope: auth.AccessScopeAll}
	if rec := doReq(http.MethodPut, "/api/v1/security/authorized-keys", putBody, true); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT known key = %d, want 403", rec.Code)
	}

	// Unrestricted operator succeeds on PUT & DELETE with '/' and '+' in fingerprint!
	fakeA.loginUser = auth.Identity{ID: 2, Username: "operator", Role: auth.RoleOperator, AccessScope: auth.AccessScopeAll}
	rec = doReq(http.MethodPut, "/api/v1/security/authorized-keys", putBody, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator PUT slash+plus key = %d: %s", rec.Code, rec.Body.String())
	}
	rec = doReq(http.MethodDelete, "/api/v1/security/authorized-keys?fingerprint="+url.QueryEscape(slashPlusFP), "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("operator DELETE slash+plus key = %d: %s", rec.Code, rec.Body.String())
	}

	// Revoking fp1 (hosted on srv1 & srv2) recomputes BOTH servers (srv2 drops to F) and invokes alert observer!
	obsMu.Lock()
	beforeObs := len(obsSnaps)
	obsMu.Unlock()

	revokeBody := fmt.Sprintf(`{"fingerprint_sha256":%q,"label":"Revoked Key","owner":"ex-ops","status":"revoked","notes":"Compromised"}`, fp1)
	rec = doReq(http.MethodPut, "/api/v1/security/authorized-keys", revokeBody, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT revoke fp1 = %d: %s", rec.Code, rec.Body.String())
	}
	var revResp knownSSHKeyMutationResponse
	if err := json.NewDecoder(rec.Body).Decode(&revResp); err != nil {
		t.Fatal(err)
	}
	if len(revResp.AffectedServerIDs) != 2 {
		t.Fatalf("expected 2 affected servers, got %v", revResp.AffectedServerIDs)
	}

	srv2Snap, err := secStore.GetServerSecuritySnapshot(ctx, srv2)
	if err != nil {
		t.Fatal(err)
	}
	if srv2Snap.Grade != secposture.GradeF || !srv2Snap.DriftDetected {
		t.Fatalf("srv2 must drop to F with drift after revoking fp1: grade=%s drift=%v", srv2Snap.Grade, srv2Snap.DriftDetected)
	}

	obsMu.Lock()
	afterObs := len(obsSnaps)
	obsMu.Unlock()
	if afterObs < beforeObs+2 {
		t.Fatalf("expected observer notified for both affected servers: before=%d after=%d", beforeObs, afterObs)
	}

	// Verify audit logs recorded baseline accepted, key classified, and key unclassified.
	var sawBase, sawClass, sawUnclass bool
	for _, ev := range aud.events {
		switch ev.Action {
		case audit.ActionServerSecurityBaselineAccepted:
			sawBase = true
		case audit.ActionSecuritySSHKeyClassified:
			sawClass = true
		case audit.ActionSecuritySSHKeyUnclassified:
			sawUnclass = true
		}
	}
	if !sawBase || !sawClass || !sawUnclass {
		t.Fatalf("missing audit events: baseline=%v classified=%v unclassified=%v", sawBase, sawClass, sawUnclass)
	}
}
