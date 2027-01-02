package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type failingAuditWriter struct {
	err error
}

func (f failingAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error {
	return f.err
}

func TestUserRecordNeverSerializesPasswordHash(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	rec := UserRecord{
		User: User{
			ID:           42,
			Username:     "alice",
			PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$secret$secretkey",
			Role:         RoleAdmin,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		ActiveSessions: 2,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal UserRecord: %v", err)
	}
	s := string(raw)
	for _, forbidden := range []string{"PasswordHash", "passwordHash", "password_hash", "argon2", "secret"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("serialized UserRecord leaked %q: %s", forbidden, s)
		}
	}
}

func TestIsRoleDowngrade(t *testing.T) {
	cases := []struct {
		oldRole Role
		newRole Role
		want    bool
	}{
		{RoleAdmin, RoleAdmin, false},
		{RoleAdmin, RoleOperator, true},
		{RoleAdmin, RoleViewer, true},
		{RoleOperator, RoleAdmin, false},
		{RoleOperator, RoleOperator, false},
		{RoleOperator, RoleViewer, true},
		{RoleViewer, RoleAdmin, false},
		{RoleViewer, RoleOperator, false},
		{RoleViewer, RoleViewer, false},
	}
	for _, tc := range cases {
		if got := isRoleDowngrade(tc.oldRole, tc.newRole); got != tc.want {
			t.Fatalf("isRoleDowngrade(%q, %q) = %v, want %v", tc.oldRole, tc.newRole, got, tc.want)
		}
	}
}

func TestEscapeLike(t *testing.T) {
	if got := escapeLike(`a%b_c\d`); got != `a\%b\_c\\d` {
		t.Fatalf("escapeLike = %q", got)
	}
}

func newUserTestEnv(t *testing.T) (*sql.DB, *Store, *Service, *UserService, *fakeClock) {
	t.Helper()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	clock := &fakeClock{now: time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)}
	authSvc := NewService(store, time.Hour, discardLogger())
	authSvc.SetClock(clock.Now)
	userSvc := NewUserService(store, audit.NewStore(db))
	userSvc.SetClock(clock.Now)
	return db, store, authSvc, userSvc, clock
}

func TestUserServiceCreateAndListUsers(t *testing.T) {
	ctx := context.Background()
	db, store, _, svc, clock := newUserTestEnv(t)

	// Invalid inputs.
	if _, err := svc.CreateUser(ctx, 1, "ab", "validpass123", RoleViewer); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("short username err = %v", err)
	}
	if _, err := svc.CreateUser(ctx, 1, "validname", "short", RoleViewer); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("short password err = %v", err)
	}
	if _, err := svc.CreateUser(ctx, 1, "validname", "validpass123", Role("superadmin")); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("invalid role err = %v", err)
	}

	admin, err := svc.CreateUser(ctx, 1, "alice", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatalf("create admin: %v", err)
	}
	if admin.PasswordHash != "" {
		t.Fatal("CreateUser populated PasswordHash on returned UserRecord")
	}
	op, err := svc.CreateUser(ctx, admin.ID, "bob_op", "operatorpass123", RoleOperator)
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	if _, err := svc.CreateUser(ctx, admin.ID, "charlie", "viewerpass123", RoleViewer); err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	// Case-insensitive duplicate check.
	if _, err := svc.CreateUser(ctx, admin.ID, "ALICE", "anotherpass123", RoleViewer); !errors.Is(err, ErrDuplicateUsername) {
		t.Fatalf("duplicate username err = %v, want ErrDuplicateUsername", err)
	}

	// Add 1 active session and 1 expired session for bob_op.
	now := clock.Now()
	if err := store.CreateSession(ctx, Session{
		TokenHash: HashToken("active-tok"),
		UserID:    op.ID,
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateSession(ctx, Session{
		TokenHash: HashToken("expired-tok"),
		UserID:    op.ID,
		CreatedAt: now.Add(-2 * time.Hour),
		ExpiresAt: now.Add(-time.Minute),
	}); err != nil {
		t.Fatal(err)
	}

	// Escaped ILIKE search should match literal '_' only (not alice/charlie).
	res, err := svc.ListUsers(ctx, UserListQuery{Q: "_"})
	if err != nil {
		t.Fatalf("ListUsers q=_: %v", err)
	}
	if len(res.Users) != 1 || res.Users[0].ID != op.ID {
		t.Fatalf("filtered users = %+v, want only bob_op", res.Users)
	}
	if res.Users[0].ActiveSessions != 1 {
		t.Fatalf("ActiveSessions = %d, want 1", res.Users[0].ActiveSessions)
	}
	// Fleet-wide summary must cover all users despite query filter.
	if res.Summary.Total != 3 || res.Summary.Active != 3 || res.Summary.Disabled != 0 || res.Summary.Admins != 1 {
		t.Fatalf("summary = %+v", res.Summary)
	}

	// Verify audit metadata has no password/hash.
	var meta string
	if err := db.QueryRowContext(ctx,
		`SELECT metadata::text FROM audit_events WHERE action = $1 AND resource_id = $2`,
		audit.ActionUserCreated, op.ID,
	).Scan(&meta); err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if strings.Contains(meta, "operatorpass123") || strings.Contains(meta, "argon2") {
		t.Fatalf("audit metadata leaked secret: %s", meta)
	}
}

func TestUserServiceConcurrentLastAdminProtection(t *testing.T) {
	ctx := context.Background()
	_, _, _, svc, _ := newUserTestEnv(t)

	admin1, err := svc.CreateUser(ctx, 1, "admin1", "password1234", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	admin2, err := svc.CreateUser(ctx, admin1.ID, "admin2", "password1234", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent mutual demotion: admin1 tries to demote admin2 while admin2 tries to demote admin1.
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, pair := range [][2]int64{{admin1.ID, admin2.ID}, {admin2.ID, admin1.ID}} {
		actor, target := pair[0], pair[1]
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, _, err := svc.UpdateRole(ctx, actor, target, RoleOperator)
			errs <- err
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	var okCount, protectedCount int
	for err := range errs {
		switch {
		case err == nil:
			okCount++
		case errors.Is(err, ErrLastAdminProtected), errors.Is(err, ErrPrimaryAdminRoleProtected):
			protectedCount++
		default:
			t.Fatalf("unexpected concurrent UpdateRole error: %v", err)
		}
	}
	if okCount != 1 || protectedCount != 1 {
		t.Fatalf("concurrent demotion ok=%d protected=%d, want 1/1", okCount, protectedCount)
	}

	list, err := svc.ListUsers(ctx, UserListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if list.Summary.Admins != 1 {
		t.Fatalf("remaining active admins = %d, want 1", list.Summary.Admins)
	}

	// Self-demote and self-disable must fail.
	if _, _, err := svc.UpdateRole(ctx, admin1.ID, admin1.ID, RoleViewer); !errors.Is(err, ErrSelfActionForbidden) {
		t.Fatalf("self UpdateRole err = %v", err)
	}
	if _, _, err := svc.DisableUser(ctx, admin1.ID, admin1.ID); !errors.Is(err, ErrSelfActionForbidden) {
		t.Fatalf("self DisableUser err = %v", err)
	}
}

func TestUserServicePrimaryAdminProtection(t *testing.T) {
	ctx := context.Background()
	_, _, _, userSvc, _ := newUserTestEnv(t)

	primary, err := userSvc.CreateUser(ctx, 1, "primary-admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	secondary, err := userSvc.CreateUser(ctx, primary.ID, "secondary-admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}

	listed, err := userSvc.ListUsers(ctx, UserListQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var sawPrimary, sawSecondary bool
	for _, u := range listed.Users {
		if u.ID == primary.ID {
			sawPrimary = true
			if !u.IsPrimary {
				t.Fatalf("expected primary admin %d to have IsPrimary=true", primary.ID)
			}
		}
		if u.ID == secondary.ID {
			sawSecondary = true
			if u.IsPrimary {
				t.Fatalf("expected secondary admin %d to have IsPrimary=false", secondary.ID)
			}
		}
	}
	if !sawPrimary || !sawSecondary {
		t.Fatalf("missing expected admins in list: %+v", listed.Users)
	}

	// Primary admin cannot be deleted, disabled, demoted, or have password/2FA/sessions mutated by secondary admin (HIGH-03).
	if err := userSvc.DeleteUser(ctx, secondary.ID, primary.ID); !errors.Is(err, ErrPrimaryAdminProtected) {
		t.Fatalf("DeleteUser primary err = %v, want ErrPrimaryAdminProtected", err)
	}
	if _, _, err := userSvc.DisableUser(ctx, secondary.ID, primary.ID); !errors.Is(err, ErrPrimaryAdminProtected) {
		t.Fatalf("DisableUser primary err = %v, want ErrPrimaryAdminProtected", err)
	}
	if _, _, err := userSvc.UpdateRole(ctx, secondary.ID, primary.ID, RoleOperator); !errors.Is(err, ErrPrimaryAdminRoleProtected) {
		t.Fatalf("UpdateRole primary err = %v, want ErrPrimaryAdminRoleProtected", err)
	}
	if _, _, err := userSvc.ResetPassword(ctx, secondary.ID, primary.ID, "", "new-admin-pass-123"); !errors.Is(err, ErrPrimaryAdminProtected) {
		t.Fatalf("ResetPassword primary by secondary err = %v, want ErrPrimaryAdminProtected", err)
	}
	if _, _, err := userSvc.ResetTwoFactor(ctx, secondary.ID, primary.ID); !errors.Is(err, ErrPrimaryAdminProtected) {
		t.Fatalf("ResetTwoFactor primary by secondary err = %v, want ErrPrimaryAdminProtected", err)
	}
	if _, _, err := userSvc.RevokeSessions(ctx, secondary.ID, primary.ID); !errors.Is(err, ErrPrimaryAdminProtected) {
		t.Fatalf("RevokeSessions primary by secondary err = %v, want ErrPrimaryAdminProtected", err)
	}
	// Primary admin may still reset their own password / revoke their own sessions.
	if _, _, err := userSvc.ResetPassword(ctx, primary.ID, primary.ID, "", "primary-self-reset-123"); err != nil {
		t.Fatalf("ResetPassword primary self err = %v, want nil", err)
	}
	if _, _, err := userSvc.RevokeSessions(ctx, primary.ID, primary.ID); err != nil {
		t.Fatalf("RevokeSessions primary self err = %v, want nil", err)
	}

	// Secondary admin CAN be deleted by primary admin.
	if err := userSvc.DeleteUser(ctx, primary.ID, secondary.ID); err != nil {
		t.Fatalf("DeleteUser secondary err = %v", err)
	}
}

func TestUserServiceDisableEnableAndSessionRejection(t *testing.T) {
	ctx := context.Background()
	_, _, authSvc, userSvc, _ := newUserTestEnv(t)

	admin, err := userSvc.CreateUser(ctx, 1, "admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	op, err := userSvc.CreateUser(ctx, admin.ID, "operator", "operatorpass123", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	_, tok, err := authSvc.Login(ctx, "127.0.0.1", "operator", "operatorpass123")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.Identity(ctx, tok); err != nil {
		t.Fatalf("active identity failed: %v", err)
	}

	disabled, revoked, err := userSvc.DisableUser(ctx, admin.ID, op.ID)
	if err != nil {
		t.Fatalf("DisableUser: %v", err)
	}
	if !disabled.Disabled() || revoked != 1 || disabled.ActiveSessions != 0 {
		t.Fatalf("disabled = %+v, revoked = %d", disabled, revoked)
	}

	// Session must be rejected and login must fail.
	if _, err := authSvc.Identity(ctx, tok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("disabled user session err = %v, want ErrUnauthenticated", err)
	}
	if _, _, err := authSvc.Login(ctx, "127.0.0.2", "operator", "operatorpass123"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("disabled user login err = %v, want ErrInvalidCredentials", err)
	}

	// Idempotent disable.
	again, revokedAgain, err := userSvc.DisableUser(ctx, admin.ID, op.ID)
	if err != nil || revokedAgain != 0 || !again.Disabled() {
		t.Fatalf("idempotent disable = %+v, %d, %v", again, revokedAgain, err)
	}

	// Re-enable allows login again.
	enabled, err := userSvc.EnableUser(ctx, admin.ID, op.ID)
	if err != nil || enabled.Disabled() {
		t.Fatalf("EnableUser = %+v, %v", enabled, err)
	}
	if _, _, err := authSvc.Login(ctx, "127.0.0.3", "operator", "operatorpass123"); err != nil {
		t.Fatalf("re-enabled login failed: %v", err)
	}
}

func TestUserServiceResetAndChangePassword(t *testing.T) {
	ctx := context.Background()
	_, _, authSvc, userSvc, _ := newUserTestEnv(t)

	admin, err := userSvc.CreateUser(ctx, 1, "admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	_, tok1, err := authSvc.Login(ctx, "10.0.0.1", "admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}
	_, tok2, err := authSvc.Login(ctx, "10.0.0.2", "admin", "adminpass123")
	if err != nil {
		t.Fatal(err)
	}

	// Wrong current password fails.
	if _, err := userSvc.ChangePassword(ctx, admin.ID, HashToken(tok1), "wrongpass", "newpass12345"); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("wrong current password err = %v", err)
	}

	// Correct ChangePassword preserves tok1 and revokes tok2.
	revoked, err := userSvc.ChangePassword(ctx, admin.ID, HashToken(tok1), "adminpass123", "newpass12345")
	if err != nil || revoked != 1 {
		t.Fatalf("ChangePassword revoked=%d err=%v", revoked, err)
	}
	if _, err := authSvc.Identity(ctx, tok1); err != nil {
		t.Fatalf("current session was revoked: %v", err)
	}
	if _, err := authSvc.Identity(ctx, tok2); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("other session still valid: %v", err)
	}

	// Admin ResetPassword on target user revokes all sessions when target != actor.
	bob, err := userSvc.CreateUser(ctx, admin.ID, "bob", "bobpass1234", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}
	_, bobTok, err := authSvc.Login(ctx, "10.0.0.3", "bob", "bobpass1234")
	if err != nil {
		t.Fatal(err)
	}
	rec, revoked, err := userSvc.ResetPassword(ctx, admin.ID, bob.ID, HashToken(tok1), "bobreset1234")
	if err != nil || revoked != 1 || rec.ActiveSessions != 0 {
		t.Fatalf("ResetPassword rec=%+v revoked=%d err=%v", rec, revoked, err)
	}
	if _, err := authSvc.Identity(ctx, bobTok); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("bob session survived reset: %v", err)
	}
	if _, _, err := authSvc.Login(ctx, "10.0.0.4", "bob", "bobreset1234"); err != nil {
		t.Fatalf("bob login with reset password failed: %v", err)
	}
}

func TestUserServiceAuditUnavailableRollsBack(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	store := NewStore(db)
	goodSvc := NewUserService(store, audit.NewStore(db))
	badSvc := NewUserService(store, failingAuditWriter{err: errors.New("audit down")})

	admin, err := goodSvc.CreateUser(ctx, 1, "admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := goodSvc.CreateUser(ctx, admin.ID, "bob", "bobpass1234", RoleViewer)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := badSvc.CreateUser(ctx, admin.ID, "rolledback", "pass123456", RoleViewer); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("CreateUser err = %v, want ErrAuditUnavailable", err)
	}
	if _, err := store.UserByUsername(ctx, "rolledback"); !errors.Is(err, ErrNoUser) {
		t.Fatalf("rolledback user persisted: %v", err)
	}

	if _, _, err := badSvc.UpdateRole(ctx, admin.ID, bob.ID, RoleOperator); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("UpdateRole err = %v, want ErrAuditUnavailable", err)
	}
	gotBob, err := store.UserByID(ctx, bob.ID)
	if err != nil || gotBob.Role != RoleViewer {
		t.Fatalf("role change persisted after audit failure: %+v, %v", gotBob, err)
	}

	if _, _, err := badSvc.DisableUser(ctx, admin.ID, bob.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("DisableUser err = %v, want ErrAuditUnavailable", err)
	}
	gotBob, err = store.UserByID(ctx, bob.ID)
	if err != nil || gotBob.Disabled() {
		t.Fatalf("disable persisted after audit failure: %+v, %v", gotBob, err)
	}

	if _, err := badSvc.UpdateScope(ctx, admin.ID, bob.ID, AccessScopeRestricted, nil, nil); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("UpdateScope err = %v, want ErrAuditUnavailable", err)
	}
	gotBob, err = store.UserByID(ctx, bob.ID)
	if err != nil || gotBob.AccessScope != AccessScopeAll {
		t.Fatalf("scope change persisted after audit failure: %+v, %v", gotBob, err)
	}
}

func TestAccessScopeFilterAndSQLClause(t *testing.T) {
	if def := ScopeFilterFrom(context.Background()); !def.Unrestricted || def.IsEmpty() {
		t.Fatalf("default ScopeFilterFrom = %+v, want unrestricted", def)
	}

	empty := AccessScopeFilter{}
	if !empty.IsEmpty() || empty.HasGroup(1) || empty.HasTag(1) {
		t.Fatalf("empty filter unexpected: %+v", empty)
	}
	if clause, args, next := SQLServerScopeClause("s", empty, 3); clause != "FALSE" || len(args) != 0 || next != 3 {
		t.Fatalf("empty SQLServerScopeClause = (%q, %v, %d)", clause, args, next)
	}

	unrestricted := AccessScopeFilter{Unrestricted: true}
	if clause, args, next := SQLServerScopeClause("s", unrestricted, 2); clause != "" || len(args) != 0 || next != 2 {
		t.Fatalf("unrestricted SQLServerScopeClause = (%q, %v, %d)", clause, args, next)
	}

	both := AccessScopeFilter{GroupIDs: []int64{10, 20}, TagIDs: []int64{5}}
	if both.IsEmpty() || !both.HasGroup(20) || both.HasGroup(99) || !both.HasTag(5) || both.HasTag(0) {
		t.Fatalf("both filter predicates failed: %+v", both)
	}
	clause, args, next := SQLServerScopeClause("srv", both, 4)
	if !strings.Contains(clause, "srv.id") || !strings.Contains(clause, "ANY($4)") || !strings.Contains(clause, "ANY($5)") || len(args) != 2 || next != 6 {
		t.Fatalf("both SQLServerScopeClause = (%q, %v, %d)", clause, args, next)
	}

	ctx := WithScopeFilter(context.Background(), both)
	if got := ScopeFilterFrom(ctx); got.Unrestricted || !got.HasGroup(10) || !got.HasTag(5) {
		t.Fatalf("ScopeFilterFrom(WithScopeFilter) = %+v", got)
	}

	adminID := Identity{Role: RoleAdmin, AccessScope: AccessScopeRestricted, AllowedGroups: []ScopeRef{{ID: 1, Name: "g"}}}
	if f := adminID.ScopeFilter(); !f.Unrestricted {
		t.Fatalf("admin Identity.ScopeFilter must always be unrestricted: %+v", f)
	}
	opID := Identity{Role: RoleOperator, AccessScope: AccessScopeRestricted, AllowedGroups: []ScopeRef{{ID: 1, Name: "g"}}, AllowedTags: []ScopeRef{{ID: 2, Name: "t"}}}
	if f := opID.ScopeFilter(); f.Unrestricted || !f.HasGroup(1) || !f.HasTag(2) {
		t.Fatalf("operator ScopeFilter = %+v", f)
	}
}

func TestUserServiceUpdateScopeAndPromoteReset(t *testing.T) {
	ctx := context.Background()
	db, store, _, svc, _ := newUserTestEnv(t)

	admin, err := svc.CreateUser(ctx, 1, "admin", "adminpass123", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	op, err := svc.CreateUser(ctx, admin.ID, "op_scoped", "operatorpass123", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	var gProdID, gBetaID, tStagingID int64
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('Production', 'production') RETURNING id`).Scan(&gProdID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_groups (name, name_key) VALUES ('Alpha', 'alpha') RETURNING id`).Scan(&gBetaID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `INSERT INTO server_tags (name, name_key) VALUES ('staging', 'staging') RETURNING id`).Scan(&tStagingID); err != nil {
		t.Fatal(err)
	}

	// Admin cannot be restricted.
	if _, err := svc.UpdateScope(ctx, admin.ID, admin.ID, AccessScopeRestricted, []int64{gProdID}, nil); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("restrict admin err = %v, want ErrInvalidUserInput", err)
	}
	// Invalid scope, non-positive IDs, missing refs, missing user.
	if _, err := svc.UpdateScope(ctx, admin.ID, op.ID, "bogus", nil, nil); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("invalid scope err = %v", err)
	}
	if _, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeRestricted, []int64{0}, nil); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("non-positive groupId err = %v", err)
	}
	if _, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeRestricted, []int64{99999}, nil); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("missing group err = %v", err)
	}
	if _, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeRestricted, nil, []int64{99999}); !errors.Is(err, ErrInvalidUserInput) {
		t.Fatalf("missing tag err = %v", err)
	}
	if _, err := svc.UpdateScope(ctx, admin.ID, 99999, AccessScopeRestricted, nil, nil); !errors.Is(err, ErrNoUser) {
		t.Fatalf("missing user err = %v, want ErrNoUser", err)
	}

	// Valid restricted scope with duplicate IDs deduplicated and ordered by name.
	updated, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeRestricted, []int64{gProdID, gBetaID, gProdID}, []int64{tStagingID, tStagingID})
	if err != nil {
		t.Fatalf("UpdateScope restricted: %v", err)
	}
	if updated.AccessScope != AccessScopeRestricted || len(updated.AllowedGroups) != 2 || len(updated.AllowedTags) != 1 {
		t.Fatalf("updated scope = %+v", updated)
	}
	if updated.AllowedGroups[0].Name != "Alpha" || updated.AllowedGroups[1].Name != "Production" {
		t.Fatalf("AllowedGroups ordering = %+v", updated.AllowedGroups)
	}

	// UserByID, UserByUsername, ListUsers, and Identity.ScopeFilter reflect scope.
	byID, err := store.UserByID(ctx, op.ID)
	if err != nil || byID.AccessScope != AccessScopeRestricted || len(byID.AllowedGroups) != 2 || len(byID.AllowedTags) != 1 {
		t.Fatalf("UserByID = %+v, err = %v", byID, err)
	}
	byName, err := store.UserByUsername(ctx, "op_scoped")
	if err != nil || byName.AccessScope != AccessScopeRestricted || len(byName.AllowedGroups) != 2 {
		t.Fatalf("UserByUsername = %+v, err = %v", byName, err)
	}
	listRes, err := svc.ListUsers(ctx, UserListQuery{Q: "op_scoped"})
	if err != nil || len(listRes.Users) != 1 || listRes.Users[0].AccessScope != AccessScopeRestricted || len(listRes.Users[0].AllowedGroups) != 2 {
		t.Fatalf("ListUsers = %+v, err = %v", listRes.Users, err)
	}
	// JSON serialization includes non-null arrays and accessScope.
	raw, err := json.Marshal(updated)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"accessScope":"restricted"`) || !strings.Contains(string(raw), `"allowedGroups":[`) || !strings.Contains(string(raw), `"allowedTags":[`) {
		t.Fatalf("UserRecord JSON = %s", raw)
	}

	// Verify users.scope_updated audit event metadata.
	var auditMetaRaw string
	if err := db.QueryRowContext(ctx,
		`SELECT metadata::text FROM audit_events WHERE action = $1 AND resource_id = $2`,
		audit.ActionUserScopeUpdated, op.ID,
	).Scan(&auditMetaRaw); err != nil {
		t.Fatalf("query scope audit: %v", err)
	}
	var auditMeta map[string]any
	if err := json.Unmarshal([]byte(auditMetaRaw), &auditMeta); err != nil {
		t.Fatal(err)
	}
	if auditMeta["target_username"] != "op_scoped" || auditMeta["access_scope"] != AccessScopeRestricted {
		t.Fatalf("audit metadata = %v", auditMeta)
	}

	// Promoting restricted operator to admin auto-resets access_scope to 'all' and deletes scope rows.
	_, promoted, err := svc.UpdateRole(ctx, admin.ID, op.ID, RoleAdmin)
	if err != nil {
		t.Fatalf("UpdateRole promote: %v", err)
	}
	if promoted.AccessScope != AccessScopeAll || len(promoted.AllowedGroups) != 0 || len(promoted.AllowedTags) != 0 {
		t.Fatalf("promoted record not reset: %+v", promoted)
	}
	var grpRows, tagRows int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_server_groups WHERE user_id = $1`, op.ID).Scan(&grpRows); err != nil || grpRows != 0 {
		t.Fatalf("user_server_groups remaining = %d, err = %v", grpRows, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM user_server_tags WHERE user_id = $1`, op.ID).Scan(&tagRows); err != nil || tagRows != 0 {
		t.Fatalf("user_server_tags remaining = %d, err = %v", tagRows, err)
	}

	// Demote back to operator, restrict again, then clear via AccessScopeAll.
	if _, _, err := svc.UpdateRole(ctx, admin.ID, op.ID, RoleOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeRestricted, []int64{gProdID}, nil); err != nil {
		t.Fatal(err)
	}
	cleared, err := svc.UpdateScope(ctx, admin.ID, op.ID, AccessScopeAll, []int64{gProdID}, []int64{tStagingID})
	if err != nil {
		t.Fatalf("UpdateScope all: %v", err)
	}
	if cleared.AccessScope != AccessScopeAll || len(cleared.AllowedGroups) != 0 || len(cleared.AllowedTags) != 0 {
		t.Fatalf("cleared record = %+v", cleared)
	}
	emptyJSON, err := json.Marshal(cleared)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(emptyJSON), `"allowedGroups":[]`) || !strings.Contains(string(emptyJSON), `"allowedTags":[]`) {
		t.Fatalf("cleared JSON had null slices: %s", emptyJSON)
	}
}

func TestPrimaryAdminIsOwnerFlag(t *testing.T) {
	ctx := context.Background()
	_, store, authSvc, userSvc, _ := newUserTestEnv(t)

	primary, err := userSvc.CreateUser(ctx, 1, "owner_admin", "ownerpass123", RoleAdmin)
	if err != nil {
		t.Fatalf("create primary admin: %v", err)
	}
	secondAdmin, err := userSvc.CreateUser(ctx, primary.ID, "second_admin", "secondpass123", RoleAdmin)
	if err != nil {
		t.Fatalf("create second admin: %v", err)
	}
	op, err := userSvc.CreateUser(ctx, primary.ID, "ops_user", "opspass12345", RoleOperator)
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	viewer, err := userSvc.CreateUser(ctx, primary.ID, "view_user", "viewpass1234", RoleViewer)
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}

	if !primary.IsPrimary {
		t.Fatal("primary admin should have IsPrimary=true")
	}
	if secondAdmin.IsPrimary || op.IsPrimary || viewer.IsPrimary {
		t.Fatalf("non-primary users must have IsPrimary=false: second=%v op=%v viewer=%v",
			secondAdmin.IsPrimary, op.IsPrimary, viewer.IsPrimary)
	}

	// Verify UserRecord JSON exposes is_owner matching IsPrimary.
	checkRecordJSON := func(rec UserRecord, want bool) {
		t.Helper()
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal %s: %v", rec.Username, err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("unmarshal %s: %v", rec.Username, err)
		}
		got, ok := m["is_owner"].(bool)
		if !ok || got != want {
			t.Fatalf("%s JSON is_owner = %v (present=%v), want %v (json=%s)", rec.Username, got, ok, want, raw)
		}
	}
	checkRecordJSON(primary, true)
	checkRecordJSON(secondAdmin, false)
	checkRecordJSON(op, false)
	checkRecordJSON(viewer, false)

	// Verify ListUsers returns is_owner=true ONLY on the single primary admin.
	list, err := userSvc.ListUsers(ctx, UserListQuery{})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	ownerCount := 0
	for _, u := range list.Users {
		if u.ID == primary.ID {
			checkRecordJSON(u, true)
			ownerCount++
		} else {
			checkRecordJSON(u, false)
		}
	}
	if ownerCount != 1 {
		t.Fatalf("expected exactly 1 primary admin owner, found %d", ownerCount)
	}

	// Verify Store.UserByID, Store.UserByUsername, and Auth Login/Authenticate Identity.IsOwner.
	for _, tc := range []struct {
		id       int64
		username string
		password string
		want     bool
	}{
		{primary.ID, "owner_admin", "ownerpass123", true},
		{secondAdmin.ID, "second_admin", "secondpass123", false},
		{op.ID, "ops_user", "opspass12345", false},
		{viewer.ID, "view_user", "viewpass1234", false},
	} {
		byID, err := store.UserByID(ctx, tc.id)
		if err != nil || byID.IsOwner != tc.want {
			t.Fatalf("UserByID(%s) IsOwner=%v err=%v, want %v", tc.username, byID.IsOwner, err, tc.want)
		}
		byName, err := store.UserByUsername(ctx, tc.username)
		if err != nil || byName.IsOwner != tc.want {
			t.Fatalf("UserByUsername(%s) IsOwner=%v err=%v, want %v", tc.username, byName.IsOwner, err, tc.want)
		}
		loginID, tok, err := authSvc.Login(ctx, "127.0.0.1", tc.username, tc.password)
		if err != nil {
			t.Fatalf("Login(%s): %v", tc.username, err)
		}
		if loginID.IsOwner != tc.want {
			t.Fatalf("Login(%s) Identity.IsOwner=%v, want %v", tc.username, loginID.IsOwner, tc.want)
		}
		authID, err := authSvc.IdentityBySessionHash(ctx, HashToken(tok))
		if err != nil {
			t.Fatalf("IdentityBySessionHash(%s): %v", tc.username, err)
		}
		if authID.IsOwner != tc.want {
			t.Fatalf("IdentityBySessionHash(%s) Identity.IsOwner=%v, want %v", tc.username, authID.IsOwner, tc.want)
		}
	}
}
