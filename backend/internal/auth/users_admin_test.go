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
		case errors.Is(err, ErrLastAdminProtected):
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
}
