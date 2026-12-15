package auth

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/database"
)

type failingSessionAuditWriter struct {
	err error
}

func (f failingSessionAuditWriter) InsertTx(_ context.Context, _ *sql.Tx, _ audit.Event) error {
	return f.err
}

func TestIdleTimeoutEnforcementAndActivityThrottle(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	auditStore := audit.NewStore(db)
	svc := NewService(store, 2*time.Hour, discardLogger())
	svc.SetAuditWriter(auditStore)
	svc.SetIdleTimeout(10 * time.Minute)
	svc.SetActivityThrottle(time.Minute)

	clock := &fakeClock{now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	svc.SetClock(clock.Now)

	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "admin-password-123"); err != nil {
		t.Fatal(err)
	}

	loginCtx := WithSessionMeta(ctx, SessionMeta{
		IPAddress: "203.0.113.10",
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Chrome/130.0.0.0 Safari/537.36",
	})
	_, token, err := svc.Login(loginCtx, "203.0.113.10", "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	tokenHash := HashToken(token)

	// Request within 60s throttle does not bump last_activity_at.
	clock.Advance(30 * time.Second)
	_, info, err := svc.AuthenticateSession(ctx, token, true)
	if err != nil {
		t.Fatalf("AuthenticateSession(30s): %v", err)
	}
	if !info.LastActivityAt.Equal(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("last_activity_at updated within throttle: got %v", info.LastActivityAt)
	}

	// Background request (touchActivity=false) after >=60s must NOT update last_activity_at.
	clock.Advance(5 * time.Minute)
	_, info, err = svc.AuthenticateSession(ctx, token, false)
	if err != nil {
		t.Fatalf("AuthenticateSession(background): %v", err)
	}
	if !info.LastActivityAt.Equal(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("background request updated last_activity_at: got %v", info.LastActivityAt)
	}

	// Normal interactive request after >=60s updates last_activity_at.
	_, info, err = svc.AuthenticateSession(ctx, token, true)
	if err != nil {
		t.Fatalf("AuthenticateSession(interactive): %v", err)
	}
	expectedActivity := clock.Now().UTC()
	if !info.LastActivityAt.Equal(expectedActivity) {
		t.Fatalf("interactive request last_activity_at = %v, want %v", info.LastActivityAt, expectedActivity)
	}

	// Keepalive updates last_activity_at even inside the 60s throttle without extending expires_at.
	clock.Advance(10 * time.Second)
	keepInfo, err := svc.KeepaliveSession(ctx, token)
	if err != nil {
		t.Fatalf("KeepaliveSession: %v", err)
	}
	if !keepInfo.LastActivityAt.Equal(clock.Now().UTC()) {
		t.Fatalf("keepalive last_activity_at = %v, want %v", keepInfo.LastActivityAt, clock.Now().UTC())
	}
	if !keepInfo.ExpiresAt.Equal(info.ExpiresAt) {
		t.Fatalf("keepalive altered expires_at: got %v, want %v", keepInfo.ExpiresAt, info.ExpiresAt)
	}

	// IdentityBySessionHash (terminal/logs periodic revalidation) must NOT extend idle timeout.
	clock.Advance(9 * time.Minute)
	if _, err := svc.IdentityBySessionHash(ctx, tokenHash); err != nil {
		t.Fatalf("IdentityBySessionHash within idle: %v", err)
	}
	storedBeforeExpiry, err := store.SessionByTokenHash(ctx, tokenHash)
	if err != nil {
		t.Fatal(err)
	}
	if !storedBeforeExpiry.LastActivityAt.Equal(keepInfo.LastActivityAt) {
		t.Fatalf("IdentityBySessionHash modified last_activity_at: %v vs %v", storedBeforeExpiry.LastActivityAt, keepInfo.LastActivityAt)
	}

	// Advancing past idleTimeout (> 10m since keepalive) rejects & removes the session.
	clock.Advance(2 * time.Minute)
	if _, _, err := svc.AuthenticateSession(ctx, token, false); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected ErrUnauthenticated after idle expiry, got %v", err)
	}
	if _, err := store.SessionByTokenHash(ctx, tokenHash); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expected idle expired session to be deleted, got %v", err)
	}
}

func TestIdleTimeoutDisabledAllowsInactiveUntilAbsoluteTTL(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	svc := NewService(store, 2*time.Hour, discardLogger())
	svc.SetIdleTimeout(0) // Disabled

	clock := &fakeClock{now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	svc.SetClock(clock.Now)

	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "admin-password-123"); err != nil {
		t.Fatal(err)
	}
	_, token, err := svc.Login(ctx, "127.0.0.1", "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}

	clock.Advance(90 * time.Minute)
	if _, _, err := svc.AuthenticateSession(ctx, token, false); err != nil {
		t.Fatalf("expected session to remain active with idleTimeout=0, got %v", err)
	}

	clock.Advance(31 * time.Minute)
	if _, _, err := svc.AuthenticateSession(ctx, token, true); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expected absolute TTL expiry, got %v", err)
	}
}

func TestSessionListingAndRevocationFailClosedAudit(t *testing.T) {
	db := database.OpenTestDB(t)
	store := NewStore(db)
	auditStore := audit.NewStore(db)
	svc := NewService(store, 2*time.Hour, discardLogger())
	svc.SetAuditWriter(auditStore)
	svc.SetIdleTimeout(30 * time.Minute)

	clock := &fakeClock{now: time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)}
	svc.SetClock(clock.Now)

	ctx := context.Background()
	if err := svc.Bootstrap(ctx, "admin", "admin-password-123"); err != nil {
		t.Fatal(err)
	}
	adminUser, err := store.UserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	userSvc := NewUserService(store, auditStore)
	otherRec, err := userSvc.CreateUser(ctx, adminUser.ID, "alice", "alice-password-123", RoleOperator)
	if err != nil {
		t.Fatal(err)
	}

	_, tok1, err := svc.Login(WithSessionMeta(ctx, SessionMeta{IPAddress: "10.0.0.1", UserAgent: "UA-1"}), "10.0.0.1", "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	_, tok2, err := svc.Login(WithSessionMeta(ctx, SessionMeta{IPAddress: "10.0.0.2", UserAgent: "UA-2"}), "10.0.0.2", "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(time.Minute)
	_, tok3, err := svc.Login(WithSessionMeta(ctx, SessionMeta{IPAddress: "10.0.0.3", UserAgent: "UA-3"}), "10.0.0.3", "admin", "admin-password-123")
	if err != nil {
		t.Fatal(err)
	}
	_, otherTok, err := svc.Login(WithSessionMeta(ctx, SessionMeta{IPAddress: "10.0.0.9", UserAgent: "Alice-UA"}), "10.0.0.9", "alice", "alice-password-123")
	if err != nil {
		t.Fatal(err)
	}

	list, err := svc.ListActiveSessions(ctx, adminUser.ID, HashToken(tok3))
	if err != nil {
		t.Fatalf("ListActiveSessions: %v", err)
	}
	if len(list) != 3 {
		t.Fatalf("len(list) = %d, want 3", len(list))
	}
	if !list[0].IsCurrent || list[0].IPAddress != "10.0.0.3" || list[0].UserAgent != "UA-3" {
		t.Fatalf("unexpected first session (newest): %+v", list[0])
	}

	// Cannot revoke another user's session.
	otherList, err := svc.ListActiveSessions(ctx, otherRec.ID, HashToken(otherTok))
	if err != nil || len(otherList) != 1 {
		t.Fatalf("other user sessions = %+v, err=%v", otherList, err)
	}
	if _, err := svc.RevokeOwnSession(ctx, adminUser.ID, otherList[0].ID, HashToken(tok3)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("cross-user revoke = %v, want ErrNoSession", err)
	}

	// Fail-closed audit check: when audit fails, session is NOT deleted.
	svc.SetAuditWriter(failingSessionAuditWriter{err: errors.New("audit down")})
	if _, err := svc.RevokeOwnSession(ctx, adminUser.ID, list[1].ID, HashToken(tok3)); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("expected ErrAuditUnavailable, got %v", err)
	}
	if _, err := svc.Identity(ctx, tok2); err != nil {
		t.Fatalf("session was deleted despite failed audit: %v", err)
	}
	svc.SetAuditWriter(auditStore)

	// Revoke session 2 cleanly.
	if _, err := svc.RevokeOwnSession(ctx, adminUser.ID, list[1].ID, HashToken(tok3)); err != nil {
		t.Fatalf("RevokeOwnSession: %v", err)
	}
	if _, err := svc.Identity(ctx, tok2); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("tok2 still valid after revoke: %v", err)
	}

	// Revoke other sessions keeps tok3 alive and revokes tok1.
	revokedCount, err := svc.RevokeOtherSessions(ctx, adminUser.ID, HashToken(tok3))
	if err != nil {
		t.Fatalf("RevokeOtherSessions: %v", err)
	}
	if revokedCount != 1 {
		t.Fatalf("revokedCount = %d, want 1", revokedCount)
	}
	if _, err := svc.Identity(ctx, tok1); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("tok1 still valid after RevokeOtherSessions: %v", err)
	}
	if _, err := svc.Identity(ctx, tok3); err != nil {
		t.Fatalf("current session tok3 should remain valid: %v", err)
	}
}
