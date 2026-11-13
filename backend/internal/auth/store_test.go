package auth

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"suar/internal/database"
)

// testDB opens a migrated, disposable database.
func testDB(t *testing.T) (*sql.DB, *Store) {
	t.Helper()
	ctx := context.Background()
	db, err := database.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if _, err := database.Migrate(ctx, db, database.Migrations()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	return db, NewStore(db)
}

func mustUser(t *testing.T, s *Store, name, password string) User {
	t.Helper()
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.CreateUser(context.Background(), User{
		Username: name, PasswordHash: hash, Role: RoleAdmin, CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return u
}

func TestUserPersistenceAndUniqueness(t *testing.T) {
	db, s := testDB(t)
	ctx := context.Background()

	mustUser(t, s, "admin", "first-password")
	if _, err := mustSecond(t, s, "ADMIN"); err == nil {
		t.Fatal("case-insensitive duplicate username accepted")
	} else if !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("unexpected duplicate error: %v", err)
	}

	u, err := s.UserByUsername(ctx, "Admin")
	if err != nil {
		t.Fatalf("UserByUsername: %v", err)
	}
	if u.Username != "admin" || u.Role != RoleAdmin || u.ID == 0 {
		t.Fatalf("user = %+v", u)
	}
	if u.CreatedAt.IsZero() || u.UpdatedAt.IsZero() {
		t.Fatal("timestamps lost")
	}

	byID, err := s.UserByID(ctx, u.ID)
	if err != nil || byID.Username != "admin" {
		t.Fatalf("UserByID: %v %+v", err, byID)
	}
	if _, err := s.UserByID(ctx, 999); !errors.Is(err, ErrNoUser) {
		t.Fatalf("missing user: %v", err)
	}
	if _, err := s.UserByUsername(ctx, "nobody"); !errors.Is(err, ErrNoUser) {
		t.Fatalf("missing username: %v", err)
	}

	n, err := s.CountUsers(ctx)
	if err != nil || n != 1 {
		t.Fatalf("CountUsers = %d, %v", n, err)
	}
	if _, err := db.Exec(`DELETE FROM users`); err != nil {
		t.Fatal(err)
	}
	if n, err = s.CountUsers(ctx); err != nil || n != 0 {
		t.Fatalf("CountUsers after delete = %d, %v", n, err)
	}
}

func mustSecond(t *testing.T, s *Store, name string) (User, error) {
	t.Helper()
	hash, _ := HashPassword("some-password")
	return s.CreateUser(context.Background(), User{Username: name, PasswordHash: hash, Role: RoleViewer, CreatedAt: time.Now()})
}

func TestSessionLifecycle(t *testing.T) {
	db, s := testDB(t)
	ctx := context.Background()
	user := mustUser(t, s, "admin", "pw-password")

	now := time.Now().Add(time.Minute).Truncate(time.Second)
	sess := Session{TokenHash: HashToken("token-a"), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	got, err := s.SessionByTokenHash(ctx, HashToken("token-a"))
	if err != nil {
		t.Fatalf("SessionByTokenHash: %v", err)
	}
	if got.UserID != user.ID || !got.ExpiresAt.Equal(sess.ExpiresAt) {
		t.Fatalf("session = %+v", got)
	}
	if _, err := s.SessionByTokenHash(ctx, HashToken("unknown")); !errors.Is(err, ErrNoSession) {
		t.Fatalf("unknown session: %v", err)
	}

	if err := s.DeleteSession(ctx, HashToken("token-a")); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if _, err := s.SessionByTokenHash(ctx, HashToken("token-a")); !errors.Is(err, ErrNoSession) {
		t.Fatalf("deleted session still found: %v", err)
	}

	// Sessions cascade with their user (FK ON DELETE CASCADE).
	if err := s.CreateSession(ctx, Session{TokenHash: HashToken("token-b"), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM users WHERE id = ?`, user.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SessionByTokenHash(ctx, HashToken("token-b")); !errors.Is(err, ErrNoSession) {
		t.Fatal("session survived user deletion: foreign keys are not enforced")
	}
}

func TestDeleteExpiredSessions(t *testing.T) {
	_, s := testDB(t)
	ctx := context.Background()
	user := mustUser(t, s, "admin", "pw-password")

	now := time.Now().Truncate(time.Second)
	sessions := []Session{
		{TokenHash: HashToken("expired"), UserID: user.ID, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)},
		{TokenHash: HashToken("live"), UserID: user.ID, CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	for _, sess := range sessions {
		if err := s.CreateSession(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}

	// expires_at <= now counts as expired.
	deleted, err := s.DeleteExpiredSessions(ctx, now)
	if err != nil {
		t.Fatalf("DeleteExpiredSessions: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("deleted = %d, want 1", deleted)
	}
	if _, err := s.SessionByTokenHash(ctx, HashToken("live")); err != nil {
		t.Fatalf("live session deleted: %v", err)
	}
}
