package mcp

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"suar/internal/audit"
	"suar/internal/auth"
	"suar/internal/database"
)

type failingAuditWriter struct{}

func (failingAuditWriter) InsertTx(context.Context, *sql.Tx, audit.Event) error {
	return errors.New("audit write failure")
}

func seedTestUser(t *testing.T, db *sql.DB, username string, role auth.Role) auth.User {
	t.Helper()
	store := auth.NewStore(db)
	u, err := store.CreateUser(context.Background(), auth.User{
		Username:     username,
		PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA",
		Role:         role,
		CreatedAt:    time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", username, err)
	}
	return u
}

func TestStatusFiltersDisabledToolsAndRBAC(t *testing.T) {
	svc := NewService(Options{
		Enabled:       true,
		RateLimitRPM:  999,
		DisabledTools: []string{"list_tls_certificates", "unknown_tool"},
	})
	if svc.RateLimitRPM() != 600 {
		t.Fatalf("RateLimitRPM = %d, want clamped 600", svc.RateLimitRPM())
	}

	adminStatus := svc.Status(auth.Identity{ID: 1, Role: auth.RoleAdmin})
	if !adminStatus.Enabled || adminStatus.RateLimitRPM != 600 {
		t.Fatalf("admin status = %+v", adminStatus)
	}
	if slices.Contains(adminStatus.AvailableTools, "list_tls_certificates") {
		t.Fatalf("disabled tool exposed to admin: %v", adminStatus.AvailableTools)
	}
	if !slices.Contains(adminStatus.AvailableTools, "list_audit_events") {
		t.Fatalf("admin missing list_audit_events: %v", adminStatus.AvailableTools)
	}

	viewerStatus := svc.Status(auth.Identity{ID: 2, Role: auth.RoleViewer})
	if slices.Contains(viewerStatus.AvailableTools, "list_audit_events") {
		t.Fatalf("viewer unexpectedly granted list_audit_events: %v", viewerStatus.AvailableTools)
	}
	if len(viewerStatus.AvailableTools) != 16 {
		t.Fatalf("viewer AvailableTools = %v (%d), want 16 observability:read tools", viewerStatus.AvailableTools, len(viewerStatus.AvailableTools))
	}
	if len(viewerStatus.AvailableScopes) != 1 || viewerStatus.AvailableScopes[0].Scope != ScopeObservabilityRead {
		t.Fatalf("viewer AvailableScopes = %+v, want only observability:read", viewerStatus.AvailableScopes)
	}
}

func TestTokenLifecycleAndAuthentication(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	auditStore := audit.NewStore(db)

	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	svc := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        auditStore,
		Enabled:      true,
		RateLimitRPM: 60,
		Clock:        func() time.Time { return now },
	})

	alice := seedTestUser(t, db, "alice", auth.RoleOperator)
	bob := seedTestUser(t, db, "bob", auth.RoleViewer)
	admin := seedTestUser(t, db, "rootadmin", auth.RoleAdmin)

	// Create token with subset of tools.
	created, err := svc.CreateToken(ctx, alice.ToIdentity(), CreateTokenInput{
		Name:          "Claude Laptop",
		ExpiresInDays: 30,
		AllowedTools:  []string{"list_servers", "get_power_telemetry", "list_servers"},
	})
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if !strings.HasPrefix(created.Token, TokenPrefix) || len(created.Token) < 50 {
		t.Fatalf("unexpected raw token format: %q", created.Token)
	}
	if created.TokenInfo.TokenPrefix != created.Token[:storedPrefixLen] {
		t.Fatalf("token_prefix = %q, want %q", created.TokenInfo.TokenPrefix, created.Token[:storedPrefixLen])
	}
	if len(created.TokenInfo.AllowedTools) != 2 {
		t.Fatalf("allowed_tools = %v, want 2 deduplicated entries", created.TokenInfo.AllowedTools)
	}

	// Verify DB stores SHA-256 hash, never plaintext token.
	var storedHash string
	if err := db.QueryRowContext(ctx, `SELECT token_hash FROM mcp_tokens WHERE id = $1`, created.TokenInfo.ID).Scan(&storedHash); err != nil {
		t.Fatal(err)
	}
	if storedHash == created.Token || storedHash != HashToken(created.Token) || len(storedHash) != 64 {
		t.Fatalf("storedHash mismatch: %q", storedHash)
	}

	// AuthenticateToken succeeds and reloads live user identity.
	authTok, err := svc.AuthenticateToken(ctx, created.Token)
	if err != nil {
		t.Fatalf("AuthenticateToken: %v", err)
	}
	if authTok.Identity.ID != alice.ID || authTok.Identity.Role != auth.RoleOperator {
		t.Fatalf("authenticated identity = %+v", authTok.Identity)
	}

	// Real-time role promotion/demotion takes effect immediately without re-issuing token.
	if _, err := db.ExecContext(ctx, `UPDATE users SET role = 'viewer' WHERE id = $1`, alice.ID); err != nil {
		t.Fatal(err)
	}
	reloaded, err := svc.AuthenticateToken(ctx, created.Token)
	if err != nil {
		t.Fatalf("AuthenticateToken after role change: %v", err)
	}
	if reloaded.Identity.Role != auth.RoleViewer {
		t.Fatalf("role = %q, want viewer", reloaded.Identity.Role)
	}

	// Disabled user is rejected immediately.
	if _, err := db.ExecContext(ctx, `UPDATE users SET disabled_at = $2 WHERE id = $1`, alice.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateToken(ctx, created.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("disabled user err = %v, want ErrUnauthorized", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE users SET disabled_at = NULL WHERE id = $1`, alice.ID); err != nil {
		t.Fatal(err)
	}

	// Expired token is rejected.
	svc.SetClock(func() time.Time { return now.Add(31 * 24 * time.Hour) })
	if _, err := svc.AuthenticateToken(ctx, created.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expired token err = %v, want ErrUnauthorized", err)
	}
	svc.SetClock(func() time.Time { return now })

	// Non-owner non-admin cannot revoke another user's token.
	if err := svc.RevokeToken(ctx, bob.ToIdentity(), created.TokenInfo.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("bob revoke alice token err = %v, want ErrForbidden", err)
	}

	// Revocation still works even when MCP is disabled.
	disabledSvc := NewService(Options{
		DB:        db,
		AuthStore: authStore,
		Audit:     auditStore,
		Enabled:   false,
		Clock:     func() time.Time { return now },
	})
	if _, err := disabledSvc.CreateToken(ctx, alice.ToIdentity(), CreateTokenInput{Name: "Blocked", ExpiresInDays: 7}); !errors.Is(err, ErrMCPDisabled) {
		t.Fatalf("create while disabled err = %v, want ErrMCPDisabled", err)
	}
	if err := disabledSvc.RevokeToken(ctx, admin.ToIdentity(), created.TokenInfo.ID); err != nil {
		t.Fatalf("admin revoke while disabled: %v", err)
	}

	// Revoked token is rejected by AuthenticateToken and absent from ListTokens.
	if _, err := svc.AuthenticateToken(ctx, created.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("revoked token auth err = %v, want ErrUnauthorized", err)
	}
	listed, err := svc.ListTokens(ctx, alice.ToIdentity())
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 0 {
		t.Fatalf("active token count after revoke = %d, want 0", len(listed))
	}

	// Verify audit trail captured create & revoke with source = 'web' and zero raw token leakage.
	var auditCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE action IN ($1, $2) AND source = 'web'`,
		audit.ActionMCPTokenCreate, audit.ActionMCPTokenRevoke).Scan(&auditCount); err != nil || auditCount != 2 {
		t.Fatalf("mcp token audit count = %d, err = %v, want 2", auditCount, err)
	}
	var leaked int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE COALESCE(metadata::text, '') LIKE '%' || $1 || '%'`, created.Token).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("raw token leaked into audit metadata: count=%d err=%v", leaked, err)
	}
}

func TestTokenValidationAndFailClosedAudit(t *testing.T) {
	ctx := context.Background()
	db := database.OpenTestDB(t)
	authStore := auth.NewStore(db)
	alice := seedTestUser(t, db, "alice-val", auth.RoleViewer)

	svcFailAudit := NewService(Options{
		DB:            db,
		AuthStore:     authStore,
		Audit:         failingAuditWriter{},
		Enabled:       true,
		RateLimitRPM:  60,
		DisabledTools: []string{"get_os_updates"},
	})

	// Input validations.
	invalidInputs := []CreateTokenInput{
		{Name: "", ExpiresInDays: 7},
		{Name: "   ", ExpiresInDays: 7},
		{Name: strings.Repeat("a", MaxTokenNameRunes+1), ExpiresInDays: 7},
		{Name: "bad\nname", ExpiresInDays: 7},
		{Name: "good", ExpiresInDays: 0},
		{Name: "good", ExpiresInDays: 366},
		{Name: "good", ExpiresInDays: 7, AllowedTools: []string{"nonexistent_tool"}},
		{Name: "good", ExpiresInDays: 7, AllowedTools: []string{"get_os_updates"}},
	}
	for i, in := range invalidInputs {
		if _, err := svcFailAudit.CreateToken(ctx, alice.ToIdentity(), in); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("case %d: err = %v, want ErrInvalidInput", i, err)
		}
	}

	// Viewer cannot request list_audit_events.
	if _, err := svcFailAudit.CreateToken(ctx, alice.ToIdentity(), CreateTokenInput{
		Name:          "Audit Escalation",
		ExpiresInDays: 7,
		AllowedTools:  []string{"list_audit_events"},
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer requesting audit tool err = %v, want ErrForbidden", err)
	}

	// Fail-closed audit: CreateToken rolls back insert when audit fails.
	if _, err := svcFailAudit.CreateToken(ctx, alice.ToIdentity(), CreateTokenInput{
		Name:          "Should Rollback",
		ExpiresInDays: 7,
	}); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("create with failing audit err = %v, want ErrAuditUnavailable", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM mcp_tokens`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("mcp_tokens count after fail-closed rollback = %d, err = %v, want 0", count, err)
	}

	// Create valid token with real audit, then verify RevokeToken fails closed too.
	svcOK := NewService(Options{
		DB:           db,
		AuthStore:    authStore,
		Audit:        audit.NewStore(db),
		Enabled:      true,
		RateLimitRPM: 60,
	})
	res, err := svcOK.CreateToken(ctx, alice.ToIdentity(), CreateTokenInput{Name: "Valid", ExpiresInDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	if err := svcFailAudit.RevokeToken(ctx, alice.ToIdentity(), res.TokenInfo.ID); !errors.Is(err, ErrAuditUnavailable) {
		t.Fatalf("revoke with failing audit err = %v, want ErrAuditUnavailable", err)
	}
	var revoked sql.NullTime
	if err := db.QueryRowContext(ctx, `SELECT revoked_at FROM mcp_tokens WHERE id = $1`, res.TokenInfo.ID).Scan(&revoked); err != nil {
		t.Fatal(err)
	}
	if revoked.Valid {
		t.Fatal("revoked_at was committed despite audit failure")
	}
}
