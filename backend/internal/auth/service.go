package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"suar/internal/audit"
	"suar/internal/vault"
)

// Errors returned by the service. Messages shown to clients are generic and
// are defined in the HTTP layer; these carry intent for tests and callers.
var (
	ErrInvalidCredentials      = errors.New("invalid username or password")
	ErrLocalLoginDisabled      = errors.New("local password login is disabled")
	ErrRateLimited             = errors.New("too many login attempts")
	ErrUnauthenticated         = errors.New("authentication required")
	ErrVaultUnavailable        = errors.New("credential encryption key not configured")
	ErrMFARequired             = errors.New("two-factor authentication required")
	ErrChallengeExpired        = errors.New("two-factor login challenge expired or exhausted")
	ErrInvalidTwoFactorCode    = errors.New("invalid two-factor verification code")
	ErrTwoFactorAlreadyEnabled = errors.New("two-factor authentication is already enabled")
	ErrTwoFactorNotEnabled     = errors.New("two-factor authentication is not enabled")
	ErrTwoFactorSetupMissing   = errors.New("two-factor setup has not been initiated")
)

// SessionCookieName is the HTTP cookie carrying the session token.
const SessionCookieName = "suar_session"

// DefaultActivityThrottle is the minimum elapsed gap between non-keepalive
// database writes to sessions.last_activity_at.
const DefaultActivityThrottle = time.Minute

// tokenBytes is the entropy of a session token: 256 bits from crypto/rand.
const tokenBytes = 32

// SessionMeta carries optional client request metadata captured when creating a session.
type SessionMeta struct {
	IPAddress string
	UserAgent string
}

type sessionMetaKey struct{}

// WithSessionMeta attaches client IP and User-Agent metadata to ctx for login handlers.
func WithSessionMeta(ctx context.Context, meta SessionMeta) context.Context {
	return context.WithValue(ctx, sessionMetaKey{}, meta)
}

func sessionMetaFromContext(ctx context.Context) SessionMeta {
	meta, _ := ctx.Value(sessionMetaKey{}).(SessionMeta)
	return meta
}

// SessionInfo is the API-safe view of a server-side session (never contains token hashes).
type SessionInfo struct {
	ID             int64
	UserID         int64
	CreatedAt      time.Time
	ExpiresAt      time.Time
	LastActivityAt time.Time
	IPAddress      string
	UserAgent      string
	IsCurrent      bool
}

func (s Session) toInfo(isCurrent bool) SessionInfo {
	return SessionInfo{
		ID:             s.ID,
		UserID:         s.UserID,
		CreatedAt:      s.CreatedAt,
		ExpiresAt:      s.ExpiresAt,
		LastActivityAt: s.LastActivityAt,
		IPAddress:      s.IPAddress,
		UserAgent:      s.UserAgent,
		IsCurrent:      isCurrent,
	}
}

// generateToken returns a fresh URL-safe session token and its SHA-256 hex
// hash. Only the hash is persisted; a database leak therefore cannot yield
// usable session cookies.
func generateToken() (token string, hash string, err error) {
	raw := make([]byte, tokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("generate session token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	return token, HashToken(token), nil
}

// HashToken is the one-way mapping from a session token to its stored form.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Service is the authentication application service.
type Service struct {
	store            *Store
	ttl              time.Duration
	idleTimeout      time.Duration
	activityThrottle time.Duration
	log              *slog.Logger
	// now is injectable for tests.
	now func() time.Time
	// limiter throttles repeated failed logins per client.
	limiter            *Limiter
	vault              *vault.Vault
	audit              auditWriter
	onBootstrapAdmin   func(ctx context.Context, userID int64)
	localLoginDisabled func(ctx context.Context) (bool, error)
}

// SetLocalLoginPolicy registers an optional callback that reports whether local
// password login is disabled for non-break-glass users (primary bootstrap admin
// is always allowed to sign in locally).
func (s *Service) SetLocalLoginPolicy(fn func(ctx context.Context) (bool, error)) {
	s.localLoginDisabled = fn
}

// SetOnBootstrapAdmin registers an optional callback invoked after Bootstrap
// creates the initial administrator on a fresh installation.
func (s *Service) SetOnBootstrapAdmin(fn func(ctx context.Context, userID int64)) {
	s.onBootstrapAdmin = fn
}

// ConfigureTwoFactor attaches the encryption vault and audit writer required
// for two-factor enrollment, login verification, and lifecycle management.
func (s *Service) ConfigureTwoFactor(v *vault.Vault, auditStore auditWriter) {
	s.vault = v
	s.audit = auditStore
}

// SetAuditWriter sets the transactional audit writer used by session revocation
// and authentication security events.
func (s *Service) SetAuditWriter(auditStore auditWriter) {
	s.audit = auditStore
}

// NewService builds the auth service. ttl is the absolute session lifetime.
func NewService(store *Store, ttl time.Duration, log *slog.Logger) *Service {
	return &Service{
		store:            store,
		ttl:              ttl,
		activityThrottle: DefaultActivityThrottle,
		log:              log,
		now:              time.Now,
		limiter:          NewLimiter(DefaultLoginLimit, DefaultLoginWindow, time.Now),
	}
}

// SetIdleTimeout configures the inactivity timeout (0 disables idle expiry).
func (s *Service) SetIdleTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.idleTimeout = d
}

// IdleTimeout returns the configured inactivity timeout (0 when disabled).
func (s *Service) IdleTimeout() time.Duration {
	return s.idleTimeout
}

// SetActivityThrottle overrides the minimum interval between throttled
// last_activity_at updates (intended for tests).
func (s *Service) SetActivityThrottle(d time.Duration) {
	if d < 0 {
		d = 0
	}
	s.activityThrottle = d
}

// SetClock replaces the time source (tests only).
func (s *Service) SetClock(now func() time.Time) {
	s.now = now
	s.limiter.now = now
}

// Login verifies credentials and, on success, creates a session and returns
// the API-safe identity plus the raw session token. clientKey identifies the
// caller for rate limiting (the client IP). Failures and throttling return
// the same generic error surface to keep username existence unrevealed.
func (s *Service) Login(ctx context.Context, clientKey, username, password string) (Identity, string, error) {
	res, err := s.loginStep1(ctx, clientKey, username, password, false)
	if err != nil {
		return Identity{}, "", err
	}
	if res.MFARequired {
		return Identity{}, "", ErrMFARequired
	}
	return res.Identity, res.SessionToken, nil
}

// Logout deletes the session behind token. Deleting an already-unknown token
// is still a successful logout.
func (s *Service) Logout(ctx context.Context, token string) error {
	if token == "" {
		return ErrUnauthenticated
	}
	return s.store.DeleteSession(ctx, HashToken(token))
}

// Identity resolves the user behind token, rejecting expired and unknown
// sessions, and advances last_activity_at when the throttle window has elapsed.
func (s *Service) Identity(ctx context.Context, token string) (Identity, error) {
	id, _, err := s.AuthenticateSession(ctx, token, true)
	return id, err
}

// AuthenticateSession resolves the user and session metadata behind token.
// When touchActivity is true, last_activity_at is updated monotonically subject
// to the activity throttle; background polling callers pass false.
func (s *Service) AuthenticateSession(ctx context.Context, token string, touchActivity bool) (Identity, SessionInfo, error) {
	if token == "" {
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	return s.authenticateBySessionHash(ctx, HashToken(token), touchActivity)
}

// IdentityBySessionHash resolves the user behind a session-token hash.
// The raw token never passes through this path: callers (the terminal
// registry) hold hashes only. Periodic revalidation must not reset idle timers.
func (s *Service) IdentityBySessionHash(ctx context.Context, tokenHash string) (Identity, error) {
	if tokenHash == "" {
		return Identity{}, ErrUnauthenticated
	}
	id, _, err := s.authenticateBySessionHash(ctx, tokenHash, false)
	return id, err
}

// authenticateBySessionHash is the shared resolver for raw tokens and token hashes.
func (s *Service) authenticateBySessionHash(ctx context.Context, tokenHash string, touchActivity bool) (Identity, SessionInfo, error) {
	sess, err := s.store.SessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrNoSession) {
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, SessionInfo{}, err
	}
	now := s.now().UTC()
	if !now.Before(sess.ExpiresAt) {
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	if s.idleTimeout > 0 && now.Sub(sess.LastActivityAt) > s.idleTimeout {
		if delErr := s.store.DeleteSession(ctx, tokenHash); delErr != nil && s.log != nil {
			s.log.WarnContext(ctx, "delete idle expired session failed", "error", delErr)
		}
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	user, err := s.store.UserByID(ctx, sess.UserID)
	if errors.Is(err, ErrNoUser) {
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, SessionInfo{}, err
	}
	if user.Disabled() {
		return Identity{}, SessionInfo{}, ErrUnauthenticated
	}
	if touchActivity && (s.activityThrottle <= 0 || now.Sub(sess.LastActivityAt) >= s.activityThrottle) {
		if touchErr := s.store.TouchSessionActivity(ctx, tokenHash, now); touchErr != nil {
			if s.log != nil {
				s.log.WarnContext(ctx, "touch session activity failed", "error", touchErr)
			}
		} else if now.After(sess.LastActivityAt) {
			sess.LastActivityAt = now
		}
	}
	return user.identity(), sess.toInfo(true), nil
}

// TouchSessionActivityByHash updates last_activity_at for an active WebSSH session
// in a single throttled statement.
func (s *Service) TouchSessionActivityByHash(ctx context.Context, tokenHash string) {
	if tokenHash == "" {
		return
	}
	if err := s.store.TouchActiveSessionActivity(ctx, tokenHash, s.now().UTC(), s.idleTimeout, s.activityThrottle); err != nil && s.log != nil {
		s.log.WarnContext(ctx, "touch terminal session activity failed", "error", err)
	}
}

// KeepaliveSession refreshes last_activity_at unconditionally for a valid
// session without extending its absolute expires_at deadline.
func (s *Service) KeepaliveSession(ctx context.Context, token string) (SessionInfo, error) {
	if token == "" {
		return SessionInfo{}, ErrUnauthenticated
	}
	tokenHash := HashToken(token)
	sess, err := s.store.SessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrNoSession) {
		return SessionInfo{}, ErrUnauthenticated
	}
	if err != nil {
		return SessionInfo{}, err
	}
	now := s.now().UTC()
	if !now.Before(sess.ExpiresAt) {
		return SessionInfo{}, ErrUnauthenticated
	}
	if s.idleTimeout > 0 && now.Sub(sess.LastActivityAt) > s.idleTimeout {
		_ = s.store.DeleteSession(ctx, tokenHash)
		return SessionInfo{}, ErrUnauthenticated
	}
	user, err := s.store.UserByID(ctx, sess.UserID)
	if errors.Is(err, ErrNoUser) {
		return SessionInfo{}, ErrUnauthenticated
	}
	if err != nil {
		return SessionInfo{}, err
	}
	if user.Disabled() {
		return SessionInfo{}, ErrUnauthenticated
	}
	if err := s.store.TouchSessionActivity(ctx, tokenHash, now); err != nil {
		return SessionInfo{}, err
	}
	if now.After(sess.LastActivityAt) {
		sess.LastActivityAt = now
	}
	return sess.toInfo(true), nil
}

// ListActiveSessions lists every non-expired active session owned by userID.
func (s *Service) ListActiveSessions(ctx context.Context, userID int64, currentTokenHash string) ([]SessionInfo, error) {
	if userID <= 0 {
		return nil, ErrNoUser
	}
	now := s.now().UTC()
	var idleCutoff *time.Time
	if s.idleTimeout > 0 {
		c := now.Add(-s.idleTimeout)
		idleCutoff = &c
	}
	rows, err := s.store.ListActiveSessionsByUser(ctx, userID, now, idleCutoff)
	if err != nil {
		return nil, err
	}
	out := make([]SessionInfo, 0, len(rows))
	for _, sess := range rows {
		out = append(out, sess.toInfo(currentTokenHash != "" && sess.TokenHash == currentTokenHash))
	}
	return out, nil
}

// RevokeOwnSession deletes a single active session owned by userID and records a
// fail-closed audit event in the same transaction.
func (s *Service) RevokeOwnSession(ctx context.Context, userID, sessionID int64, currentTokenHash string) (string, error) {
	if userID <= 0 || sessionID <= 0 {
		return "", ErrNoSession
	}
	if s.audit == nil {
		return "", ErrAuditUnavailable
	}
	now := s.now().UTC()
	var revokedTokenHash string
	err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		var tokenHash string
		err := tx.QueryRowContext(ctx,
			`SELECT token_hash FROM sessions WHERE id = $1 AND user_id = $2 FOR UPDATE`,
			sessionID, userID,
		).Scan(&tokenHash)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNoSession
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM sessions WHERE id = $1 AND user_id = $2`,
			sessionID, userID,
		); err != nil {
			return err
		}
		corr, err := newCorrelationID()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		uid := userID
		rid := sessionID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionAuthSessionRevoke,
			ResourceType:  audit.ResourceTypeSession,
			ResourceID:    &rid,
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: corr,
			Source:        audit.SourceWeb,
			Metadata: map[string]any{
				"session_id": sessionID,
				"is_current": currentTokenHash != "" && tokenHash == currentTokenHash,
			},
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		revokedTokenHash = tokenHash
		return nil
	})
	if err != nil {
		return "", err
	}
	return revokedTokenHash, nil
}

// RevokeOtherSessions deletes every session of userID except currentTokenHash
// and records a fail-closed audit event in the same transaction.
func (s *Service) RevokeOtherSessions(ctx context.Context, userID int64, currentTokenHash string) (int64, error) {
	if userID <= 0 || currentTokenHash == "" {
		return 0, ErrUnauthenticated
	}
	if s.audit == nil {
		return 0, ErrAuditUnavailable
	}
	now := s.now().UTC()
	var revokedCount int64
	err := runDBTx(ctx, s.store.db, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`DELETE FROM sessions WHERE user_id = $1 AND token_hash <> $2`,
			userID, currentTokenHash,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		corr, err := newCorrelationID()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		uid := userID
		rid := userID
		if err := s.audit.InsertTx(ctx, tx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionAuthSessionRevokeOthers,
			ResourceType:  audit.ResourceTypeUser,
			ResourceID:    &rid,
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: corr,
			Source:        audit.SourceWeb,
			Metadata: map[string]any{
				"revoked_sessions": n,
			},
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("%w: %v", ErrAuditUnavailable, err)
		}
		revokedCount = n
		return nil
	})
	if err != nil {
		return 0, err
	}
	return revokedCount, nil
}

// CleanupExpired deletes expired sessions (both absolute and idle) and login
// challenges. It runs on a timer in serve().
func (s *Service) CleanupExpired(ctx context.Context) (int64, error) {
	now := s.now().UTC()
	sessDeleted, err := s.store.DeleteExpiredSessions(ctx, now)
	if err != nil {
		return 0, err
	}
	if s.idleTimeout > 0 {
		idleDeleted, err := s.store.DeleteIdleExpiredSessions(ctx, now.Add(-s.idleTimeout))
		if err != nil {
			return sessDeleted, err
		}
		sessDeleted += idleDeleted
	}
	chalDeleted, err := s.store.DeleteExpiredChallenges(ctx, now)
	if err != nil {
		return sessDeleted, err
	}
	return sessDeleted + chalDeleted, nil
}
