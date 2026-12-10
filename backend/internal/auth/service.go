package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// Errors returned by the service. Messages shown to clients are generic and
// are defined in the HTTP layer; these carry intent for tests and callers.
var (
	ErrInvalidCredentials = errors.New("invalid username or password")
	ErrRateLimited        = errors.New("too many login attempts")
	ErrUnauthenticated    = errors.New("authentication required")
)

// SessionCookieName is the HTTP cookie carrying the session token.
const SessionCookieName = "suar_session"

// tokenBytes is the entropy of a session token: 256 bits from crypto/rand.
const tokenBytes = 32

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
	store *Store
	ttl   time.Duration
	log   *slog.Logger
	// now is injectable for tests.
	now func() time.Time
	// limiter throttles repeated failed logins per client.
	limiter *Limiter
}

// NewService builds the auth service. ttl is the absolute session lifetime.
func NewService(store *Store, ttl time.Duration, log *slog.Logger) *Service {
	return &Service{
		store:   store,
		ttl:     ttl,
		log:     log,
		now:     time.Now,
		limiter: NewLimiter(DefaultLoginLimit, DefaultLoginWindow, time.Now),
	}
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
	if s.limiter.Throttled(clientKey) {
		return Identity{}, "", ErrRateLimited
	}

	user, err := s.store.UserByUsername(ctx, username)
	if errors.Is(err, ErrNoUser) {
		// Burn hashing time anyway so response latency does not reveal
		// whether the username exists.
		_, _ = HashPassword(password)
		return Identity{}, "", ErrInvalidCredentials
	}
	if err != nil {
		return Identity{}, "", err
	}

	if err := VerifyPassword(password, user.PasswordHash); err != nil {
		s.limiter.Add(clientKey)
		return Identity{}, "", ErrInvalidCredentials
	}
	if user.Disabled() {
		s.limiter.Add(clientKey)
		return Identity{}, "", ErrInvalidCredentials
	}

	token, hash, err := generateToken()
	if err != nil {
		return Identity{}, "", err
	}
	now := s.now()
	if err := s.store.CreateSession(ctx, Session{
		TokenHash: hash,
		UserID:    user.ID,
		CreatedAt: now,
		ExpiresAt: now.Add(s.ttl),
	}); err != nil {
		return Identity{}, "", err
	}
	if err := s.store.TouchLastLogin(ctx, user.ID, now); err != nil {
		return Identity{}, "", err
	}

	s.limiter.Reset(clientKey)
	return user.identity(), token, nil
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
// sessions.
func (s *Service) Identity(ctx context.Context, token string) (Identity, error) {
	if token == "" {
		return Identity{}, ErrUnauthenticated
	}
	return s.identityBySessionHash(ctx, HashToken(token))
}

// IdentityBySessionHash resolves the user behind a session-token hash.
// The raw token never passes through this path: callers (the terminal
// registry) hold hashes only.
func (s *Service) IdentityBySessionHash(ctx context.Context, tokenHash string) (Identity, error) {
	if tokenHash == "" {
		return Identity{}, ErrUnauthenticated
	}
	return s.identityBySessionHash(ctx, tokenHash)
}

// identityBySessionHash is the shared resolver for raw tokens and
// token hashes.
func (s *Service) identityBySessionHash(ctx context.Context, tokenHash string) (Identity, error) {
	sess, err := s.store.SessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, ErrNoSession) {
		return Identity{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, err
	}
	if !s.now().Before(sess.ExpiresAt) {
		return Identity{}, ErrUnauthenticated
	}
	user, err := s.store.UserByID(ctx, sess.UserID)
	if errors.Is(err, ErrNoUser) {
		return Identity{}, ErrUnauthenticated
	}
	if err != nil {
		return Identity{}, err
	}
	if user.Disabled() {
		return Identity{}, ErrUnauthenticated
	}
	return user.identity(), nil
}

// CleanupExpired deletes expired sessions. It runs on a timer in serve().
func (s *Service) CleanupExpired(ctx context.Context) (int64, error) {
	return s.store.DeleteExpiredSessions(ctx, s.now())
}
