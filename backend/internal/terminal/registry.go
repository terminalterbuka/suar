package terminal

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Options configures a Registry.
type Options struct {
	Limits           Limits
	IdentityResolver IdentityResolver
	ActivityRecorder SessionActivityRecorder
	Audit            AuditStore
	Revalidator      Revalidator
	// Now is injectable for tests; defaults to time.Now.
	Now func() time.Time
	// Log receives audit failures and lifecycle errors.
	Log *slog.Logger
}

// Registry owns all live terminal sessions. Its mutex is held only for
// momentary snapshot/deregister work: never across database writes,
// never across WebSocket upgrades, never while waiting for teardown.
// Reservation is the one deliberate exception — the session-token
// lookup runs inside the mutex so a logout-invalidated session can
// never slip a reservation past a concurrent KillUser; it is a single
// indexed row read.
type Registry struct {
	limits           Limits
	resolver         IdentityResolver
	activityRecorder SessionActivityRecorder
	audit            AuditStore
	revalidator      Revalidator
	now              func() time.Time
	log              *slog.Logger

	mu          sync.Mutex
	byUser      map[int64]map[*Session]struct{}
	serverCount map[int64]int
	global      int
}

// NewRegistry builds the registry.
func NewRegistry(opts Options) *Registry {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &Registry{
		limits:           opts.Limits,
		resolver:         opts.IdentityResolver,
		activityRecorder: opts.ActivityRecorder,
		audit:            opts.Audit,
		revalidator:      opts.Revalidator,
		now:              now,
		log:              log,
		byUser:           map[int64]map[*Session]struct{}{},
		serverCount:      map[int64]int{},
	}
}

// Reserve atomically checks the identity behind the session-token hash
// and the three limits (per user, per server, global) and registers a
// new session in state opening. The caller drives the rest of the
// pipeline and must not register the session itself.
func (r *Registry) Reserve(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string) (*Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	id, err := r.resolver.BySessionHash(ctx, tokenHash)
	if err != nil {
		// Invalid or revoked auth session (or a transient failure —
		// the HTTP layer maps the wrapped sentinel).
		return nil, fmt.Errorf("terminal: resolve session: %w", err)
	}
	if r.global >= r.limits.MaxSessionsTotal {
		return nil, ErrGlobalSessionLimit
	}
	if len(r.byUser[id.UserID]) >= r.limits.MaxSessionsPerUser {
		return nil, ErrUserSessionLimit
	}
	if r.serverCount[serverID] >= r.limits.MaxSessionsPerServer {
		return nil, ErrServerSessionLimit
	}

	s := newSession(r, id.UserID, tokenHash, serverID, dialFingerprint)
	set := r.byUser[id.UserID]
	if set == nil {
		set = map[*Session]struct{}{}
		r.byUser[id.UserID] = set
	}
	set[s] = struct{}{}
	r.serverCount[serverID]++
	r.global++
	return s, nil
}

// deregister removes a session from the counters. Called only from
// teardown, exactly once per session.
func (r *Registry) deregister(s *Session) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if set := r.byUser[s.userID]; set != nil {
		delete(set, s)
		if len(set) == 0 {
			delete(r.byUser, s.userID)
		}
	}
	if r.serverCount[s.serverID] > 0 {
		r.serverCount[s.serverID]--
		if r.serverCount[s.serverID] == 0 {
			delete(r.serverCount, s.serverID)
		}
	}
	if r.global > 0 {
		r.global--
	}
}

// userSessions snapshots the live sessions of one user. State is
// irrelevant: sessions are registered from Reserve on, so opening
// sessions (mid-audit, mid-upgrade) are included.
func (r *Registry) userSessions(userID int64) []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.byUser[userID]
	out := make([]*Session, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	return out
}

// allSessions snapshots every live session.
func (r *Registry) allSessions() []*Session {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Session, 0, r.global)
	for _, set := range r.byUser {
		for s := range set {
			out = append(out, s)
		}
	}
	return out
}

// KillUser kills and reaps every session of the user: all sessions are
// marked and cancelled (each teardown runs outside the global mutex),
// then KillUser waits for every teardownDone before returning. The
// logout handler relies on this: its response is sent only after every
// session of the user is closed and the audit bookkeeping is final.
//
// No deadlock is possible: KillUser holds no lock while waiting; waits
// happen in parallel on channels; audit writes are deadline-bounded;
// the lifecycle lock is held only across the fast upgrade section.
func (r *Registry) KillUser(userID int64) {
	r.killAndReap(r.userSessions(userID), CloseRevoked, ReasonLogout)
}

// KillSession kills and reaps every terminal session belonging to one auth
// session token hash.
func (r *Registry) KillSession(userID int64, tokenHash string) {
	if tokenHash == "" {
		return
	}
	var matched []*Session
	for _, s := range r.userSessions(userID) {
		if s.tokenHash == tokenHash {
			matched = append(matched, s)
		}
	}
	if len(matched) > 0 {
		r.killAndReap(matched, CloseRevoked, ReasonRevoked)
	}
}

// KillOtherSessions kills and reaps every terminal session of userID except
// those attached to keepTokenHash.
func (r *Registry) KillOtherSessions(userID int64, keepTokenHash string) {
	var matched []*Session
	for _, s := range r.userSessions(userID) {
		if keepTokenHash == "" || s.tokenHash != keepTokenHash {
			matched = append(matched, s)
		}
	}
	if len(matched) > 0 {
		r.killAndReap(matched, CloseRevoked, ReasonRevoked)
	}
}

// KillServer kills and reaps every terminal session targeting serverID
// (for example when a server is deleted).
func (r *Registry) KillServer(serverID int64) {
	if serverID <= 0 {
		return
	}
	var matched []*Session
	for _, s := range r.allSessions() {
		if s.serverID == serverID {
			matched = append(matched, s)
		}
	}
	if len(matched) > 0 {
		r.killAndReap(matched, CloseRevoked, string(RevocationServerGone))
	}
}

// KillAll kills and reaps every session (server shutdown): close code
// 4009. Used by the shutdown path; waits for all teardowns in parallel.
func (r *Registry) KillAll() {
	r.killAndReap(r.allSessions(), CloseServerShutdown, ReasonServerShutdown)
}

// killAndReap marks every session, then waits for all teardowns in
// parallel so the worst case stays bounded by one teardown, not their
// sum.
func (r *Registry) killAndReap(sessions []*Session, code int, reason string) {
	for _, s := range sessions {
		s.kill(code, reason)
	}
	var wg sync.WaitGroup
	for _, s := range sessions {
		wg.Add(1)
		go func(s *Session) {
			defer wg.Done()
			<-s.teardownDone
		}(s)
	}
	wg.Wait()
}

// Count reports the number of live sessions (tests and metrics).
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.global
}

// Limits reports the configured session limits (read-only).
func (r *Registry) Limits() Limits { return r.limits }

// CountForUser reports the number of live sessions of one user.
func (r *Registry) CountForUser(userID int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byUser[userID])
}

// CountForServer reports the number of live sessions on one server.
func (r *Registry) CountForServer(serverID int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.serverCount[serverID]
}

// ErrNoSession is referenced in documentation of the resolver contract:
// implementations must return a sentinel (auth.ErrUnauthenticated or
// equivalent) for an invalid session; Reserve passes the error through
// for the HTTP layer to map.
var ErrNoSession = errors.New("no session")
