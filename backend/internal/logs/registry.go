package logs

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// RegistryOptions configures a live log stream Registry.
type RegistryOptions struct {
	Limits           Limits
	IdentityResolver IdentityResolver
	Audit            AuditStore
	Revalidator      Revalidator
	Now              func() time.Time
	Log              *slog.Logger
}

// Registry owns all active live log stream sessions, enforcing per-user,
// per-server, and global concurrency limits and coordinated teardown on
// logout or shutdown.
type Registry struct {
	limits      Limits
	resolver    IdentityResolver
	audit       AuditStore
	revalidator Revalidator
	now         func() time.Time
	log         *slog.Logger

	mu          sync.Mutex
	byUser      map[int64]map[*StreamSession]struct{}
	serverCount map[int64]int
	global      int
}

// NewRegistry constructs a log stream Registry.
func NewRegistry(opts RegistryOptions) *Registry {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &Registry{
		limits:      applyDefaultLimits(opts.Limits),
		resolver:    opts.IdentityResolver,
		audit:       opts.Audit,
		revalidator: opts.Revalidator,
		now:         now,
		log:         log,
		byUser:      map[int64]map[*StreamSession]struct{}{},
		serverCount: map[int64]int{},
	}
}

// Reserve atomically resolves the session token hash and reserves a live stream
// slot against per-user, per-server, and global limits.
func (r *Registry) Reserve(ctx context.Context, tokenHash string, serverID int64, dialFingerprint string, req SnapshotRequest) (*StreamSession, error) {
	if req.Lines == 0 {
		req.Lines = DefaultLines
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	id, err := r.resolver.BySessionHash(ctx, tokenHash)
	if err != nil {
		return nil, fmt.Errorf("logs: resolve session: %w", err)
	}
	if r.global >= r.limits.MaxStreamsTotal {
		return nil, ErrGlobalStreamLimit
	}
	if len(r.byUser[id.UserID]) >= r.limits.MaxStreamsPerUser {
		return nil, ErrUserStreamLimit
	}
	if r.serverCount[serverID] >= r.limits.MaxStreamsPerServer {
		return nil, ErrServerStreamLimit
	}

	s := newStreamSession(r, id.UserID, tokenHash, serverID, dialFingerprint, req)
	set := r.byUser[id.UserID]
	if set == nil {
		set = map[*StreamSession]struct{}{}
		r.byUser[id.UserID] = set
	}
	set[s] = struct{}{}
	r.serverCount[serverID]++
	r.global++
	return s, nil
}

func (r *Registry) deregister(s *StreamSession) {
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

func (r *Registry) userStreams(userID int64) []*StreamSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	set := r.byUser[userID]
	out := make([]*StreamSession, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	return out
}

func (r *Registry) allStreams() []*StreamSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*StreamSession, 0, r.global)
	for _, set := range r.byUser {
		for s := range set {
			out = append(out, s)
		}
	}
	return out
}

// KillUser terminates and reaps every active or opening stream owned by userID.
func (r *Registry) KillUser(userID int64) {
	_ = r.killAndReap(context.Background(), r.userStreams(userID), CloseRevoked, ReasonLogout)
}

// KillServer terminates and reaps every active or opening stream targeting serverID.
func (r *Registry) KillServer(serverID int64) {
	if serverID <= 0 {
		return
	}
	var matched []*StreamSession
	for _, s := range r.allStreams() {
		if s.serverID == serverID {
			matched = append(matched, s)
		}
	}
	if len(matched) > 0 {
		_ = r.killAndReap(context.Background(), matched, CloseRevoked, string(RevocationServerGone))
	}
}

// KillAll terminates and reaps all live log streams during server shutdown,
// bounded by ctx.
func (r *Registry) KillAll(ctx context.Context) error {
	return r.killAndReap(ctx, r.allStreams(), CloseServerShutdown, ReasonServerShutdown)
}

func (r *Registry) killAndReap(ctx context.Context, sessions []*StreamSession, code int, reason string) error {
	if len(sessions) == 0 {
		return nil
	}
	for _, s := range sessions {
		s.kill(code, reason)
	}
	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, s := range sessions {
			wg.Add(1)
			go func(s *StreamSession) {
				defer wg.Done()
				<-s.teardownDone
			}(s)
		}
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Limits returns a copy of the configured limits.
func (r *Registry) Limits() Limits { return r.limits }

// Count reports the total number of reserved/active streams.
func (r *Registry) Count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.global
}

// CountForUser reports the number of reserved/active streams for userID.
func (r *Registry) CountForUser(userID int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.byUser[userID])
}

// CountForServer reports the number of reserved/active streams for serverID.
func (r *Registry) CountForServer(serverID int64) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.serverCount[serverID]
}
