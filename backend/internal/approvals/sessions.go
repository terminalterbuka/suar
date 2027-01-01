package approvals

import (
	"context"
	"sync"
)

type sessionScopeKey struct {
	userID   int64
	serverID int64
}

// SessionRegistry tracks active WebSSH session cancellation functions keyed by
// (userID, serverID, sessionID) so revoking a JIT grant immediately terminates
// live sessions for that user on that server without deadlocking.
type SessionRegistry struct {
	mu       sync.RWMutex
	sessions map[sessionScopeKey]map[string]context.CancelFunc
}

// NewSessionRegistry creates an empty SessionRegistry.
func NewSessionRegistry() *SessionRegistry {
	return &SessionRegistry{
		sessions: make(map[sessionScopeKey]map[string]context.CancelFunc),
	}
}

// Register records a live session cancel function. No-ops on invalid inputs.
func (r *SessionRegistry) Register(userID, serverID int64, sessionID string, cancel context.CancelFunc) {
	if r == nil || userID <= 0 || serverID <= 0 || sessionID == "" || cancel == nil {
		return
	}
	key := sessionScopeKey{userID: userID, serverID: serverID}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sessions == nil {
		r.sessions = make(map[sessionScopeKey]map[string]context.CancelFunc)
	}
	bucket := r.sessions[key]
	if bucket == nil {
		bucket = make(map[string]context.CancelFunc)
		r.sessions[key] = bucket
	}
	bucket[sessionID] = cancel
}

// Unregister removes a session entry and prunes empty buckets to avoid leaks.
func (r *SessionRegistry) Unregister(userID, serverID int64, sessionID string) {
	if r == nil || sessionID == "" {
		return
	}
	key := sessionScopeKey{userID: userID, serverID: serverID}
	r.mu.Lock()
	defer r.mu.Unlock()
	bucket := r.sessions[key]
	if bucket == nil {
		return
	}
	delete(bucket, sessionID)
	if len(bucket) == 0 {
		delete(r.sessions, key)
	}
}

// RevokeUserServerSessions removes and cancels all active sessions for
// (userID, serverID), invoking every cancel func OUTSIDE the lock to prevent
// deadlocks if cancel callbacks call Unregister synchronously.
func (r *SessionRegistry) RevokeUserServerSessions(userID, serverID int64) int {
	if r == nil {
		return 0
	}
	key := sessionScopeKey{userID: userID, serverID: serverID}
	r.mu.Lock()
	bucket := r.sessions[key]
	if len(bucket) == 0 {
		r.mu.Unlock()
		return 0
	}
	cancels := make([]context.CancelFunc, 0, len(bucket))
	for _, fn := range bucket {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	delete(r.sessions, key)
	r.mu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	return len(cancels)
}

// ActiveCount returns the total number of currently tracked active sessions.
func (r *SessionRegistry) ActiveCount() int {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := 0
	for _, bucket := range r.sessions {
		total += len(bucket)
	}
	return total
}
