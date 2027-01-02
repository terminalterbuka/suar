package files

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/pkg/sftp"

	"suar/internal/server"
)

const (
	DefaultPoolIdleTTL      = 75 * time.Second
	DefaultPoolReapInterval = 30 * time.Second
	DefaultPoolMaxPerUser   = 4
	DefaultPoolMaxTotal     = 24
)

type poolKey struct {
	userID      int64
	serverID    int64
	fingerprint string
}

type pooledSession struct {
	key      poolKey
	client   *sftp.Client
	closer   func() error
	lastUsed time.Time // guarded by SessionPool.mu
	waiters  int       // guarded by SessionPool.mu (active holder + queued waiters)
	mu       sync.Mutex
	closed   bool // guarded by pooledSession.mu
}

func (e *pooledSession) closeUnderlying() {
	if e.closed {
		return
	}
	e.closed = true
	if e.closer != nil {
		_ = e.closer()
	}
}

// PoolOptions configures the bounded idle SFTP session pool.
type PoolOptions struct {
	IdleTTL      time.Duration
	ReapInterval time.Duration
	MaxPerUser   int
	MaxTotal     int
	Now          func() time.Time
}

// SessionPool caches authenticated SFTP sessions keyed by (userID, serverID, dialFingerprint)
// with strict per-user isolation, idle TTL eviction, LRU bounds, and per-session serialization.
type SessionPool struct {
	idleTTL      time.Duration
	reapInterval time.Duration
	maxPerUser   int
	maxTotal     int
	now          func() time.Time

	mu      sync.Mutex
	entries map[poolKey]*pooledSession
	closed  bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

// NewSessionPool creates a SessionPool and starts its background idle reaper.
func NewSessionPool(opts PoolOptions) *SessionPool {
	idleTTL := opts.IdleTTL
	if idleTTL <= 0 {
		idleTTL = DefaultPoolIdleTTL
	}
	reapInterval := opts.ReapInterval
	if reapInterval <= 0 {
		reapInterval = DefaultPoolReapInterval
	}
	maxPerUser := opts.MaxPerUser
	if maxPerUser <= 0 {
		maxPerUser = DefaultPoolMaxPerUser
	}
	maxTotal := opts.MaxTotal
	if maxTotal <= 0 {
		maxTotal = DefaultPoolMaxTotal
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	p := &SessionPool{
		idleTTL:      idleTTL,
		reapInterval: reapInterval,
		maxPerUser:   maxPerUser,
		maxTotal:     maxTotal,
		now:          now,
		entries:      make(map[poolKey]*pooledSession),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	go p.reapLoop()
	return p
}

func (p *SessionPool) reapLoop() {
	defer close(p.doneCh)
	ticker := time.NewTicker(p.reapInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.evictExpired()
		}
	}
}

func (p *SessionPool) evictExpired() {
	cutoff := p.now().Add(-p.idleTTL)
	var toClose []*pooledSession

	p.mu.Lock()
	for k, e := range p.entries {
		if e.waiters == 0 && e.lastUsed.Before(cutoff) {
			delete(p.entries, k)
			toClose = append(toClose, e)
		}
	}
	p.mu.Unlock()

	for _, e := range toClose {
		e.mu.Lock()
		e.closeUnderlying()
		e.mu.Unlock()
	}
}

// Acquire returns a locked pooled session if a live match exists, or opens a new one via opener.
// The caller must call release(discard) when finished.
func (p *SessionPool) Acquire(
	ctx context.Context,
	key poolKey,
	opener func(ctx context.Context) (*sftp.Client, func() error, error),
) (*sftp.Client, func(discard bool), bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, nil, false, errors.New("sftp session pool is closed")
	}
	existing, ok := p.entries[key]
	if ok {
		existing.waiters++
		existing.lastUsed = p.now()
		p.mu.Unlock()

		existing.mu.Lock()
		if !existing.closed {
			return existing.client, p.makeRelease(existing), true, nil
		}
		existing.mu.Unlock()

		p.mu.Lock()
		existing.waiters--
		if p.entries[key] == existing {
			delete(p.entries, key)
		}
		p.mu.Unlock()
	} else {
		p.mu.Unlock()
	}

	cli, closer, err := opener(ctx)
	if err != nil {
		return nil, nil, false, err
	}

	entry := &pooledSession{
		key:      key,
		client:   cli,
		closer:   closer,
		lastUsed: p.now(),
		waiters:  1,
	}
	entry.mu.Lock()

	var toClose []*pooledSession
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		entry.closeUnderlying()
		entry.mu.Unlock()
		return nil, nil, false, errors.New("sftp session pool is closed")
	}
	if prev, exists := p.entries[key]; exists {
		delete(p.entries, key)
		if prev.waiters == 0 {
			toClose = append(toClose, prev)
		}
	}
	toClose = append(toClose, p.evictForInsertLocked(key.userID)...)
	p.entries[key] = entry
	p.mu.Unlock()

	for _, e := range toClose {
		e.mu.Lock()
		e.closeUnderlying()
		e.mu.Unlock()
	}

	return entry.client, p.makeRelease(entry), false, nil
}

func (p *SessionPool) makeRelease(e *pooledSession) func(discard bool) {
	var once sync.Once
	return func(discard bool) {
		once.Do(func() {
			if discard {
				e.closeUnderlying()
				e.mu.Unlock()
				p.mu.Lock()
				e.waiters--
				if p.entries[e.key] == e {
					delete(p.entries, e.key)
				}
				p.mu.Unlock()
				return
			}
			e.mu.Unlock()
			p.mu.Lock()
			e.waiters--
			e.lastUsed = p.now()
			shouldClose := p.entries[e.key] != e && e.waiters == 0
			p.mu.Unlock()
			if shouldClose {
				e.mu.Lock()
				e.closeUnderlying()
				e.mu.Unlock()
			}
		})
	}
}

func (p *SessionPool) evictForInsertLocked(userID int64) []*pooledSession {
	var toClose []*pooledSession

	// Enforce per-user cap (leave room for the new entry).
	for p.countUserLocked(userID) >= p.maxPerUser {
		victim := p.oldestIdleLocked(func(k poolKey) bool { return k.userID == userID })
		if victim == nil {
			break
		}
		delete(p.entries, victim.key)
		toClose = append(toClose, victim)
	}

	// Enforce global cap (leave room for the new entry).
	for len(p.entries) >= p.maxTotal {
		victim := p.oldestIdleLocked(func(poolKey) bool { return true })
		if victim == nil {
			break
		}
		delete(p.entries, victim.key)
		toClose = append(toClose, victim)
	}

	return toClose
}

func (p *SessionPool) countUserLocked(userID int64) int {
	n := 0
	for k := range p.entries {
		if k.userID == userID {
			n++
		}
	}
	return n
}

func (p *SessionPool) oldestIdleLocked(match func(poolKey) bool) *pooledSession {
	var oldest *pooledSession
	for k, e := range p.entries {
		if e.waiters > 0 || !match(k) {
			continue
		}
		if oldest == nil || e.lastUsed.Before(oldest.lastUsed) {
			oldest = e
		}
	}
	return oldest
}

// InvalidateServer evicts and closes all cached sessions for a server.
func (p *SessionPool) InvalidateServer(serverID int64) {
	var toClose []*pooledSession
	p.mu.Lock()
	for k, e := range p.entries {
		if k.serverID == serverID {
			delete(p.entries, k)
			if e.waiters == 0 {
				toClose = append(toClose, e)
			}
		}
	}
	p.mu.Unlock()
	for _, e := range toClose {
		e.mu.Lock()
		e.closeUnderlying()
		e.mu.Unlock()
	}
}

// InvalidateUser evicts and closes all cached sessions for a user.
func (p *SessionPool) InvalidateUser(userID int64) {
	var toClose []*pooledSession
	p.mu.Lock()
	for k, e := range p.entries {
		if k.userID == userID {
			delete(p.entries, k)
			if e.waiters == 0 {
				toClose = append(toClose, e)
			}
		}
	}
	p.mu.Unlock()
	for _, e := range toClose {
		e.mu.Lock()
		e.closeUnderlying()
		e.mu.Unlock()
	}
}

// Close stops the reaper and closes all pooled sessions.
func (p *SessionPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	toClose := make([]*pooledSession, 0, len(p.entries))
	for k, e := range p.entries {
		delete(p.entries, k)
		toClose = append(toClose, e)
	}
	close(p.stopCh)
	p.mu.Unlock()

	<-p.doneCh
	for _, e := range toClose {
		e.mu.Lock()
		e.closeUnderlying()
		e.mu.Unlock()
	}
}

// dialFingerprint computes a stable SHA-256 fingerprint of all effective SSH dial parameters
// so credential, host, port, host-key policy, or jump-host chain changes automatically miss the cache.
func dialFingerprint(req server.TestRequest) string {
	h := sha256.New()
	writeField := func(label, val string) {
		_, _ = fmt.Fprintf(h, "%s=%d:%s\n", label, len(val), val)
	}
	writeCred := func(prefix string, c server.CredentialPayload) {
		writeField(prefix+".type", string(c.Type))
		writeField(prefix+".password", c.Password)
		writeField(prefix+".key", c.PrivateKeyPEM)
		writeField(prefix+".passphrase", string(c.Passphrase))
	}
	writeDial := func(prefix string, d server.TestRequest) {
		writeField(prefix+".host", d.Host)
		writeField(prefix+".port", fmt.Sprintf("%d", d.Port))
		writeField(prefix+".user", d.Username)
		writeField(prefix+".hostkey", d.TrustedHostKey)
		writeCred(prefix+".cred", d.Credential)
	}
	writeDial("target", req)
	writeHop := func(prefix string, hop server.JumpHostRequest) {
		writeField(prefix+".hop", fmt.Sprintf("%d", hop.Hop))
		writeField(prefix+".name", hop.Name)
		writeField(prefix+".host", hop.Host)
		writeField(prefix+".port", fmt.Sprintf("%d", hop.Port))
		writeField(prefix+".user", hop.Username)
		writeField(prefix+".hostkey", hop.TrustedHostKey)
		writeCred(prefix+".cred", hop.Credential)
	}
	if req.JumpHost != nil {
		writeHop("hop_ptr", *req.JumpHost)
	}
	for i, hop := range req.JumpHosts {
		writeHop(fmt.Sprintf("hop[%d]", i), hop)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func isStaleConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection lost") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "eof")
}
