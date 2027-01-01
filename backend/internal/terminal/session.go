package terminal

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"suar/internal/audit"
)

// session lifecycle states.
type sessionState int

const (
	stateOpening  sessionState = iota // reserved, pre-upgrade
	stateUpgraded                     // WebSocket accepted, pre-dial
	stateActive                       // SSH dial + PTY running
	stateClosed                       // teardown complete (informational)
)

// Control protocol frames (JSON, text). Terminal data travels as
// binary frames; every control frame is small and constant-shaped.
type exitFrame struct {
	Type   string `json:"type"`
	Status int    `json:"status"`
}

type closedFrame struct {
	Type string `json:"type"`
}

type errorFrame struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type pongFrame struct {
	Type string `json:"type"`
}

// Session is one interactive terminal session. Lifecycle fields are
// guarded by mu (the per-session lifecycle lock); the audit result by
// auditMu; the close decision by closeMu. All long waits happen on
// channels, never while holding a mutex.
//
// Pipeline (handler-driven): Reserve → BeginAudit → Upgrade → dial →
// Activate. Every failure path converges on teardown, which is
// idempotent and closes teardownDone exactly once.
type Session struct {
	registry *Registry
	log      *slog.Logger

	// Identity and targeting, fixed at reservation.
	userID          int64
	tokenHash       string
	serverID        int64
	dialFingerprint string
	correlationID   string

	limits Limits

	// lifecycle
	mu     sync.Mutex
	state  sessionState
	killed bool
	conn   Conn
	pty    PTY
	client SSHClient

	ctx    context.Context
	cancel context.CancelFunc

	createdAt        time.Time
	lastInput        atomic.Int64 // unix nanos of last meaningful operator input
	lastSessionTouch atomic.Int64 // unix nanos of last auth session touch

	// audit open/close coordination (FINAL-4 §1)
	auditMu      sync.Mutex
	auditState   int // auditPending / auditOK / auditFailed
	auditDone    chan struct{}
	closeWritten bool

	// close decision: first writer wins.
	closeMu     sync.Mutex
	closeSet    bool
	closeCode   int
	closeReason string

	// teardown: exactly one full pass; teardownDone closes at the end.
	teardownOnce sync.Once
	teardownDone chan struct{}

	// output path
	queue      *outputQueue
	writerDone chan struct{}

	auditStarted atomic.Bool
	finalized    atomic.Bool
}

// audit result states.
const (
	auditPending = iota
	auditOK
	auditFailed
)

func newSession(r *Registry, userID int64, tokenHash string, serverID int64, dialFingerprint string) *Session {
	correlation := newCorrelationID()
	ctx, cancel := context.WithCancel(context.Background())
	now := r.now()
	s := &Session{
		registry:        r,
		log:             r.log,
		userID:          userID,
		tokenHash:       tokenHash,
		serverID:        serverID,
		dialFingerprint: dialFingerprint,
		correlationID:   correlation,
		limits:          r.limits,
		state:           stateOpening,
		ctx:             ctx,
		cancel:          cancel,
		createdAt:       now,
		auditDone:       make(chan struct{}),
		teardownDone:    make(chan struct{}),
		queue:           newOutputQueue(r.limits.OutputQueueLimit),
	}
	s.lastInput.Store(now.UnixNano())
	return s
}

// newCorrelationID returns a random 128-bit hex ID pairing one audit
// open with exactly one close.
func newCorrelationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is unrecoverable; a zero ID would pair
		// wrongly, so panic loudly.
		panic("terminal: correlation id entropy: " + err.Error())
	}
	return hex.EncodeToString(b[:])
}

// UserID reports the owning user.
func (s *Session) UserID() int64 { return s.userID }

// ServerID reports the target server.
func (s *Session) ServerID() int64 { return s.serverID }

// CorrelationID reports the audit correlation ID for log lines.
func (s *Session) CorrelationID() string { return s.correlationID }

// Context is the session lifecycle context; it is cancelled when the
// session is killed or torn down. The handler dials SSH and allocates
// the PTY under it.
func (s *Session) Context() context.Context { return s.ctx }

// Done returns a channel that is closed once session teardown completes.
func (s *Session) Done() <-chan struct{} { return s.teardownDone }

// RevokeJIT terminates the session immediately due to JIT grant revocation or expiry.
func (s *Session) RevokeJIT() { s.kill(CloseRevoked, ReasonRevoked) }

// setClose records the first close decision; later triggers keep the
// first. code and reason reach the WebSocket close and the audit close.
func (s *Session) setClose(code int, reason string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closeSet {
		return
	}
	s.closeSet = true
	s.closeCode = code
	s.closeReason = reason
}

func (s *Session) closeDecision() (int, string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	return s.closeCode, s.closeReason
}

// BeginAudit writes the audit open event exactly once, on its own
// bounded context — never the session context, so a concurrent kill
// cannot distort the result. Fail-closed: the handler aborts unless the
// open succeeded.
func (s *Session) BeginAudit() {
	if !s.auditStarted.CompareAndSwap(false, true) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
		defer cancel()
		uid, sid := s.userID, s.serverID
		err := s.registry.audit.Insert(ctx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionSessionOpen,
			ResourceType:  audit.ResourceTypeServer,
			ResourceID:    &sid,
			Outcome:       "opened",
			CorrelationID: s.correlationID,
			CreatedAt:     s.registry.now(),
		})
		s.auditMu.Lock()
		if err != nil {
			s.log.Error("terminal audit open failed", "correlation_id", s.correlationID, "err", err)
			s.auditState = auditFailed
		} else {
			s.auditState = auditOK
		}
		close(s.auditDone)
		s.auditMu.Unlock()
	}()
}

// WaitAuditOpen blocks for the audit open result. It reports whether
// the open succeeded; failure aborts the session (fail-closed).
func (s *Session) WaitAuditOpen(ctx context.Context) bool {
	select {
	case <-s.auditDone:
	case <-ctx.Done():
		return false
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return s.auditState == auditOK
}

// Upgrade performs the pre-upgrade checkpoint and the WebSocket Accept
// atomically against KillUser: either the checkpoint sees killed first
// (no Accept happens) or the whole upgrade section completes before the
// kill proceeds. accept() must be the fast, deadline-bounded handshake
// — the HTTP layer enforces the deadline so a slow client cannot hold
// s.mu indefinitely.
func (s *Session) Upgrade(conn Conn, accept func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed {
		return ErrKilled
	}
	if s.state != stateOpening {
		return fmt.Errorf("terminal: upgrade in state %d: %w", s.state, ErrNotUpgraded)
	}
	if err := accept(); err != nil {
		return err
	}
	s.conn = conn
	s.state = stateUpgraded
	return nil
}

// FailBeforeActivate ends a session that failed between upgrade and
// activation (SSH dial or PTY allocation failure): one error frame, the
// close code, then teardown.
func (s *Session) FailBeforeActivate(code int, reason, message string) {
	s.setClose(code, reason)
	if conn := s.getConn(); conn != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
		if message != "" {
			data, _ := json.Marshal(errorFrame{Type: "error", Message: message})
			_ = conn.Write(ctx, data, false)
		}
		cancel()
		_ = conn.Close(code, reason)
	}
	s.teardown()
}

// Activate records the dial+PTY result and starts the session runtime:
// PTY reader (coordinator), queue writer, input pump and watchdogs. It
// is the post-dial checkpoint: if logout won the race, the freshly
// allocated resources are released immediately and nothing runs.
func (s *Session) Activate(client SSHClient, pty PTY) error {
	s.mu.Lock()
	if s.killed {
		s.mu.Unlock()
		pty.Close() // releases the client too (contract)
		_ = client.Close()
		return ErrKilled
	}
	if s.state != stateUpgraded {
		s.mu.Unlock()
		pty.Close()
		_ = client.Close()
		return fmt.Errorf("terminal: activate in state %d: %w", s.state, ErrNotUpgraded)
	}
	s.state = stateActive
	s.client = client
	s.pty = pty
	s.mu.Unlock()

	s.writerDone = make(chan struct{})
	conn := s.getConn()
	go s.writeLoop(conn, s.writerDone)
	go s.readLoop(pty)
	go s.inputLoop(conn, pty)
	go s.watchLoop()
	go s.revalidateLoop()
	go s.keepaliveLoop(client)
	go s.pingLoop(conn)
	return nil
}

// writeLoop is the single outbound writer: it dequeues frames in FIFO
// order and writes each under the write timeout. After a failed write
// the connection is dead; the loop keeps draining (discarding) so
// producers stay unblocked until the queue closes.
func (s *Session) writeLoop(conn Conn, writerDone chan struct{}) {
	defer close(writerDone)
	if conn == nil {
		return
	}
	dead := false
	for {
		f, ok := s.queue.dequeue()
		if !ok {
			return
		}
		if dead {
			continue
		}
		// WithoutCancel keeps the write deadline while dropping
		// lifecycle cancellation: cancelling a coder/websocket write
		// context would raw-close the TCP connection before the
		// semantic close frame can be sent.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
		err := conn.Write(ctx, f.data, f.binary)
		cancel()
		if err != nil {
			dead = true
			if s.ctx.Err() == nil {
				s.abort(CloseNormalExit, ReasonClientGone)
			}
		}
	}
}

// readLoop pumps PTY output into the queue and is the session's
// coordinator: when the output stream ends it collects the exit status,
// emits the exit frame, and drives the close sequence.
func (s *Session) readLoop(pty PTY) {
	defer s.finalize()
	buf := make([]byte, 8<<10)
	for {
		n, err := pty.Read(buf)
		if n > 0 {
			data := make([]byte, n)
			copy(data, buf[:n])
			if !s.queue.enqueue(frame{data: data, binary: true}) {
				return // queue closed: session is aborting
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			if s.ctx.Err() == nil {
				s.setClose(CloseSSHError, ReasonSSHError)
			}
			return
		}
	}
	// The output stream ended. Wait must follow Read EOF.
	if s.ctx.Err() != nil {
		return // close already decided by the aborting trigger
	}
	status, werr := pty.Wait()
	if werr != nil {
		s.setClose(CloseSSHError, ReasonSSHError)
		return
	}
	data, _ := json.Marshal(exitFrame{Type: "exit", Status: status})
	if !s.queue.enqueue(frame{data: data}) {
		return
	}
	s.setClose(CloseNormalExit, ReasonNormalExit)
}

// finalize completes the outbound sequence after the PTY reader ends:
// the closed frame, the queue drain, the WebSocket close, then teardown.
func (s *Session) finalize() {
	if !s.finalized.CompareAndSwap(false, true) {
		return
	}
	data, _ := json.Marshal(closedFrame{Type: "closed"})
	_ = s.queue.enqueue(frame{data: data})
	s.queue.closeSend()
	if s.writerDone != nil {
		select {
		case <-s.writerDone:
		case <-time.After(s.limits.WriteTimeout + 5*time.Second):
		}
	}
	code, reason := s.closeDecision()
	if conn := s.getConn(); conn != nil {
		_ = conn.Close(code, reason)
	}
	s.teardown()
}

// inputLoop reads client frames. Only "input" resets the idle timer —
// remote output, ping/pong and resize never do (FINAL-2).
func (s *Session) inputLoop(conn Conn, pty PTY) {
	if conn == nil {
		return
	}
	for {
		// WithoutCancel: lifecycle cancellation must not reach the
		// transport (coder would raw-close the TCP connection before
		// the semantic close frame is sent). The read is freed by
		// Conn.Close in teardown, the single exit path.
		data, binary, err := conn.Read(context.WithoutCancel(s.ctx))
		if err != nil {
			if s.ctx.Err() == nil {
				s.abort(CloseNormalExit, ReasonClientGone)
			}
			return
		}
		if binary {
			s.abort(CloseNormalExit, ReasonProtocolViolation)
			return
		}
		if len(data) > s.limits.ReadLimit {
			s.abort(CloseNormalExit, ReasonProtocolViolation)
			return
		}
		if s.handleClientMessage(conn, pty, data) {
			return // session aborted
		}
	}
}

const sessionActivityTouchInterval = time.Minute

func (s *Session) recordAuthActivity() {
	if s.registry == nil || s.registry.activityRecorder == nil || s.tokenHash == "" {
		return
	}
	nowUnix := s.registry.now().UnixNano()
	prev := s.lastSessionTouch.Load()
	if prev != 0 && nowUnix-prev < int64(sessionActivityTouchInterval) {
		return
	}
	if !s.lastSessionTouch.CompareAndSwap(prev, nowUnix) {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	s.registry.activityRecorder.TouchSessionActivityByHash(ctx, s.tokenHash)
}

// handleClientMessage dispatches one control frame. It reports true
// when the session aborted.
func (s *Session) handleClientMessage(conn Conn, pty PTY, data []byte) bool {
	var msg struct {
		Type string `json:"type"`
		Data string `json:"data"`
		Cols int    `json:"cols"`
		Rows int    `json:"rows"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		s.abort(CloseNormalExit, ReasonProtocolViolation)
		return true
	}
	switch msg.Type {
	case "input":
		if _, err := pty.Write([]byte(msg.Data)); err != nil {
			s.abort(CloseSSHError, ReasonSSHError)
			return true
		}
		s.lastInput.Store(s.registry.now().UnixNano())
		s.recordAuthActivity()
	case "resize":
		// Best-effort; resize must never reset the terminal idle timer,
		// though an active resize indicates operator presence in the dashboard.
		if err := pty.Resize(msg.Cols, msg.Rows); err != nil {
			s.log.Warn("terminal pty resize failed",
				"correlation_id", s.correlationID,
				"server_id", s.serverID,
				"cols", msg.Cols,
				"rows", msg.Rows,
				"err", err,
			)
		}
		s.recordAuthActivity()
	case "ping":
		reply, _ := json.Marshal(pongFrame{Type: "pong"})
		_ = s.queue.enqueue(frame{data: reply})
	default:
		// Unknown types are ignored: forward compatibility.
	}
	return false
}

// watchLoop enforces the idle and lifetime limits.
func (s *Session) watchLoop() {
	interval := s.limits.IdleTimeout
	if d := s.limits.SessionLifetime; d < interval {
		interval = d
	}
	interval /= 8
	if interval < 10*time.Millisecond {
		interval = 10 * time.Millisecond
	}
	if interval > time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			now := s.registry.now()
			if idle := time.Duration(now.UnixNano() - s.lastInput.Load()); idle > s.limits.IdleTimeout {
				s.abort(CloseIdleTimeout, ReasonIdleTimeout)
				return
			}
			if now.Sub(s.createdAt) > s.limits.SessionLifetime {
				s.abort(CloseLifetimeExceeded, ReasonLifetimeExceeded)
				return
			}
		}
	}
}

// revalidateLoop periodically re-checks authorization. Any error is a
// denial (fail-closed).
func (s *Session) revalidateLoop() {
	ticker := time.NewTicker(s.limits.RevalidationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(s.ctx, s.limits.WriteTimeout)
			reason, err := s.registry.revalidator.Revalidate(ctx, s.tokenHash, s.serverID, s.dialFingerprint)
			cancel()
			if err == nil && reason == RevocationNone {
				continue
			}
			if err != nil || reason == RevocationNone {
				reason = RevocationSession
			}
			s.abort(CloseRevoked, string(reason))
			return
		}
	}
}

// keepaliveLoop probes the SSH connection.
func (s *Session) keepaliveLoop(client SSHClient) {
	if client == nil {
		return
	}
	misses := 0
	ticker := time.NewTicker(s.limits.SSHKeepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(s.ctx, s.limits.WriteTimeout)
			err := client.Keepalive(ctx)
			cancel()
			if err == nil {
				misses = 0
				continue
			}
			misses++
			if misses >= s.limits.KeepaliveMaxMisses {
				s.abort(CloseSSHError, ReasonSSHError)
				return
			}
		}
	}
}

// pingLoop probes the WebSocket client. Two consecutive misses mean the
// client is gone even if the TCP connection lingers.
func (s *Session) pingLoop(conn Conn) {
	if conn == nil {
		return
	}
	misses := 0
	ticker := time.NewTicker(s.limits.WSPingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			// See writeLoop: ping must never inherit lifecycle
			// cancellation (it would raw-close the connection).
			ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
			err := conn.Ping(ctx)
			cancel()
			if err == nil {
				misses = 0
				continue
			}
			misses++
			if misses >= s.limits.PingMaxMisses {
				s.abort(CloseNormalExit, ReasonClientUnresponsive)
				return
			}
		}
	}
}

// abort records the close decision (first writer wins) and cancels the
// session context; the PTY watcher closes the channel and the reader
// coordinator drives the close sequence. It does not tear down
// directly: the reader is the single teardown driver after activation.
func (s *Session) abort(code int, reason string) {
	s.setClose(code, reason)
	s.cancel()
}

// kill marks the session killed and cancels it. It is called under no
// registry lock; the caller (Registry.KillUser) spawns the teardown and
// waits for teardownDone outside the global mutex.
func (s *Session) kill(code int, reason string) {
	s.mu.Lock()
	if s.killed {
		s.mu.Unlock()
		return
	}
	s.killed = true
	s.mu.Unlock()
	s.setClose(code, reason)
	s.cancel()
	go s.teardown()
}

// isKilled reports whether logout or shutdown claimed the session.
func (s *Session) isKilled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed
}

// Killed reports whether logout or shutdown claimed the session.
func (s *Session) Killed() bool { return s.isKilled() }

// Release abandons a session that failed before activation: the
// reservation is released and the audit bookkeeping finalized. It is
// the transport's entry point to teardown for pre-upgrade aborts.
func (s *Session) Release() { s.teardown() }

// teardown is the single, idempotent exit path for every termination:
// (1) release resources immediately, (2) deregister, (3) wait for the
// audit open result (bounded), (4) CAS and write the audit close when
// — and only when — the open succeeded.
func (s *Session) teardown() {
	s.teardownOnce.Do(func() {
		// (1) Resources first: never let bookkeeping delay cleanup.
		if conn := s.getConn(); conn != nil {
			code, reason := s.closeDecision()
			_ = conn.Close(code, reason)
		}
		s.queue.closeSend()
		if pty := s.getPty(); pty != nil {
			pty.Close() // contract: releases the client too
		}
		if client := s.getClient(); client != nil {
			_ = client.Close()
		}
		s.cancel()

		// (2) Deregister: the reservation is released immediately.
		s.registry.deregister(s)

		// (3) The audit open result decides whether a close is needed.
		select {
		case <-s.auditDone:
		case <-time.After(auditCloseWait):
		}

		// (4) CAS: exactly one close per successful open, none after a
		// failed open.
		s.auditMu.Lock()
		needClose := s.auditState == auditOK && !s.closeWritten
		s.closeWritten = true
		s.auditMu.Unlock()
		if needClose {
			s.writeAuditClose()
		}
		close(s.teardownDone)
	})
}

// writeAuditClose writes the one close event for this session.
// Best-effort: two attempts on its own bounded context, never blocking
// teardown longer than the deadline.
func (s *Session) writeAuditClose() {
	code, reason := s.closeDecision()
	_ = code
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
		uid, sid := s.userID, s.serverID
		err := s.registry.audit.Insert(ctx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionSessionClose,
			ResourceType:  audit.ResourceTypeServer,
			ResourceID:    &sid,
			Outcome:       "closed",
			CorrelationID: s.correlationID,
			Metadata: map[string]any{
				"close_reason": reason,
				"duration_ms":  s.registry.now().Sub(s.createdAt).Milliseconds(),
			},
			CreatedAt: s.registry.now(),
		})
		cancel()
		if err == nil {
			return
		}
		s.log.Error("terminal audit close failed", "correlation_id", s.correlationID,
			"attempt", attempt+1, "err", err)
	}
}

func (s *Session) getConn() Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

func (s *Session) getPty() PTY {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pty
}

func (s *Session) getClient() SSHClient {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}
