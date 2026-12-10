package logs

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"suar/internal/audit"
)

type streamState int

const (
	stateOpening streamState = iota
	stateUpgraded
	stateActive
	stateClosed
)

const (
	auditPending = iota
	auditOK
	auditFailed
)

const auditCloseWait = 10 * time.Second

type readyFrame struct {
	Type          string `json:"type"`
	Source        Source `json:"source"`
	Target        string `json:"target"`
	CorrelationID string `json:"correlationId"`
}

type linesFrame struct {
	Type  string    `json:"type"`
	Lines []LogLine `json:"lines"`
}

type errorFrame struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

type endFrame struct {
	Type   string `json:"type"`
	Reason string `json:"reason"`
}

// StreamSession owns the lifecycle of a single live log WebSocket stream.
type StreamSession struct {
	registry *Registry
	log      *slog.Logger

	userID          int64
	tokenHash       string
	serverID        int64
	dialFingerprint string
	req             SnapshotRequest
	correlationID   string
	limits          Limits

	mu     sync.Mutex
	state  streamState
	killed bool
	conn   Conn
	stream Stream

	ctx    context.Context
	cancel context.CancelFunc

	createdAt    time.Time
	lastActivity atomic.Int64

	auditMu      sync.Mutex
	auditState   int
	auditDone    chan struct{}
	closeWritten bool

	closeMu      sync.Mutex
	closeSet     bool
	closeCode    int
	closeReason  string
	closeErrCode string
	closeErrMsg  string

	teardownOnce sync.Once
	teardownDone chan struct{}

	queue      *frameQueue
	writerDone chan struct{}

	auditStarted atomic.Bool
	finalized    atomic.Bool
}

func newStreamSession(r *Registry, userID int64, tokenHash string, serverID int64, dialFingerprint string, req SnapshotRequest) *StreamSession {
	ctx, cancel := context.WithCancel(context.Background())
	now := r.now()
	s := &StreamSession{
		registry:        r,
		log:             r.log,
		userID:          userID,
		tokenHash:       tokenHash,
		serverID:        serverID,
		dialFingerprint: dialFingerprint,
		req:             req,
		correlationID:   newCorrelationID(),
		limits:          r.limits,
		state:           stateOpening,
		ctx:             ctx,
		cancel:          cancel,
		createdAt:       now,
		auditDone:       make(chan struct{}),
		teardownDone:    make(chan struct{}),
		queue:           newFrameQueue(r.limits.QueueLimit),
	}
	s.lastActivity.Store(now.UnixNano())
	return s
}

func (s *StreamSession) UserID() int64            { return s.userID }
func (s *StreamSession) ServerID() int64          { return s.serverID }
func (s *StreamSession) CorrelationID() string    { return s.correlationID }
func (s *StreamSession) Context() context.Context { return s.ctx }

func (s *StreamSession) setClose(code int, reason, errCode, errMsg string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closeSet {
		return
	}
	s.closeSet = true
	s.closeCode = code
	s.closeReason = reason
	s.closeErrCode = errCode
	s.closeErrMsg = errMsg
}

func (s *StreamSession) closeDecision() (int, string, string, string) {
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	return s.closeCode, s.closeReason, s.closeErrCode, s.closeErrMsg
}

// BeginAudit writes logs.stream.open on a bounded independent context.
func (s *StreamSession) BeginAudit() {
	if !s.auditStarted.CompareAndSwap(false, true) {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
		defer cancel()
		uid, sid := s.userID, s.serverID
		meta := map[string]any{
			"source": string(s.req.Source),
			"lines":  s.req.Lines,
		}
		if s.req.Target != "" {
			meta["target"] = s.req.Target
		}
		err := s.registry.audit.Insert(ctx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionLogsStreamOpen,
			ResourceType:  audit.ResourceTypeServer,
			ResourceID:    &sid,
			Outcome:       "opened",
			CorrelationID: s.correlationID,
			Metadata:      meta,
			CreatedAt:     s.registry.now().UTC(),
		})
		s.auditMu.Lock()
		if err != nil {
			s.log.Error("logs audit open failed", "correlation_id", s.correlationID, "err", err)
			s.auditState = auditFailed
		} else {
			s.auditState = auditOK
		}
		close(s.auditDone)
		s.auditMu.Unlock()
	}()
}

// WaitAuditOpen waits for the open audit result and reports whether it succeeded.
func (s *StreamSession) WaitAuditOpen(ctx context.Context) bool {
	select {
	case <-s.auditDone:
	case <-ctx.Done():
		return false
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	return s.auditState == auditOK
}

// Upgrade runs the pre-upgrade checkpoint and WebSocket Accept atomically against KillUser.
func (s *StreamSession) Upgrade(conn Conn, accept func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.killed {
		return ErrKilled
	}
	if s.state != stateOpening {
		return fmt.Errorf("logs: upgrade in state %d: %w", s.state, ErrNotUpgraded)
	}
	if err := accept(); err != nil {
		return err
	}
	s.conn = conn
	s.state = stateUpgraded
	return nil
}

// FailBeforeActivate sends an error + end frame if upgraded and tears down the session.
func (s *StreamSession) FailBeforeActivate(code int, reason, errCode, errMsg string) {
	s.setClose(code, reason, errCode, errMsg)
	if conn := s.getConn(); conn != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
		if errCode != "" {
			data, _ := json.Marshal(errorFrame{Type: "error", Code: errCode, Message: errMsg})
			_ = conn.Write(ctx, data, false)
		}
		endData, _ := json.Marshal(endFrame{Type: "end", Reason: reason})
		_ = conn.Write(ctx, endData, false)
		cancel()
		_ = conn.Close(code, reason)
	}
	s.teardown()
}

// Activate starts streaming stdout/stderr lines, control input, and watchdogs.
func (s *StreamSession) Activate(stream Stream) error {
	s.mu.Lock()
	if s.killed {
		s.mu.Unlock()
		_ = stream.Close()
		return ErrKilled
	}
	if s.state != stateUpgraded {
		s.mu.Unlock()
		_ = stream.Close()
		return fmt.Errorf("logs: activate in state %d: %w", s.state, ErrNotUpgraded)
	}
	s.state = stateActive
	s.stream = stream
	s.mu.Unlock()

	s.writerDone = make(chan struct{})
	conn := s.getConn()

	// Guarantee "ready" is the very first outbound frame.
	readyData, _ := json.Marshal(readyFrame{
		Type:          "ready",
		Source:        s.req.Source,
		Target:        s.req.Target,
		CorrelationID: s.correlationID,
	})
	_ = s.queue.enqueue(frame{data: readyData})

	go s.writeLoop(conn, s.writerDone)
	go s.coordinatorLoop(stream)
	go s.inputLoop(conn)
	go s.watchLoop()
	go s.revalidateLoop()
	go s.pingLoop(conn)
	return nil
}

func (s *StreamSession) writeLoop(conn Conn, writerDone chan struct{}) {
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
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
		err := conn.Write(ctx, f.data, false)
		cancel()
		if err != nil {
			dead = true
			if s.ctx.Err() == nil {
				s.abort(CloseNormalExit, ReasonClientGone, "", "")
			}
		}
	}
}

func (s *StreamSession) coordinatorLoop(stream Stream) {
	defer s.finalize()

	lineCh := make(chan LogLine, s.limits.BatchMaxLines*2)
	stdoutDone := make(chan struct{})
	stderrDone := make(chan struct{})
	batchDone := make(chan struct{})

	var errMu sync.Mutex
	var stderrTail []byte
	appendStderr := func(p []byte) {
		errMu.Lock()
		defer errMu.Unlock()
		capBytes := s.limits.MaxStderrTailBytes
		if capBytes <= 0 || len(p) == 0 {
			return
		}
		if len(p) >= capBytes {
			stderrTail = append(stderrTail[:0], p[len(p)-capBytes:]...)
			return
		}
		if len(stderrTail)+len(p) <= capBytes {
			stderrTail = append(stderrTail, p...)
			return
		}
		drop := len(stderrTail) + len(p) - capBytes
		copy(stderrTail, stderrTail[drop:])
		stderrTail = append(stderrTail[:len(stderrTail)-drop], p...)
	}

	sendLine := func(line LogLine) bool {
		s.lastActivity.Store(s.registry.now().UnixNano())
		select {
		case lineCh <- line:
			return true
		case <-s.ctx.Done():
			return false
		}
	}

	go func() {
		defer close(stdoutDone)
		ReadStreamLines(stream.Stdout(), "stdout", s.limits.MaxLineBytes, sendLine, nil)
	}()
	go func() {
		defer close(stderrDone)
		ReadStreamLines(stream.Stderr(), "stderr", s.limits.MaxLineBytes, sendLine, appendStderr)
	}()
	go func() {
		<-stdoutDone
		<-stderrDone
		close(lineCh)
	}()
	go func() {
		defer close(batchDone)
		s.batchLoop(lineCh)
	}()

	<-batchDone

	if s.ctx.Err() != nil {
		// Wait is best-effort after pipes drained; stream may already be closing.
		_, _, _ = stream.Wait()
		return
	}

	exitCode, exitMissing, waitErr := stream.Wait()
	if s.ctx.Err() != nil {
		return
	}
	if waitErr != nil {
		s.setClose(CloseSSHError, ReasonSSHError, "ssh_error", "SSH log stream terminated unexpectedly")
		return
	}
	if exitMissing || exitCode != 0 {
		errMu.Lock()
		tail := string(stderrTail)
		errMu.Unlock()
		targetNotFound, reason, msg := ClassifyCommandFailure(s.req.Source, s.req.Target != "", exitCode, exitMissing, tail)
		if targetNotFound {
			s.setClose(CloseNormalExit, ReasonTargetNotFound, "target_not_found", "Requested target was not found")
			return
		}
		s.setClose(CloseNormalExit, string(reason), string(reason), msg)
		return
	}
	s.setClose(CloseNormalExit, ReasonEOF, "", "")
}

func (s *StreamSession) batchLoop(lineCh <-chan LogLine) {
	maxLines := s.limits.BatchMaxLines
	if maxLines < 1 {
		maxLines = 1
	}
	flushInterval := s.limits.BatchFlushInterval
	if flushInterval <= 0 {
		flushInterval = 50 * time.Millisecond
	}

	batch := make([]LogLine, 0, maxLines)
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		data, _ := json.Marshal(linesFrame{Type: "lines", Lines: batch})
		batch = batch[:0]
		return s.queue.enqueue(frame{data: data})
	}

	ticker := time.NewTicker(flushInterval)
	defer ticker.Stop()

	for {
		select {
		case line, ok := <-lineCh:
			if !ok {
				_ = flush()
				return
			}
			batch = append(batch, line)
			if len(batch) >= maxLines {
				if !flush() {
					return
				}
			}
		case <-ticker.C:
			if !flush() {
				return
			}
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *StreamSession) finalize() {
	if !s.finalized.CompareAndSwap(false, true) {
		return
	}
	code, reason, errCode, errMsg := s.closeDecision()
	if reason == "" {
		code = CloseNormalExit
		reason = ReasonEOF
	}
	if errCode != "" {
		errData, _ := json.Marshal(errorFrame{Type: "error", Code: errCode, Message: errMsg})
		_ = s.queue.enqueue(frame{data: errData})
	}
	endData, _ := json.Marshal(endFrame{Type: "end", Reason: reason})
	_ = s.queue.enqueue(frame{data: endData})
	s.queue.closeSend()

	if s.writerDone != nil {
		select {
		case <-s.writerDone:
		case <-time.After(s.limits.WriteTimeout + 5*time.Second):
		}
	}
	if conn := s.getConn(); conn != nil {
		_ = conn.Close(code, reason)
	}
	s.teardown()
}

func (s *StreamSession) inputLoop(conn Conn) {
	if conn == nil {
		return
	}
	for {
		data, binary, err := conn.Read(context.WithoutCancel(s.ctx))
		if err != nil {
			if s.ctx.Err() == nil {
				s.abort(CloseNormalExit, ReasonClientGone, "", "")
			}
			return
		}
		if binary || len(data) > s.limits.ReadLimit {
			s.abort(int(websocket.StatusNormalClosure), ReasonProtocolViolation, "invalid_frame", "unexpected client frame")
			return
		}
		var msg struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &msg); err != nil {
			s.abort(int(websocket.StatusNormalClosure), ReasonProtocolViolation, "invalid_frame", "invalid JSON frame")
			return
		}
		switch msg.Type {
		case "stop":
			s.abort(int(websocket.StatusNormalClosure), ReasonClientStop, "", "")
			return
		case "ping":
			// Forward-compatible keepalive.
		}
	}
}

func (s *StreamSession) watchLoop() {
	interval := s.limits.IdleTimeout
	if s.limits.MaxDuration < interval {
		interval = s.limits.MaxDuration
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
			if idle := time.Duration(now.UnixNano() - s.lastActivity.Load()); idle > s.limits.IdleTimeout {
				s.abort(CloseIdleTimeout, ReasonIdleTimeout, "", "")
				return
			}
			if now.Sub(s.createdAt) > s.limits.MaxDuration {
				s.abort(CloseMaxDuration, ReasonMaxDuration, "", "")
				return
			}
		}
	}
}

func (s *StreamSession) revalidateLoop() {
	if s.registry.revalidator == nil {
		return
	}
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
			s.abort(CloseRevoked, string(reason), string(reason), "stream authorization revoked")
			return
		}
	}
}

func (s *StreamSession) pingLoop(conn Conn) {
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
			ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), s.limits.WriteTimeout)
			err := conn.Ping(ctx)
			cancel()
			if err == nil {
				misses = 0
				continue
			}
			misses++
			if misses >= s.limits.PingMaxMisses {
				s.abort(CloseNormalExit, ReasonClientUnresponsive, "", "")
				return
			}
		}
	}
}

func (s *StreamSession) abort(code int, reason, errCode, errMsg string) {
	s.setClose(code, reason, errCode, errMsg)
	s.cancel()
	if stream := s.getStream(); stream != nil {
		_ = stream.Close()
	}
}

func (s *StreamSession) kill(code int, reason string) {
	s.mu.Lock()
	if s.killed {
		s.mu.Unlock()
		return
	}
	s.killed = true
	active := s.state == stateActive
	stream := s.stream
	s.mu.Unlock()

	s.setClose(code, reason, "", "")
	s.cancel()
	if active {
		// Unblock remote stream readers immediately so coordinatorLoop
		// delivers the end frame and runs teardown cleanly.
		if stream != nil {
			_ = stream.Close()
		}
		return
	}
	go s.teardown()
}

// Killed reports whether logout or shutdown claimed the stream session.
func (s *StreamSession) Killed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.killed
}

// Release tears down a pre-activation reservation.
func (s *StreamSession) Release() { s.teardown() }

func (s *StreamSession) teardown() {
	s.teardownOnce.Do(func() {
		if conn := s.getConn(); conn != nil {
			code, reason, _, _ := s.closeDecision()
			if code == 0 {
				code = CloseNormalExit
			}
			_ = conn.Close(code, reason)
		}
		s.queue.closeSend()
		if stream := s.getStream(); stream != nil {
			_ = stream.Close()
		}
		s.cancel()

		s.registry.deregister(s)

		if s.auditStarted.CompareAndSwap(false, true) {
			// BeginAudit never ran; no open audit goroutine exists.
		} else {
			select {
			case <-s.auditDone:
			case <-time.After(auditCloseWait):
			}
		}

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

func (s *StreamSession) writeAuditClose() {
	_, reason, _, _ := s.closeDecision()
	meta := map[string]any{
		"source":       string(s.req.Source),
		"close_reason": reason,
	}
	if s.req.Target != "" {
		meta["target"] = s.req.Target
	}
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), auditWriteTimeout)
		uid, sid := s.userID, s.serverID
		err := s.registry.audit.Insert(ctx, audit.Event{
			UserID:        &uid,
			Action:        audit.ActionLogsStreamClose,
			ResourceType:  audit.ResourceTypeServer,
			ResourceID:    &sid,
			Outcome:       "closed",
			CorrelationID: s.correlationID,
			Metadata:      meta,
			CreatedAt:     s.registry.now().UTC(),
		})
		cancel()
		if err == nil {
			return
		}
		s.log.Error("logs audit close failed", "correlation_id", s.correlationID, "attempt", attempt+1, "err", err)
	}
}

func (s *StreamSession) getConn() Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conn
}

func (s *StreamSession) getStream() Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream
}
