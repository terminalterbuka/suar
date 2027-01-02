package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"suar/internal/approvals"
	"suar/internal/auth"
	"suar/internal/server"
	"suar/internal/terminal"
)

// TerminalDeps enable the interactive terminal WebSocket endpoint.
type TerminalDeps struct {
	// Registry owns all live terminal sessions.
	Registry *terminal.Registry
	// Dialer connects a session to its server (server inventory +
	// credential decryption + SSH manager).
	Dialer terminal.Dialer
	// TrustedOrigin is the exact browser origin allowed to open the
	// handshake (SUAR_TRUSTED_ORIGIN). Empty in production fails
	// closed.
	TrustedOrigin string
	// Development relaxes the origin gate: without a trusted origin,
	// an Origin whose host equals the request Host is accepted (plain
	// HTTP development). Host/X-Forwarded headers are never trusted in
	// production.
	Development bool
}

// wsOriginPolicy configures the WebSocket handshake origin gate shared by
// interactive terminal and live log stream endpoints.
type wsOriginPolicy struct {
	TrustedOrigin string
	Development   bool
}

func (td *TerminalDeps) originPolicy() wsOriginPolicy {
	if td == nil {
		return wsOriginPolicy{}
	}
	return wsOriginPolicy{TrustedOrigin: td.TrustedOrigin, Development: td.Development}
}

// wsHandshakeTimeout bounds the WebSocket handshake so a slow client
// cannot hold the session lifecycle lock (which spans the Accept) or
// stall a logout indefinitely.
const wsHandshakeTimeout = 10 * time.Second

// wsOriginGate enforces the WebSocket origin policy before the permission
// gate: authentication (done by requireAuth) → Origin → RBAC → server
// checks (FINAL-2 order). Unlike the state-changing checkOrigin
// middleware, WebSocket GET requests are never exempt.
func wsOriginGate(policy wsOriginPolicy, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !wsOriginAllowed(r, policy.TrustedOrigin, policy.Development) {
			if policy.TrustedOrigin == "" && !policy.Development {
				writeError(w, http.StatusForbidden, "origin_unconfigured",
					"websocket origin policy is not configured")
				return
			}
			writeError(w, http.StatusForbidden, "forbidden", "cross-origin request rejected")
			return
		}
		next(w, r)
	}
}

// wsOriginAllowed implements the origin matrix: exact match against the
// configured trusted origin; reject missing and null origins
// unconditionally; in development without configuration, accept an
// origin whose host equals the request Host (any scheme). Production
// without configuration rejects everything (fail-closed).
func wsOriginAllowed(r *http.Request, trusted string, development bool) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return false
	}
	if trusted != "" {
		return origin == trusted
	}
	if development {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" || r.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	return false
}

// escapePathPattern escapes path.Match metacharacters so coder/websocket's
// OriginPatterns performs literal matching (including IPv6 literals like
// [::1]:8080).
func escapePathPattern(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '*', '?', '[', ']':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// wsAcceptOptions configures coder/websocket's origin check to align with
// wsOriginGate without disabling origin verification.
func wsAcceptOptions(policy wsOriginPolicy) *websocket.AcceptOptions {
	if policy.TrustedOrigin != "" {
		return &websocket.AcceptOptions{
			OriginPatterns: []string{escapePathPattern(policy.TrustedOrigin)},
		}
	}
	if policy.Development {
		return &websocket.AcceptOptions{
			OriginPatterns: []string{
				"http://localhost", "http://localhost:*",
				"http://127.0.0.1", "http://127.0.0.1:*",
				"https://localhost", "https://localhost:*",
				"https://127.0.0.1", "https://127.0.0.1:*",
			},
		}
	}
	return nil
}

func setWSHandshakeDeadlines(w http.ResponseWriter) error {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(wsHandshakeTimeout)
	if err := rc.SetReadDeadline(deadline); err != nil {
		return err
	}
	return rc.SetWriteDeadline(deadline)
}

// wsConn adapts coder/websocket to the terminal.Conn contract.
//
// coder/websocket treats cancellation of the context passed to Read,
// Write and Ping as a raw TCP close (no close frame). Session lifecycle
// cancellation (logout, shutdown, watchdogs) must therefore never reach
// the transport through those contexts: it is surfaced via Conn.Close
// from the teardown path instead, which performs the proper close
// handshake with the semantic 4000–4009 code. WithoutCancel keeps any
// per-operation deadline intact while dropping lifecycle cancellation.
type wsConn struct {
	c *websocket.Conn
}

func (w *wsConn) Read(ctx context.Context) ([]byte, bool, error) {
	t, data, err := w.c.Read(context.WithoutCancel(ctx))
	return data, t == websocket.MessageBinary, err
}

func (w *wsConn) Write(ctx context.Context, data []byte, binary bool) error {
	t := websocket.MessageText
	if binary {
		t = websocket.MessageBinary
	}
	return w.c.Write(context.WithoutCancel(ctx), t, data)
}

func (w *wsConn) Ping(ctx context.Context) error {
	return w.c.Ping(context.WithoutCancel(ctx))
}

func (w *wsConn) Close(code int, reason string) error {
	return w.c.Close(websocket.StatusCode(code), reason)
}

// terminalFailure is one structured post-upgrade dial failure: the
// WebSocket close code, the close payload reason and whether the event
// is worth logging loudly.
type terminalFailure struct {
	code   int
	reason string
}

// terminalFailureFor maps a structured connectivity failure onto the
// close-code vocabulary (4002–4008). Reasons are constant strings; no
// error detail, credential or key material is ever included.
func terminalFailureFor(err error) terminalFailure {
	var fr server.FailureReason
	if errors.As(err, &fr) {
		reason, _, _ := fr.FailureReason()
		switch reason {
		case "credential_missing":
			return terminalFailure{terminal.CloseKeyUnavailable, "key_unavailable"}
		case "host_key_untrusted":
			return terminalFailure{terminal.CloseHostKeyUntrusted, "host_key_untrusted"}
		case "host_key_changed":
			return terminalFailure{terminal.CloseHostKeyChanged, "host_key_changed"}
		}
	}
	return terminalFailure{terminal.CloseSSHError, "connect_failed"}
}

// handleTerminal runs the v0.4.0 upgrade pipeline in strict order:
//
//	(1) authentication          — requireAuth middleware
//	(2) Origin policy           — wsOriginGate middleware
//	(3) RBAC servers.connect    — checkPermission middleware
//	(4) server exists           — TerminalPrereqs
//	(5) host key trusted        — TerminalPrereqs
//	(6) credential available    — TerminalPrereqs
//	(7) atomic reservation      — Registry.Reserve
//	(7b) audit open, fail-closed
//	(8) WebSocket upgrade under the session lifecycle lock
//	(9) SSH dial under the session context
//	(10) PTY allocation
//
// Pre-upgrade failures answer with HTTP statuses; post-upgrade
// failures close the WebSocket with the 4000–4009 codes.
func handleTerminal(d Deps) http.HandlerFunc {
	td := d.Terminal
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := parseID(w, r)
		if !ok {
			return
		}
		if !enforceServerScope(w, r, d, id) {
			return
		}
		jitGrant, jitAllowed := checkServerJITAccess(w, r, d, id, approvals.CapabilityWebSSH)
		if !jitAllowed {
			return
		}

		// (4)–(6) Preconditions. The fingerprint anchors revalidation:
		// the session closes if the trusted key stops being
		// byte-identical to this one.
		fingerprint, err := d.Servers.TerminalPrereqs(r.Context(), id)
		switch {
		case errors.Is(err, server.ErrNoServer):
			writeError(w, http.StatusNotFound, "not_found", "resource not found")
			return
		case errors.Is(err, server.ErrHostKeyUntrusted):
			writeError(w, http.StatusConflict, "host_key_untrusted",
				"server host key is not trusted; run a scan and approve it first")
			return
		case errors.Is(err, server.ErrCredentialMissing):
			writeError(w, http.StatusConflict, "credential_missing",
				"server credential is not configured")
			return
		case errors.Is(err, server.ErrVaultUnavailable):
			writeError(w, http.StatusServiceUnavailable, "key_unavailable",
				"credential encryption key not available")
			return
		case err != nil:
			d.Log.Error("terminal prereqs failed", "server_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		// (7) Atomic reservation: identity resolution runs inside the
		// registry mutex, so a session invalidated by a concurrent
		// logout can never reserve.
		c, err := r.Cookie(auth.SessionCookieName)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		session, err := td.Registry.Reserve(r.Context(), auth.HashToken(c.Value), id, fingerprint)
		switch {
		case errors.Is(err, auth.ErrUnauthenticated):
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		case errors.Is(err, terminal.ErrUserSessionLimit),
			errors.Is(err, terminal.ErrServerSessionLimit),
			errors.Is(err, terminal.ErrGlobalSessionLimit):
			writeError(w, http.StatusTooManyRequests, "session_limit",
				"too many concurrent terminal sessions")
			return
		case err != nil:
			d.Log.Error("terminal reservation failed", "server_id", id, "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			return
		}

		// (7b) Audit open, fail-closed: a session without a successful
		// audit open never reaches the upgrade.
		session.BeginAudit()
		if !session.WaitAuditOpen(r.Context()) {
			writeError(w, http.StatusServiceUnavailable, "service_unavailable",
				"terminal service temporarily unavailable")
			session.Release()
			return
		}

		// (7c) Register with the JIT SessionRegistry BEFORE WebSocket upgrade and
		// SSH dial so a concurrent grant revocation aborts in-flight dials, and
		// re-verify the JIT grant right after registration to close the TOCTOU window.
		if d.Approvals != nil && d.Approvals.Sessions != nil {
			var (
				jitCtx    context.Context
				jitCancel context.CancelFunc
			)
			if jitGrant != nil && jitGrant.GrantExpiresAt != nil && !jitGrant.GrantExpiresAt.IsZero() {
				jitCtx, jitCancel = context.WithDeadline(context.Background(), jitGrant.GrantExpiresAt.UTC())
			} else {
				jitCtx, jitCancel = context.WithCancel(context.Background())
			}
			d.Approvals.Sessions.Register(session.UserID(), session.ServerID(), session.CorrelationID(), jitCancel)
			if jitGrant != nil && d.Approvals.store() != nil {
				hasGrant, _, gErr := d.Approvals.store().HasActiveJITGrant(r.Context(), session.UserID(), id, approvals.CapabilityWebSSH)
				if gErr != nil || !hasGrant {
					d.Approvals.Sessions.Unregister(session.UserID(), session.ServerID(), session.CorrelationID())
					jitCancel()
					session.Release()
					if gErr != nil {
						if d.Log != nil {
							d.Log.Error("recheck active jit grant failed", "server_id", id, "user_id", session.UserID(), "error", gErr)
						}
						writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
						return
					}
					writeJSON(w, http.StatusForbidden, jitDeniedResponse{
						Error:      "just-in-time approval is required for this server",
						Code:       "jit_approval_required",
						ServerID:   id,
						Capability: approvals.CapabilityWebSSH,
					})
					return
				}
			}
			go func() {
				defer d.Approvals.Sessions.Unregister(session.UserID(), session.ServerID(), session.CorrelationID())
				defer jitCancel()
				select {
				case <-session.Done():
					return
				case <-jitCtx.Done():
					session.RevokeJIT()
				}
			}()
		}

		// (8) Upgrade. The deadline bounds the handshake so the
		// lifecycle lock (held across the Accept) and a concurrent
		// logout cannot be stalled by a slow client.
		if err := setWSHandshakeDeadlines(w); err != nil {
			d.Log.Error("terminal: set handshake deadline", "error", err)
			writeError(w, http.StatusInternalServerError, "internal_error", "internal server error")
			session.Release()
			return
		}
		var wsc *websocket.Conn
		conn := &wsConn{}
		upgradeErr := session.Upgrade(conn, func() error {
			var err error
			wsc, err = websocket.Accept(w, r, wsAcceptOptions(td.originPolicy()))
			if err != nil {
				return err
			}
			// Wire the accepted connection into the adapter before
			// the session starts reading from it.
			conn.c = wsc
			// Enforce the client frame limit on the transport, too.
			wsc.SetReadLimit(int64(td.Registry.Limits().ReadLimit))
			return nil
		})
		if upgradeErr != nil {
			// websocket.Accept already wrote its own HTTP response on
			// handshake failure; never write twice.
			if errors.Is(upgradeErr, terminal.ErrKilled) {
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			}
			session.Release()
			return
		}

		// Post-upgrade checkpoint (defensive): logout may have won the
		// race in the instant between the upgrade section and here.
		if session.Killed() {
			session.FailBeforeActivate(terminal.CloseRevoked, terminal.ReasonLogout, "")
			return
		}

		// (9) SSH dial under the session context.
		client, err := td.Dialer.DialSession(session.Context(), id)
		if err != nil {
			f := terminalFailureFor(err)
			d.Log.Info("terminal ssh dial failed",
				"server_id", id, "correlation_id", session.CorrelationID(), "reason", f.reason)
			session.FailBeforeActivate(f.code, f.reason, "ssh_connect_failed")
			return
		}

		// (10) PTY allocation: one PTY per client, default shell, fixed
		// TERM (ADR-011). Optional initial ?cols=&rows= dimensions avoid
		// starting at 80x24 before the first resize frame arrives.
		initCols, initRows := parseTerminalInitialSize(r)
		pty, err := client.OpenPTY(session.Context(), initCols, initRows)
		if err != nil {
			d.Log.Info("terminal pty allocation failed",
				"server_id", id, "correlation_id", session.CorrelationID())
			_ = client.Close()
			session.FailBeforeActivate(terminal.CloseSSHError, terminal.ReasonSSHError, "pty_failed")
			return
		}
		if err := session.Activate(client, pty); err != nil {
			// Activate released the freshly allocated resources; the
			// session context is already cancelled.
			return
		}

		// The handler returns; the session runtime lives on in its own
		// goroutines and owns the hijacked connection from here.
	}
}

func parseTerminalInitialSize(r *http.Request) (cols, rows int) {
	const (
		defaultCols = 80
		defaultRows = 24
		minCols     = 2
		maxCols     = 500
		minRows     = 2
		maxRows     = 300
	)
	cols, rows = defaultCols, defaultRows
	if r == nil || r.URL == nil {
		return cols, rows
	}
	q := r.URL.Query()
	if raw := q.Get("cols"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= minCols && v <= maxCols {
			cols = v
		}
	}
	if raw := q.Get("rows"); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v >= minRows && v <= maxRows {
			rows = v
		}
	}
	return cols, rows
}
