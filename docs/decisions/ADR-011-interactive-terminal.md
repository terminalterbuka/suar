# ADR-011: Interactive Terminal (WebSocket PTY)

Status: Accepted (v0.4.0)

## One WebSocket, one SSH session

The interactive terminal exposes an SSH pseudo-terminal over a single
WebSocket per session (`GET /api/v1/servers/{id}/terminal`). There is no
reconnection that resumes state: a new WebSocket always performs a new
reservation, a new SSH dial, a new PTY and a new audit pair. This keeps
server-side state machine per connection and makes "what is running
right now" auditable as open/close pairs in `audit_events`.

The connection budget is one SSH connection per session (up to 4 per
user, 8 per server, 32 globally, all atomically reserved) with one PTY
per connection. This deliberately leaves headroom for sshd's own
connection multiplexing limits (`MaxSessions`) — the per-server bound is
Suar-internal and counts SSH connections, not channels.

## Handshake order is the security boundary

Every upgrade runs a fixed ten-step pipeline: authentication → Origin
gate → `servers.connect` permission → server exists → host key trusted →
credential available → atomic reservation → audit open (fail-closed) →
WebSocket upgrade under the session lifecycle lock with a real
handshake deadline → SSH dial → PTY. Failures before the upgrade answer
with HTTP statuses (`401`, `403`, `404`, `409`, `429`, `503`); failures
after it close the WebSocket with codes 4000–4009, never raw errors.

Two structural choices defend the handshake:

- **Origin policy.** `SUAR_TRUSTED_ORIGIN` must equal the browser origin
  byte-for-byte; missing and `null` origins are always rejected. Unset in
  production the endpoint fails closed (`403 origin_unconfigured`) until
  configured — the terminal is unavailable, not permissive. Unset in
  development the allowed origin is derived from the request Host so the
  plain-HTTP dev loop works. coder/websocket's own Accept-time origin
  check is also kept (never `InsecureSkipVerify`/`OriginPatterns`), which
  means the reverse proxy must present a Host matching the origin host —
  documented as a deployment requirement, not configured around.
- **Handshake deadline.** The upgrade runs under the session lifecycle
  lock, so a slow client could otherwise stall a concurrent logout.
  `http.NewResponseController` sets a 10 s read/write deadline before
  `websocket.Accept`, bounding the worst case a client can hold the lock
  (and therefore a logout) without the operator configuring anything.

## Session lifecycle

Teardown is a single idempotent path: every termination — client
disconnect, logout, idle timeout (only meaningful input resets it, never
remote output, pings or resizes), 4 h lifetime, SSH keepalive loss,
WebSocket ping loss, permission revocation, server shutdown, protocol
violation — funnels into one teardown that releases the PTY and SSH
connection, deregisters the reservation, and writes exactly one audit
close per successful audit open. `POST /auth/logout` kills all of the
user's terminal sessions and waits for every teardown to complete before
answering, so no terminal outlives its auth session.

A bounded, single-writer output queue (256 KiB default) carries SSH
output to the WebSocket writer; producers block when full, so a
runaway remote shell backpressures the SSH window instead of growing
memory without bound. Client frames are capped at 8 KiB and are JSON
control messages only (`input`, `resize`, `ping`); there is no arbitrary
command REST API and terminal input/output never appears in audit
records or logs.

## Transport-context discipline

coder/websocket closes the TCP connection without a close frame when the
context passed to `Read`/`Write`/`Ping` is cancelled. Session lifecycle
cancellation therefore never reaches the transport through those
contexts: the adapter strips it (`context.WithoutCancel`), per-operation
deadlines are re-established explicitly, and every teardown performs the
close handshake itself so the client always observes the semantic
4000–4009 code rather than a bare drop.

## Audit

Each successful session writes one open event at reservation and exactly
one close event at teardown (`terminal.session.open`/`...close`,
correlation ID shared, outcome and close reason recorded). Audit-open
failure blocks the upgrade (503, reservation released) — a session that
cannot be audited cannot exist. Startup recovery closes every open event
without a matching close as `interrupted` (server crash/restart).

## Consequences

- The 8-per-server bound is Suar-internal; very large deployments must
  also budget sshd's `MaxStartups` probabilistic drop for bursts of new
  SSH connections.
- Idle reset is deliberately narrow: background shell output does not
  keep an abandoned session alive.
- Browser-origin correctness in production depends on the reverse proxy
  presenting a consistent Host; the endpoint fails closed otherwise.
- xterm.js rendering lives entirely in the browser; the backend never
  interprets terminal escapes, so no server-side screen state exists.
- Multiple same-server terminal tabs (v0.4.1) each map to one independent
  WebSocket/session/audit pair. Tabs are client-side UI state only; no
  backend endpoint, protocol frame or storage contract changes.
  A BFCache restoration invalidates the previous connection and requires
  an explicit reconnect, which creates a new session and audit pair.
