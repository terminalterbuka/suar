# Suar Development Guide

Development should work with Podman or Docker. Do not require application dependencies installed directly on an immutable host.

## One-shot checks
```bash
scripts/check.sh            # version, gofmt, vet, test, build, frontend check/test/build
scripts/check.sh --image    # also builds the container image
scripts/check-version.sh    # VERSION / frontend package.json / CHANGELOG consistency
scripts/build-image.sh      # build localhost/suar:<version> and :latest
```
The scripts use local `go`/`npm` when present; otherwise they run the same commands in
`golang:1.27-alpine` / `node:24-alpine` containers. The container runtime is Podman if
available, else Docker; override with `CONTAINER_RUNTIME=docker`.

## Backend checks
```bash
cd backend
go test ./...
go vet ./...
go build ./...
```

Run locally (API only, database in `backend/data/`):
```bash
cd backend
SUAR_ENV=development \
SUAR_BOOTSTRAP_ADMIN_USERNAME=admin \
SUAR_BOOTSTRAP_ADMIN_PASSWORD=dev-password-123 \
SUAR_CREDENTIAL_KEY="$(openssl rand -base64 32)" \
go run ./cmd/suar
```
Omit `SUAR_CREDENTIAL_KEY` to exercise the vault-unavailable mode: the inventory
works, credential operations return `503 key_unavailable`.
To serve a built frontend as well, set `SUAR_WEB_DIR=../frontend/build`.

Development defaults make plain HTTP explicit: `SUAR_ENV=development` sets the
session cookie `Secure` flag to false. In production the default is true
(HTTPS assumed). Authentication state lives in an HttpOnly cookie; nothing is
stored in browser storage. The first administrator is created on the first
start against an empty database and is not recreated later.

## Frontend checks
```bash
cd frontend
npm ci
npm run check
npm test
npm run build
```
Use the package manager selected by the lockfile (npm, `package-lock.json`).

Without Node.js on the host, run the dev server in a container (the Vite proxy forwards
`/api` to the backend; `SUAR_API_URL` overrides the target):
```bash
podman run --rm -it --network host -v "$PWD/frontend":/w:Z -w /w \
  -e SUAR_API_URL=http://localhost:8080 docker.io/library/node:24-alpine \
  sh -c 'npm ci && npm run dev -- --host 127.0.0.1'
```

## Code layout
```text
backend/cmd/suar        entrypoint: serve | healthcheck | version
backend/internal/config      environment configuration + validation
backend/internal/database    SQLite connection, embedded versioned migrations
backend/internal/auth        passwords (Argon2id), users, sessions, bootstrap, rate limiting
backend/internal/authz       permission catalog + role-to-permission matrix (deny-by-default)
backend/internal/health      health-check application service
backend/internal/server      server inventory domain + service (store, payloads, trust flow)
backend/internal/terminal    terminal session domain: state machine, registry, bounded output
                             queue, watchdogs, revalidation (transport-agnostic)
backend/internal/audit       audit_events store + startup recovery (interrupted sessions)
backend/internal/vault       AES-256-GCM credential encryption + key loading
backend/internal/ssh         SSH manager: connect budget, command lifecycle, host-key scan,
                             capability detection, terminal DialSession + PTY
                             (implements internal/server interfaces)
backend/internal/httpapi     HTTP transport (thin handlers, auth/authz middleware, SPA serving,
                             terminal WebSocket endpoint)
backend/internal/version     build metadata (injected via -ldflags)
frontend/src/lib/api         typed REST client (no business logic)
frontend/src/lib/auth        permission-check helper (fail-closed, display only)
frontend/src/lib/terminal    terminal WebSocket client, wire protocol codec, xterm view
frontend/src/lib/components  shadcn-svelte UI components
frontend/src/routes          login page, (app) shell and server pages
```

## Migrations
Migrations live in `backend/internal/database/migrations/NNNN_description.sql`, are embedded
in the binary and applied at startup in order, each in its own transaction, recorded in
`schema_migrations`. They are forward-only: never edit an applied migration — add a new one.
The binary refuses to start against a database with a newer schema than it knows. Keep SQL
portable where practical (ADR-005). Document destructive migrations in the CHANGELOG.

## SSH development notes
- `SUAR_SSH_CONNECT_TIMEOUT` (default 10s, max 60s) is one overall budget for TCP dial,
  handshake and authentication — not three budgets. `SUAR_SSH_COMMAND_TIMEOUT`
  (default 5s, max 30s) bounds each remote command separately; never set a shared
  connection deadline, it would disturb other sessions.
- Capability detection runs sequentially on one SSH connection over a fixed, read-only
  command set. Add commands only with the same guarantees: bounded output (64 KiB per
  stream), per-command context, and no request input in the command line.
- Unit tests use an in-process fake SSH server (`backend/internal/ssh/ssh_test.go`);
  integration against real SSH servers uses a disposable container (see Testing).

## Terminal development notes
- The WebSocket pipeline order is the security boundary (ADR-011); do not reorder
  steps. Post-upgrade failures use close codes 4000–4009 only, never raw errors.
- coder/websocket raw-closes the TCP connection when the context passed to
  `Read`/`Write`/`Ping` is cancelled. Lifecycle cancellation must be stripped
  (`context.WithoutCancel`) before the transport; teardown performs the close
  handshake itself.
- Fake SSH servers in tests emulate PTY close on session-context cancellation
  (`<-s.ctx.Done(); pty.Close()`), or blocked PTY reads never free.
- The vite dev server proxies the WebSocket (`ws: true` in `vite.config.ts`)
  without `changeOrigin`: the development origin gate requires the Origin host
  to equal the request Host. Run the backend with `SUAR_ENV=development` (or
  set `SUAR_TRUSTED_ORIGIN`) when developing the terminal.

### Terminal tabs (v0.4.1)
- `frontend/src/lib/terminal/tabs.ts` is pure metadata state; it never holds a
  client, socket or xterm instance. `TerminalTabs.svelte` owns ordering and
  focus requests; `TerminalView.svelte` owns the entire per-session lifecycle.
- Keep hidden panels mounted so xterm scrollback survives a tab switch. The
  fit guard and `active` prop prevent zero-sized fits, resize frames and focus
  from inactive terminals.
- `TerminalClient.dispose()` removes named listeners before closing the socket.
  Do not replace it with `close()` in teardown paths.
- A BFCache restore is a stale session: reconnect starts a new session and a
  new audit pair. Do not add a probe that would silently reuse the old socket.

## Authorization (RBAC)

Roles map to permissions centrally in `backend/internal/authz`; the matrix there is the
current product policy and the only place role/permission relationships live.

### Adding a permission-protected endpoint

1. Pick the permission from the existing catalog (`authz.Permissions`); do not invent a
   role comparison in the handler.
2. Register the route with the gate, composing authentication and authorization:

   ```go
   mux.HandleFunc("POST /api/v1/servers", requirePermission(authz.ServersCreate, d.Auth, handleCreateServer(d)))
   ```

   The handler stays thin: it reads the identity via `httpapi.IdentityFrom(r.Context())`
   and never re-checks roles or permissions itself.
3. Deny-by-default is automatic: a route registered with a permission rejects `401`
   (no/invalid session) and `403 forbidden` ("insufficient permissions") for roles the
   matrix does not grant. Add middleware tests for the new route following
   `backend/internal/httpapi/authz_test.go` (granted, denied, unauthenticated).

### Adding a new permission

1. Add the identifier to `authz` (the `<resource>.<action>` scheme is part of the API
   contract, it appears in `/auth/me`) and to the `Permissions` catalog.
2. Grant it to roles in `rolePermissions` — the single policy location. Nothing outside
   `authz` may encode the matrix.
3. Extend the matrix tests in `backend/internal/authz/authz_test.go`; they assert the
   exact catalog and every role's permission set, so an accidental grant fails CI.
4. If the permission is user-visible, surface it through the role matrix documentation in
   docs/SECURITY.md and the permissions table in docs/API.md.

Never accept role or permission values from request bodies, query strings or headers;
authorization reads the authenticated identity only.

### Testing roles locally

Bootstrap creates the `admin` account. To exercise `operator` or `viewer`, insert a user
directly (no role API exists by design) or temporarily bootstrap an empty database and
update `users.role` in the SQLite file. Roles take effect on the next request; no cache
exists.

## Testing
Prefer unit tests for domain/application logic, integration tests for SSH/database behavior, frontend component tests for important UI behavior, and end-to-end tests for critical workflows.

Integration tests should use a disposable containerized SSH server rather than a real production server.

Keep functions focused and use explicit interfaces around external systems. Do not over-engineer abstractions before a concrete need exists.

## Versioning
The canonical version is the repository-root `VERSION` file. It is injected into the Go
binary at build time and exposed at `GET /api/v1/version`. `frontend/package.json` and the
latest `CHANGELOG.md` entry must match it (`scripts/check-version.sh`, also run in CI).

Every repository-changing task updates the version and CHANGELOG.
