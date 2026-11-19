# Suar Architecture

```text
Browser
  |
  | HTTPS / WebSocket
  v
Suar
  +-- HTTP API
  +-- WebSocket handlers
  +-- Authentication (sessions, roles)
  +-- Application services
  +-- SSH manager
  +-- SFTP manager
  +-- Metrics collector
  +-- Job scheduler
  +-- Alert engine
  +-- Audit service
  +-- Repository layer
  |
  v
SQLite / PostgreSQL
  |
  v
Managed Linux Servers
```

## Backend layers

### Transport
HTTP/WebSocket handlers. Request parsing, authentication context, validation and response formatting. No business logic.

### Application
Use-case orchestration such as AddServer, TestServerConnection, DetectCapabilities, CreateTerminalSession and CollectMetrics. Authentication lives here as a service: credential verification, session issue/validate/revoke and bootstrap. Authorization policy lives beside it (`backend/internal/authz`): a centralized permission catalog and the role-to-permission matrix, consulted by the HTTP middleware rather than by handlers.

### Domain
Core models and rules such as Server, Group, Credential, Capability, Job and AuditEvent. Users, roles, permissions and sessions are domain models too.

### Infrastructure
SSH, SFTP, database, encryption and runtime detection implementations. The auth store (users and sessions in SQLite) and the process-local login rate limiter are infrastructure.

## SSH subsystem
Separate interactive PTY sessions, non-interactive command execution and SFTP operations. Do not expose raw SSH clients throughout the application. Use interfaces for testing.

## Metrics
`Scheduler -> Collector -> SSH command -> Parser -> Metric -> Storage`

Metrics collection is independent from dashboard requests.

## Capability detection
Detect OS, architecture, init system, systemd, Docker, Podman, SFTP, journalctl and rpm-ostree where applicable.

## WebSocket
Use for terminal streams, live logs, job output and future live metric streams.

## Database
SQLite is the MVP database. Avoid SQLite-specific assumptions where practical so PostgreSQL can be introduced later.

## Deployment
Container-first. Preferred workflow: `podman compose up -d`; Docker Compose must remain compatible. Host should not need Go, Node.js, npm or app-specific packages.

## Implementation status (v0.4.1)
Implemented foundation, authentication core, RBAC enforcement and server management, mapped to the layers above:

- Transport: `backend/internal/httpapi` — Go `net/http` router (no framework), thin handlers,
  recover/logging/security-header middleware, SPA static serving with `index.html` fallback.
  Auth endpoints (login, logout, current user), `requireAuth` middleware (401), an
  Origin-check CSRF guard for unsafe methods on the whole API, and `requirePermission`
  (403) as the authorization gate — every server route registers with it since v0.3.0.
- Application: `backend/internal/health` — health-check use case over `Pinger` interfaces.
  `backend/internal/auth` — Argon2id password hashing, session service
  (issue/validate/revoke/cleanup), first-run admin bootstrap from environment variables and
  a per-IP login rate limiter (process-local fixed window).
  `backend/internal/authz` — the permission catalog (`servers.*`, `users.manage`,
  `settings.manage`) and role matrix; `HasPermission` and `PermissionsForRole` are
  deny-by-default in both directions (unknown roles hold nothing, unknown permissions
  are denied).
  `backend/internal/server` — server inventory service: transactional create-with-
  credential, PATCH rules (an `auth_method` change requires a new matching credential),
  credential status and the host-key trust orchestration. It depends on `Scanner`/
  `Connector`/`Vault` interfaces, not on SSH or crypto; the package is ssh-free.
- Domain: `backend/internal/server` domain models (`Server` keeps credential
  ciphertext in memory; HTTP DTOs structurally omit it).
- Infrastructure: `backend/internal/database` — SQLite via pure-Go `modernc.org/sqlite`
  (no CGO, static binary), embedded forward-only migrations (0001 foundation,
  0002 users/sessions, 0003 servers/capabilities); `backend/internal/config` including
  session TTL, cookie Secure mode and the `SUAR_SSH_*_TIMEOUT` budgets.
  `backend/internal/vault` — AES-256-GCM credential encryption with AAD bound to the
  server ID and key loading from env/secret file (`LoadKey` soft-fails when no key is
  configured). `backend/internal/ssh` — connectivity manager: one overall connect
  budget (dial + handshake + auth), per-command budgets, strict host-key verification,
  sequential read-only capability detection. It imports `internal/server` to implement
  the Scanner/Connector interfaces; the dependency direction is one-way.
- Frontend: SvelteKit SPA (`adapter-static`, `ssr = false`) built to static files and served
  by the backend from the same origin, so no CORS configuration is needed. It reaches the
  backend only through `frontend/src/lib/api`. Auth-gated route group with a login page;
  401 responses redirect to `/login`; no tokens or passwords in browser storage — the
  HttpOnly session cookie is the only credential the browser holds. The effective
  permission list from `/auth/me` is in-memory display state consumed through a
  fail-closed helper (`src/lib/auth/permissions.ts`); the UI does not re-implement the
  role matrix. Server pages (list, registration, detail, edit) gate controls through
  the same helper; credential and host-key workflows drive the backend's explicit
  trust flow and never hold plaintext beyond a submit.

One process, one container, one SQLite file. Authorization is enforced server-side;
the shell shows the signed-in user's role and permissions feed navigation.
The interactive terminal (v0.4.0) is a WebSocket PTY with a strict audited
lifecycle (ADR-011). Metrics, jobs, alerts, audit UI, SFTP and background-log
streaming are not yet implemented; SSH connectivity (dial, auth, host-key trust,
read-only capability detection) is, via `backend/internal/ssh`.
