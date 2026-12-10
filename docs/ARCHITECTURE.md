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
PostgreSQL
  |
  v
Managed Linux Servers
```

## Backend layers

### Transport
HTTP/WebSocket handlers. Request parsing, authentication context, validation and response formatting. No business logic.

### Application
Use-case orchestration such as AddServer, TestServerConnection, DetectCapabilities, CreateTerminalSession, CollectMetrics, OrganizationService (group/tag mutation plus audit in one transaction) and the Phase 4 monitoring Runner (fixed-command collector execution with typed failure classification). Authentication lives here as a service: credential verification, session issue/validate/revoke and bootstrap. Authorization policy lives beside it (`backend/internal/authz`): a centralized permission catalog and the role-to-permission matrix, consulted by the HTTP middleware rather than by handlers.

### Domain
Core models and rules such as Server, Group, Credential, Capability, Job and AuditEvent. Users, roles, permissions and sessions are domain models too.

### Infrastructure
SSH, SFTP, database, encryption and runtime detection implementations. The auth store (users and sessions in PostgreSQL) and the process-local login rate limiter are infrastructure.

## SSH subsystem
Separate interactive PTY sessions, non-interactive command execution and SFTP operations. Do not expose raw SSH clients throughout the application. Use interfaces for testing.

## Metrics
`Scheduler -> Collector -> SSH command -> Parser -> Metric -> Storage`

Metrics collection is independent from dashboard requests. The scheduler is a
single producer goroutine started by `monitoringRuntime.StartMonitoring` after
the fixed worker pool is ready. Its first tick is immediate, then it polls
every `SUAR_MONITORING_INTERVAL` (default 60s) with `±SUAR_MONITORING_JITTER_PERCENT`
(default ±10%). Each tick enumerates servers incrementally with
`Store.ListAfter`, skips servers with an active job (at most one job per
server), and enqueues bounded scheduled work into a separate reservation
bucket. Scheduled jobs persist the latest snapshot per server through the same
worker path as on-demand refreshes, but do not write per-job audit events.
On-demand refreshes keep their own bucket, cooldown and audit semantics.
ADR-012 records the activation contract.

## Capability detection
Detect OS, architecture, init system, systemd, Docker, Podman, SFTP, journalctl and rpm-ostree where applicable.

## WebSocket
Use for terminal streams, live logs, job output and future live metric streams.

## Database
PostgreSQL (16+) is the application database, accessed via Go's `database/sql` with the pure-Go `github.com/jackc/pgx/v5/stdlib` driver (`CGO_ENABLED=0`). Schema migrations serialize concurrent startups per schema using `pg_advisory_lock`.

## Deployment
Container-first. Preferred workflow: `podman compose up -d`; Docker Compose must remain compatible. Host should not need Go, Node.js, npm or app-specific packages.

## Implementation status (v0.4.1 released; v0.5.0 implemented, unreleased until a release is authorized and tagged)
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
  `OrganizationService` owns group/tag mutation transactions, no-op detection and
  audit insertion through `audit.Store.InsertTx`; store methods accept `*sql.Tx`
  and never commit or roll back a caller transaction. `MonitorRequest` performs
  pre-Dial prerequisite checks and returns typed prerequisite failures.
  `backend/internal/monitoring` implements the collector runner, fixed command
  allowlist, bounded parsers and typed failure classification. It depends only on
  the neutral contracts in `internal/server` and never imports `internal/ssh`.
  `backend/internal/ssh` provides `ssh.Monitor`, an implementation of those
  contracts with a separate connection but the same vault and host-key trust.
- Domain: `backend/internal/server` domain models (`Server` keeps credential
  ciphertext in memory; HTTP DTOs structurally omit it).
- Infrastructure: `backend/internal/database` — PostgreSQL via pure-Go
  `github.com/jackc/pgx/v5/stdlib` (no CGO, static binary), `pg_advisory_lock`-serialized
  embedded forward-only migrations (0001 baseline, 0002 authentication,
  0003 servers/capabilities, 0004 audit events, 0005 fleet organization and
  monitoring snapshots) using `BIGINT GENERATED BY DEFAULT AS IDENTITY`,
  `TIMESTAMPTZ`, `BOOLEAN`, and `JSONB`; `backend/internal/config` including
  database DSN/pool configuration (`SUAR_DATABASE_URL`, `SUAR_DATABASE_URL_FILE`,
  `SUAR_DATABASE_MAX_*`), session TTL, cookie Secure mode, the `SUAR_SSH_*_TIMEOUT`
  budgets and the `SUAR_MONITORING_*` collection budgets.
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

One Suar application container backed by PostgreSQL. Authorization is enforced server-side;
the shell shows the signed-in user's role and permissions feed navigation.
The interactive terminal (v0.4.0) is a WebSocket PTY with a strict audited
lifecycle (ADR-011). SSH connectivity (dial, auth, host-key trust, read-only
capability detection) is via `backend/internal/ssh`. Monitoring collection,
scheduled polling and snapshot persistence are implemented but unreleased;
alerts, audit UI, SFTP and background-log streaming are still future work.

Gate 5 adds a read model for fleet and server overviews. `internal/server/fleet.go`
owns the query/domain types and the single `FreshnessOf` classification;
`fleet_store.go` owns bounded SQL (no ciphertext columns, `EXISTS` membership,
one shared predicate for count/summary/rows); `fleet_service.go` owns the
bounded read transaction and clock; `internal/httpapi/fleet.go` only parses
parameters and projects DTOs. Health and freshness stay independent dimensions.

Phase 6 consumes that read model with a Fleet Overview route (`/`) and a Server
Detail route (`/servers/{id}`). The frontend keeps transport in
`src/lib/api/client.ts`, pure presentation helpers in `src/lib/fleet/format.ts`,
and monitoring lifecycle state in `src/lib/monitoring/`. Fleet and monitoring
data are loaded through independent domains with their own generation guards;
an accepted refresh is a POST that schedules one bounded GET reload, never a
job-status poll. Connectivity (`status`), monitoring health (`health`) and
snapshot freshness (`freshness`) stay separate in the UI. The shell and Fleet
components use semantic navigation, labelled status indicators, a polite live
summary, and reduced-motion CSS; mobile rows keep connectivity and last-check
information visible inside the server cell rather than hiding those columns.

Production startup builds the monitoring runtime, then starts workers before
the scheduler so no scheduled job can be enqueued before a consumer exists.
Shutdown reverses this: monitoring shutdown begins and new refreshes are
rejected, the scheduler context is canceled and the producer is joined, HTTP
handlers drain, reservations are awaited, the job queue is closed, workers are
drained within `SUAR_SHUTDOWN_TIMEOUT`, terminals are stopped, and the database
is closed last. If any wait exceeds its budget the database is intentionally
left unclosed. With `SUAR_MONITORING_ENABLED=false`, no scheduler, workers or
refresh routes are constructed.
