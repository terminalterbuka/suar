# Suar Architecture

```text
Browser
  |
  | HTTPS / WebSocket
  v
Suar
  +-- HTTP API
  +-- WebSocket handlers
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
Use-case orchestration such as AddServer, TestServerConnection, DetectCapabilities, CreateTerminalSession and CollectMetrics.

### Domain
Core models and rules such as Server, Group, Credential, Capability, Job and AuditEvent.

### Infrastructure
SSH, SFTP, database, encryption and runtime detection implementations.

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

## Implementation status (v0.1.2)
Implemented foundation, mapped to the layers above:

- Transport: `backend/internal/httpapi` — Go `net/http` router (no framework), thin handlers,
  recover/logging/security-header middleware, SPA static serving with `index.html` fallback.
- Application: `backend/internal/health` — health-check use case over `Pinger` interfaces.
- Infrastructure: `backend/internal/database` — SQLite via pure-Go `modernc.org/sqlite`
  (no CGO, static binary), embedded forward-only migrations; `backend/internal/config`.
- Frontend: SvelteKit SPA (`adapter-static`, `ssr = false`) built to static files and served
  by the backend from the same origin, so no CORS configuration is needed. It reaches the
  backend only through `frontend/src/lib/api`.

One process, one container, one SQLite file. SSH/SFTP, metrics, jobs, alerts and audit
subsystems are not yet implemented.
