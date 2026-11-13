# Changelog

## [v0.2.1] — RBAC Enforcement

Centralized, backend-enforced role-based access control on top of the v0.2.0
authentication core. No database migration: permissions are application policy
over the existing `users.role` column.

### Added
- Permission catalog in the new `backend/internal/authz` package:
  `servers.read`, `servers.create`, `servers.update`, `servers.delete`,
  `servers.connect`, `users.manage`, `settings.manage`. Identifiers are part
  of the API contract; defining a permission does not implement its feature.
- Role-to-permission matrix held in one place as the current product policy:
  admin has all catalog permissions; operator has `servers.read`, `servers.create`,
  `servers.update` and `servers.connect`; viewer has `servers.read` only.
  Deny-by-default in both directions: unknown roles hold no permissions and
  unknown permissions are denied even to admin.
- `requirePermission` middleware composing `requireAuth` with the permission
  check: `401 unauthorized` without a valid session, `403 forbidden`
  ("insufficient permissions") for authenticated roles without the grant.
  The decision reads the role exclusively from the authenticated identity;
  client-supplied role or permission values are never consulted. No production
  endpoint carries a permission yet; the first Server Management routes (v0.3.0)
  register with it.
- `GET /auth/me` now returns the identity plus the effective `permissions`
  array, computed server-side from the current role on every request
  (backward-compatible: existing fields unchanged; the login response is
  unchanged).
- Frontend: effective permissions arrive with `/auth/me` as in-memory display
  state, consumed through the fail-closed `hasPermission` helper
  (`src/lib/auth/permissions.ts`). Nothing is persisted to browser storage and
  the role matrix is not duplicated in frontend code; the UI itself is
  unchanged in this milestone.
- Tests: catalog integrity and the complete role matrix including unknown
  roles/permissions (authz); middleware grant/deny, 401 vs 403 distinction,
  unknown-role denial and client-input immunity on an isolated route fixture,
  `/auth/me` permissions for every role (httpapi); permission helper and the
  route guard's in-memory-only permission state (Vitest).
- Docs: SECURITY (RBAC model), API (`/auth/me` response, 401 vs 403,
  permission table), ARCHITECTURE, DATABASE, DEVELOPMENT (how to add
  permission-protected endpoints and new permissions), ROADMAP; ADR-009
  records the centralized matrix decision.

### Security
- Authorization is enforced by the backend only; frontend checks merely hide
  controls and cannot bypass the API.
- Roles resolve to permissions on every request; there is no permission cache
  and no per-user permission storage.
- Authentication, CSRF, session handling and rate limiting are unchanged from
  v0.2.0; container hardening is unchanged.

## [v0.2.0] — Authentication Core

First functional authentication layer: username/password login with
server-side sessions, protected API endpoints, and a login-gated frontend.

### Added
- `users` and `sessions` tables via new migration `0002_authentication`:
  unique case-insensitive usernames, roles (`admin`, `operator`, `viewer`)
  validated by a CHECK constraint, Argon2id password hashes, and session rows
  keyed by SHA-256 token hash with `ON DELETE CASCADE` user foreign keys and
  an expiry index.
- Argon2id password hashing (PHC string format, OWASP-recommended parameters
  m=19 MiB / t=2 / p=1) via `golang.org/x/crypto/argon2`; no custom
  cryptography.
- First-run administrator bootstrap from `SUAR_BOOTSTRAP_ADMIN_USERNAME` and
  `SUAR_BOOTSTRAP_ADMIN_PASSWORD`: created only when the database has no
  users, never overwritten afterwards, never logged, and startup fails with
  an actionable error when no administrator can be created. Concurrent or
  repeated startups are safe (single immediate transaction re-checking the
  user count).
- Persistent server-side sessions in SQLite: 256-bit tokens from
  `crypto/rand`, only SHA-256 hashes stored, absolute expiry
  (`SUAR_SESSION_TTL`, default 24h), hourly expired-session purge, session
  deletion on logout.
- Authentication API under `/api/v1`: `POST /auth/login`, `POST /auth/logout`,
  `GET /auth/me` with the stable error envelope and generic
  `invalid_credentials` failures that do not reveal username existence.
- `requireAuth` middleware resolving the `suar_session` HttpOnly,
  SameSite=Lax, Path=/ cookie and attaching the identity to the request
  context; `Secure` defaults to true in production (override with
  `SUAR_COOKIE_SECURE`).
- CSRF mitigation for state-changing API requests: JSON-only bodies plus an
  Origin/Host check (`403` on mismatch) alongside SameSite cookies.
- Process-local login rate limiting: 10 failed attempts per client IP per
  5-minute window (429 `rate_limited`), reset on success; identical failure
  latency for unknown usernames.
- Frontend: login page with accessible labels, validation, loading, failure
  and expired-session states; route-group application shell guarded by
  `GET /auth/me` (401 redirects to login); username, role and sign-out in the
  sidebar and mobile header; session-expiry redirects.
- Tests: password hashing/verification, bootstrap (including concurrency),
  user/session persistence and cascade, login/logout/me endpoints, middleware,
  origin check, rate limiting, secret-leak checks (Go); login/logout/me client
  calls, login form rendering/validation/submission/loading/failure states,
  shell identity + logout, 401 handling (Vitest/jsdom).
- Docs: API, DATABASE, SECURITY, DEVELOPMENT, DEPLOYMENT, ARCHITECTURE and
  ROADMAP updated; ADR-008 records the session/CSRF/rate-limit decisions.

### Security
- Passwords are never stored or logged in plaintext; password hashes and
  session tokens never appear in API responses or logs.
- The session cookie is `HttpOnly`; `Secure` is true in production by default.
- Bootstrap credentials are read from the environment only and must be
  protected by the operator (see docs/DEPLOYMENT.md).
- Compose hardening (read-only root filesystem, dropped capabilities,
  `no-new-privileges`, localhost binding) is unchanged.
- Full RBAC permission enforcement is deferred to the next milestone;
  roles are persisted and validated only.

## [v0.1.2] — Project Rename: OpsBeacon → Suar

Maintenance release. No functional feature changes; Phase 0 behaviour is unchanged.

### Changed
- Project renamed from **OpsBeacon** to **Suar** (tagline unchanged: *Observe. Access. Operate.*).
- Binary/CLI renamed from `opsbeacon` to `suar` (`suar serve`, `suar healthcheck`, `suar version`);
  entrypoint moved from `backend/cmd/opsbeacon` to `backend/cmd/suar`.
- Go module renamed from `opsbeacon` to `suar`; imports and `-ldflags` paths updated.
- Environment namespace renamed from `OPSBEACON_*` to `SUAR_*` (no compatibility aliases;
  the project was never released). Frontend dev proxy variable is now `SUAR_API_URL`.
- Default SQLite file renamed from `opsbeacon.db` to `suar.db` (`/data/suar.db` in the image).
- Container image renamed to `localhost/suar`; compose project `suar`, service `suar`,
  volume `suar-data`. All container hardening settings are unchanged.
- `/api/v1/version` now reports `"name": "Suar"`; UI title, sidebar and dashboard text say Suar.
- Frontend package renamed to `suar-frontend`.
- Documentation, ADRs, CLAUDE.md, scripts and CI updated to the new identity; product
  description aligned across README, CLAUDE.md and docs/PRODUCT.md.

### Added
- ADR-007 recording the project name, its meaning, and Suar's independence from Lightkeeper.

## [v0.1.1] — Phase 0: Foundation Implementation

Version rationale: the roadmap assigns the foundation to v0.1.x, so Phase 0 is recorded as
v0.1.1 rather than a new minor milestone (v0.2.x is reserved for server management).

### Added
- Repository structure: `backend/`, `frontend/`, `scripts/`, root `VERSION` as the canonical version.
- Go backend (`backend/`, Go 1.27) with `serve`, `healthcheck` and `version` commands and graceful shutdown.
- Environment configuration (`OPSBEACON_*`) with validation that reports every invalid variable.
- SQLite foundation using the pure-Go `modernc.org/sqlite` driver (WAL, foreign keys, busy timeout).
- Embedded, versioned, forward-only migration runner (`schema_migrations`), transactional per
  migration, refusing databases newer than the binary; baseline migration `0001_baseline` (`app_settings`).
- REST API boundary under `/api/v1`: `GET /api/v1/health` (200/503, no internal error details),
  `GET /api/v1/version` (version, commit, build date, Go version), stable JSON error envelope,
  JSON 404 for unknown API routes.
- HTTP middleware: panic recovery without stack-trace leakage, request logging (method, path,
  status, duration only), security headers.
- SPA static serving with client-route fallback and immutable-asset caching.
- SvelteKit + TypeScript frontend (Svelte 5, `adapter-static`) with Tailwind CSS v4 and
  shadcn-svelte (button, card, badge); application shell with sidebar navigation, version
  display, and a dashboard showing service health and build info.
- Typed frontend API client (`src/lib/api`) with `ApiError` mapping.
- Multi-stage `Dockerfile` producing a ~15 MB distroless, non-root image with built-in health probe.
- `compose.yaml` for `podman compose` / `docker compose`: named data volume, localhost-only
  port binding, read-only root filesystem, dropped capabilities, `no-new-privileges`, health check.
- Scripts: `scripts/check.sh` (runs tools locally or in containers), `scripts/check-version.sh`,
  `scripts/build-image.sh` (Podman/Docker runtime selection).
- GitHub Actions CI: version consistency, backend (gofmt, vet, race tests, build), frontend
  (check, test, build), container image build.
- Tests: config, database/migrations, health service, HTTP API and SPA serving (Go);
  API client (Vitest).
- Docs: root README; DEVELOPMENT, DEPLOYMENT, API and ARCHITECTURE updated for the implementation.

### Security
- No authentication yet: only the public health and version endpoints exist. The compose file
  binds to `127.0.0.1` by default.
- Logs exclude query strings, headers and bodies; configuration logging is limited to non-secret fields.

## [v0.1.0] — Foundation Baseline

### Added
- Initial OpsBeacon product definition.
- Web-first architecture.
- Go backend decision.
- SvelteKit + TypeScript frontend decision.
- Agentless SSH/SFTP architecture.
- SQLite-first persistence strategy.
- Docker/Podman deployment strategy.
- Security and RBAC baseline.
- Initial roadmap.
- Claude Code project instructions.

### Status
Foundation specification established. Implementation has not yet begun.
