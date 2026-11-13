# Suar Security Model

Suar is a high-trust infrastructure application. A compromise may expose access to multiple managed servers.

## Authentication
Username/password authentication with persistent server-side sessions (v0.2.0).

### Password hashing
Argon2id via the maintained `golang.org/x/crypto/argon2` package, PHC string
format, parameters m=19 MiB, t=2, p=1 (OWASP storage guidance), 16-byte random
salt, 32-byte key. Verification is constant time. No custom cryptography.
The minimum password length is 8; composition rules are deliberately absent.

### Sessions
- Tokens are 256 bits from `crypto/rand` (base64url). The database stores
  only SHA-256 hex of the token; a database leak cannot yield usable cookies.
- Absolute expiry via `SUAR_SESSION_TTL` (default 24h, capped at 30 days).
  Expired sessions are rejected and purged by an hourly cleanup pass.
- Logout deletes the server-side session and clears the cookie.
- The cookie is `HttpOnly`, `SameSite=Lax`, `Path=/`; `Secure` defaults to
  true in production and false in development (`SUAR_COOKIE_SECURE`
  overrides both). Plain-HTTP production deployments must set
  `SUAR_COOKIE_SECURE=false`; browsers may otherwise drop the cookie.

### CSRF
Session cookies plus a SameSite policy alone are treated as insufficient for
state-changing requests. Login and logout also require same-origin requests:
a request carrying an `Origin` header whose host does not match the request
`Host` is rejected with `403`. JSON-only request bodies provide a second
barrier (simple cross-site form posts cannot send `application/json`).

### Login rate limiting
Failed login attempts are counted per client IP in a fixed 5-minute window;
10 failures trigger `429` responses before credentials are evaluated, and a
successful login resets the counter. The limiter is process-local: it is
correct for the current single-instance, single-process architecture, but
multi-instance deployments would each keep their own counters and need a
shared limiter (a reason to keep the login service small). Deployments behind
a reverse proxy currently see the proxy's address as the client IP; XFF is
deliberately not trusted because it is client-spoofable.

### First-run bootstrap
The initial administrator is created from `SUAR_BOOTSTRAP_ADMIN_USERNAME`
and `SUAR_BOOTSTRAP_ADMIN_PASSWORD` only while the database has no users.
Startup fails with an actionable error when an empty database has no usable
bootstrap configuration; existing credentials are never overwritten when the
variables change. There is no default username/password. Credentials must be
protected like secrets: they are read from the environment once at startup,
never logged, and should not appear in shell history, process listings
(prefer container secrets/env files over `docker run -e` on a shared host),
commit history or logs.

### User enumeration resistance
Failed logins always return the same generic `invalid_credentials` response
and burn one Argon2id evaluation even for unknown usernames, so responses
and timing do not reveal whether a username exists. Rate-limit behaviour is
keyed to the client, not the username.

## Authorization (v0.2.1)

Role-based access control is centralized in `backend/internal/authz` and enforced by
the backend only; the frontend never decides authorization.

### Permission catalog
Permissions use a `<resource>.<action>` identifier scheme and are part of the API
contract (they appear in `/auth/me` responses):

`servers.read`, `servers.create`, `servers.update`, `servers.delete`,
`servers.connect`, `users.manage`, `settings.manage`.

The catalog is written for the roadmap ahead: defining a permission does not mean
its feature exists. A permission only has effect once an endpoint is registered
with it.

### Role matrix
The current product policy, held in one place (`authz.rolePermissions`):

| Permission | admin | operator | viewer |
|---|---|---|---|
| `servers.read` | Allow | Allow | Allow |
| `servers.create` | Allow | Allow | Deny |
| `servers.update` | Allow | Allow | Deny |
| `servers.delete` | Allow | Deny | Deny |
| `servers.connect` | Allow | Allow | Deny |
| `users.manage` | Allow | Deny | Deny |
| `settings.manage` | Allow | Deny | Deny |

### Rules
- **Deny by default, in both directions.** A role outside the supported set
  (`admin`, `operator`, `viewer`) holds no permissions, and a permission outside
  the catalog is denied even for `admin`. There is no permissive fallback.
- **Authentication and authorization are distinct.** Session validation lives in
  `requireAuth` (`401 unauthorized`); the permission check (`403 forbidden`,
  "insufficient permissions") reads the role exclusively from the authenticated
  identity in the request context. Role or permission values sent by the client
  (body, query, headers) are never consulted.
- Roles resolve to permissions on every request from the user's stored role;
  there is no permission cache and no per-user permission list. Role changes
  take effect on the next request.
- The frontend receives the effective permission list from `GET /auth/me` and
  treats it as display state: it lives in memory only, is never written to
  browser storage, and is never sent back to the API. Frontend checks merely
  hide controls; the API rejects unauthorized requests regardless.
- No business endpoints carry a permission yet (Server Management arrives in
  v0.3.0). `requirePermission` is the reusable gate those routes will register
  with, and its behaviour is proven by route-fixture tests.

### User management
There is no user administration API or role-editing endpoint in v0.2.1. Accounts
exist only through first-run bootstrap; role changes require direct database
access by the operator (documented in docs/DEVELOPMENT.md as it applies).

## Credentials
Support SSH private keys and SSH passwords. Secrets must be encrypted at rest, never logged, never unnecessarily returned by APIs, and never committed to Git.

## Host Keys
Never silently disable SSH host key verification. Unknown keys require an explicit trust flow.

## Terminal
Authorize the target server, bind sessions to the authenticated user, clean up on disconnect, enforce reasonable limits, and do not log terminal contents by default.

## Dangerous operations
Reboot, shutdown, service stop/restart, container removal and file deletion should have explicit confirmation where appropriate.

## Audit
Important actions record actor, action, target, timestamp and outcome. Never store secrets in audit metadata.

## Logging
Never log passwords, private keys, session cookies or authentication tokens.
The request log records method, path, status and duration only. Bootstrap
credentials live outside `Config`'s log representation entirely.

## Web
Production must support HTTPS. WebSocket endpoints require authentication and authorization.

## Security review trigger
Features involving credentials, arbitrary command execution, file modification, privilege changes or authentication require explicit security review in the implementation report.
