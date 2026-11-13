# Suar API Contract

Base path: `/api/v1`

JSON is the default REST representation.

## Implemented (v0.2.1)

### `GET /api/v1/health`
Unauthenticated. `200` when healthy, `503` when any check fails. Error details are logged
server-side, never returned.
```json
{"status":"ok","checks":{"database":{"status":"ok"}},"time":"2026-09-26T06:58:07Z"}
```

### `GET /api/v1/version`
Unauthenticated build information.
```json
{"name":"Suar","version":"0.2.1","commit":"abc1234","buildDate":"2026-09-26T06:56:23Z","goVersion":"go1.27.1"}
```

### `POST /api/v1/auth/login`
Unauthenticated. Authenticates a username/password pair, creates a server-side
session and sets the `suar_session` cookie (`HttpOnly`, `SameSite=Lax`,
`Path=/`, `Secure` in production; lifetime equals `SUAR_SESSION_TTL`).
Repeated failures are rate limited per client IP; throttled requests return
`429 rate_limited` before credentials are checked.
```json
{"username":"admin","password":"…"}
```
```json
{"id":1,"username":"admin","role":"admin","createdAt":"2026-11-14T09:00:00Z"}
```
Failures: `400 invalid_request` (malformed or missing fields),
`401 invalid_credentials` (generic message; the same response for an unknown
username and a wrong password), `429 rate_limited`.

### `POST /api/v1/auth/logout`
Requires a valid session. Deletes the server-side session and clears the cookie.
```json
{"ok":true}
```
Failures: `401 unauthorized` when no valid session is presented.

### `GET /api/v1/auth/me`
Requires a valid session. Returns the authenticated identity plus the effective
permissions the backend computes from the user's current role on every request
(never a password hash or session token; never values supplied by the client).
Protected endpoints and future API routes use the same `requireAuth`
middleware; permission-protected routes add the `requirePermission` gate.
```json
{
  "id": 1,
  "username": "admin",
  "role": "admin",
  "createdAt": "2026-11-14T09:00:00Z",
  "permissions": [
    "servers.read",
    "servers.create",
    "servers.update",
    "servers.delete",
    "servers.connect",
    "users.manage",
    "settings.manage"
  ]
}
```
Failures: `401 unauthorized` for missing, unknown or expired sessions.

### Permissions
Permission identifiers use a `<resource>.<action>` scheme. Defining a
permission does not imply its feature exists yet; the current catalog:

| Permission | Meaning |
|---|---|
| `servers.read` | View registered servers and their details |
| `servers.create` | Register a new server |
| `servers.update` | Change server metadata or credentials |
| `servers.delete` | Remove a server |
| `servers.connect` | Open SSH/SFTP sessions to a server |
| `users.manage` | Create, modify or remove user accounts |
| `settings.manage` | Change application settings |

Roles resolve to permissions centrally (`backend/internal/authz`); see the role
matrix in docs/SECURITY.md. Unknown roles hold no permissions and unknown
permissions are always denied.

### Errors
All API errors use a stable envelope. Unknown `/api/*` routes return `404 not_found`;
panics return `500 internal_error` without stack traces. Cross-site state-changing
requests that declare a mismatching `Origin` are rejected with `403 forbidden`.
A request that authenticates but lacks the required permission is rejected with
`403 forbidden` ("insufficient permissions"): `401` means "who are you" and
`403` means "you may not do this". Future permission-protected endpoints return
the same authorization error.
```json
{"error":{"code":"not_found","message":"resource not found"}}
```

API responses carry `Cache-Control: no-store`. All responses carry `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy` and `Cross-Origin-Opener-Policy` headers.

## Planned

## Servers
```text
GET    /api/v1/servers
POST   /api/v1/servers
GET    /api/v1/servers/:id
PATCH  /api/v1/servers/:id
DELETE /api/v1/servers/:id
POST   /api/v1/servers/:id/test
GET    /api/v1/servers/:id/capabilities
GET    /api/v1/servers/:id/metrics
```

## Groups
```text
GET    /api/v1/groups
POST   /api/v1/groups
GET    /api/v1/groups/:id
PATCH  /api/v1/groups/:id
DELETE /api/v1/groups/:id
```

## Activity
`GET /api/v1/activity`

## WebSocket
```text
/ws/v1/terminal/:serverID
/ws/v1/logs/:serverID
/ws/v1/jobs/:jobID
```

Validate input, return stable errors, do not expose credentials, enforce authorization on every protected resource, and avoid production stack traces.
