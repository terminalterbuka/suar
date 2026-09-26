# Suar API Contract

Base path: `/api/v1`

JSON is the default REST representation.

## Implemented (v0.1.2)

### `GET /api/v1/health`
Unauthenticated. `200` when healthy, `503` when any check fails. Error details are logged
server-side, never returned.
```json
{"status":"ok","checks":{"database":{"status":"ok"}},"time":"2026-09-26T06:58:07Z"}
```

### `GET /api/v1/version`
Unauthenticated build information.
```json
{"name":"Suar","version":"0.1.2","commit":"abc1234","buildDate":"2026-09-26T06:56:23Z","goVersion":"go1.27.1"}
```

### Errors
All API errors use a stable envelope. Unknown `/api/*` routes return `404 not_found`;
panics return `500 internal_error` without stack traces.
```json
{"error":{"code":"not_found","message":"resource not found"}}
```

API responses carry `Cache-Control: no-store`. All responses carry `X-Content-Type-Options`,
`X-Frame-Options`, `Referrer-Policy` and `Cross-Origin-Opener-Policy` headers.

## Planned

## Authentication
```text
POST /api/v1/auth/login
POST /api/v1/auth/logout
GET  /api/v1/auth/me
```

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
