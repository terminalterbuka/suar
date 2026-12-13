# Suar API Contract

Base path: `/api/v1`

JSON is the default REST representation.

## Implemented (v0.4.0)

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
Requires a valid session. Deletes the server-side session, kills and fully
reaps every interactive terminal session opened with it (close code `4005`),
then clears the cookie. The response arrives only after all terminal
teardowns completed, so no terminal outlives the auth session it was opened
with.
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
| `logs.read` | Inspect read-only server logs (targets, snapshots, and live streams) |
| `files.read` | Browse directories, preview text files, and download files over SFTP |
| `files.write` | Upload, edit, create folders, rename/move, and delete files over SFTP |
| `alerts.read` | View alert overview, firing incidents, delivery history, rules, and channels |
| `alerts.manage` | Create/edit/delete alert rules and notification channels, send channel tests, and acknowledge incidents (`admin` only) |
| `audit.read` | Query and inspect recorded audit events (`admin` only) |
| `users.manage` | Create, modify, disable/enable, reset passwords, or revoke sessions for user accounts (`admin` only) |
| `ssh_keys.read` | List SSH vault keys, copy public keys, and view attached server metadata |
| `ssh_keys.manage` | Import, generate, edit, rotate, and delete SSH vault keys (`admin` only) |
| `settings.manage` | Change application settings |

Roles resolve to permissions centrally (`backend/internal/authz`); see the role
matrix in docs/SECURITY.md. Unknown roles hold no permissions and unknown
permissions are always denied.

### `GET /api/v1/servers`
Requires `servers.read`. Lists the inventory ordered by name. Responses carry
state only — never credential ciphertext or host-key material.
```json
{"servers":[
  {"id":1,"name":"web-01","hostname":"10.0.0.10","port":22,"username":"root",
   "authMethod":"password","credentialStatus":"ok","hostKeyStatus":"trusted",
   "hostKeyAddedAt":"2026-11-15T09:00:00Z","os":"Fedora Linux 42","kernel":"6.12.0",
   "architecture":"x86_64","remoteHostname":"srv1.internal","status":"reachable",
   "lastTestedAt":"2026-11-15T09:05:00Z","createdAt":"…","updatedAt":"…"}
]}
```
`credentialStatus` is `unset` (no credential stored), `ok` (stored and
decryptable) or `unavailable` (the vault key is missing or cannot decrypt).
`hostKeyStatus` is `untrusted` or `trusted`; a changed key appears in the
connectivity-test outcome, never by mutating this field automatically.

### `POST /api/v1/servers`
Requires `servers.create`. `authMethod` is required (`password` or `ssh_key`);
the credential is optional. Credential fields exist only in this request:
they are encrypted with AES-256-GCM (AAD bound to the server ID) and never
returned, logged or echoed.
```json
{"name":"web-01","hostname":"10.0.0.10","port":22,"username":"root",
 "authMethod":"password","credential":{"password":"…"}}
```
```json
{"credential":{"privateKeyPEM":"-----BEGIN OPENSSH PRIVATE KEY-----…",
               "passphrase":"…"}}
```
A credential must match `authMethod` (a password payload under `ssh_key` or
vice versa is `400 invalid_request`). Hostnames accept RFC 1123 names and
IPv4/IPv6 literals (bracketed IPv6 allowed); URLs, `host:port` mixtures and
pseudo-IPs are rejected; names are stored normalized (lowercase, canonical
IPs). Responses return `201` with the projection shown above
(`credentialStatus: "unset"` when no credential was supplied).

Failures: `400 invalid_request` (validation, method/credential mismatch),
`409 conflict` (duplicate `name`, case-insensitive, or duplicate
`hostname`/`port` pair), `503 key_unavailable` (credential supplied but the
vault key is not configured — inventory registration without a credential
still succeeds).

### `GET /api/v1/servers/{id}`
Requires `servers.read`. Same projection as the list. Failures: `404 not_found`.

### `PATCH /api/v1/servers/{id}`
Requires `servers.update`. Any subset of `name`, `hostname`, `port`,
`username`, `authMethod`, `credential`. Rules:
- Changing `authMethod` without a new credential is `400 invalid_request`
  (the stored credential would contradict the method).
- A new credential always re-encrypts and its payload type defines the
  effective method; an explicit `authMethod` contradicting the credential is
  `400 invalid_request`.
- Metadata-only changes keep the stored credential.

Failures: `400 invalid_request`, `404 not_found`, `409 conflict`,
`503 key_unavailable` (credential change with vault down; metadata-only
changes still work).

### `DELETE /api/v1/servers/{id}`
Requires `servers.delete`. Removes the server; capability rows cascade.
```json
{"ok":true}
```
Failures: `404 not_found`.

### `POST /api/v1/servers/{id}/scan`
Requires `servers.connect`. Capture-only host-key handshake: never
authenticates, never persists. On success returns the candidate key's
algorithm and SHA256 fingerprint for out-of-band verification.
```json
{"algorithm":"ssh-ed25519","sha256Fingerprint":"SHA256:…"}
```
Unreachable/timeout attempts return `200` with a reason
(`{"reason":"unreachable"}`, `{"reason":"timeout"}`); internal failures are
`500 internal_error`.

### `POST /api/v1/servers/{id}/host-key`
Requires `servers.update`. Trusts a host key. The body carries the
fingerprint the operator verified out-of-band; a fresh scan must match it,
and the stored key is the one received from the wire, never a client value.
```json
{"fingerprint":"SHA256:…"}
```
Returns the updated projection. Failures: `400 invalid_request` (missing
fingerprint), `409 conflict` (fresh scan does not match the confirmed
fingerprint), `503 scan_failed` (the fresh scan could not reach the host),
`404 not_found`.

### `DELETE /api/v1/servers/{id}/host-key`
Requires `servers.update`. Revokes trust; later tests fail with
`host_key_untrusted`. Returns the updated projection. Failures:
`404 not_found`.

### `POST /api/v1/servers/{id}/test`
Requires `servers.connect`. Runs a connectivity attempt (strict host-key
verification, authentication, then sequential capability detection) and
returns the outcome as `200` data — SSH results are outcomes, not errors.
```json
{"reachable":true,"reason":"connected","latencyMs":42,
 "system":{"os":"Fedora Linux 42","kernel":"6.12.0",
           "architecture":"x86_64","hostname":"srv1.internal"},
 "capabilities":[{"capability":"docker","available":true,
                  "version":"Docker version 27.3.1"}]}
```
Outcome reasons: `connected`, `auth_failed`, `credential_missing`,
`host_key_untrusted`, `host_key_changed` (with `storedFingerprint` and
`candidateFingerprint`), `unreachable`, `timeout`, `credential_rejected`
(stored credential material is not parseable). A changed host key never
authenticates and never mutates stored trust.
Failures: `404 not_found`, `503 key_unavailable` (credential stored but the
vault cannot decrypt it).

### `GET /api/v1/servers/{id}/capabilities`
Requires `servers.read`. Stored capability detection results.
```json
{"capabilities":[{"capability":"docker","available":true,
                  "version":"Docker version 27.3.1"},
                 {"capability":"sftp","available":true,"version":null}]}
```
Failures: `404 not_found`.

### `GET /api/v1/servers/{id}/terminal` (WebSocket)
Requires `servers.connect` plus an approved host key and an available
credential. Upgrades to a single interactive SSH session (ADR-011):
one WebSocket = one SSH session with one PTY; there is no resumable
reconnect — opening a new WebSocket starts a new session.

Since v0.4.1 the browser UI may open several independent tabs to this
endpoint; each tab is a separate WebSocket and therefore a separate SSH
session, reservation and audit pair. There is no batch endpoint and no
API change. When a limit is reached the upgrade is rejected before it
happens with `429 session_limit`; browsers surface that failure as a
WebSocket close without an HTTP body, so clients must show a generic
per-session error rather than a raw reason.

The upgrade pipeline is fixed: authentication → Origin gate →
`servers.connect` → server exists → host key trusted → credential
available → atomic reservation (limits) → audit open → upgrade → SSH
dial → PTY. Failures before the upgrade are HTTP statuses; after it the
WebSocket closes with a semantic code:

| Close code | Meaning |
|---|---|
| `4000` | Session ended (remote shell exited) |
| `4001` | Session limit reached (per user / per server / global) |
| `4002` | Credential missing or unusable |
| `4003` | Host key not trusted |
| `4004` | Host key changed since the session opened |
| `4005` | Auth session revoked (e.g. logout) |
| `4006` | Idle timeout (only meaningful input resets it) |
| `4007` | Maximum session lifetime reached |
| `4008` | SSH connection failed |
| `4009` | Suar is shutting down |

HTTP failures: `401 unauthorized`, `403 forbidden` (permission, or
`origin_unconfigured` when `SUAR_TRUSTED_ORIGIN` is not set in
production), `404 not_found`, `409 host_key_untrusted` /
`credential_missing`, `429 session_limit`, `503 service_unavailable`
(audit-open failure or vault unavailable).

**Frames.** Binary frames carry raw terminal output toward the client
only. Text frames carry JSON control messages in both directions:

Client → server:
```json
{"type":"input","data":"ls\n"}
{"type":"resize","cols":100,"rows":30}
{"type":"ping"}
```

Server → client:
```json
{"type":"exit","status":0}
{"type":"closed"}
{"type":"error","message":"pty_failed"}
{"type":"pong"}
```

Client frames are capped at 8 KiB; unknown types are ignored for forward
compatibility. Terminal input/output, credentials and tokens never
appear in audit records or logs, and there is no arbitrary-command REST
API.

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

## Implemented (v0.5.0 Phase 3)

### Server groups
Authorization: reads require `servers.read`; mutations require `servers.organize`.

```text
GET    /api/v1/server-groups
POST   /api/v1/server-groups
GET    /api/v1/server-groups/{id}
PATCH  /api/v1/server-groups/{id}
DELETE /api/v1/server-groups/{id}
GET    /api/v1/server-groups/{id}/servers
PUT    /api/v1/server-groups/{id}/servers
```

Create request:
```json
{"name":"production","description":"Production hosts"}
```

Membership replacement request:
```json
{"serverIds":[1,2,3]}
```

Empty arrays clear membership. Duplicate and non-positive IDs are rejected with
`400 invalid_request`. Replacement is atomic and audit-fail-closed.

### Server tags
Reads require `servers.read`; mutations require `servers.organize`.

```text
GET    /api/v1/server-tags
POST   /api/v1/server-tags
GET    /api/v1/server-tags/{id}
PATCH  /api/v1/server-tags/{id}
DELETE /api/v1/server-tags/{id}
GET    /api/v1/server-tags/{id}/servers
```

Tag name requests use `{"name":"prod"}`.

### Server-centric membership

```text
GET    /api/v1/servers/{id}/groups
PUT    /api/v1/servers/{id}/groups
GET    /api/v1/servers/{id}/tags
PUT    /api/v1/servers/{id}/tags
```

Requests use `{"groupIds":[...]}` or `{"tagIds":[...]}`. Responses use
`serverId` plus the normalized, sorted ID array. Group-centric and
server-centric replacements are full replacements of the same relation.

### Organization error semantics

| Condition | Status | Code |
|---|---:|---|
| Invalid request or duplicate IDs | 400 | `invalid_request` |
| Missing group, tag, server or reference | 404 | `not_found` |
| Duplicate group name | 409 | `group_conflict` |
| Duplicate tag name | 409 | `tag_conflict` |
| FK or concurrent conflict | 409 | `conflict` |
| Audit or database failure | 500 | `internal_error` |

### Monitoring refresh (Gate 4)

On-demand monitoring refresh requires `monitoring.refresh` (admin and operator).
The request body must be empty or a single empty JSON object (`{}`).

```text
POST /api/v1/servers/{id}/monitoring/refresh
```

Success returns `202 Accepted` with:
```json
{"jobId":"<id>","serverId":7,"state":"accepted","joinedExisting":false}
```
`state: "accepted"` confirms admission, not the final job or server health state.
`joinedExisting: true` means the request attached to an active job for that server.

| Condition | Status | Code |
|---|---:|---|
| Unauthenticated / forbidden | 401 / 403 | `unauthorized` / `forbidden` |
| Invalid id or missing server | 404 | `not_found` |
| Invalid request body | 400 | `invalid_request` |
| Refresh cooldown active | 409 | `cooldown_active` |
| Queue full | 429 | `queue_full` |
| Shutting down | 503 | `shutting_down` |
| Requested audit unavailable | 503 | `audit_unavailable` |
| Internal invariant failure | 500 | `internal_error` |

Cooldown errors include `retryAfterSeconds` in the error object.

### Fleet and overview reads (Gate 5)

All three endpoints require `servers.read` (admin, operator and viewer). They
read the stored snapshot only; no SSH connection or refresh is started by a
read. Snapshots are updated independently of dashboard requests by the
scheduled monitoring producer (immediate first poll, then roughly every 60
seconds ±10% by default), or on demand through the refresh endpoint below.
A client that only reads these endpoints will still see snapshots change over
time when monitoring is enabled.

```text
GET /api/v1/fleet/overview
GET /api/v1/servers/{id}/overview
GET /api/v1/servers/{id}/monitoring
```

Fleet query parameters:

| Parameter | Default | Notes |
|---|---|---|
| `q` | empty | trimmed, max 128 runes, searches name/hostname/username/remoteHostname |
| `groupId`, `tagId` | none | positive IDs, combined with AND |
| `health` | `all` | `all\|online\|degraded\|offline\|unknown` |
| `freshness` | `all` | `all\|fresh\|stale\|unknown` |
| `sort` | `name` | `name\|id\|health\|checkedAt` |
| `dir` | `asc` | `asc\|desc` |
| `page` | `1` | 1–100000 |
| `pageSize` | `25` | 1–100 |

Unknown parameters are ignored; a duplicated known parameter returns 400.
Summary is computed over all filtered servers before pagination. Health
categories are exclusive; `stale` overlaps them and is not part of their sum.
A server without a snapshot appears with health/freshness `unknown`.

`status`, `health` and `freshness` are independent dimensions and are **not**
interchangeable:
- `status` is the server connectivity/reachability state recorded by the
  inventory (`unknown`, `reachable`, `unreachable`).
- `health` is the monitoring-derived operational state from the latest stored
  snapshot (`unknown`, `online`, `degraded`, `offline`).
- `freshness` describes the age/availability of that snapshot
  (`unknown`, `fresh`, `stale`), not server health. A server can retain a
  previously recorded `health` value while its snapshot is stale; staleness
  never rewrites `health`.

Monitoring response for a server without a snapshot:
```json
{"serverId":7,"freshness":"unknown","staleAfterSeconds":120,"staleAfterMs":120000,"snapshot":null}
```

`snapshot.latencyMs` is the **collection time**, not network latency or RTT.
It is measured in milliseconds from the start of the monitoring request
(before the SSH target is built) until all collectors finish, including SSH
dial/handshake/authentication, command execution, the CPU sampling interval,
output retrieval and parsing. The field name is retained for compatibility.

`memory.totalBytes` and `memory.availableBytes` are expressed in **bytes**.
The collector reads `MemTotal` and `MemAvailable` from `/proc/meminfo`, whose
values are reported in kB (KiB, 1024 bytes), and converts them to bytes before
persistence. `memory.usedPercent` is computed as
`((totalBytes - availableBytes) / totalBytes) * 100`. `availableBytes` must
not exceed `totalBytes`. A missing metric is reported as `null`, which is not
the same as a measured zero. Structural validity checks only verify ranges
and internal consistency; they cannot detect a unit error in an older snapshot
whose byte fields were stored as KiB values.

`cpuPercent` is an instantaneous utilization over two `/proc/stat` samples
separated by the configured 300 ms sampling gap. Short windows can vary
noticeably on an otherwise idle host; the value is not a smoothed average.
The collector counts only the `idle` field as idle; `iowait` is treated as
busy time. Go's `time.Now()` source carries a monotonic reading, so the
sampling duration is not affected by wall-clock adjustments.

`snapshot.metricValidity` is computed on read from the stored snapshot and is
not persisted. Each entry distinguishes an unavailable metric (`available:
false`) from a structurally invalid one (`available: true, valid: false`);
`criticalInvalid` is set only when a **critical** metric (`cpu`, `memory`,
`disk`) is available but structurally invalid. Load (1/5/15m) and uptime are
non-critical: their invalid values remain in `issues` and per-metric checks
but do not raise the global critical banner. Unavailable metrics never raise
it. Structural validity checks
ranges and internal consistency — it is not a claim that a valid-shaped value
is operationally correct. A collector may report `ok` while a metric fails
these checks.

`snapshot.system.logicalCpus` is the number of logical CPUs counted from the
same `/proc/stat` sample used for CPU utilization. It is a host fact and is
absent when the sample did not include per-CPU lines. `capabilityData`
entries report **binary presence on PATH** (`command -v`), not service
readiness, functional availability, or configuration correctness.

A stored snapshot contains a `disk` object with bounded fields. `root` keeps
its original meaning: the filesystem mounted at `/`, or `null` when no such
mount was reported. `primary` is optional and identifies the main persistent
capacity filesystem (the largest physical filesystem, with one representative
per device); it may differ from `root` on immutable/composefs-based systems.
`filesystems` lists every retained mount with its source, type, mount point and
byte counters. Fleet `diskUsedPercent` reports `primary` when present and
falls back to `root` for older snapshots; it never substitutes `primary` for a
missing `root` in the snapshot itself.

`staleAfterMs` is the configured `SUAR_MONITORING_STALE_AFTER` in whole
milliseconds and is the precise representation. `staleAfterSeconds` is the
truncated whole-second value retained for compatibility; it must not be used
for precise freshness calculations. The configuration accepts only
millisecond-aligned durations. Backend freshness classification is
authoritative.

Freshness uses `checked_at` and `SUAR_MONITORING_STALE_AFTER`: no timestamp →
`unknown`; age below the threshold → `fresh`; age at or above → `stale`;
a future timestamp is `fresh`. Freshness never changes the stored health.

## Implemented (v0.6.0-dev)

### Structured Log Viewer (Read-Only)
Requires `logs.read` (`admin` and `operator` allowed; `viewer` denied), plus a
trusted server host key (`hostKeyStatus: "trusted"`) and an available vault
credential (`credentialStatus: "ok"`). All inspection runs agentlessly over SSH
using compile-time fixed read-only templates with zero shell interpolation and no
Docker Engine socket dependency.

#### Allowlisted Query Parameters
- `source`: required enum `journald` | `docker` | `podman`.
- `target`: optional for `journald` (`^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,127}$`, rejecting `..`); required for `docker` and `podman` (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`, rejecting `..`).
- `lines`: optional integer `1..1000` (default `200`).
- `since`: optional preset `15m` | `1h` | `6h` | `24h` | `7d` (mapped to `168h` for Docker/Podman `--since`).
- `priority`: optional `journald`-only enum `emerg` | `alert` | `crit` | `err` | `warning` | `notice` | `info` | `debug` (rejected with `400 invalid_params` for `docker` or `podman`).

#### `GET /api/v1/servers/{id}/logs/targets?source=journald|docker|podman`
Discovers systemd service units or Docker/Podman containers on the target server (capped at `500` targets, `15s` timeout). When a tool is not installed, not running, or denied permission on the target host, returns `200 OK` with `available: false`, structured `unavailableReason` (`not_installed` | `not_running` | `permission_denied` | `unavailable`), safe `message`, and `targets: []`.

```json
{
  "source": "journald",
  "available": true,
  "unavailableReason": "",
  "message": "",
  "targets": [
    {
      "id": "sshd.service",
      "name": "sshd.service",
      "state": "active",
      "status": "running",
      "detail": "OpenSSH Daemon"
    }
  ],
  "truncated": false
}
```

#### `GET /api/v1/servers/{id}/logs?source=...&target=...&lines=...&since=...&priority=...`
Reads a bounded read-only log snapshot (`15s` timeout, stdout capped at `1 MiB` with `truncated: true` if exceeded) and records a `logs.snapshot.read` audit event (metadata only: `source`, `target`, `lines` count).

```json
{
  "source": "journald",
  "target": "sshd.service",
  "available": true,
  "unavailableReason": "",
  "message": "",
  "lines": [
    {
      "timestamp": "2026-12-10T02:15:01+0000",
      "stream": "stdout",
      "text": "Server listening on 0.0.0.0 port 22."
    }
  ],
  "truncated": false,
  "fetchedAt": "2026-12-10T02:15:05Z"
}
```

#### `GET /api/v1/servers/{id}/logs/stream?source=...&target=...&lines=...&since=...&priority=...` (WebSocket)
Opens a read-only live follow stream (`journalctl -f` or `<runtime> logs -f`). Shares the terminal fail-closed origin policy (`wsOriginGate` + `OriginPatterns`, requiring `SUAR_TRUSTED_ORIGIN` in production). Upgrade pipeline: authentication → Origin gate → `logs.read` permission → parameter & server prerequisites → atomic stream reservation (`4` per user, `4` per server, `32` globally) → fail-closed `logs.stream.open` audit → WebSocket accept → SSH stream open.

Server → client text JSON frames:
```json
{"type":"ready","source":"journald","target":"sshd.service","correlationId":"..."}
{"type":"lines","lines":[{"timestamp":"...","stream":"stdout","text":"..."}]}
{"type":"error","code":"...","message":"..."}
{"type":"end","reason":"..."}
```
Client → server control frames: `{"type":"stop"}` or `{"type":"ping"}`.

HTTP failures (before upgrade or on REST endpoints): `400 invalid_id` / `invalid_params`, `401 unauthorized`, `403 forbidden` / `origin_unconfigured`, `404 not_found` / `target_not_found`, `409 host_key_untrusted` / `credential_missing`, `429 stream_limit` (WebSocket only), `502 ssh_error`, `503 vault_unavailable` / `service_unavailable`, `504 ssh_timeout`.

### SFTP File Manager (Read + Write)
All file operations execute purely over the SSH `sftp` subsystem (`github.com/pkg/sftp`) with zero remote shell execution, strict host-key verification, and in-memory vault decryption. Read endpoints require `files.read`; mutating endpoints require `files.write` (plus fail-closed `audit_events` persistence and same-origin `checkOrigin` protection). Missing `openssh-sftp-server` on the target host returns `503 sftp_unavailable`.

#### Path Validation, Caps & Safety Guards
- **Path rules:** POSIX absolute paths starting with `/` (except empty `path` on directory listing, which resolves the SSH user's home via `sftp.Getwd()`), normalized via `path.Clean`, rejecting NUL, CR/LF, control characters, `\`, `.`, and `..` segments. Single filenames (`upload`) must be <= `255` bytes without `/`.
- **Caps & timeouts:** `20s` metadata/preview/write timeout, `2m` upload/download transfer timeout; directory listings capped at `2,000` entries; preview & inline text edit capped at `512 KiB`; upload & download capped at `100 MiB` (`413 file_too_large`).
- **Destructive guards:** Hard-blocks `rename` and `delete` on `/` (`400 protected_path`). Recursive delete (`recursive=true`) hard-blocks top-level system roots (`/`, `/bin`, `/boot`, `/dev`, `/etc`, `/home`, `/lib`, `/lib64`, `/opt`, `/proc`, `/root`, `/run`, `/sbin`, `/srv`, `/sys`, `/tmp`, `/usr`, `/var`), uses non-symlink-following `Lstat` traversal, and fails pre-execution if more than `1,000` entries or depth `20` (`400 delete_limit_exceeded`).

#### Read Endpoints (`files.read`)
- `GET /api/v1/servers/{id}/files?path=...` — Directory listing using `Lstat` (`{ currentPath, parentPath, entries: [{ name, path, type, size, mode, modTime, linkTarget }], truncated }`).
- `GET /api/v1/servers/{id}/files/preview?path=...` — Bounded text preview (`<= 512 KiB`); binary files (NUL byte or invalid UTF-8) return `isBinary: true, content: ""` (`{ path, name, size, mode, modTime, isBinary, truncated, content }`). Rejects directories (`400 is_directory`).
- `GET /api/v1/servers/{id}/files/download?path=...` — Streams file directly from SFTP (`<= 100 MiB`) with headers `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="<sanitized>"`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.

#### Write Endpoints (`files.write`)
- `POST /api/v1/servers/{id}/files/upload` — Multipart form (`path` dir, `file`, optional `overwrite` default `false`). Returns `409 already_exists` if target exists and `overwrite=false`, `201`/`200` `{ path, name, size, overwritten }`. Cleans up partial new files if transfer fails.
- `PUT /api/v1/servers/{id}/files/content` — JSON `{ path, content }` (valid UTF-8 without NUL, `<= 512 KiB`), preserving existing file permissions (`{ path, size, modTime }`).
- `POST /api/v1/servers/{id}/files/mkdir` — JSON `{ path }`; returns `201` `{ path, name }` or `409 already_exists`.
- `POST /api/v1/servers/{id}/files/rename` — JSON `{ from, to, overwrite }` (default `false`); returns `200` `{ from, to }` or `409 already_exists`.
- `DELETE /api/v1/servers/{id}/files?path=...&recursive=false` — Deletes file, symlink (link only), empty directory, or bounded recursive tree (`{ path, deletedCount }`). Non-empty directories with `recursive=false` return `409 directory_not_empty`.

Common SFTP errors: `400 invalid_path` / `invalid_request` / `protected_path` / `is_directory` / `delete_limit_exceeded`, `403 forbidden` / `permission_denied`, `404 not_found`, `409 host_key_untrusted` / `credential_missing` / `already_exists` / `directory_not_empty`, `413 file_too_large`, `502 ssh_error`, `503 vault_unavailable` / `sftp_unavailable` / `service_unavailable`, `504 ssh_timeout`.

### User Management (IAM), Self-Service Password & Audit Log Viewer (v0.7.0)
All IAM mutating endpoints require same-origin `checkOrigin`, write a fail-closed audit event in the same PostgreSQL transaction (`503 audit_unavailable` on audit write failure), and never serialize or log `password_hash` or passwords.

#### `POST /api/v1/auth/password`
Requires an authenticated session (`requireAuth`; available to all roles). Verifies `currentPassword` against the stored Argon2id hash, enforces minimum password policy (`>= 8` characters, no leading/trailing whitespace), revokes all *other* active sessions for the user (`token_hash <> current`), keeps the caller's current session valid, and records `auth.password_changed`.
```json
{"currentPassword":"…","newPassword":"…"}
```
Response `200`: `{"ok":true,"revokedSessions":2}`
Failures: `400 invalid_request`, `401 invalid_credentials` (wrong `currentPassword`), `401 unauthorized`, `403 forbidden` (cross-origin), `503 audit_unavailable`.

#### `GET /api/v1/users`
Requires `users.manage` (`admin` only). Lists accounts with active (non-expired) session counts and fleet-wide summary totals. Optional query parameters: `q` (case-insensitive username substring), `role` (`admin` | `operator` | `viewer`), `status` (`active` | `disabled`).
```json
{
  "users": [
    {
      "id": 1,
      "username": "admin",
      "role": "admin",
      "status": "active",
      "disabledAt": null,
      "activeSessions": 1,
      "lastLoginAt": "2026-12-10T10:00:00Z",
      "createdAt": "2026-12-01T00:00:00Z",
      "updatedAt": "2026-12-10T10:00:00Z"
    }
  ],
  "summary": {"total": 1, "active": 1, "disabled": 0, "admins": 1}
}
```

#### `POST /api/v1/users`
Requires `users.manage`. Creates a new user (`username`, `password`, `role`) with Argon2id hashing and records `users.created`. Returns `201 Created` with the `UserRecord`. Failures: `400 invalid_request`, `409 already_exists`, `503 audit_unavailable`.

#### `PATCH /api/v1/users/{id}/role`
Requires `users.manage`. Changes a user's role (`{"role":"operator"}`) and records `users.role_updated`. Rejects self-modification (`400 self_action_forbidden`) and atomically prevents demoting the last active admin (`409 last_admin_protected` via row-level `FOR UPDATE` locking). Role downgrades immediately invoke `KillUser` on the Terminal and Logs WebSocket registries.

#### `POST /api/v1/users/{id}/disable` & `POST /api/v1/users/{id}/enable`
Requires `users.manage`. Disables or re-enables a user account (`users.disabled` / `users.enabled`).
- `disable` rejects self-disable (`400 self_action_forbidden`) and atomically protects the last active admin (`409 last_admin_protected`), sets `disabled_at`, deletes all DB sessions for the target user, and invokes `KillUser` on both Terminal and Logs WebSocket registries. Response `200`: `{"user":{...},"revokedSessions":2}`.
- `enable` clears `disabled_at` and returns `200` with the updated `UserRecord`.

#### `POST /api/v1/users/{id}/reset-password`
Requires `users.manage`. Sets a new password (`{"password":"…"}`), revokes target DB sessions (preserving only the caller's current session when resetting oneself), invokes `KillUser` on Terminal and Logs WebSocket registries when targeting another user, and records `users.password_reset`. Response `200`: `{"user":{...},"revokedSessions":1}`.

#### `POST /api/v1/users/{id}/revoke-sessions`
Requires `users.manage`. Deletes all DB sessions for the target user, invokes `KillUser` on Terminal and Logs WebSocket registries, and records `users.sessions_revoked`. Response `200`: `{"user":{...},"revokedSessions":2}`.

#### `GET /api/v1/audit-events`
Requires `audit.read` (`admin` only). Returns paginated audit records ordered `created_at DESC, id DESC` with actor username/role joined from `users` and PostgreSQL `JSONB` metadata.
Query parameters:
- `page` (default `1`), `pageSize` (`1..100`, default `25`).
- `q`: case-insensitive (`ILIKE`) search across `action`, actor `username`, `correlation_id`, and `metadata::text`.
- `action`: exact action (e.g. `users.created`) when containing `.`, or category prefix (e.g. `users`, `auth`, `files`, `logs`, `terminal`).
- `userId`: positive integer actor ID.
- `from`, `to`: RFC3339 timestamps (`400 invalid_request` if malformed or `from > to`).
```json
{
  "items": [
    {
      "id": 42,
      "userId": 1,
      "username": "admin",
      "userRole": "admin",
      "action": "users.created",
      "resourceType": "user",
      "resourceId": 2,
      "outcome": "success",
      "correlationId": "…",
      "metadata": {"target_user_id": 2, "target_username": "op1", "role": "operator"},
      "createdAt": "2026-12-10T10:00:00Z"
    }
  ],
  "pagination": {"page": 1, "pageSize": 25, "total": 1, "totalPages": 1},
  "filters": {"actions": ["users.created"], "users": [{"id": 1, "username": "admin", "role": "admin"}]}
}
```

### Alerting (Rules, Stateful Evaluator & Notifications, v0.7.0)
Mutating endpoints require `alerts.manage` (`admin` only) and CSRF `Origin` validation; read endpoints require `alerts.read` (`admin`, `operator`, `viewer`).

- `GET /api/v1/alerts/overview` (`alerts.read`): returns KPI summary (`firingCount`, `acknowledgedCount`, `enabledRules`, `totalRules`, `enabledChannels`, `totalChannels`, `deliveries24h`, `failed24h`) and currently firing `alert_states` incidents.
- `GET /api/v1/alerts/deliveries` (`alerts.read`): paginated delivery history with optional `page`, `pageSize` (`<=100`), `status` (`sent`|`failed`|`suppressed_cooldown`), `eventType` (`firing`|`resolved`|`test`), `ruleId`, and `serverId`.
- `POST /api/v1/alerts/states/{ruleId}/{serverId}/acknowledge` (`alerts.manage`): marks a firing incident as acknowledged and records `alerts.state.acknowledged` (fail-closed).
- `GET /api/v1/alerts/channels` (`alerts.read`): returns masked channels (`id`, `name`, `kind`, `enabled`, `targetHint`, `hasSecret`, `customHeaderName`, `createdAt`, `updatedAt`) without exposing plaintext tokens, URLs, or secrets.
- `POST /api/v1/alerts/channels` (`alerts.manage`), `PATCH /api/v1/alerts/channels/{id}` (`alerts.manage`), `DELETE /api/v1/alerts/channels/{id}` (`alerts.manage`): manage Telegram Bot (`telegram: { botToken, chatId }`) and Webhook (`webhook: { url, secret, customHeaderName, customHeaderValue }`) channels encrypted at rest via `vault.Vault`. Empty secret fields on `PATCH` preserve existing encrypted values.
- `POST /api/v1/alerts/channels/{id}/test` (`alerts.manage`): dispatches a live test notification, records an `alert_deliveries` row (`eventType: "test"`), audits `alerts.channel.tested` (fail-closed), and returns `{ "ok", "status", "httpStatus", "latencyMs", "error" }` with sensitive values redacted.
- `GET /api/v1/alerts/rules` (`alerts.read`), `POST /api/v1/alerts/rules` (`alerts.manage`), `PATCH /api/v1/alerts/rules/{id}` (`alerts.manage`), `DELETE /api/v1/alerts/rules/{id}` (`alerts.manage`): manage rules (`condition`: `server_offline` | `server_degraded` | `cpu_high` | `memory_high` | `disk_high`; `severity`: `info` | `warning` | `critical`; `threshold` `0..100` for metric rules; `consecutiveSamples` `1..10`; `cooldownMinutes` `1..10080`; `notifyOnResolve`; `scopeType`: `all` | `group` | `tag` | `server`; `channelIds`).

### Historical Telemetry & Metric Charts (v0.8.0-dev)
- `GET /api/v1/servers/{id}/telemetry/history?range=15m|30m|1h|6h|24h|7d|30d` (`servers.read`): returns downsampled metric buckets (`15s` for `15m`, `30s` for `30m`, `60s` for `1h`, `300s` for `6h`, `900s` for `24h` default, `3600s` for `7d`, `21600s` for `30d`), window `summary` (`totalSamples`, `uptimePercent`, `min`/`avg`/`max`/`latest` for `cpuPercent`, `memoryPercent`, `diskPercent`, `load1`, and `latencyMs`), chronological `points` (`timestamp`, `sampleCount`, `status`, `*Avg`/`*Max`), and up to `50` deduplicated read-only `alerts` incident markers (`firing`/`resolved` from `alert_deliveries`) within the selected window. Returns `400 invalid_request` for invalid `range` or `{id}`, and `404 not_found` when the server does not exist.

### Agentless Runtime Inspector (Systemd & Containers, v0.8.0-dev)
- `GET /api/v1/servers/{id}/runtime/overview` (`servers.read`): inspects systemd services (`systemctl list-units --type=service --all --no-pager --plain --output=json` with deterministic `--no-legend --no-pager --plain` fallback) and `docker` / `podman` containers (`docker ps -a --no-trunc --format '{{json .}}'`, `podman ps -a --format json`) over one SSH connection, capped at `1 MiB` per list and `10s` per command. Returns `{ "serverId", "collectedAt", "systemd": { "available", "services", "truncated", "error"? }, "containers": { "runtimes", "items", "truncated", "error"? } }`. Always serializes `services`, `runtimes`, and `items` as arrays (`[]`).
- `POST /api/v1/servers/{id}/runtime/services/action` (`runtime.manage` + CSRF `Origin`): executes a bounded `systemctl` lifecycle action (`start`, `stop`, `restart`, `reload`, `enable`, `disable`) on `{ "unit", "action" }` (`unit` strictly validated as 1..200 safe chars, no leading `-`, no `..`, and `ShellQuote`-escaped). Records a fail-closed `runtime.service.action` audit event (`503 audit_unavailable` if audit fails) and returns `{ "unit", "action", "ok": true, "output" }` (`422 action_failed` on non-zero exit).
- `POST /api/v1/servers/{id}/runtime/containers/action` (`runtime.manage` + CSRF `Origin`): executes a bounded container lifecycle action (`start`, `stop`, `restart`) for `{ "runtime": "docker"|"podman", "container", "action" }` (validated via `ValidateContainerRef` + `ShellQuote`). Records a fail-closed `runtime.container.action` audit event (`503 audit_unavailable` if audit fails) and returns `{ "runtime", "container", "action", "ok": true, "output" }` (`422 action_failed` on non-zero exit).
- `GET /api/v1/servers/{id}/runtime/containers/{runtime}/{container}/logs?tail=200` (`servers.read`): fetches container logs via `<runtime> logs --tail <1..500> --timestamps` (default `tail=200`, max `500`), combining stdout and stderr up to `512 KiB` with `10s` timeout. Returns `{ "runtime", "container", "tail", "lines", "truncated" }` (`400 invalid_request` on invalid params, `422 action_failed` on non-zero exit, `404`/`409`/`502`/`504` on server/SSH failure).

### Fleet Runbooks & Bulk SSH Execution (v0.9.0-dev)
- `GET /api/v1/runbooks` (`runbooks.read`): returns saved runbooks ordered by name with latest run summary (`items`) plus 24h KPI `summary` (`totalRunbooks`, `activeRuns`, `completed24h`, `failedOrPartial24h`).
- `POST /api/v1/runbooks` (`runbooks.manage` + CSRF `Origin`): creates a parameterized script runbook (`interpreter`: `sh` | `bash`; `timeoutSeconds`: `5..3600`; `maxConcurrency`: `1..20`; `defaultScopeType`: `all` | `group` | `tag` | `server`; `parameters` matching `^[A-Z][A-Z0-9_]{0,63}$` excluding `SUAR_*`, `LD_*`, `PATH`, `IFS`), records fail-closed `runbooks.created` audit event, and returns `201 Created`.
- `GET /api/v1/runbooks/{id}` (`runbooks.read`), `PATCH /api/v1/runbooks/{id}` (`runbooks.manage` + CSRF `Origin`), `DELETE /api/v1/runbooks/{id}` (`runbooks.manage` + CSRF `Origin`): fetch, partially update (`runbooks.updated`), or delete (`runbooks.deleted`, returning `204 No Content`) a runbook while preserving historical `runbook_runs` snapshots.
- `POST /api/v1/runbooks/{id}/execute` (`runbooks.execute` + CSRF `Origin`): body `{ "scopeType": "all"|"group"|"tag"|"server"|"custom", "scopeId"?, "serverIds"?, "parameters"? }`. Resolves matching servers (rejects empty matches with `400 invalid_request`), masks `secret: true` parameter values as `"[REDACTED]"` in DB & fail-closed `runbooks.executed` audit metadata, passes real parameters only via POSIX single-quoted `SUAR_PARAM_<NAME>` env vars with script fed over SSH `stdin`, executes bounded concurrently (`256 KiB` combined stdout+stderr cap per target), and returns `202 Accepted` with `{ "run", "targets" }` (`RunDetail`).
- `GET /api/v1/runbooks/runs` (`runbooks.read`): paginated execution history (`page`, `pageSize` `1..100`, `status`, `runbookId`).
- `GET /api/v1/runbooks/runs/{runId}` (`runbooks.read`): returns `{ "run", "targets" }` with live per-host `status`, `exitCode`, `output`, `outputTruncated`, `errorMessage`, `startedAt`, and `finishedAt`.
- `POST /api/v1/runbooks/runs/{runId}/cancel` (`runbooks.execute` + CSRF `Origin`): cancels an active `running` execution (`409 conflict` if already terminal), records fail-closed `runbooks.run.canceled` audit metadata, terminates running remote SSH sessions (`SIGKILL`), marks remaining `pending` targets `canceled`, and returns `200 OK` `{ "run", "targets" }`.

### Two-Factor Authentication (TOTP RFC 6238, v0.10.0-dev)
When a user has 2FA enabled, `POST /api/v1/auth/login` does **not** issue a `suar_session` cookie; instead it returns `{ "mfaRequired": true, "challengeToken", "expiresAt" }` (5-minute TTL, max 5 attempts). Users without 2FA receive `{ id, username, role, createdAt, totpEnabled: false, mfaRequired: false, user }` with the session cookie as before. `Identity` (`/auth/me`) and `userDTO` (`/users`) include `totpEnabled: boolean`.

- `POST /api/v1/auth/login/2fa` (unauthenticated + CSRF `Origin` + login rate limiter): body `{ "challengeToken", "code" }` (accepts a 6-digit TOTP code with ±1 step skew and anti-replay protection, or a single-use recovery code `XXXX-XXXX-XXXX-XXXX`). On success, deletes the challenge, sets the `suar_session` cookie, updates `last_login_at`, and returns `200 OK` with `{ id, username, role, createdAt, totpEnabled: true, mfaRequired: false, user }` (`401 invalid_2fa_code` or `401 challenge_expired` on failure/exhaustion).
- `GET /api/v1/auth/2fa/status` (`requireAuth`): returns `{ "enabled", "enrolledAt", "recoveryCodesRemaining" }`.
- `POST /api/v1/auth/2fa/setup` (`requireAuth` + CSRF `Origin`): body `{ "currentPassword" }`. Verifies current password (`401 invalid_credentials`), rejects `409 two_factor_already_enabled` if already active, persists a vault-encrypted pending secret (`enabled=false`), and returns `{ "secret", "otpauthUrl", "qrSvg" }`.
- `POST /api/v1/auth/2fa/confirm` (`requireAuth` + CSRF `Origin`): body `{ "code" }`. Verifies 6-digit TOTP against the pending secret, enables 2FA (`enrolled_at`, `last_used_step`), generates 8 one-time recovery codes (returned plaintext once), revokes all **other** sessions of the user, audits `auth.2fa.enabled` (fail-closed), and returns `{ "enabled": true, "enrolledAt", "recoveryCodes" }`.
- `POST /api/v1/auth/2fa/disable` (`requireAuth` + CSRF `Origin`): body `{ "currentPassword", "code" }` (valid TOTP or recovery code). Deletes `user_totp`, `user_recovery_codes`, and `auth_challenges`, audits `auth.2fa.disabled` (fail-closed), and returns `{ "ok": true, "enabled": false }`.
- `POST /api/v1/auth/2fa/recovery-codes/regenerate` (`requireAuth` + CSRF `Origin`): body `{ "currentPassword", "code" }` (valid TOTP). Replaces all 8 recovery codes atomically, audits `auth.2fa.recovery_regenerated` (fail-closed), and returns `{ "recoveryCodes" }`.
- `POST /api/v1/users/{id}/reset-2fa` (`users.manage` + CSRF `Origin`): rejects self-target with `400 self_action_forbidden`. Removes target's `user_totp`, `user_recovery_codes`, and `auth_challenges`, revokes all target sessions + calls `KillUser` on Terminal and Log Stream hubs, audits `users.2fa_reset` (fail-closed), and returns `{ "user", "revokedSessions" }`.

### Central SSH Key Vault (v0.10.0-dev)
Centralized reusable SSH keys stored AES-256-GCM encrypted in PostgreSQL (`ssh_keys`). Private keys and passphrases are never returned by any API endpoint; responses include only metadata (`id`, `name`, `description`, `keyType`, `fingerprintSha256`, `publicKey`, `hasPassphrase`, `attachedServerCount`, `createdBy`, `updatedBy`, `createdAt`, `updatedAt`). Read endpoints require `ssh_keys.read` (`admin`, `operator`, `viewer`), and mutating endpoints require `ssh_keys.manage` (`admin` only) + CSRF `Origin` validation.

- `GET /api/v1/ssh-keys` (`ssh_keys.read`): lists vault keys ordered by name with `attachedServerCount` (`{ "sshKeys": [...] }`).
- `GET /api/v1/ssh-keys/{id}` (`ssh_keys.read`): returns one key plus `attachedServers: [{ "id", "name", "host" }]`.
- `POST /api/v1/ssh-keys` (`ssh_keys.manage` + CSRF `Origin`): imports an existing PEM private key (`{ "name", "description"?, "privateKey", "passphrase"? }`), validates/parses via `golang.org/x/crypto/ssh` (`400 invalid_private_key`), encrypts under ID-bound AAD, writes fail-closed `ssh_keys.created` audit (`503 audit_unavailable`), and returns `201 Created`.
- `POST /api/v1/ssh-keys/generate` (`ssh_keys.manage` + CSRF `Origin`): generates a native Ed25519 key pair (`{ "name", "description"?, "passphrase"? }`), encrypts under ID-bound AAD, writes fail-closed `ssh_keys.generated` audit, and returns `201 Created` with the OpenSSH `publicKey` and `fingerprintSha256`.
- `PATCH /api/v1/ssh-keys/{id}` (`ssh_keys.manage` + CSRF `Origin`): updates `name` and/or `description`, writes fail-closed `ssh_keys.updated` audit (`409 conflict` on duplicate name), and returns `200 OK`.
- `POST /api/v1/ssh-keys/{id}/rotate` (`ssh_keys.manage` + CSRF `Origin`): atomically replaces key material (`{ "mode": "generate" | "import", "privateKey"?, "passphrase"? }`) under the existing key `id`, preserves attached server links, writes fail-closed `ssh_keys.rotated` audit (`old_fingerprint`, `new_fingerprint`, `attached_server_count`, `mode`), and returns `200 OK`.
- `DELETE /api/v1/ssh-keys/{id}` (`ssh_keys.manage` + CSRF `Origin`): rejects with `409 key_in_use` if any server references the key (`attachedServerCount > 0`); otherwise deletes the key, writes fail-closed `ssh_keys.deleted` audit, and returns `200 OK` (`{ "ok": true }`).
- **Server `vault_key` Credential Support (`/api/v1/servers`, `/api/v1/servers/{id}`):** `authMethod` accepts `"vault_key"` alongside `"password"` and `"ssh_key"`. `credential` accepts `{ "sshKeyId": number }` (returning `404 not_found` if unknown), clearing any inline `credential_ciphertext`. Server projections include `sshKeyId`, `sshKeyName`, and `sshKeyFingerprint` when attached, and all SSH subsystems resolve `vault_key` transparently.

### Scoped RBAC (Group & Tag Server Access Restriction, v0.10.0-dev)
`GET /api/v1/auth/me` and `/api/v1/users` include `accessScope` (`"all"` | `"restricted"`), `allowedGroups` (`[{ "id", "name" }]`), and `allowedTags` (`[{ "id", "name" }]`). Administrators always have `accessScope: "all"`; promoting a user to `admin` via `PATCH /api/v1/users/{id}/role` automatically resets `access_scope = 'all'` and removes group/tag restrictions.

- `PUT /api/v1/users/{id}/scope` (`users.manage` + CSRF `Origin`): body `{ "accessScope": "all" | "restricted", "groupIds": number[], "tagIds": number[] }`. Rejects restricting an `admin` account (`400 invalid_request`), validates group/tag references (`400 invalid_request`), persists changes with fail-closed `users.scope_updated` auditing (`503 audit_unavailable`), disconnects active Terminal & Log streams (`killUserStreams`), and returns `200 OK` with the updated user DTO.
- **Cross-Subsystem Enforcement (`403 forbidden`, zero leakage):** Restricted callers use union semantics (`server_group_members` OR `server_tag_members`); a `restricted` user with 0 assigned groups and 0 assigned tags sees 0 servers. Out-of-scope `/api/v1/servers/{id}*` routes (inventory, monitoring, telemetry, organization, terminal WebSocket pre-upgrade, logs HTTP/WS pre-upgrade, SFTP files, runtime inspector) return `403 forbidden`. Fleet overview, SSH key attached server lists/counts, alert overview/deliveries/rules, group/tag listings, and Fleet Runbook execution/run histories strictly filter or reject out-of-scope targets.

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
```

## Activity
`GET /api/v1/activity`

## WebSocket
```text
GET /api/v1/servers/:id/terminal      (implemented in v0.4.0, see above)
GET /api/v1/servers/:id/logs/stream   (implemented above)
/ws/v1/jobs/:jobID
```

Validate input, return stable errors, do not expose credentials, enforce authorization on every protected resource, and avoid production stack traces.
