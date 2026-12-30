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
Failed login attempts (for both existing and unknown usernames) are counted per
resolved client IP in a fixed 5-minute window; 10 failures trigger `429`
responses before credentials are evaluated, and a successful login resets the
counter. The limiter is process-local: it is correct for the current
single-instance, single-process architecture, but multi-instance deployments
would each keep their own counters and need a shared limiter (a reason to keep
the login service small). By default (`SUAR_TRUSTED_PROXIES` unset),
`X-Forwarded-For` is ignored completely so clients cannot spoof their IP.
Deployments behind a reverse proxy may set `SUAR_TRUSTED_PROXIES` to a
comma-separated list of proxy IPs or CIDRs; only when the direct TCP peer
matches `SUAR_TRUSTED_PROXIES` does Suar walk `X-Forwarded-For` right-to-left
and select the first valid IP outside `SUAR_TRUSTED_PROXIES` (falling back
safely to the peer IP if headers are malformed or all hops are trusted).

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

### Two-Factor Authentication (TOTP RFC 6238, v0.10.0-dev)
- **Standards-compliant TOTP:** Uses Go stdlib (`crypto/hmac`, `crypto/sha1`, `encoding/base32`, `crypto/subtle`) for RFC 6238 TOTP (30-second step, 6 digits, 20-byte random secret, ±1 step clock-skew window) and `rsc.io/qr` (zero transitive dependencies) for SVG QR generation.
- **Anti-replay enforcement:** `user_totp.last_used_step` records the last accepted 30-second step inside a database `FOR UPDATE` transaction so a TOTP code cannot be replayed within the same validity window.
- **Vault encryption & single-reveal secrets:** TOTP secrets are encrypted via `vault.Vault` AES-256-GCM bound to `AAD: suar:totp:v1:<user_id>`, never returned by any API after enrollment confirmation, and never logged or written to audit metadata.
- **One-time recovery codes:** Enrollment and regeneration issue 8 random 80-bit codes (`XXXX-XXXX-XXXX-XXXX`), stored exclusively as SHA-256 hashes, verified via `subtle.ConstantTimeCompare`, and consumed atomically (`WHERE used_at IS NULL`) with fail-closed `auth.2fa.recovery_used` auditing.
- **Fail-closed two-step login challenge:** When 2FA is enabled, `POST /api/v1/auth/login` never emits a session cookie or updates `last_login_at`; instead it stores a SHA-256 hashed 256-bit `challengeToken` (`TTL = 5m`, max `5` attempts) that is consumed or burned on exhaustion in `POST /api/v1/auth/login/2fa`.
- **Lifecycle & admin reset:** Confirming 2FA revokes all other sessions of the user. Admin `POST /api/v1/users/{id}/reset-2fa` forbids self-reset (`400 self_action_forbidden`), deletes all 2FA state/challenges, revokes all target sessions + calls `KillUser` on Terminal and Log Stream hubs, and emits fail-closed `users.2fa_reset` audit metadata.

### Central SSH Key Vault (v0.10.0-dev)
- **ID-bound AES-256-GCM encryption:** Imported PEM keys and native Go `crypto/ed25519` generated keys (along with optional passphrases) are encrypted via `vault.Vault` before persistence using transactional sequence pre-allocation and AADs `suar:ssh_key:v1:<id>:private_key` and `suar:ssh_key:v1:<id>:passphrase`. If the master key is absent (`!vault.Available()`), create, generate, rotate, and server `vault_key` decrypt/attach operations fail closed (`503 key_unavailable`).
- **Zero plaintext key exposure:** Private keys and passphrases are never returned in any API response, log entry, or `audit_events.metadata`; responses expose only public key material, SHA-256 fingerprint, type, `hasPassphrase`, and attached server metadata.
- **RBAC, referential integrity & fail-closed auditing:** Read/copy operations require `ssh_keys.read` (`admin`, `operator`, `viewer`), whereas create, generate, edit, rotate, and delete require `ssh_keys.manage` (`admin` only) + CSRF `Origin`. Deletion fails with `409 key_in_use` (`ON DELETE RESTRICT` + locked check) whenever servers reference the key. All mutations persist fail-closed `ssh_keys.*` audit events in the same transaction (`503 audit_unavailable` on audit failure).

### Scoped RBAC (Group & Tag Server Restriction, v0.10.0-dev)
- **Deny-by-default & union evaluation:** Restricted users (`users.access_scope = 'restricted'`) are bound by `auth.AccessScopeFilter` attached by `requireAuth` and evaluated via `server_group_members` OR `server_tag_members`. A restricted user with 0 assigned groups and 0 assigned tags cannot list or access any server (`403 forbidden`).
- **Uniform enforcement & zero cross-scope leakage:** `enforceServerScope` protects every `/api/v1/servers/{id}*` route (including Terminal and Logs WebSocket handshakes before upgrade). List queries across Inventory, Fleet, Groups/Tags, Alerts, SSH Keys `attachedServers`, and Fleet Runbooks (plus runbook `GetRun`/`CancelRun` and `custom`/`server` execution target validation) isolate out-of-scope servers and never expose out-of-scope stdout/stderr.
- **Admin invariant & live stream revocation:** `admin` accounts are always `all`-scoped (promoting a user to `admin` automatically clears `access_scope = 'all'` and removes group/tag restrictions in the same transaction). Updating scope (`PUT /api/v1/users/{id}/scope`) writes fail-closed `users.scope_updated` audit metadata and calls `killUserStreams(targetID)` so revoked Terminal and Log streams terminate immediately.

## Authorization (v0.2.1, in production use since v0.3.0)

Role-based access control is centralized in `backend/internal/authz` and enforced by
the backend only; the frontend never decides authorization.

### Permission catalog
Permissions use a `<resource>.<action>` identifier scheme and are part of the API
contract (they appear in `/auth/me` responses):

`servers.read`, `servers.create`, `servers.update`, `servers.delete`,
`servers.connect`, `monitoring.refresh`, `servers.organize`, `logs.read`,
`files.read`, `files.write`, `runtime.manage`, `runbooks.read`, `runbooks.execute`,
`runbooks.manage`, `alerts.read`, `alerts.manage`, `audit.read`, `users.manage`, `ssh_keys.read`,
`ssh_keys.manage`, `settings.manage`.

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
| `monitoring.refresh` | Allow | Allow | Deny |
| `servers.organize` | Allow | Allow | Deny |
| `logs.read` | Allow | Allow | Deny |
| `files.read` | Allow | Allow | Deny |
| `files.write` | Allow | Allow | Deny |
| `runtime.manage` | Allow | Allow | Deny |
| `runbooks.read` | Allow | Allow | Allow |
| `runbooks.execute` | Allow | Allow | Deny |
| `runbooks.manage` | Allow | Deny | Deny |
| `alerts.read` | Allow | Allow | Allow |
| `alerts.manage` | Allow | Deny | Deny |
| `audit.read` | Allow | Deny | Deny |
| `users.manage` | Allow | Deny | Deny |
| `ssh_keys.read` | Allow | Allow | Allow |
| `ssh_keys.manage` | Allow | Deny | Deny |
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
- Every server endpoint registers with `requirePermission` (since v0.3.0):
  list/get/capabilities → `servers.read`, registration → `servers.create`,
  patch and host-key trust/revoke → `servers.update`, delete → `servers.delete`,
  scan and connectivity test → `servers.connect`.

### User management & account lifecycle (v0.7.0)
Administrator user management (`/api/v1/users*`, gated by `users.manage`) and
self-service password updates (`POST /api/v1/auth/password`, any authenticated user)
are backed by PostgreSQL transactions and fail-closed auditing:

- **Disabled accounts:** Accounts with `disabled_at IS NOT NULL` are rejected at
  both login (`401 invalid_credentials` without leaking account existence or disabled
  status) and active session resolution (`ErrUnauthenticated`, terminating HTTP and
  WebSocket revalidation).
- **Self-lockout & atomic last-admin protection:** Admins cannot demote or disable
  their own account (`400 self_action_forbidden`). Within PostgreSQL transactions,
  active admin rows (`role = 'admin' AND disabled_at IS NULL`) are locked in canonical
  ID order (`FOR UPDATE`) so concurrent requests cannot demote or disable the last
  remaining active administrator (`409 last_admin_protected`).
- **Immediate session & WebSocket revocation:** Disabling an account, revoking
  sessions, resetting another user's password, or downgrading a user's role deletes
  DB sessions as specified and calls `KillUser` on both the interactive Terminal
  and live Log Stream registries so active shells and streams terminate promptly.
- **No credential exposure:** `UserRecord` projections omit `password_hash` at SQL
  selection and JSON serialization boundaries. Audit events (`users.created`,
  `users.role_updated`, `users.disabled`, `users.enabled`, `users.password_reset`,
  `users.sessions_revoked`, `auth.password_changed`) record non-sensitive IDs,
  usernames, roles, and session counts only — never passwords or Argon2id hashes.
- **Audit Log Viewer (`audit.read`):** Admin-only paginated inspection over
  `audit_events` joined with `users` (`metadata::text` and `JSONB` payloads),
  preserving actor attribution and strict parameterized SQL filtering.

## Server credentials (v0.3.0)

SSH passwords and private keys are encrypted at rest with AES-256-GCM
(`backend/internal/vault`) under a 32-byte master key supplied via
`SUAR_CREDENTIAL_KEY` (base64) or `SUAR_CREDENTIAL_KEY_FILE` (secret file;
`Lstat` must report a regular file, secret-mount modes 0400/0444 accepted).
Setting both sources is a startup error. Setting neither soft-fails: Suar runs
with the inventory readable while every credential operation returns
`503 key_unavailable`. There is never a plaintext fallback.

- Every ciphertext carries Additional Authenticated Data bound to its owning
  server ID (`suar:server-credential:v1:server-id:<id>`), so a database row
  copied or moved elsewhere cannot be decrypted. Hostname and port are
  deliberately excluded from the AAD because both change legitimately.
- Ciphertexts are versioned (`v1.<nonce>.<sealed>`), a fresh random nonce per
  operation; wrong key, wrong AAD and tampering are indistinguishable failures.
- Credential input bounds: password and passphrase 1024 B, private key 32 KiB.
- Plaintext credentials exist only inside the request that submits them and the
  memory of a single connect operation. They are never returned by the API
  (response DTOs structurally omit credential material), never logged and
  never sent to the frontend — the frontend stores nothing beyond what a
  submit needs for the duration of one request.
- `credentialStatus` (`unset`/`ok`/`unavailable`) is computed server-side from
  a decrypt attempt; it carries state, never material.
- A lost or rotated vault key makes stored credentials `unavailable`; the
  remedy is re-entering credentials. Rotation invalidates nothing structurally.
- Command execution over SSH is limited to a fixed, read-only detection
  command set; nothing from request input is ever executed remotely. Per-
  command stdout/stderr are capped at 64 KiB each.
- Remote process termination after a command timeout is best-effort: closing
  the session frees the local wait but does not guarantee the remote process
  dies. All commands in v0.3.0 are read-only detection commands.
- Phase 4 monitoring uses a separate `ssh.Monitor` with its own connect and
  collection budgets but the same vault, credential AAD and strict host-key
  verification. One collection opens one connection and runs fixed commands
  sequentially on separate channels. Each collector gets one aggregate output
  budget (64 KiB stdout + 64 KiB stderr); truncation fails the collector and
  partial output is never parsed. SSH `exec` may still be interpreted by the
  remote login shell — the safety property is fixed constants with no user
  input, not shell-free execution. Typed failure reasons are used throughout;
  raw driver errors and command strings never reach responses or stored data.

## Host Keys (v0.3.0)

Never silently disable SSH host key verification. Unknown keys require an
explicit trust flow (TOFU with verification, see ADR-010):

- A scan handshake captures the candidate key from the wire without
  authenticating and without persisting anything.
- The operator verifies the SHA256 fingerprint out-of-band (server console,
  infrastructure records) before confirming.
- Storing trust requires a fresh scan matching the confirmed fingerprint;
  the stored key is always the wire-received key, never a client-supplied
  value. Fingerprint mismatch is `409 conflict`; an unreachable fresh scan is
  `503 scan_failed`.
- Connections verify strictly: a differing wire key produces the
  `host_key_changed` outcome with both fingerprints, never authenticates and
  never mutates stored trust. Replacing a changed key is a deliberate operator
  action: revoke, scan, verify, trust.
- No host key is ever trusted automatically — not on first contact, not on
  scan, not on test.

## Terminal (v0.4.0)
The interactive terminal is a WebSocket PTY (`GET /api/v1/servers/{id}/terminal`,
ADR-011). One WebSocket is one SSH session; nothing is resumable and no
arbitrary-command REST API exists.

- Upgrade order is fixed and each step can only fail closed:
  authentication → Origin gate → `servers.connect` → server exists → host key
  trusted → credential available → atomic reservation → audit open (fail-closed)
  → upgrade (bounded handshake deadline) → SSH dial → PTY.
- Origin policy: `SUAR_TRUSTED_ORIGIN` must equal the browser origin
  byte-for-byte; missing and `null` origins are always rejected. Unset in
  production the endpoint answers `403 origin_unconfigured` for every request —
  the terminal is unavailable, never permissive. Unset in development the
  allowed origin is derived from the request Host for the plain-HTTP dev loop.
  coder/websocket's own Accept-time origin check is kept (never
  `InsecureSkipVerify`), so the reverse proxy must present a Host matching the
  origin host.
- Limits are atomically reserved per session: 4 per user, 8 per server,
  32 globally (`SUAR_TERMINAL_*` configurable). Idle timeout (default 10 min)
  resets only on meaningful operator input — never remote output, pings or
  resizes; lifetime is 4 h. Output is queued through a bounded 256 KiB
  single-writer FIFO (backpressure reaches the SSH window, not memory). Client
  frames are capped at 8 KiB.
- Session revalidation (default every 60 s) re-checks the auth session, the
  role's `servers.connect` permission, the server's existence and the trusted
  host key fingerprint (via the token hash, never the raw token); any failure
  closes the session fail-closed (`4005`/`4004`/`4008`).
- `POST /auth/logout` kills all of the user's terminal sessions and returns
  only after every teardown completed: no terminal outlives its auth session.
- Teardown is a single idempotent path writing exactly one audit close per
  successful audit open; audit-open failure blocks the upgrade (`503`), so an
  unauditable session cannot exist. Startup recovery closes open events
  without a close as `interrupted`.
- Transport discipline: coder/websocket raw-closes the TCP connection when a
  `Read`/`Write`/`Ping` context is cancelled, so lifecycle cancellation is
  stripped before the transport and every teardown performs the close
  handshake itself — clients always see the semantic close code (4000–4009),
  never a bare drop.
- No terminal input/output, credentials, tokens or key material is ever
  logged or stored in audit metadata; audit events carry actor, action,
  target, timestamp, outcome, correlation ID and close reason only.
- Same-server terminal tabs (v0.4.1) add no authentication surface: tab IDs
  are client-side UUIDs, never sent to the backend or persisted in browser
  storage. Each tab performs the same authenticated, Origin-checked and
  RBAC-checked upgrade; the backend remains the sole authority for session
  limits, audit pairing and teardown.

## Structured Log Viewer (Read-Only)
The log inspection endpoints (`/api/v1/servers/{id}/logs/targets`, `/logs`, and
WebSocket `/logs/stream`) operate strictly read-only over SSH (`journald`,
`docker`, `podman`) with no Docker Engine socket access and no arbitrary command
execution:

- Access requires `logs.read` (`admin` and `operator` allowed; `viewer` denied),
  plus a trusted server host key and decryptable vault credential.
- All query inputs are validated against strict allowlists and regexes (`source`
  enum, target names starting with `[a-zA-Z0-9]` with no `-` prefix or `..`,
  integer `lines` 1..1000, preset `since`, `journald`-only `priority`) and
  rendered into compile-time fixed command templates.
- Snapshot reads are capped at `1 MiB` (`15s` timeout, up to `500` targets).
  Live streams enforce `4` per-user, `4` per-server, and `32` global limits,
  share `wsOriginGate` + `OriginPatterns`, revalidate auth/`logs.read`/server/host-key
  every `30s`, enforce `10m` idle and `30m` max duration watchdogs, and reap
  cleanly on logout (`POST /auth/logout`) or shutdown (with startup recovery
  closing interrupted `logs.stream.open` audit rows).
- Audit records (`logs.snapshot.read`, `logs.stream.open`, `logs.stream.close`)
  store metadata only (`source`, `target`, line counts, `close_reason`); raw
  log output and credentials never enter audit rows or application logs.

## SFTP File Manager (Read + Write)
The file management endpoints (`/api/v1/servers/{id}/files*`) operate strictly
over the SSH `sftp` subsystem (`github.com/pkg/sftp`) with no shell interpolation
or command execution:

- **Authorization & Origin checks:** Reads require `files.read` and mutations
  require `files.write` (`admin` and `operator` allowed; `viewer` denied), in
  addition to a trusted host key, available vault credential, and same-origin
  `checkOrigin` validation on mutating methods.
- **Path & symlink safety:** Absolute POSIX paths reject NUL, control bytes,
  `\`, `.`, and `..` traversal segments; filenames are restricted to single
  segments <= `255` bytes. Directory entries and recursive deletes inspect
  `Lstat` metadata only — symlinks are never followed during recursive deletes,
  deleting a symlink removes only the link itself, and root/top-level system
  directories (`/`, `/etc`, `/usr`, `/var`, etc.) are hard-blocked
  (`400 protected_path`). Recursive deletes pre-validate a `1,000`-entry / `20`-level
  cap before deleting.
- **Transfer & download safety:** Previews and inline text edits are capped at
  `512 KiB` (binary content detected cleanly without shell/rendering leaks);
  streaming downloads and uploads are capped at `100 MiB`. Downloads force
  `Content-Type: application/octet-stream`, sanitized
  `Content-Disposition: attachment`, and `X-Content-Type-Options: nosniff`.
- **Fail-closed metadata audit:** All file actions record `files.*` audit events
  with metadata only (`path`, `target_path`, `size_bytes`, `recursive`,
  `overwrite`) — never file contents or secrets. Mutating endpoints fail closed
  (`503 service_unavailable`) if audit persistence fails.

## Alerting & Outbound Notifications (v0.7.0)
- **Channel secret encryption:** Telegram `botToken` + `chatId` and Webhook `url`, `secret`, and `customHeaderValue` are serialized and encrypted with AES-256-GCM via `vault.Vault` using domain-bound AAD (`suar:alert_channel:v1:<kind>`) and stored in `alert_channels.encrypted_config`. Plaintext secrets are never returned in API responses, logs, errors, or `audit_events.metadata` (API responses expose only masked `targetHint` and `hasSecret`).
- **SSRF & redirect protection:** By default (`SUAR_ALERT_ALLOW_INSECURE_HTTP=false`), outbound notifications require `https://`, forbid embedded URL credentials, reject all HTTP redirects (`http.ErrUseLastResponse`), and resolve DNS at dial time to reject loopback (`127.0.0.0/8`, `::1`), unspecified, link-local/metadata (`169.254.0.0/16`, `fe80::/10`), multicast, private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), and CGNAT (`100.64.0.0/10`) addresses. Custom webhook headers are validated against CRLF injection and reserved headers (`Host`, `Content-Length`, `Authorization`, `Cookie`, `X-Suar-Signature-256`).
- **Webhook authenticity:** When a webhook signing secret is configured, each outbound POST includes `X-Suar-Signature-256: sha256=<hex>` computed as HMAC-SHA256 over the exact JSON request body.
- **Token redaction & fail-closed audit:** Outbound transport errors sanitize any embedded Telegram bot token or URL before returning HTTP responses or storing `alert_deliveries.error_message`. All channel/rule CRUD, channel test, and incident acknowledgment operations emit `alerts.*` audit events fail-closed.

## Agentless Runtime Inspector (Systemd & Containers, v0.8.0-dev)
- **RBAC & CSRF protection:** Read-only inspection (`GET /runtime/overview`, `GET /runtime/containers/{runtime}/{container}/logs`) requires `servers.read` (`admin`, `operator`, `viewer`). Service and container lifecycle actions (`POST /runtime/services/action`, `POST /runtime/containers/action`) require `runtime.manage` (`admin` and `operator` only; `viewer` is denied) and global CSRF `Origin` validation.
- **Strict command-injection prevention:** Systemd unit names are validated against `^[a-zA-Z0-9@_.:-]{1,200}$` (rejecting leading `-` and `..`), container IDs/names against `^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,199}$` (rejecting `..`), and runtimes/actions against fixed allowlists (`docker`/`podman`; `start`/`stop`/`restart`/`reload`/`enable`/`disable` for services, `start`/`stop`/`restart` for containers) before `ShellQuote` POSIX single-quoting.
- **Bounded SSH execution:** Remote command stdout/output is capped (`1 MiB` for service/container listings, `512 KiB` combined stdout+stderr for container logs with explicit `truncated` flagging, `64 KiB` for lifecycle actions) and bounded to a `10s` per-command timeout with sanitized non-control error output.
- **Fail-closed audit logging:** Every service or container lifecycle action persists `runtime.service.action` or `runtime.container.action` metadata (`server_id`, `server_name`, `unit` or `runtime`+`container`, `action`, `exit_code`) via `audit.Store.Insert` before completing; if audit persistence fails, the endpoint fails closed with `503 audit_unavailable`.
- **UI confirmation for disruptive actions:** In the UI, `stop` actions and all actions targeting critical SSH units (`ssh.service`, `sshd.service`) require explicit user confirmation before dispatch.

## Fleet Runbooks & Bulk SSH Execution (v0.9.0-dev)
- **Three-tier RBAC & CSRF protection:** `runbooks.read` (`admin`, `operator`, `viewer`), `runbooks.execute` (`admin`, `operator`), and `runbooks.manage` (`admin` only). Mutating endpoints (`POST`/`PATCH`/`DELETE /runbooks*`, `execute`, `cancel`) enforce global CSRF `Origin` validation.
- **Zero script interpolation (stdin + POSIX env injection):** Scripts are streamed to remote `sh -s` or `bash -s` over SSH `stdin`, while validated parameters (`^[A-Z][A-Z0-9_]{0,63}$`, rejecting `SUAR_*`, `LD_*`, `PATH`, `IFS`) are passed strictly as POSIX single-quoted `SUAR_PARAM_<NAME>='...'` variables via `env`, preventing shell metacharacters in parameter values from altering script syntax.
- **Secret parameter redaction:** Any parameter marked `secret: true` is replaced with `"[REDACTED]"` prior to persisting `runbook_runs.parameter_values` and `audit_events.metadata`, while real values remain in process memory only for SSH invocation.
- **Bounded concurrency, output & fail-closed auditing:** Bulk execution enforces `max_concurrency` (`1..20`), per-host `timeout_seconds` (`5..3600`), remote `SIGKILL` + session close on timeout/cancel/shutdown, and a `256 KiB` combined `stdout`+`stderr` cap (`output_truncated: true`). All runbook CRUD, execute, and cancel operations share PostgreSQL transactions with fail-closed `runbooks.*` audit records (`503 audit_unavailable` on audit failure).

## Dangerous operations
Reboot, shutdown, service stop/restart, container removal and file deletion should have explicit confirmation where appropriate.

## Audit
Important actions record actor, action, target, timestamp and outcome. Never store secrets in audit metadata.

Organization mutations (`server_group.*`, `server_tag.*`, `server.groups_replaced`,
`server.tags_replaced`) are audit-fail-closed: the domain mutation and audit
insert share one PostgreSQL transaction. No-op replacements and no-op PATCH updates
produce no audit event. Audit metadata carries only action, name and counts;
it never contains membership ID lists, credentials, tokens, host keys or raw
error details. Actor identity comes from the authenticated request context,
never from the request body.

## Database security
- **DSN secret hygiene:** Database connectivity requires exactly one of
  `SUAR_DATABASE_URL` or `SUAR_DATABASE_URL_FILE` (setting both or neither stops
  startup). `SUAR_DATABASE_URL_FILE` checks `os.Lstat` to require a regular file
  (permitting read-only secret-mount modes such as `0400`/`0444`) and never
  includes file contents or passwords in errors.
- **Password redaction:** `config.RedactDatabaseURL` and `database.RedactDSN`
  strip userinfo passwords and `password` query parameters before logging
  (`Config.String()`, `Config.LogValue()`), and `database.Open` sanitizes driver
  and `PingContext` errors so credentials never appear in logs or startup
  output.
- **Transport security:** Remote or external PostgreSQL deployments must use TLS
  (`sslmode=require` or `sslmode=verify-full`). In `compose.yaml`, the bundled
  `postgres` container runs on an isolated internal bridge network
  (`suar-internal`) with no published host ports.
- **Transaction atomicity:** Audit-fail-closed mutations (organization updates,
  file manager actions, and session/audit lifecycle pairing) rely on PostgreSQL
  ACID transactions so domain writes and audit rows commit or roll back
  together.

## Logging
Never log passwords, private keys, passphrases, credential ciphertext, session
cookies, database DSN passwords or authentication tokens. Secret file content
never appears in errors (the path may). The request log records method, path,
status and duration only. Bootstrap credentials live outside `Config`'s log
representation entirely.

## Web
Production must support HTTPS. WebSocket endpoints require authentication and authorization.

## Security review trigger
Features involving credentials, arbitrary command execution, file modification, privilege changes or authentication require explicit security review in the implementation report.
