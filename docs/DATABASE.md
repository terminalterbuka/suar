# Suar Database Model

## Initial entities

### users (v0.2.0)
id, username, password_hash, role, created_at, updated_at

- `username` is unique case-insensitively (unique index on `LOWER(username)`).
- `password_hash` is an Argon2id PHC string; plaintext never touches storage.
- `role` is constrained by a CHECK to `admin`, `operator` or `viewer`
  (persisted in v0.2.0; enforced against the centralized permission matrix
  since v0.2.1 — no additional schema was needed, see below).

### sessions (v0.2.0)
token_hash, user_id, created_at, expires_at

- `token_hash` is the primary key and the SHA-256 hex of the raw session
  token; the raw token is never stored.
- `user_id` references `users(id)` with `ON DELETE CASCADE`.
- Indexes on `user_id` and `expires_at` (expiry purge and lookups).

### servers (v0.3.0, migration `0003_servers`)
id, name, hostname, port, username, auth_method, credential_ciphertext,
host_key, host_key_added_at, os, kernel, architecture, remote_hostname,
status, last_tested_at, created_at, updated_at

- `name` is unique case-insensitively (unique index on `LOWER(name)`).
- `(hostname, port)` is unique (unique index on `LOWER(hostname), port`).
- `hostname` is stored normalized (lowercase, canonical IP literals).
- `auth_method` is constrained by a CHECK to `password` or `ssh_key` and is
  not nullable; `credential_ciphertext` is nullable and holds the
  AES-256-GCM vault ciphertext (AAD bound to the row ID — see
  docs/SECURITY.md), never plaintext.
- `host_key` is nullable; it is only ever written from a wire-received key
  through the explicit trust flow, never from client input.
- `status` is constrained by a CHECK to `unknown`, `reachable` or
  `unreachable`.
- System metadata (`os`, `kernel`, `architecture`, `remote_hostname`) and
  `last_tested_at` are populated by successful connectivity tests only.

### credentials (initial entity, superseded)
The separate `credentials` table from the initial model was not created:
v0.3.0 stores each server's credential directly (encrypted) on its `servers`
row, which matches the one-certificate-per-server reality and lets the vault's
AAD bind to the server ID. The entity is retired from this model.

### groups (initial entity, not yet created)
id, name, description, created_at, updated_at

### server_groups (initial entity, not yet created)
server_id, group_id

### capabilities (v0.3.0, migration `0003_servers`)
server_id, capability, available, version, detected_at

- Primary key `(server_id, capability)`; `server_id` references
  `servers(id)` with `ON DELETE CASCADE`.
- `capability` is a fixed read-only detection name (`systemctl`, `docker`,
  `podman`, `journalctl`, `sftp`, `rpm-ostree`); `version` is nullable.

### audit_events
id, user_id, action, resource_type, resource_id, outcome, correlation_id, metadata, created_at

The `correlation_id` (random, per event pair) is the key invariant: one
`terminal.session.open` event pairs with exactly one
`terminal.session.close` event. Metadata JSON carries only
`duration_ms` and `close_reason` — never terminal I/O, credentials,
tokens or key material.

## Future entities
metrics, jobs, job_targets, alerts, alert_rules, certificates, notification_channels.

Do not implement deferred entities merely because they appear here.

## Rules
IDs stable, timestamps consistent, secrets encrypted, migrations versioned, destructive migrations documented.

## Migrations (v0.4.0)
- `0001_baseline`: `app_settings` key/value table.
- `0002_authentication`: `users` and `sessions` with the indexes described
  above. Applied transactionally by the embedded runner; a v0.1.2 database
  (schema version 1) upgrades cleanly and remains untouched on the baseline
  table. The runner refuses databases newer than the binary and rolls back a
  failed migration completely.
- v0.2.1 (RBAC enforcement) required **no migration**: permissions are
  application policy in `backend/internal/authz` resolved from the existing
  `users.role` column, deliberately not stored per user.
- `0003_servers` (v0.3.0): `servers` and `capabilities` tables with the
  columns, CHECK constraints and unique indexes described above. v0.1.2 →
  `[1 2 3]` and v0.2.1 → `[2 3]` upgrade paths are covered by tests. No
  destructive migration has been applied so far.
- `0004_audit_events` (v0.4.0): `audit_events` table plus
  `audit_events_correlation` and `audit_events_user_action` indexes. The
  migration is backward-only additive. Upgrade paths covered by tests:
  v0.1.2 → `[2 3 4]` and v0.2.1 → `[3 4]`. An actual v0.3.0 database
  (with `[1 2 3]` already applied) only applies `[4]`. Startup recovery
  (`Store.CloseInterruptedSessions`) closes every open event without a
  matching close as `outcome="interrupted"`, `close_reason="server_restart"`.
