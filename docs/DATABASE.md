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

### servers
id, name, hostname, port, username, credential_id, host_key, os, architecture, status, created_at, updated_at

### credentials
id, type, encrypted_secret, metadata, created_at, updated_at

### groups
id, name, description, created_at, updated_at

### server_groups
server_id, group_id

### capabilities
server_id, capability, available, detected_at

### audit_events
id, user_id, action, resource_type, resource_id, outcome, metadata, created_at

## Future entities
metrics, jobs, job_targets, alerts, alert_rules, certificates, notification_channels.

Do not implement deferred entities merely because they appear here.

## Rules
IDs stable, timestamps consistent, secrets encrypted, migrations versioned, destructive migrations documented.

## Migrations (v0.2.0)
- `0001_baseline`: `app_settings` key/value table.
- `0002_authentication`: `users` and `sessions` with the indexes described
  above. Applied transactionally by the embedded runner; a v0.1.2 database
  (schema version 1) upgrades cleanly and remains untouched on the baseline
  table. The runner refuses databases newer than the binary and rolls back a
  failed migration completely.
- v0.2.1 (RBAC enforcement) required **no migration**: permissions are
  application policy in `backend/internal/authz` resolved from the existing
  `users.role` column, deliberately not stored per user.
