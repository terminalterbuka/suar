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
- `auth_method` is constrained by a CHECK to `password`, `ssh_key`, or `vault_key` and is
  not nullable; `credential_ciphertext` is nullable and holds the
  AES-256-GCM vault ciphertext (AAD bound to the row ID — see
  docs/SECURITY.md), never plaintext. Since `0011_ssh_key_vault`, `ssh_key_id`
  (`BIGINT NULL REFERENCES ssh_keys(id) ON DELETE RESTRICT`, partial index
  `servers_ssh_key_id`) references a central vault key when
  `auth_method = 'vault_key'`, enforced mutually exclusive with inline
  `credential_ciphertext` via `servers_vault_key_consistency`.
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

### server_groups (v0.5.0, migration `0005_fleet_monitoring`)
id, name, name_key, description, created_at, updated_at

- `name_key = strings.ToLower(strings.TrimSpace(name))`. Unique `name_key`
  enforces case-insensitive group names consistently from normalized keys.
- `description` is nullable.

### server_group_members (v0.5.0, migration `0005_fleet_monitoring`)
server_id, group_id, created_at

- Composite primary key `(server_id, group_id)`.
- Both columns are `BIGINT` foreign keys with `ON DELETE CASCADE DEFERRABLE INITIALLY IMMEDIATE`.
- Indexed by `group_id` for fleet filtering.

### server_tags (v0.5.0, migration `0005_fleet_monitoring`)
id, name, name_key, created_at

- `name_key` follows the same lowercase transformation rule as groups.
- Tag names are unique case-insensitively.

### server_tag_members (v0.5.0, migration `0005_fleet_monitoring`)
server_id, tag_id, created_at

- Composite primary key `(server_id, tag_id)`.
- Both columns are `BIGINT` foreign keys with `ON DELETE CASCADE DEFERRABLE INITIALLY IMMEDIATE`.
- Indexed by `tag_id` for fleet filtering.

### server_monitoring_snapshots (v0.5.0, migration `0005_fleet_monitoring`)
server_id, operational_status, checked_at, last_success_at, latency_ms,
detected_hostname, os_id, os_name, os_version, kernel_version, architecture,
uptime_seconds, load_1, load_5, load_15, cpu_percent, memory_total_bytes,
memory_available_bytes, memory_used_percent, disk_data, capability_data,
collector_status, error_code, updated_at

- One row per server. `server_id` is a `BIGINT` primary key and foreign key
  with `ON DELETE CASCADE`.
- `operational_status` is constrained to `unknown`, `online`, `degraded`,
  or `offline`.
- All timestamps (`checked_at`, `last_success_at`, `updated_at`) are
  `TIMESTAMPTZ` values in UTC and serialized as RFC 3339 UTC strings in JSON.
  `checked_at` records the last persisted attempt; `last_success_at` records
  the last full required success.
- Numeric counters/latencies use `BIGINT` and load/percentage fields use
  `DOUBLE PRECISION`.
- Offline and degraded attempts preserve previously valid metric columns.
- `disk_data`, `capability_data`, and `collector_status` are bounded `JSONB`
  columns described by the Phase 1 snapshot JSON contract.

### server_metric_samples (v0.8.0-dev, migration `0008_telemetry_history`)
id, server_id, sampled_at, status, cpu_percent, memory_percent, disk_percent,
load_1, latency_ms

- Append-only time-series samples captured inside the same transaction as
  `UpsertMonitoringSnapshot` (both scheduled polls and manual refreshes).
- `server_id` references `servers(id)` with `ON DELETE CASCADE`.
- When `status` is `offline` or `unknown`, metric value columns (`cpu_percent`,
  `memory_percent`, `disk_percent`, `load_1`, `latency_ms`) are stored as `NULL`
  so stale snapshot carry-forwards never appear as live readings.
- Indexes: `server_metric_samples_server_sampled_at (server_id, sampled_at DESC)`
  for time-range history queries and `server_metric_samples_sampled_at (sampled_at)`
  for batched retention pruning (`SUAR_TELEMETRY_RETENTION`, `SUAR_TELEMETRY_PRUNE_INTERVAL`).

### capabilities (v0.3.0, migration `0003_servers`)
server_id, capability, available, version, detected_at

- Primary key `(server_id, capability)`; `server_id` references
  `servers(id)` with `ON DELETE CASCADE`.
- `available` is `BOOLEAN NOT NULL`; `detected_at` is `TIMESTAMPTZ NOT NULL DEFAULT NOW()`.
- `capability` is a fixed read-only detection name (`systemctl`, `docker`,
  `podman`, `journalctl`, `sftp`, `rpm-ostree`); `version` is nullable.

### audit_events
id, user_id, action, resource_type, resource_id, outcome, correlation_id, metadata, created_at

- `id` is `BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY`.
- `metadata` is `JSONB`; `created_at` is `TIMESTAMPTZ NOT NULL DEFAULT NOW()`.
- Indexes: `audit_events_correlation`, `audit_events_user_action`,
  `audit_events_created_at_desc`, `audit_events_action_created_at_desc`,
  `audit_events_user_created_at_desc`, and `audit_events_metadata_gin` (GIN index
  on `metadata`).

### runbooks, runbook_runs, runbook_run_targets (v0.9.0-dev, migration `0009_fleet_runbooks`)
- `runbooks`: `id`, unique `name`, `description`, `script`, `interpreter` (`sh`|`bash`), `timeout_seconds` (`5..3600`), `max_concurrency` (`1..20`), `default_scope_type` (`all`|`group`|`tag`|`server`), `default_scope_id`, `parameters` (`JSONB`), `created_by`, `updated_by`, `created_at`, `updated_at`.
- `runbook_runs`: immutable execution snapshot (`runbook_id` `ON DELETE SET NULL`, `runbook_name`, `script_snapshot`, `interpreter`, `timeout_seconds`, `max_concurrency`, `scope_type` including `custom`, `scope_id`, `target_count`, live `succeeded_count`/`failed_count`/`canceled_count`, `status`, redacted `parameter_values` `JSONB` where `secret: true` entries are stored as `"[REDACTED]"`, `triggered_by`, `triggered_by_username`, `started_at`, `finished_at`).
- `runbook_run_targets`: per-host execution rows (`run_id` `ON DELETE CASCADE`, `server_id` `ON DELETE SET NULL`, `server_name`, `status` `pending|running|succeeded|failed|timed_out|canceled|skipped`, `exit_code`, `output`, `output_truncated`, `error_message`, `started_at`, `finished_at`, `UNIQUE (run_id, server_id)`).
- Indexes: `runbook_runs_started_at_desc (started_at DESC, id DESC)`, `runbook_runs_runbook_id_started_at (runbook_id, started_at DESC)`, and `runbook_run_targets_run_id_id (run_id, id ASC)`.

### user_totp, user_recovery_codes, auth_challenges (v0.10.0-dev, migration `0010_totp_2fa`)
- `user_totp`: `user_id` (`BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE`), `encrypted_secret` (`BYTEA`, AES-256-GCM ciphertext via `vault.Vault` with AAD `suar:totp:v1:<user_id>`), `enabled` (`BOOLEAN`), `last_used_step` (`BIGINT NULL`, anti-replay step tracker), `enrolled_at`, `updated_at`.
- `user_recovery_codes`: `id`, `user_id` (`ON DELETE CASCADE`), `code_hash` (`SHA-256` hex of normalized 80-bit recovery code), `used_at` (`TIMESTAMPTZ NULL`), `created_at`, `UNIQUE (user_id, code_hash)`, plus partial index `user_recovery_codes_user_unused (user_id) WHERE used_at IS NULL`.
- `auth_challenges`: `token_hash` (`TEXT PRIMARY KEY`), `user_id` (`ON DELETE CASCADE`), `expires_at` (`TIMESTAMPTZ`, 5-minute TTL), `attempts` (`INT`, max 5), `created_at`, plus index `auth_challenges_expires_at (expires_at)`.

### ssh_keys (v0.10.0-dev, migration `0011_ssh_key_vault`)
- `ssh_keys`: `id` (`BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY`), case-insensitive unique `name` (`ssh_keys_name_lower` on `LOWER(name)`), `description`, `key_type`, `fingerprint_sha256`, `public_key`, `encrypted_private_key` (`BYTEA`, AES-256-GCM ciphertext with AAD `suar:ssh_key:v1:<id>:private_key`), `encrypted_passphrase` (`BYTEA NULL`, AES-256-GCM ciphertext with AAD `suar:ssh_key:v1:<id>:passphrase`), `has_passphrase` (`BOOLEAN`), `created_by`/`updated_by` (`ON DELETE SET NULL`), `created_at`, `updated_at`.
- `servers` gains `ssh_key_id BIGINT NULL REFERENCES ssh_keys(id) ON DELETE RESTRICT`, `servers_ssh_key_id` partial index, `servers_auth_method_check` allowing `'vault_key'`, and `servers_vault_key_consistency`.

### Scoped RBAC Tables (v0.10.0-dev, migration `0012_scoped_rbac`)
- `users.access_scope`: `TEXT NOT NULL DEFAULT 'all' CHECK (access_scope IN ('all', 'restricted'))`.
- `user_server_groups`: `(user_id, group_id)` composite primary key referencing `users(id)` and `server_groups(id)` with `ON DELETE CASCADE`, plus index `user_server_groups_group_id (group_id)`.
- `user_server_tags`: `(user_id, tag_id)` composite primary key referencing `users(id)` and `server_tags(id)` with `ON DELETE CASCADE`, plus index `user_server_tags_tag_id (tag_id)`.

The `correlation_id` (random, per event pair) is the key invariant: one
`terminal.session.open` event pairs with exactly one
`terminal.session.close` event. Metadata JSON carries only
`duration_ms` and `close_reason` — never terminal I/O, credentials,
tokens or key material.

## Future entities
Time-series metrics, jobs, job_targets, alerts, alert_rules, certificates, notification_channels.

Do not implement deferred entities merely because they appear here.

## Rules
IDs stable, timestamps consistent, secrets encrypted, migrations versioned, destructive migrations documented.

## Migrations
Migrations live in `backend/internal/database/migrations/*.sql` and are applied
by `backend/internal/database/migrate.go`. On startup, `Migrate` acquires a
schema-scoped PostgreSQL advisory lock
(`pg_advisory_lock(hashtext('suar.migrations'), hashtext(current_schema()))`),
ensures `schema_migrations` (`version INTEGER PRIMARY KEY`, `name TEXT NOT NULL`,
`applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`) exists, applies each pending
migration in its own transaction, and releases the lock before returning.

- `0001_baseline`: `app_settings` key/value table.
- `0002_authentication`: `users` (`BIGINT GENERATED BY DEFAULT AS IDENTITY`) and
  `sessions` with the indexes described above. Applied transactionally by the
  embedded runner; a v0.1.2 database (schema version 1) upgrades cleanly and
  remains untouched on the baseline table. The runner refuses databases newer
  than the binary and rolls back a failed migration completely.
- v0.2.1 (RBAC enforcement) required **no migration**: permissions are
  application policy in `backend/internal/authz` resolved from the existing
  `users.role` column, deliberately not stored per user.
- `0003_servers` (v0.3.0): `servers` and `capabilities` tables with the
  columns, CHECK constraints, `BOOLEAN` availability flag, and unique indexes
  described above. Upgrade paths (`[1 2 3]`, `[2 3]`) are covered by tests. No
  destructive migration has been applied so far.
- `0004_audit_events` (v0.4.0): `audit_events` table (`JSONB` metadata,
  `TIMESTAMPTZ` timestamp) plus `audit_events_correlation`,
  `audit_events_user_action`, B-tree descending `created_at` indexes, and
  `audit_events_metadata_gin`. Startup recovery
  (`Store.CloseInterruptedSessions`) closes every open event without a
  matching close as `outcome="interrupted"`, `close_reason="server_restart"`.
- `0005_fleet_monitoring` (v0.5.0): `server_groups`, `server_group_members`,
  `server_tags`, `server_tag_members`, and `server_monitoring_snapshots`
  with the indexes described above. Uses `BIGINT` IDs, `BIGINT` foreign keys to
  `servers(id)`, `TIMESTAMPTZ` UTC timestamps, `DOUBLE PRECISION` float metrics,
  `JSONB` snapshot payloads, and one snapshot row per server. Migration tests
  cover a fresh database and upgrades from prior schema versions.
- `0006_user_management` (v0.7.0): lifecycle columns (`disabled_at`, `last_login_at`, `updated_at`) and partial active-role index `users_role_active` on `users`.
- `0007_alerting` (v0.7.0): `alert_channels`, `alert_rules`, `alert_rule_channels`, `alert_states`, and `alert_deliveries`.
- `0008_telemetry_history` (v0.8.0-dev): `server_metric_samples` with `(server_id, sampled_at DESC)` and `(sampled_at)` indexes for time-range downsampling and batched retention pruning.
- `0009_fleet_runbooks` (v0.9.0): `runbooks`, `runbook_runs`, and `runbook_run_targets` with indexes for history pagination and per-target results.
- `0010_totp_2fa` (v0.10.0-dev): `user_totp`, `user_recovery_codes`, and `auth_challenges` for RFC 6238 TOTP enrollment, one-time recovery codes, and two-step login challenges.
- `0011_ssh_key_vault` (v0.10.0-dev): `ssh_keys` table plus `servers.ssh_key_id`, `vault_key` auth method, and mutual-exclusion constraint `servers_vault_key_consistency`.
- `0012_scoped_rbac` (v0.10.0-dev): `users.access_scope`, `user_server_groups`, and `user_server_tags` for per-user server access scoping.

  Migrations are forward-only: no reverse migration is provided. A binary
  refuses to start against a database that recorded a higher version in
  `schema_migrations`. Rollback is a point-in-time restore of a verified
  pre-deployment PostgreSQL backup (`pg_dump -Fc` / `pg_restore`), not a schema
  downgrade, and data written after that backup is not preserved. See
  "Backup (pre-deployment)", "Upgrade", and "Rollback" in `docs/DEPLOYMENT.md`.

## Fleet read queries and connection pooling

Fleet reads run inside one `BeginTx(ctx, &sql.TxOptions{ReadOnly: true})`. Under
PostgreSQL MVCC (`github.com/jackc/pgx/v5/stdlib`), a read-only transaction sees
a consistent snapshot without blocking concurrent writers (`internal/database`
keeps a regression test that holds a read transaction open while a second
connection commits a write).

Query shape: `servers LEFT JOIN server_monitoring_snapshots`, membership
filters via `EXISTS`, and two batched membership queries for at most 100 rows
per page. No `serverColumns`/`scanServer` is used, so ciphertext never enters
a fleet query. `ListAfter` is the scheduler's incremental scanner: each scheduled tick reads
bounded, ID-ordered batches, and a paused scan resumes from the last cursor.
The scheduler is started in production after the monitoring worker pool, so
this path is active on every interval tick (see ADR-012).

## Testing

Database-backed Go tests require `SUAR_TEST_DATABASE_URL` pointing to a running
PostgreSQL instance (`backend/internal/database/testutil.go`). Each test
creates a unique `suar_test_<hex>` schema, binds its pool via `search_path`,
and drops the schema with `CASCADE` during `t.Cleanup` so packages and tests can
run concurrently in isolation.
