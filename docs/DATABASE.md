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

### server_groups (v0.5.0, migration `0005_fleet_monitoring`)
id, name, name_key, description, created_at, updated_at

- `name_key = strings.ToLower(strings.TrimSpace(name))`. Unique `name_key`
  enforces case-insensitive group names without relying on SQLite `LOWER()`.
- `description` is nullable.

### server_group_members (v0.5.0, migration `0005_fleet_monitoring`)
server_id, group_id, created_at

- Composite primary key `(server_id, group_id)`.
- Both columns are INTEGER foreign keys with `ON DELETE CASCADE`.
- Indexed by `group_id` for fleet filtering.

### server_tags (v0.5.0, migration `0005_fleet_monitoring`)
id, name, name_key, created_at

- `name_key` follows the same lowercase transformation rule as groups.
- Tag names are unique case-insensitively.

### server_tag_members (v0.5.0, migration `0005_fleet_monitoring`)
server_id, tag_id, created_at

- Composite primary key `(server_id, tag_id)`.
- Both columns are INTEGER foreign keys with `ON DELETE CASCADE`.
- Indexed by `tag_id` for fleet filtering.

### server_monitoring_snapshots (v0.5.0, migration `0005_fleet_monitoring`)
server_id, operational_status, checked_at, last_success_at, latency_ms,
detected_hostname, os_id, os_name, os_version, kernel_version, architecture,
uptime_seconds, load_1, load_5, load_15, cpu_percent, memory_total_bytes,
memory_available_bytes, memory_used_percent, disk_data, capability_data,
collector_status, error_code, updated_at

- One row per server. `server_id` is an INTEGER primary key and foreign key
  with `ON DELETE CASCADE`.
- `operational_status` is constrained to `unknown`, `online`, `degraded`,
  or `offline`.
- All timestamps are RFC 3339 UTC TEXT strings. `checked_at` records the
  last persisted attempt; `last_success_at` records the last full required
  success.
- Offline and degraded attempts preserve previously valid metric columns.
- `disk_data`, `capability_data`, and `collector_status` are bounded JSON
  TEXT values described by the Phase 1 snapshot JSON contract.
- Historical metrics and time-series tables remain out of scope.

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
Time-series metrics, jobs, job_targets, alerts, alert_rules, certificates, notification_channels.

Do not implement deferred entities merely because they appear here.

## Rules
IDs stable, timestamps consistent, secrets encrypted, migrations versioned, destructive migrations documented.

## Migrations (v0.5.0)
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
  v0.1.2 → `[2 3 4 5]` and v0.2.1 → `[3 4 5]` upgrade paths are covered by
  tests. An actual v0.3.0 database (with `[1 2 3]` already applied) applies
  `[4 5]`. Startup recovery
  (`Store.CloseInterruptedSessions`) closes every open event without a
  matching close as `outcome="interrupted"`, `close_reason="server_restart"`.
- `0005_fleet_monitoring` (v0.5.0): `server_groups`, `server_group_members`,
  `server_tags`, `server_tag_members`, and `server_monitoring_snapshots`
  with the indexes described above. The migration is backward-only additive.
  It uses INTEGER IDs, INTEGER foreign keys to `servers(id)`, RFC 3339 UTC
  TEXT timestamps, and one snapshot row per server. Migration tests cover a
  fresh database and an upgrade from schema version 4.

  This migration is forward-only: no reverse migration is provided. A v0.4.1
  binary must not be started against a database that recorded version 5 in
  `schema_migrations`; the runner refuses newer schemas. Rollback is a
  point-in-time restore of a verified pre-deployment backup, not a schema
  downgrade, and data written after that backup is not preserved. Because the
  runner enables WAL mode, a restore must replace the whole SQLite file set from
  one verified backup; leaving stale `-wal`/`-shm` files beside the restored
  `suar.db` can replay transactions from a different point in time. See
  "Backup (pre-deployment)", "Upgrade to v0.5.0", "Rollback after migration 0005",
  "Prohibited rollback methods" and "Recovery limitations" in `docs/DEPLOYMENT.md`.

## Fleet read queries (v0.5.0 Gate 5)

Fleet reads run inside one `BeginTx(ctx, &sql.TxOptions{ReadOnly:true})`. With
`modernc.org/sqlite v1.59.0` this emits a deferred `BEGIN` (the `_txlock=immediate`
DSN option applies only to read-write transactions), so the read transaction
takes no write reservation. `internal/database` has a regression test that
keeps a read transaction open while a second connection commits a write.

Query shape: `servers LEFT JOIN server_monitoring_snapshots`, membership
filters via `EXISTS`, and two batched membership queries for at most 100 rows
per page. No `serverColumns`/`scanServer` is used, so ciphertext never enters
a fleet query. `ListAfter` is the scheduler's incremental scanner: each scheduled tick reads
bounded, ID-ordered batches, and a paused scan resumes from the last cursor.
The scheduler is started in production after the monitoring worker pool, so
this path is active on every interval tick (see ADR-012).

The figures below are **indicative only**. They were obtained from a synthetic,
simplified in-memory SQLite dataset of 20,000 rows with a reduced column set and
`ANALYZE`; they are **not a production benchmark or an SLA**, and they are not
evidence that every production query path has the same latency. The real fleet
query additionally evaluates the full shared predicate (search, membership,
health, freshness), the summary aggregate, and the batched membership lookups.

Indicative `EXPLAIN QUERY PLAN` shapes:
- `sort=name`: `SCAN s USING COVERING INDEX servers_name_lower`, no temp B-tree.
- `sort=checkedAt`: `SCAN s`, `SEARCH m USING INTEGER PRIMARY KEY`,
  `USE TEMP B-TREE FOR ORDER BY`.
- `health` filter uses `COALESCE(m.operational_status,'unknown')`, so
  `monitoring_snapshots_status` is not used by that predicate.
- `EXISTS` membership filters use `sqlite_autoindex_server_group_members_1`.

The earlier wall-clock figures (~0.03 ms for `name`, ~3.8 ms for `checkedAt`)
came from that synthetic dataset and should not be quoted as expected
production latency.

No index or migration was added. Revisit `checked_at`/health indexing based on
measurements from a production-shaped dataset, not on these figures.
