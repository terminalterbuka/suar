# Suar Deployment

Suar is container-first. The host should not need Go, Node.js, npm or application-specific libraries.

## Production shape
```text
Internet -> Reverse Proxy/TLS -> Suar Container -> SQLite volume
                                            |
                                            +-> SSH -> Managed Servers
```

## Podman
```bash
podman compose up -d
```

## Docker
```bash
docker compose up -d
```

The compose file builds the image locally (`localhost/suar`), stores the SQLite
database in the named volume `suar-data` (mounted at `/data`) and publishes the port on
`127.0.0.1` only. Copy `.env.example` to `.env` to override defaults.

## Image
- Multi-stage build: `node:24-alpine` (frontend) → `golang:1.27-alpine` (backend, `CGO_ENABLED=0`,
  pure-Go SQLite driver) → `gcr.io/distroless/static-debian12:nonroot`.
- Runs as UID/GID 65532, no shell; `suar healthcheck` serves as the health probe.
- Compose hardening: read-only root filesystem, `/tmp` tmpfs, all capabilities dropped,
  `no-new-privileges`.
- Podman builds OCI images by default, which drop `HEALTHCHECK`; `scripts/build-image.sh`
  uses `--format docker`. The compose file declares the health check for both runtimes.

## Automated release workflow
Pushing a `v*` Git tag triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml) to verify, publish the container image to GHCR, and create the GitHub Release:

- **Prerequisites:** `VERSION`, `frontend/package.json`, and the top `CHANGELOG.md` entry (`## [vX.Y.Z]`) must agree (`scripts/check-version.sh`), and `CHANGELOG.md` must contain a non-empty section for the tag (`scripts/extract-changelog.sh`).
- **Tag-vs-`VERSION` guard (`verify` job):** requires `GITHUB_REF_NAME` to match strict SemVer `vMAJOR.MINOR.PATCH` and equal `v$(cat VERSION)`, validates version/changelog consistency, and runs backend (`gofmt`, `go vet`, `go test -count=1 -race`, `go build`) and frontend (`npm ci`, `npm run check`, `npm test`, `npm run build`) checks before publishing.
- **Single SemVer GHCR tag (`publish` job):** builds `./Dockerfile` for `linux/amd64` with `COMMIT` and `BUILD_DATE` build args and OCI labels, pushing only `ghcr.io/<owner>/<repo>:<version>` (no `:latest` tag is published).
- **Immutable digest in GitHub Release:** idempotently creates the GitHub Release for `v<version>` using the extracted `CHANGELOG.md` notes plus the `Docker image` reference, `Immutable OCI digest` (`sha256:...`), and `Platform: linux/amd64`.

## Configuration
All settings are environment variables:

| Variable | Default (image) | Description |
|---|---|---|
| `SUAR_ENV` | `production` | `production` (JSON logs) or `development` (text logs) |
| `SUAR_HTTP_ADDR` | `:8080` | Listen address |
| `SUAR_DATABASE_PATH` | `/data/suar.db` | SQLite file (binary default: `data/suar.db`) |
| `SUAR_WEB_DIR` | `/app/web` | Built frontend directory; empty = API only |
| `SUAR_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SUAR_SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown limit |
| `SUAR_SESSION_TTL` | `24h` | Absolute session lifetime (max 720h) |
| `SUAR_COOKIE_SECURE` | `auto` | `auto` (true in production, false in development), `true`, `false` |
| `SUAR_BOOTSTRAP_ADMIN_USERNAME` | unset | First-run administrator username |
| `SUAR_BOOTSTRAP_ADMIN_PASSWORD` | unset | First-run administrator password |
| `SUAR_CREDENTIAL_KEY` | unset | Base64 32-byte key for the credential vault (inline) |
| `SUAR_CREDENTIAL_KEY_FILE` | unset | Path to a secret file holding the vault key |
| `SUAR_SSH_CONNECT_TIMEOUT` | `10s` | One overall budget for TCP dial + SSH handshake + auth (max 60s) |
| `SUAR_SSH_COMMAND_TIMEOUT` | `5s` | Per-remote-command budget (max 30s) |
| `SUAR_MONITORING_CONNECT_TIMEOUT` | `10s` | Monitoring SSH connect budget (1ms-10s) |
| `SUAR_MONITORING_POLL_TIMEOUT` | `20s` | Hard parent deadline for one collection (1ms-20s) |
| `SUAR_MONITORING_COLLECTOR_TIMEOUT` | `2s` | Per-collector budget (1ms-2s) |
| `SUAR_MONITORING_OUTPUT_LIMIT` | `65536` | Aggregate stdout and stderr cap per collector (1-65536 bytes) |
| `SUAR_MONITORING_CPU_SAMPLE_GAP` | `300ms` | Context-aware wait between the two `/proc/stat` samples (0-300ms) |

Monitoring values are capped at their contract maxima; setting a larger value is a startup error. The following relations are validated when configuration loads: connect timeout must not exceed poll timeout, collector timeout must not exceed poll timeout, and CPU sample gap must be shorter than collector timeout. A gap of `0` disables the sampling wait.

Scheduled monitoring (ADR-012) is enabled by default and adds these variables:

| Variable | Default | Meaning and bounds |
|---|---|---|
| `SUAR_MONITORING_ENABLED` | `true` | Builds no scheduler, workers or refresh routes when `false`. |
| `SUAR_MONITORING_INTERVAL` | `60s` | Poll interval (max `60s`); must be at least `SUAR_MONITORING_POLL_TIMEOUT`. |
| `SUAR_MONITORING_JITTER_PERCENT` | `10` | ± jitter applied to each interval (`0-25`). |
| `SUAR_MONITORING_WORKERS` | `4` | Fixed worker count (`1-16`); must not exceed the queue size. |
| `SUAR_MONITORING_QUEUE_SIZE` | `64` | Bounded job queue (`2-256`); split into separate scheduled and on-demand reservation buckets. |
| `SUAR_MONITORING_REFRESH_COOLDOWN` | `15s` | Per-server manual-refresh cooldown (max `60s`); must not exceed the interval. |
| `SUAR_MONITORING_STALE_AFTER` | `2m` | Snapshot freshness threshold (max `10m`, millisecond-aligned); must be greater than the interval. |

Invalid values stop startup with an error naming every offending variable.
The effective first poll happens immediately at startup, followed by polls
roughly every 60 seconds ±10%. Each poll may open one short SSH connection per
eligible server to run bounded read-only collectors; expect this background
SSH activity even when nobody is using the UI. With `SUAR_MONITORING_ENABLED=false`
none of that activity occurs and the UI reports monitoring data as unknown.
The scheduler and its worker pool are stopped and joined during graceful
shutdown before the database is closed.
| `SUAR_TRUSTED_ORIGIN` | unset | Exact browser origin allowed to open terminal WebSockets; unset in production disables the terminal (fail closed) |
| `SUAR_TERMINAL_MAX_SESSIONS_PER_USER` | `4` | Concurrent terminal sessions per user (max 64) |
| `SUAR_TERMINAL_MAX_SESSIONS_PER_SERVER` | `8` | Concurrent terminal sessions per server (max 128) |
| `SUAR_TERMINAL_MAX_SESSIONS_TOTAL` | `32` | Concurrent terminal sessions globally (max 256) |
| `SUAR_TERMINAL_IDLE_TIMEOUT` | `10m` | Idle timeout; only meaningful input resets it (min 30s, max 1h) |
| `SUAR_TERMINAL_LIFETIME` | `4h` | Maximum session lifetime (min 5m, max 24h) |
| `SUAR_TERMINAL_OUTPUT_QUEUE` | `262144` | Bounded output queue bytes per session (64 KiB – 1 MiB) |
| `SUAR_TERMINAL_REVALIDATION_INTERVAL` | `60s` | Periodic re-authorization cadence for live sessions (min 5s) |
| `SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL` | `30s` | SSH keepalive cadence (min 5s) |
| `SUAR_TERMINAL_WS_PING_INTERVAL` | `30s` | WebSocket ping cadence for live terminal sessions (Go duration, e.g. `30s`; min 5s, max 2m) |

Invalid values stop startup with an error naming every offending variable.

### First-run administrator
On the first start against an empty database Suar requires
`SUAR_BOOTSTRAP_ADMIN_USERNAME` and `SUAR_BOOTSTRAP_ADMIN_PASSWORD` (3-64
characters `[A-Za-z0-9._-]`; password at least 8 characters). It creates a
single `admin` user and never touches existing users afterwards, so changing
the variables on an initialized database has no effect. There is no default
combination.

Protect the bootstrap credentials:
- They are read from the environment at startup and never logged.
- Do not put them in shell history (use a compose `.env` file or container
  secrets, which compose reads automatically) and keep `.env` out of Git.
- Prefer deployment-managed secrets over inline `-e` flags on shared hosts;
  process listings can expose inline environment values.
- Set only what the first run needs; remove them afterwards if your secret
  store allows rotation.

### Session cookies
`suar_session` is `HttpOnly`, `SameSite=Lax`, `Path=/`, and `Secure` when
`SUAR_COOKIE_SECURE` resolves to true (production default). Deployments
serving plain HTTP outside development must set `SUAR_COOKIE_SECURE=false`
explicitly; behind a TLS reverse proxy the default is correct.

### Credential vault key
Without a vault key the server inventory stays readable and manageable, but
every credential operation returns `503 key_unavailable` — connectivity tests,
monitoring polls, and interactive terminal sessions against servers with stored
credentials cannot run. Provide exactly one key source in production:

- `SUAR_CREDENTIAL_KEY_FILE`: preferred. Deploy a 32-byte base64 key as a
  container secret (Docker/Podman compose secrets, mounted read-only). The
  file must be a regular file (not a directory, FIFO or symlink); secret-mount
  modes such as 0400/0444 are accepted.
- `SUAR_CREDENTIAL_KEY`: inline base64. Keep it in a compose `.env` file or a
  secret, never in shell history or commit history.

Setting both variables — or setting either variable to an empty string (`""`) —
is a startup error. `compose.yaml` passes `SUAR_CREDENTIAL_KEY` and
`SUAR_CREDENTIAL_KEY_FILE` through only when defined in the host/compose
environment so leaving them unset keeps the vault optional until configured.
Generating a key: `openssl rand -base64 32`. The key is read once at startup and
never logged; rotating it (or losing it) makes stored credentials
`unavailable` — the remedy is re-entering credentials per server, so keep the
key in your deployment secret store with a backup.

## Health
`GET /api/v1/health` returns `200` when all checks pass and `503` otherwise; suitable for
reverse-proxy and orchestrator probes.

## Terminal WebSocket behind a reverse proxy
The interactive terminal upgrades `GET /api/v1/servers/{id}/terminal` to a
WebSocket. In production, `SUAR_TRUSTED_ORIGIN` **must** be set to the exact
browser origin (scheme, host, and any non-default port, with no trailing slash,
for example `https://suar.example.com`); leaving it unset fails closed with HTTP
403 (`origin_unconfigured`).

The reverse proxy must:
- Forward the `Upgrade` and `Connection` headers (`Upgrade: websocket`,
  `Connection: upgrade`) for WebSocket upgrades.
- Preserve the browser `Origin` header untouched so it matches
  `SUAR_TRUSTED_ORIGIN` byte-for-byte.
- Pass `Host` (for example `proxy_set_header Host $host;`). Even when an
  upstream proxy or tunnel rewrites `Host` to an internal service address such
  as `suar:8080`, Suar's WebSocket origin gate and `AcceptOptions` validate
  against `SUAR_TRUSTED_ORIGIN` rather than requiring `Origin` to match the
  internal `Host`.

Nginx (per location):
```nginx
location /api/ {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 1h;   # terminal sessions outlive default 60s
    proxy_send_timeout 1h;
}
```

Caddy (WebSocket-aware by default):
```caddy
reverse_proxy 127.0.0.1:8080
```

Traefik: WebSockets work out of the box with the default http service; do not
add ` X-Forwarded-* ` rewrites of `Host`.

SSH-side sizing: the per-server terminal bound (8) is Suar-internal and
counts SSH *connections*; sshd's `MaxSessions` caps channels per connection
and is not the same limit. Bursts of new sessions also contend with sshd's
probabilistic `MaxStartups` drop (default `10:30:100`) — for large
deployments raise `MaxStartups` alongside `SUAR_TERMINAL_MAX_SESSIONS_*`.

## Operational prerequisites

All commands in the backup, upgrade and rollback sections below assume the
following. Verify them before changing any database file:

- Run the commands from the **deployment project directory** containing the
  active `compose.yaml`, or pass its path explicitly with `-f <path>`.
- Use the **same Compose file and project identity** as the original deployment.
  `compose.yaml` declares `name: suar`; a different project name or a different
  Compose file selects a different project even when it also has a service
  named `suar`.
- Confirm the target before each operation with
  `docker compose -f compose.yaml config --services`,
  `docker compose -f compose.yaml config --volumes` and
  `docker compose -f compose.yaml ps`. The expected service is `suar`, the
  expected named volume is `suar-data` mounted at `/data`, and the image must be
  the tag you recorded for this deployment. Never act on a different Compose
  project that happens to contain a service named `suar`. If any of these do not
  match, STOP.

## Backup (pre-deployment)

A verified backup is a **prerequisite** for any upgrade that may apply migration
`0005`. Backing up is not itself a rollback, and this document does not claim that
any backup or restore has been tested in this repository.

1. **Locate the actual database.** The image sets `SUAR_DATABASE_PATH=/data/suar.db`
   (the plain binary defaults to `data/suar.db`). `compose.yaml` mounts the named
   volume `suar-data` at `/data` for service `suar`. Resolve the concrete volume
   name on the host with `docker compose -f compose.yaml config --volumes` and
   `docker volume ls`; do not hardcode a generated volume name. If your deployment
   overrides `SUAR_DATABASE_PATH`, use that path instead.
2. **Quiesce the application before copying.** `docker compose -f compose.yaml stop suar`
   stops the service and, because Compose declares `restart: unless-stopped`, it
   stays stopped until you start it again. Ensure no other process writes to the
   same database. A copy taken while Suar is writing is not a consistent backup
   unless you use SQLite's online backup API (step 4).
3. **Back up the whole database directory, not only `suar.db`.** The runner enables
   `journal_mode(WAL)` (`backend/internal/database/database.go`), so SQLite may
   maintain `suar.db-wal` and `suar.db-shm` beside the main file. Copy the entire
   `/data` contents so those sidecars are included; copying only `suar.db` while
   WAL files exist can lose recently committed transactions.
4. **Online backup is a different mechanism.** SQLite's online backup API (or
   `VACUUM INTO`) produces a consistent single-file snapshot while the database
   may be live. That requires a SQLite client and is not the same as copying
   files. Do not describe a file copy as an online backup.
5. **Store the backup outside the application volume.** Copy it to a separate
   host path, object store, or other location that is not `suar-data` and will not
   be removed with the container or volume.
6. **Record recovery metadata.** Write down the application version, the exact
   image tag/digest deployed, the backup timestamp, and the verification result.
7. **Verify the backup copy; creating it is not enough.** A successful copy only
   proves a file exists. Run the checks below against the **backup copy**, never
   against the production database. If the backup is a file copy that included
   WAL sidecars, inspect the copy **in place**: keep `suar.db-wal` and
   `suar.db-shm` adjacent to `suar.db` with their exact names, because opening
   only the main file can hide transactions still recorded in the WAL. A
   single-file online-backup/`.sql` snapshot has no sidecars and is opened as-is.

   Replace `<sqlite3>` with a SQLite client available on your host (for example
   `sqlite3`) and `<backup-dir>` with the separate host directory from step 5.
   Both are operator-supplied values; this repository does not define them.
   The database name `suar.db` is the configured default inside the container
   (`SUAR_DATABASE_PATH=/data/suar.db` in the image).

   ```bash
   <sqlite3> <backup-dir>/suar.db "PRAGMA integrity_check;"
   <sqlite3> <backup-dir>/suar.db "SELECT version, name FROM schema_migrations ORDER BY version;"
   <sqlite3> <backup-dir>/suar.db "SELECT id, name FROM servers ORDER BY id LIMIT 1;"
   ```

   `PRAGMA integrity_check` must return `ok`; `schema_migrations` must contain
   the versions expected for the source deployment (version 4 or lower for a
   backup that can roll back to v0.4.1), and the `servers` query must return a
   row you recognise. These checks establish **SQLite file integrity and the
   presence of expected data**, not operational validity: they do not prove the
   application will start, that credentials can be decrypted with the vault key,
   or that the backup can be fully restored. Only a restore rehearsal in a
   non-production environment can demonstrate restorability. If any check
   fails or cannot be performed, treat the backup as unverified and do not rely
   on it for rollback.

## Upgrade to v0.5.0

- The v0.5.0 work applies `0005_fleet_monitoring.sql` at application startup
  (`backend/cmd/suar/main.go` calls `database.Migrate` before serving). The
  migration is additive and preserves v0.4.1 data, but it records a new schema
  version in `schema_migrations`.
- The migration runner refuses a database whose recorded version is newer than
  the binary supports (`backend/internal/database/migrate.go`). A v0.4.1 binary
  must therefore never be started against a database that already applied 0005.
- Create and verify the pre-deployment backup above **before** upgrading.
- Deploy with an explicit tag, for example
  `SUAR_IMAGE_TAG=<v0.5.0-image-tag> docker compose -f compose.yaml up -d`.
  `compose.yaml` defaults to `localhost/suar:latest`, which is not reproducible
  and is unsafe for a rollback plan. Record the exact tag or digest used. The
  v0.5.0 image tag is an operator prerequisite; this repository has not published
  a v0.5.0 release.
- Do not remove the `suar-data` volume or delete existing data as part of the
  upgrade.

## Rollback after migration 0005

Use this only when an upgraded deployment has already applied 0005 and you must
return to a v0.4.1 application. This is a **point-in-time restore**, not a schema
downgrade.

Follow the operational prerequisites above. Do not remove or move any database
file before the application has stopped and the investigation copy in step 3 is
secure.

1. Stop traffic at the reverse proxy/load balancer, then stop the application:
   `docker compose -f compose.yaml stop suar`.
2. Confirm no process is still writing to the database:
   `docker compose -f compose.yaml ps` must show no running Suar container, and
   no other container may mount `suar-data`.
3. Preserve the **entire** post-upgrade `/data` contents in a separate
   investigation location outside `suar-data`. Confirm the copy completed before
   continuing, and never delete that investigation copy.
4. Establish exactly which files belong to the verified backup set: `suar.db`
   and, only if present **in that same set**, `suar.db-wal` and `suar.db-shm`.
   Do not assume every backup has sidecars — SQLite may have checkpointed and
   removed them. If the backup layout, set membership, or current `/data`
   contents are ambiguous, STOP and perform a planned recovery with an operator
   who can identify the files; do not guess.
5. Clear the restore location of stale database files. After step 3 is confirmed,
   move or remove the current `suar.db`, `suar.db-wal` and `suar.db-shm` from
   `/data` in the volume. This prevents an old WAL/SHM from being replayed onto
   the restored main database. Never delete sidecars that belong to the backup
   set you are about to restore.
6. Restore **all** files of that one verified pre-deployment backup set into
   `/data` (the main database at `/data/suar.db` by default inside the volume).
   Keep sidecars from that same set adjacent to the main file with their exact
   names. Never combine a database from one backup with `-wal`/`-shm` from
   another.
7. Check ownership, permissions and path: the image runs as UID/GID 65532 and the
   volume is mounted at `/data`. Restored files must be readable and writable by
   that user; wrong ownership is a common cause of startup failure.
8. Verify the restored database **before starting the application**, using the
   same SQLite-client checks as in "Backup (pre-deployment)" step 7, applied to
   the restored files in `/data`. `PRAGMA integrity_check` must return `ok`,
   `schema_migrations` must reflect the v0.4.1 schema, and a known server row
   must be present. This verifies file integrity and expected data, not that the
   application will start.
9. Verify the recorded v0.4.1 image is available locally and has the expected
   identity before starting:

   ```bash
   docker image inspect --format '{{.Id}}' <v0.4.1-image-tag>
   ```

   Replace `<v0.4.1-image-tag>` with the exact tag recorded at backup time;
   never invent a digest. If a digest was recorded instead, confirm that a local
   tag resolves to that digest. If the image is missing or its identity does not
   match, STOP. Obtain the correct v0.4.1 image and verify its identity first.
   Do not fall back to `localhost/suar:latest`: the Compose default is `latest`
   and may point to a different release.
10. Start with the explicit recorded tag:
    `SUAR_IMAGE_TAG=<v0.4.1-image-tag> docker compose -f compose.yaml up -d`.
    Use the same Compose file and project identity as the original deployment.
11. Verify startup, the logged `schema_version` (the v0.4.1 value), login, server
    inventory, and basic server pages. Fleet and monitoring routes are not part
    of v0.4.1 and are not expected to work. Review
    `docker compose -f compose.yaml logs suar`, the `/api/v1/health` probe and
    `docker compose -f compose.yaml ps`; return traffic only after these checks
    pass.

**Data-loss warning:** everything written after the backup — new servers, audit
events, and monitoring snapshots — is lost when the older backup is restored.
Rollback returns the database to the backup's point in time; it does not merge or
downgrade newer data.

## Prohibited rollback methods

- Do not run a v0.4.1 binary/image against a database that has applied 0005; the
  runner deliberately refuses a newer schema.
- Do not delete or edit rows in `schema_migrations` to force startup.
- Do not manually drop the 0005 tables or edit the SQLite schema as a rollback
  procedure.
- Do not delete the Docker/Podman volume as a shortcut; that destroys data.
- Do not use a backup that has not been verified.

## Recovery limitations

- The backup must come from a database compatible with v0.4.1 (schema version 4
  or earlier). A backup taken after 0005 was applied cannot roll back to v0.4.1.
- Restoring an older backup returns the database to that moment in time; data
  created afterwards is not automatically preserved.
- If no verified backup exists or the backup is corrupt, stop the rollback and
  perform a planned recovery instead of improvising schema edits.
- Zero data loss is not guaranteed. The only safe rollback is restoring a
  verified pre-deployment backup.

Persist the database and deployment secrets/encryption keys. Never bake secrets into images.
The credential vault key is part of that set: a backup without it cannot decrypt
stored credentials.

The app should be proxy-friendly and may sit behind Caddy, Traefik, Nginx or another TLS reverse proxy.

Immutable hosts must not require package installation, host systemd units, kernel modules or undocumented filesystem mutation.
