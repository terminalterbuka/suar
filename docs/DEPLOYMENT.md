# Suar Deployment

> **Online Documentation:** See [suar.terminalterbuka.com/docs](https://suar.terminalterbuka.com/docs/) for the full [Installation](https://suar.terminalterbuka.com/docs/installation/), [Configuration](https://suar.terminalterbuka.com/docs/configuration/), and [Upgrading](https://suar.terminalterbuka.com/docs/upgrading/) guides.

Suar is container-first. The host should not need Go, Node.js, npm or application-specific libraries.

## Production shape
```text
Internet -> Reverse Proxy/TLS -> Suar Container -> PostgreSQL Container (suar-pgdata)
                                        |            [suar-internal network]
                                        +-> SSH -> Managed Servers
```

## Quick deployment (Docker & Podman)
```bash
cp .env.example .env   # set SUAR_POSTGRES_PASSWORD, SUAR_CREDENTIAL_KEY, admin & origin
docker compose up -d --build
# or with Podman:
podman compose up -d --build
```

To run a published GHCR image instead of building locally:
```bash
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=3.6.1 docker compose up -d
# or with Podman:
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=3.6.1 podman compose up -d
```

For air-gapped or offline VPS installations, generate a self-contained `.tar.gz` bundle with `./scripts/pack-offline-release.sh`.

`compose.yaml` defaults to building `localhost/suar:latest`, loads `.env` via `env_file`, fails fast if `SUAR_POSTGRES_PASSWORD` is unset, starts `postgres` (`docker.io/library/postgres:16-alpine`) on an isolated internal bridge network (`suar-internal`) with no published host ports and persistent volume `suar-pgdata`, and publishes Suar's HTTP port on `127.0.0.1` only. Copy `.env.example` to `.env` and generate strong secrets (`openssl rand -hex 32` for `SUAR_POSTGRES_PASSWORD`, `openssl rand -base64 32` for `SUAR_CREDENTIAL_KEY`) before any non-local deployment.

## Image
- Multi-stage build: `node:24-alpine` (frontend) → `golang:1.27-alpine` (backend, `CGO_ENABLED=0`,
  pure-Go `pgx/v5` PostgreSQL driver) → `gcr.io/distroless/static-debian12:nonroot`.
- Runs as UID/GID 65532, no shell; `suar healthcheck` serves as the health probe.
- Compose hardening on `suar`: read-only root filesystem, `/tmp` tmpfs, all
  capabilities dropped, `no-new-privileges`, `stop_grace_period: 25s` (paired with parallel backend worker shutdown); `postgres` also runs with `no-new-privileges:true`.
- Podman builds OCI images by default, which drop `HEALTHCHECK`; `scripts/build-image.sh`
  uses `--format docker`. The compose file declares the health check for both runtimes.

## Container build & CI/CD workflows
- **Continuous integration ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)):** Runs on `main` pushes and pull requests (SHA-pinned actions, version & guardrail checks, Go `gofmt`/`go vet`/`govulncheck`/`go test -race`/`go build` against PostgreSQL 16 migrations `0001`–`0046`, frontend `npm audit`/`svelte-check`/Vitest/`vite build` + CSP verification, and container image build).
- **Tag-triggered releases ([`.github/workflows/release.yml`](../.github/workflows/release.yml)):** Runs **only** on `v*` tags (`on: push: tags: ['v*']`). Verifies tag/version consistency (`scripts/check-version.sh`) and guardrails (`scripts/check-guardrails.sh`), extracts changelog notes (`scripts/extract-changelog.sh`), builds and publishes multi-arch images (`linux/amd64`, `linux/arm64`) to `ghcr.io/<owner>/suar` with `provenance: mode=max`, `sbom: true`, and `org.opencontainers.image.licenses=AGPL-3.0-only`, and creates the GitHub Release.
- **Local container builds:** Build images locally with `./scripts/build-image.sh` or `docker build -t localhost/suar:<version> .`, and deploy via `compose.yaml`.

## Configuration
All settings are environment variables:

| Variable | Default (image) | Description |
|---|---|---|
| `SUAR_ENV` | `production` | `production` (JSON logs) or `development` (text logs) |
| `SUAR_HTTP_ADDR` | `:8080` | Listen address |
| `SUAR_DATABASE_URL` | required* | PostgreSQL DSN (`postgres://...` or `postgresql://...`; default set by `compose.yaml`) |
| `SUAR_DATABASE_URL_FILE` | unset | Path to regular secret file holding the PostgreSQL DSN (*mutually exclusive with `SUAR_DATABASE_URL`) |
| `SUAR_DATABASE_MAX_OPEN_CONNS` | `25` | Maximum open PostgreSQL pool connections (`1–200`) |
| `SUAR_DATABASE_MAX_IDLE_CONNS` | `5` | Maximum idle PostgreSQL pool connections (`0–200`, `<= max open`) |
| `SUAR_DATABASE_CONN_MAX_LIFETIME` | `30m` | Maximum connection reuse lifetime (positive, max `24h`) |
| `SUAR_DATABASE_CONN_MAX_IDLE_TIME` | `5m` | Maximum idle connection lifetime (positive, max `24h`) |
| `SUAR_WEB_DIR` | `/app/web` | Built frontend directory; empty = API only |
| `SUAR_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `SUAR_SHUTDOWN_TIMEOUT` | `15s` | Graceful shutdown limit |
| `SUAR_SESSION_TTL` | `24h` | Absolute session lifetime (max 720h) |
| `SUAR_SESSION_IDLE_TIMEOUT` | `60m` | Inactivity idle timeout (`0` disables; min `5m`, must not exceed `SUAR_SESSION_TTL`) |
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

### Terminal, Alerting, Probes, Telemetry, MCP & Updates

| Variable | Default (image) | Description |
|---|---|---|
| `SUAR_TRUSTED_ORIGIN` | unset | Exact browser origin allowed to open terminal WebSockets; unset in production disables the terminal (fail closed) |
| `SUAR_TRUSTED_PROXIES` | unset | Comma-separated reverse proxy IPs or CIDRs whose `X-Forwarded-For` header is trusted (walked right-to-left) for login rate limiting and session/audit client IPs; empty by default so `X-Forwarded-For` is ignored |
| `SUAR_TERMINAL_MAX_SESSIONS_PER_USER` | `4` | Concurrent terminal sessions per user (max 64) |
| `SUAR_TERMINAL_MAX_SESSIONS_PER_SERVER` | `8` | Concurrent terminal sessions per server (max 128) |
| `SUAR_TERMINAL_MAX_SESSIONS_TOTAL` | `32` | Concurrent terminal sessions globally (max 256) |
| `SUAR_TERMINAL_IDLE_TIMEOUT` | `10m` | Idle timeout; only meaningful input resets it (min 30s, max 1h) |
| `SUAR_TERMINAL_LIFETIME` | `4h` | Maximum session lifetime (min 5m, max 24h) |
| `SUAR_TERMINAL_OUTPUT_QUEUE` | `262144` | Bounded output queue bytes per session (64 KiB – 1 MiB) |
| `SUAR_TERMINAL_REVALIDATION_INTERVAL` | `60s` | Periodic re-authorization cadence for live sessions (min 5s, max 5m) |
| `SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL` | `30s` | SSH keepalive cadence (min 5s, max 2m) |
| `SUAR_TERMINAL_WS_PING_INTERVAL` | `30s` | WebSocket ping cadence for live terminal sessions (Go duration, e.g. `30s`; min 5s, max 2m) |
| `SUAR_TELEGRAM_API_BASE_URL` | `https://api.telegram.org` | Telegram Bot API base URL (`https://` required unless `SUAR_ALERT_ALLOW_INSECURE_HTTP=true`) |
| `SUAR_ALERT_ALLOW_INSECURE_HTTP` | `false` | Set `true` only to permit `http://` or local/private IPs for sandbox/internal alert destinations |
| `SUAR_ALERT_HTTP_TIMEOUT` | `10s` | Outbound alert notification request timeout (`1s`–`60s`) |
| `SUAR_TELEMETRY_RETENTION` | `720h` | Retention window for historical `server_metric_samples` (`1h`–`8760h`, default 30 days) |
| `SUAR_TELEMETRY_PRUNE_INTERVAL` | `1h` | Background cadence for batched retention pruning (`1m`–`24h`) |
| `SUAR_CERT_CHECK_INTERVAL` | `6h` | Polling cadence for SSL/TLS certificate checks (`1m`–`168h`) |
| `SUAR_PROBE_ALLOWED_CIDRS` | unset | Comma-separated opt-in private/CGNAT CIDRs permitted for Endpoint Probes & TLS checks (loopback, link-local, and metadata ranges remain permanently blocked) |
| `SUAR_PROBE_CONCURRENCY` | `8` | Maximum concurrent active endpoint probe executions (`1`–`64`) |
| `SUAR_PROBE_RETENTION_DAYS` | `30` | Retention window in days for `endpoint_probe_results` (`1`–`365`) |
| `SUAR_PROBE_ROLLUP_RETENTION_DAYS` | `90` | Retention window in days for `endpoint_probe_rollups_hourly` SLA rollups (`30`–`3650`) |
| `SUAR_STORAGE_POLL_INTERVAL` | `30m` | Interval between automatic Storage Health polls per server (`5m`–`24h`) |
| `SUAR_STORAGE_CONCURRENCY` | `4` | Maximum concurrent SSH Storage Health polls (`1`–`32`) |
| `SUAR_NETWORK_POLL_INTERVAL` | `15m` | Interval between automatic Network Exposure & Firewall polls per server (`5m`–`24h`) |
| `SUAR_NETWORK_CONCURRENCY` | `4` | Maximum concurrent SSH Network Exposure polls (`1`–`32`) |
| `SUAR_MCP_ENABLED` | `false` | Enables the optional MCP Server v2 endpoint (`POST /api/mcp`) and MCP token creation |
| `SUAR_MCP_RATE_LIMIT_RPM` | `60` | Per-token MCP requests-per-minute limit (clamped to `1`–`600`) |
| `SUAR_MCP_DISABLED_TOOLS` | unset | Comma-separated canonical MCP tool names disabled globally across all tokens |
| `SUAR_UPDATE_CHECK` | `true` | Enables admin-only cached backend checks against GitHub Releases (12h cache); set `false`/`0`/`no`/`off` for air-gapped deployments |

### Compose & Image Build Variables (`compose.yaml`)

| Variable | Default (`compose.yaml`) | Description |
|---|---|---|
| `SUAR_POSTGRES_DB` | `suar` | Bundled PostgreSQL database name |
| `SUAR_POSTGRES_USER` | `suar` | Bundled PostgreSQL user |
| `SUAR_POSTGRES_PASSWORD` | **required (no default)** | Bundled PostgreSQL password; `compose.yaml` fails fast via `${SUAR_POSTGRES_PASSWORD:?...}` if unset |
| `SUAR_BIND` | `127.0.0.1` | Host bind IP for the published HTTP port |
| `SUAR_PORT` | `8080` | Host port mapped to container port `8080` |
| `SUAR_IMAGE` | `localhost/suar` | Container image repository (e.g. `ghcr.io/terminalterbuka/suar`) |
| `SUAR_IMAGE_TAG` | `latest` | Container image tag (pin an explicit release tag such as `3.6.1` in production) |
| `SUAR_COMMIT` | `unknown` | Optional Docker build arg recording the Git commit SHA |
| `SUAR_BUILD_DATE` | `unknown` | Optional Docker build arg recording the image build timestamp |

Invalid values stop startup with an error naming every offending variable.

### Database connection, TLS, and secrets
Suar requires exactly one of `SUAR_DATABASE_URL` or `SUAR_DATABASE_URL_FILE`.
Setting both — or setting neither — is a startup error.

- **Bundled Compose defaults:** `compose.yaml` configures `postgres` via
  `SUAR_POSTGRES_DB` (default `suar`), `SUAR_POSTGRES_USER` (default `suar`),
  and `SUAR_POSTGRES_PASSWORD` (**required, no default** — `compose.yaml` fails
  fast via `${SUAR_POSTGRES_PASSWORD:?SUAR_POSTGRES_PASSWORD must be set in .env}`
  if unset), and wires `SUAR_DATABASE_URL` to `postgres:5432` on the isolated
  `suar-internal` bridge network.
- **Secret file injection (`SUAR_DATABASE_URL_FILE`):** Preferred when using
  Docker/Podman secrets. The target must be a regular file (`os.Lstat`, modes
  such as `0400`/`0444` accepted). When using `SUAR_DATABASE_URL_FILE` with
  Compose, provide a compose override file that omits `SUAR_DATABASE_URL` from
  `suar.environment` and mounts the secret file so both variables are never set
  simultaneously.
- **TLS for external PostgreSQL:** `sslmode=disable` is appropriate only for the
  container-local `suar-internal` network or local loopback development. When
  connecting to an external or remote PostgreSQL server, enforce TLS with
  `sslmode=require` or `sslmode=verify-full`.
- **Password redaction:** `Config` and `database.Open` redact DSN userinfo
  passwords and `password` query parameters from logs and startup/ping errors.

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
reverse-proxy and orchestrator probes. Inside the distroless container (which has no shell
or `curl`), `compose.yaml` probes the local server using `/usr/local/bin/suar healthcheck`.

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
following. Verify them before changing any database state:

- Run the commands from the **deployment project directory** containing the
  active `compose.yaml`, or pass its path explicitly with `-f <path>`.
- Use the **same Compose file and project identity** as the original deployment.
  `compose.yaml` declares `name: suar`; a different project name or a different
  Compose file selects a different project even when it also has a service
  named `suar` or `postgres`.
- Confirm the target before each operation with
  `docker compose -f compose.yaml config --services`,
  `docker compose -f compose.yaml config --volumes` and
  `docker compose -f compose.yaml ps`. The expected services are `suar` and
  `postgres`, the expected named volume is `suar-pgdata` mounted at
  `/var/lib/postgresql/data` on `postgres`, and the `suar` image must be the
  tag you recorded for this deployment. Never act on a different Compose
  project. If any of these do not match, STOP.

## Backup (pre-deployment)

A verified backup is a **prerequisite** for any upgrade that applies new schema
migrations. Backing up is not itself a rollback, and this document does not claim
that any backup or restore has been tested in your environment without a restore
rehearsal.

1. **Quiesce the application if you want an idle snapshot (optional for `pg_dump`).**
   `pg_dump` takes a transactionally consistent snapshot even while live, though
   stopping `suar` (`docker compose -f compose.yaml stop suar`) avoids mid-flight
   jobs or sessions during maintenance windows. Keep `postgres` running for
   `pg_dump`.
2. **Create a custom-format PostgreSQL dump outside the database volume.**
   Write the dump to a separate host path or object store that is not
   `suar-pgdata` and will not be removed with the container or volume:

   ```bash
   docker compose -f compose.yaml exec -T postgres \
     pg_dump -U "${SUAR_POSTGRES_USER:-suar}" -d "${SUAR_POSTGRES_DB:-suar}" -Fc \
     > "<backup-dir>/suar-$(date -u +%Y%m%dT%H%M%SZ).dump"
   ```

   If using an external PostgreSQL server instead of the bundled `postgres`
   service, run `pg_dump -Fc` directly against that server's connection string.
3. **Record recovery metadata.** Write down the application version, the exact
   `suar` image tag/digest deployed, the `postgres` image tag, the backup
   timestamp, and the verification result.
4. **Verify the backup archive.** Creating a file is not enough; verify the dump
   table of contents and rehearse restoration against a non-production database:

   ```bash
   pg_restore -l "<backup-dir>/suar-backup.dump"
   ```

   After rehearsing a restore into a disposable non-production PostgreSQL
   instance, verify schema and data:

   ```sql
   SELECT version, name FROM schema_migrations ORDER BY version;
   SELECT id, name FROM servers ORDER BY id LIMIT 1;
   ```

   These checks confirm archive readability and expected rows; only a restore
   rehearsal alongside the matching `SUAR_CREDENTIAL_KEY` demonstrates full
   operational recoverability.

## Upgrade

- Application startup runs `database.Migrate` before serving HTTP requests,
  serialized across concurrent startups via `pg_advisory_lock`.
- The migration runner refuses a database whose recorded `schema_migrations`
  version is newer than the binary supports (`backend/internal/database/migrate.go`).
  An older binary must therefore never be started against a database that
  already applied a newer migration.
- Create and verify the pre-deployment `pg_dump -Fc` backup above **before**
  upgrading.
- Deploy with an explicit tag, for example
  `SUAR_IMAGE_TAG=<target-image-tag> docker compose -f compose.yaml up -d`.
  `compose.yaml` defaults to `localhost/suar:latest`, which is not reproducible
  and is unsafe for a rollback plan. Record the exact tag or digest used.
- Do not remove the `suar-pgdata` volume or delete existing data as part of the
  upgrade.

## Rollback

Use this only when an upgraded deployment has already applied a newer migration
and you must return to an earlier application version. This is a
**point-in-time restore**, not a schema downgrade.

Follow the operational prerequisites above.

1. Stop traffic at the reverse proxy/load balancer, then stop the application
   container while leaving PostgreSQL running:
   `docker compose -f compose.yaml stop suar`.
2. Confirm `suar` is stopped (`docker compose -f compose.yaml ps`) and no other
   client is writing to the database.
3. Take a separate pre-rollback investigation dump of the current post-upgrade
   database before overwriting it:

   ```bash
   docker compose -f compose.yaml exec -T postgres \
     pg_dump -U "${SUAR_POSTGRES_USER:-suar}" -d "${SUAR_POSTGRES_DB:-suar}" -Fc \
     > "<backup-dir>/suar-post-upgrade-investigation.dump"
   ```

4. Restore the verified pre-deployment backup using `pg_restore --clean --if-exists`:

   ```bash
   docker compose -f compose.yaml exec -T postgres \
     pg_restore -U "${SUAR_POSTGRES_USER:-suar}" -d "${SUAR_POSTGRES_DB:-suar}" \
     --clean --if-exists --no-owner --no-privileges \
     < "<backup-dir>/suar-backup.dump"
   ```

5. Verify `schema_migrations` and a known `servers` row before starting `suar`:

   ```bash
   docker compose -f compose.yaml exec -T postgres \
     psql -U "${SUAR_POSTGRES_USER:-suar}" -d "${SUAR_POSTGRES_DB:-suar}" \
     -c "SELECT version, name FROM schema_migrations ORDER BY version;"
   ```

6. Verify the recorded target `suar` image is available locally and has the
   expected identity before starting:

   ```bash
   docker image inspect --format '{{.Id}}' <target-image-tag>
   ```

   Do not fall back to `localhost/suar:latest` if the recorded tag is missing.
7. Start with the explicit recorded tag:
   `SUAR_IMAGE_TAG=<target-image-tag> docker compose -f compose.yaml up -d`.
   Use the same Compose file and project identity as the original deployment.
8. Verify startup, the logged `schema_version`, login, server inventory, and
   basic server pages. Review `docker compose -f compose.yaml logs suar`, the
   `/api/v1/health` probe and `docker compose -f compose.yaml ps`; return
   traffic only after these checks pass.

**Data-loss warning:** everything written after the backup — new servers, audit
events, and monitoring snapshots — is lost when the older backup is restored.
Rollback returns the database to the backup's point in time; it does not merge or
downgrade newer data.

## Prohibited rollback methods

- Do not run an older binary/image against a database that has applied newer
  migrations; the runner deliberately refuses a newer schema.
- Do not delete or edit rows in `schema_migrations` to force startup.
- Do not manually drop tables or alter the PostgreSQL schema as a rollback
  procedure.
- Do not delete the `suar-pgdata` volume as a shortcut; that destroys data.
- Do not use a backup that has not been verified.

## Recovery limitations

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
