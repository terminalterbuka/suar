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

## Health
`GET /api/v1/health` returns `200` when all checks pass and `503` otherwise; suitable for
reverse-proxy and orchestrator probes.

## Backup
Stop the container (or use SQLite's online backup) and copy `suar.db` from the
`suar-data` volume. A documented backup/restore procedure is planned before v1.0.0.

Persist the database and deployment secrets/encryption keys. Never bake secrets into images.

The app should be proxy-friendly and may sit behind Caddy, Traefik, Nginx or another TLS reverse proxy.

Immutable hosts must not require package installation, host systemd units, kernel modules or undocumented filesystem mutation.
