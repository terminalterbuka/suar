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
| `SUAR_CREDENTIAL_KEY` | unset | Base64 32-byte key for the credential vault (inline) |
| `SUAR_CREDENTIAL_KEY_FILE` | unset | Path to a secret file holding the vault key |
| `SUAR_SSH_CONNECT_TIMEOUT` | `10s` | One overall budget for TCP dial + SSH handshake + auth (max 60s) |
| `SUAR_SSH_COMMAND_TIMEOUT` | `5s` | Per-remote-command budget (max 30s) |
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
every credential operation returns `503 key_unavailable` — connectivity tests
against servers with stored credentials do not run. Provide exactly one key
source in production:

- `SUAR_CREDENTIAL_KEY_FILE`: preferred. Deploy a 32-byte base64 key as a
  container secret (Docker/Podman compose secrets, mounted read-only). The
  file must be a regular file (not a directory, FIFO or symlink); secret-mount
  modes such as 0400/0444 are accepted.
- `SUAR_CREDENTIAL_KEY`: inline base64. Keep it in a compose `.env` file or a
  secret, never in shell history or commit history.

Setting both variables is a startup error. Generating a key:
`openssl rand -base64 32`. The key is read once at startup and never logged;
rotating it (or losing it) makes stored credentials `unavailable` — the
remedy is re-entering credentials per server, so keep the key in your
deployment secret store with a backup.

## Health
`GET /api/v1/health` returns `200` when all checks pass and `503` otherwise; suitable for
reverse-proxy and orchestrator probes.

## Terminal WebSocket behind a reverse proxy
The interactive terminal upgrades `GET /api/v1/servers/{id}/terminal` to a
WebSocket. The proxy must forward the `Upgrade` and `Connection` headers and
must present a `Host` whose host part matches `SUAR_TRUSTED_ORIGIN`'s host:
the origin gate compares the browser `Origin` byte-for-byte against
`SUAR_TRUSTED_ORIGIN`, and coder/websocket additionally requires the Origin
host to equal the request Host. Do not enable `changeOrigin`-style Host
rewriting for this route unless the rewritten host still matches the
configured origin.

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

## Backup
Stop the container (or use SQLite's online backup) and copy `suar.db` from the
`suar-data` volume. A documented backup/restore procedure is planned before v1.0.0.

Persist the database and deployment secrets/encryption keys. Never bake secrets into images.
The credential vault key is part of that set: a backup without it cannot decrypt
stored credentials.

The app should be proxy-friendly and may sit behind Caddy, Traefik, Nginx or another TLS reverse proxy.

Immutable hosts must not require package installation, host systemd units, kernel modules or undocumented filesystem mutation.
