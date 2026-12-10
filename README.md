# Suar

**Observe. Access. Operate.**

Suar is a web-first, agentless remote server operations platform for observing, accessing, and operating Linux servers through standard SSH/SFTP and related system interfaces.
It runs with a single application container backed by PostgreSQL — no agent on
managed servers and no packages on the host.

*Suar* is the Indonesian word for a lighthouse or beacon (see
[ADR-007](docs/decisions/ADR-007-project-name.md)).

> Status: **v0.6.0.** Authentication and RBAC, server inventory with an
> AES-256-GCM credential vault and explicit host-key trust, interactive WebSocket
> PTY terminal, fleet overview with scheduled monitoring, structured read-only
> log viewer, and SFTP file manager (see [CHANGELOG.md](CHANGELOG.md) and
> [docs/ROADMAP.md](docs/ROADMAP.md)).

## Quick start

```bash
cp .env.example .env     # set SUAR_POSTGRES_PASSWORD and bootstrap/vault secrets
podman compose up -d     # or: docker compose up -d
```

Compose starts the `suar` container and a `postgres` (`postgres:16-alpine`)
service on an isolated internal network. Open <http://127.0.0.1:8080>. By default
the port binds to localhost only; put a TLS reverse proxy in front for remote
access (see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

## Repository layout

```text
backend/     Go service (cmd/suar, internal/…)
frontend/    SvelteKit + TypeScript SPA (Tailwind CSS, shadcn-svelte)
scripts/     check / build helpers (run tools in containers if not installed)
docs/        product, architecture, security, API and ADRs
Dockerfile   multi-stage image build
compose.yaml Podman/Docker Compose deployment
VERSION      canonical project version
```

## Development

```bash
scripts/check.sh           # all backend + frontend checks
scripts/check.sh --image   # …and build the container image
```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).
