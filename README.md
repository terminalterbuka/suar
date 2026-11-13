# Suar

**Observe. Access. Operate.**

Suar is a web-first, agentless remote server operations platform for observing, accessing, and operating Linux servers through standard SSH/SFTP and related system interfaces.
It runs as a single container — no agent on managed servers and no packages on
the host.

*Suar* is the Indonesian word for a lighthouse or beacon (see
[ADR-007](docs/decisions/ADR-007-project-name.md)).

> Status: **v0.2.1 — RBAC enforcement.** The service skeleton, API boundary,
> database migrations, UI shell and container deployment exist, and users can
> sign in with server-side sessions while the backend enforces a centralized
> admin/operator/viewer permission matrix. Server management arrives next
> (see [docs/ROADMAP.md](docs/ROADMAP.md)).

## Quick start

```bash
podman compose up -d     # or: docker compose up -d
```

Open <http://127.0.0.1:8080>. By default the port binds to localhost only; put
a TLS reverse proxy in front for remote access (see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)).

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
