# Suar Development Guide

Development should work with Podman or Docker. Do not require application dependencies installed directly on an immutable host.

## One-shot checks
```bash
scripts/check.sh            # version, gofmt, vet, test, build, frontend check/test/build
scripts/check.sh --image    # also builds the container image
scripts/check-version.sh    # VERSION / frontend package.json / CHANGELOG consistency
scripts/build-image.sh      # build localhost/suar:<version> and :latest
```
The scripts use local `go`/`npm` when present; otherwise they run the same commands in
`golang:1.27-alpine` / `node:24-alpine` containers. The container runtime is Podman if
available, else Docker; override with `CONTAINER_RUNTIME=docker`.

## Backend checks
```bash
cd backend
go test ./...
go vet ./...
go build ./...
```

Run locally (API only, database in `backend/data/`):
```bash
cd backend
SUAR_ENV=development go run ./cmd/suar
```
To serve a built frontend as well, set `SUAR_WEB_DIR=../frontend/build`.

## Frontend checks
```bash
cd frontend
npm ci
npm run check
npm test
npm run build
```
Use the package manager selected by the lockfile (npm, `package-lock.json`).

Without Node.js on the host, run the dev server in a container (the Vite proxy forwards
`/api` to the backend; `SUAR_API_URL` overrides the target):
```bash
podman run --rm -it --network host -v "$PWD/frontend":/w:Z -w /w \
  -e SUAR_API_URL=http://localhost:8080 docker.io/library/node:24-alpine \
  sh -c 'npm ci && npm run dev -- --host 127.0.0.1'
```

## Code layout
```text
backend/cmd/suar        entrypoint: serve | healthcheck | version
backend/internal/config      environment configuration + validation
backend/internal/database    SQLite connection, embedded versioned migrations
backend/internal/health      health-check application service
backend/internal/httpapi     HTTP transport (thin handlers, middleware, SPA serving)
backend/internal/version     build metadata (injected via -ldflags)
frontend/src/lib/api         typed REST client (no business logic)
frontend/src/lib/components  shadcn-svelte UI components
frontend/src/routes          application shell and pages
```

## Migrations
Migrations live in `backend/internal/database/migrations/NNNN_description.sql`, are embedded
in the binary and applied at startup in order, each in its own transaction, recorded in
`schema_migrations`. They are forward-only: never edit an applied migration — add a new one.
The binary refuses to start against a database with a newer schema than it knows. Keep SQL
portable where practical (ADR-005). Document destructive migrations in the CHANGELOG.

## Testing
Prefer unit tests for domain/application logic, integration tests for SSH/database behavior, frontend component tests for important UI behavior, and end-to-end tests for critical workflows.

Integration tests should use a disposable containerized SSH server rather than a real production server.

Keep functions focused and use explicit interfaces around external systems. Do not over-engineer abstractions before a concrete need exists.

## Versioning
The canonical version is the repository-root `VERSION` file. It is injected into the Go
binary at build time and exposed at `GET /api/v1/version`. `frontend/package.json` and the
latest `CHANGELOG.md` entry must match it (`scripts/check-version.sh`, also run in CI).

Every repository-changing task updates the version and CHANGELOG.
