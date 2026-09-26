# Changelog

## [v0.1.2] — Project Rename: OpsBeacon → Suar

Maintenance release. No functional feature changes; Phase 0 behaviour is unchanged.

### Changed
- Project renamed from **OpsBeacon** to **Suar** (tagline unchanged: *Observe. Access. Operate.*).
- Binary/CLI renamed from `opsbeacon` to `suar` (`suar serve`, `suar healthcheck`, `suar version`);
  entrypoint moved from `backend/cmd/opsbeacon` to `backend/cmd/suar`.
- Go module renamed from `opsbeacon` to `suar`; imports and `-ldflags` paths updated.
- Environment namespace renamed from `OPSBEACON_*` to `SUAR_*` (no compatibility aliases;
  the project was never released). Frontend dev proxy variable is now `SUAR_API_URL`.
- Default SQLite file renamed from `opsbeacon.db` to `suar.db` (`/data/suar.db` in the image).
- Container image renamed to `localhost/suar`; compose project `suar`, service `suar`,
  volume `suar-data`. All container hardening settings are unchanged.
- `/api/v1/version` now reports `"name": "Suar"`; UI title, sidebar and dashboard text say Suar.
- Frontend package renamed to `suar-frontend`.
- Documentation, ADRs, CLAUDE.md, scripts and CI updated to the new identity; product
  description aligned across README, CLAUDE.md and docs/PRODUCT.md.

### Added
- ADR-007 recording the project name, its meaning, and Suar's independence from Lightkeeper.

## [v0.1.1] — Phase 0: Foundation Implementation

Version rationale: the roadmap assigns the foundation to v0.1.x, so Phase 0 is recorded as
v0.1.1 rather than a new minor milestone (v0.2.x is reserved for server management).

### Added
- Repository structure: `backend/`, `frontend/`, `scripts/`, root `VERSION` as the canonical version.
- Go backend (`backend/`, Go 1.27) with `serve`, `healthcheck` and `version` commands and graceful shutdown.
- Environment configuration (`OPSBEACON_*`) with validation that reports every invalid variable.
- SQLite foundation using the pure-Go `modernc.org/sqlite` driver (WAL, foreign keys, busy timeout).
- Embedded, versioned, forward-only migration runner (`schema_migrations`), transactional per
  migration, refusing databases newer than the binary; baseline migration `0001_baseline` (`app_settings`).
- REST API boundary under `/api/v1`: `GET /api/v1/health` (200/503, no internal error details),
  `GET /api/v1/version` (version, commit, build date, Go version), stable JSON error envelope,
  JSON 404 for unknown API routes.
- HTTP middleware: panic recovery without stack-trace leakage, request logging (method, path,
  status, duration only), security headers.
- SPA static serving with client-route fallback and immutable-asset caching.
- SvelteKit + TypeScript frontend (Svelte 5, `adapter-static`) with Tailwind CSS v4 and
  shadcn-svelte (button, card, badge); application shell with sidebar navigation, version
  display, and a dashboard showing service health and build info.
- Typed frontend API client (`src/lib/api`) with `ApiError` mapping.
- Multi-stage `Dockerfile` producing a ~15 MB distroless, non-root image with built-in health probe.
- `compose.yaml` for `podman compose` / `docker compose`: named data volume, localhost-only
  port binding, read-only root filesystem, dropped capabilities, `no-new-privileges`, health check.
- Scripts: `scripts/check.sh` (runs tools locally or in containers), `scripts/check-version.sh`,
  `scripts/build-image.sh` (Podman/Docker runtime selection).
- GitHub Actions CI: version consistency, backend (gofmt, vet, race tests, build), frontend
  (check, test, build), container image build.
- Tests: config, database/migrations, health service, HTTP API and SPA serving (Go);
  API client (Vitest).
- Docs: root README; DEVELOPMENT, DEPLOYMENT, API and ARCHITECTURE updated for the implementation.

### Security
- No authentication yet: only the public health and version endpoints exist. The compose file
  binds to `127.0.0.1` by default.
- Logs exclude query strings, headers and bodies; configuration logging is limited to non-secret fields.

## [v0.1.0] — Foundation Baseline

### Added
- Initial OpsBeacon product definition.
- Web-first architecture.
- Go backend decision.
- SvelteKit + TypeScript frontend decision.
- Agentless SSH/SFTP architecture.
- SQLite-first persistence strategy.
- Docker/Podman deployment strategy.
- Security and RBAC baseline.
- Initial roadmap.
- Claude Code project instructions.

### Status
Foundation specification established. Implementation has not yet begun.
