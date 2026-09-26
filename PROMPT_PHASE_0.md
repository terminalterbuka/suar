# OpsBeacon Phase 0 — Claude Code Implementation Prompt

You are implementing Phase 0 of OpsBeacon.

Read these files before changing code:
- CLAUDE.md
- docs/PRODUCT.md
- docs/ARCHITECTURE.md
- docs/SECURITY.md
- docs/DEVELOPMENT.md
- docs/DEPLOYMENT.md
- docs/ROADMAP.md
- docs/decisions/*

## Goal
Build the project foundation only.

Do NOT implement server management UI, terminal, monitoring, SFTP, logs, containers, alerts, certificates or jobs. Those belong to later phases.

## Phase 0 Deliverables
1. Initialize repository structure.
2. Create Go backend.
3. Create SvelteKit + TypeScript frontend.
4. Establish a clean API boundary.
5. Add configuration handling.
6. Add SQLite database foundation and migrations mechanism.
7. Add basic health endpoint.
8. Add frontend application shell.
9. Add container build.
10. Add Docker Compose / Podman Compose deployment.
11. Add basic CI/check scripts.
12. Add tests for the foundation.
13. Add a visible application version endpoint or equivalent.
14. Ensure the canonical project version starts at v0.1.0 unless the repository already contains a later valid version.

## Important
Do not over-engineer. Do not introduce microservices. Do not add Redis, PostgreSQL, Kubernetes, Prometheus or other infrastructure unless explicitly required by the blueprint.

## Completion Protocol
At the end:
- run backend tests
- run frontend checks/build
- build the container
- inspect git diff/status
- update CHANGELOG.md
- update the version according to CLAUDE.md
- provide a concise completion report

The report MUST contain:
```text
Previous version:
New version:

Implemented:
- ...

Checks:
- ...

Known limitations:
- ...

Next recommended task:
- ...
```

Do not claim completion if required checks fail.
