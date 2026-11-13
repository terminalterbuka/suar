# Suar — Claude Code Project Instructions

## Mission
Suar is a web-first, agentless remote server operations platform for observing, accessing, and operating Linux servers through standard SSH/SFTP and related system interfaces.

Core philosophy: **Observe. Access. Operate.**

The application manages Linux servers primarily through SSH/SFTP. It must be deployable using Docker or Podman and must not require host mutation on immutable operating systems.

## Current Baseline
- Project: Suar
- Binary/CLI: `suar` (`suar serve | healthcheck | version`)
- Environment namespace: `SUAR_*`
- Current version: v0.2.1
- Backend: Go
- Frontend: SvelteKit + TypeScript
- UI: Tailwind CSS + shadcn-svelte
- Terminal: xterm.js
- Editor: Monaco
- Database: SQLite first, PostgreSQL-compatible architecture
- API: REST + WebSocket
- Server access: SSH/SFTP
- Deployment: container-first
- Managed-server agent: none required

## Scope Discipline
Implement the requested phase only. Do not silently add Kubernetes, Terraform, Ansible replacement, cloud provisioning, CI/CD platform, SIEM, full Grafana replacement, DNS/firewall management, server provisioning, or plugin marketplace.

If a broader architectural change appears necessary, document it as a proposal/ADR instead of silently changing scope.

## Architecture Rules
1. Keep HTTP handlers thin.
2. Business logic belongs in application/domain services.
3. SSH/SFTP belongs behind explicit interfaces.
4. Frontend consumes the API rather than duplicating backend business logic.
5. Authorization is enforced server-side.
6. Secrets must never be logged.
7. Never store SSH private keys or passwords in plaintext.
8. Do not create a Suar agent on managed servers.
9. Prefer standard Linux facilities for host inspection.
10. Avoid unnecessary dependencies.
11. Do not introduce microservices for MVP.
12. Keep Docker and Podman support behind a runtime abstraction.

## Versioning — Mandatory
Suar uses Semantic Versioning: MAJOR.MINOR.PATCH.

The project starts at **v0.1.0**.

- PATCH: bug fixes and small corrections.
- MINOR: new backward-compatible features or milestones.
- MAJOR: breaking changes after the project matures.

During pre-1.0 development, prefer milestone progression such as:
`v0.1.0 -> v0.2.0 -> v0.3.0`

and fixes such as:
`v0.2.0 -> v0.2.1`

Never invent a version or claim work that was not implemented.

## Version Completion Protocol
At the end of every repository-changing task:
1. Run relevant tests/checks.
2. Update the canonical project version.
3. Update CHANGELOG.md.
4. Update docs if architecture or behavior changed.
5. Report previous version, new version, changes, checks, limitations, and next step.
6. Do not claim completion if required checks fail.

Do not commit unless explicitly requested.

## Definition of Done
Normally requires implementation, tests, error handling, security consideration, documentation where applicable, successful checks/build, version bump, and changelog entry.

## Communication
Use the blueprint as the default. Make the smallest reasonable assumption when needed and document it. Do not expand scope silently.
