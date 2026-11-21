# Suar Roadmap

## v0.1.x — Foundation (shipped in v0.1.2)
Repository, architecture, Go backend skeleton, SvelteKit frontend skeleton, configuration, database foundation, container build, basic CI and documentation.

## v0.2.x — Authentication and RBAC (complete)
Authentication core shipped in v0.2.0, RBAC enforcement in v0.2.1:

- v0.2.0 — Authentication core: Argon2id password hashing, first-run admin
  bootstrap from environment variables, persistent SQLite sessions with HttpOnly cookies,
  login/logout/current-user API, auth middleware, per-IP login rate limiting and the
  auth-gated frontend shell.
- v0.2.1 — RBAC enforcement: centralized permission catalog
  (`servers.*`, `users.manage`, `settings.manage`) and role matrix, deny-by-default
  `requirePermission` middleware, effective permissions exposed via `/auth/me` and a
  fail-closed frontend helper. Server Management itself moves to v0.3.x so the
  authorization foundation is in place before servers exist.

Known limitations deferred: the login rate limiter is process-local (single-instance only,
no Redis yet) and does not account for trusted reverse proxies, since X-Forwarded-For is
not trusted. Revisit both when multi-instance or proxied deployments arrive.

## v0.3.x — Server Management Core (complete)
Managed server registration, encrypted credential storage, SSH connectivity and
capability detection on top of the authentication and authorization foundations.
From here on, new endpoints register with `requirePermission`.

- v0.3.0 — Server Management Core: server inventory CRUD with unique names and
  host/port pairs; AES-256-GCM credential vault with per-server AAD and
  optional `SUAR_CREDENTIAL_KEY[_FILE]` key loading (soft-fail without a key);
  SSH connectivity with one overall connect budget, per-command budgets and a
  fixed read-only capability detection set; strict host-key trust flow
  (scan → out-of-band verification → trust → revoke, never auto-trusted);
  server API endpoints registered with the RBAC gate; frontend list,
  registration, detail and edit pages. Migration `0003_servers`; ADR-010.

Known limitations deferred: host-key revocation does not yet offer a "replace
changed key" shortcut (revoke → scan → trust is the deliberate path); capability
detection is sequential by design; remote process termination after a command
timeout is best-effort; no per-server credential key rotation tooling yet.

## v0.4.x — Terminal (complete)
WebSocket, xterm.js, SSH PTY, resize, reconnect and session cleanup.

- v0.4.0 — Interactive Terminal: one WebSocket = one SSH session over a
  fixed ten-step upgrade pipeline (auth, origin gate, `servers.connect`,
  trust/credential checks, atomic reservation, fail-closed audit open,
  deadline-bounded upgrade, SSH dial, PTY); strict lifecycle with idle
  (input-only reset) and lifetime watchdogs, SSH/WS keepalives, fail-closed
  revalidation over the token hash, logout that reaps all of a user's
  terminals; semantic close codes 4000–4009; audit open/close pairs in
  migration `0004_audit_events` with startup recovery; xterm.js frontend
  with per-session (non-resumable) reconnect. ADR-011.
- v0.4.1 — Terminal Tabs: multiple same-server terminal tabs on the existing
  terminal page, each with its own xterm view, WebSocket, SSH/PTY session and
  audit pair. Hidden tabs keep their scrollback; only the active tab fits and
  takes focus. Backend limits, authorization, audit and lifecycle are unchanged.

Known limitations deferred: session reconnect is deliberately a new session
(no resumable state); the login rate limiter remains process-local; SFTP and
background-log streaming remain future work (planned WebSocket groups).

## v0.5.x — Monitoring
CPU, memory, disk, load, uptime, metric collection and basic charts.

- v0.5.0 (implemented, unreleased): Fleet Overview, server groups/tags,
  latest-snapshot monitoring with scheduled and on-demand refresh, and
  migration `0005_fleet_monitoring`. Snapshot-based only; no historical
  metrics or alerting.

## v0.6.x — Files and Logs
SFTP browser, upload/download, editing, journal logs, container logs and live follow.

## v0.7.x — Operations
systemd, Docker, Podman, jobs and bulk operations.

## v0.8.x — Security/Audit Expansion
RBAC refinement, audit improvements, dangerous-operation confirmations and hardening.

## v0.9.x — Alerts
Rules, alert state, webhooks and notification integrations.

## v0.10.x — Certificates and Polish
TLS certificate monitoring, UI refinement, performance and reliability work.

## v1.0.0 — First Production Release
Only after core workflows, security review, deployment, backup/recovery, tests and upgrade path are stable.

Milestone numbering shifted at v0.3.0: Server Management moved from the v0.2.x
remainder to its own milestone, and the phases that follow were renumbered.
