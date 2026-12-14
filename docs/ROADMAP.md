# Suar Roadmap

## Shipped Milestones (`v0.1.x` – `v1.3.0`)

- **`v0.1.x` – `v0.2.x` — Foundation, Auth & RBAC:** Go backend + SvelteKit SPA, container-first Docker/Podman deployment, Argon2id authentication, HttpOnly sessions, and deny-by-default RBAC (`requirePermission`).
- **`v0.3.x` — Server Management Core:** Server inventory CRUD, AES-256-GCM credential vault (`SUAR_CREDENTIAL_KEY[_FILE]`), strict host-key trust flow (scan → verify → trust/revoke), and SSH capability detection.
- **`v0.4.x` — Interactive WebSSH Terminal:** WebSocket PTY terminal (`xterm.js`) with multi-tab sessions, strict `Origin` gate, idle/lifetime watchdogs, and fail-closed audit open/close pairs.
- **`v0.5.x` — Fleet Monitoring & Organization:** Scheduled SSH collector, Fleet Overview, Server Groups & Tags, and PostgreSQL storage migration.
- **`v0.6.x` – `v0.9.x` — Files, Logs, Runtime, Alerting & Runbooks:** SFTP File Manager, systemd/Docker/Podman Runtime Inspector, journald/container Logs (snapshot + live follow), Alerting (Telegram & Webhook), Historical Telemetry, and parameterized Fleet Runbooks.
- **`v1.0.x` — Production Hardening:** TOTP 2FA with recovery codes, central SSH Key Vault with rotation, Scoped RBAC (`AccessScopeFilter` by groups/tags), and searchable Audit Log.
- **`v1.1.x` — Operations & UX Polish:**
  - Hybrid `/fleet` with 24-sample mini heartbeat bar & uptime percentage (`V110-01`)
  - Agentless SSL/TLS Certificate Monitoring & expiry alerting (`V110-02`)
  - Inline SFTP Text/Config File Editor with 1 MiB / UTF-8 / conflict guards (`V110-03`)
  - Strictly read-only OS Package Updates & Reboot-Required detection (`apt`, `dnf`/`yum`, `apk`) (`V110-04`)
  - Primary bootstrap administrator delete/demote protection (`v1.1.3`)
- **`v1.2.0` — SSH Jump Host (Bastion):** 1-hop `ProxyJump` connectivity across all SSH/SFTP subsystems, `ON DELETE RESTRICT` dependency protection, `server.jump_host_updated` audit events, and anti-leak `jumpSSHConn` lifecycle.
- **`v1.3.0` — Agentless Power (Watt) & Energy (kWh) Monitoring:** Strictly read-only multi-source power collector (`IPMI`, `UPS`, `hwmon`, `RAPL`, and TDP estimation fallback), 24h/7d/30d `kWh` accumulation, Fleet & Server Detail power telemetry UI, and per-server power configuration (`auto` / `manual_estimate` / `disabled`).

---

## Future Direction (`v1.3.x+`)

- Multi-arch container image publishing (`linux/amd64`, `linux/arm64`) via tag-triggered GHCR releases.
- Scheduled maintenance windows / alert silencing rules and notification digest options.
- Expanded runbook templates and read-only compliance/drift snapshots while staying strictly agentless.
- Optional commercial / Pro enterprise capabilities (SSO/OIDC, team workspaces, priority support) alongside the AGPLv3 open-source core.
