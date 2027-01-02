# Suar

English | [Bahasa Indonesia](README.id.md)

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=coverage)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)

**Observe. Access. Operate.**

**Suar** is an agentless Linux server operations console over SSH. Manage monitoring, incident response, WebSSH terminals, SFTP files, logs, runbooks, security posture, and approvals from a single lightweight Go binary and SvelteKit UI backed by PostgreSQL, with zero agents installed on managed hosts.

- **Documentation:** [suar.terminalterbuka.com](https://suar.terminalterbuka.com)
- **Guides & FAQ:** [suar.terminalterbuka.com](https://suar.terminalterbuka.com) · [Deployment Guide](docs/DEPLOYMENT.md) · [Security Model](docs/SECURITY_MODEL.md) · [MCP Guide](docs/MCP.md)
- **Releases:** [GitHub Releases](https://github.com/terminalterbuka/suar/releases) · [Changelog](CHANGELOG.md)
- **Security:** [SECURITY.md](SECURITY.md)

---

## Key Features

- **Agentless SSH Monitoring & Fleet Radar:** Collect CPU, memory, disk/inode, network, thermal, storage (`SMART`, `NVMe`, `ZFS`, `mdadm`), power/energy, OS update, and service/container watchlist telemetry over outbound-only SSH, including multi-hop jump hosts and a live polar Fleet Radar view.
- **WebSSH Terminal, SFTP & Runtime Control:** Multi-tab WebSSH workspace with split panes, SFTP file browser and inline editor, `systemd`/Docker/Podman runtime management, and live or historical log inspection.
- **Fleet Runbooks & Schedules:** Parameterized multi-server script execution with bounded output, recurring cron schedules in IANA timezones, and scope inheritance or overrides.
- **Alerting, Probes, Maintenance & Forensics:** Active HTTP/HTTPS/TLS/TCP endpoint probes with anti-SSRF protection and TLS/header grading, multi-channel alerting (Telegram, Webhook, `ntfy`, SMTP) with priority routing and snoozes, scheduled maintenance windows with Uptime SLA exclusion, and auto-forensics snapshots with Markdown postmortems.
- **Security Posture, Drift, Auth Watch & Approvals:** Agentless Linux hardening audits, posture and port drift detection, fleet-wide `authorized_keys` mapping, persistence watch, auth/login anomaly watch, Just-in-Time (JIT) break-glass access with instant WebSSH revocation, and Four-Eyes Human-in-the-Loop (HITL) approvals.
- **MCP Server, Scoped RBAC, OIDC & Backups:** Optional scoped Model Context Protocol (MCP) server for AI assistants with per-token HITL guardrails, group/tag-scoped RBAC, TOTP 2FA, OIDC/SSO, fail-closed audit logging, and portable encrypted `.suarbak` backups.
- **Live Notifications & Hardened Runtime:** Real-time SSE notifications and alert audio, running in a minimal non-root distroless container with PostgreSQL on an isolated internal network.

For full feature guides, architecture details, and configuration references, visit **[suar.terminalterbuka.com](https://suar.terminalterbuka.com)**.

---

## Quick Start

Suar runs with **Docker Compose** or **Podman Compose** using [`compose.yaml`](compose.yaml) and PostgreSQL.

1. Create `.env` from `.env.example` and set required secrets (`SUAR_POSTGRES_PASSWORD`, `SUAR_CREDENTIAL_KEY`, `SUAR_BOOTSTRAP_ADMIN_USERNAME`, `SUAR_BOOTSTRAP_ADMIN_PASSWORD`, and `SUAR_TRUSTED_ORIGIN`):

```bash
cp .env.example .env
echo "SUAR_POSTGRES_PASSWORD=$(openssl rand -hex 32)"
echo "SUAR_CREDENTIAL_KEY=$(openssl rand -base64 32)"
echo "SUAR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)"
```

2. Start Suar (build locally or pull the published GHCR image):

```bash
# Build locally from source
docker compose up -d --build
# or: podman compose up -d --build

# Or use the published GHCR image (pin a tag from GitHub Releases for production)
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest docker compose up -d
# or: SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest podman compose up -d
```

By default, Suar binds to `127.0.0.1:8080` and runs database migrations automatically on startup. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [suar.terminalterbuka.com](https://suar.terminalterbuka.com) for TLS reverse proxy setup, air-gapped bundles (`./scripts/pack-offline-release.sh`), and full environment variable references.

---

## Development

```text
backend/      Go API, SSH/SFTP engine, monitoring, security, RBAC, and migrations
frontend/     SvelteKit + TypeScript SPA (Tailwind CSS, shadcn-svelte)
scripts/      Verification, container build, and offline bundle helpers
docs/         Architecture, security, API, MCP, and deployment guides
compose.yaml  Hardened Docker/Podman Compose deployment
```

Run the full containerized verification suite (Podman or Docker):

```bash
./scripts/check.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for local workflow details.

---

## Support & Inspiration

If Suar helps you run your infrastructure, you can support ongoing development:

[![☕ Support on Saweria](https://img.shields.io/badge/☕_Support_on_Saweria-10b981?style=flat-square&labelColor=0f172a)](https://saweria.co/terminalterbuka)

Suar's agentless SSH-first approach was conceptually inspired by [Lightkeeper](https://github.com/kalaksi/lightkeeper) and built independently from scratch as a self-hosted, multi-user operations platform.

---

## License

Suar is free software licensed under the **GNU Affero General Public License (AGPLv3)**. See [LICENSE](LICENSE).

For commercial licensing inquiries or feedback, contact `admin@terminalterbuka.com`, or open a GitHub Issue for bugs and feature requests.
