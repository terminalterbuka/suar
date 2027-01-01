# Suar

English | [Bahasa Indonesia](README.id.md)

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=terminalterbuka_suar&metric=coverage)](https://sonarcloud.io/summary/new_code?id=terminalterbuka_suar)

**Observe. Access. Operate.**

**Suar** (`v3.0.0`) is an agentless Linux server operations console over SSH — *Observe, Access, and Operate* your fleet from a single lightweight Go binary + SvelteKit UI backed by PostgreSQL. Zero agents or packages are installed on target servers, keeping your attack surface small while unifying monitoring, incident operations, OIDC/SSO, terminals, file editing, logs, runbooks, MCP Server v2, and encrypted backups.

<a href="https://suar.terminalterbuka.com"><img src="https://suar.terminalterbuka.com/media/hero-fleet.webp" alt="Suar v3.0.0 Fleet Overview" /></a>

> **Explore Suar live:** Visit [suar.terminalterbuka.com](https://suar.terminalterbuka.com) for the demo video, full `v3.0.0` screenshot tour, and interactive MCP v2 Scope Explorer.

---

## Key Features

- **Scheduled Maintenance Windows & SLA Exclusion (`/alerts`):** Plan one-time or 5-field recurring cron maintenance windows in any IANA timezone (DST-safe and midnight-crossing), automatically suppress firing alerts during maintenance, exclude planned downtime from `24h`/`7d`/`30d` Uptime SLA calculations (`maintenance_excluded_seconds`), and display calm *Quiet Fleet* `In Maintenance` badges across Fleet Overview and Server Detail.
- **Auto-Forensics Snapshots & Incident Postmortems (`/alerts`):** Automatically trigger a bounded, read-only diagnostic SSH snapshot (`uptime`/load, top CPU/memory processes, `free`/`df`, `ss`/recent kernel errors; 10s timeout, strict 32 KiB UTF-8 cap) on `OK → Firing` alert transitions, inspect collapsible snapshots alongside draft/final postmortem notes, and export clean Markdown (`.md`) incident postmortems.
- **Native `ntfy` & `SMTP` Alert Channels + Priority Alert Routing (`/alerts`):** Deliver alerts via Telegram, Webhook, native pure-Go `ntfy` (Bearer/Basic/None auth, severity priority mapping), and pure-Go `SMTP` (`STARTTLS`/`SMTPS`/`None`) — all dialing through Suar's anti-SSRF `SafeDialer` with encrypted secrets, one-click **Send Test**, priority-ordered severity & server-group routing rules (with legacy fallback when no routing rules are active), and full `.suarbak` cross-host re-encryption support.
- **OIDC / SSO Authentication (`/settings` & `/login`):** Enterprise single sign-on via `coreos/go-oidc/v3` with PKCE `S256`, single-use state/nonce verification, `SafeDialer`-backed discovery/JWKS/token exchange, fail-closed exact OIDC group-to-role and `ScopeFilter` mappings, live discovery testing, and optional local password login disablement while preserving break-glass local sign-in for the primary bootstrap admin.
- **In-App Notification Center, Live SSE Feed & Offline *What's New*:** Real-time RBAC-scoped `NotificationBell`, live toast stack, and dynamic unread tab title powered by Server-Sent Events (`GET /api/v1/events`) with `BroadcastChannel` multi-tab deduplication, opt-in Browser Desktop Notifications (HTTPS/`localhost`), zero-asset Web Audio API alert chime (works over LAN HTTP with 6s anti-storm cooldown), fullscreen `/radar` audio/notification controls, embedded offline post-upgrade **What's New** modal, and admin-only cached update checker (`SUAR_UPDATE_CHECK=false` for air-gapped deployments).
- **MCP Server v2 (`POST /api/mcp`):** Off by default (`SUAR_MCP_ENABLED=false`). Exposes **28 tools** across **6 granular scopes** (`observability:read` default including `get_approval_status` + 5 opt-in scopes: `logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`) with admin-only `runbooks.mcp_allowed` double-lock, per-token HITL `approval_mode` (`none`/`mutating_only`/`all_exec`) and `max_blast_radius` guardrails, live RBAC/`ScopeFilter` enforcement, fail-closed `audit_events.source='mcp'` logging, and permanent security red lines — see [docs/MCP.md](docs/MCP.md).
- **Fleet Radar (`/radar`):** Real-time polar SVG radar topology view powered by a single-CTE `GET /api/v1/radar/snapshot` endpoint (zero N+1, `ScopeFilter`-isolated), with `Latency` (logarithmic) & `Pressure` concentric rings, dynamic group sectors, deterministic anti-overlap, auto-clustering for dense fleets, pure-CSS sweep beam & phosphor afterglow, Quick Inspector (lazy-fetched 15m SSH latency sparkline & active alerts via `AbortController`), clickable summary pills, **NOC Fullscreen** mode with live audio/notification controls, and Light/Dark mode parity.
- **Agentless Power (Watt) & Energy (kWh) Monitoring:** Strictly read-only multi-source power measurement (`IPMI` DCMI/SDR, `UPS` NUT/`apcaccess`, Linux `hwmon`, Intel/AMD `RAPL`, or `estimated` TDP fallback from `Idle Watts` / `Max TDP Watts`), 24h/7d/30d `kWh` energy accumulation, Fleet active power & energy totals, and `Power Draw` trend charts.
- **Optional Chained SSH Jump Hosts (up to 5 Hops):** Reach private-network servers transparently through a flat, explicit jump host chain across monitoring, WebSSH, SFTP, runtime control, logs, runbooks, and host-key scans — with per-hop error reporting, reverse teardown, and `ON DELETE RESTRICT` dependency protection.
- **Server Organization & Scoped RBAC:** Organize servers with Groups & Tags (including atomic assignment when adding a server), multi-select **Bulk Server Actions** (`/servers`: snooze, fleet visibility, group, tags, delete with all-or-nothing RBAC and fail-closed auditing), and restrict operator/viewer visibility with group/tag-based `ScopeFilter` across every endpoint and view.
- **Fleet Overview & Deep `/proc` Observability:** Real-time CPU breakdown (`User`, `System`, `Iowait`, `IRQ`, `Other`), RAM, Disk, Load Averages with `sar -q` queue metrics (`runq-sz`, `plist-sz`, `blocked`) vs vCPU count, primary-interface Network `RX`/`TX` throughput and errors, `/sys` hardware thermal monitoring (`hwmon` / `thermal_zone` with `<= 0°C` zero-channel filtering, `TemperatureCard` `Chart | Sensors` tabs, and graceful VPS degradation), auto-hidden `Power & Energy Usage` card on VPS without power sensors, per-server `Pin` to top (`lg:col-span-2`, persisted in `localStorage`) & expandable full-screen charts, browser-local timestamp formatting with UTC hover tooltips, `List`/`Grid` inventory view with group/tag/status filters on Servers, and URL-synced Fleet filters.
- **Pluggable Diagnostics & Security Triage + Scheduled Digests:** Run non-root read-only checks (`dmesg` kernel errors, SSH `bruteforce` & connection anomalies, `failed_services` systemd units) on demand from each server's **Diagnostics & Triage** tab or via **Scheduled Reports** (`/alerts`) with multi-time daily IANA timezone schedules, bounded parallel host execution, and consolidated Telegram/Webhook digests.
- **Interactive WebSSH Terminal & Workspace (`/terminal`):** Multi-tab xterm.js PTY terminal over WebSocket (up to 8 concurrent sessions per user) with a dedicated **Terminal Workspace** featuring a collapsible naturally-sorted Server Picker, desktop split 2-pane layout, Quick Connect (`Ctrl+Shift+K`), `Alt+1–8` switching, a collapsible **SFTP Drawer** (directory browsing, inline text editor, upload/download), strict `Origin` enforcement, session limits, keepalives, and fail-closed audit open/close pairs.
- **SFTP File Manager & Inline Editor:** Directory browser, upload/download, mkdir/rename/delete, and a built-in inline text/config editor (1 MiB cap, binary/UTF-8 guard, conflict check).
- **Runtime Inspector & Logs (> 7 Days):** Inspect and control `systemd` units and Docker/Podman containers, browse/live-tail `journald` and container logs, query `14d`/`30d` or custom `since`/`until` `journalctl` ranges, and inspect allowlisted rotated host log archives (plain & `.gz`, including system, web, DB, and mail logs) directly on target servers.
- **OS Package Updates & Reboot Badge:** Strictly read-only detection of pending updates, security updates, and reboot-required status across `apt`, `dnf`/`yum`, and `apk` without mutating remote package caches.
- **Fleet Runbooks & Scheduling:** Parameterized multi-server script execution with live status and bounded output, plus one-time and recurring 5-field cron schedules (`tzdata` IANA timezones), PostgreSQL lease locking, anti-overlap & misfire policies, and explicit `inherit`/`override` scope modes with live effective target previews.
- **Agentless Linux Hardening Audit, Security Drift, Fleet `authorized_keys` Map, Persistence Watch, Auth/Login Watch & JIT/HITL Approvals (`/security`):** Strictly read-only 16-check POSIX SSH hardening auditor (`128 KiB` cap, `15s` timeout) plus 15-minute read-only Auth & Login Anomaly Watch (`64 KiB` cap, `10s` timeout, zero mistyped-password leaks) across Debian/Ubuntu, RHEL/Alma/Rocky, Alpine/BusyBox, and WHM/CloudLinux (`ufw`/`firewalld`/`nftables`/`iptables`/`csf`, plus `Fail2ban`/`CrowdSec`/`CSF-LFD` guard monitoring) with deterministic `0–100` / `A`–`F` posture scoring, least-privilege `restricted` check coverage, per-finding waivers, persistent `reboot_required_since` & kernel mismatch tracking, posture & public-port drift detection with scoped `Accept as Baseline`, fleet-wide SSH `authorized_keys` inventory & `Trusted`/`Revoked` key catalog, Persistence Watch (`ld.so.preload`, `cron`, `systemd`, startup hooks), new login IP / new Linux user / guard degradation detection with `Acknowledge & Trust` and fleet **Trusted CIDRs**, **Just-in-Time (JIT) Break-Glass Access** (WebSSH, SFTP write, Runbooks with instant WebSSH disconnect on revoke and Solo-Admin Anti-Lockout) and **Human-in-the-Loop (HITL) Approvals** for Runbooks & MCP Server v2 (Four-Eyes human-session review, anti-TOCTOU SHA-256 digest verification, live SSE deep-links), `ScopeFilter`-isolated `/security` (6 tabs) & `/servers/{id}?tab=security` views, and dedicated security/auth alerting.
- **Active Endpoint Probes, Security Audit & TLS Certificates (`/probes`):** Active `HTTP`, `HTTPS`, `TLS`, and `TCP` checks with a 5-layer anti-SSRF `SafeDialer`, zero-extra-RTT passive TLS & 7-header security auditing (`off`/`passive`/`full` with opt-in active Legacy TLS 1.0/1.1 probing, `0–100` / `A`–`F` grading, canonical baseline & drift detection, and `Accept as Baseline`), rolling `24h`/`7d`/`30d` probe SLA rollups (with maintenance window exclusion), pause/resume controls, x509 expiry/chain metadata (with unverified fallback on expired/untrusted certs), 20-bar `HeartbeatStrip`, rate-limited *Check now*, and legacy SSL/TLS inventory alongside 25 alert conditions (including `server_auth_anomaly`, `server_auth_failed_spike`, `server_security_posture_low`, `server_security_patches_overdue`, `server_security_drift`, `server_persistence_changed`, `probe_security_drift`, `probe_tls_weak`, `public_port_drift`, `firewall_inactive`, `zfs_degraded`, `raid_degraded`, `smart_failing`, `probe_down`, `tls_expiring`, `service_down`, `disk_inode`, Network `RX`/`TX`, and `Temperature high (°C)`).
- **Agentless Storage Health (`ZFS`, `mdadm`, `SMART`/`NVMe`):** Read-only storage telemetry reusing Suar's central SSH sessions (multi-hop jump host compatible), multi-distro parsers (`smartctl -j` + legacy text fallback, `nvme smart-log`, `/proc/mdstat`, `zpool`), mandatory `-n standby` HDD protection, virtual-disk filtering for clean VPS `unsupported` reporting, dedicated slow scheduler (`SUAR_STORAGE_POLL_INTERVAL` / `SUAR_STORAGE_CONCURRENCY`), Server Detail card with contextual `/etc/sudoers.d/suar-storage` guide, and calm Fleet status badges for degraded/failing hosts only.
- **Agentless Network Exposure & Firewall Visibility (`ss`/`netstat`, `ufw`, `firewalld`, `nftables`, `iptables`):** Read-only listening socket inventory with 4-scope bind classification (`wildcard`, `public`, `private` including CGNAT `100.64.0.0/10`, `loopback`), sensitive exposed port highlights, auto-captured baseline & drift detection (excluding ephemeral UDP `>= 32768`), dedicated slow scheduler (`SUAR_NETWORK_POLL_INTERVAL` / `SUAR_NETWORK_CONCURRENCY`), Server Detail card with baseline editor & contextual `/etc/sudoers.d/suar-network` guide (only on `permission_denied`), quiet Fleet badges only for drift or inactive firewalls, and `public_port_drift` / `firewall_inactive` binary alerting.
- **Disk Inode Monitoring & Uptime SLA (`24h` / `7d` / `30d`):** Zero extra SSH round-trip `df -iP` / fallback `df -i` inode tracking (skipping pseudo-filesystems and `vfat`/`0`-inode mounts to avoid false positives) with `disk_inode` alerting, plus automatic downtime incident recording, rolling `24h`/`7d`/`30d` SLA calculation, MTTR, and an interactive incident history panel on Server Detail.
- **Service & Container Watchlist (`systemd`, Docker, Podman):** Read-only health checks for critical services and containers piggybacking on the polling loop with strict unit-name allowlist validation, group inheritance (`inherit` / `override`), `service_down` alerting, and inline status summaries across Fleet and Server Detail.
- **Quick Alert Snooze & Hide from Fleet:** Silence noisy server or group alerts temporarily (`30m`, `1h`, `4h`, `24h`, or *Until cleared*) while keeping monitoring active, and hide bastion/standby nodes from default Fleet/Radar views without breaking monitoring, alerts, or jump-host chains.
- **Portable Encrypted Configuration Backup & Restore (`.suarbak`):** Admin-only selective export across 5 domains (`servers`, `watchlists`, `alerts`, `runbooks`, and independent `probes`) and 2-step atomic restore (**Dry-Run Preview → Apply**) encrypted with `Argon2id` + `AES-256-GCM` + `gzip`, header-bound AAD, anti-gzip-bomb caps (`10 MiB` raw / `32 MiB` decompressed), and automatic cross-host vault re-encryption for servers, SSH vault keys, and alert channels — plus a built-in CSPRNG passphrase generator.
- **Security & Access Control:** Argon2id authentication, TOTP 2FA with recovery codes, configurable session idle timeout (`SUAR_SESSION_IDLE_TIMEOUT`) with self-service Active Session Management, Scoped RBAC (`AccessScopeFilter` by groups/tags), primary bootstrap admin delete/demote protection, AES-256-GCM SSH credential vault, explicit host-key trust, and searchable audit log.

---

## Quick Start (1 Minute)

Suar ships as a single application container (`linux/amd64`, compatible with **Docker** and **Podman**) paired with `postgres:16-alpine`.

### 1. Generate `.env`

```bash
cp .env.example .env
# Generate required secrets quickly:
echo "SUAR_POSTGRES_PASSWORD=$(openssl rand -hex 32)"
echo "SUAR_CREDENTIAL_KEY=$(openssl rand -base64 32)"
echo "SUAR_BOOTSTRAP_ADMIN_PASSWORD=$(openssl rand -hex 16)"
```

Paste those generated values into `.env` and set `SUAR_BOOTSTRAP_ADMIN_USERNAME` plus `SUAR_TRUSTED_ORIGIN` (exact browser origin for WebSockets without a trailing slash, e.g. `https://suar.example.com`; for local HTTP evaluation use `http://127.0.0.1:8080` and `SUAR_COOKIE_SECURE=false`).

### 2. Start Suar + PostgreSQL

**Option A — Build locally from source (default in `compose.yaml`):**

```bash
# Docker
docker compose up -d --build

# Podman
podman compose up -d --build
```

**Option B — Use a prebuilt GHCR image (once release images are published):**

```bash
# Docker
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest docker compose up -d

# Podman
SUAR_IMAGE=ghcr.io/terminalterbuka/suar SUAR_IMAGE_TAG=latest podman compose up -d
```

**Option C — Air-gapped / Offline bundle:**

Build a self-contained offline `.tar.gz` bundle (`compose.yml`, `.env.example`, `SHA256SUMS`, and exported image archive):

```bash
./scripts/pack-offline-release.sh
```

By default, Suar binds to `127.0.0.1:8080`. Open <http://127.0.0.1:8080> or configure a TLS reverse proxy in front. Database migrations run automatically on first boot.

---

## Reverse Proxy Examples (TLS + WebSocket)

Put a TLS-terminating reverse proxy in front of `127.0.0.1:8080` so session cookies remain `Secure` and WebSSH / Live Logs WebSockets upgrade cleanly.

### Caddy

```caddyfile
suar.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

### Nginx (`1.25.1+`)

Add this `map` inside `http { ... }` in `/etc/nginx/nginx.conf`:

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
```

Site server block:

```nginx
server {
    listen 80;
    server_name suar.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name suar.example.com;

    ssl_certificate     /etc/letsencrypt/live/suar.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/suar.example.com/privkey.pem;

    client_max_body_size 64m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        $connection_upgrade;
        proxy_read_timeout 3600s;
    }
}
```

> **Server-Sent Events (`/api/v1/events`):** Suar sends `X-Accel-Buffering: no` automatically for the live notification stream. If you use a custom Nginx configuration or another reverse proxy that ignores `X-Accel-Buffering`, disable response buffering (`proxy_buffering off;`) and keep a generous `proxy_read_timeout` (e.g. `3600s`) so SSE connections stay open cleanly.
>
> **Desktop Notifications vs. Alert Sound:** Browser Desktop Notifications require HTTPS or `localhost` (browser *Secure Context* policy). Over plain LAN HTTP, the In-App Notification Bell, live toast stack, and zero-asset Web Audio API alert chime continue to work in full.

---

## Security Architecture

- **Agentless & Outbound-Only:** Zero agents installed on managed hosts and zero inbound telemetry/ingestion ports exposed to targets; Suar initiates all connections outbound.
- **Strict Fail-Closed Multi-Hop Host Key Verification:** Every hop in a jump-host chain and every target server enforces pinned SHA-256 host-key verification with no `InsecureIgnoreHostKey` fallback.
- **Memory-Safe Go Backend & Static SQL:** Bounded SSH command timeouts/output caps (`Timeout`/`MaxBytes`), 100% static literal SQL (no string concatenation or `fmt.Sprintf`), and backend-only AES-256-GCM encrypted credential vaulting bound to server/key IDs.
- **Browser, SFTP & WebSSH Containment:** Two-layer Content Security Policy (SvelteKit build-time hash CSP + Go `frame-ancestors 'none'` / `/api/*` `default-src 'none'`), SFTP downloads forced to `Content-Disposition: attachment`, `application/octet-stream`, `nosniff`, and `CSP: sandbox`, and `xterm.js` WebSSH without `WebLinksAddon`, `ClipboardAddon`, or OSC 52 handlers.
- **Anti-SSRF Outbound Guards:** Active Endpoint Probes, Alert Notifiers (Telegram/Webhook/`ntfy`/`SMTP`), and OIDC discovery/JWKS/token clients enforce dedicated `SafeDialer` / `http.Transport` (`Proxy: nil`), DNS pinning with dial-time `Control` IP validation against DNS rebinding, strict timeouts, bounded response reads, and strict redirect controls.
- **Step-Up Auth & Rate-Limited High-Blast-Radius Operations:** Admin-only `.suarbak` export and restore require step-up authentication (current admin password + TOTP with `last_used_step` anti-replay when 2FA is enabled) behind per-admin rate limiting (`5 req/min`), bounded concurrency (`max 2` parallel ops), `Cache-Control: no-store`, and `X-Content-Type-Options: nosniff`.
- **Minimal Non-Root Container & Network Isolation:** Built on `gcr.io/distroless/static-debian12:nonroot` (`USER 65532:65532`, no shell) with `read_only: true`, `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges:true`, and PostgreSQL on an internal-only bridge network (`suar-internal`).
- **Operator Best Practices:** Use unique SSH keys per server or tier (avoid password reuse), enable TOTP 2FA on admin accounts, and apply one-way firewall rules (Suar → target SSH only; block target → Suar Web UI/DB).

### Reference & Operational Guides

- **Strictly Read-Only Collectors:** Scheduled monitoring (`/proc/stat`, `/proc/loadavg`, `/proc/net/route` + `/proc/net/dev`, and `/sys/class/hwmon` / `/sys/class/thermal` temperature probes — zero root, `sysstat`, `iproute2`, or `lm-sensors` required) and OS update/reboot checks read local kernel/package state only and never run `apt-get update`, `dnf makecache`, or `sudo`; rotated host log inspection validates against a compile-time allowlist with canonical symlink-escape checks and server-side decompression caps, and diagnostic triage modules (`dmesg`, `bruteforce`, `failed_services`) degrade gracefully to `restricted` with least-privilege hints when kernel/auth logs are access-controlled.
- **Optional MCP Server v2:** Off by default (`SUAR_MCP_ENABLED=false`). When enabled, exposes 27 scoped tools across 6 granular scopes (`observability:read` default read-only baseline + 5 opt-in scopes: `logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`), two-way `suar_mcp_` token isolation, admin-only `runbooks.mcp_allowed` double-lock, live Scoped RBAC, per-token rate limiting, fail-closed `source='mcp'` audit logging, and permanent red lines excluding WebSSH, Vault, `.suarbak`, user/OIDC settings, and server deletion — see [docs/MCP.md](docs/MCP.md).
- **SSH Security Model & Least-Privilege User:** See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for the agentless threat model, `suar-mon` setup (`restrict,no-pty`, granular IPMI/RAPL access, and operational profile separation), and session idle timeout (`SUAR_SESSION_TTL` / `SUAR_SESSION_IDLE_TIMEOUT`) & active session controls.
- **Operator Guide & Troubleshooting:** See [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) for Fleet status/freshness definitions, OS update badges, `Restricted` triage remediation, hardware vs. TDP power monitoring, physical `Network Errors` semantics, and local/reverse-proxy WebSocket troubleshooting.
- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md) — please report security issues via GitHub Private Vulnerability Reporting.

### Endpoint Probes Environment Variables

| Variable | Default | Description |
|---|---|---|
| `SUAR_PROBE_ALLOWED_CIDRS` | *(empty)* | Optional comma-separated private/CGNAT CIDRs allowed for Endpoint Probes & TLS inspection (e.g. `192.168.1.0/24,100.64.0.0/10` for LAN/Tailscale/NetBird). Loopback and cloud metadata (`169.254.169.254`) remain permanently blocked. |
| `SUAR_PROBE_CONCURRENCY` | `8` | Maximum concurrent active probe executions (`1..64`). |
| `SUAR_PROBE_RETENTION_DAYS` | `30` | Retention window in days for `endpoint_probe_results` (`1..365`). |
| `SUAR_STORAGE_POLL_INTERVAL` | `30m` | Interval between automatic Storage Health polls per server (`5m..24h`). |
| `SUAR_STORAGE_CONCURRENCY` | `4` | Maximum concurrent SSH Storage Health polls (`1..32`). |
| `SUAR_NETWORK_POLL_INTERVAL` | `15m` | Interval between automatic Network Exposure & Firewall polls per server (`5m..24h`). |
| `SUAR_NETWORK_CONCURRENCY` | `4` | Maximum concurrent SSH Network Exposure polls (`1..32`). |
| `SUAR_UPDATE_CHECK` | `true` | Enables admin-only cached backend checks against GitHub Releases (12h cache). Set to `false` (`0`/`no`/`off`) for air-gapped or offline deployments. |

> **Optional read-only sudoers for Storage Health:** Non-root SSH accounts can inspect SMART, NVMe, and ZFS telemetry without full root privileges by adding a minimal-privilege `/etc/sudoers.d/suar-storage` drop-in:
> ```sudoers
> suar ALL=(root) NOPASSWD: /usr/sbin/smartctl, /usr/sbin/nvme, /sbin/zpool, /usr/sbin/zpool
> ```

---

## Development & Repository Layout

```text
backend/      Go API, SSH/SFTP engine, monitoring, RBAC, and migrations
frontend/     SvelteKit + TypeScript SPA (Tailwind CSS, shadcn-svelte)
scripts/      Check, container build, and offline bundle helpers (Docker & Podman)
docs/         Architecture, security, API, deployment, and ADRs
Dockerfile    Multi-stage build -> distroless non-root image
compose.yaml  Hardened Docker/Podman Compose deployment
VERSION       Canonical project version
```

Run all checks (uses Podman or Docker automatically; override with `CONTAINER_RUNTIME=docker`):

```bash
./scripts/check.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for local setup details.

---

## FAQ

<details>
<summary>Isn't monitoring over SSH riskier than deploying an agent?</summary>

No — in most environments it reduces attack surface. Traditional agents run a third-party daemon 24/7 (frequently as `root`) and open an extra listening port or persistent outbound tunnel that must be patched separately. Suar reuses your hardened OpenSSH daemon (behind your firewall, VPN, or an optional chained SSH jump host of up to 5 hops), encrypts credentials with AES-256-GCM in its vault, requires explicit host-key trust (no auto-TOFU), and enforces Scoped RBAC, optional TOTP 2FA, and a fail-closed Audit Log. See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) for details.

</details>

<details>
<summary>Does Suar require <code>root</code> access on target servers?</summary>

No. All monitoring collectors, OS update/reboot checks, and power probes run read-only commands and work with a locked, non-`sudo` user such as `suar-mon` (even with `restrict,no-pty` in `authorized_keys`). Only kernel-restricted power sensors such as IPMI (`/dev/ipmi0`) or Intel/AMD RAPL (`energy_uj`) need optional granular group/udev read access if you want hardware wattage readings without `root`. See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

</details>

<details>
<summary>Why are power (Watt) and energy (kWh) metrics empty on my VPS?</summary>

Suar probes power sources in priority order (`IPMI → UPS → hwmon → RAPL`). Most cloud VPS hypervisors do not expose physical power sensors or RAPL counters to guest VMs, so Suar reports `—` cleanly without marking the server unhealthy. You can optionally set **Idle Watts** and **Max / Rated TDP Watts** in the server's **Power Monitoring** settings to enable CPU-utilization-based Watt and kWh estimation (clearly badged as `Est.`).

</details>

<details>
<summary>How heavy is SSH polling on target server resources?</summary>

Very lightweight. Each polling cycle opens a single SSH connection and executes fast, standard read-only Linux commands (`/proc/stat`, `/proc/meminfo`, `/proc/loadavg`, `df`, etc.) with strict per-collector timeouts and output budgets — with zero background daemon, memory footprint, or idle CPU usage between polls.

</details>

<details>
<summary>Why is Suar licensed under AGPLv3?</summary>

AGPLv3 guarantees that Suar remains free to self-host, inspect, and modify for personal and team use, while ensuring that anyone who modifies Suar and offers it as a hosted service shares those improvements back with the community. Organizations that need proprietary distribution or SaaS exceptions can contact `admin@terminalterbuka.com` for commercial licensing.

</details>

---

## Support

If Suar saves you time managing your servers, consider supporting ongoing development:

[![☕ Support on Saweria](https://img.shields.io/badge/☕_Support_on_Saweria-10b981?style=flat-square&labelColor=0f172a)](https://saweria.co/terminalterbuka)

---

## Inspiration

Suar's agentless, SSH-first approach to Linux server monitoring and operations was conceptually inspired by [Lightkeeper](https://github.com/kalaksi/lightkeeper). Suar is built independently from scratch as a self-hosted, multi-user web platform with RBAC, Fleet Radar, multi-hop jump hosts, and an integrated WebSSH/SFTP workspace.

---

## License

Suar is free software licensed under the **GNU Affero General Public License v3.0 (AGPLv3)** — see [LICENSE](LICENSE).

**Commercial Licensing & Feedback:** A commercial license is available for organizations that require an exception from AGPLv3 terms (such as proprietary integration, OEM distribution, or commercial SaaS deployments without source disclosure). For commercial/Pro licensing inquiries or general feedback, contact `admin@terminalterbuka.com` (or open a GitHub Issue for bugs and feature requests).
