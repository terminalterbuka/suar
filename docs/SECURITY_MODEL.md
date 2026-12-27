# SSH Security Model & Least-Privilege Target Setup

Suar operates without installing any agent or daemon on managed Linux servers. Every monitoring check, terminal session, SFTP operation, runtime action, and runbook runs over standard OpenSSH. This document explains the threat-model trade-offs of agentless SSH and shows how to configure a least-privilege monitoring user (`suar-mon`) on target hosts.

---

## Why Agentless SSH (Threat Model Comparison)

| Dimension | Hardened OpenSSH (Suar) | Traditional Persistent Agent |
|---|---|---|
| **Network attack surface** | Reuses existing `sshd` (often already restricted to VPN, Tailscale, or a chained bastion up to 5 hops) | Opens an extra listening port or maintains outbound control-plane tunnels 24/7 |
| **Remote privilege footprint** | Runs as an unprivileged user (`suar-mon`) for monitoring; elevated access is optional and scoped | Commonly runs continuously as `root` or a privileged service account |
| **Remote code & supply chain** | Zero extra binaries, runtimes, or auto-update daemons on managed hosts | Adds a third-party binary that must be patched, monitored, and audited across every host |
| **Blast radius on compromise** | Limited by target OS user permissions and `authorized_keys` restrictions | Compromise of the agent daemon or control plane grants direct `root` execution |
| **Auditability** | Standard `sshd` logs (`auth.log` / `journald`) on the host + Suar's fail-closed Audit Log | Custom agent telemetry and proprietary transport logs |

---

## Defense-in-Depth in Suar

Suar pairs OS-level least privilege on target servers with internal controls inside the control plane:

- **Encrypted SSH Credential Vault:** Inline passwords/keys and central vault SSH keys are encrypted at rest with **AES-256-GCM** (`SUAR_CREDENTIAL_KEY` / `SUAR_CREDENTIAL_KEY_FILE`), bound with server/key-specific Additional Authenticated Data (AAD), and never returned in API responses or logs.
- **Explicit Host-Key Verification:** Suar rejects automatic Trust-On-First-Use (TOFU). Operators must scan, verify the SHA-256 fingerprint out-of-band, and explicitly trust the host key before any authenticated connection or monitoring poll runs.
- **Chained SSH Jump Hosts (Up to 5 Hops):** Private-network servers can be reached through an explicit flat chain of up to 5 trusted bastions registered in Suar (any server, including non-direct hosts, can be used as a hop), with reverse teardown on failure and `ON DELETE RESTRICT` dependency guards.
- **Scoped RBAC & TOTP 2FA:** Access is deny-by-default (`requirePermission`), further narrowed by per-user group/tag scope (`AccessScopeFilter`), with optional TOTP two-factor authentication and recovery codes.
- **Fail-Closed Audit Log:** Interactive WebSSH session open/close pairs, SFTP writes/edits, runbook executions, credential/key rotations, and user/RBAC mutations are recorded in a searchable audit trail.

For container and application-level security boundaries, see [docs/SECURITY.md](SECURITY.md) and [SECURITY.md](../SECURITY.md).

---

## Configuring a Least-Privilege Read-Only Monitoring User (`suar-mon`)

For routine fleet monitoring, OS update/reboot checks (`apt`, `dnf`/`yum`, `apk`), and power/energy (Watt / kWh) collection, Suar **does not require `root`**.

### 1. Create a locked, non-sudo user

```bash
sudo useradd --system --create-home --shell /bin/bash suar-mon
sudo passwd -l suar-mon
sudo install -d -m 700 -o suar-mon -g suar-mon /home/suar-mon/.ssh
```

Place the public key managed in Suar's SSH Key Vault into `/home/suar-mon/.ssh/authorized_keys` (`chmod 600`, owned by `suar-mon:suar-mon`).

### 2. Restrict the SSH key in `authorized_keys`

Choose the restriction profile that matches how Suar uses the host:

- **Monitoring-only (recommended for read-only fleet nodes):**
  Disables PTY allocation, port forwarding, X11 forwarding, and agent forwarding:
  ```text
  restrict,no-pty ssh-ed25519 AAAA... suar-monitoring
  ```

- **Monitoring + interactive WebSSH (without forwarding):**
  Allows PTY allocation for WebSSH while still blocking all SSH tunneling/forwarding:
  ```text
  no-port-forwarding,no-X11-forwarding,no-agent-forwarding ssh-ed25519 AAAA... suar-ops
  ```

### 3. Optional Granular Access for Hardware Power Sensors

Most telemetry collectors — including `/proc/*`, `df`, `uptime`, `systemd`/container read-only queries, `hwmon` (`/sys/class/hwmon/hwmon*/power*_input`), and UPS daemons (`upsc` / `apcaccess`) — work without `root`.

If you want `suar-mon` to read kernel-restricted hardware power sensors without granting full `root` or unrestricted `sudo`:

- **IPMI / BMC (`/dev/ipmi0` via `ipmitool`):**
  Either grant group read/write access to the IPMI device (if your distro exposes an `ipmi` group) or add a tightly scoped `/etc/sudoers.d/suar-mon` rule allowing only the two read-only `ipmitool` subcommands:
  ```text
  suar-mon ALL=(root) NOPASSWD: /usr/bin/ipmitool dcmi power reading, /usr/bin/ipmitool sdr
  ```
  *(Note: Suar invokes `ipmitool` directly without `sudo`; if `ipmitool` requires root on `/dev/ipmi0`, adjusting `/dev/ipmi0` permissions via a `udev` rule to a dedicated `ipmi` group and adding `suar-mon` to that group avoids `sudo` altogether.)*

- **Intel/AMD RAPL (`/sys/class/powercap/intel-rapl:0/energy_uj`):**
  Modern Linux kernels restrict `energy_uj` to `0400` (`root:root`) to mitigate side-channel attacks. On dedicated hosts where you want `suar-mon` to read RAPL directly, grant read-only ACL/group access via a `udev` rule or `systemd-tmpfiles`:
  ```text
  # /etc/udev/rules.d/99-rapl-read.rules
  SUBSYSTEM=="powercap", ACTION=="add|change", RUN+="/bin/chgrp ipmi /sys/class/powercap/intel-rapl:0/energy_uj", RUN+="/bin/chmod 0440 /sys/class/powercap/intel-rapl:0/energy_uj"
  ```
  *(If neither hardware sensor is accessible, you can configure `Idle Watts` and `Max TDP Watts` in Suar's server settings to estimate Watt/kWh from CPU utilization.)*

### 4. Operational Profile Separation

If operators need **WebSSH**, **SFTP config editing**, or **systemd/container runtime actions** on a host, avoid reusing `root`:

1. Keep `suar-mon` (`restrict,no-pty`) for read-only monitoring servers.
2. For managed application hosts, create a dedicated operations account (e.g., `suar-ops`) belonging only to the specific service groups it manages (such as `docker` or a web-config group owning `/etc/nginx/conf.d`), or use Suar's **Scoped RBAC** so only authorized operators can access terminal, SFTP, or runtime controls.

---

## Deep `/proc` Observability & Network Rate Guardrails

Beyond basic CPU/memory checks, Suar collects CPU time breakdown (`user`, `system`, `iowait`, `irq`, `other`, `idle` plus `procs_blocked` from `/proc/stat`), process queue/load stats (`runq_size`, `procs_total`, `load_1`/`load_5`/`load_15` from `/proc/loadavg`), and primary-interface network counters (`CollectorNetwork`) entirely from `/proc` without requiring `root`, `sysstat`, or `iproute2`:

- **Primary Interface Selection:** Parses `/proc/net/route` for the non-virtual default-route interface (`Destination == 00000000`) with the lowest metric, ignoring `lo`, `docker*`, `veth*`, `br-*`, and `virbr*`, and falling back cleanly to the first active non-virtual interface in `/proc/net/dev`.
- **Safe Counter-Reset Handling:** Throughput rates (`net_rx_bps`, `net_tx_bps`) and error deltas are calculated in PostgreSQL inside `UpsertMonitoringSnapshot` only when the previous raw counters come from the same interface, elapsed time is positive, and byte/error counters did not reset or wrap (for example after a host reboot or interface change), preventing negative values or false spikes.
- **`/sys`-Only Non-Root Thermal Collection:** `CollectorTemperature` reads `/sys/class/hwmon/hwmon*/` (`name`, `temp*_label`, `temp*_input`, `temp*_max`, `temp*_crit`) with `/sys/class/thermal/thermal_zone*/` fallback without requiring `root` or `lm-sensors`, discards implausible readings (`<= -50°C` or `>= 200°C`), and degrades gracefully (`unsupported` / `NULL`) on VPS guests so server health is never marked `degraded`.

---

## Diagnostics & Security Triage + Scheduled Digest Controls

Suar's pluggable triage engine (`dmesg`, `bruteforce`, `failed_services`) executes bounded, non-root, read-only diagnostics over pinned SSH sessions:

- **Strict Command & Window Safety:** Checks use fixed commands and validated integer lookback windows (`1..168` hours), enforce per-command timeouts and output caps, and never use `sudo` or user-supplied shell interpolation.
- **Least-Privilege `restricted` Status (No Root Required):** When `kernel.dmesg_restrict=1` or `/var/log/auth.log` permissions prevent an unprivileged account (`suar-mon`) from reading kernel or SSH auth logs, Suar reports **`restricted`** with a remediation hint (for example adding `suar-mon` to `systemd-journal` or `adm` rather than granting `root`), and skips `systemctl --failed` cleanly on non-systemd hosts.
- **RBAC, Scope Isolation & Digest Security:** On-demand triage (`POST /api/v1/servers/{id}/triage/run`) requires `monitoring.refresh` + `AccessScopeFilter`, reading runs (`GET .../triage/runs`) requires `servers.read` + `AccessScopeFilter`, schedule management (`/api/v1/triage/schedules*`) requires `alerts.manage` (`alerts.read` for listing), all mutations and runs emit audit events (`triage.*`), and scheduled digests aggregate findings into a single SSRF-guarded Telegram (`<= 4096` chars) or HMAC-signed Webhook delivery across at most 4 concurrent SSH targets.

---

## Rotated Log Archives & Extended `journalctl` Security Controls

Inspecting logs older than 7 days (`journald` ranges beyond 7 days and rotated plain/gzip host log files) enforces defense-in-depth validation before any SSH command executes:

- **Compile-Time Path Allowlist (`SourceFile`):** Active target paths must match an exact entry in `DefaultAllowedLogFiles` (30 standard `/var/log/...` paths, including system, web, database, and mail logs). Arbitrary user-supplied filesystem paths are rejected.
- **Strict Archive Naming & Symlink-Escape Protection:** Rotated archive selections (`archive`) must be bare filenames matching the target basename plus an allowed logrotate suffix (`.N`, `-YYYYMMDD`, `.YYYY-MM-DD`, `-YYYY-MM-DD`, `.old`, and optional `.gz`), with `..`, slashes, backslashes, null bytes, and shell metacharacters rejected. On the remote host, the script canonicalizes both the allowlist directory and the archive's real path (`readlink -f` / `cd -P`) and fails closed (exit `44`) if a symlink points outside the canonical log directory.
- **Server-Side Streaming Decompression:** Archived `.gz` files are decompressed remotely via `gzip -dc` / `zcat`, optionally filtered using fixed-string `grep -F` (capped at 256 bytes with control characters rejected), and bounded via `tail -n` (`1..1000` lines) plus byte truncation limits (`MaxSnapshotBytes`), never streaming multi-gigabyte raw archives into Suar memory.
- **Safe `journalctl` Time Bounds:** Custom `since` / `until` bounds are strictly validated (disallowing leading `-`, quotes, and shell metacharacters), normalized to UTC (`YYYY-MM-DD HH:MM:SS UTC`), verified so `since <= until`, and passed safely alongside single-quoted target unit names, with live WebSocket `follow` disabled when `until` or `file` mode is active.
- **Scoped RBAC & Audit Trail:** Every log target list, archive listing (`logs.archives.list`), snapshot read, and range query requires `logs.read` scoped to accessible servers and records metadata (`archive`, `since`, `until`) in the audit log.

---

## MCP Server v2 (Optional)

Suar provides an optional stateless Streamable HTTP MCP endpoint (`POST /api/mcp`, **disabled by default** via `SUAR_MCP_ENABLED=false`) for scoped AI client integrations:

- **Granular Scopes & Read-Only Default:** Exposes 27 canonical tools across 6 scopes. Tokens default strictly to `observability:read` (18 read-only PostgreSQL tools covering v2.x/v3.0.0 telemetry, storage, network exposure, probes, watchlist, Uptime SLA, alerts/incidents, maintenance windows, forensics, and runbook metadata; zero SSH calls). Five opt-in scopes (`logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`) must be explicitly granted and remain bound by the owning user's live RBAC role and `AccessScopeFilter`.
- **Runbook `mcp_allowed` Double-Lock & Permanent Red Lines:** `execute_runbook` refuses any runbook not explicitly marked `mcp_allowed = true` by an admin (default `false`, zero inline script overrides). WebSSH, arbitrary remote shell, SSH Credential Vault, `.suarbak` backup/restore, user/OIDC/settings administration, and server deletion are permanently excluded.
- **Two-Way Token Isolation:** Dedicated `suar_mcp_` bearer tokens (stored as SHA-256 hashes with per-token scopes, optional per-tool allowlists, and per-token RPM rate limits) are rejected by all dashboard/REST/WebSSH/SFTP routes, and dashboard session cookies are rejected by `/api/mcp`.
- **Real-Time RBAC & Fail-Closed Audit:** Every call reloads the owner's active status, role, and `AccessScopeFilter`, and records a fail-closed `audit_events` entry with `source = 'mcp'`.

For setup, client configuration, the 6-scope matrix, and the full 27-tool reference, see [docs/MCP.md](MCP.md).

---

## Session Lifecycle & Active Session Management

Web dashboard sessions combine an absolute ceiling with configurable inactivity expiration and self-service session revocation:

- **Absolute Lifetime (`SUAR_SESSION_TTL`, default `24h`):** Server-side session rows and `HttpOnly` / `SameSite=Lax` cookies never extend beyond their initial `expires_at` ceiling (`1s..720h`). Even explicit keepalives only update `last_activity_at` and cannot prolong `expires_at`.
- **Inactivity Idle Timeout (`SUAR_SESSION_IDLE_TIMEOUT`, default `60m`):** Sessions expire automatically if `NOW() - last_activity_at` exceeds the configured idle timeout (minimum `5m`, must not exceed `SUAR_SESSION_TTL`, or `0` to disable idle expiration). Non-background API calls update `last_activity_at` monotonically (DB-throttled to at most once every 60 seconds).
- **Background Polling Separation (`X-Suar-Background: 1`):** Automated frontend refresh loops (such as Fleet `Auto 30s`, live monitoring panels, and runbook execution polls) send `X-Suar-Background: 1`. Backend session validation skips updating `last_activity_at` on these requests so unattended open tabs still lock out after inactivity.
- **WebSSH Input vs. Idle Terminals:** Interactive WebSSH frames carrying real operator input (`input` or `resize`) extend `last_activity_at` (throttled to once per minute), whereas WebSocket `ping` frames and idle periodic revalidation checks (`IdentityBySessionHash`) never extend the browser session's idle deadline.
- **Active Session Inspection & Revocation (`Settings → Account & Security`):** Users can view their active sessions (device/browser summary derived from `User-Agent`, client IP, sign-in time, and last activity — never exposing `token_hash`), revoke individual sessions (`DELETE /api/v1/auth/sessions/{id}`), or sign out all other sessions (`DELETE /api/v1/auth/sessions`), recording fail-closed audit events (`auth.session.revoke`, `auth.session.revoke_others`) and closing any WebSSH connections bound to revoked sessions.
- **MCP Token Isolation Unchanged:** Dedicated `suar_mcp_` bearer tokens are independent of web session idle timeouts and remain strictly scoped to `/api/mcp` (`POST`).
