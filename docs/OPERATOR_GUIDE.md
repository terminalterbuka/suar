# Suar Operator Guide

This guide explains the operational indicators, telemetry semantics, least-privilege diagnostics, and common browser/proxy troubleshooting steps in Suar. A compact, offline-friendly summary of this guide is also bundled inside the Suar web console under the top-bar **`?` (Help and Support) → Operator Reference** tab.

---

## 1. Fleet Statuses & Snapshot Freshness

Suar tracks **operational health** and **snapshot freshness** independently so stale data is never silently mislabeled as an outage.

### Operational Health

| Status | Meaning | When it appears |
|---|---|---|
| **Online** | Reachable and all required collectors succeeded | SSH dial, host-key verification, authentication, and every core monitoring collector completed within budget. |
| **Degraded** | Reachable over SSH, but partial collector failure | SSH connected cleanly, yet one or more core collectors failed or timed out (for example a disk check error or per-collector timeout). Optional hardware collectors such as temperature or power on VPS guests degrade to `unsupported` / `—` and **do not** mark a server `Degraded`. |
| **Offline** | Unreachable or SSH prerequisite failed | TCP dial/timeout failure, SSH handshake or authentication failure, untrusted host key, or missing credentials. |
| **Unknown** | No monitoring snapshot recorded yet | Newly registered server waiting for its first scheduled or manual poll. |

### Snapshot Freshness (`Stale`)

- A server's latest snapshot is marked **Fresh** while its age (`now - checkedAt`) is shorter than `SUAR_MONITORING_STALE_AFTER` (default `5m`), and **Stale** once it reaches or exceeds that threshold.
- When a snapshot becomes **Stale**, Suar displays an amber **`Stale`** badge next to *Last check* while **preserving the last known health status** (`Online`, `Degraded`, or `Offline`). This lets operators distinguish between a confirmed SSH outage (`Offline`) and a paused/delayed scheduler poll (`Stale`).

---

## 2. OS Package Update Badges & Reboot Indicator

Suar detects pending package updates and reboot requirements strictly read-only across `apt`, `dnf`/`yum`, and `apk`. Collectors inspect existing local package state only and never run `apt-get update`, `dnf makecache`, or `sudo`.

| Indicator | Visual | Meaning |
|---|---|---|
| **Security updates pending** | Amber badge (`N updates` / `1 update`) | At least one pending package is classified as a security update (`securityUpdates > 0`). Hover the badge to see the exact breakdown (`N updates (M security)`). |
| **Regular updates only** | Muted gray badge (`N updates` / `1 update`) | Pending updates are available, with zero security updates (`securityUpdates == 0`). |
| **Reboot required** | Amber **`Reboot`** badge | The target host signals a pending reboot (for example `/var/run/reboot-required` on Debian/Ubuntu or pending kernel/core library restarts on RHEL-family hosts). |

---

## 3. Diagnostics & Triage (`Restricted` & Least Privilege)

The **Diagnostics & Triage** tab on each server (and scheduled triage digests under **Alerts**) runs three bounded, read-only checks over SSH:

- **Kernel & Dmesg Errors (`dmesg`):** Inspects `journalctl -k -p err` with `dmesg -T --level=err,crit,alert,emerg` fallback for OOM kills, I/O errors, filesystem errors, kernel panics, and hardware faults.
- **SSH Brute-Force & Connection Floods (`bruteforce`):** Inspects SSH authentication logs, optional `fail2ban` status, and TCP `SYN-RECV` / per-IP socket counts (`ss -Htan` or `/proc/net/tcp*`).
- **Failed Systemd Services (`failed_services`):** Runs `systemctl --failed` on systemd hosts.

Each check renders structured summaries, counters, and tables by default, with a collapsible **Raw JSON** toggle when raw inspection is needed.

### Understanding `Restricted` and `Unsupported`

- **`Restricted`:** The check ran cleanly over SSH, but target-host OS permissions prevented the unprivileged SSH user from reading kernel or authentication logs (for example `kernel.dmesg_restrict=1` or `/var/log/auth.log` / `/var/log/secure` owned by `root`).
- **`Unsupported`:** The target host does not provide the probed subsystem (for example `failed_services` on a non-systemd host such as Alpine/OpenRC, or missing `journalctl`/`dmesg`).

### Suar's Least-Privilege Design

Suar deliberately **does not require `root`** and **never stores `sudo` passwords permanently** or injects `sudo` into monitoring/triage commands. Keeping monitoring accounts unprivileged minimizes blast radius while still giving full visibility into system health.

### Optional Safe Remediation on Target Hosts

If you want `dmesg` and `bruteforce` triage checks to read kernel and SSH authentication logs without granting `root`:

1. **Recommended — System group membership (zero `sudo`):**
   Add your Suar monitoring user (for example `suar-mon`) to the read-only log groups supported by your distribution:

   ```bash
   # Debian / Ubuntu (journald + /var/log/auth.log)
   sudo usermod -aG systemd-journal,adm suar-mon

   # RHEL / Rocky / Alma / Fedora (journald access for kernel & sshd logs)
   sudo usermod -aG systemd-journal suar-mon
   ```

   Reconnect or wait for the next SSH session so the updated group membership takes effect.

   *(Optional for non-systemd hosts relying on `dmesg` fallback: if acceptable under your host security policy, `sudo sysctl -w kernel.dmesg_restrict=0` allows non-root `dmesg` reads. On systemd hosts, `systemd-journal` is preferred so `kernel.dmesg_restrict=1` can remain enabled.)*

2. **Optional — Tightly scoped `sudo -n` (for custom Fleet Runbooks only):**
   Suar's built-in monitoring and triage collectors never call `sudo`, so group membership above is the right fix for `Restricted` triage checks. If you author a custom **Fleet Runbook** that needs a specific privileged read-only command without storing a password, create a narrowly scoped `/etc/sudoers.d/suar-ops` rule with `NOPASSWD` for the exact binary/arguments and invoke `sudo -n` inside the runbook so it fails fast instead of hanging on a password prompt.

See [docs/SECURITY_MODEL.md](SECURITY_MODEL.md) for full `suar-mon` hardening and `authorized_keys` restriction profiles.

---

## 4. Power & Energy Usage (Hardware Sensors vs. TDP Fallback)

Suar probes power consumption in strict read-only priority order:

```text
IPMI (ipmitool dcmi/sdr) -> UPS (upsc / apcaccess) -> Linux hwmon -> Intel/AMD RAPL -> TDP Estimate (optional)
```

### Why `RAPL` Is Often Unreadable Without `root`

Modern Linux kernels restrict `/sys/class/powercap/intel-rapl:*/energy_uj` to mode `0400` (`root:root`) to mitigate power side-channel attacks (such as PLATYPUS). As a result, an unprivileged SSH monitoring user like `suar-mon` cannot read `RAPL` counters unless an administrator explicitly grants read-only group access via `udev` or `systemd-tmpfiles` (documented in [docs/SECURITY_MODEL.md](SECURITY_MODEL.md#3-optional-granular-access-for-hardware-power-sensors)).

Similarly, most cloud VPS hypervisors do not expose IPMI, hwmon, or RAPL power sensors to guest VMs.

### Configuring TDP Fallback (`Power settings` / `manual_estimate`)

On a server's detail page, open **Power settings** to choose one of three modes:

- **`auto` (`Auto Detect (Sensor -> TDP Fallback)`):** Uses hardware sensors whenever readable. If no hardware sensor is accessible and **Idle Watts** / **Max TDP Watts** are configured, falls back to estimating Watt and `24h`/`7d`/`30d` kWh from CPU utilization.
- **`manual_estimate` (`Manual TDP Estimate`):** Always estimates Watt and kWh using **Idle Watts** and **Max TDP Watts** regardless of hardware probes. Estimated values are clearly marked with an **`Est.`** badge in Fleet and Server Detail views.
- **`disabled`:** Disables power telemetry for that host.

> **Visibility behavior:** On VPS guests with no readable hardware power sensors and no TDP estimate configured, the **Power & Energy Usage** card hides automatically to keep the overview clean. On bare-metal hosts (or once `Power settings` are configured), the card remains available so you can configure or inspect Watt/kWh readings directly.

---

## 5. Network Throughput & `Network Errors`

Suar's network collector reads `/proc/net/route` and `/proc/net/dev` directly (no `root`, `iproute2`, or `sysstat` required):

- **Primary Interface Selection:** Selects the non-virtual default-route interface (`Destination == 00000000`) with the lowest route metric, ignoring `lo`, `docker*`, `veth*`, `br-*`, and `virbr*`, and falling back to the first active non-virtual interface if no default route entry matches.
- **What `Network Errors` Counts:** The **Network Errors** badge on the Network Throughput card sums the **per-poll delta of physical interface errors (`rx_errs + tx_errs`)** across the currently selected telemetry time range (`15M`, `30M`, `1H`, `6H`, `24H`, `7D`, or `30D`).
- **Safe Against Counter Resets & Reboots:** Throughput rates and error deltas are computed in PostgreSQL only when consecutive samples share the same interface, have a positive elapsed interval, and show non-decreasing raw counters. Host reboots, NIC driver reloads, or interface switches will never produce negative numbers or artificial error spikes.
- **Why `dropped` Packets Are Excluded:** Suar intentionally excludes `rx_drop` and `tx_drop` from **Network Errors**. Linux interfaces routinely increment `dropped` counters during normal operation (ignored multicast/broadcast frames, VLAN filtering, or brief softirq ring-buffer bursts), whereas `rx_errs` and `tx_errs` indicate actual physical/link-layer transmission or reception faults (CRC errors, framing errors, faulty cables/transceivers, or duplex mismatches).

---

## 6. Optional Chained Jump Hosts & Groups/Tags on Create

### Chained Jump Hosts (Up to 5 Hops)

Both **Add Server** and **Edit Server** share `JumpHostChainEditor` for 0- to 5-hop chains. Any registered server (including non-direct hosts) can be selected as a hop. Use the **`+`** button to append another hop (enabled only when the last hop is selected and fewer than 5 hops exist). Each extra row shows its order (`Hop 1`, `Hop 2`, ...), with `↑` / `↓` to reorder and `×` to remove it. A preview shows the full path: `Suar → Hop 1 → Hop 2 → Target`.

- **Flat, explicit chain:** Suar connects to each hop in the listed order (`Suar → Hop 1 → Hop 2 → Target`) and never recursively expands a hop's own jump-host configuration.
- **Validation:** At most 5 hops, no duplicate host in a chain, no server as its own jump host, and every host must exist and be visible under your RBAC permissions. The legacy single `jump_host_id` field stays supported: if only it is sent it becomes hop 1; if `jump_host_ids` is sent it is the source of truth and the legacy column is synced to hop 1 (or `NULL`).
- **Applies everywhere:** Test Connection, Collector, WebSocket Terminal, SFTP, and manual Runbooks all dial through the same chain.
- **Per-hop errors:** Failures name the hop and phase, for example `hop 2/2 (jump-internal): authentication failed`, and are shown as-is by Test Connection. Check the named hop's host reachability, credentials, and trusted host key first; earlier hops are closed automatically in reverse order when a later hop fails.

### Groups & Tags on Server Create

When you have the `servers.organize` permission, the Add Server form lists existing **Groups** and **Tags** as checkboxes. The server, its ordered jump-host rows (`server_jump_hosts`), and its Groups/Tags assignments are saved in one PostgreSQL transaction — if any part is rejected, nothing is created.

## 6a. Runbook Scheduling

Suar supports **One-time** and **Recurring** scheduled runbook execution from the **Schedules** tab on `/runbooks`.

- **Timing & Timezone:** Recurring schedules use strict **5-field cron** (`minute hour dom month dow`) evaluated in an explicit **IANA timezone** (for example `Asia/Jakarta`, `UTC`, `America/New_York`) with embedded `time/tzdata` and DST-safe next-run calculation (spring-forward gaps are skipped; fall-back repeated hours fire only once). One-time schedules run once at `run_at` and automatically pause (`enabled = false`).
- **Target Scope Priority (`Inherit` vs `Override`):** New schedules default to **`inherit`** (following the parent runbook's default scope dynamically at execution time). Selecting **`override`** replaces the runbook default scope for that schedule only (targets are never unioned). Existing schedules from `v1.8.0` stay on `override` automatically.
- **DB Locking & Multi-Instance Safety:** Background workers claim due schedules using PostgreSQL `FOR UPDATE SKIP LOCKED` with expiring leases (`locked_by` / `locked_until`), preventing double-firing across concurrent instances and automatically recovering stale leases after crashes.
- **Anti-Overlap & Misfire Policies:**
  - `overlap_policy = skip` (default): if a previous run for the same schedule is still `running`, the new tick records `skipped_overlap` without spawning SSH and advances `next_run_at`.
  - `misfire_policy = skip` (default): after downtime covering multiple missed cycles, Suar logs `skipped_misfire` and jumps directly to the next future tick without bursting old runs. `run_once` executes at most once before advancing.
- **Audit Trail & Least Privilege:** All schedule mutations, executions, and skips write fail-closed audit events (`runbooks.schedule.*`). Scheduled runs reuse the standard runbook executor (inheriting multi-hop SSH chains and host-key trust) and re-check the schedule owner's status and server scope before running. Deleting a schedule preserves historical `runbook_runs` (`schedule_id` becomes `NULL`).

## 7. Troubleshooting (Local Deployments & Reverse Proxies)

### WebSSH Terminal (`wss://`) Fails with `0.0 kB` / No HTTP Status in Normal Browser (Works in Incognito)

**Symptom:** Opening the interactive WebSSH terminal or live log stream over `wss://` fails immediately in your normal browser profile — DevTools Network shows the WebSocket request transferring **`0.0 kB`** with **no HTTP status code** — yet the exact same URL works smoothly in an Incognito/Private window.

This usually happens after recreating a local Suar container, rotating a self-signed/local CA certificate, or changing reverse-proxy TLS/HTTP2 settings while the browser keeps stale pooled sockets or interfering extension rules.

Try these fixes in order (least invasive first):

1. **Flush Browser Socket Pools (Chromium-based browsers — Chrome, Edge, Brave, Vivaldi):**
   - Open a new tab and navigate to `chrome://net-internals/#sockets` (or `edge://net-internals/#sockets` / `brave://net-internals/#sockets`).
   - Click **Flush socket pools** (and optionally **Close idle sockets**).
   - Return to Suar, hard-reload the page (`Ctrl+Shift+R`), and reconnect the terminal.
   - *(On Firefox, close and reopen the browser or clear cached connections via `about:networking`.)*

2. **Check Privacy, Ad-Blocker, and Security Extensions:**
   - Extensions such as uBlock Origin, Privacy Badger, Brave Shields, or local antivirus web shields frequently block `wss://` upgrades to private IP addresses (`10.x.x.x`, `172.16–31.x.x`, `192.168.x.x`), `.local`/`.lan` domains, or self-signed certificates.
   - Whitelist Suar's origin (or test with extensions temporarily disabled for that site) and reconnect.

3. **Clear Site Data for Suar's Origin Only:**
   - Open DevTools (`F12`) on the Suar tab.
   - Go to **Application → Storage** (Chromium) or **Storage** (Firefox) and click **Clear site data** for Suar's origin (this does not affect other websites).
   - Reload, sign back in, and open WebSSH.

4. **Verify Origin & Reverse Proxy Settings (if Incognito also fails):**
   - Confirm `SUAR_TRUSTED_ORIGIN` in `.env` matches the exact browser origin (`scheme://host[:port]`) with **no trailing slash** (for example `https://<your-suar-host>` or `http://<local-ip>:8080`).
   - For temporary local HTTP deployments without TLS, set `SUAR_COOKIE_SECURE=false`.
   - Confirm your reverse proxy forwards WebSocket upgrade headers (`Upgrade`, `Connection: upgrade`) using `HTTP/1.1` with an adequate read timeout (`proxy_read_timeout 3600s` in Nginx). See [README.md](../README.md#reverse-proxy-examples-tls--websocket) and [docs/DEPLOYMENT.md](DEPLOYMENT.md) for complete Caddy and Nginx examples.
