# Suar MCP Server v2

Suar includes an optional **Model Context Protocol (MCP) Server v2** (`POST /api/mcp`) so AI assistants such as **Claude Code**, **Cursor**, and **Gemini CLI** can observe your Linux fleet across every `v2.x` and `v3.0.0` telemetry domain — and, only when explicitly granted opt-in scopes, inspect bounded runtime logs, run read-only diagnostics triage, manage alert snoozes/postmortems/maintenance windows, or trigger admin-approved runbooks.

> **Disabled by default:** `SUAR_MCP_ENABLED` defaults to `false`. When disabled, `POST /api/mcp` returns `404 Not Found` and new MCP token creation is blocked, while existing tokens can still be revoked from **Settings → MCP Access**.
>
> **Zero-escalation upgrade guarantee:** Legacy `suar_mcp_` tokens created before `v3.0.0` automatically inherit `["observability:read"]` only (migration `0036`). Existing runbooks default to `mcp_allowed = false`.

---

## Architecture & Security Boundaries

- **Stateless Streamable HTTP (`POST /api/mcp`):** Processes one JSON-RPC 2.0 object per request (`initialize`, `notifications/initialized` → `202`, `ping`, `tools/list`, `tools/call`). JSON-RPC batch arrays and `GET`/`DELETE` requests (`405 Method Not Allowed`) are rejected.
- **Two-Way Token Isolation:**
  - `POST /api/mcp` accepts only `Authorization: Bearer suar_mcp_<token>`. Dashboard session cookies and session tokens are rejected (`401`).
  - `suar_mcp_` tokens are strictly rejected across all dashboard REST, WebSSH, SFTP, and `/api/mcp/tokens` endpoints (`401`).
- **Triple Defense-in-Depth Authorization:** Every `tools/call` validates all three layers in real time against PostgreSQL:
  1. **Token Scope:** The token's `scopes` array explicitly includes the tool's `requiredScope` (and optional `allowed_tools` allowlist if configured).
  2. **Live User RBAC:** The owning user is active (`disabled_at IS NULL`) and their current role (`admin` / `operator` / `viewer`) still holds the tool's required Suar permission. Downgrading or disabling a user takes effect immediately.
  3. **Live `AccessScopeFilter`:** Every server, group, tag, alert event, maintenance window, and runbook target is filtered by the user's live group/tag scope (`target_type = 'all'` in maintenance windows requires an unrestricted user).
- **Read-Only Default (`observability:read`):** All 18 baseline `observability:read` tools execute strictly read-only queries against PostgreSQL cached inventory, metrics, storage, network exposure, probes, watchlists, Uptime SLA, alerts/incidents, maintenance windows, forensics snapshots, and runbook metadata (zero SSH calls).
- **Bounded Opt-In SSH Operations:** Opt-in `logs:read`, `triage:run`, and `runbooks:execute` reuse Suar's central SSH/jump-host client with strict output caps (e.g., max `200` lines / `64 KiB` on `get_runtime_logs`), fixed read-only triage checks, and no arbitrary shell or inline script overrides.
- **Fail-Closed Audit Trail (`audit_events.source = 'mcp'`):** Every `tools/call` writes an `audit_events` row with `source = 'mcp'` and structured metadata (`mcp_token_id`, `mcp_token_prefix`, `tool`, `scope`, and target identifiers) before returning success. If auditing is unavailable or fails, the request fails closed (`503`).
- **Per-Token Rate Limiting:** Configured via `SUAR_MCP_RATE_LIMIT_RPM` (default `60`, clamped safely to `1..600`), returning `429 Too Many Requests` with `Retry-After` when exceeded.

---

## Configuration

Set these optional environment variables in `.env` and restart Suar:

| Variable | Default | Range / Format | Purpose |
|---|---|---|---|
| `SUAR_MCP_ENABLED` | `false` | `true` \| `false` | Enables `/api/mcp` and MCP token creation |
| `SUAR_MCP_RATE_LIMIT_RPM` | `60` | Integer `1..600` (clamped) | Per-token requests-per-minute limit |
| `SUAR_MCP_DISABLED_TOOLS` | `""` | Comma-separated tool names | Globally disables specific tools across all tokens |

---

## Granular Scopes Matrix (6 Canonical Scopes)

When creating a token in **Settings → MCP Access**, only `observability:read` is selected by default. All other 5 scopes are strictly opt-in and can only be granted if the token creator's Suar role holds the underlying RBAC permission.

| Scope | Default / Opt-In | Mutating | Required Suar RBAC Permission | Capabilities |
|---|---|---|---|---|
| `observability:read` | **Default** | No | `servers.read` *(plus `alerts.read` / `runbooks.read` / `audit.read` per tool)* | Read-only access to fleet inventory, metrics, power/energy, OS updates, TLS certs, storage, network exposure, probes, watchlist, Uptime SLA, alerts/incidents, maintenance windows, forensics/postmortems, runbook listings, and audit events |
| `logs:read` | Opt-in | No | `logs.read` | Fetch bounded read-only runtime snapshots (`journald`, `docker`, `podman`, allowlisted log files; max `200` lines) |
| `triage:run` | Opt-in | No | `monitoring.refresh` | Execute Suar's read-only diagnostic triage checks (`dmesg`, `bruteforce`, `failed_services`) on in-scope servers |
| `alerts:manage` | Opt-in | **Yes** | `alerts.manage` | Create/clear alert snoozes and create/update incident postmortems within caller scope |
| `maintenance:manage` | Opt-in | **Yes** | `alerts.manage` | Create, update, and delete scheduled maintenance windows within caller scope |
| `runbooks:execute` | Opt-in | **Yes** | `runbooks.execute` + **`runbooks.mcp_allowed = true`** | Execute pre-existing runbooks explicitly enabled for MCP by an admin against in-scope targets |

---

## Complete 28-Tool Reference

All 28 canonical tools enforce strict closed input schemas (`additionalProperties: false`) and publish standard MCP safety annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).

### `observability:read` (19 Read-Only Tools — Default Scope)

| Tool | Required RBAC | Parameters | Description |
|---|---|---|---|
| `list_servers` | `servers.read` | `group?`, `status?` (`online`\|`degraded`\|`offline`\|`unknown`), `limit?` (`1..100`) | List scoped servers from inventory cache with health, OS, and group/tag metadata |
| `get_server_overview` | `servers.read` | `server_id` (required) | Detailed inventory, monitoring snapshot, OS updates, and 24h power/energy summary for one server |
| `get_server_metrics_history` | `servers.read` | `server_id` (required), `range?` (`1h`\|`6h`\|`24h`\|`7d`) | Downsampled CPU, memory, disk, load, latency, and power time-series samples (up to ~120 points) |
| `get_power_telemetry` | `servers.read` | `server_id?`, `range?` (`1h`\|`24h`\|`7d`\|`30d`) | **Watt** & **kWh** telemetry with `power_source` and `is_estimated` indicator |
| `get_os_updates` | `servers.read` | `server_id?`, `only_actionable?` | Cached pending/security OS update counts and `reboot_required` flags |
| `list_tls_certificates` | `servers.read` | `expiring_within_days?` (`0..3650`), `limit?` (`1..100`) | Monitored TLS certificate metadata and `days_remaining` (no private keys or PEM bodies) |
| `list_audit_events` | `audit.read` (`admin`) | `action?`, `source?` (`web`\|`mcp`), `limit?` (`1..50`) | Recent Suar audit trail metadata entries |
| `get_server_triage_summary` | `servers.read` | `server_id` (required), `limit?` (`1..20`) | Recent persisted diagnostic triage runs (`dmesg`, `bruteforce`, `failed_services`) from PostgreSQL |
| `get_storage_health` | `servers.read` | `server_id` (required) | Cached ZFS, `mdadm` RAID, and SMART/NVMe storage health snapshot for an in-scope server |
| `get_network_exposure` | `servers.read` | `server_id` (required) | Cached listening sockets, host firewall posture, and baseline drift snapshot for an in-scope server |
| `list_probes` | `servers.read` | `server_id?`, `status?` (`up`\|`degraded`\|`down`\|`unknown`), `limit?` (`1..100`) | Active `HTTP`/`HTTPS`/`TLS`/`TCP` endpoint probes with latest status and TLS expiry |
| `get_watchlist` | `servers.read` | `server_id` (required) | Service (`systemd`) and container (`Docker`/`Podman`) watchlist statuses for an in-scope server |
| `get_uptime_sla` | `servers.read` | `server_id` (required), `days?` (`1..90`) | Disk inode posture and `24h`/`7d`/`30d` Uptime SLA metrics (including `maintenance_excluded_seconds`) |
| `list_alerts_and_incidents` | `alerts.read` | `server_id?`, `limit?` (`1..100`) | Firing alerts, recorded incident `alert_events`, active snoozes, and recent scoped notifications |
| `list_maintenance_windows` | `alerts.read` | `active_only?` | Scheduled and currently active maintenance windows visible to caller scope |
| `get_incident_forensics` | `alerts.read` | `event_id` (required) | Auto-forensics snapshot and incident postmortem for an in-scope alert event ID |
| `list_runbooks` | `runbooks.read` | `mcp_allowed_only?` | Available fleet runbooks including their `mcp_allowed` execution eligibility flag |
| `list_runbook_executions` | `runbooks.read` | `runbook_id?`, `limit?` (`1..50`) | Recent fleet runbook execution history visible to caller scope |
| `get_approval_status` | *(owning MCP token)* | `request_id` (required) | Read-only status lookup for a HITL approval request created by the calling MCP token |

### Opt-In Scoped Tools (9 Tools Across 5 Opt-In Scopes)

| Tool | Required Scope | Required RBAC | Mutating | Parameters | Description |
|---|---|---|---|---|---|
| `get_runtime_logs` | `logs:read` | `logs.read` | No | `server_id`, `source` (`journald`\|`docker`\|`podman`\|`file`), `target?`, `lines?` (`1..200`) | Bounded read-only runtime or allowlisted log-file snapshot |
| `run_server_triage` | `triage:run` | `monitoring.refresh` | No | `server_id`, `window_hours?` (`1..168`), `checks?` | Execute Suar's read-only diagnostic triage checks on an in-scope server |
| `snooze_alert` | `alerts:manage` | `alerts.manage` | Yes | `scope_type` (`server`\|`group`), `target_id`, `duration_minutes` (`1..10080`), `reason?` | Create a temporary alert snooze for an in-scope server or group |
| `unsnooze_alert` | `alerts:manage` | `alerts.manage` | Yes | `snooze_id` | Clear an active alert snooze within caller scope |
| `update_incident_postmortem` | `alerts:manage` | `alerts.manage` | Yes | `event_id`, `status?` (`draft`\|`final`), `summary?`, `root_cause?`, `impact?`, `remediation?`, `notes?` | Create or update an incident postmortem for an in-scope alert event |
| `create_maintenance_window` | `maintenance:manage` | `alerts.manage` | Yes | `name`, `schedule_type` (`one_time`\|`recurring`), `target_type` (`all`\|`group`\|`tag`\|`server`), `target_id?`, schedule fields, `suppress_alerts?`, `exclude_from_sla?` | Create a scheduled maintenance window within caller scope |
| `update_maintenance_window` | `maintenance:manage` | `alerts.manage` | Yes | `window_id`, `name`, `schedule_type`, `target_type`, `target_id?`, schedule fields, flags | Update an existing maintenance window within caller scope |
| `delete_maintenance_window` | `maintenance:manage` | `alerts.manage` | Yes *(destructive)* | `window_id` | Delete a scheduled maintenance window within caller scope |
| `execute_runbook` | `runbooks:execute` | `runbooks.execute` | Yes | `runbook_id`, `scope_type?` (`all`\|`group`\|`tag`\|`server`\|`custom`), `scope_id?`, `server_ids?`, `parameters?` | Execute a pre-existing runbook with `mcp_allowed = true` against in-scope targets |

### Optional Observability Fields (`omitempty`)

To preserve full backward compatibility with legacy MCP clients and metric rows collected prior to migrations `0019` and `0021`, deep-observability and thermal fields are emitted only when populated (`omitempty` / omitted when null):

- **`get_server_overview`:** `load_5`, `load_15`, `runq_size`, `procs_total`, `procs_blocked`, `cpu_cores`, `cpu_breakdown` (`user_pct`, `system_pct`, `iowait_pct`, `irq_pct`, `other_pct`, `idle_pct`), `network` (`interface`, `rx_bps`, `tx_bps`, `rx_errors`, `tx_errors`, `sampled_at`), and `temperature` (`cpu_c`, `max_c`, `sensors` — omitted cleanly on VPS guests without physical sensors).
- **`get_server_metrics_history`:** Top-level summary adds `cpu_cores` and `net_interface`; each point in `points[]` adds `cpu_user_pct_avg`, `cpu_system_pct_avg`, `cpu_iowait_pct_avg`, `cpu_irq_pct_avg`, `cpu_other_pct_avg`, `cpu_idle_pct_avg`, `load_5_avg`, `load_15_avg`, `runq_size_avg`, `runq_size_max`, `procs_total_avg`, `procs_blocked_avg`, `procs_blocked_max`, `cpu_cores`, `net_rx_bps_avg`, `net_rx_bps_max`, `net_tx_bps_avg`, `net_tx_bps_max`, `net_rx_errors_sum`, `net_tx_errors_sum`, `temp_cpu_c_avg`, `temp_cpu_c_max`, `temp_max_c_avg`, and `temp_max_c_max`.

---

## Runbook `mcp_allowed` Double-Lock

Executing a fleet runbook over MCP requires **both** locks to be explicitly enabled:

1. **Token Lock:** The MCP token must be granted the opt-in `runbooks:execute` scope (and the owning user must retain `runbooks.execute` RBAC permission and `AccessScope` for every target server).
2. **Runbook Lock (`runbooks.mcp_allowed = true`):** An **admin** must open `/runbooks`, create or edit the specific runbook, and enable **Allow MCP execution**.
   - All existing and newly created runbooks default strictly to `mcp_allowed = false`.
   - Non-admin roles (`operator`, `viewer`) cannot enable or modify `mcp_allowed` (enforced on both UI and backend with `403 Forbidden`); runbooks with `mcp_allowed = true` display a visible **`MCP Allowed`** audit badge in `/runbooks`.
   - Calling `execute_runbook` on a runbook with `mcp_allowed = false` is rejected with `mcp_not_allowed` and recorded in `audit_events` (`source = 'mcp'`).
   - Inline script overrides are never accepted — MCP can only invoke saved runbook bodies with typed parameters.

---

## Audit Trail (`audit_events.source = 'mcp'`)

Every MCP tool invocation is logged atomically to `audit_events` with `source = 'mcp'`:

- Recorded metadata includes the token ID, token prefix (`suar_mcp_...`), owning user ID, tool name, required scope, target resource IDs, and outcome (including permission denials and `mcp_not_allowed` rejections).
- Auditing is strictly **fail-closed**: if the audit write cannot be committed to PostgreSQL, Suar aborts the call and returns `503 audit_unavailable` rather than executing or returning tool output unlogged.
- Admins can filter MCP activity in the web **Audit Log** or via `list_audit_events(source: "mcp")`.

---

## Permanent Security Red Lines

By design, the following high-blast-radius capabilities will **never** be exposed as MCP tools (verified by automated catalog unit tests):

- **No WebSSH or Arbitrary Remote Shell Execution:** PTY sessions and ad-hoc command execution are permanently excluded.
- **No SSH Credential Vault Access:** Passwords, private keys, passphrases, and central vault keys can never be listed, exported, modified, or decrypted via MCP.
- **No `.suarbak` Backup or Restore:** Exporting or restoring encrypted configuration archives requires an authenticated admin web session with step-up password + TOTP verification.
- **No User, RBAC, OIDC, or System Settings Management:** Managing users, roles, scopes, OIDC/SSO configuration, alert channels/routing, or MCP tokens requires a dashboard `web` session.
- **No Server Deletion:** Destructive server inventory deletion is excluded from MCP.
- **No SFTP File Manager or Direct Runtime Control:** Remote file uploads/edits/deletions and direct `systemd`/container start/stop/restart actions are not exposed.

---

## Token Management HTTP API & Lifecycle (`Settings → MCP Access`)

Dashboard sessions manage MCP tokens via the authenticated REST endpoints:

- **`GET /api/mcp/status`** — Returns `enabled`, `rate_limit_rpm`, `available_scopes` (array of `{ scope, label, description, default, mutating }`), and `tool_details` (array of `{ name, scope, description, mutating }`) filtered to the authenticated caller's RBAC role.
- **`GET /api/mcp/tokens`** — Lists the caller's issued tokens including granted `scopes`, `allowed_tools`, prefix, expiry, and last-used timestamps.
- **`POST /api/mcp/tokens`** — Creates a new `suar_mcp_` token accepting `{ name, expires_in_days, scopes, allowed_tools, approval_mode, max_blast_radius }` (`scopes` defaults to `["observability:read"]` when omitted; write/exec tokens default to `approval_mode: "mutating_only"` and `max_blast_radius: 5`). Setting `approval_mode: "none"` on mutating/exec tokens or `max_blast_radius > 5` requires an unrestricted `admin` session (`403` for non-admin or scoped callers). Plaintext tokens are shown **once** in the Copy-Once Modal; only the SHA-256 digest is stored.
- **`PATCH /api/mcp/tokens/{id}`** — Updates per-token HITL guardrail policy (`approval_mode`: `none` | `mutating_only` | `all_exec`, and `max_blast_radius`: `1..500`, audited as `mcp.token.policy_update`). Relaxing an existing `approval_mode` or raising `max_blast_radius > 5` requires an unrestricted `admin` session. Regardless of `approval_mode`, `execute_runbook` always requires HITL approval when `require_approval=true` or any target server enforces JIT; sensitive pending execution arguments are stored Vault-encrypted (`payload_enc`, never serialized in API responses) and scrubbed on terminal status transitions.
- **`DELETE /api/mcp/tokens/{id}`** — Revokes an existing token immediately (remains available even when `SUAR_MCP_ENABLED=false`).

---

## Client Configuration Examples

Replace `https://suar.example.com/api/mcp` and `<YOUR_SUAR_MCP_TOKEN>` with your Suar URL and generated token (or copy the pre-filled JSON directly from the **Copy-Once Modal**).

### Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "suar": {
      "type": "http",
      "url": "https://suar.example.com/api/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_SUAR_MCP_TOKEN>"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "suar": {
      "url": "https://suar.example.com/api/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_SUAR_MCP_TOKEN>"
      }
    }
  }
}
```

### Gemini CLI (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "suar": {
      "httpUrl": "https://suar.example.com/api/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_SUAR_MCP_TOKEN>"
      }
    }
  }
}
```
