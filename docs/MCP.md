# Suar Read-Only MCP Server

Suar includes an optional, strictly **read-only Model Context Protocol (MCP)** server (`POST /api/mcp`) so AI assistants such as **Claude Code**, **Cursor**, and **Gemini CLI** can inspect fleet health, telemetry, power/energy readings, OS updates, TLS certificates, and audit events without touching target servers over SSH or reading Vault secrets.

> **Disabled by default:** `SUAR_MCP_ENABLED` defaults to `false`. When disabled, `POST /api/mcp` returns `404 Not Found` and new MCP token creation is blocked, while existing tokens can still be revoked from **Settings → MCP Access**.

---

## Architecture & Security Boundaries

- **Stateless Streamable HTTP (`POST /api/mcp`):** Processes one JSON-RPC 2.0 object per request (`initialize`, `notifications/initialized` → `202`, `ping`, `tools/list`, `tools/call`). JSON-RPC batch arrays and `GET`/`DELETE` requests (`405 Method Not Allowed`) are rejected.
- **100% PostgreSQL Read-Only Queries:** Every tool runs inside a `READ ONLY` PostgreSQL transaction against Suar's cached inventory, monitoring snapshots, metric samples, certificate metadata, and audit trail.
- **Zero SSH & Zero Vault Access:** MCP handlers and tool executors never open SSH connections to managed servers and never decrypt or read SSH Credential Vault material.
- **Two-Way Token Isolation:**
  - `POST /api/mcp` accepts only `Authorization: Bearer suar_mcp_<token>`. Dashboard session cookies and session tokens are rejected (`401`).
  - `suar_mcp_` tokens are strictly rejected across all dashboard REST, WebSSH, SFTP, and `/api/mcp/tokens` endpoints (`401`).
- **Real-Time Identity & Scoped RBAC:** Every request validates the token's SHA-256 hash, revocation status, and expiration timestamp, then reloads the owning user's live active status, role (`admin` / `operator` / `viewer`), and `AccessScopeFilter` (group/tag scope) from PostgreSQL.
- **Fail-Closed Audit Logging:** Every `tools/call` writes an `audit_events` row with `source = 'mcp'` and metadata (`mcp_token_id`, `mcp_token_prefix`, `tool`, and `server_id` when applicable) before any tool output is returned. If the audit write fails, the response fails closed (`503`).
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

## Token Lifecycle (`Settings → MCP Access`)

1. Sign in to the Suar web console and open **Settings → MCP Access**.
2. Enter a descriptive token name, choose an expiration (`1..365` days), and optionally restrict the token to a subset of `allowed_tools`.
3. Copy the `suar_mcp_...` token from the **Copy-Once Modal** (Suar stores only its SHA-256 hex digest and never displays the plaintext token again).
4. Revoke compromised or unused tokens at any time using **Revoke** (this remains available even if `SUAR_MCP_ENABLED=false`).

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

---

## Read-Only Tool Catalog

All 8 tools advertise standard MCP read-only safety annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`) and enforce strict closed schemas (`additionalProperties: false`).

| Tool | Required Permission | Parameters | Description |
|---|---|---|---|
| `list_servers` | `servers.read` | `group?`, `status?` (`online`\|`degraded`\|`offline`\|`unknown`), `limit?` (`1..100`) | List scoped servers with cached health, CPU, RAM, disk, and power summary |
| `get_server_overview` | `servers.read` | `server_id` (required) | Detailed inventory, snapshot, OS updates, and 24h power/energy summary for one server |
| `get_server_metrics_history` | `servers.read` | `server_id` (required), `range?` (`1h`\|`6h`\|`24h`\|`7d`) | Downsampled time-series metrics (capped at ≤120 points) |
| `get_power_telemetry` | `servers.read` | `server_id?`, `range?` (`1h`\|`24h`\|`7d`\|`30d`) | **Watt** & **kWh** telemetry with `power_source` and `is_estimated` (no tariff/cost calculations) |
| `get_os_updates` | `servers.read` | `server_id?`, `only_actionable?` | Cached pending/security update counts and `reboot_required` flags |
| `get_server_triage_summary` | `servers.read` | `server_id` (required), `limit?` (`1..20`) | Recent persisted diagnostic triage runs (`dmesg`, `bruteforce`, `failed_services`) from PostgreSQL (zero SSH) |
| `list_tls_certificates` | `servers.read` | `expiring_within_days?` (`0..3650`), `limit?` (`1..100`) | Monitored TLS certificate metadata and `days_remaining` (no private keys or cert bodies) |
| `list_audit_events` | `audit.read` (`admin` only) | `action?`, `source?` (`web`\|`mcp`), `limit?` (`1..50`) | Recent Suar audit trail metadata entries |

### Optional Observability Fields (`omitempty`)

To preserve full backwards compatibility with legacy MCP clients and metric rows collected prior to migrations `0019` and `0021`, additional deep-observability and thermal fields are emitted only when populated (`omitempty` / omitted when null):

- **`get_server_overview`:** `load_5`, `load_15`, `runq_size`, `procs_total`, `procs_blocked`, `cpu_cores`, `cpu_breakdown` (`user_pct`, `system_pct`, `iowait_pct`, `irq_pct`, `other_pct`, `idle_pct`), `network` (`interface`, `rx_bps`, `tx_bps`, `rx_errors`, `tx_errors`, `sampled_at`), and `temperature` (`cpu_c`, `max_c`, `sensors` — omitted cleanly on VPS guests without physical sensors).
- **`get_server_metrics_history`:** Top-level summary adds `cpu_cores` and `net_interface`; each point in `points[]` adds `cpu_user_pct_avg`, `cpu_system_pct_avg`, `cpu_iowait_pct_avg`, `cpu_irq_pct_avg`, `cpu_other_pct_avg`, `cpu_idle_pct_avg`, `load_5_avg`, `load_15_avg`, `runq_size_avg`, `runq_size_max`, `procs_total_avg`, `procs_blocked_avg`, `procs_blocked_max`, `cpu_cores`, `net_rx_bps_avg`, `net_rx_bps_max`, `net_tx_bps_avg`, `net_tx_bps_max`, `net_rx_errors_sum`, `net_tx_errors_sum`, `temp_cpu_c_avg`, `temp_cpu_c_max`, `temp_max_c_avg`, and `temp_max_c_max`.

---

## Not Available Through MCP

By design, the following capabilities are **never** exposed over MCP:

- **SSH Credential Vault:** Stored passwords, private keys, passphrases, and central vault keys cannot be listed, exported, or decrypted.
- **Arbitrary Shell Execution & Fleet Runbooks:** Creating, editing, or running remote commands or Fleet Runbooks is disabled.
- **Interactive WebSSH Terminal:** PTY sessions cannot be opened or attached via MCP.
- **SFTP File Management:** Reading, previewing, downloading, uploading, editing, renaming, or deleting remote files is not exposed.
- **Runtime Service / Container Control:** Starting, stopping, or restarting `systemd` units or Docker/Podman containers is excluded.
- **User, RBAC, & Token Administration:** Creating/editing users, roles, scopes, alert rules, servers, or MCP tokens requires an authenticated dashboard session (`web`).
