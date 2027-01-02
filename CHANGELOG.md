# Changelog

## [v3.6.1] — 2027-01-02 — Security Hardening, Reliability & Database Performance

Patch release addressing all Critical, High, Medium, and Low findings from the independent security & reliability audit of Suar `v3.6.0` — introducing additive migrations `0045_approval_encrypted_payload.sql` and `0046_perf_indexes.sql` while keeping **zero new `SUAR_*` environment variables (70 total)**, **zero new Go or npm dependencies**, **25 total alert conditions**, and **28 total MCP Server v2 tools**.

### Security
- **SSRF IPv6 Zone ID & Transition Prefix Hardening (`probes.SafeDialer`, `IPPolicy`, `oidc`):**
  - Rejected IPv6 zone identifiers (`%...`) immediately in `IPPolicy.Check`, `SafeDialer.DialContext`, `ValidateHTTPTargetURL`, `ValidateHostPortTarget`, and `oidc.validateEndpointURL`, added defensive loopback/link-local/multicast/unspecified checks, and added IPv6 transition/special-use prefixes (`64:ff9b::/96`, `::/96`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `fec0::/10`) to `immutableDenyPrefixes`.
- **Fail-Closed Runbook Scheduler & Approval/JIT Enforcement:**
  - Fixed fail-open `runbooks/scheduler.go` (`resolveScheduleExecutionContext`) to fail closed (`ErrForbidden`) whenever a schedule owner is deleted (`ownerID == nil`) or demoted to `viewer`.
  - Restricted per-server JIT policy mutations (`jit_approval_required`, `jit_max_duration_minutes`, `jit_enforce_for_admins`) strictly to `admin` (`403 Forbidden` for operators while preserving non-JIT edits).
  - Closed approval/JIT bypasses across Runbook Schedules (`CreateSchedule`/`UpdateSchedule` reject `require_approval=true`, JIT-gated targets, and `secret: true` parameters), schedule `run-now` (routes through `202 Accepted` `pending_approval` HITL flow), and MCP `execute_runbook` (forces approval when `require_approval=true` or target servers require JIT even if `approval_mode == "none"`).
  - Restricted setting `approval_mode: "none"` on mutating/exec MCP tokens, raising `max_blast_radius > 5`, or relaxing existing token policies strictly to unrestricted `admin` sessions (`403` for non-admin/scoped callers) with dedicated audit action `mcp.token.policy_update`.
- **Primary Admin Protection, Object-Level RBAC & `AccessScope` Hardening:**
  - Extended Primary (Break-Glass) Admin protection (`403 primary_admin_protected`) in `auth/users_admin.go` to `ResetPassword`, `ResetTwoFactor`, and `RevokeSessions` by secondary admins.
  - Hardened RBAC & scope enforcement on `POST /api/v1/servers/bulk/snooze` (`alerts.manage`), `bulk/group` & `bulk/tags` (`servers.organize` + `enforceGroupScope`/`enforceTagScope` + preserving out-of-scope memberships in `ReplaceServerGroups`/`ReplaceServerTags`), case-insensitive `alert_snoozes` scope normalization, runtime container logs (`logs.read` + fail-closed `logs.snapshot_read` audit), and fail-closed scoped filtering in MCP `list_runbooks` / `list_runbook_executions`.
- **Vault-Encrypted Approval Payloads & Execution Integrity (Migration `0045`):**
  - Added additive migration `0045_approval_encrypted_payload.sql` (`approval_requests.payload_enc`, `json:"-"` in API responses, automatically nulled on `approved`/`rejected`/`cancelled`/`revoked`/`expired` transitions).
  - Removed plaintext `raw_arguments_json` from MCP `payload_summary`, hardened recursive case-insensitive secret redaction, bound `ComputeRunbookDigest` to real secret parameter values (stored encrypted in `payload_enc` so approved HITL runbooks execute real secrets instead of literal `"[REDACTED]"`).
  - Re-validated all `CallTool` gates + wrote `audit.ActionMCPToolCall` in `ExecuteApprovedAction`, eliminated runbook script/target TOCTOU via transactional `FOR SHARE` checks and locked `TargetServerIDs`, re-verified live requester status/role/scope on web runbook approval, committed `RevokeGrantTx` + audit before calling `RevokeUserServerSessions`, and closed the WebSSH dial-vs-revoke race.
- **DoS Hardening & Security Headers:**
  - Added bounded Argon2id concurrency semaphore, `MaxPasswordLength = 1024`, atomic pre-hash login rate-limit reservation (`Limiter.AllowOrRecord`), and bounded `Limiter.buckets` (`10000` cap with eviction).
  - Enabled `ReadTimeout: 30s`, `WriteTimeout: 60s`, and `MaxHeaderBytes: 1 MiB` on `http.Server` with selective `http.NewResponseController` exemptions for SSE, SFTP upload/download, and backup export/preview/restore.
  - Added `Permissions-Policy`, default `Cache-Control: no-store` on `/api/` responses (preserving handler-specified values), and conditional `Strict-Transport-Security` (HSTS) on direct TLS or trusted-proxy `X-Forwarded-Proto: https`.

### Fixed
- **Live Stream Revocation & SFTP/Runtime Reliability:**
  - Added `KillUser`/`KillSession`/`KillOtherSessions` and periodic heartbeat session/scope revalidation on `notifications.Hub` (SSE), enforced `ScopeFilter` inside `server.Service.Get` and `terminalRevalidator`/`logsRevalidator` (+ live JIT grant re-check on WebSSH), and added `KillServer` on server deletion.
  - Fixed `ssh.Manager.OpenSFTP` context-watcher teardown so pooled SFTP sessions survive creator request cancellation, fixed `files/pool.go` `waiters` race, wired `InvalidateUser`/`InvalidateServer`, set `Chmod(0600)` before writing temp files in `WriteTextFile`, and added 2-phase fail-closed audit (`attempted` + `success`/`failed`) to SFTP and runtime control mutations.
  - Passed `X-Suar-Background: 1` (`{ background: true }`) on Fleet 30s auto-refresh (`snooze`/`storage`) and Runtime Live Watch 5s polling so background refreshes respect `SUAR_SESSION_IDLE_TIMEOUT`.
- **Backup, Shutdown, OIDC, Hardening & Frontend Fixes:**
  - Exported `alerts.IsValidCondition` covering all **25 alert conditions** for `backup/validate.go` and enforced fail-closed `503 audit_unavailable` in `backup/restore.go`.
  - Fixed `RunbookScheduleModal` (`listServers()` + `Promise.allSettled` instead of rejected `pageSize: 200`), parallelized independent worker shutdown under a single deadline in `cmd/suar/lifecycle.go`, and added `stop_grace_period: 25s` and `postgres` `no-new-privileges:true` + safe `pg_isready` quoting in `compose.yaml`.
  - Fixed OIDC `clearOIDCStateCookie` ordering before `http.Redirect`, `deriveOIDCCallbackURL` trusted-origin/proxy priority, constant-time UserInfo `sub` matching, and clearing old `ClientSecretEnc` when `issuer_url`/`client_id` changes; fixed POSIX `sh` subshell variable loss in `hardening/script.go`.
  - Fixed reactive route-param transitions (`$effect` + `AbortController`) and pre-fetch viewer blocks on `/servers/new`, `/servers/[id]/edit`, and `/servers/[id]/terminal`, fail-closed `canManageSettings` (`settings/+page.svelte`), `\`/control-char rejection in `isSafeInternalLink`, `Headers` instance normalization in `fetchApi`, `202 pending_approval` UX on Schedule `Run Now`, UI RBAC alignment across JIT/Bulk/Runtime Logs/MCP/Primary Admin, `autocomplete="off"` + `spellcheck={false}` on SSH private key textareas, SvelteKit `{ replace: true }`, and `AlertSoundController` `{ once: true }` re-arming.

### Performance & Maintenance
- **Database Optimizations (Migration `0046`):**
  - Added additive migration `0046_perf_indexes.sql` adding 14 FK/sort indexes (`alert_deliveries`, `alert_states`, `runbook_run_targets`, `runbook_runs`, `alert_events`, `approval_requests`, `in_app_notifications`, `auth_challenges`, `audit_events`) and dropping 3 verified redundant indexes (`capabilities_server_id`, `idx_server_network_baselines_server_id`, `sessions_user_id`).
  - Batched `monitorsvc.Service.CleanupExpired` into 1 `SELECT id FROM servers WHERE id = ANY($1)` query, migrated `LoadFleetHeartbeats` and `ListRecentEndpointProbeResults` to `unnest` + `CROSS JOIN LATERAL` top-N index seeks, and added lightweight `approvals.Store.CountSummary`.
- **CI/CD Supply-Chain & Code Hygiene:**
  - Pinned all 9 GitHub Actions in `.github/workflows/{ci,release,sonarcloud}.yml` to 40-character commit SHAs, added `timeout-minutes` to every job, enabled `provenance: mode=max` + `sbom: true` in `release.yml`, added `check-guardrails.sh`, `govulncheck`, `npm audit --audit-level=moderate`, and CSP meta verification in `ci.yml`, and made `scripts/check-guardrails.sh` VNC/RFB detection case-insensitive (`0046` cap).
  - Removed dead code (`probes/security_audit.go`, unused SSRF helpers, `clientKey`, `jobState.terminal`) and resolved 5 `sqlclosecheck`, 5 `ineffassign`, and `QF1009` findings.

## [v3.6.0] — 2027-01-02 — Just-in-Time Access, HITL Approvals & MCP Guardrails

Minor feature release delivering Phase 5 of the Suar Security Roadmap: **Just-in-Time (JIT) Break-Glass Access & Instant Session Revocation** plus **Human-in-the-Loop (HITL) Approvals & Guardrails for Runbooks and MCP Server v2** (`/security` Tab 6 `Approvals`) — backed by additive PostgreSQL migration `0044_jit_approvals_mcp_guardrails.sql`, zero new `SUAR_*` environment variables (total remains `70`), zero new Go dependencies, zero new RBAC roles, and 25 total alert conditions.

### Added
- **Just-in-Time (JIT) Break-Glass Access & Instant Session Revocation:**
  - Added per-server JIT policies (`jit_approval_required`, `jit_max_duration_minutes` `5..480` default `60`, `jit_enforce_for_admins`) with **Solo-Admin Anti-Lockout** protection (`409 solo_admin_lockout` on both server policy updates and user disable/demote/delete whenever active admins would drop below `2`).
  - Enforced backend JIT checks (`403 jit_approval_required` with fail-closed `audit_events` action `jit.access_denied`) across **WebSSH**, **SFTP Write** (write/upload/mkdir/rename/delete/chmod while read/list/download continue under normal RBAC), and **Runbooks**.
  - Added thread-safe `approvals.SessionRegistry` that immediately terminates active WebSSH sessions when a grant is revoked via `POST /api/v1/approvals/{id}/revoke` (returning `disconnected_sessions`) and enforces automatic session deadlines tied to `grant_expires_at`.
- **Human-in-the-Loop (HITL) Approvals for Runbooks & MCP Server v2:**
  - Added `require_approval` on Runbooks (or automatic escalation whenever an effective target requires JIT for the caller) queuing `runbook_exec` requests with **`202 Accepted`** `{ status: "pending_approval", approval }` and locking canonical SHA-256 **`payload_digest`**; editing a runbook script while pending causes approval to fail closed with **anti-TOCTOU `409 payload_modified`**.
  - Added per-token MCP guardrails on `mcp_tokens` (`approval_mode`: `'none' | 'mutating_only' | 'all_exec'`, DB default `'none'` for zero breaking changes on existing tokens, application default `'mutating_only'` for new write/exec tokens; `max_blast_radius` `1..500`, default `5`), policy endpoint **`PATCH /api/mcp/tokens/{id}`**, and read-only MCP tool **`get_approval_status`** (28 total tools) strictly isolated to the calling `requester_mcp_token_id`.
- **Database, 7 `/api/v1/approvals*` Endpoints, Four-Eyes & SSE Notifications (Migration `0044`):**
  - Added additive, idempotent migration `0044_jit_approvals_mcp_guardrails.sql` extending `servers`, `runbooks`, and `mcp_tokens`, creating the unified `approval_requests` table, and adding background expiration `Sweeper` (`30m` pending TTL).
  - Added 7 endpoints (`GET /api/v1/approvals`, `GET /api/v1/approvals/{id}`, `POST /api/v1/approvals/jit`, `POST .../approve`, `POST .../reject`, `POST .../cancel`, `POST .../revoke`) protected by `SELECT ... FOR UPDATE` row locking, **Four-Eyes Principle** (`403 self_approval_forbidden`), **`requireHumanSessionOnly`** middleware (`403 human_session_required` rejecting MCP/Bearer/API tokens), `ScopeFilter`, fail-closed `audit_events`, and real-time `NotificationBell` SSE alerts deep-linking to `/security?tab=approvals&request={id}`.
- **Frontend `/security` (Tab 6 `Approvals`), Modals & Policy Toggles:**
  - Added Tab 6 **`Approvals`** in `/security` (live `Pending` & `Active Grants` counters, status/kind filters, deep-link `?tab=approvals&request={id}` auto-opening **`ApprovalDecisionModal`** with Four-Eyes UX guard and `Revoke Grant`), reusable **`RequestJITModal`**, `JIT Active` / `JIT Required` header pills on `/servers/[id]`, `403 jit_approval_required` banners in WebSSH & SFTP, `202 pending_approval` banners in Runbooks, and policy controls in Server forms, Runbook Editor, and `McpAccessCard`.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0044`, embedded `backend/internal/updates/release_notes.json` for `v3.6.0`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, `README.md`, `README.id.md`, `docs/MCP.md`, and `docs/DEPLOYMENT.md` release tag examples (`3.6.0`).

## [v3.5.0] — 2027-01-01 — Auth & Login Anomaly Watch, Brute-Force Guard Visibility & Trusted CIDRs

Minor feature release delivering Phase 4 of the Suar Security Roadmap: agentless, read-only **Auth & Login Anomaly Watch** (`/security` Tab 5 `Auth Watch` and `/servers/{id}?tab=security`), fleet-wide **Trusted CIDRs**, and brute-force guard monitoring (**Fail2ban**, **CrowdSec**, **CSF/LFD**) — backed by additive PostgreSQL migration `0043_server_auth_watch.sql`, 25 total alert conditions, zero new `SUAR_*` environment variables (total remains `70`), and zero new Go dependencies.

### Added
- **Auth & Login Anomaly Watch (Read-Only, 15-Minute Schedule):**
  - Added new package `internal/authwatch` with static read-only POSIX `sh` collector (`AuthWatchCollectorScript`: `10s` timeout, `64 KiB` stdout cap, bounded 24h / 1,500-line tail reads, zero `sudo`, zero temp files, MOTD-tolerant framing) supporting `journalctl` → `/var/log/auth.log` → `/var/log/secure` → `/var/log/messages` → `wtmp_only` (`last`), `/etc/passwd`, and brute-force guard detection (**Fail2ban**, **CrowdSec**, and **CSF/LFD**).
  - **Zero Mistyped-Password Leak:** Failed authentication attempts are emitted and stored strictly as aggregate counters (`failed_logins_1h` / `failed_logins_24h`) and validated **Top 10 Source IPs** (`netip.ParseAddr` + `Unmap()`) — never storing raw log lines or failed usernames.
  - Enforced least-privilege visibility flags (`log_source_restricted` and `guard_status.restricted`) distinguishing non-root permission boundaries from genuine zero counts.
  - Added a 15-minute background SSH scan scheduler with `crypto/rand` jitter (zero `math/rand`) and a 4-goroutine concurrency semaphore, plus manual **`Scan Now`** with a `60s` per-server cooldown (`429 Retry-After`) preserving valid prior snapshots on SSH/parse errors (`502`).
- **Anomaly Detection, Auto-Baseline & Fleet Trusted CIDRs:**
  - Safe silent **auto-baseline** on the first scan after upgrade (zero upgrade alert storms); subsequent scans detect **`auth.new_login_ip`** (`critical` for `root`, `high` otherwise), **`auth.new_linux_user`** (`critical` for UID `0`, `high` otherwise), and **`auth.guard_degraded`** (`high` when a previously active guard stops).
  - Added **`Acknowledge & Trust`** promoting observed login IPs into `server_known_login_ips` (preserving `first_seen_at`), merging new accounts into `known_passwd_users`, and auto-resolving active alerts.
  - Added global **`auth_trusted_cidrs`** allowlist (canonicalized via `netip.ParsePrefix`, e.g. NetBird/WireGuard/office ranges) that atomically re-evaluates `auth.new_login_ip` anomalies across affected servers on creation.
- **Database, HTTP API, RBAC & Alerting (Migration `0043`, 23 → 25 Conditions):**
  - Added additive, idempotent migration `0043_server_auth_watch.sql`: 4 summary columns on `servers` (`auth_anomaly_detected`, `auth_failed_logins_1h`, `auth_guard_engine`, `auth_audited_at`), 1-row-per-server upsert table `server_auth_snapshots`, `server_known_login_ips`, `auth_trusted_cidrs`, and `alert_rules_condition_check` expanded to **25 conditions**.
  - Added 6 endpoints: `GET /api/v1/security/auth-watch` (`ScopeFilter`-scoped), `GET /api/v1/servers/{id}/security/auth-watch`, `POST /api/v1/servers/{id}/security/auth-watch/scan`, `POST /api/v1/servers/{id}/security/auth-watch/ack`, `GET /api/v1/security/trusted-cidrs`, and `POST` / `DELETE /api/v1/security/trusted-cidrs*` (restricted strictly to `admin` and unrestricted `operator`; `403` for `viewer` and scoped operators, with fail-closed `audit_events`).
  - Added **`server_auth_anomaly`** (binary) and **`server_auth_failed_spike`** (numeric threshold, default `50` failed/hour, automatically suppressed when `log_source_restricted`) honoring Maintenance Windows, `alert_snoozes`, in-app deep-linking to `/servers/{id}?tab=security`, and safe per-channel escaping (Telegram/SMTP HTML vs plain-text `ntfy`/Webhook JSON).
- **Frontend `/security` (Tab 5 `Auth Watch`) & `/servers/[id]?tab=security`:**
  - Added Tab 5 **`Auth Watch`** in `/security` (with `Anomalies` & `No Guard` filters and **`TrustedCIDRsModal`**), expanded **`ServerSecurityPanel`** with the **Auth & Login Watch** section (Anomaly Banner + `Acknowledge & Trust`, `Scan Now`, Guard & Traffic cards, Recent Accepted Logins, Top Failed Source IPs, New Linux Users), and mapped all **25** alert conditions in `AlertRuleModal`.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0043`, embedded `backend/internal/updates/release_notes.json` for `v3.5.0`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, `README.md`, `README.id.md`, and `docs/DEPLOYMENT.md` release tag examples (`3.5.0`).

## [v3.4.0] — 2026-12-31 — Security Drift Detection, Fleet-Wide authorized_keys Map & Persistence Watch

Minor feature release delivering Phase 3 of the Suar Security Roadmap: **Security Drift Detection**, a **Fleet-Wide `authorized_keys` Map & Orphan Key Audit**, and read-only **Persistence Watch** inside `/security` and `/servers/{id}?tab=security` — backed by additive PostgreSQL migration `0042_server_security_drift_persistence.sql`, 23 total alert conditions, zero new `SUAR_*` environment variables (total remains `70`), and zero new Go dependencies.

### Added
- **Security Drift Detection (Posture & Public Listening Ports):**
  - Extends the read-only POSIX `sh` `HardeningCollectorScript` (`128 KiB` stdout cap, `15s` timeout) and canonical `posture_hash` / `posture_facts` with automatic safe baseline capture on the first audit after upgrade (zero upgrade alert storms).
  - Detects security regressions and high-risk changes: canonical `sshd_config`/`sshd_config.d` hash, canonical `sudoers`/`sudoers.d` hash, newly added UID `0` or login-shell accounts, firewall or `sysctl` weakening, newly exposed non-loopback public listening ports (correlated from `server_network_snapshots` via `SQLListeningPortsReader`), new SSH keys on `root`, and presence of revoked SSH keys (`ssh.revoked_authorized_key_present`).
  - Adds scoped **`Accept as Baseline`** (`all` / `posture` / `persistence`) for `admin` and `operator` with fail-closed `audit_logs` (`server.security_baseline_accepted`) and automatic resolution of related drift alerts.
- **Fleet-Wide `authorized_keys` Map & Orphan Key Audit:**
  - Collects SSH public keys across active login-shell accounts (capped at `200` entries/server with `authorized_keys_truncated` and least-privilege `authorized_keys_restricted` indicators, zero private-key `id_*`/`*.pem`/`*.key` access, and sanitized `options_flags` stripping `command=`/`environment=` payloads).
  - Parses public keys deterministically in Go with `golang.org/x/crypto/ssh` (`FingerprintSHA256`, key type/bit length, weak RSA `< 2048`-bit detection plus RFC 4253 fallback for legacy `ssh-dss`, storing zero raw key blobs).
  - Adds global key classification catalog `ssh_known_keys` (`trusted` / `revoked` vs `unclassified` orphan keys), `ScopeFilter`-isolated fleet blast-radius aggregation, and atomic recomputation of findings, scores, and drift on affected servers whenever a key is classified as `revoked` or unclassified.
- **Read-Only Persistence Watch:**
  - Tracks `preload` (`/etc/ld.so.preload` -> critical `persistence.ld_so_preload_present` finding), `cron` (`/etc/crontab`, `/etc/cron.*`, spool), custom `systemd` units/timers/drop-ins (`/etc/systemd/system` with sanitized `ExecStart` binary-only summaries), and `startup` hooks (`/etc/rc.local`, `/etc/profile.d/*`) up to `150` items/server with least-privilege `persistence_restricted` visibility.
  - Distinguishes `added`/`modified` changes (`critical`/`high` drift) from clean `removed` entries (`info`, no false-positive drift).
- **Database, HTTP API, RBAC & Alerting (Migration `0042`, 21 → 23 Conditions):**
  - Added additive, idempotent migration `0042_server_security_drift_persistence.sql`: 3 summary columns on `servers` (`security_drift_detected`, `security_persistence_drift`, `authorized_keys_count`), 10 drift/persistence columns on `server_security_snapshots`, `server_authorized_keys` (preserving `first_seen_at` across scans), `ssh_known_keys`, and `alert_rules_condition_check` expanded to **23 conditions**.
  - Added `POST /api/v1/servers/{id}/security/baseline`, `GET /api/v1/security/authorized-keys` (`ScopeFilter`-scoped with `status`, `root_only`, `weak_only`, `q` filters), and `PUT` / `DELETE /api/v1/security/authorized-keys` (using `?fingerprint=...` query param safe for base64 `/` and `+`, restricted strictly to `admin` and unrestricted `operator`, returning `403` for `viewer` and scoped operators, with fail-closed `audit_logs`).
  - Added binary alert conditions **`server_security_drift`** (*Server Security Drift*) and **`server_persistence_changed`** (*Server Persistence Watch Changed*) honoring Maintenance Windows, alert snoozes, in-app deep-linking to `/servers/{id}?tab=security`, and safe per-channel escaping (Telegram/SMTP HTML vs plain-text `ntfy`/Webhook JSON).
- **Frontend `/security` (4 Tabs) & `/servers/[id]?tab=security`:**
  - Updated the 4 KPI cards (*Fleet Posture*, *Open Findings & Drift*, *Patches & Reboots*, *Authorized Keys* with red revoked-key warning) and expanded `/security` to 4 tabs: **Hardening Posture** (+ `Drift` quick filter & `Drift`/`Persistence` pills), **Patch & Reboot Exposure**, **Authorized Keys** (Fleet Map with filters, expandable `Locations`, and `KnownSSHKeyModal`), and **Persistence Watch**.
  - Expanded **`ServerSecurityPanel`** with Posture/Persistence Drift banners + scoped baseline acceptance buttons (read-only for `viewer`), **Authorized Keys on Server**, and **Persistence Inventory** with critical `preload` highlighting.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0042`, embedded `backend/internal/updates/release_notes.json` for `v3.4.0`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, `README.md`, `README.id.md`, and `docs/DEPLOYMENT.md` release tag examples (`3.4.0`).

## [v3.3.0] — 2026-12-31 — Agentless Linux Hardening Audit, Security Posture Score & Patch/Reboot Exposure

Minor feature release delivering Phase 2 of the Suar Security Roadmap: **Agentless Linux Hardening Audit & Security Posture Scoring** (`/security` and `/servers/{id}?tab=security`) plus a dedicated **Patch & Kernel Reboot Exposure** view — backed by shared `internal/secposture`, additive PostgreSQL migration `0041_server_security_posture.sql`, 21 total alert conditions, and zero new `SUAR_*` environment variables (total remains `70`).

### Added
- **Agentless Linux Hardening Audit & Shared `secposture` Engine:**
  - Extracted shared zero-DB/zero-SSH `internal/secposture` (`Finding`, deterministic `0–100` scoring & `A`–`F` grade mapping, hard caps, waiver evaluation, and UTF-8 single-line sanitization) reused across both `internal/probes` (zero `v3.2.0` JSON contract changes) and `internal/hardening`.
  - Implemented static read-only POSIX `sh` collector (`HardeningCollectorScript` Go `const`, zero user interpolation, zero temp files, zero `sudo`, zero `/etc/shadow` or `/etc/sudoers` content printing, `12s` timeout, `64 KiB` stdout cap, MOTD-tolerant framing) evaluating **16 Linux hardening checks** across Debian/Ubuntu, RHEL/Alma/Rocky, Alpine/BusyBox, and WHM/cPanel/DirectAdmin/CloudLinux (`ufw`, `firewalld`, `nftables`, `iptables`, `csf`).
  - Enforced least-privilege semantics: checks blocked by non-root permissions are recorded as **`restricted`** (0 penalty) with transparent check coverage counts rather than false failures.
  - Added per-server finding **waivers** (`reason` 3–500 chars + optional future `expires_at`) tracking `raw_score` alongside effective `score`/`grade` with atomic score recomputation on add/revoke.
  - Added a 6-hour background SSH audit scheduler with `crypto/rand` jitter (zero `math/rand`) and a 4-goroutine concurrency semaphore, plus on-demand `Audit Now` with a `60s` per-server cooldown (`429 Retry-After`) and snapshot preservation on SSH/parse errors.
- **Security Patch & Kernel Reboot Exposure View:**
  - Tracks persistent `reboot_required_since` exposure age, `running_kernel` vs `latest_installed_kernel` mismatch, pending OS security updates (enriched from `server_monitoring_snapshots` when local cache reports `unknown`), `unattended-upgrades`/`dnf-automatic` status, brute-force guard (`fail2ban`/`crowdsec`), and `/proc` `hidepid`/CageFS visibility.
- **Database, HTTP API, RBAC & Alerting (Migration `0041`, 19 → 21 Conditions):**
  - Added additive, idempotent migration `0041_server_security_posture.sql`: 8 summary columns on `servers`, 1-row-per-server upsert table `server_security_snapshots` (including canonical `posture_hash` & `posture_facts` as the Stage 3 drift foundation), `server_security_waivers` (`ON DELETE CASCADE`), and `alert_rules_condition_check` expanded to **21 conditions**.
  - Extended `GET /api/v1/servers` & `GET /api/v1/servers/{id}` DTOs with 8 `security_*` / `reboot_required_since` fields and added 5 `ScopeFilter`-isolated endpoints: `GET /api/v1/security/posture`, `GET /api/v1/servers/{id}/security`, `POST /api/v1/servers/{id}/security/audit`, `POST /api/v1/servers/{id}/security/waivers`, and `DELETE /api/v1/servers/{id}/security/waivers/{code}` (`admin`/`operator` for mutations with fail-closed `audit_logs`, `viewer` read-only).
  - Added binary alert conditions **`server_security_posture_low`** (*Server Security Posture Low*) and **`server_security_patches_overdue`** (*Security Patches / Reboot Overdue*) honoring Maintenance Windows, alert snoozes, waivers, and in-app deep-linking to `/servers/{id}?tab=security`, with per-channel escaping (HTML/Markdown escaped on Telegram/SMTP; clean plain text without double-escaping on `ntfy`/Webhook JSON).
- **Frontend `/security` Console & `/servers/[id]?tab=security`:**
  - Added the **`Security`** navigation item and `/security` fleet posture page with 4 KPI cards (*Fleet Posture*, *Open Findings*, *Security Patches*, *Reboot Exposure*) and 2 tabs (**Hardening Posture** with `Needs Attention` filter and **Patch & Reboot Exposure** sorted by highest exposure).
  - Built reusable **`ServerSecurityPanel`** & **`ServerSecurityModal`** (`ModalShell`, plain-text anti-XSS rendering, read-only for `viewer`, inline `autocomplete="off"` waiver form, `Audit Now` `429`/`502` handling, and 16-check coverage table), integrated into `/servers/[id]` with `?tab=security` deep-link support.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0041`, embedded `backend/internal/updates/release_notes.json` for `v3.3.0`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, `README.md`, `README.id.md`, and `docs/DEPLOYMENT.md` release tag examples (`3.3.0`).

## [v3.2.0] — 2026-12-31 — Probe Security Audit (TLS Hardening & Security Headers), Drift Detection & Security Alerts

Minor feature release launching Phase 1 of the Suar Security Roadmap: built-in **TLS Hardening & Security Header Auditing** inside active endpoint **Probes** (`/probes`) with zero extra RTT in passive mode, opt-in active Legacy TLS 1.0/1.1 probing, deterministic `0–100` scoring (`A`–`F`), canonical security baseline & regression-only drift detection, and Maintenance-Window-aware security alerting — backed by additive PostgreSQL migration `0040_probe_security_audit.sql` and zero new `SUAR_*` environment variables (total remains `70`).

### Added
- **Probe Security Audit Engine (`off` / `passive` / `full`):**
  - **Zero-Extra-RTT Passive Inspection:** Captures `*tls.ConnectionState` (negotiated TLS version, weak/non-FS cipher suites, certificate verification & `insecure_skip_verify` detection, incomplete intermediate certificate chains, weak RSA `< 2048`-bit / ECDSA `< 256`-bit / SHA-1/MD5 signatures, and expiry thresholds) plus a strict **7-header security allowlist** (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options` with CSP `frame-ancestors` awareness, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Server`/`X-Powered-By`) and `HTTP → HTTPS` `301`/`308` upgrade checks directly from the primary probe execution.
  - **Bounded Active Legacy TLS 1.0/1.1 Check (`full` mode for `https`/`tls`):** Isolated handshake-only probe (no HTTP payload) gated by a 6-hour scheduled / 60-second manual cooldown (carrying over last known legacy TLS state during cooldown to prevent alert flapping), global concurrency semaphore of 4 goroutines, and strict 4-second handshake timeout.
  - **Deterministic Scoring, Canonical Baseline & Regression-Only Drift:** Deterministic `0–100` scoring and `A`–`F` grading with hard caps (`critical` caps at `F`/`39`; `high` TLS/certificate findings cap at `C`/`74`), canonical SHA-256 `baseline_hash` over deterministic `BaselinePosture`, regression-only drift detection (improvements never trigger false drift), and atomic **`Accept as Baseline`** with fail-closed `probe.security_baseline_accepted` audit logging (`admin`/`operator` only).
- **Database, API & Alerting (Migration `0040`):**
  - Added additive, idempotent migration `0040_probe_security_audit.sql` adding 6 security summary/config columns on `endpoint_probes` (safe upgrade default `security_audit_mode = 'off'`), 1-row-per-probe upsert table `probe_security_snapshots` (`ON DELETE CASCADE`), and expanding `alert_rules_condition_check` from 17 to 19 conditions.
  - Extended `/api/v1/probes` CRUD & manual `/run` endpoints with strict mode compatibility validation (`off`/`passive`/`full`) and `security_*` summary fields, and added `GET /api/v1/probes/{id}/security` (`admin`/`operator`/`viewer`) and `POST /api/v1/probes/{id}/security/baseline` (`admin`/`operator`, `403` for `viewer`, `409` if unaudited).
  - Added binary alert conditions **`probe_security_drift`** (*Probe Security Drift*) and **`probe_tls_weak`** (*Probe Weak TLS / Grade*) respecting Maintenance Windows (`IsProbeAlertSuppressed`), alert snoozes, and paused probe state, auto-resolving on recovery, baseline acceptance, or audit disablement, with HTML/Markdown escaping and URL credential redaction across Telegram, `ntfy`, SMTP, and Webhook notifications.
- **Frontend `/probes` Security Audit Console:**
  - Added the **`Security`** column (grade badge `A`–`F` / `Pending` / `Off` + clickable `Drift` pill), **`Security Issues`** quick filter chip, adaptive **`Security Audit`** selector on Create/Edit Probe forms (automatically restricting/resetting incompatible modes across `https`/`tls`/`http`/`tcp`), and **`ProbeSecurityModal`** (`ModalShell`, read-only for `viewer`, plain-text anti-XSS rendering of TLS metadata, 7 headers, findings & remediation, and `Accept as Baseline` / `Run Check Now` actions).

### Security & Guardrails
- **Dial-Time SSRF & Zero-Secret-Leak Guarantees:** Enforced `net.Dialer.Control` with `netip.Addr.Unmap()` and IPv6 zone stripping unconditionally blocking loopback, link-local/cloud metadata, unspecified, multicast, and broadcast while reusing existing `SUAR_PROBE_ALLOWED_CIDRS` (`IPPolicy`, zero new env vars); capped redirects at 5 hops (`http`/`https` only) and response body drains via `io.LimitReader`; strictly excluded sensitive headers (`Set-Cookie`, `Authorization`, `Cookie`, `Proxy-Authenticate`) from snapshots/baselines/logs and stripped control/CRLF characters with `<= 512`-byte UTF-8 truncation.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0040`, embedded `backend/internal/updates/release_notes.json` for `v3.2.0`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, `README.md`, `README.id.md`, and `docs/DEPLOYMENT.md` release tag examples (`3.2.0`).

## [v3.1.2] — 2026-12-30 — Security Hardening, SUAR_TRUSTED_PROXIES, Top Processes hidepid Accuracy & Frontend Security Upgrades

Security and reliability patch release closing login rate-limit username-enumeration parity, adding opt-in `SUAR_TRUSTED_PROXIES` reverse-proxy client IP resolution, hardening Argon2id PHC verification and production binary hygiene, improving Top Processes accuracy on `/proc` `hidepid`/CageFS hosts (migration `0039_alert_top_processes_visibility.sql`), and upgrading frontend build toolchain dependencies to clear all reported `npm audit` advisories.

### Security & Hardening
- **Login Rate-Limit Parity:** Recorded failed login attempts (`limiter.Add`) on unknown usernames (`ErrNoUser`) after the constant-time dummy Argon2id hash so unknown usernames incur the exact same 10-attempt `429` threshold and CPU/memory budget as existing accounts.
- **Trusted Reverse Proxy Support (`SUAR_TRUSTED_PROXIES`):** Added opt-in `SUAR_TRUSTED_PROXIES` (comma-separated IP/CIDR list, default empty so direct deployments ignore `X-Forwarded-For` completely). When the direct TCP peer matches `SUAR_TRUSTED_PROXIES`, Suar walks `X-Forwarded-For` right-to-left and selects the first valid IP outside `SUAR_TRUSTED_PROXIES` for login rate limiting, session metadata, OIDC callbacks, and MCP token usage tracking (falling back safely on malformed or all-trusted chains). Documented in `docs/DEPLOYMENT.md`, `docs/SECURITY.md`, and `.env.example` (`70` `SUAR_*` variables total).
- **Production Binary Hygiene & Argon2id PHC Bounds:** Removed `import "testing"` from all production packages (`internal/auth`, `internal/backup`, `internal/database`) so `go list -deps ./cmd/suar` contains zero `testing` dependency; hardened `VerifyPassword` with `strconv.ParseUint` and strict bounds (`v=19`, memory `1024..262144` KiB, time `1..16`, parallel `1..16`, salt `8..64` bytes, key `16..64` bytes).
- **Strict JSON Decoding & Staticcheck Cleanup:** Rejected trailing JSON tokens (`io.EOF` check) in `decodeBody` and `handleLogin`, cleared `SA4006` unused assignments in `cert/store.go` and `mcp/tools_exec.go`, and removed unused dead helpers across backend packages.
- **Frontend Toolchain Security Upgrades:** Upgraded `vite`, `@sveltejs/kit` (`^3.7.0`), `@sveltejs/adapter-static` (`^4.0.2`), `cookie`, and `source-map-js` to resolve all 5 reported `npm audit` advisories (`0 vulnerabilities`), updating SvelteKit 3 `goto(..., { replace, reset: false })` and `ReadonlyURL` usages cleanly.

### Added & Improved
- **Top Processes `hidepid` / CageFS Visibility & Self-Process Filtering (Migration `0039`):**
  - Added additive, idempotent migration `0039_alert_top_processes_visibility.sql` adding `top_processes_restricted BOOLEAN NOT NULL DEFAULT FALSE` to `alert_states`, `alert_deliveries`, and `alert_events`.
  - Excluded ephemeral capture subshell processes (`SUAR_SELF_PID`, `ps`, `sh`, `awk`) and added single-round-trip `/proc/1/stat` readability detection (`SUAR_PROC_VIS=full|restricted`) without `sudo`. Under restricted `/proc` visibility, misleading low-usage own-user lists (`< 5.0%` summed metric) are suppressed while marking `top_processes_restricted = true`; genuine `>= 5.0%` own-user lists are retained with a `(partial — own user only)` annotation.
  - Exposed `top_processes_restricted` (`omitempty`) on alert overview, deliveries, events/postmortem APIs, and Webhook payloads; updated Telegram/ntfy/SMTP notification text and `TopProcessesTable.svelte` to render clear restricted/partial indicators cleanly.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0039`, embedded `backend/internal/updates/release_notes.json` for `v3.1.2`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, and `docs/DEPLOYMENT.md` release tag examples (`3.1.2`).

## [v3.1.1] — 2026-12-30 — Primary Admin Owner Badge & Top Processes in CPU/Memory Alerts

Patch release adding a clear visual **Owner** indicator for the protected primary bootstrap administrator and automatic read-only **Top Processes** capture on firing High CPU and High Memory alerts — with additive PostgreSQL migration `0038_alert_top_processes.sql`.

### Added
- **Primary Admin `is_owner` Indicator & `Owner` Badge:**
  - Exposed `is_owner` (`bool`) on `GET /api/v1/auth/me`, `GET /api/v1/users`, and user mutation responses computed from the existing primary-admin rule (`SELECT COALESCE(MIN(id), 0) FROM users WHERE role = 'admin'`) without adding a fourth RBAC role (`admin`, `operator`, `viewer` remain unchanged).
  - Updated the `Users` table to pair a crisp **`Owner`** badge alongside the `admin` role badge (and a subtle topbar `Owner` badge for the signed-in owner) with tooltip text explaining that the primary owner account cannot be deleted, disabled, or demoted, and disabled the `Disable` action alongside `Change role` and `Delete` on the owner row.
- **Top Process Capture on High CPU & High Memory Alerts (Migration `0038`):**
  - Added additive, idempotent migration `0038_alert_top_processes.sql` adding nullable `top_processes JSONB NULL` to `alert_states`, `alert_deliveries`, and `alert_events`.
  - Implemented cross-distro read-only top-process capture (`ps -eo pid=,user=,pcpu=,pmem=,comm=` with Alpine/BusyBox `/proc/*/status` + `/proc/*/stat` `awk` fallback) on firing `cpu_high` and `memory_high` alerts only, capped at 5 processes sorted descending by `%CPU` or `%MEM`, strictly `comm`-only (zero command-line arguments collected, stored, logged, or sent), sanitized against control/backtick/HTML characters, deduplicated per evaluation cycle, and bounded by a strict `3s` timeout with non-blocking graceful fallback.
  - Exposed `top_processes` (`{ pid, user, comm, cpu_pct, mem_pct }[]`, omitted when empty) on `/api/v1/alerts/overview`, `/api/v1/alerts/deliveries`, and `/api/v1/alerts/events` + `/postmortem`, and included formatted top-process blocks in firing Telegram, ntfy, SMTP, and Webhook (`top_processes` JSON array) notifications while leaving non-CPU/Memory and resolved alerts unchanged.
  - Rendered a compact **Top processes at trigger** table (`TopProcessesTable.svelte`) on firing incidents, delivery history rows, and `IncidentPostmortemModal` when `top_processes` is present.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0038`, embedded `backend/internal/updates/release_notes.json` for `v3.1.1`, `VERSION`, `frontend/package.json`, `frontend/package-lock.json`, and `docs/DEPLOYMENT.md` release tag examples (`3.1.1`).

## [v3.1.0] — 2026-12-29 — Probes Console, Hourly Service SLA Rollups (24h/7d/30d), Pause/Resume & Lean Filters

Minor feature release upgrading active endpoint monitoring into a first-class **Probes** console (`/probes`) backed by UTC hourly SLA rollups (`24h`/`7d`/`30d` Service SLA with maintenance & paused exclusion), dedicated `Pause`/`Resume` scheduling controls separated from on-demand `Check now`, and lean filtering/sorting across the probe inventory — with additive PostgreSQL migration `0037_probe_sla_rollups.sql` and new `SUAR_PROBE_ROLLUP_RETENTION_DAYS` configuration.

### Added
- **Hourly Probe SLA Rollup Engine & Maintenance Exclusion (Migration `0037`, `b00d720`):**
  - Added additive, idempotent migration `0037_probe_sla_rollups.sql` introducing `endpoint_probe_rollups_hourly` (UTC hourly buckets with `ON CONFLICT DO UPDATE` atomic upserts and one-time backfill from existing `endpoint_probe_results`) and `endpoint_probe_results.in_maintenance`.
  - Added `SUAR_PROBE_ROLLUP_RETENTION_DAYS` (default `90`, validated bounds `30..3650`) alongside `SUAR_PROBE_RETENTION_DAYS` (`30`, `1..365`) so 30-day Service SLA stays intact even when raw check rows are pruned aggressively.
  - Added `maintenance.Service.IsProbeInMaintenance` matching active `exclude_from_sla = true` windows across global, server, group, and server-member group/tag scopes; wired into `probes.Executor` for both scheduled and manual checks.
  - Enriched `GET /api/v1/probes` and `GET /api/v1/probes/{id}` via batch queries (zero N+1) with `sla_24h`, `sla_7d`, and `sla_30d` (nullable 2-decimal percentages; `null` when effective denominator is `0`, `degraded` counted as available while reported separately) and added `GET /api/v1/probes/{id}/sla` returning full `24h`/`7d`/`30d` breakdowns and hourly rollup buckets.
- **Dedicated Probe Pause/Resume Endpoints & Fail-Closed Audit (`b00d720`):**
  - Added `POST /api/v1/probes/{id}/pause` and `POST /api/v1/probes/{id}/resume` (`operator`/`admin` RBAC, anti-enumeration `404` for out-of-scope probes, fail-closed `probe.paused` / `probe.resumed` audit events) while keeping `POST /api/v1/probes/{id}/run` (*Check now*) working cleanly on paused probes without changing `enabled`.
- **Service SLA UI, Pause/Resume Controls & Lean Filters (`9d9e929`):**
  - Replaced row `▷ Run` with explicit **`Pause`** / **`Resume`** controls (hidden for `viewer`), a `Paused` status badge, and a distinct **`Check now`** (`Zap`) icon button with loading spinner and 429 cooldown countdown.
  - Added a `24h` | `7d` | `30d` (default `30d`) toolbar SLA switcher, per-row SLA % column matching Server SLA color thresholds (`>= 99.9%` emerald, `>= 99%` amber, `< 99%` red, `—` for `null`), and a 3-window **Service SLA** breakdown card in `ProbeDetailModal` with maintenance exclusion counts and `Maint` history badges.
  - Added dynamic `Scope` dropdown (`All scopes`, `Global`, plus bound servers/groups), `Paused` status filter, semantic `<button type="button">` clickable KPI summary quick-filters (`TOTAL PROBES`, `UP / DEGRADED`, `DOWN`, `TLS EXPIRING`) with `aria-pressed`, `Sort` modes (`Name`, `Worst SLA`, `Soonest TLS expiry`, `Highest latency` with `null`-last ordering), and a conditional `Clear filters` button.

### Changed
- **Sidebar & Route Rename (`9d9e929`):** Renamed the `Certificates` sidebar item to **`Probes`** (`/probes`, `Activity` icon) titled *Probes & TLS Certificates*, kept `/certificates` redirecting cleanly (`302` + client fallback) to `/probes` with query strings (e.g., `?tab=tls`, `?server_id=<id>`) preserved, and updated internal links in `ServerProbesCard` and Server Detail.
- **Clock & Test Determinism (`23d62ce`):** Passed `Executor.Now` into `tls.Config.Time` for deterministic TLS verification in probe execution and tests.
- **Docs & Release Metadata:** Updated `docs/DEPLOYMENT.md` (all 69 verified `SUAR_*` variables and `SUAR_IMAGE_TAG=3.1.0`), `.env.example`, `docs/PRODUCT.md`, `README.md`, `README.id.md`, `scripts/check-guardrails.sh` (migration cap `0037`), and embedded `backend/internal/updates/release_notes.json` for `v3.1.0`.

## [v3.0.1] — 2026-12-28 — Docs Links, HelpMenu & MCP v2 Copy Alignment, and Forensics Context Fix

Patch release refreshing the published container image with the post-`v3.0.0` forensics context fix, direct documentation portal links across the Suar console (`suar.terminalterbuka.com/docs`), MCP v2 UI copy alignment, and synchronized `frontend/package-lock.json` version metadata — zero database migrations (latest migration remains `0036_mcp_v2_scopes.sql`).

### Fixed
- **Forensics Snapshot Persistence Context (`22a5a94`):** Replaced `context.Background()` in `backend/internal/forensics/collector.go` (`persistSnapshot`) with `context.WithoutCancel(ctx)` wrapped in the bounded 2s timeout so final failed/timed-out snapshot statuses persist cleanly while preserving parent context lineage.

### Changed
- **Console Documentation Links (`fcbea1f` + `HelpMenu`):** Added centralized `frontend/src/lib/docs/links.ts` (`https://suar.terminalterbuka.com/docs/...`) and wired static outbound links (`target="_blank" rel="noopener noreferrer"`) into the main sidebar (`+layout.svelte`), `HelpMenu` (`Documentation`, `Operator Guide`, `Security Model`, `MCP Guide`), Settings (`McpAccessCard`, `OIDCSettingsPanel`, `BackupRestorePanel`), and Alerts (`MaintenanceTab`, `IncidentsTab`, `AlertRoutingSection`).
- **MCP v2 UI Copy & Lockfile Sync:** Updated `McpAccessCard` disabled-state text from `Read-only MCP server is disabled` to `MCP Server v2 is disabled`, and aligned root `"version"` and `packages[""].version` in `frontend/package-lock.json` to `3.0.1`.

### Docs
- **Deployment, Security & README Alignment (`f0bfc70`, `fcbea1f`):** Replaced legacy repository screenshot PNGs and video links in `README.md` and `README.id.md` with the linked `suar.terminalterbuka.com` hero preview; aligned `docs/DEPLOYMENT.md` (all 68 verified `SUAR_*` environment variables, fail-fast `SUAR_POSTGRES_PASSWORD`, `SUAR_IMAGE_TAG=3.0.1`, `/usr/local/bin/suar healthcheck`), `docs/SECURITY_MODEL.md` (MCP Server v2), and `.env.example`.

## [v3.0.0] — 2026-12-26 — Incident Operations, OIDC/SSO, Native ntfy/SMTP & MCP Server v2

Major release introducing end-to-end **Incident Operations** (Scheduled Maintenance Windows with SLA exclusion and Auto-Forensics Snapshots with Incident Postmortems), **Ecosystem & Identity** (native pure-Go `ntfy` and `SMTP` channels over anti-SSRF `SafeDialer`, priority-based alert routing integrated with `.suarbak`, and OIDC / SSO with PKCE `S256` and fail-closed group mappings), and **MCP Server v2** (27-tool catalog, 6 granular scopes, and `runbooks.mcp_allowed` double-lock) — with additive PostgreSQL migrations `0032`–`0036`.

### Added
- **Scheduled Maintenance Windows & SLA Exclusion (Migration `0032`, Gates `V300-01A`–`V300-01B`):**
  - Added `0032_maintenance_windows.sql` and `backend/internal/maintenance` (zero global mutable state, injectable clock, 100% static literal SQL) supporting `one_time` and 5-field `recurring` cron schedules in IANA timezones with midnight-crossing and DST-safe expansion.
  - Wired maintenance windows into alert evaluation (`suppress_alerts`) to suppress firing notifications cleanly alongside quick snooze, and into `24h` / `7d` / `30d` Uptime SLA calculations (`exclude_from_sla`) with `maintenance_excluded_seconds` and `in_maintenance` response fields.
  - Added `/api/v1/maintenance-windows` CRUD + `/active` endpoints with `ScopeFilter` isolation (`target_type = 'all'` restricted to unrestricted callers) and fail-closed transactional audit logging.
  - Added the **Maintenance** tab in `/alerts`, `MaintenanceWindowModal` (`ModalShell` + `TargetScopePicker`), Quiet Fleet `in_maintenance` badges across Fleet Overview and Server Detail, and excluded maintenance duration indicators on the Uptime SLA card.
- **Auto-Forensics Snapshots & Incident Postmortems (Migration `0033`, Gates `V300-02A`–`V300-02B`):**
  - Added `0033_forensics_and_postmortems.sql` (`alert_events`, `forensic_snapshots`, `incident_postmortems`) and `backend/internal/forensics` with a struct-owned bounded concurrency collector (semaphore + 10s capture timeout + per-server dedup cooldown + graceful `Close()`), capturing read-only diagnostics (`uptime_load`, `top_cpu`, `top_mem`, `memory_disk`, `sockets_logs`) over Suar's central SSH/jump-host client on `OK → Firing` alert transitions with a strict **32 KiB** UTF-8 cap (`truncated` flag).
  - Added `/api/v1/alerts/events`, `/forensics`, `/postmortem` (`GET`/`PUT` with fail-closed audit), and `/postmortem/export` (pure Markdown report download).
  - Added the **Incidents** tab in `/alerts` (`IncidentsTab.svelte`) and `IncidentPostmortemModal.svelte` (`ModalShell`) with collapsible read-only snapshot sections, truncation warnings, postmortem draft/final editing, and one-click `.md` export.
- **Native `ntfy` & `SMTP` Channels, Alert Routing & `.suarbak` Integration (Migration `0034`, Gates `V300-03A`–`V300-03B`):**
  - Added `0034_ntfy_smtp_and_alert_routing.sql` extending alert channels to natively support `ntfy` and `smtp` and creating `alert_routing_rules` (priority-ordered severity and server-group routing with optional `stop_on_match`).
  - Built zero-dependency pure-Go `ntfy` (Bearer/Basic/None auth, severity priority mapping, CRLF header sanitization) and `SMTP` (`starttls`/`smtps`/`none`, `net/mail` validation, header injection guard) notifiers dialing strictly through Suar's anti-SSRF `SafeDialer` with encrypted-at-rest secrets and `POST /api/v1/alerts/channels/{id}/test` (*Send Test*).
  - Integrated `ntfy`/`smtp` channels (with cross-host secret re-encryption) and `alert_routing_rules` cleanly into `.suarbak` encrypted backup export, dry-run preview, and atomic restore while keeping older archives backward-compatible.
  - Added `ntfy`/`SMTP` channel configuration forms, *Send Test* latency/error feedback, and the Alert Routing Rules management UI (`AlertRoutingSection` + `AlertRoutingRuleModal`) in `/alerts`.
- **OIDC / SSO Authentication & Admin Configuration (Migration `0035`, Gates `V300-04`–`V300-05`):**
  - Added `0035_oidc_sso.sql` (`oidc_config`, `oidc_group_mappings`, `oidc_identities`, `oidc_auth_states`), `github.com/coreos/go-oidc/v3` + `golang.org/x/oauth2`, and `backend/internal/oidc` with PKCE `S256`, single-use hashed state/nonce verification, `SafeDialer`-backed discovery/JWKS/token exchange, encrypted `client_secret`, and fail-closed exact OIDC group-to-role/scope mappings.
  - Added `/api/v1/auth/oidc/{status,login,callback}` and unrestricted-admin-only `/api/v1/settings/oidc` (`GET`/`PUT`) + `/test` discovery verification with fail-closed audit logging and optional `disable_local_login` (preserving break-glass local sign-in for the primary bootstrap admin).
  - Updated `/login` with conditional **Sign in with SSO**, break-glass local admin disclosure when local login is disabled, and sanitized `oidc_error` banners; added the unrestricted-admin **SSO / OIDC** settings panel (`OIDCSettingsPanel.svelte`) with callback URI copy, discovery testing, and group mapping editor.
- **MCP Server v2: 27-Tool Catalog, 6 Granular Scopes & Runbook Double-Lock (Migration `0036`, Gates `V300-06A`–`V300-06B`):**
  - Added `0036_mcp_v2_scopes.sql` adding `scopes TEXT[] NOT NULL DEFAULT ARRAY['observability:read']` to MCP tokens, `mcp_allowed BOOLEAN NOT NULL DEFAULT FALSE` to `runbooks`, and ensuring `audit_events.source` (`web` / `mcp`) tracking.
  - Expanded MCP Server from 8 to **27 tools** across **6 canonical scopes**: `observability:read` (18 read-only tools covering full v2.x/v3.0.0 telemetry, storage, network, probes, watchlist, SLA, alerts/incidents, maintenance, forensics, and runbooks), plus 5 opt-in scopes (`logs:read`, `triage:run`, `alerts:manage`, `maintenance:manage`, `runbooks:execute`).
  - Added admin-only `mcp_allowed` double-lock on runbooks (`execute_runbook` refuses non-allowed runbooks with `mcp_not_allowed` + audit entry, with zero inline script overrides).
  - Updated **Settings → MCP Access** with the Granular Scope Permission Matrix (`available_scopes` / `tool_details` from `GET /api/mcp/status`) and added the admin-only **Allow MCP execution** toggle and `MCP Allowed` audit badge in `/runbooks`.

### Changed
- Updated `scripts/check-guardrails.sh` migration cap through `0036` and aligned migration count assertions across backend database test suites.
- Updated `docs/MCP.md`, `README.md`, `README.id.md` (new Indonesian counterpart), and embedded `backend/internal/updates/release_notes.json` for `v3.0.0`.

### Security
- Enforced anti-SSRF `SafeDialer` on all outbound `ntfy`, `SMTP`, and OIDC discovery/JWKS/token requests with strict timeouts, bounded response reads, and sanitized client-facing errors.
- Enforced fail-closed OIDC authorization (unmatched OIDC groups denied), subject-bound `(issuer, subject)` identity linking (preventing email takeover), and lockout guard refusing `disable_local_login = true` without at least one admin group mapping.
- Locked permanent MCP security red lines via unit tests: zero WebSSH/arbitrary shell, zero SSH Credential Vault access, zero `.suarbak` backup/restore, zero User/RBAC/OIDC/Settings management, and zero server deletion tools; every MCP tool call enforces token scope + live user RBAC + `AccessScope` + fail-closed `audit_events.source = 'mcp'`.

### Upgrade Notes
- **Additive Migrations (`0032`–`0036`):** Run automatically on startup with full backward compatibility.
- **MCP Tokens:** Existing `suar_mcp_` tokens automatically inherit `ARRAY['observability:read']` only — zero unintended privilege escalation on upgrade.
- **Runbooks:** All existing runbooks default to `mcp_allowed = false`; an admin must explicitly opt in per runbook before `execute_runbook` can invoke it.
- **Alert Routing:** Existing alert dispatch to rule-linked enabled channels continues unchanged when zero enabled routing rules exist; priority-based routing activates once at least one enabled rule is configured.

## [v2.9.0] — 2026-12-26 — In-App Notification Center, Live SSE Feed, Web Audio Chime & Offline What's New

Minor feature release introducing a real-time **In-App Notification Center** backed by RBAC-scoped Server-Sent Events (`GET /api/v1/events`), opt-in Browser Desktop Notifications and zero-asset Web Audio API alert chimes with `BroadcastChannel` multi-tab deduplication, fullscreen `/radar` notification & audio controls, an embedded offline **What's New** modal (`//go:embed`), and an admin-only cached backend update checker (`SUAR_UPDATE_CHECK`) — with additive PostgreSQL migration `0031_notifications_and_release_prefs.sql` and zero new Go or npm dependencies.

### Database & Backend Notifications
- **Migration `0031` & Scoped Notification Store:** Added `0031_notifications_and_release_prefs.sql` creating `in_app_notifications` (FK to `servers`, `endpoint_probes`, and `alert_rules`) and `user_notification_prefs` (`last_read_notification_id`, `last_seen_version`), with guardrail migration cap updated to `0031`. Built `backend/internal/notifications` with 100% static literal SQL, UTF-8 single-line sanitization, automatic retention pruning (30 days / max 500 rows), monotonic `MarkReadUpTo`, and strict `AccessScope` filtering for both list and unread counts.
- **Instance-Scoped SSE Hub & Graceful Shutdown:** Added mutex-protected `notifications.Hub` (zero global maps, non-blocking buffered subscriber channels, predicate evaluation outside locks, per-user connection cap returning `429` + `Retry-After: 5`, idempotent `Close()`), wired `GET /api/v1/events` (`text/event-stream`, `X-Accel-Buffering: no`, `http.NewResponseController(w).SetWriteDeadline(time.Time{})` + `Flush()`, `Last-Event-ID` replay + dedup, 25s heartbeat), `GET /api/v1/notifications`, and `POST /api/v1/notifications/read`, and closed the SSE hub before `httpServer.Shutdown` in `cmd/suar/lifecycle.go`.
- **Alert Transition Wiring:** Connected `alerts.Service` (`InAppNotifier`) across telemetry, storage, network, and probe transitions (`OK → Firing` and `Firing → OK` when `NotifyOnResolve == true`), honoring active snoozes, mapping `link_path` to `/servers/[id]` domain tabs, and logging errors via `slog.WarnContext` without interrupting `alert_states` or Telegram/Webhook delivery.

### Offline What's New & Admin Update Checker
- **Embedded Catalog & Pure-Go Semver (`backend/internal/updates`):** Embedded plain-text `release_notes.json` via `//go:embed` (zero HTML), pure-Go SemVer 2.0.0 comparator (preventing stable-to-prerelease false positives), and instance-scoped `Checker` with 12h positive cache, 10m negative error cache, single-flight request coalescing, 5s HTTP timeout, 64 KiB body cap, strict `https://github.com/` URL validation, and `SUAR_UPDATE_CHECK=false` opt-out for air-gapped deployments.
- **System Release & Update Endpoints:** Added `GET /api/v1/system/release-notes` and `POST /api/v1/system/release-notes/ack` (all authenticated roles), strict admin-only `GET /api/v1/system/update-status` (`403` for `viewer` and `operator`), and best-effort `last_seen_version` seeding for fresh-install bootstrap admins and newly created users.

### Frontend Notification Center, `/radar` & Release UI
- **SSE Store, Multi-Tab Dedup & Web Audio Chime:** Added reactive `notificationsStore` with exponential reconnect backoff (`reconnecting` indicator only after >10s disconnect), dynamic unread `document.title` prefix, `BroadcastChannel('suar-notifications')` cross-tab claim deduplication & read cursor sync, opt-in Browser Desktop Notifications (HTTPS/`localhost` secure-context guard), and zero-asset Web Audio API chime (`AlertSoundController`, 6s anti-storm cooldown, autoplay-suspension auto-arm).
- **NotificationBell, Toast Stack & Fullscreen `/radar`:** Added `NotificationBell` (Quiet Fleet badge, non-dialog anchored popover with delivery controls) and `NotificationToastStack` (hover/focus pause, `role="alert"` / `role="status"`) in `(app)/+layout.svelte`, plus fullscreen `/radar` toolbar controls (quick Audio mute/arm toggle or `Click anywhere to arm audio` pill, mini `NotificationBell`, `Live feed reconnecting…` pill, and compact single-toast mode).
- **Offline What's New & Admin Update Indicators:** Added `WhatsNewModal` (`ModalShell`, zero `{@html}`, suppressed in fullscreen `/radar`), sidebar footer version button + quiet `What's new` / admin-only `v{latest} available` indicators, and `SystemUpdatesCard` in `/settings` (with `Retry` and sanitized error banner for admins, update block completely hidden for non-admins).

## [v2.8.1] — 2026-12-25 — Security Hardening, Backend Performance, Server Detail 4-Tab UX & UI Precision Standardization

Maintenance and hardening release closing all P0/P1/P2 findings from the 360° repository audit — adding defense-in-depth RBAC & fail-closed audit fixes, ~43% faster backend CI tests, `ServerPostureStrip` + 4-tab `/servers/[id]` ergonomics with lazy-loaded panels, Quiet Fleet semantics, and full `ModalShell` + `<form autocomplete>` standardization locked by static guardrails. Zero database migrations (latest migration remains `0030_v280_network_exposure.sql`) and zero new Go/npm dependencies.

### Security & RBAC
- **Runbook Scheduler Owner Re-Check & Scope Isolation (`P0-01`, `P0-02`):** Fixed `resolveScheduleExecutionContext` to branch explicitly on trigger type (`TriggerScheduled` always re-checks `users.disabled_at`, `role`, `user_server_groups`, and `user_server_tags` in DB; `TriggerScheduleManualNow` honors the caller's scope as-is without escalating to the DB owner). Filtered `ListSchedules` by `auth.ScopeFilterFrom(ctx)`, returned `ErrNotFound` (`404`) for out-of-scope `GetSchedule`, and converted dynamic schedule SQL to static literal SQL.
- **Uniform `404` Anti-Enumeration Per-ID (`P0-03`):** Standardized per-ID endpoints in `storage`, `probes`, and `alert_snoozes` to return identical `404 Not Found` for both non-existent and out-of-scope IDs while preserving `403 Forbidden` for role/permission denials.
- **Fail-Closed Transactional Audit (`P0-04`):** Wrapped `PUT /api/v1/servers/{id}/network/baseline` and `triage` run mutations + `audit.InsertTx` in single atomic `*sql.Tx` transactions returning `503 audit_unavailable` if auditing is unavailable or fails.
- **Zero `{@html}` & Viewer Guard (`P0-FE-03`, `P0-FE-04`):** Replaced the only `{@html}` in `TwoFactorCard.svelte` with `<img src="data:image/svg+xml;utf8,...">` and guarded the Scan Host Key section on `/servers/[id]` behind `canConnect` so `viewer` roles never see mutation controls.

### Reliability & Performance
- **Persistent Alert States (`P0-05`):** Removed global ephemeral `storageStates`, `networkStates`, and `probeStates` maps; persisted storage and network alert transitions in `alert_states` (restart-safe, visible in `/api/v1/alerts/overview`, and acknowledgeable) and moved probe state to mutex-protected `alerts.Service` fields with lazy hydration from `alert_history`.
- **Single-Flight Coalescing, Projections & Shared Rate Limiter (`P1-02`–`P1-05`):** Added `ServerStorageSnapshotSummary` projection without JSONB `payload` for `GET /api/v1/storage/summary`; adopted single-flight coalescing (`doSingleFlight` + `onSingleFlightJoin`) in `storage/scheduler.go` and deterministic waiter sync in `network/scheduler_test.go`; extracted shared `httpapi.dualActionLimiter` with injectable clock and periodic map pruning (every 64 calls) across `storage`, `network`, `probes`, and `backup`; consolidated `ensureScopedServerAccess` and `listScopedServerIDs` into `httpapi/scope.go`; and aligned UTF-8-safe 512-byte single-line `error_summary` sanitization.
- **Backend CI Speedup & Time-Bomb Fix (`P1-01`):** Replaced hardcoded calendar date in `network_exposure_test.go` with relative `time.Now().UTC()`; added per-process migrated schema pooling (`TRUNCATE ... RESTART IDENTITY CASCADE`) + shared admin pool in `database/testutil.go`; added `testing.Testing()`-guarded fast test KDF hook for `httpapi` integration fixtures while keeping full OWASP production constants untouched (cutting full backend `-race` suite time by ~43%).
- **Lazy-Loaded Monitoring Sub-Panels (`P1-FE-05`):** Converted `RuntimeInspectorPanel` and `DiagnosticsTriagePanel` in `MonitoringPanel.svelte` to on-demand dynamic `import(...)`, reducing the `/servers/[id]` route chunk from `275 KB` to `236 KB` (`-39 KB` net even with the new Posture Strip & 4-tab layout).

### Frontend Fixes & UI Precision
- **Watchlist, Active Snoozes & Stale Cross-Server Guard (`P0-FE-01`, `P0-FE-02`):** Separated and wired `loadWatchlist` + `loadActiveSnoozes` in `/servers/[id]` with `AbortController`; converted `ServerStorageCard`, `ServerNetworkCard`, and `ServerProbesCard` to reactive `$effect` + state reset + `AbortController` + `requestServerId === serverId` guards on loads and mutations.
- **Fleet Accuracy & >100 Server Pagination (`P0-FE-05`, `P1-FE-06`):** Synced `refreshSnoozes()` in Fleet 30s auto-refresh, fixed `visibleSummary` when `showHidden` is enabled, paginated `/servers` organization metadata beyond 100 servers, and added `document.hidden` + `visibilitychange` + in-flight guards to `RunbookSchedulesTab.svelte`.
- **Server Detail 4-Tab Ergonomics & Quiet Fleet (`P1-UI-01`, `P1-UI-02`):** Added `ServerPostureStrip.svelte` (`0px` when healthy) and 4 URL-synced domain tabs (`Telemetry & Uptime`, `Services & Probes`, `Network & Storage`, `Access & Identity`) backed by a single parallel `Promise.allSettled` batch; enforced Quiet Fleet watchlist badges (shown only when `down > 0`), uniform temperature color thresholds (`< 70°C` neutral, `70–84°C` amber, `≥ 85°C` red), and first-run CTAs (`+ Add Server`, `Configure SSH Key Vault`).
- **UI Primitives & Dead Code Cleanup (`P1-UI-03`, `P1-UI-04`, `P2`):** Migrated all 23 legacy dialogs to `ModalShell`, added explicit `autocomplete` to all 29 `<form>` tags, standardized `h-8` control heights / `font-mono tabular-nums` / contrast tokens, and removed unused `ServerOrganizationCard.svelte`.

### Developer Guardrails
- Codified backend security/RBAC/concurrency, frontend lifecycle/UI precision, and testing/CI anti-regression standards in `AGENTS.md`.
- Added 3 static Vitest guardrails in `frontend/src/lib/guardrails.test.ts` enforcing zero `{@html}`, explicit `<form autocomplete>`, and `ModalShell` usage.

## [v2.8.0] — 2026-12-25 — Agentless Network Exposure & Firewall Visibility

Feature release adding read-only, agentless listening-socket exposure tracking, bind-scope classification, auto-captured port baselines with drift detection, multi-distro host firewall status (`ufw`, `firewalld`, `nftables`, `iptables`), and expansion of binary alert rules from 15 to **17 conditions** — with additive migration `0030_v280_network_exposure.sql` and zero new Go/npm dependencies.

### Added
- **Database & Pure Go Network Exposure Engine (Migration `0030`):**
  - Added migration `0030_v280_network_exposure.sql` creating `server_network_snapshots`, `server_network_baseline_state`, and `server_network_baselines` (all `ON DELETE CASCADE` to `servers(id)`) and expanding `alert_rules_condition_check` from 15 to **17 conditions** (`public_port_drift`, `firewall_inactive`).
  - Added static-SQL repository (`backend/internal/database/network_exposure.go`) and zero-dependency pure Go parsers (`backend/internal/network/`) for `ss`/`netstat` listening sockets, 4-scope bind address classification via `net/netip` (`wildcard`, `public`, `private` including CGNAT `100.64.0.0/10`, `loopback`), sensitive exposed port highlights (`Telnet`, `SMB`, `Docker API`, `etcd`, `MySQL/MariaDB`, `PostgreSQL`, `Redis`, `Elasticsearch`, `Memcached`, `MongoDB`), multi-distro firewall parsers (`ufw`, `firewalld`, `nftables`, `iptables`), and baseline diff engine excluding ephemeral UDP ports (`>= 32768`).
- **Agentless SSH Collector, Slow Scheduler & Config:**
  - Added read-only SSH collector reusing Suar's central SSH runtime (automatic multi-hop jump-host support, static commands only, `10s` timeout & `512 KiB` output cap per command, non-root graceful fallback without false `permission_denied` on `ss`, and race-safe atomic auto-baseline capture on first scan).
  - Added bounded-concurrency slow scheduler with per-server single-flight and graceful shutdown, configured via `SUAR_NETWORK_POLL_INTERVAL` (default `15m`, `5m..24h`) and `SUAR_NETWORK_CONCURRENCY` (default `4`, `1..32`).
- **REST API, Alerting (17 Conditions) & `.suarbak` Compatibility:**
  - Added `GET /api/v1/servers/{id}/network`, `GET /api/v1/network/summary` (O(1) RBAC-scoped), `POST /api/v1/servers/{id}/network/refresh` (dual injectable-clock rate limiter `30s`/server & `6 req/min`/user → `429` + `Retry-After`), and `PUT /api/v1/servers/{id}/network/baseline` (atomic replace with immediate snapshot re-evaluation, audit `network.baseline.updated`, and automatic `public_port_drift` alert resolution).
  - Extended binary alert rules to 17 conditions (`public_port_drift` and `firewall_inactive`, zero false-positives on `unsupported`/`permission_denied`/`error`, honoring Active Snooze, RBAC scope, deduplication, and `NotifyOnResolve`) and added both conditions to `.suarbak` backup validation.
- **Frontend UI (`ServerNetworkCard`, Quiet Fleet Badge & `AlertRuleModal`):**
  - Added `ServerNetworkCard` on Server Detail with scope filters (`All`/`Exposed`/`Private`/`Loopback`), sensitive port & drift highlights, **Accept Current as Baseline** & modal baseline editor, contextual `/etc/sudoers.d/suar-network` callout (only on `permission_denied`), and `429` countdown handling.
  - Added Quiet Fleet Badges on `/servers` (shown only when `driftPortCount > 0` or `firewallStatus === 'inactive'`) and updated `AlertRuleModal` to support all 17 alert conditions.

## [v2.7.2] — 2026-12-25 — Step-Up Authentication for .suarbak Export & Restore

Patch release adding mandatory step-up authentication (admin account password + TOTP anti-replay when 2FA is enabled) for `.suarbak` export and restore operations, closing Audit `H-01` — with zero database migrations (latest migration remains `0029_v270_storage_health.sql`) and zero new Go/npm dependencies.

### Security
- **Step-Up Authentication on `.suarbak` Vault Operations (Closes Audit `H-01`):**
  - `POST /api/v1/system/backup/export` and `POST /api/v1/system/backup/restore` now require admin step-up verification via `currentPassword` (Argon2id) and `totpCode` (with TOTP `last_used_step` anti-replay protection when 2FA is enabled on the active admin account).
  - Enforced strict anti-brute-force order (`requireAuth` → `requireAdmin` → `backupLimiter` `5 req/min` → payload parsing → `verifyBackupStepUp` → concurrency slot max `2` → execution) with fail-closed `503` if the step-up verifier is unavailable.
  - Returned structured `400` (`step_up_required`) and `403` (`step_up_failed`, `totp_required`, `invalid_totp`) errors instead of `401` so failed step-up attempts never trigger session-expiry redirects or log out the admin; zero credentials (`currentPassword`, `totpCode`, archive `passphrase`) are ever logged or written to audit metadata.
  - Kept `POST /api/v1/system/backup/preview` dry-run without step-up so admins can inspect archive contents before authenticating to apply restore.

### UI
- **`BackupRestorePanel` Step-Up UX:**
  - Added distinct **Current account password** (`autocomplete="current-password"`) and conditional **2FA verification code** (`autocomplete="one-time-code"`) inputs for Export and Apply Restore (keeping archive encryption passphrases on `autocomplete="new-password"`), preserving preview state on `403` and clearing secrets after completion.

### Documentation
- Updated `README.md` (`## Security Architecture`) to document `.suarbak` step-up authentication.

## [v2.7.1] — 2026-12-25 — Jump-Host Delete Conflict Handling & Security Hardening

Patch release fixing jump-host deletion errors with RBAC-safe `409 Conflict` handling and atomic same-batch deletion, adding zero-breaking-change defense-in-depth security hardening, and documenting blast-radius containment — with zero database migrations (latest migration remains `0029_v270_storage_health.sql`) and zero new Go/npm dependencies.

### Fixed
- **Jump-Host Deletion (`409 Conflict` + Smart Same-Batch Delete):**
  - `POST /api/v1/servers/bulk/delete` and `DELETE /api/v1/servers/{id}` now check external dependents across both `servers.jump_host_id` and `server_jump_hosts.jump_host_id` (static literal SQL `= ANY($1)` / `!= ALL($1)`) and return **`409 Conflict`** (`code: "jump_host_in_use"`) instead of `500 Internal Server Error`, rolling back cleanly without false audit entries.
  - RBAC-safe conflict messaging: callers with `AccessScopeAll` (or in-scope dependents) see up to 5 dependent server names (`+ and N more`), while out-of-scope dependents for `restricted` users are redacted to a generic count.
  - Smart same-batch delete: selecting a jump host together with all of its dependent servers clears internal jump-host references inside the same transaction so the entire batch deletes atomically.
  - Bulk Delete and Single Delete confirmation modals stay open on `409` and display the error inline.

### Security
- **Defense-in-Depth Hardening (Zero Breaking Changes):**
  - Two-layer Content-Security-Policy: SvelteKit hash-mode CSP (`frontend/vite.config.ts`) for dynamic bootstrap script hashes paired with Go middleware headers (`frame-ancestors 'none'; object-src 'none'; base-uri 'self'` for HTML; `default-src 'none'; frame-ancestors 'none'` for `/api/*`), intentionally omitting default HSTS so local self-signed `https://ip:port` deployments remain accessible.
  - Rejected cross-site mutation requests (`Sec-Fetch-Site: cross-site` → `403`) in `checkOrigin`.
  - Added injectable-clock rate limiting (`5 req/min` per admin, `429` + `Retry-After`) and a concurrency cap (max `2` parallel operations) on `.suarbak` `backup/export`, `backup/preview`, and `backup/restore`.
  - Aligned `Secure: d.CookieSecure` on `clearSessionCookie`, explicitly set `Proxy: nil` on Active Probes `http.Transport`, added `Content-Security-Policy: sandbox` on SFTP downloads (`handleFilesDownload`), and added a static Vitest guardrail test ensuring `TerminalView.svelte` never loads `WebLinksAddon`, `ClipboardAddon`, or OSC 52 handlers.

### Documentation
- Updated `README.md` with factual **Security Architecture** blast-radius containment notes and operator best practices.

## [v2.7.0] — 2026-12-24 — Storage Health (ZFS, mdadm, SMART/NVMe) & Session-Expiry Hardening

Minor release introducing **Agentless Storage Health (`ZFS`, `mdadm`, `SMART`/`NVMe`)**, expanding alerting to **15 conditions** (`zfs_degraded`, `raid_degraded`, `smart_failing`), and hardening session-expiry re-login UX for local self-signed HTTPS (`https://ip:port`) — with additive PostgreSQL migration `0029_v270_storage_health.sql` and zero new Go/npm dependencies.

### Added
- **Agentless Storage Health (`ZFS`, `mdadm`, `SMART`/`NVMe`):**
  - Migration `0029_v270_storage_health.sql`: `server_storage_snapshots` table (with denormalized capability states and issue counters for O(1) Fleet summaries) and `alert_rules_condition_check` expanded from 12 to **15 conditions**. Updated `scripts/check-guardrails.sh` migration cap from `0028` → `0029`.
  - Pure multi-distro Go parsers (`backend/internal/storage`) covering `/proc/mdstat`, `zpool list`/`zpool status`, `smartctl -j` + legacy `smartmontools` 6.x text fallback, and `nvme smart-log` (JSON & text, automatic Kelvin-to-Celsius conversion).
  - Read-only SSH collector reusing Suar's central runtime SSH sessions (automatic multi-hop jump host support up to 5 hops), strict device path allowlist regex (`^/dev/(sd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+|sg[0-9]+)$`, max 32 disks), mandatory `-n standby` flag to avoid spinning up idle HDDs, virtual disk filtering so cloud VPS hosts cleanly report `unsupported` without false alarms, and non-blocking `sudo -n` privilege degradation (`permission_denied`).
  - Dedicated slow scheduler with bounded concurrency (`SUAR_STORAGE_POLL_INTERVAL` default `30m`, range `5m..24h`; `SUAR_STORAGE_CONCURRENCY` default `4`, range `1..32`), per-server single-flight guard, and graceful lifecycle shutdown.
  - REST API (`GET /api/v1/servers/{id}/storage`, `GET /api/v1/storage/summary`, `POST /api/v1/servers/{id}/storage/refresh`) with backend-authoritative RBAC `AccessScope` (`AllowedGroups` + `AllowedTags`) and injectable-clock rate limiting (`30s`/server, `6 req/min`/user, `429` + `Retry-After`).
  - Alerting expansion to 15 conditions (`zfs_degraded`, `raid_degraded`, `smart_failing` — binary conditions with zero false positives on `unsupported`, `permission_denied`, `error`, or `standby` drives) plus `.suarbak` `alerts` validation compatibility.
  - SvelteKit UI: `ServerStorageCard` on Server Detail (ZFS pools, mdadm arrays, SMART/NVMe drives + neutral `Standby` badge, rate-limited Refresh, and contextual read-only `/etc/sudoers.d/suar-storage` guide shown only on `permission_denied`), calm Fleet status badges (`Storage degraded` / `Storage failing` only for affected hosts), and `AlertRuleModal` support for all 15 conditions.

### Improved
- **Session-Expiry & Local Self-Signed HTTPS (`https://ip:port`) UX:**
  - Deduplicated concurrent `401` responses from `/api/v1/auth/me`, switched session-expiry redirect to top-level document navigation (`/login?reason=expired`) so browsers refresh self-signed TLS state before re-login, and added a self-signed TLS hint + **Reload page** action on login network errors.

### Fixed
- **Test Determinism:**
  - Replaced non-blocking channel check with bounded wait in `TestRevalidationDenialClosesSession` (`backend/internal/terminal/terminal_test.go`).

## [v2.6.1] — 2026-12-24 — Bulk Server Actions, Inode Usage Card & Snooze Modal Polish

Patch release adding multi-select bulk actions on `/servers`, an explicit **Inode Usage** summary card on Server Detail, and `AlertSnoozeModal` layout alignment — with zero database migrations (latest migration remains `0028_v260_endpoint_probes.sql`) and zero new Go/npm dependencies.

### Added
- **Bulk Select & Bulk Actions (`/servers`):**
  - Multi-select checkboxes with indeterminate *Select All* (scoped to currently filtered rows), contextual bulk action bar (hidden for `viewer`), and confirmation modals for **Bulk Snooze**, **Hide/Show in Fleet**, **Assign Group**, **Manage Tags**, and **Bulk Delete**.
  - Five backend-authoritative batch endpoints (`POST /api/v1/servers/bulk/{fleet-visibility,group,tags,snooze,delete}`): deduplicated `1..200` server IDs, **all-or-nothing** RBAC `AccessScope` verification (groups + tags), static literal SQL (`= ANY($1)`), and single-transaction fail-closed auditing (`server.bulk_*`).
- **Inode Usage Telemetry Card (Server Detail):**
  - Explicit **Inode Usage** summary card beside **Disk used** in `MonitoringPanel` displaying highest mountpoint inode usage (`%` + `used / total`), `/` secondary breakdown when another mount is higher, warning (`>= 80%`) / critical (`>= 90%`) states, and an explicit `N/A` state when inode stats are unavailable.

### Fixed
- **`Snooze alerts` Modal Alignment:**
  - Wrapped `AlertSnoozeModal` form body and footer actions in `Card.Content` and `Card.Footer` inside `ModalShell` so padding aligns cleanly with the modal header, and extended the modal with `descriptionOverride` for multi-server bulk snooze.

## [v2.6.0] — 2026-12-24 — Active Endpoint Probes, Hardened TLS Inspection & `.suarbak` Domain `probes`

Minor release introducing **Active Endpoint Probes (`HTTP`, `HTTPS`, `TLS`, `TCP`)**, 5-layer anti-SSRF hardening across probes and legacy TLS certificate inspection, two new alert conditions (`probe_down`, `tls_expiring`), and an independent 5th backup domain (`probes`) — with additive PostgreSQL migration `0028_v260_endpoint_probes.sql` and zero new Go/npm dependencies.

### Added
- **Migration `0028_v260_endpoint_probes.sql`:** Added `endpoint_probes`, `endpoint_probe_results`, and extended `alert_rules_condition_check` with `'probe_down'` and `'tls_expiring'`. Updated `scripts/check-guardrails.sh` migration cap from `0027` → `0028`.
- **Active Endpoint Probes Engine (`backend/internal/probes/`, `backend/internal/database/probes.go`):**
  - Native Go executor for `http`, `https`, `tls`, and `tcp` checks using a 5-layer anti-SSRF & anti-DNS-rebinding `SafeDialer` (`net/netip` IP unmapping, dial-time DNS validation with IP pinning, max `3` redirects re-checked per hop, `64 KiB` response cap).
  - x509 certificate metadata extraction (`subject`, `issuer`, `notBefore`, `notAfter`, `SANs`, `daysRemaining`) with a single unverified fallback handshake on expired/untrusted certificates while preserving `status = "down"`.
  - Bounded-concurrency worker pool scheduler (`SUAR_PROBE_CONCURRENCY`, default `8`), per-probe single-flight guard, and automatic result retention pruning (`SUAR_PROBE_RETENTION_DAYS`, default `30`).
- **REST API `/api/v1/probes`, RBAC & Fail-Closed Auditing (`backend/internal/httpapi/probes.go`):**
  - CRUD, batch history (`?history_limit=0..50` for `HeartbeatStrip`), detail history (`?limit=1..200`), and synchronous *Run Probe Now* (`POST /api/v1/probes/{id}/run`).
  - Backend-authoritative `AccessScope` enforcement supporting both `GroupIDs` and `TagIDs` restricted scopes (global probes never leak to restricted callers).
  - Injectable-clock rate limiter on *Run Probe Now* (`10s` per-probe cooldown, `6 req/min` per-user burst returning `429` with `Retry-After` header and `retryAfterSeconds`), plus transactional fail-closed audit events (`probe.created`, `probe.updated`, `probe.deleted`).
- **Alerting Expansion (12 Conditions) (`backend/internal/alerts/probes.go`):**
  - Added `probe_down` (no threshold) and `tls_expiring` (optional `0..365` days threshold, defaulting to each probe's `tlsWarnDays`), wired via `ResultObserver` with Active Snooze suppression, transition deduplication, and `alert_deliveries` recording.
- **`.suarbak` Backup Domain `probes` (`backend/internal/backup/`):**
  - Added independent 5th domain `probes` (exportable without `servers`), natural key `LOWER(name)` matching (`skip`/`overwrite` resetting runtime `last_*`), cross-host missing-scope warnings restoring standalone, and 100% backward compatibility with `v2.5.x` archives.
- **Unified SvelteKit UI (`frontend/src/lib/api/probes.ts`, `frontend/src/lib/components/probes/`):**
  - Unified `/certificates` view with **Endpoint Probes** (default) and legacy **TLS Inventory** tabs, 20-bar `HeartbeatStrip`, x509 metadata detail modal, `ssrf_blocked` operational guidance banner, live `429 Retry-After` countdown, and adaptive Create/Edit modal (`ModalShell` + `TargetScopePicker`).
  - Added `ServerProbesCard` on Server Detail (`/servers/[id]`), `probe_down`/`tls_expiring` options in `AlertRuleModal`, and independent **Endpoint Probes** checkbox in **Settings → Backup & Restore**.

### Security
- **Anti-SSRF Hardening (`SafeDialer`):** Enforced across both active **Endpoint Probes** and the existing **TLS Certificates** inspector (`backend/internal/cert/inspector.go`).
- **Operational Note for Homelab / LAN / Overlay Networks:** Private RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`, e.g., Tailscale/NetBird) targets are blocked by default. Operators monitoring internal endpoints may explicitly allowlist subnets via `SUAR_PROBE_ALLOWED_CIDRS` (comma-separated CIDRs, validated fail-fast on startup, e.g., `SUAR_PROBE_ALLOWED_CIDRS=192.168.1.0/24,100.64.0.0/10`). Loopback (`127.0.0.0/8`, `::1/128`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and multicast/unspecified ranges remain permanently blocked and cannot be overridden.

## [v2.5.1] — 2026-12-23 — Backup & Restore UI Polish & Passphrase Generator

Patch release polishing the **Settings → Backup & Restore** experience, adding a built-in CSPRNG passphrase generator with copy support, and refreshing `README.md` for launch readiness — with zero database migrations (latest migration remains `0027_v240_fleet_visibility_watchlist_snooze.sql`) and zero new npm/Go dependencies.

### Changed
- **Backup & Restore UI Precision (`frontend/src/lib/components/settings/BackupRestorePanel.svelte`):** Replaced the native browser file input with a custom styled file picker (`h-8`, `Choose file` button, monospace filename + formatted `KiB`/`MiB` size, and clear `×` button that invalidates any stale preview), aligned the Export passphrase & confirmation label/input rows symmetrically with matching show/hide toggles, and unified `Card.Header`/`Card.Content`/`Card.Footer` padding across both cards.
- **CSPRNG Passphrase Generator & Copy (`frontend/src/lib/utils/passphrase.ts`):** Added `generateSecurePassphrase()` using `crypto.getRandomValues` with rejection sampling (zero modulo bias) over an unambiguous alphabet in a `4 × 6` hyphen-separated format (27 characters, ~139 bits of entropy), plus **Generate** (fills & unmasks both inputs with a password-manager reminder) and **Copy** (`navigator.clipboard.writeText` with safe `textarea` + `execCommand('copy')` fallback and 2-second `Copied` feedback, cleaned up on destroy).
- **Documentation:** Streamlined `README.md` intro, added **Service & Container Watchlist**, **Quick Alert Snooze & Hide from Fleet**, and **Portable Encrypted Configuration Backup & Restore (`.suarbak`)** highlights, added a 1-minute `openssl` Quick Start block, and preserved the 3 SonarCloud badges and demo video placeholder.

## [v2.5.0] — 2026-12-23 — Portable Encrypted Configuration Backup & Restore

Minor release adding **Portable Encrypted Configuration Backup & Restore (`.suarbak`)** with cross-host vault re-encryption, read-only dry-run preview, atomic restore, and an Admin-only Settings UI — with zero database migrations (latest migration remains `0027_v240_fleet_visibility_watchlist_snooze.sql`) and zero new npm/Go dependencies.

### Added
- **Zero New Migrations & Zero New Dependencies:** Uses existing tables (migration cap stays at `0027`) and leverages `Argon2id` (`golang.org/x/crypto/argon2`), `AES-256-GCM`, and `gzip` from existing dependencies.
- **Encrypted Portable Bundle (`.suarbak`) & Cross-Host Re-encryption (`backend/internal/backup/`):**
  - Passphrase-based envelope encryption (minimum 12 characters, non-blank, never trimmed) binding header metadata as AAD (`format|version|kdf|salt|params|cipher`) with anti-DoS Argon2id bounds, `10 MiB` raw bundle limit, and `32 MiB` decompressed limit (anti-gzip-bomb).
  - Portable logical `Ref` schema covering `server_groups`, `server_tags`, `ssh_keys`, `servers` (including `hidden_from_fleet`, `watchlist_mode`, memberships, and ordered jump-host chains), `service_watchlist_items`, `alert_channels`, `alert_rules`, `runbooks`, and `runbook_schedules`, with DFS jump-host cycle detection and `watchlist.ValidateRuntime`/`ValidateUnitName` re-validation against command injection.
  - Automatic cross-host decryption and re-encryption using exact repository AAD formats (`servers.credential_ciphertext`, `ssh_keys` private key/passphrase, `alert_channels.encrypted_config`), failing closed with `ErrVaultUnavailable` if the vault key is unconfigured.
- **Selective Export & Atomic 2-Step Restore (`backend/internal/backup/store.go`, `restore.go`):**
  - Domain-level `ExportSelection` (`servers` including groups/tags/SSH key vault/jump-host chains, `watchlists` requiring `servers`, `alerts`, and `runbooks`) plus cross-selection target-name hints (`ScopeTargetName`, `ServerTargetNames`).
  - Read-only **Dry-Run Preview** reporting `create`/`update`/`skip` counts, conflict lists (including `split_conflict` when a server matches one existing row by name and another by `hostname:port`), and missing-target warnings.
  - Single-transaction atomic PostgreSQL restore supporting `skip` and `overwrite` conflict modes, deterministic FK ordering, and fail-closed audit events (`system.backup.exported`, `system.backup.restored`) with zero secret or passphrase leakage.
- **Admin-Only HTTP API & Settings UI (`backend/internal/httpapi/backup.go`, `frontend/src/lib/api/backup.ts`, `frontend/src/lib/components/settings/BackupRestorePanel.svelte`):**
  - Endpoints `POST /api/v1/system/backup/{export,preview,restore}` restricted to unrestricted `admin` sessions (`403 Forbidden` for `viewer`, `operator`, and `restricted` scope users), returning `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` with structured error mapping (`400`, `403`, `409`, `413`, `503`, `500`).
  - Wired into `cmd/suar/main.go` preserving soft-fail startup when `SUAR_CREDENTIAL_KEY` is unset.
  - New **Settings → Backup & Restore** tab (visible only to unrestricted admins) with domain checkboxes (`watchlists` auto-disabled without `servers`), `autocomplete="new-password"` passphrase inputs cleared after completion, mandatory 2-step **Preview → Apply** flow, automatic preview invalidation on input change, and `split_conflict` blocking.

## [v2.4.0] — 2026-12-23 — Service & Container Watchlist, Quick Alert Snooze, & Hide from Fleet

Minor release adding **Service & Container Health Watchlist (`systemd`, Docker, Podman)**, **Quick Alert Snooze / Maintenance**, and **Hide from Fleet** — with consolidated additive PostgreSQL migration `0027_v240_fleet_visibility_watchlist_snooze.sql` and zero new npm/Go dependencies.

### Added
- **Migration `0027_v240_fleet_visibility_watchlist_snooze.sql`:** Added `servers.hidden_from_fleet BOOLEAN NOT NULL DEFAULT FALSE`, `servers.watchlist_mode TEXT NOT NULL DEFAULT 'inherit'` (`CHECK IN ('inherit','override')`), `alert_snoozes` (`expires_at` nullable for manual *Until cleared* snoozes, `CHECK (expires_at IS NULL OR expires_at > starts_at)`, partial active-lookup index), `service_watchlist_items` (`UNIQUE (scope_type, target_id, runtime, unit_name)`), `server_service_statuses`, and extended `alert_rules_condition_check` with `'service_down'`. Updated `scripts/check-guardrails.sh` migration cap from `0026` → `0027`.
- **Service & Container Health Watchlist (`backend/internal/watchlist/`, `monitorsvc`, `httpapi/watchlist.go`, `frontend/src/lib/components/watchlist/`):**
  - Strictly read-only SSH collection piggybacking on the polling runtime with strict unit/container allowlist regex (`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$`, max 30 items/target), zero overhead when a server has 0 watched items, `7s` per-runtime timeout, and non-fatal `unavailable` fallback.
  - Group inheritance (`inherit` merges group + server items with server `display_name` winning; `override` uses server items only), transactional CRUD with fail-closed audit events (`server.watchlist.updated`, `group.watchlist.updated`), and `changed_at` tracking.
  - New `service_down` alert condition firing with failing unit names (`nginx.service (failed), redis (inactive)`), ignoring `unknown` before first poll, and respecting Alert Snooze.
  - Endpoints `GET`/`PUT /api/v1/servers/{id}/watchlist` and `GET`/`PUT /api/v1/groups/{id}/watchlist`, batch `watchlistSummary` pills on Fleet overview/table, `Services & Containers` card (`ServerWatchlistCard.svelte`) on Server Detail, and Group Watchlist modal in `OrganizationManager.svelte`.
- **Quick Alert Snooze / Maintenance (`backend/internal/alerts/snooze.go`, `httpapi/alert_snoozes.go`, `AlertSnoozeModal.svelte`, `ActiveSnoozesPanel.svelte`):**
  - Per-server and per-group alert snoozes with quick presets (`30m`, `1h`, `4h`, `24h`, *Until cleared*) and optional reason, superseding prior active snoozes for the same target transactionally with fail-closed audit events (`alert.snooze.created`, `alert.snooze.cleared`).
  - Batch suppression in `alerts/evaluator.go` (`ActiveSnoozesByServerIDs`) suppressing outgoing notifications while keeping metric polling active; `GET`/`POST`/`DELETE /api/v1/alerts/snoozes` with RBAC and scope enforcement.
  - `Snoozed` badges and `Snooze`/`Unsnooze` actions across Fleet, Server Detail, Organization Manager (group snooze), and the `Active Snoozes` panel in `/alerts`.
- **Hide from Fleet (`PATCH /api/v1/servers/{id}/visibility`, Fleet/Radar/Detail/Terminal/Alerts):**
  - Hides bastion/standby nodes from default Fleet rows, summary counts, Terminal picker, and Fleet Radar while keeping monitoring, alerting, uptime SLA, and jump-host chains intact (with `(Hidden)` label in `JumpHostChainEditor`).
  - Adds `Show hidden (N)` toggle (with red indicator dot when any hidden server is offline/degraded), `Hidden` badges in Fleet, Server Detail (with quick `Unhide`), and `/alerts`, plus `Hide from fleet` checkbox on Add/Edit Server forms and fail-closed `server.visibility.updated` auditing.

## [v2.3.1] — 2026-12-22 — Expired-Session Auth Cache & Re-Login Hardening

Patch release hardening client-side session expiry and `/login` bootstrap handling — with zero database migrations (latest migration remains `0026_inode_and_uptime_incidents.sql`) and zero new npm/Go dependencies.

### Fixed
- **Stale `/auth/me` Cache on Session Expiry:** Called `invalidateCurrentUserCache()` inside `(app)/+layout.svelte` `handleSessionExpired()` (complementing the centralized invalidation on `401` in `fetchApi`) so in-memory user state and pending `/auth/me` requests are cleared immediately before redirecting to `/login?reason=expired`.
- **Fresh Session Check on `/login`:** Updated `frontend/src/routes/login/+page.ts` to call `getCurrentUser(fetch, { force: true })` so the login route never reuses a stale 30-second cached session, and separated `aborted` requests (`{ bootstrapIssue: null }`) from genuine `network_error` failures (`{ bootstrapIssue: 'network' }`).
- **Regression Tests:** Added `session expiry cache invalidation and re-login` test in `frontend/src/lib/api/client.test.ts`.

## [v2.3.0] — 2026-12-21 — Disk Inode Monitoring, Uptime SLA & Incident History

Minor release adding **Disk Inode Monitoring** (`df -iP` / fallback `df -i` + alert rule `disk_inode`) and **Uptime History, Incident Log, & SLA (`24h` / `7d` / `30d`)** — with additive PostgreSQL migration `0026_inode_and_uptime_incidents.sql` and zero new npm/Go dependencies.

### Added
- **Migration `0026_inode_and_uptime_incidents.sql`:** Added nullable `max_inode_percent DOUBLE PRECISION` on `server_monitoring_snapshots` and `server_metric_samples`, extended `alert_rules_condition_check` with `'disk_inode'`, and created `server_uptime_incidents` with `idx_server_uptime_incidents_server_started` and partial unique index `uq_server_uptime_incidents_open` (`WHERE ended_at IS NULL`). Updated `scripts/check-guardrails.sh` migration cap from `0025` → `0026`.
- **Disk Inode Collector & Alerting (`backend/internal/monitoring/inode.go`, `alerts/`):** Collects `df -iP` (with safe fallback to `df -i`) inside the existing disk SSH session (zero new handshakes), handles wrapped lines (Debian 8), skips pseudo-filesystems (`tmpfs`, `devtmpfs`, `overlay`, `squashfs`, `proc`, `sysfs`, `cgroup*`, `udev`), leaves `Percent == nil` for `0` / `-` (`vfat`/EFI) to prevent false positives, adds the `disk_inode` alert condition (mountpoint + percentage summary, safe on `nil`), and renders an **Inodes** column (`>= 85%` warning, `>= 95%` critical, `—` for `null`) in `MonitoringPanel.svelte`.
- **Uptime Incident Recorder, SLA Calculator, & API (`backend/internal/server/uptime.go`, `httpapi/uptime.go`):** Atomically opens/closes downtime incidents in `SaveSnapshot` (`ON CONFLICT DO NOTHING` on open partial unique index, sanitized reason), computes `sla_24h` / `sla_7d` / `sla_30d` (clamped to `server.created_at`, open incidents counted through `now`) and `mttr_seconds`, exposes `GET /api/v1/servers/{id}/uptime` (`servers.read` + `enforceServerScope`, `days` `1..90`, `limit` `1..200`), and adds the non-blocking `ServerUptimePanel.svelte` on Server Detail.

### Changed
- **Documentation:** Added the **Inspiration** section (`kalaksi/lightkeeper`) to `README.md` (keeping `README.md` evergreen with no hardcoded version numbers).

## [v2.2.0] — 2026-12-21 — Performance Optimizations & Terminal SFTP Drawer

Minor release improving HTTP/SFTP loading performance and adding a collapsible **SFTP Drawer** inside **Terminal Workspace (`/terminal`)** — with zero database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`) and zero new npm/Go dependencies.

### Added
- **HTTP Gzip Compression Middleware (`backend/internal/httpapi/gzip.go`):** Stdlib `compress/gzip` middleware backed by `sync.Pool`, stripping raw `Content-Length`, adding `Vary: Accept-Encoding`, preserving `Unwrap()` / `Flush()`, and strictly bypassing `HEAD`, WebSocket upgrades, SSE streams, and binary file downloads.
- **Bounded SFTP Session Reuse Pool (`backend/internal/files/pool.go`):** Caches authenticated SFTP sessions keyed by `(userID, serverID, dialFingerprint)` (SHA-256 of target host/port/user/host-key/credentials and ordered jump-host chain), with `75s` idle TTL, `30s` reaper, limits of `4` per user / `24` global (LRU eviction), per-entry mutex serialization, transparent 1× retry on stale connection errors for read operations (`List`, `Preview`, `ReadTextFile`), and graceful `Close()` teardown in `cmd/suar/main.go`. `OpenDownload` retains a dedicated connection so large streams never hold pool locks.
- **In-Memory `getCurrentUser()` Cache & Deduplication (`frontend/src/lib/api/client.ts`):** Added a `30s` in-memory TTL cache and in-flight request deduplication for default-`fetch` `/api/v1/auth/me` calls to eliminate redundant auth round-trips during in-app navigation, with automatic invalidation on `login()`, `logout()`, and `401` responses.
- **Collapsible SFTP Drawer in `/terminal` (`TerminalSftpDrawer.svelte`):** Toggleable right-side drawer (default closed, RBAC `files.read`) that lazy-loads the active tab's server directory with `AbortController`, integrates inline `FileEditorModal.svelte` (SHA-256, `409`/`413`/`415`, `≤ 1 MiB`), adds RBAC-gated **Upload** (`files.write`), closes the editor automatically when switching active servers, auto-closes when all tabs close, and triggers terminal `fit()` on toggle.

### Changed
- **Documentation Sync:** Updated `docs/SECURITY_MODEL.md` and `docs/OPERATOR_GUIDE.md` to replace stale 1-hop bastion / Add-Server-only wording with the current chained multi-hop jump host model (up to 5 hops, any server eligible, shared `JumpHostChainEditor` on Add & Edit Server).

## [v2.1.0] — 2026-12-21 — Terminal Workspace (`/terminal`)

Minor release introducing the multi-server **Terminal Workspace (`/terminal`)** with up to 8 concurrent WebSSH sessions, desktop split 2-pane layout, collapsible Server Picker, and Quick Connect modal — with zero database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`) and zero new npm/Go dependencies.

### Added
- **Terminal Workspace (`/terminal`) & Sidebar Navigation:** Added the `Terminal` navigation link (gated by `servers.connect`) with a collapsible `TerminalServerPicker.svelte` (desktop left panel / mobile drawer with auto-close on select, `autocomplete="off"`, natural sort, status dot, jump hop indicator, and open session badge), `TerminalTabBar.svelte`, and `TerminalQuickConnectModal.svelte` (`Ctrl+Shift+K` / `Cmd+Shift+K`).
- **DOM-Persistent Multi-Tab & Split 2-Pane:** All open `<TerminalSession>` instances remain mounted in the DOM (switched via CSS visibility so scrollback and connections stay live), with explicit `lg:col-start-1` / `lg:col-start-2` grid placement in split mode, `Alt+1..8` tab switching (never intercepting `Ctrl+C`/`W`/`T`/`R`/`A`/`D`/`L`), `beforeunload` active-session guard, and `/terminal?server={id}` deep linking.
- **Standalone Handoff & Shared Components:** Extracted `TerminalSession.svelte` and headless `$lib/terminal/workspace.ts` (zero Broadcast Input) and added an **"Open in Workspace"** button on `/servers/[id]/terminal`.

### Changed
- **Backend Concurrent Session Limit:** Raised default `MaxSessionsPerUser` in `backend/internal/terminal/terminal.go` from `4` to `8` to align with `MAX_TERMINAL_TABS = 8` (keeping `MaxSessionsPerServer: 8` and `MaxSessionsTotal: 32`).

## [v2.0.3] — 2026-12-21 — Natural Sorting for Server Names & IPs

Patch release switching server name and IP ordering from lexicographical to natural numeric sorting without database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`).

### Fixed
- **Backend Natural Sort (`NaturalSortExpr` / `CompareNatural`):** Added a shared PostgreSQL 20-digit zero-padding expression (`regexp_replace`) and Go comparator in `backend/internal/server/natural_sort.go`, applied across Fleet Overview (`ASC`/`DESC`), Servers list, `ListByJumpHost`, Fleet Radar snapshot, and SSH key attached server listings so IPv4 addresses (`10.8.50.2` → `10.8.50.4` → `10.8.50.16`) and numbered hostnames (`web-1` → `web-2` → `web-10`) sort naturally.
- **Frontend Natural Sort (`compareNatural`):** Added `frontend/src/lib/utils/naturalSort.ts` using `Intl.Collator` (`numeric: true, sensitivity: 'base'`) and applied it to the `JumpHostChainEditor.svelte` dropdown and Radar sector tie-breaking in `frontend/src/lib/radar/layout.ts`.

## [v2.0.2] — 2026-12-20 — Allow Any Server as Multi-Hop Jump Host

Patch release removing the last legacy 1-hop direct-only restrictions from the multi-hop jump host editor without database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`).

### Fixed
- **Allow Non-Direct Jump Host Candidates (`JumpHostChainEditor.svelte`):** Removed the legacy direct-only filter (`if (s.jumpHostId) return false`) so any valid server can be selected in any hop slot (excluding self and duplicates within the same chain).
- **Unlock Bastion Jump Host Editing:** Removed the `isUsedAsJumpHost` lock on `/servers/[id]/edit` so servers used as jump hosts can configure their own explicit flat jump-host chain.
- **Hop Slot Empty Label Polish:** Updated Hop 2+ empty dropdown option text to `Select jump host...` (Hop 1 remains `Direct connection (no jump host)`).

## [v2.0.1] — 2026-12-20 — Unified Edit Server Jump Host & Groups/Tags

Patch release aligning **Add Server** and **Edit Server** with shared editor components and simplifying **Server Detail** without database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`).

### Fixed & Changed
- **Shared Multi-Hop Jump Host Editor (`JumpHostChainEditor.svelte`):** Extracted the chained SSH jump host editor (up to 5 hops, `+ Add hop`, reorder up/down, remove hop, anti-duplicate filtering, chain preview, and `excludeServerId` self-hop guard) and mounted it on both `/servers/new` and `/servers/[id]/edit`. Updated `isUsedAsJumpHost` on Edit Server to check both `jumpHostId` and `jumpHostIds`, and hydrated/submitted full `jumpHostIds` chains.
- **Unified Groups & Tags Editor (`ServerGroupsTagsField.svelte`):** Extracted the Groups & Tags selector into a shared component inside the **Server Information** card (directly below **Jump Host (Bastion)**) on both `/servers/new` and `/servers/[id]/edit`, with RBAC-aware read-only fallback when `servers.organize` is missing.
- **Simplified Server Detail Header:** Removed the separate `ServerOrganizationCard` edit card from `/servers/[id]` and replaced it with compact read-only **Groups & Tags** badges in the server detail header.

## [v2.0.0] — 2026-12-20 — Fleet Radar (`/radar`)

Major release introducing the real-time, pure-CSS **Fleet Radar** operational topology view (`/radar`) backed by a single-CTE snapshot endpoint — with zero new database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`) and zero new npm/Go dependencies.

### Added
- **Read-Only Radar Snapshot API (`GET /api/v1/radar/snapshot`):** Single-CTE PostgreSQL query ($O(1)$, zero N+1) returning `generatedAt`, live collector `poller` status/cadence (`monitorsvc.Service.PollerStatus`), `ScopeFilter`-isolated `summary` and `groups`, and secret-free server `nodes` (`sshLatencyMs`, CPU/RAM/Disk, Network RX/TX in B/s, active alert count & max severity, `jumpHopCount`, `lastSeenAt`). Supports optional `groupId`, `tag`, and `status` (`all` | `online` | `warning` | `offline` | `paused` | `unknown` | `issues`) filters.
- **Pure Polar Layout & Clustering Engine (`frontend/src/lib/radar/`, `$lib/api/radar`):** Zero-DOM deterministic engine supporting `'latency'` (linear `0–30 ms` / `30–100 ms`, logarithmic clamped `100–5000+ ms`) and `'pressure'` (`< 50%` / `50–80%` / `> 80%`) concentric rings, dynamic group sectoring (0..6+ with Top 5 + `Other`), FNV-1a angular seeding with bounded micro-repulsion locked inside ring/sector bounds, zoom-aware auto-clustering for dense fleets (`> 60` nodes at `zoom < 1.6`), auto label visibility caps, and clockwise sweep phase delay calculation.
- **SVG Radar Canvas (`RadarCanvas.svelte`):** Pure radar visualization with zero permanent connection lines, pure-CSS rotating sweep beam and phosphor afterglow rings, severity pulses for `warning`/`critical`/`offline`, single radial bearing hairline and target-lock brackets only for hovered/selected nodes, `>= 36px` transparent hit targets, pointer drag pan / wheel zoom / 2-finger pinch-zoom, keyboard navigation (`Enter`/`Space`/`Escape`/`+`/`-`/`0`), `visibilitychange` auto-pause, `prefers-reduced-motion` support, and full Light/Dark mode parity.
- **Fleet Radar Page (`/radar`), Toolbar & Quick Inspector:** Added `Radar` sidebar link (gated by `servers.read`), responsive `RadarToolbar.svelte` (Group/Ring Mode/Status dropdowns, clickable summary pills, Live/Pause toggle, Labels mode, zoom/reset controls, and NOC Fullscreen with full-viewport overlay fallback), and `RadarInspector.svelte` (floating desktop drawer / scrollable mobile bottom sheet with instant metrics, `Direct` / `via N hop(s)` route badge, `formatBytesPerSec` RX/TX, lazy-fetched 15m SVG SSH latency sparkline and active alerts guarded by `AbortController`, and RBAC-gated **Open Server** / **SSH Terminal** actions). Persists `ringMode` and `labelMode` in `localStorage` (`suar.radar.prefs.v1`) with non-blocking stale/error refresh banner.

### Fixed
- **Add/Edit Server Form Layout & Labels:** Moved **Groups & Tags** inside the **Server Information** card (directly below **Jump Host (Bastion)**) on `/servers/new` and updated stale `(optional, 1-hop)` labels to `(optional, up to 5 hops)` on both `/servers/new` and `/servers/[id]/edit`.

## [v1.9.0] — 2026-12-20 — Hardening, WebSSH Terminal Fix & Repository Standardization

Hardening and bug-fix release with zero new features and zero database migrations (latest migration remains `0025_runbook_schedule_scope_mode.sql`).

### Fixed
- **WebSSH Terminal Initial Sizing & `ArrowUp`/`ArrowDown` Prompt Alignment:** `TerminalClient` now queues pre-open `resize()` calls and flushes the latest dimensions on WebSocket `open`; `TerminalView.svelte` refits on `open` and `document.fonts.ready`, passes initial `?cols=&rows=` dimensions, and moves `p-2.5` padding off the `xterm.open()` host element to an outer wrapper so `FitAddon.fit()` never clips rows/columns. The backend terminal handler validates optional `?cols=&rows=` query parameters (`[2..500]` × `[2..300]`, fallback `80×24`), and `Session` logs failed `pty.Resize` calls instead of discarding them.
- **Anti-Autofill Secret Inputs:** Updated Telegram bot token, webhook signing secret, and custom header value inputs in `AlertChannelModal.svelte` as well as secret parameter inputs in `RunbookExecuteModal.svelte` and `RunbookEditorModal.svelte` to use `autocomplete="new-password"`.

### Hardened & Optimized
- **Alert Evaluator N+1 Elimination:** `evaluateServers` now batch-preloads existing `alert_states` via `ANY($1)` and skips `(not breaching && !existingState)` pairs without opening per-pair DB transactions.
- **Primary Admin Protection Consistency:** `auth.UserService.DisableUser` now enforces `primaryAdminIDTx` (`ErrPrimaryAdminProtected`), matching `UpdateRole` and `DeleteUser`.
- **Defense-in-Depth Object-Level RBAC:** Enforced `enforceServerScope` in `handleAcknowledgeAlertState` and `auth.ScopeFilterFrom(ctx)` validation across `alerts` (`AcknowledgeState`, `CreateRule`, `UpdateRule`, `DeleteRule`) and `triage` (`CreateSchedule`, `UpdateSchedule`, `DeleteSchedule`) mutations. `Alerts.Overview` now returns `0` channel counts for empty-scope callers without querying global channel totals.
- **SFTP & Runbook Scheduler Error Hygiene:** `files.writeTextPayload` now surfaces `Chmod` failures when preserving existing permissions instead of silently ignoring them (with documented SFTP optimistic concurrency scope), and `runbooks/scheduler.go` checks errors on the RBAC-skip update and audit write.

### Standardized
- **Shared HTTP Helpers:** Consolidated duplicate `optionalInt64`, `optionalInt64Slice`, `optionalString`, and `optionalTime` JSON patch wrappers into `backend/internal/httpapi/query_helpers.go`.
- **Standard UI Primitives:** Introduced `<ModalShell>` (`$lib/components/ui/ModalShell.svelte`) and `<TargetScopePicker>` (`$lib/components/shared/TargetScopePicker.svelte`) and adopted them across `AlertChannelModal`, `AlertRuleModal`, `TriageScheduleModal`, `RunbookExecuteModal`, and `RunbookScheduleModal` (preserving `v1.8.1` inherit/override + live effective target previews).
- **Engineering Standards & Guardrails:** Added root `AGENTS.md`, `scripts/check-guardrails.sh` (zero-VNC/RFB and migration-cap guard), and `frontend/src/lib/guardrails.test.ts` (enforcing `autocomplete="new-password"` on all non-login password inputs).

## [v1.8.1] — 2026-12-20 — Add Server Layout Polish & Schedule Scope Clarity

Patch release refining the Add Server Groups & Tags layout and making Runbook vs Schedule target scope priority explicit with live effective-target previews.

### Changed & Fixed
- **Add Server Groups & Tags Layout:** Moved the Groups & Tags selector out of the footer into the **Server Information** card body with a scrollable 2-column grid (`max-h-48 overflow-y-auto`), leaving the card footer cleanly containing only **Cancel** and **Register Server**.
- **Explicit Schedule Scope Mode (`0025_runbook_schedule_scope_mode.sql`):** Added `scope_mode` (`inherit` | `override`) on `runbook_schedules`. Existing `v1.8.0` schedules remain `override` for backward compatibility; new schedules default to `inherit` (dynamically resolving the parent runbook's default scope without unioning targets).
- **Effective Target Preview & Tab Badges:** Extended `POST /api/v1/runbook-schedules/preview` to return `effectiveTargetCount` / `effectiveTargets` under caller RBAC, updated `RunbookScheduleModal.svelte` with explicit Inherit/Override radio controls + live target preview, and added `Default` / `Override` badges to `RunbookSchedulesTab.svelte`.

## [v1.8.0] — 2026-12-20 — Runbook Scheduling

Minor release adding scheduled runbook execution (one-time and recurring 5-field cron with IANA timezones), PostgreSQL lease locking, anti-overlap and misfire policies, live preview UI, and full audit trail integration.

### Added
- **Database Schema (`0024_runbook_schedules.sql`):** Added `runbook_schedules` (timing, IANA timezone, target scope, overlap/misfire policies, timeout, lease lock columns, and partial due-index) and extended `runbook_runs` with `schedule_id` (`ON DELETE SET NULL`), `trigger_type` (`manual` | `scheduled` | `schedule_manual_now`), `scheduled_for`, `skip_reason`, and statuses `timed_out`, `skipped_overlap`, `skipped_misfire`.
- **Cron & Timezone Engine (`backend/internal/runbooks/cron.go`):** Strict stdlib-only 5-field cron parser with embedded `time/tzdata`, DST-safe `ComputeNextRun` (skips spring-forward gaps, prevents fall-back double-fires), and `PreviewNextRuns`.
- **Scheduler Worker & API (`scheduler.go`, `schedule_store.go`, `httpapi/runbooks.go`):** Added `GET/POST/PUT/PATCH/DELETE /api/v1/runbook-schedules`, `POST /api/v1/runbook-schedules/preview`, and `POST /api/v1/runbook-schedules/{id}/run-now` with RBAC enforcement (`runbooks.read`/`runbooks.execute`/`runbooks.manage`) and fail-closed audit events (`runbooks.schedule.created/updated/deleted/executed/skipped`). Background worker uses `FOR UPDATE SKIP LOCKED` lease locking with stale-lease recovery, bounded concurrency semaphore, anti-overlap (`skip`), misfire handling (`skip` / `run_once`), one-time auto-disable, least-privilege owner re-check, and reuses the existing runbook executor (supporting multi-hop SSH `v1.7.0`).
- **SvelteKit Schedules UI:** Added the **Schedules** tab on `/runbooks` (`RunbookSchedulesTab.svelte`, `RunbookScheduleModal.svelte`) with One-time/Recurring builder, cron presets, searchable IANA timezone picker, debounced live next-runs preview, `autocomplete="off"` anti-autofill, RBAC gating, and trigger/skip badges in Execution History and `RunbookRunDetailPanel.svelte`.

## [v1.7.0] — 2026-12-19 — Optional Chained Jump Hosts & Groups/Tags on Create

Minor release adding optional multi-hop SSH jump host chains (up to 5 hops), atomic Groups & Tags assignment when creating a server, and per-hop connection errors.

### Added
- **Chained Jump Hosts (up to 5 hops):** New migration `0023_server_jump_hosts.sql` adds `server_jump_hosts (server_id, jump_host_id, position)` with `PRIMARY KEY (server_id, position)`, `UNIQUE (server_id, jump_host_id)`, `CHECK (position >= 1)`, a self-reference check, an index on `jump_host_id`, and an idempotent backfill of existing single jump hosts at position 1. The legacy `servers.jump_host_id` column is kept for compatibility and synced to hop 1. The dialer connects in listed order through a flat, explicit chain and closes intermediate connections in reverse order on failure or pool flush. Failures carry the hop number, total hops, host and phase (e.g. `hop 2/2 (jump-internal): authentication failed`) and surface in Test Connection.
- **Groups & Tags on Server Create:** `POST /servers` accepts `group_ids` and `tag_ids`; the server, its jump-host rows and its Groups/Tags assignments are written in one PostgreSQL transaction. The Add Server form shows Groups & Tags pickers for users with `servers.organize`.
- **Add Server UI:** Single dropdown for 0–1 hop; `+` adds hops with order labels, reorder/remove controls and a `Suar → Hop 1 → … → Target` preview. Hops already chosen are excluded from other dropdowns.

## [v1.6.4] — 2026-12-18 — Duplicate Favicon Fix & Cache Busting

Patch release removing the duplicated Svelte template favicon so the browser resolves a single Suar icon, without database migrations.

### Fixed
- **Duplicate Favicon Link:** Removed the leftover `$lib/assets/favicon.svg` import and its `<link rel="icon" href={favicon} />` from `frontend/src/routes/+layout.svelte` (keeping `<title>Suar</title>` intact) and deleted the bundled Svelte template asset, leaving `frontend/src/app.html` as the single source of the icon (`%sveltekit.assets%/favicon.svg?v=2`) and eliminating the template logo from the build output.
- **Favicon Cache Busting:** Added the `?v=2` query to the `app.html` icon link so browsers holding the old template favicon refetch the Suar icon, while keeping the `/favicon.ico` → `favicon.svg` alias in `backend/internal/httpapi/spa.go` unchanged.

## [v1.6.3] — 2026-12-18 — Structured Triage Details, Favicon Fallback & Operator Guide

Patch release polishing local favicon serving, structured Diagnostics & Triage check rendering, and operator documentation without database migrations.

### Added
- **Operator Guide & In-App Offline Reference:** Added [docs/OPERATOR_GUIDE.md](docs/OPERATOR_GUIDE.md) (linked from `README.md`) covering Fleet status/freshness (`Stale`) semantics, OS package update & reboot badges, `Restricted` triage remediation & least-privilege design, hardware power sensors (`RAPL`) vs TDP fallback (`Power settings`), physical `Network Errors` deltas, and local/reverse-proxy `wss://` WebSSH troubleshooting; upgraded the top-bar `?` **Help and Support** dropdown (`HelpMenu.svelte`) with `Links` and offline-ready `Operator Reference` tabs plus a `Full Operator Guide` link.

### Changed & Fixed
- **Structured Diagnostics & Triage Detail Rendering:** Added `TriageCheckDetails.svelte` inside `DiagnosticsTriagePanel.svelte` to render structured summaries, counters, tables, and sample lists for `failed_services`, `bruteforce`, and `dmesg` checks (with dedicated `unsupported` and `restricted` states) while keeping raw JSON collapsed behind an expandable `<details>` toggle by default.
- **Local Favicon Serving (`/favicon.ico` → `favicon.svg`):** Updated `backend/internal/httpapi/spa.go` to alias implicit `/favicon.ico` requests to `favicon.svg` (when `favicon.ico` is absent) and serve `.svg` assets with explicit `Content-Type: image/svg+xml` via `http.ServeFileFS` instead of falling through to `index.html`, verified by `TestSPAFaviconServedWithoutAuth`.

## [v1.6.2] — 2026-12-18 — Groups & Tags 2-Row Layout, Bare-Metal Power Card & Network Error Deltas

Patch release refining Fleet table organization density, bare-metal power card visibility, and timeframe-accurate network error reporting without database migrations.

### Changed & Fixed
- **Groups & Tags Standardization & 2-Row Fleet Layout:** Unified `CONTEXT` / `Organization` labels to `Groups & Tags` across Fleet and Server Detail (`ServerOrganizationCard`), widened the Fleet cell with a compact 2-row layout (`fleet-row-groups` on row 1 with full-name `title` tooltip, `fleet-row-tags` on row 2 showing up to 4 `#tags` before `+N` with hidden-tags tooltip).
- **Bare-Metal `Power & Energy Usage` Card Visibility:** Kept `Power & Energy Usage` visible on bare-metal hosts (detected via `/sys` thermal sensors or `manual_estimate` mode) even when non-root RAPL (`0400 root:root`) is unreadable, surfacing `Power settings` for TDP estimation while preserving least privilege.
- **Network Errors Physical-Only Separation, Timeframe Deltas & Formatting:** Separated physical `rx_errs`/`tx_errs` from `rx_drop`/`tx_drop` in `/proc/net/dev` parsing, computed non-negative per-timeframe deltas via SQL `LAG(...)` (safe across counter resets/reboots), and added compact `K`/`M` formatting with exact thousand-separated tooltips on `network-errors-badge`.

## [v1.6.1] — 2026-12-18 — Search Focus Stability, Anti-Autofill & Manual Sign-Out Fix

Patch release resolving UI focus, browser autofill, and logout notification edge cases without database migrations.

### Fixed
- **Search Input Focus Preservation During Debounce & Auto-Refresh:** Preserved cursor focus and typed text across debounced search/URL updates (`goto(..., { replaceState: true, keepFocus: true, noScroll: true })`), avoided unmounting/disabling search inputs during fetches, and added request/abort guards so background auto-refresh cycles cannot overwrite active search state on Fleet and Servers.
- **Anti-Autofill on Server & SSH Credential Forms:** Added `autocomplete="off"`, non-login `name` attributes (`suar_ssh_user`, `suar_ssh_secret`, `suar_ssh_key_passphrase`, `suar_ssh_private_key`), and `autocomplete="new-password"` on Register Server, Edit Server, and inline Replace Credentials forms, plus global `:-webkit-autofill` / `:autofill` theme styling in `layout.css` for dark and light modes.
- **Manual `Sign out` vs `"Your session has expired"` Banner:** Added `beginManualSignOut()` / `isManualSignOutInProgress()` guards so manual sign-out (sidebar and idle-warning modal) always redirects to `/login` without triggering `?reason=expired`, even when in-flight background/polling requests return `401 unauthorized` during logout, while genuine session expiry continues to show `"Your session has expired"`.

## [v1.6.0] — 2026-12-17 — Thermal Monitoring, Pluggable Triage, Scheduled Digest Reports & UI Polish

Minor release adding `/sys`-only hardware thermal monitoring, a pluggable non-root diagnostics & security triage engine with Scheduled Digest Reports, browser-local timezone formatting across the UI, per-server telemetry card pinning, and cleaner VPS detail views.

### Added
- **Hardware Thermal Monitoring (`/sys`-Only, Non-Root):**
  - Added migration `0021_temperature_telemetry.sql` (`temp_cpu_c`, `temp_max_c`, `temp_sensors` JSONB on `server_monitoring_snapshots`, `temp_cpu_c`/`temp_max_c` on `server_metric_samples`, and `temp_high` alert condition).
  - Added `CollectorTemperature` reading `/sys/class/hwmon/hwmon*/` (`coretemp`, `k10temp`, `zenpower`, `nvme`, `drivetemp`, etc.) with `/sys/class/thermal/thermal_zone*/` fallback, filtering out unused `<= 0°C` / implausible channels (`<= 0°C` or `>= 200°C`), and degrading gracefully (`unsupported` / `NULL`) on VPS guests without marking servers `degraded`.
  - Added `TemperatureCard.svelte` with `Chart | Sensors` tabs, dynamic Y-axis scaling (`max(peak, critC) + 12°C` headroom), `critC` reference line, compact temperature display on Fleet `METRICS` for bare-metal hosts only, `Temperature high (°C)` (`temp_high`) alert rules, and `omitempty` thermal enrichment on MCP `get_server_overview` & `get_server_metrics_history`.
- **Pluggable Diagnostics & Security Triage:**
  - Added migration `0022_diagnostics_triage.sql` (`triage_runs` and `triage_schedules`) and modular `backend/internal/triage/` Check Registry (`dmesg`, `bruteforce`, `failed_services`) with `clean` / `warning` / `critical` / `restricted` (plus remediation hints) statuses, non-systemd graceful handling, and `dmesg` lookback window filtering.
  - Added on-demand & history APIs (`GET /api/v1/triage/checks`, `POST /api/v1/servers/{id}/triage/run`, `GET /api/v1/servers/{id}/triage/runs`), `Diagnostics & Triage` tab on Server Detail, and read-only PostgreSQL MCP tool `get_server_triage_summary`.
- **Scheduled Digest Reports & Channel Delivery:**
  - Added `GET/POST/PUT/DELETE /api/v1/triage/schedules` and `POST .../run` with IANA timezone validation (embedded `time/tzdata`, default `Asia/Jakarta`), multi-time daily `HH:MM` schedules, bounded 4-host SSH worker pool, 90-day run retention, `always` / `only_on_findings` delivery modes, and consolidated `< 4096`-char Telegram / HMAC-signed Webhook digests.
  - Added **Scheduled Reports** tab on `/alerts` (`ScheduledReportsTab.svelte` + `TriageScheduleModal.svelte`) and `triage.*` audit labels.

### Changed & Fixed
- **Automatic Browser-Local Timezone + UTC Tooltips:** Replaced hardcoded `UTC` formatting across UI tables, monitoring charts, and audit logs with automatic browser-local formatting (`datetime.ts`) and `UTC` hover tooltips.
- **Per-Server Pin-to-Top Telemetry Charts & VPS Power Card Auto-Hide:** Added `Pin` button on all telemetry cards persisted per server (`suar:telemetry:pinned-charts:${serverId}` in `localStorage`) moving pinned cards to the top at full width (`lg:col-span-2`) with proportional SVG scaling, and hid `Power & Energy Usage` on VPS servers without power/energy data.

## [v1.5.0] — 2026-12-16 — Deep Observability, Rotated Logs, Network Alerts & UI Polish

Minor release adding `/proc`-only deep Linux observability, rotated host log archive inspection (`.gz`/plain) with >7-day `journalctl` date ranges, primary-interface Network RX/TX alert rules, expandable telemetry charts, `Servers` inventory filtering & `List | Grid` view, and a topbar Help & Support menu.

### Added
- **Deep `/proc` Observability & `sar -q` Load View:**
  - Added migration `0019_observability_metrics.sql` for CPU breakdown (`user`, `system`, `iowait`, `irq`, `other`, `idle`), load averages (`1m`, `5m`, `15m`), process queue metrics (`runq_size`, `procs_total`, `procs_blocked`, `cpu_cores`), and primary-interface network throughput & errors (`net_interface`, `net_rx_bps`, `net_tx_bps`, `net_rx_errors`, `net_tx_errors`) with safe counter-reset delta guards.
  - Added `/proc/stat`, `/proc/loadavg`, `/proc/net/route` (lowest-metric default route), and `/proc/net/dev` collectors (`CollectorNetwork`) requiring zero `root`, `sysstat`, or `iproute2`.
  - Added stacked **CPU Usage** breakdown chart (`CpuBreakdownChart.svelte`), **Load Average** card (`Chart` with vCPU reference line | `Table (sar -q)` with `Average:` summary row), **Network Throughput** card (`RX`/`TX` auto-scaled units + error badge), and reusable **Expand (`⤢`)** full-screen chart modal (`ChartExpandModal.svelte`).
- **Rotated Log Archives (`.gz`) & `journalctl` > 7 Days:**
  - Added `source=file` backed by a compile-time 30-path allowlist (`DefaultAllowedLogFiles`, including system, web, database, and mail logs: `mail.log`, `mail.err`, `maillog`, `exim4/mainlog`, `exim/mainlog`, `exim_mainlog`).
  - Added `GET /api/v1/servers/{id}/logs/archives` and archive streaming in `LogViewer` with canonical symlink-escape guards, remote `gzip -dc`/`zcat` + `grep -F` + `tail`, truncation banner, and `logs.archives.list` audit events, plus `14d`/`30d` presets and custom `since`/`until` UTC bounds for `journalctl`.
- **Network RX & TX Alert Rules:** Added migration `0020_alert_network_metrics.sql`, backend evaluator/validation (`net_rx_high`, `net_tx_high` in `MB/s`), and UI rule support in `AlertRuleModal`.
- **MCP Enrichment & Topbar Help Menu:** Conditionally emitted observability fields (`omitempty`) in `get_server_overview` and `get_server_metrics_history` ([docs/MCP.md](docs/MCP.md)), plus topbar `?` **Help & Support** dropdown (`HelpMenu.svelte`).
- **`Servers` Inventory Filters & `List | Grid` View:** Added Group, Tag, and connectivity status filters alongside a `localStorage`-persisted `List | Grid` view toggle on `/servers`.

### Changed & Fixed
- **Chart Scaling & UI Polish:** Included finite latency samples from mixed-status (`offline`) buckets in `SSH Latency` Y-axis calculation, added proportional `1200×180` `viewBox` scaling for wide `Power Draw`, unified 2-row chart headers with pinned `⤢` Expand buttons, removed `Fresh` badge text from server detail monitoring, removed the Fleet top `Power` summary strip and `{n} samples` count, cleaned up Fleet `All freshness` filter & `ID` sort, and improved light-mode orange/amber contrast across charts, summaries, badges, and warning modals.

## [v1.4.1] — 2026-12-15 — Session Idle Timeout & Active Session Management

### Added
- **Session Idle Timeout (`SUAR_SESSION_IDLE_TIMEOUT`):** Configurable inactivity expiration (default `60m`, `0` disables) with throttled `last_activity_at` tracking (migration `0018_session_activity.sql`) bounded by `SUAR_SESSION_TTL`.
- **Background Polling Guard (`X-Suar-Background: 1`):** Automated polling requests (Fleet `Auto 30s`, live monitoring, runbook execution polls) carry `X-Suar-Background: 1` so unattended tabs still expire on schedule.
- **Session Management API & Active Sessions UI:** Enriched `GET /api/v1/auth/me` with session metadata, added `POST /api/v1/auth/session/keepalive`, `GET /api/v1/auth/sessions`, `DELETE /api/v1/auth/sessions/{id}`, and `DELETE /api/v1/auth/sessions` with fail-closed audit events (`auth.session.revoke`, `auth.session.revoke_others`) and WebSSH connection termination on revoke, plus the `Active Sessions` card in `Settings → Account & Security`.
- **Idle Warning Modal & Global `401` Expiry Redirect:** Interactive countdown modal (`<= 2m` remaining) with **Stay signed in** (keepalive) and **Sign out**, plus automatic redirect to `/login?reason=expired` on `401 unauthorized`.

### Changed
- **README Support Badge:** Moved the Saweria donation badge exclusively to the `Support` section and replaced the Linux penguin icon with a coffee cup (`☕`).

## [v1.4.0] — 2026-12-15 — Read-Only MCP Server & Fleet/Settings Polish

Minor release adding an optional, strictly read-only Model Context Protocol (MCP) server (`POST /api/mcp`), dedicated token management UI, Settings sub-sidebar navigation, and Fleet connectivity/freshness refinements.

### Added
- **Read-Only MCP Server (`v1.4.0`):**
  - Added stateless Streamable HTTP endpoint `POST /api/mcp` (**disabled by default** via `SUAR_MCP_ENABLED=false`), per-token rate limiting (`SUAR_MCP_RATE_LIMIT_RPM`, clamped `1..600`), and global tool disablement (`SUAR_MCP_DISABLED_TOOLS`).
  - Added 7 strictly read-only, PostgreSQL-only tools (`list_servers`, `get_server_overview`, `get_server_metrics_history` capped at ≤120 points, `get_power_telemetry` reporting **Watt & kWh only**, `get_os_updates`, `list_tls_certificates`, and `list_audit_events`) with zero SSH or Credential Vault access.
  - Added database migration `0017_mcp_tokens.sql` (`mcp_tokens` with SHA-256 hex storage, `allowed_tools` subset, revocation, and `audit_events.source` `'web' | 'mcp'`) plus two-way token isolation (`suar_mcp_` Bearer tokens rejected on all dashboard/REST/WebSSH/SFTP routes).
  - Added fail-closed `source = 'mcp'` audit logging for every `tools/call`, **Settings → MCP Access** with Copy-Once Modal (Claude Code, Cursor, Gemini CLI snippets), `MCP` badge & source filter in Audit Events, and [docs/MCP.md](docs/MCP.md).

### Changed
- **Settings Sub-Sidebar & Clean MCP Tool Labels:** Refactored `/settings` into a responsive 2-column NetBird-style sub-sidebar layout (`?section=` query sync, admin-only `Service & Health` gating) and added human-readable labels/subtexts for all 7 MCP tools.
- **Fleet `Last check` & Freshness:** Merged the standalone `Freshness` column into `Last check` (relative time only when fresh; amber `Stale` badge when stale) and neutralized `Fresh` badge styling so green remains exclusive to healthy/`Online` states.

### Fixed
- **Fleet Connectivity vs Health Sync:** Synchronized `servers.status` (`reachable` / `unreachable`) inside `UpsertMonitoringSnapshot` whenever background monitoring polls persist `online`, `degraded`, or `offline` outcomes.

## [v1.3.0] — 2026-12-14 — Agentless Power (Watt) & Energy (kWh) Monitoring

Minor release adding strictly read-only multi-source power telemetry (Watt) and accumulated energy consumption tracking (kWh) across Fleet Overview, Server Detail, and Historical Telemetry.

### Added
- **Agentless Power & Energy Monitoring (`v1.3.0`):**
  - Added database migration `0016_server_power_telemetry.sql` (`power_watts` and `power_source` on `server_metric_samples` and `server_monitoring_snapshots`; `power_mode`, `idle_watts`, and `max_watts` with range/non-negative `CHECK` constraints on `servers`).
  - Implemented strictly read-only SSH multi-source power collector (`CollectorPower`) with deterministic priority: `IPMI` (`ipmitool dcmi power reading` / `sdr`), `UPS` (NUT `upsc` / `apcaccess`), Linux `sysfs` `hwmon`, Intel/AMD `RAPL` (`energy_uj` delta), and `estimated` TDP fallback (`idle_watts + (cpu_percent / 100) * (max_watts - idle_watts)`), plus `auto`, `manual_estimate`, and `disabled` modes.
  - Added 15-minute gap-capped energy accumulation (`energyKwh24h`, `energyKwh7d`, `energyKwh30d`) and Scoped RBAC fleet totals (`totalPowerWatts`, `totalEnergyKwh24h`, `totalEnergyKwh7d`, `totalEnergyKwh30d`).
  - Updated Fleet Overview summary & table (`Metrics` power reading + source badge `IPMI`/`UPS`/`HWMON`/`RAPL`/`Est.`), Server Detail **Power & Energy Usage** card, `Power Draw` trend chart in `TelemetryHistoryPanel`, and **Power Monitoring** configuration in Create/Edit Server forms.

### Fixed
- **SSH Jump Host Test Determinism:** Synchronized connection-counter assertions in `TestJumpHostConnectionsAndCleanup` (`internal/ssh/ssh_test.go`) and added `t.Cleanup` handlers so `go test -race` passes deterministically on CI runners.

## [v1.2.0] — 2026-12-14 — SSH Jump Host (Bastion) Support

Minor release adding 1-hop SSH Jump Host (ProxyJump / Bastion) connectivity across all Suar SSH & SFTP subsystems.

### Added
- **SSH Jump Host (Bastion) (`v1.2.0`):**
  - Added database migration `0015_server_jump_host.sql` (`jump_host_id` nullable FK referencing `servers(id)` with `ON DELETE RESTRICT`, self-reference `CHECK`, and partial index).
  - Implemented 1-hop validation (rejects self-reference, multi-hop chains, cross-scope references, and deleting in-use bastions with `409 jump_host_in_use` + dependent server list) and `server.jump_host_updated` audit events.
  - Implemented anti-leak 2-stage SSH dialer (`jumpSSHConn`) in `internal/ssh` so closing the target client (or any mid-flight failure) cleanly closes the target connection, tunneled `net.Conn`, and jump host connection across Fleet monitoring, WebSSH, SFTP/editor, Runtime inspector, Logs, Runbooks, Host-key scan, and Connection Test.
  - Added optional **Jump Host (Bastion)** selector in Add/Edit Server forms (1-hop filtered, disabled when server is already used as a bastion) and `via <jump-host>` indicators on `/servers`, `/servers/[id]`, and `/fleet`.

## [v1.1.3] — 2026-12-13 — Primary Admin Delete Protection & Longer Fleet Heartbeat Bars

Patch release adding deterministic protection for the primary bootstrap administrator account and refining `/fleet` heartbeat bar proportions.

### Added
- **Primary Admin Protection (`V113`):**
  - Identified the bootstrap/primary administrator deterministically (`MIN(id)` with role `admin`), exposed `isPrimary` on `/api/v1/users` payloads, and added `DELETE /api/v1/users/{id}` (`users.deleted` fail-closed audit event).
  - Enforced `409 Conflict` (`primary_admin_protected`) when attempting to delete or demote the primary administrator even when other admins exist.
  - Added `Primary` badge and `Delete` confirmation modal in `/users` while disabling `Change role` and `Delete` for the primary administrator.

### Changed
- **Fleet Heartbeat Bar Polish (`V113`):**
  - Increased `HeartbeatStrip.svelte` slot size to `w-1 h-5` (`4px × 20px`) with `gap-[3px]` spacing for clearer hover inspection without introducing horizontal overflow at `1280×800`.

## [v1.1.2] — 2026-12-13 — Balanced Fleet Table Spacing & Custom Suar Favicon

Patch release refining `/fleet` table column proportions and adding a custom Suar SVG favicon.

### Changed
- **Balanced `/fleet` Table Spacing (`V112`):**
  - Removed the narrow fixed `w-[156px]` constraint on `Uptime`, added comfortable `px-4` cell padding (`pr-6` on `Uptime`) before `Metrics`, and anchored `Last check` and `Actions` cleanly on the right (`w-px whitespace-nowrap`) without excess whitespace on wide screens or horizontal overflow at `1280×800`.
- **Custom Suar Favicon (`V112`):**
  - Added `frontend/static/favicon.svg` (`32x32` rounded dark badge with emerald beacon/signal arcs) and linked it in `frontend/src/app.html`.

## [v1.1.1] — 2026-12-13 — Human-Readable Permissions, Fleet Uptime Polish & Legacy Disk Collector Fix

Patch release resolving disk collection compatibility on older Linux hosts, improving `/settings` permission readability, and tightening the `/fleet` Uptime column layout.

### Fixed
- **Legacy Disk Collector Compatibility (`V111`):**
  - Updated `parseDisk` in `backend/internal/monitoring/parsers.go` to join wrapped device lines from older `coreutils` `df` output, support both 7-column `df -PTk` and POSIX 6-column `df -Pk` formats, tolerate spaced percentages and negative ext4 reserved-block `Available` counts, filter `udev` on `/dev` and `tmpfs` on `/run`, and deduplicate `rootfs` aliases on `/` cleanly.
  - Added POSIX `df -Pk /` fallback and partial-mount warning recovery (`exit 1` with valid `/`) in `collectDisk` so legacy hosts such as Debian 8 (`jessie`) report Disk metrics instead of `— Disk`.
- **`/settings` Human-Readable Permissions (`V111`):**
  - Mapped all 21 RBAC permissions in `settings/+page.svelte` to clear human-readable labels (with Title Case fallback) rendered in normal sans font while preserving the raw permission code in `title`.
- **`/fleet` Uptime Column Polish (`V111`):**
  - Constrained `Uptime` column width (`w-[156px]`) in `FleetTable.svelte` to eliminate excess whitespace before `Metrics` and aligned `HeartbeatStrip.svelte` color thresholds (`>= 99%` emerald, `>= 80%` amber, `< 80%` destructive).

## [v1.1.0] — 2026-12-13 — Hybrid Fleet Heartbeat, SSL/TLS Monitoring, Inline SFTP Editor & OS Updates

Minor feature release introducing **agentless SSL/TLS certificate monitoring & expiry alerting**, an **inline SFTP text/config editor**, **read-only OS package updates & reboot-required detection**, and a **hybrid `/fleet` heartbeat strip** alongside a polished two-column `/settings` layout.

### Added
- **SSL/TLS Certificate Monitoring & Alerting (`V110-02`):**
  - Added migration `0013_ssl_certificates.sql` (`ssl_certificates`), agentless stdlib `crypto/tls` inspector with chain verification + leaf metadata fallback (`10s` timeout), configurable background poller (`SUAR_CERT_CHECK_INTERVAL`, default `6h`), deduplicated firing/recovery alerts to Telegram & Webhook channels (`alerts.ChannelBroadcaster`), and Scoped RBAC enforcement across `/api/v1/certificates*` with fail-closed `certificates.*` audit events.
  - Added `/certificates` workspace under `OPERATIONS` (KPI strip, status/issuer/SANs/SHA-256 fingerprint detail modal, on-demand check, add/edit/delete) and linked certificate summary cards on `/servers/[id]`.
- **Inline SFTP Text/Config File Editor (`V110-03`):**
  - Added `GET /api/v1/servers/{id}/files/content` and extended `PUT /api/v1/servers/{id}/files/content` with `1 MiB` (`1048576` bytes) cap (`413 file_too_large`), binary/invalid-UTF-8 rejection (`415 unsupported_media_type`), SHA-256 optimistic concurrency conflict detection (`409 file_conflict` + `force: true` overwrite), permission preservation, and metadata-only `files.edit` audit events.
  - Added `FileEditorModal.svelte` (monospace editor, `Tab` two-space indent, `Ctrl+S`/`Cmd+S` save, read-only mode, `409` Reload/Overwrite banner, dirty-close guard) and row `Edit`/`View` actions in `FileManager.svelte`.
- **OS Package Updates & Reboot-Required Badge (`V110-04`):**
  - Added migration `0014_monitoring_updates.sql` (`pending_updates`, `security_updates`, `reboot_required`, `package_manager` on `server_monitoring_snapshots`), read-only cache-only `updates` collector for `apt`, `dnf`/`yum`, and `apk` (`needs-restarting -r` & `/var/run/reboot-required`) without degrading server health on unsupported hosts/timeouts, and camelCase fields on `/api/v1/fleet/overview`, `/api/v1/servers/{id}/overview`, and `/api/v1/servers/{id}/monitoring`.
  - Added compact `Reboot` and `<N> updates` badges (with security update breakdown tooltips) in `FleetTable.svelte` and `System Updates` summary in `/servers/[id]`.
- **Hybrid `/fleet` Uptime Heartbeat (`V110-01`):**
  - Added non-N+1 window-function query (`ROW_NUMBER()` <= 24 samples per server) obeying `AccessScopeFilter` to expose `uptimePercent` and `heartbeats` on `/api/v1/fleet/overview`, rendered as a 24-bar `HeartbeatStrip.svelte` column alongside `Metrics` on `/fleet`.

### Changed
- **Settings Page Layout (`V110-01`):**
  - Rebalanced `/settings` into two compact columns (`lg:col-span-7` for `Account & Security`, `lg:col-span-5` for `Two-factor authentication`, `Service health`, and `Application`), collapsed `Effective permissions` by default, and hid redundant summary pills while expanded.

## [v1.0.0] — 2026-12-13 — Cross-Menu & Cross-Role UI/UX Precision Pass

Stable **v1.0.0** release finalizing the NetBird-inspired full-width workspace, responsive action menus, cross-role consistency, and login experience across all Suar modules.

### Changed
- **App Shell & Fixed Sidebar (`V100-UI-POLISH-01`):**
  - Enlarged the **Suar** brand mark in the top bar without the tagline, locked the sidebar to viewport height (`sticky top-14 h-[calc(100vh-3.5rem)]`), omitted empty group headers for `operator`/`viewer` roles, and pinned `Audit Events` & `Settings` (`System`) cleanly above `Suar v1.0.0`.
- **Login & 2D Beacon Backdrop (`V100-UI-POLISH-01`):**
  - Added pure-SVG + CSS `LoginBeaconBackdrop` (with `@media (prefers-reduced-motion: reduce)` support), widened spacing in `/login`, and polished the two-factor verification step (`ShieldCheck`, `tabular-nums` 6-digit input, `Verify & Sign in`, and recovery code toggle).
- **Tables, Action Menus & Cross-Role Empty States (`V100-UI-POLISH-01`):**
  - Introduced reusable viewport-clamped `ActionMenu` (`⋯`) across `RuntimeInspectorPanel`, `/users`, `/runbooks`, `/ssh-keys`, and `/alerts`, eliminating horizontal clipping at `1280×800` and `1440×900`.
  - Bounded `RuntimeInspectorPanel` Systemd Services (`max-h-[520px]`) and Containers (`max-h-[420px]`) tables with sticky headers, hid empty `Actions` columns for read-only users on `/fleet`, `/servers`, `/runbooks`, and `/alerts`, and standardized calm empty states for `restricted` 0-server accounts.
  - Removed the redundant `Appearance` card from `/settings`, grouped `Effective permissions` into 4 collapsible domains, and rendered `/audit` event metadata as XSS-safe formatted key-value pairs with `Raw JSON` and `Copy JSON` toggles.

## [v0.10.0] — 2026-12-13 — Two-Factor Authentication, Central SSH Key Vault & Scoped RBAC

Minor release adding **TOTP Two-Factor Authentication**, a **Central SSH Key Vault** with multi-server reuse and atomic rotation, and **Scoped RBAC** for group/tag-based server access isolation across all subsystems.

### Added
- **Two-Factor Authentication (`V0100-2FA-01`):**
  - Added migration `0010_totp_2fa.sql` (`user_totp`, `user_recovery_codes`, `auth_challenges`), RFC 6238 TOTP engine with AES-256-GCM vault-encrypted secrets, pure-Go QR SVG (`rsc.io/qr`), single-use Argon2id recovery codes, two-step login (`/api/v1/auth/login` -> `/api/v1/auth/login/2fa`), self-service `/api/v1/auth/2fa/*` endpoints, and admin `POST /api/v1/users/{id}/reset-2fa` with session revocation.
  - Added two-step 2FA login UI, `TwoFactorCard` in `/settings`, `2FA` badge & `Reset 2FA` action in `/users`, and `auth.2fa.*` / `users.2fa_reset` labels in `/audit`.
- **Central SSH Key Vault (`V0100-KEYVAULT-01`):**
  - Added migration `0011_ssh_key_vault.sql` (`ssh_keys` and `server_credentials.ssh_key_id` with `ON DELETE RESTRICT` + `vault_key` method), `ssh_keys.read` / `ssh_keys.manage` RBAC permissions, native Ed25519 key generation, encrypted PEM + passphrase import, atomic key rotation, `409 key_in_use` delete protection, and transparent credential resolution across Monitoring, Terminal, Logs, SFTP, Runtime, and Runbooks.
  - Added `/ssh-keys` workspace, `SSH Key Vault` picker in server credentials, and `ssh_keys.*` labels in `/audit`.
- **Scoped RBAC (`V0100-SCOPED-RBAC-01`):**
  - Added migration `0012_scoped_rbac.sql` (`users.access_scope`, `user_server_groups`, `user_server_tags`), `PUT /api/v1/users/{id}/scope` (with automatic reset to `all` upon promotion to `admin`), and centralized `AccessScopeFilter` enforcement across Fleet, Servers, Monitoring, Telemetry, Terminal WS, Logs, SFTP, Runtime, Alerts, Fleet Runbooks, and SSH Key Vault `attachedServers`.
  - Added `Scope` column & `UserScopeModal` in `/users`, scope summary in `/settings`, and `users.scope_updated` label in `/audit`.

## [v0.9.0] — 2026-12-11 — Fleet Runbooks, Parameterized Bulk SSH Execution & Per-Host Output Inspector

Minor release adding **Fleet Runbooks** with parameterized bulk SSH execution, secret redaction, active cancellation, and a live per-host output inspector at `/runbooks`.

### Added
- **Fleet Runbooks & Bulk SSH Execution (`V090-RUNBOOK-01`):**
  - Added migration `0009_fleet_runbooks.sql` (`runbooks`, `runbook_runs`, `runbook_run_targets`), `runbooks.read` / `runbooks.execute` / `runbooks.manage` RBAC permissions, and fail-closed `runbooks.*` audit events (`runbooks.created`, `runbooks.updated`, `runbooks.deleted`, `runbooks.executed`, `runbooks.run.canceled`).
  - Built bounded SSH script execution via `stdin` (`sh -s` / `bash -s`) with POSIX single-quoted `SUAR_PARAM_*` environment injection, `secret: true` parameter redaction (`"[REDACTED]"`), `max_concurrency` semaphore, per-host timeouts, active `CancelRun` / graceful shutdown (`SIGKILL`), and `256 KiB` combined output cap.
  - Added 9 REST endpoints under `/api/v1/runbooks/*` and full-width `/runbooks` UI (`Runbook Library`, `Execution History`, `RunbookEditorModal`, `RunbookExecuteModal`, and live `RunbookRunDetailPanel`).

## [v0.8.0] — 2026-12-11 — Historical Telemetry, Unified Monitoring Workspace & Agentless Runtime Inspector

Minor release adding **Historical Telemetry & Interactive Metric Charts**, a unified **tabbed Monitoring Workspace** with opt-in `Live 15s` watch, and an **Agentless Systemd Service & Container Inspector** (`docker` / `podman`).

### Added
- **Historical Telemetry & Retention (`V080-TELEMETRY-01`):**
  - Added migration `0008_telemetry_history.sql` (`server_metric_samples`), transactional sample capture on every monitoring snapshot, configurable batch retention pruning (`SUAR_TELEMETRY_RETENTION`, `SUAR_TELEMETRY_PRUNE_INTERVAL`), and downsampled history endpoint `GET /api/v1/servers/{id}/telemetry/history` (`15m`, `30m`, `1h`, `6h`, `24h`, `7d`, `30d`) with read-only alert incident markers (`firing`/`resolved`).
  - Built pure-SVG interactive metric charts (`CPU`, `Memory`, `Disk`, `Load 1m`, `Latency`) with `Min / Avg / Peak` summaries, hover crosshair tooltips, offline gap handling, and unified tabbed `MonitoringPanel` (`Trends & Storage` | `Collectors & Capabilities` | `Services & Containers`) with opt-in `Live 15s` auto-refresh.
- **Agentless Systemd Service & Container Inspector (`V080-RUNTIME-01`):**
  - Added `runtime.manage` RBAC permission (`admin` and `operator`, denied to `viewer`), bounded SSH `RuntimeSession` (`1 MiB` list cap, `512 KiB` combined container logs cap, `10s` per-command timeout), strict input validation + `ShellQuote` escaping, and 4 endpoints under `/api/v1/servers/{id}/runtime/*` with fail-closed `runtime.service.action` / `runtime.container.action` auditing.
  - Added `Services & Containers` sub-tab in `MonitoringPanel`, `ContainerLogsModal`, confirmation dialogs for `stop` and critical SSH units (`ssh.service`/`sshd.service`), `?unit=` deep-link pre-fill in Log Viewer, and `runtime.*` labels in Audit Log Viewer.

## [v0.7.0] — 2026-12-10 — PostgreSQL Foundation, Adaptive App Shell, User Management, Audit Log Viewer & Alerting

Minor release migrating Suar's persistence layer to **PostgreSQL** (`pgx/v5`), introducing an **adaptive full-width App Shell** (Dark/Light/System theme), **User Management (IAM)**, **Audit Log Viewer**, and a stateful **Alerting & Notifications** engine (Telegram Bot & Webhook).

### Added
- **PostgreSQL Persistence (`V070-PG-01`):**
  - Replaced SQLite with `github.com/jackc/pgx/v5/stdlib`, `SUAR_DATABASE_URL` / `SUAR_DATABASE_URL_FILE` with password redaction, `pg_advisory_lock` migration runner, native `TIMESTAMPTZ` / `JSONB` / GIN indexes, and schema-isolated parallel test harness.
- **Full-Width App Shell & Adaptive Theme (`V070-UI-SHELL-01`):**
  - Added `System` / `Light` / `Dark` theme switcher with anti-FOUC initialization, collapsible categorized sidebar, slim `h-14` top bar, and ergonomic full-width layouts across Fleet, Servers, Terminal, Logs, Files, and Settings.
- **User Management (IAM) & Audit Log Viewer (`V070-IAM-01`):**
  - Added migration `0006_user_management.sql`, `users.manage` and `audit.read` permissions (`admin` only), `/users` management UI with atomic last-admin protection, self-action guards, real-time `KillUser` WebSocket termination, self-service password change (`POST /api/v1/auth/password`), and `/audit` viewer with `JSONB` detail panel.
- **Alert Rules, Stateful Evaluator & Notifications (`V070-ALERT-01`):**
  - Added migration `0007_alerting.sql`, `alerts.read` (`admin`, `operator`, `viewer`) and `alerts.manage` (`admin` only) permissions, vault-encrypted Telegram Bot & Webhook channels, SSRF-hardened outbound HTTP client with HMAC-SHA256 webhook signing (`X-Suar-Signature-256`), stateful evaluator (`consecutive_samples`, `cooldown_minutes`, `notify_on_resolve`, `acknowledge`), and `/alerts` workspace (`Active & History`, `Alert Rules`, `Notification Channels`).

## [v0.6.0] — 2026-12-10 — Structured Log Viewer, SFTP File Manager & UI Polish

Minor release adding an agentless, RBAC-gated **Structured Read-Only Log Viewer**
(`journalctl`, `docker`, `podman` with live WebSocket follow) and a full-featured
**SFTP File Manager** (read/write file operations over pure SFTP subsystem with
strict path/symlink safety and metadata-only audit logging), plus custom
accessible dropdowns and layout polish across Fleet, Terminal, Logs, and Files.
No new database migrations and no breaking API changes.

### Added
- **Structured Read-Only Log Viewer (`/servers/[id]/logs`):**
  - Added `logs.read` RBAC permission (`admin` and `operator`, denied to
    `viewer`) and metadata-only audit events (`logs.snapshot.read`,
    `logs.stream.open`, `logs.stream.close`).
  - Added strict compile-time allowlist command builders and parameter
    validators for `journald` (`journalctl`), `docker`, and `podman`
    (target listing, snapshot retrieval, and live follow WebSocket stream with
    `wsOriginGate`, session revalidation, and `KillUser` termination on logout).
  - Built `/servers/[id]/logs` UI with source/target selectors, line/since/priority
    filters, word-boundary line wrapping, and auto-scroll lock.
- **Full SFTP File Manager (`/servers/[id]/files`):**
  - Added `files.read` and `files.write` RBAC permissions (`admin` and
    `operator`, denied to `viewer`) and metadata-only audit events
    (`files.list`, `files.preview`, `files.download`, `files.upload`,
    `files.edit`, `files.mkdir`, `files.rename`, `files.delete`).
  - Integrated pure SFTP subsystem (`github.com/pkg/sftp`) over Suar's existing
    SSH transport with zero shell command execution, symlink-safe path
    resolution, protected-path guards, overwrite/recursive-delete confirmations,
    and file-permission preservation on inline text edits.
  - Built `/servers/[id]/files` UI with breadcrumb/path-jump navigation,
    hidden-file toggle, file preview & inline editor, upload, mkdir, rename, and
    safe delete flows.
- **Custom Accessible `ui/select`:**
  - Replaced native `<select>` elements across the application with a pure
    Svelte 5 accessible `combobox` + `listbox` component featuring viewport-aware
    `fixed` positioning, keyboard navigation (`ArrowDown`/`ArrowUp`/`Enter`/`Escape`),
    and right-aligned selection checkmarks.

### Changed
- **Manual Release Workflow:** Removed `.github/workflows/release.yml` and
  updated `docs/DEPLOYMENT.md`, `docs/API.md`, and `docs/SECURITY.md` for
  v0.6.0 endpoints, permissions, and manual release hygiene.

### Fixed
- **UI Layout & Modal Spacing Polish:**
  - Tightened `FleetTable` column density so all four action links (`Terminal`,
    `Logs`, `Files`, `Details`) fit cleanly at `1024x800` and `1280x800`.
  - Fixed `FileManager` table width, symlink target truncation, single-line
    type badges, responsive action buttons, and compact modal vertical spacing.
  - Integrated Terminal close `×` buttons inside individual `TerminalTabs`
    containers and stabilized `LogViewer` live-badge layout wrapping.

## [v0.5.2] — 2026-12-10 — Monitoring Cadence, Hostname Sync & Fleet Organization UI

Patch release adding automatic hostname and system-identity synchronization from
monitoring snapshots, reducing routine SSH channel overhead via scheduled
capability cadence, polishing the Fleet Overview with separated metrics,
tab-aware auto-refresh, and quick Terminal links, adding RBAC-gated Groups &
Tags management UI, and automating tag-triggered releases. No new database
migrations and no breaking API changes.

### Added
- **Monitoring Hostname Sync & Capability Cadence:**
  - Added optional compile-time fixed-command `hostname` collector (`cat
    /proc/sys/kernel/hostname`) and `parseHostname` validator, persisting
    `detected_hostname` in monitoring snapshots without requiring manual `Test
    Connection`.
  - Coalesced snapshot system metadata (`osName`, `kernelVersion`, `architecture`,
    `detectedHostname`) into Fleet Overview, Fleet search (`q`), and Server
    Detail (`System Information` card and `monitoring-system-identity` strip).
  - Reduced routine scheduled poll SSH overhead from 15–17 channels to 9
    channels by gating `capabilities` collection on a default 15-minute
    `CapabilitiesInterval` while preserving cached `capability_data` in SQLite
    and always running full collection on initial polls and manual refreshes.
- **Fleet Polish, Auto-Refresh & Groups/Tags UI:**
  - Separated `Metrics` (`CPU`, `Memory`, `Disk`, `Load`, and `Latency` in
    `tabular-nums`) from `Freshness` in `FleetTable`, and added a quick
    `Terminal` link gated on `servers.connect`.
  - Added tab-aware 30-second Fleet auto-refresh (`Auto 30s` / `Auto off`)
    pausing automatically when `document.hidden` or while dialogs are open,
    preserving active filters and scroll/table state.
  - Added `OrganizationManager` (CRUD for Groups & Tags with inline delete
    confirmation and active filter recovery) and `ServerOrganizationCard`
    (lazy-loaded server Group/Tag assignment), gated by `servers.organize`.
- **Automated Release Workflow:**
  - Added `.github/workflows/release.yml` (triggered on `v*` tags) and
    `scripts/extract-changelog.sh` to verify tag/version/changelog consistency,
    run full Go race and frontend checks, publish `ghcr.io/terminalterbuka/suar:<semver>`
    (`linux/amd64`, without `:latest`), and create GitHub Releases with the
    immutable OCI digest. Documented in `docs/DEPLOYMENT.md`.

### Fixed
- Synchronized `FleetToolbar` Group and Tag `<select>` values with async option
  loading and URL filters (`/?groupId=...&tagId=...`), and standardized filter
  select styling and truncation without duplicate chevrons.

## [v0.5.1] — 2026-12-05 — Monitoring Accuracy, Auth Bootstrap & SSH Terminal Fixes

Patch release correcting monitoring metric accuracy and validity reporting,
application auth bootstrap handling, and interactive SSH terminal WebSocket/auth
readiness. No new features, no schema migration, and no change to existing API
contracts; all new response fields are additive.

### Fixed
- **Auth & Bootstrap UX:**
  - Differentiated first-time anonymous `401` responses from expired sessions
    using a tab-scoped UX marker (`session-marker.ts`), and handled network/`5xx`
    bootstrap failures cleanly in both `/login` and the authenticated `(app)`
    layout shell with a safe recovery view (`Retry` / `Sign in`).
- **Monitoring Accuracy & Validity:**
  - Memory metrics are reported in bytes: `/proc/meminfo` values in kB (KiB) are
    converted using the 1024 factor, with overflow and malformed input rejected.
  - Disk discovery now reads all mounted filesystems, excludes additional
    pseudo/read-only filesystems (`squashfs`, `iso9660`, `devpts`, `rpc_pipefs`),
    preserves mount points containing spaces, avoids double-counting bind
    mounts of the same device, and separates `root` from `primary`.
  - Snapshots with `root: null` and a valid `primary` can be stored and read;
    legacy `root`-only snapshots remain compatible.
  - `collectCPU` now checks for missing exit status and non-zero exit codes on
    both `/proc/stat` samples, consistent with other collectors.
  - `collectCapabilities` treats `command -v` exit code `127` with empty stdout
    (BusyBox `ash` / Alpine Linux) as "not installed" alongside exit code `1`,
    eliminating false `capability_check_failed` warnings while preserving
    fail-closed checks for missing exit status or unexpected exit codes.
  - Server Detail `MonitoringPanel` always renders `Mounted filesystems` when at
    least one valid mount exists (removing the `> 1` hiding condition) with
    aligned `tabular-nums` usage/available/percentage columns, a clear `Primary`
    badge, overflow-safe path truncation, and distinct `Not installed` vs
    `Check failed` capability badges.
  - Fleet Overview and Server Detail now share one fail-closed `metricValidity`
    evaluator (`evaluateMetricStatus`): absent `metricValidity` keeps legacy
    numeric rendering, while `null`, empty objects, or missing/invalid metric
    entries render as unavailable (`—`) instead of reusing unvalidated numbers.
  - Server Detail `MonitoringPanel` now labels the manual fetch action `Reload`
    (switching to `Retry` only on error) and replaces the single `2000ms`
    post-refresh fetch with bounded short polling (`4 × 2s`).
- **SSH & Interactive Terminal:**
  - WebSocket terminal upgrades now pass explicit `AcceptOptions.OriginPatterns`
    derived from `SUAR_TRUSTED_ORIGIN` (with `path.Match` metacharacter
    escaping) or loopback origins in development mode, enabling reverse-proxy
    deployments where internal `Host` differs from the public `Origin` without
    disabling origin verification (`wsOriginGate` remains fail-closed).
  - Password-based SSH connections now support a conservative single-prompt,
    non-echo `keyboard-interactive` fallback while rejecting echoed,
    multi-question, and MFA/OTP prompts.
  - Exposed `SUAR_TRUSTED_ORIGIN`, `SUAR_CREDENTIAL_KEY`, and
    `SUAR_CREDENTIAL_KEY_FILE` cleanly in `compose.yaml`, `.env.example`, and
    `docs/DEPLOYMENT.md` (preserving unset vault behavior and container hardening).
  - Terminal UI now handles structured `ErrorFrame` messages (`ssh_connect_failed`,
    `pty_failed`), adds server host-key/credential preflight checks before
    opening WebSockets, and improves generic handshake `1006` guidance.
  - Terminal `TestTerminalHappyPath` now waits for asynchronous PTY allocation,
    removing an intermittent `no PTY allocated` test failure.

## [v0.5.0] — Fleet Overview & Scheduled Monitoring

Unreleased. Phase 5 and Phase 6 add a fleet-wide read model, server
organization, latest-snapshot monitoring and scheduled collection. Monitoring
is snapshot-based: only the latest snapshot per server is stored. Historical
metrics, alerting, log viewers, file managers, job execution and managed-server
agents are not part of this version.

### Added
- Fleet Overview at `/`: summary, table, toolbar and pagination. Filters,
  sorting and paging live in the URL; health, connectivity and freshness are
  independent dimensions.
- Server organization: groups, tags and memberships with API endpoints,
  reference validation and audit-written mutations. Migration
  `0005_fleet_monitoring` adds the backing tables and one monitoring snapshot
  row per server.
- Server Detail overview: a read model that keeps management data and
  monitoring data in separate domains with independent loading and generation
  guards.
- Monitoring snapshots and collectors: bounded fixed-command collectors for
  CPU, memory, disk, load, uptime and host details over a dedicated SSH
  executor, with typed failure classification and capped output.
- Scheduled monitoring: a single producer started after the worker pool,
  immediate first tick, 60-second interval with ±10% jitter, bounded queue and
  worker pool, incremental `ListAfter` scanning and at most one job per server.
  ADR-012 records the activation contract.
- On-demand refresh: `POST /api/v1/servers/{id}/monitoring/refresh` returns
  `202 Accepted` with a job ID and one bounded delayed GET reload. Cooldown,
  queue-full, shutting-down and audit-unavailable outcomes map to stable error
  codes.
- Health, connectivity and freshness indicators in Fleet and Server Detail,
  plus live announcements, reduced-motion support and mobile layout fixes.

### Changed
- The dashboard entry point is now the Fleet Overview at `/`; navigation and
  Server Detail were updated while preserving existing server management and
  terminal workflows.
- The frontend API client uses typed DTOs, AbortSignal cancellation and
  `ApiError.retryAfterSeconds`; a failed reload retains the last complete
  overview/snapshot pair.
- Monitoring lifecycle: workers start before the scheduler, and shutdown joins
  the scheduler producer before draining workers and closing the database.

### Security
- New `monitoring.refresh` and `servers.organize` permissions are enforced
  server-side; the frontend `hasPermission()` helper remains fail-closed
  display state only.
- Monitoring collectors run only from the canonical `AllCollectors` allowlist
  with bounded output and per-collector timeouts; no arbitrary remote command
  API was added.
- Manual refresh writes fail-closed requested and completion/failure audit
  events; scheduled jobs deliberately write no per-job audit events.
- Concurrency is bounded: 4 workers, a 64-slot queue, separate scheduled and
  on-demand reservation buckets, at most one active job per server and at most
  four simultaneous collector executions.

### Operational
- Migration `0005_fleet_monitoring` is additive and forward-only; a v0.4.1
  binary must not be started against a database that applied it.
- New `SUAR_MONITORING_*` configuration with defaults, bounds and
  cross-validation; startup polling activity is documented.
- Backup, upgrade, rollback, prohibited methods and recovery limitations are
  documented for databases that already applied migration 0005.

### Tests
- Backend tests cover migration, fleet queries, organization CRUD, collector
  allowlist and limits, scheduler idempotency, reservation buckets,
  cancellation and shutdown ordering; Go race tests pass.
- Frontend tests cover client/DTO parsing, formatting, Fleet URL state,
  monitoring retention, refresh lifecycle and RBAC display; `npm run check`
  and `npm run build` pass.
- Browser-level, screen-reader and production smoke verification were not
  performed.

## [v0.4.1] — Terminal Tabs

Same-server terminal tabs and multi-session management on the existing
terminal route. No backend production changes, no new API and no new
dependencies; the v0.4.0 WebSocket/session security model is unchanged.

### Added
- Multiple independent terminal tabs on `/servers/{id}/terminal`. Each tab
  owns one `TerminalView`, one `TerminalClient`, one WebSocket, one SSH/PTY
  session and one audit correlation ID. All tabs target the same server.
- A pure tab-state module (`frontend/src/lib/terminal/tabs.ts`) with
  monotonic session numbering, status metadata, reconnect keys and focus
  requests. Tab IDs are client-only UUIDs and never reach the backend.
- An accessible tab bar: `role="tablist"` contains only tabs; close buttons
  live in a separate `role="group"`. Roving tabindex, Arrow/Home/End
  navigation, clear close-button names, focus restoration and an accessible
  close-confirmation dialog are included.
- Hidden tabs keep their xterm buffer and scrollback. Only the active panel
  fits, resizes and can take focus. Ctrl+Shift+E now moves focus to the
  active tab button.

### Changed
- `TerminalClient.dispose()` detaches named WebSocket listeners before
  closing, aborts a pending handshake and is idempotent. `TerminalView`
  owns the full lifecycle of xterm, FitAddon, subscriptions, observers,
  timers, page listeners and the client; hidden tabs are never fitted.
- BFCache restore marks sessions stale: a restored page cannot reuse a
  disposed WebSocket and must explicitly reconnect.
- `describeClose()` is reason-aware: only `4000/exit` is a normal shell
  exit; other 4000 reasons and unknown 4xxx codes get safe generic text.

### Security
- No quota REST endpoint, no cross-server workspace and no new storage.
  The backend remains the sole authority for per-user, per-server and
  global session limits; a rejected fifth session is shown as a safe
  per-tab error without affecting the other tabs.
- Cookie authentication, strict Origin validation, RBAC, fail-closed audit,
  session revalidation, idle/lifetime watchdogs and deterministic teardown
  are unchanged.

### Tests
- Frontend tests for tab state, tab switching, focus, close/reconnect,
  handshake failure, BFCache restore, close-code mapping and repeated
  disposal; backend tests for four concurrent sessions, limit rejection,
  audit pairing and logout cleanup.

## [v0.4.0] — Interactive Terminal

Browser-based interactive SSH terminal: a WebSocket PTY with a strict,
auditable session lifecycle. New migration `0004_audit_events`; new
configuration family `SUAR_TERMINAL_*` and `SUAR_TRUSTED_ORIGIN`.
The only new dependency is `github.com/coder/websocket` (backend) plus
`@xterm/xterm`/`@xterm/addon-fit` (frontend).

### Added
- Interactive terminal endpoint `GET /api/v1/servers/{id}/terminal` (ADR-011)
  with a fixed ten-step upgrade pipeline: authentication → Origin gate →
  `servers.connect` permission → server exists → host key trusted →
  credential available → atomic reservation → audit open (fail-closed) →
  WebSocket upgrade under the session lifecycle lock with a real 10 s
  handshake deadline → SSH dial → PTY. Pre-upgrade failures answer HTTP
  statuses (`401`, `403` incl. `origin_unconfigured`, `404`, `409`,
  `429`, `503`); post-upgrade failures close with semantic codes 4000–4009
  (exit, session limit, key unavailable, host key untrusted/changed,
  revoked, idle, lifetime, ssh error, shutdown).
- Terminal session domain (`backend/internal/terminal`): per-session state
  machine with a single idempotent teardown path, atomic reservation
  (identity resolution inside the registry mutex, so a session invalidated
  by a concurrent logout can never reserve), bounded 256 KiB single-writer
  output FIFO (backpressure reaches the SSH window, not memory), 8 KiB
  client frame cap, idle watchdog (only meaningful operator input resets
  it — never remote output, pings or resizes), 4 h lifetime watchdog, SSH
  keepalive (30 s, 3 misses) and WebSocket ping (30 s, 2 misses) watchdogs,
  and fail-closed periodic revalidation (default 60 s) over the session
  token hash: auth session validity, `servers.connect`, server existence
  and byte-identical trusted host key fingerprint.
- Registry limits: 4 sessions per user, 8 per server, 32 globally, enforced
  atomically at reservation (`SUAR_TERMINAL_*` configurable).
- Audit events (`backend/internal/audit` + migration `0004_audit_events`):
  one `terminal.session.open` per successful reservation and exactly one
  `terminal.session.close` per successful open (correlation ID pairing);
  metadata carries only `duration_ms` and `close_reason` — never terminal
  I/O, credentials, tokens or keys. Audit-open failure blocks the upgrade
  (`503` + reservation released). Startup recovery closes open events
  without a close as `outcome="interrupted"`, `close_reason="server_restart"`.
- SSH terminal support (`backend/internal/ssh`): `DialSession` returning a
  connection-backed client with `OpenPTY` (interactive default shell, fixed
  `TERM=xterm-256color`, `WindowChange`), `Keepalive` and `Close`; structured
  connectivity failures map onto the close-code vocabulary. Dial uses the
  v0.3.0 connect budget and strict host-key verification; host-key changes
  are surfaced as `4004`, never as silent trust changes.
- Origin gate: exact-match `SUAR_TRUSTED_ORIGIN`; missing and `null` origins
  always rejected; unset in production fails closed (`403
  origin_unconfigured`); unset in development derives from the request Host.
  coder/websocket's own Accept-time origin check is kept (never
  `InsecureSkipVerify`/`OriginPatterns`).
- Logout lifecycle: `POST /auth/logout` kills all of the user's terminal
  sessions and returns only after every teardown completed, so no terminal
  outlives its auth session. Server shutdown (`SIGTERM`/`SIGINT`) closes
  live sessions with `4009` after the HTTP listener drains.
- Frontend: terminal page (`/servers/{id}/terminal`, permission-gated),
  xterm.js view with fit addon and debounced `ResizeObserver`, typed
  WebSocket client and wire-protocol codec, close-code UI wording, dev
  WebSocket proxy. New dependencies `@xterm/xterm`, `@xterm/addon-fit`.
- Configuration: `SUAR_TRUSTED_ORIGIN` and `SUAR_TERMINAL_MAX_SESSIONS_*`,
  `SUAR_TERMINAL_IDLE_TIMEOUT`, `SUAR_TERMINAL_LIFETIME`,
  `SUAR_TERMINAL_OUTPUT_QUEUE`, `SUAR_TERMINAL_REVALIDATION_INTERVAL`,
  `SUAR_TERMINAL_SSH_KEEPALIVE_INTERVAL` and
  `SUAR_TERMINAL_WS_PING_INTERVAL` (WebSocket ping cadence, default `30s`,
  min 5s, max 2m; bounds enforced at startup; invalid values stop startup).

### Changed
- `POST /auth/logout` now also reaps terminal sessions before answering.
- `auth.Service` gained `IdentityBySessionHash` for terminal revalidation
  (token hash only; the raw token never leaves the request).
- Server service gained `TerminalPrereqs`/`TerminalDialRequest` (trust and
  credential checks with SHA256 fingerprint; credential decryption stays
  behind the dialer, never in the HTTP layer).
- The transport adapter strips lifecycle cancellation before
  coder/websocket (`Read`/`Write`/`Ping`): cancelling those contexts would
  raw-close the TCP connection without a close frame, so teardown performs
  the close handshake itself and clients always observe the semantic
  4000–4009 code.

### Security
- The upgrade pipeline is the security boundary; every step fails closed.
- Terminal audit metadata contains no secrets, input or output.
- No arbitrary command execution API exists; the terminal exposes one
  interactive shell per authenticated session, permission-checked on open
  and re-checked periodically.

### Fixed
- SSH keepalive: OpenSSH answers `keepalive@openssh.com` with
  `SSH_MSG_REQUEST_FAILURE`; treating that reply (the only response a
  real sshd ever gives) as a missed keepalive killed every live session
  at `interval × misses` (90 s by default). Any reply now proves the
  connection alive; only transport errors and timeouts count as misses
  (verified live against an sshd sidecar).
- Terminal view: the ResizeObserver was disconnected by the first
  `start()` and never re-attached, so the fit addon stopped following
  container resizes after the initial fit (restarts and window resizes
  kept stale dimensions). The observer now outlives restarts and is
  released only on unmount.
- Terminal page: after a session closed, “Open new session” bumped the
  remount key but never cleared the page-level close state, so the close
  card stayed visible and the new terminal never rendered. Reopening now
  clears the close state before remounting.
- Terminal accessibility: xterm runs with `screenReaderMode` so terminal
  output is exposed through its accessibility tree instead of pixels
  only; the terminal title is a level-1 heading; and `Ctrl+Shift+E` leaves
  the terminal for the page controls (focus moves to “Back to server”
  without sending anything to the shell), giving keyboard users an
  explicit way out of the terminal's Tab capture (WCAG 2.1.2). An
  `sr-only` description explains the shortcut.

## [v0.3.0] — Server Management Core

Agentless server inventory on top of the v0.2.x authentication and RBAC
foundation: registration, encrypted credential storage, strict host-key trust,
connectivity testing with capability detection, and the matching frontend
workflows. New migration `0003_servers`; permission enforcement moves from
policy to production on every server endpoint.

### Added
- `servers` and `capabilities` tables via migration `0003_servers`: unique
  case-insensitive names and `(hostname, port)` pairs enforced by `LOWER()`
  expression indexes, `auth_method` restricted to `password`/`ssh_key`,
  nullable credential ciphertext and host-key columns, and a `status` CHECK
  (`unknown`/`reachable`/`unreachable`). Capability rows are per-server,
  keyed `(server_id, capability)`, with a nullable `version`.
- Credential vault (`backend/internal/vault`): AES-256-GCM encryption with
  Additional Authenticated Data binding each ciphertext to its owning server
  ID (`suar:server-credential:v1:server-id:<id>`), so a ciphertext moved
  between rows fails to decrypt. Versioned ciphertext format
  (`v1.<nonce>.<sealed>`), fresh random nonce per operation, bounded plaintext
  and ciphertext sizes, and a `LoadKey` helper resolving
  `SUAR_CREDENTIAL_KEY` (base64, inline) or `SUAR_CREDENTIAL_KEY_FILE`
  (secret file; must be a regular file per `Lstat`, secret-mount modes 0400/
  0444 accepted). Setting both sources is a startup error; setting neither
  soft-fails: the inventory stays readable and manageable while credential
  operations return `503 key_unavailable`. There is never a plaintext
  fallback.
- Server domain (`backend/internal/server`): versioned credential payloads
  (password / OpenSSH-PEM private key with optional passphrase) with input
  bounds (password 1024 B, private key 32 KiB, passphrase 1024 B); hostname
  validation and normalization (RFC 1123 labels, canonical IPv4/IPv6,
  bracketed IPv6, rejection of URLs, `host:port` mixtures and pseudo-IPs);
  name/username/port validation. The service runs the transactional
  create-with-credential flow (insert → encrypt with the assigned ID's AAD →
  update → commit, so vault failure leaves no half-created row), PATCH rules
  (an `auth_method` change requires a new matching credential; a credential
  always carries its method, and an explicit contradicting method is a 400),
  credential status (`unset`/`ok`/`unavailable` computed via a decrypt
  attempt) and the host-key trust orchestration.
- SSH connectivity (`backend/internal/ssh`, no new dependencies):
  `SUAR_SSH_CONNECT_TIMEOUT` (default 10 s, max 60 s) is one overall budget
  for TCP dial, SSH handshake and authentication — one context deadline
  before dial, the same absolute deadline on the connection for
  `NewClientConn`, cleared once setup completes so it cannot disturb later
  command sessions; `SUAR_SSH_COMMAND_TIMEOUT` (default 5 s, max 30 s)
  bounds each remote command. Context cancellation frees blocked local
  waits (handshake watcher closes the connection; command watcher closes the
  session); goroutines exit on completion and remote process termination on
  timeout is documented best-effort. Per-command stdout/stderr are capped at
  64 KiB each; oversized output fails that command safely.
- Host-key flow: `POST /servers/{id}/scan` captures a candidate key from a
  handshake that never authenticates and never persists anything; `POST
  /servers/{id}/host-key` stores the key received from the wire only after a
  fresh scan matches the operator-confirmed fingerprint (409 `conflict` on
  mismatch); `DELETE /servers/{id}/host-key` revokes. A connection whose
  wire key differs from the stored one reports
  `host_key_changed` with both SHA256 fingerprints and never authenticates;
  no host key is ever trusted automatically.
- Connectivity test `POST /servers/{id}/test` returns structured outcomes as
  HTTP 200 data (`connected`, `auth_failed`, `credential_missing`,
  `host_key_untrusted`, `host_key_changed`, `unreachable`, `timeout`,
  `credential_rejected`) and, on success, detects system identity
  (`uname`, `hostname`, `/etc/os-release`) and capabilities
  (`systemctl`, `docker`, `podman`, `journalctl`, `sftp`, `rpm-ostree`;
  versions for docker/podman) sequentially on one SSH connection, persisting
  status, system metadata and capabilities on success only.
- Server API under `/api/v1` (all behind `requirePermission`, first
  production use of the v0.2.1 catalog): `GET/POST /servers`,
  `GET/PATCH/DELETE /servers/{id}`, the scan/host-key/test routes and `GET
  /servers/{id}/capabilities`. Response DTOs structurally omit credential
  ciphertext and host-key material; `credentialStatus` and `hostKeyStatus`
  carry state only. Error mapping: 400 invalid input / method-credential
  mismatch, 404, 409 duplicates and fingerprint conflict, 503
  `key_unavailable` / `scan_failed`, 200 for connectivity outcomes.
- Frontend: Servers list (status/credential/host-key badges, connection test
  inline), registration form (auth-method-driven credential fields,
  optional credential), detail page (system identity, credential management
  with replace flow, the full host-key scan → verify → trust → revoke
  workflow with out-of-band fingerprint instructions, capability grid,
  delete confirmation) and edit page; permission-gated controls through the
  fail-closed `hasPermission` helper; Servers nav entry appears for
  `servers.read` holders.
- Tests: vault crypto/AAD/key loading, payload and hostname validation,
  store and migration upgrades (v0.1.2 → v0.3.0, v0.2.1 → v0.3.0), service
  flows with mocked SSH, HTTP RBAC matrix across every route and role,
  secret-leak checks, an in-process fake SSH server driving scan, auth,
  host-key, timeout, cancellation, output-cap and recovery scenarios (Go,
  race-tested); API client and all four server pages (Vitest).
- Docs: API, SECURITY, ARCHITECTURE, DATABASE, DEVELOPMENT, DEPLOYMENT,
  ROADMAP updated; ADR-010 records the vault, host-key trust and SSH
  lifecycle decisions.

### Security
- Credentials exist in plaintext only inside the request that submits them
  and the memory of a single connect operation; they are never logged,
  never returned by the API and never reach the frontend.
- Credential ciphertext is AES-256-GCM with AAD bound to the server ID;
  wrong key, wrong AAD and tampering are indistinguishable failures.
- Host keys are trusted only through an explicit operator action backed by a
  fresh matching scan; the stored key is always the wire-received key.
- SSH command execution is limited to a fixed, read-only detection command
  set; nothing from request input is ever executed remotely.
- No host key or credential material is auto-trusted, logged or cached;
  container hardening is unchanged.

## [v0.2.1] — RBAC Enforcement

Centralized, backend-enforced role-based access control on top of the v0.2.0
authentication core. No database migration: permissions are application policy
over the existing `users.role` column.

### Added
- Permission catalog in the new `backend/internal/authz` package:
  `servers.read`, `servers.create`, `servers.update`, `servers.delete`,
  `servers.connect`, `users.manage`, `settings.manage`. Identifiers are part
  of the API contract; defining a permission does not implement its feature.
- Role-to-permission matrix held in one place as the current product policy:
  admin has all catalog permissions; operator has `servers.read`, `servers.create`,
  `servers.update` and `servers.connect`; viewer has `servers.read` only.
  Deny-by-default in both directions: unknown roles hold no permissions and
  unknown permissions are denied even to admin.
- `requirePermission` middleware composing `requireAuth` with the permission
  check: `401 unauthorized` without a valid session, `403 forbidden`
  ("insufficient permissions") for authenticated roles without the grant.
  The decision reads the role exclusively from the authenticated identity;
  client-supplied role or permission values are never consulted. No production
  endpoint carries a permission yet; the first Server Management routes (v0.3.0)
  register with it.
- `GET /auth/me` now returns the identity plus the effective `permissions`
  array, computed server-side from the current role on every request
  (backward-compatible: existing fields unchanged; the login response is
  unchanged).
- Frontend: effective permissions arrive with `/auth/me` as in-memory display
  state, consumed through the fail-closed `hasPermission` helper
  (`src/lib/auth/permissions.ts`). Nothing is persisted to browser storage and
  the role matrix is not duplicated in frontend code; the UI itself is
  unchanged in this milestone.
- Tests: catalog integrity and the complete role matrix including unknown
  roles/permissions (authz); middleware grant/deny, 401 vs 403 distinction,
  unknown-role denial and client-input immunity on an isolated route fixture,
  `/auth/me` permissions for every role (httpapi); permission helper and the
  route guard's in-memory-only permission state (Vitest).
- Docs: SECURITY (RBAC model), API (`/auth/me` response, 401 vs 403,
  permission table), ARCHITECTURE, DATABASE, DEVELOPMENT (how to add
  permission-protected endpoints and new permissions), ROADMAP; ADR-009
  records the centralized matrix decision.

### Security
- Authorization is enforced by the backend only; frontend checks merely hide
  controls and cannot bypass the API.
- Roles resolve to permissions on every request; there is no permission cache
  and no per-user permission storage.
- Authentication, CSRF, session handling and rate limiting are unchanged from
  v0.2.0; container hardening is unchanged.

## [v0.2.0] — Authentication Core

First functional authentication layer: username/password login with
server-side sessions, protected API endpoints, and a login-gated frontend.

### Added
- `users` and `sessions` tables via new migration `0002_authentication`:
  unique case-insensitive usernames, roles (`admin`, `operator`, `viewer`)
  validated by a CHECK constraint, Argon2id password hashes, and session rows
  keyed by SHA-256 token hash with `ON DELETE CASCADE` user foreign keys and
  an expiry index.
- Argon2id password hashing (PHC string format, OWASP-recommended parameters
  m=19 MiB / t=2 / p=1) via `golang.org/x/crypto/argon2`; no custom
  cryptography.
- First-run administrator bootstrap from `SUAR_BOOTSTRAP_ADMIN_USERNAME` and
  `SUAR_BOOTSTRAP_ADMIN_PASSWORD`: created only when the database has no
  users, never overwritten afterwards, never logged, and startup fails with
  an actionable error when no administrator can be created. Concurrent or
  repeated startups are safe (single immediate transaction re-checking the
  user count).
- Persistent server-side sessions in SQLite: 256-bit tokens from
  `crypto/rand`, only SHA-256 hashes stored, absolute expiry
  (`SUAR_SESSION_TTL`, default 24h), hourly expired-session purge, session
  deletion on logout.
- Authentication API under `/api/v1`: `POST /auth/login`, `POST /auth/logout`,
  `GET /auth/me` with the stable error envelope and generic
  `invalid_credentials` failures that do not reveal username existence.
- `requireAuth` middleware resolving the `suar_session` HttpOnly,
  SameSite=Lax, Path=/ cookie and attaching the identity to the request
  context; `Secure` defaults to true in production (override with
  `SUAR_COOKIE_SECURE`).
- CSRF mitigation for state-changing API requests: JSON-only bodies plus an
  Origin/Host check (`403` on mismatch) alongside SameSite cookies.
- Process-local login rate limiting: 10 failed attempts per client IP per
  5-minute window (429 `rate_limited`), reset on success; identical failure
  latency for unknown usernames.
- Frontend: login page with accessible labels, validation, loading, failure
  and expired-session states; route-group application shell guarded by
  `GET /auth/me` (401 redirects to login); username, role and sign-out in the
  sidebar and mobile header; session-expiry redirects.
- Tests: password hashing/verification, bootstrap (including concurrency),
  user/session persistence and cascade, login/logout/me endpoints, middleware,
  origin check, rate limiting, secret-leak checks (Go); login/logout/me client
  calls, login form rendering/validation/submission/loading/failure states,
  shell identity + logout, 401 handling (Vitest/jsdom).
- Docs: API, DATABASE, SECURITY, DEVELOPMENT, DEPLOYMENT, ARCHITECTURE and
  ROADMAP updated; ADR-008 records the session/CSRF/rate-limit decisions.

### Security
- Passwords are never stored or logged in plaintext; password hashes and
  session tokens never appear in API responses or logs.
- The session cookie is `HttpOnly`; `Secure` is true in production by default.
- Bootstrap credentials are read from the environment only and must be
  protected by the operator (see docs/DEPLOYMENT.md).
- Compose hardening (read-only root filesystem, dropped capabilities,
  `no-new-privileges`, localhost binding) is unchanged.
- Full RBAC permission enforcement is deferred to the next milestone;
  roles are persisted and validated only.

## [v0.1.2] — Project Rename: OpsBeacon → Suar

Maintenance release. No functional feature changes; Phase 0 behaviour is unchanged.

### Changed
- Project renamed from **OpsBeacon** to **Suar** (tagline unchanged: *Observe. Access. Operate.*).
- Binary/CLI renamed from `opsbeacon` to `suar` (`suar serve`, `suar healthcheck`, `suar version`);
  entrypoint moved from `backend/cmd/opsbeacon` to `backend/cmd/suar`.
- Go module renamed from `opsbeacon` to `suar`; imports and `-ldflags` paths updated.
- Environment namespace renamed from `OPSBEACON_*` to `SUAR_*` (no compatibility aliases;
  the project was never released). Frontend dev proxy variable is now `SUAR_API_URL`.
- Default SQLite file renamed from `opsbeacon.db` to `suar.db` (`/data/suar.db` in the image).
- Container image renamed to `localhost/suar`; compose project `suar`, service `suar`,
  volume `suar-data`. All container hardening settings are unchanged.
- `/api/v1/version` now reports `"name": "Suar"`; UI title, sidebar and dashboard text say Suar.
- Frontend package renamed to `suar-frontend`.
- Documentation, ADRs, CLAUDE.md, scripts and CI updated to the new identity; product
  description aligned across README, CLAUDE.md and docs/PRODUCT.md.

### Added
- ADR-007 recording the project name, its meaning, and Suar's independence from Lightkeeper.

## [v0.1.1] — Phase 0: Foundation Implementation

Version rationale: the roadmap assigns the foundation to v0.1.x, so Phase 0 is recorded as
v0.1.1 rather than a new minor milestone (v0.2.x is reserved for server management).

### Added
- Repository structure: `backend/`, `frontend/`, `scripts/`, root `VERSION` as the canonical version.
- Go backend (`backend/`, Go 1.27) with `serve`, `healthcheck` and `version` commands and graceful shutdown.
- Environment configuration (`OPSBEACON_*`) with validation that reports every invalid variable.
- SQLite foundation using the pure-Go `modernc.org/sqlite` driver (WAL, foreign keys, busy timeout).
- Embedded, versioned, forward-only migration runner (`schema_migrations`), transactional per
  migration, refusing databases newer than the binary; baseline migration `0001_baseline` (`app_settings`).
- REST API boundary under `/api/v1`: `GET /api/v1/health` (200/503, no internal error details),
  `GET /api/v1/version` (version, commit, build date, Go version), stable JSON error envelope,
  JSON 404 for unknown API routes.
- HTTP middleware: panic recovery without stack-trace leakage, request logging (method, path,
  status, duration only), security headers.
- SPA static serving with client-route fallback and immutable-asset caching.
- SvelteKit + TypeScript frontend (Svelte 5, `adapter-static`) with Tailwind CSS v4 and
  shadcn-svelte (button, card, badge); application shell with sidebar navigation, version
  display, and a dashboard showing service health and build info.
- Typed frontend API client (`src/lib/api`) with `ApiError` mapping.
- Multi-stage `Dockerfile` producing a ~15 MB distroless, non-root image with built-in health probe.
- `compose.yaml` for `podman compose` / `docker compose`: named data volume, localhost-only
  port binding, read-only root filesystem, dropped capabilities, `no-new-privileges`, health check.
- Scripts: `scripts/check.sh` (runs tools locally or in containers), `scripts/check-version.sh`,
  `scripts/build-image.sh` (Podman/Docker runtime selection).
- GitHub Actions CI: version consistency, backend (gofmt, vet, race tests, build), frontend
  (check, test, build), container image build.
- Tests: config, database/migrations, health service, HTTP API and SPA serving (Go);
  API client (Vitest).
- Docs: root README; DEVELOPMENT, DEPLOYMENT, API and ARCHITECTURE updated for the implementation.

### Security
- No authentication yet: only the public health and version endpoints exist. The compose file
  binds to `127.0.0.1` by default.
- Logs exclude query strings, headers and bodies; configuration logging is limited to non-secret fields.

## [v0.1.0] — Foundation Baseline

### Added
- Initial OpsBeacon product definition.
- Web-first architecture.
- Go backend decision.
- SvelteKit + TypeScript frontend decision.
- Agentless SSH/SFTP architecture.
- SQLite-first persistence strategy.
- Docker/Podman deployment strategy.
- Security and RBAC baseline.
- Initial roadmap.
- Claude Code project instructions.

### Status
Foundation specification established. Implementation has not yet begun.
