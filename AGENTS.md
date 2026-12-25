# Suar — Repository Engineering Standards (`AGENTS.md`)

Guide for coding agents working in `/home/ravi/Development/suar` (Go backend, SvelteKit frontend, PostgreSQL).

## 1. Architecture & Non-Negotiable Principles
- **Stack:** Go backend (`backend/`), SvelteKit + Tailwind v4 frontend (`frontend/`), PostgreSQL 16.
- **Least-Privilege:** Non-root SSH targets only; never request, store, or require `sudo` passwords or root logins.
- **NO VNC / RFB:** Zero VNC, RFB, noVNC, or websockify code or dependencies anywhere in the repository.
- **Multi-Hop SSH (`v1.7.0`):** Explicit flat jump-host chains (max 5 hops, no recursive expansion) with reverse teardown. Do not bypass the central SSH dialer.
- **Fail-Closed Audit Trail:** Sensitive mutations (users, auth, files write/delete, alerts, schedules, network baseline, triage, probes, bulk server ops, MCP tool calls) must wrap DB writes + `audit.InsertTx` in a single atomic `*sql.Tx` and return `503 audit_unavailable` if `Audit == nil` or `InsertTx` fails (never fail open).
- **Version & Git Hygiene:** Do not run `git commit`, `git tag`, or `git push` unless explicitly instructed. Keep `VERSION`, `frontend/package.json`, and `CHANGELOG.md` consistent (`./scripts/check-version.sh`).

## 2. Backend Go Standards
- **Defense-in-Depth Object-Level RBAC & Anti-Enumeration `404`:** Route middleware is not enough. Every per-object read/write/delete in HTTP handlers and stores must enforce the strict order: Auth (`401`) → Role/Permission (`403`) → Existence + `AccessScope` (**`404 Not Found`** generic message without leaking ID existence or scope type `global`/`group`/`server`). Reuse shared helpers in `backend/internal/httpapi/scope.go` (`ensureScopedServerAccess`, `listScopedServerIDs`) and `auth.ScopeFilterFrom(ctx)`.
- **Scheduler Owner Re-Check:** Never use `auth.ScopeFilterFrom(ctx).IsEmpty()` to detect background execution (its default is `Unrestricted: true`). Branch explicitly on trigger type: `TriggerScheduled` must always re-check `users.disabled_at`, `role`, `user_server_groups`, and `user_server_tags` from the DB; manual execution must honor the caller's scope as-is.
- **Zero Global Ephemeral State Maps:** Never store operational transition state (such as alert `firing`/`ok` state) in package-level global maps. Persist server-scoped transitions in `alert_states`, or store them in a mutex-protected `Service` instance field with lazy DB hydration and pruning on resource deletion.
- **Shared Rate Limiter, Projections & Single-Flight:** Use `httpapi.dualActionLimiter` (`backend/internal/httpapi/ratelimit.go`, injectable clock + periodic map pruning) — never create unpruned rate-limiter maps. Summary/list endpoints must project metadata/counters without fetching large JSONB `payload` columns. On-demand refresh schedulers must use single-flight coalescing (`doSingleFlight` + unexported `onSingleFlightJoin` test hook invoked outside the mutex).
- **Primary Admin Protection:** User mutations that could lock out the bootstrap/primary admin (`UpdateRole`, `DisableUser`, `DeleteUser`) must call `primaryAdminIDTx(ctx, tx)` and return `ErrPrimaryAdminProtected` / `ErrPrimaryAdminRoleProtected`.
- **Shared HTTP Helpers:** Use `backend/internal/httpapi/query_helpers.go` (`optionalInt64`, `optionalInt64Slice`, `optionalString`, `optionalTime`) instead of duplicating JSON patch wrapper structs.
- **Error & Resource Hygiene:**
  - Always `defer rows.Close()` and check `rows.Err()`.
  - Never silently discard I/O, DB, PTY resize, or permission errors (`_ = ...`) outside safe rollback/teardown paths.
  - Never use `context.Background()` or `context.TODO()` inside HTTP request handlers or network calls without an explicit timeout/deadline.
- **Anti N+1 Queries:** Preload related rows in batch (`ANY($1)`) before loops rather than opening per-item DB transactions (see `alerts/evaluator.go` `preloadAlertStates`).
- **Database Migrations:** Must be additive, idempotent, backward-compatible, and accompanied by updated migration count tests in `database_test.go` / `fleet_migration_test.go`.

## 3. Frontend SvelteKit Standards
- **Form Layout Rule:** All form inputs (including Groups & Tags) belong inside `<Card.Content>`. `<Card.Footer>` is strictly for action buttons (`Cancel` / `Submit`).
- **Standard UI Primitives & Modal Hygiene:**
  - All modal dialogs must use `<ModalShell>` (`$lib/components/ui/ModalShell.svelte`) + `<Card.Content>`/`<Card.Footer>` with **Cancel/Secondary on the left and Primary/Destructive on the right** (`flex justify-end gap-2`). Only explicit non-modal overlays (e.g., `LoginBeaconBackdrop.svelte`, fullscreen radar kiosk) are allowlisted. Enforced by `frontend/src/lib/guardrails.test.ts`.
  - Use `<TargetScopePicker>` (`$lib/components/shared/TargetScopePicker.svelte`) for `All / Group / Tag / Server` target selection.
- **Zero `{@html}` / `innerHTML` / `eval` & Anti-Browser-Autofill:**
  - Raw `{@html}`, `innerHTML`, and `eval` are forbidden across `frontend/src/**/*.svelte` (render dynamic SVGs such as 2FA QR codes via `<img src="data:image/svg+xml;utf8,...">`).
  - Every `<form>` must declare an explicit `autocomplete` attribute: `autocomplete="off"` for all non-login, modal, configuration, and filter forms; `autocomplete="on"` only for account login/password forms. All non-login `type="password"` inputs must set `autocomplete="new-password"`. Enforced by `frontend/src/lib/guardrails.test.ts`.
- **Cross-Server Reactivity, Polling Hygiene & Viewer Guard:**
  - Components bound to `serverId` or dynamic route params must use reactive `$effect` (not one-shot `onMount`), reset state/errors/drafts immediately on ID change, abort stale fetches via `AbortController` (ignoring `AbortError`), and verify `requestServerId === serverId` on both loads and mutations.
  - Every `setInterval` must guard `document.hidden` and in-flight state, register a `visibilitychange` listener, and clean up timers/listeners in `onDestroy`. Hide mutation actions (`Scan Host Key`, `Configure`, `Edit`, `Delete`) from `viewer` roles. Never assume `pageSize: 100` covers the full fleet.
- **UI Precision, Quiet Fleet & Quiet Posture Semantics:**
  - Standardize toolbar/filter controls to `h-8`, format technical values (IP, port, latency, SLA, metrics, timestamps) with `font-mono tabular-nums`, avoid low-contrast information text (`text-muted-foreground/60` or lower), and render inline error banners with `role="alert"` + semantic `destructive` tokens.
  - Enforce 4 fixed status meanings: **Neutral** (`unsupported`, `unknown`, temp `< 70°C`), **Green** (`healthy`/`online` — omitted on healthy Fleet rows; Posture Strip renders `0px` when all domains are healthy), **Amber** (`drift`, `degraded`, `warning`, temp `70–84°C`), **Red** (`offline`, `critical`/`failing`, `firewall_inactive`, temp `≥ 85°C`).
- **Search Focus Preservation (`v1.6.1`):** Debounced search syncing with URL must use `goto(..., { replaceState: true, keepFocus: true, noScroll: true })`, never unmount/disable search `<input>` during polling, and guard stale async responses.
- **Lifecycle Cleanup & Terminal Sizing:** Every component creating listeners, timers, `ResizeObserver`, or WebSockets must clean them up in `onDestroy` / teardown. `TerminalView.svelte` must fit/resize on WS `'open'` and `document.fonts.ready`; keep padding on an outer wrapper, not the `xterm.open()` host element.
- **Test Requirement:** Every UI change or bug fix must include or update focused Vitest tests.

## 4. Mandatory Verification Checklist
Before completing any gate or release:
1. `./scripts/check-version.sh`
2. `./scripts/check-guardrails.sh`
3. Backend (`golang:1.27` + `postgres:16-alpine` with `SUAR_TEST_DATABASE_URL`):
   - `test -z "$(gofmt -l .)"`
   - `go vet ./...`
   - `go build ./...`
   - `go test -race -count=1 ./...`
4. Frontend (`node:24-slim`):
   - `npm run check` (`0` errors, `0` warnings)
   - `npm test`
   - `npm run build`
5. Clean up any temporary test containers, networks, or volumes before reporting completion.

## 5. SonarCloud Quality Gate & Testing Discipline
- **Static Literal SQL Only:** Never concatenate strings (`+`) or use `fmt.Sprintf` inside SQL calls (`Query`, `QueryRow`, `Exec`), including combining internal SQL constants. Use complete static literal SQL constants per branch and PostgreSQL `= ANY($1)` for parameter lists.
- **New Code Coverage ≥ 80% (`backend/coverage.out` + `frontend/coverage/lcov.info`):** Before closing a gate or release, inspect `count == 0` blocks on newly added or modified files (especially `400`/`403`/`404`/`500` error paths in `httpapi`, store edge cases, and non-OK branches in frontend API clients). Remove temporary coverage artifacts (`coverage.out`, `frontend/coverage/`) before finishing.
- **Deterministic Async Tests & Zero Time-Bomb Dates:** Use explicit synchronization (`onSingleFlightJoin`, `vi.useFakeTimers()`) or bounded ticker/deadline polling (never static `time.Sleep`). Never hardcode calendar dates compared against PostgreSQL `NOW()` — always derive timestamps relative to `time.Now().UTC()`. Verify new or modified async tests with `go test -race -count=5`.
- **Test DB Pool & Fast KDF Guard:** Use `database.OpenTestDB(t)` (per-process migrated schema pool + `TRUNCATE ... RESTART IDENTITY CASCADE`) for regular tests and `OpenBareTestDB(t)` strictly for migration tests. Any fast test KDF hook must guard itself with `if !testing.Testing() { panic(...) }`, and core crypto unit tests must always verify full OWASP production parameters.
