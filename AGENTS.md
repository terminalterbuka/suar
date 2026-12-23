# Suar — Repository Engineering Standards (`AGENTS.md`)

Guide for coding agents working in `/home/ravi/Development/suar` (Go backend, SvelteKit frontend, PostgreSQL).

## 1. Architecture & Non-Negotiable Principles
- **Stack:** Go backend (`backend/`), SvelteKit + Tailwind v4 frontend (`frontend/`), PostgreSQL 16.
- **Least-Privilege:** Non-root SSH targets only; never request, store, or require `sudo` passwords or root logins.
- **NO VNC / RFB:** Zero VNC, RFB, noVNC, or websockify code or dependencies anywhere in the repository.
- **Multi-Hop SSH (`v1.7.0`):** Explicit flat jump-host chains (max 5 hops, no recursive expansion) with reverse teardown. Do not bypass the central SSH dialer.
- **Fail-Closed Audit Trail:** Sensitive mutations (users, auth, files write/delete, alerts, schedules, MCP tool calls) must write audit events transactionally and fail closed if auditing fails.
- **Version & Git Hygiene:** Do not run `git commit`, `git tag`, or `git push` unless explicitly instructed. Keep `VERSION`, `frontend/package.json`, and `README.md` consistent (`./scripts/check-version.sh`).

## 2. Backend Go Standards
- **Defense-in-Depth Object-Level RBAC:** Route middleware is not enough. Every per-object read/write/delete in HTTP handlers and stores must enforce `enforceServerScope(w, r, d, serverID)` and/or `auth.ScopeFilterFrom(ctx)` (`auth.SQLServerScopeClause`).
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
- **Standard UI Primitives:**
  - Use `<ModalShell>` (`$lib/components/ui/ModalShell.svelte`) for new/updated modal dialogs.
  - Use `<TargetScopePicker>` (`$lib/components/shared/TargetScopePicker.svelte`) for `All / Group / Tag / Server` target selection.
- **Anti-Browser-Autofill:**
  - All non-login server, credential, and modal forms must set `<form autocomplete="off">`.
  - All non-login `type="password"` inputs (tokens, secrets, passphrases, custom header values) must set `autocomplete="new-password"`. Enforced by `frontend/src/lib/guardrails.test.ts`.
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
- **Deterministic Async Tests:** Use explicit synchronization or bounded deadline polling for worker/goroutine state assertions (never rely on a single static `time.Sleep`). Verify new or modified async tests with `go test -race -count=5`.
