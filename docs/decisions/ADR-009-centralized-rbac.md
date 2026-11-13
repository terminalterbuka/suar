# ADR-009: Centralized RBAC Permission Matrix

Status: Accepted (v0.2.1)

Authorization is a centralized policy layer (`backend/internal/authz`), not scattered role comparisons. Permissions are explicit `<resource>.<action>` identifiers (`servers.read`, `servers.create`, `servers.update`, `servers.delete`, `servers.connect`, `users.manage`, `settings.manage`) forming a catalog, and each role maps to an explicit permission set in one matrix. Handlers never decide authorization; HTTP middleware (`httpapi.requirePermission`) composes `requireAuth` (401) with a permission check (403) that reads the role exclusively from the authenticated identity.

Every decision is deny-by-default in both directions: a role outside the supported set holds no permissions and a permission outside the catalog is denied even to admin. There is no permissive fallback. The catalog includes identifiers for future milestones; defining a permission does not implement its feature, and no production endpoint carries a permission until Server Management (v0.3.0) registers with the gate.

No database migration was introduced: the existing `users.role` column plus the application-policy matrix is sufficient, and per-user or per-role permission tables would add state without adding a capability the product needs. Permissions are therefore computed on every request from the stored role — no cache, so role changes take effect immediately in the single-instance architecture.

The frontend receives the effective permission list in `GET /auth/me` and uses it only as in-memory display state behind a fail-closed helper. It never persists permissions to browser storage, never sends them back, and its checks only hide controls: the backend remains the sole authority.
