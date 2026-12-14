# Security Policy

Suar manages SSH credentials, interactive remote shells, and privileged fleet operations across Linux infrastructure. Security reports are treated with high priority.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub Issues, Discussions, or Pull Requests.**

Use **GitHub Private Vulnerability Reporting** in the repository's **Security** tab (`Advisories` → **Report a vulnerability**) to disclose issues privately to the maintainers. If Private Vulnerability Reporting is unavailable, you may alternatively send an encrypted/private report to `admin@terminalterbuka.com`.

When submitting a report, please include:
- Affected version(s) or commit hash
- Component or endpoint involved (e.g., SSH vault, authentication/2FA, RBAC/scope filter, SFTP, terminal WebSocket)
- Clear reproduction steps or proof-of-concept
- Potential security impact

We aim to acknowledge reports within 48 hours and coordinate a fix and advisory before public disclosure.

## Supported Versions

| Version | Supported |
|---|---|
| `1.2.x` | Yes |
| `< 1.2.0` | No (upgrade to `1.2.0+` recommended) |

## Core Security Boundaries

Suar's architecture relies on the following security guarantees (see [docs/SECURITY.md](docs/SECURITY.md) for implementation details):

- **SSH Credential Vault:** Stored server credentials and central SSH vault keys are encrypted with AES-256-GCM bound to server/key-specific Additional Authenticated Data (`SUAR_CREDENTIAL_KEY` / `SUAR_CREDENTIAL_KEY_FILE`), never logged, and never serialized to API responses.
- **Explicit Host-Key Trust:** Managed server host keys are never auto-trusted (TOFU is disallowed); operators must scan, verify out-of-band, and explicitly trust fingerprints.
- **Authentication & 2FA:** Argon2id password hashing, HttpOnly session cookies, optional TOTP two-factor authentication with recovery codes, and protection against deleting or demoting the primary bootstrap administrator.
- **Scoped RBAC & Audit Trail:** Centralized deny-by-default permissions (`requirePermission`) with per-user group/tag access scoping (`AccessScopeFilter`) and fail-closed audit logging for terminal sessions, file operations, and sensitive configuration changes.
- **Container & Host Isolation:** Distroless non-root runtime (`USER 65532:65532`), read-only container root filesystem with `/tmp` tmpfs, all Linux capabilities dropped, `no-new-privileges`, PostgreSQL isolated on an internal bridge network (`suar-internal`), and strictly read-only remote OS update/reboot checks.
