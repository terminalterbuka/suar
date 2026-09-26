# Suar Security Model

Suar is a high-trust infrastructure application. A compromise may expose access to multiple managed servers.

## Authentication
MVP uses username/password authentication with secure sessions and modern password hashing. Do not invent cryptography.

## Authorization
Roles: Admin, Operator, Viewer. Authorization MUST be enforced by the backend.

## Credentials
Support SSH private keys and SSH passwords. Secrets must be encrypted at rest, never logged, never unnecessarily returned by APIs, and never committed to Git.

## Host Keys
Never silently disable SSH host key verification. Unknown keys require an explicit trust flow.

## Terminal
Authorize the target server, bind sessions to the authenticated user, clean up on disconnect, enforce reasonable limits, and do not log terminal contents by default.

## Dangerous operations
Reboot, shutdown, service stop/restart, container removal and file deletion should have explicit confirmation where appropriate.

## Audit
Important actions record actor, action, target, timestamp and outcome. Never store secrets in audit metadata.

## Logging
Never log passwords, private keys, session cookies or authentication tokens.

## Web
Production must support HTTPS. WebSocket endpoints require authentication and authorization.

## Security review trigger
Features involving credentials, arbitrary command execution, file modification, privilege changes or authentication require explicit security review in the implementation report.
