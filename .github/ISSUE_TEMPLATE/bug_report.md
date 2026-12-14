---
name: Bug report
about: Report a reproducible bug in Suar
title: "[Bug]: "
labels: bug
assignees: ""
---

**Note:** If this is a security vulnerability, **do not** open a public issue. Please report it via **GitHub Private Vulnerability Reporting** in the repository's **Security** tab (see `SECURITY.md`).

### Description
A clear and concise description of what the bug is.

### Steps to Reproduce
1. Go to '...'
2. Perform action '...'
3. Observe error '...'

### Expected Behavior
What you expected to happen.

### Environment
- Suar version: (e.g. `v1.2.0`)
- Runtime: Docker / Podman (include compose version)
- Host OS / Architecture: (e.g. Debian 12 `amd64`)
- Target managed OS (if SSH/monitoring related): (e.g. Ubuntu 24.04)

### Logs / Screenshots
Paste sanitized logs (`docker compose logs --tail=50 suar`) with all secrets/credentials removed.
