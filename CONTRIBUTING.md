# Contributing to Suar

Thank you for your interest in contributing to **Suar**!

## Project Scope & Philosophy

Suar follows a focused mission: **Observe. Access. Operate.** — an agentless, SSH-based Linux fleet operations web console.

To keep the codebase lean, auditable, and maintainable, please keep contributions aligned with this core scope:
- Agentless management over standard SSH/SFTP and Linux system facilities (no proprietary agent required on managed servers).
- Thin HTTP handlers, domain logic in Go application services, strict RBAC/scoped access checks, and zero unnecessary dependencies.
- Out of scope by design: Kubernetes orchestration, Terraform/IaC provisioning, Ansible replacement, full Grafana/metrics-warehouse replacement, or cloud provider provisioning.

For larger architectural proposals, open an Issue first to discuss design trade-offs before writing code.

## Local Development Setup

Suar is container-first and supports both **Docker** and **Podman**. No host Go or Node.js installation is required when using the helper scripts, though native toolchains also work.

### 1. Start PostgreSQL for Tests

Docker:
```bash
docker run -d --rm --name suar-dev-pg \
  -e POSTGRES_DB=suar_test \
  -e POSTGRES_USER=suar_test \
  -e POSTGRES_PASSWORD=suar_test_password \
  -p 127.0.0.1:5432:5432 \
  docker.io/library/postgres:16-alpine
```

Podman:
```bash
podman run -d --rm --name suar-dev-pg \
  -e POSTGRES_DB=suar_test \
  -e POSTGRES_USER=suar_test \
  -e POSTGRES_PASSWORD=suar_test_password \
  -p 127.0.0.1:5432:5432 \
  docker.io/library/postgres:16-alpine
```

### 2. Run Tests & Checks

One-shot verification (uses Podman by default, or `CONTAINER_RUNTIME=docker`):
```bash
CONTAINER_RUNTIME=docker ./scripts/check.sh
```

Or run backend and frontend suites directly:
- **Backend (`backend/`):**
  ```bash
  gofmt -l .
  go vet ./...
  SUAR_TEST_DATABASE_URL="postgres://suar_test:suar_test_password@127.0.0.1:5432/suar_test?sslmode=disable" \
    go test -count=1 -race ./...
  CGO_ENABLED=0 go build ./...
  ```
- **Frontend (`frontend/`):**
  ```bash
  npm ci --no-audit --no-fund
  npm run check
  npm test
  npm run build
  ```

See [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) for running the API and frontend dev servers locally.

## Pull Request Checklist

1. Keep changes focused and well-tested (add Go unit/integration tests or Vitest tests for new behavior).
2. Ensure `gofmt`, `go vet`, `go test -race ./...`, `svelte-check`, Vitest, and `vite build` pass with zero errors/warnings.
3. Preserve security invariants: RBAC `requirePermission`, `AccessScopeFilter`, secret redaction, host-key verification, and audit logging.
4. Do not commit `.env`, credentials, private keys, or generated `dist/` artifacts.

## Contributor License Agreement (CLA) & Dual Licensing

Suar is licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**, while retaining the ability to offer commercial/Pro licensing in the future.

By submitting a Pull Request or other contribution to this repository, you certify and agree that:
1. The contribution is your original work (or you have the legal right to submit it under these terms).
2. You retain copyright to your contribution, and you grant the Suar project maintainer (`terminalterbuka` and its successors/assigns) a perpetual, worldwide, non-exclusive, royalty-free, irrevocable license to use, reproduce, modify, distribute, sublicense, and relicense your contribution under **both**:
   - the **GNU Affero General Public License v3.0 (AGPLv3)** (or later), and
   - **alternative commercial / proprietary license terms** as needed to support Suar's dual-licensing model.

For questions regarding the CLA or commercial licensing, contact `admin@terminalterbuka.com`.
