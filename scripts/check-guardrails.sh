#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "Checking zero-VNC/RFB guardrail..."
if grep -rniE '\b(vnc|rfb|novnc|websockify)\b' \
  --include='*.go' --include='*.mod' --include='*.svelte' --include='*.ts' --include='*.js' --include='*.json' \
  --exclude-dir=node_modules --exclude-dir=build --exclude-dir=.svelte-kit \
  --exclude='*_test.go' --exclude='*.test.ts' --exclude='*.lock' \
  backend frontend/package.json frontend/src 2>/dev/null; then
  echo "ERROR: Forbidden VNC/RFB reference detected!" >&2
  exit 1
fi

echo "Checking no unexpected migrations beyond 0046..."
MIGRATIONS_DIR="backend/internal/database/migrations"
if [[ -d "$MIGRATIONS_DIR" ]]; then
  bad_migs="$(find "$MIGRATIONS_DIR" -maxdepth 1 -name '*.sql' -printf '%f\n' | sort | awk -F_ '$1 + 0 > 46')"
  if [[ -n "$bad_migs" ]]; then
    echo "ERROR: Unexpected migration beyond 0046 detected:" >&2
    echo "$bad_migs" >&2
    exit 1
  fi
fi

echo "Guardrails passed."
