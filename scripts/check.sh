#!/usr/bin/env bash
# Runs all Suar foundation checks. Uses local Go/Node toolchains when
# available, otherwise runs them in containers (Podman preferred, Docker ok),
# so immutable hosts need nothing installed.
#
#   scripts/check.sh            backend + frontend + version
#   scripts/check.sh --image    also build the container image
set -euo pipefail
source "$(dirname "$0")/lib.sh"

build_image=false
[[ "${1:-}" == "--image" ]] && build_image=true

go_run() { if command -v go >/dev/null 2>&1; then (cd "$ROOT/backend" && "$@"); else run_in "$GO_IMAGE" backend "$@"; fi; }
npm_run() { if command -v npm >/dev/null 2>&1; then (cd "$ROOT/frontend" && "$@"); else run_in "$NODE_IMAGE" frontend "$@"; fi; }

section "version"
"$ROOT/scripts/check-version.sh"

section "backend: gofmt"
unformatted="$(go_run gofmt -l .)"
[[ -z "$unformatted" ]] || { echo "gofmt needed:"; echo "$unformatted"; exit 1; }

section "backend: vet"
go_run go vet ./...

section "backend: test"
go_run go test ./...

section "backend: build"
go_run go build ./...

section "frontend: install"
npm_run npm ci --no-audit --no-fund

section "frontend: check"
npm_run npm run check

section "frontend: test"
npm_run npm test

section "frontend: build"
npm_run npm run build

if $build_image; then
  section "container image"
  "$ROOT/scripts/build-image.sh"
fi

section "all checks passed"
