#!/usr/bin/env bash
# Shared helpers for Suar scripts. Sourced, not executed.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODE_IMAGE="${NODE_IMAGE:-docker.io/library/node:24-alpine}"
GO_IMAGE="${GO_IMAGE:-docker.io/library/golang:1.27-alpine}"

# Container runtime abstraction: honour CONTAINER_RUNTIME, else prefer podman.
container_runtime() {
  if [[ -n "${CONTAINER_RUNTIME:-}" ]]; then
    echo "$CONTAINER_RUNTIME"
  elif command -v podman >/dev/null 2>&1; then
    echo podman
  elif command -v docker >/dev/null 2>&1; then
    echo docker
  else
    echo "error: neither podman nor docker found (set CONTAINER_RUNTIME)" >&2
    return 1
  fi
}

# run_in IMAGE WORKDIR CMD... — run CMD with the repo mounted at /src.
run_in() {
  local image="$1" workdir="$2"
  shift 2
  local rt
  rt="$(container_runtime)"
  local userns=()
  [[ "$rt" == podman ]] && userns=(--userns=keep-id)
  "$rt" run --rm "${userns[@]}" \
    -v "$ROOT":/src:Z -w "/src/$workdir" \
    -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath \
    -e npm_config_update_notifier=false \
    "$image" "$@"
}

version() { tr -d '[:space:]' <"$ROOT/VERSION"; }

section() { printf '\n==> %s\n' "$*"; }
