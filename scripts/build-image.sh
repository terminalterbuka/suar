#!/usr/bin/env bash
# Builds the Suar image tagged with the canonical version and "latest".
set -euo pipefail
source "$(dirname "$0")/lib.sh"

rt="$(container_runtime)"
v="$(version)"
commit="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

format=()
[[ "$rt" == podman ]] && format=(--format docker) # keep HEALTHCHECK

"$rt" build "${format[@]}" \
  --build-arg COMMIT="$commit" \
  --build-arg BUILD_DATE="$build_date" \
  -t "localhost/suar:$v" -t localhost/suar:latest \
  -f "$ROOT/Dockerfile" "$ROOT"

echo "built localhost/suar:$v"
