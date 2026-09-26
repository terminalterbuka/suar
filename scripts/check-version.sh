#!/usr/bin/env bash
# Verifies the canonical version (VERSION) is valid SemVer and consistent with
# frontend/package.json and the latest CHANGELOG.md entry.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

v="$(version)"
[[ "$v" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
  echo "VERSION '$v' is not MAJOR.MINOR.PATCH" >&2; exit 1; }

pkg="$(sed -n 's/^[[:space:]]*"version": "\(.*\)",$/\1/p' "$ROOT/frontend/package.json" | head -1)"
[[ "$pkg" == "$v" ]] || { echo "frontend/package.json version '$pkg' != VERSION '$v'" >&2; exit 1; }

latest="$(grep -m1 -oE '^## \[v[0-9]+\.[0-9]+\.[0-9]+\]' "$ROOT/CHANGELOG.md" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')"
[[ "$latest" == "$v" ]] || { echo "latest CHANGELOG entry v$latest != VERSION v$v" >&2; exit 1; }

echo "version v$v is consistent"
