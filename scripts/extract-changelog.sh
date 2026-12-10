#!/usr/bin/env bash
# Extracts the changelog body for a strict SemVer tag (vMAJOR.MINOR.PATCH).
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 <tag> [changelog_path]" >&2
  exit 1
fi

tag="$1"
changelog="${2:-CHANGELOG.md}"

[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || {
  echo "error: tag '$tag' must match vMAJOR.MINOR.PATCH" >&2
  exit 1
}

[[ -f "$changelog" ]] || {
  echo "error: changelog file not found: $changelog" >&2
  exit 1
}

awk -v tag="$tag" '
  BEGIN {
    prefix = "## [" tag "]"
    plen = length(prefix)
    state = 0
    count = 0
  }
  state == 0 {
    if (substr($0, 1, plen) == prefix && (length($0) == plen || substr($0, plen + 1, 1) == " ")) {
      state = 1
    }
    next
  }
  state == 1 {
    if ($0 ~ /^## \[/) {
      state = 2
      next
    }
    lines[++count] = $0
  }
  END {
    if (state == 0) {
      print "error: changelog section not found for " tag > "/dev/stderr"
      exit 1
    }
    start = 1
    while (start <= count && lines[start] ~ /^[[:space:]]*$/) {
      start++
    }
    end = count
    while (end >= start && lines[end] ~ /^[[:space:]]*$/) {
      end--
    }
    if (start > end) {
      print "error: changelog section is empty for " tag > "/dev/stderr"
      exit 1
    }
    for (i = start; i <= end; i++) {
      print lines[i]
    }
  }
' "$changelog"
