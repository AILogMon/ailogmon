#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1
#
# Runs the checks a pull request must pass: formatting, SPDX headers, vet and
# race tests. GitHub Actions runs the same Go checks on every pull request.
# It runs every check and reports all failures, not only the first.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

failed=0
check() { # name, command...
  local name=$1 out
  shift
  if out=$("$@" 2>&1); then
    echo "ok    $name"
  else
    echo "FAIL  $name"
    printf '%s\n' "$out" | sed 's/^/      /'
    failed=1
  fi
}

# Tracked files plus new ones that are not ignored, skipping deleted files.
files() {
  local f
  git ls-files -z --cached --others --exclude-standard -- "$@" |
    while IFS= read -r -d '' f; do
      if [ -f "$f" ]; then printf '%s\0' "$f"; fi
    done
}

fmt() {
  local bad
  bad=$(files '*.go' | xargs -0 -r gofmt -l) || { echo "$bad"; return 1; }
  [ -z "$bad" ] || { echo "run gofmt -w on:"; echo "$bad"; return 1; }
}

spdx() {
  local f missing=""
  while IFS= read -r -d '' f; do
    [[ "$(head -n 5 -- "$f")" == *SPDX-License-Identifier* ]] || missing+="$f"$'\n'
  done < <(files '*.go' '*.sh' '*.py' '*.yml' '*.yaml')
  [ -z "$missing" ] || { echo "no SPDX header (see CONTRIBUTING.md):"; printf '%s' "$missing"; return 1; }
}

check "gofmt" fmt
check "SPDX headers" spdx
check "go vet" go vet ./...
check "go test -race" go test -race ./...

echo "commit $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo ' plus uncommitted changes')"
if [ "$failed" -ne 0 ]; then
  echo "GATE: FAIL"
  exit 1
fi
echo "GATE: PASS"
