#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1
#
# Security gate for a pull request. Scans the base commit and HEAD, and fails
# on findings that HEAD adds. Findings already in the base are listed only.
#
#   scripts/pr-security.sh [base ref]     default: origin/main
#   scripts/pr-security.sh --standards    print the secure coding standards
#
# Scanners: the audit from the secure-coding plugin (gitleaks, Trivy, Semgrep)
# at a pinned commit, plus gosec and govulncheck. Every one is required.
# Install them with scripts/install-security-tools.sh.
#
# It also fails when HEAD changes a scanner's config, the accepted-risk
# register or an inline suppression. A maintainer decides on those.
#
# Exit codes: 0 PASS | 1 FAIL | 2 BLOCKED (a scanner could not run)
set -uo pipefail

PLUGIN_URL=https://github.com/piyushppd/claude-code-secure-coding
PLUGIN_SHA=e5b34fb945c988d6a1fcbdadedad788d5678600021e641e89b6fd673a2ed6eb9
RULES_URL=https://github.com/semgrep/semgrep-rules
RULES_SHA=bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3
RULE_DIRS=(go dockerfile/security yaml/github-actions/security python/lang/security)
VULN_DB="${GOVULN_DB:-https://vuln.go.dev}"

blocked() { echo "SECURITY: BLOCKED - $1" >&2; exit 2; }

cd "$(git rev-parse --show-toplevel)" || exit 2
WORK=$(mktemp -d) || exit 2
cleanup() {
  git worktree remove --force "$WORK/base" >/dev/null 2>&1
  git worktree remove --force "$WORK/head" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT

# Unpacks one exact commit into $WORK. Git checks the content against the id,
# so neither the cache nor the remote can substitute another version.
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/ailogmon-gate"
pinned() { # name url sha
  local repo="$CACHE/$1-$3" format=sha1
  [ "${#3}" -eq 64 ] && format=sha256
  if ! git -C "$repo" cat-file -e "$3^{tree}" 2>/dev/null; then
    rm -rf "$repo"
    mkdir -p "$CACHE" && git init -q --object-format="$format" "$repo" &&
      git -C "$repo" fetch -q --depth 1 "$2" "$3" || return 1
  fi
  mkdir -p "$WORK/$1" && git -C "$repo" archive "$3" | tar -xf - -C "$WORK/$1"
}

pinned plugin "$PLUGIN_URL" "$PLUGIN_SHA" || blocked "cannot fetch the secure-coding plugin"
if [ "${1:-}" = "--standards" ]; then
  cat "$WORK/plugin/plugins/secure-coding/standards/secure-coding-standards.md"
  exit
fi

for tool in jq go gitleaks trivy semgrep gosec govulncheck; do
  command -v "$tool" >/dev/null || blocked "$tool is not installed (scripts/install-security-tools.sh)"
done
pinned rules "$RULES_URL" "$RULES_SHA" || blocked "cannot fetch the Semgrep rules"

base=$(git merge-base "${1:-origin/main}" HEAD) || blocked "no common commit with ${1:-origin/main}"
head=$(git rev-parse HEAD)
[ -z "$(git status --porcelain)" ] || echo "note: uncommitted changes are not scanned"
git worktree add -q --detach "$WORK/base" "$base" && git worktree add -q --detach "$WORK/head" "$head" ||
  blocked "cannot check out the commits to scan"

SEMGREP_RULES=$(printf "$WORK/rules/%s," "${RULE_DIRS[@]}")
export SEMGREP_RULES=${SEMGREP_RULES%,}
trivy fs --download-db-only --quiet >"$WORK/trivy-db.log" 2>&1 ||
  blocked "cannot download the Trivy database: $(tail -n 1 "$WORK/trivy-db.log")"
export TRIVY_CACHE_BACKEND=memory # lets the two scans run at the same time

scan() { # side: writes one "tool<TAB>place<TAB>issue" line per finding
  local dir="$WORK/$1" raw="$WORK/$1/.security-audit" out="$WORK/$1.txt" rc
  cd "$dir" || return 2
  CLAUDE_PROJECT_DIR="$dir" SONAR_TOKEN="" "$WORK/plugin/plugins/secure-coding/bin/security-audit.sh" \
    --scope full --report "$WORK/$1-report.md" >"$WORK/$1-audit.log" 2>&1
  rc=$?
  # 1 means findings, which are compared below. Anything else is not a scan.
  [ "$rc" -le 1 ] || { cat "$WORK/$1-audit.log"; grep -h 'unavailable\|error' "$WORK/$1-report.md"; return 2; }
  gosec -quiet -nosec -fmt json -out "$raw/gosec.json" ./... >"$WORK/$1-gosec.log" 2>&1
  # A package that gosec cannot load is a gap in the scan, not a pass.
  jq -e '(.Issues | type) != "null" and ((."Golang errors" // {}) | length) == 0' "$raw/gosec.json" >/dev/null 2>&1 ||
    { echo "gosec did not complete"; tail -n 5 "$WORK/$1-gosec.log"; return 2; }
  govulncheck -db "$VULN_DB" -format json ./... >"$raw/govulncheck.json" 2>"$WORK/$1-vuln.log" ||
    { echo "govulncheck did not complete"; tail -n 5 "$WORK/$1-vuln.log"; return 2; }
  {
    jq -r --arg d "$dir/" '.[] | ["gitleaks", (.File | sub(".*/snapshot/"; "") | ltrimstr($d)), .RuleID] | @tsv' "$raw"/gitleaks-*.json &&
    { [ ! -f "$raw/trivy-fs.json" ] || jq -r '.Results[]? | .Target as $t | .Vulnerabilities[]? |
        ["trivy", "\($t) \(.PkgName)", .VulnerabilityID] | @tsv' "$raw/trivy-fs.json"; } &&
    { [ ! -f "$raw/trivy-config.json" ] || jq -r '.Results[]? | .Target as $t | .Misconfigurations[]? |
        select(.Status == "FAIL") | ["trivy", $t, .ID] | @tsv' "$raw/trivy-config.json"; } &&
    jq -r '.results[] | select(.extra.severity != "INFO") |
        ["semgrep", .path, (.check_id | sub(".*\\.rules\\."; ""))] | @tsv' "$raw/semgrep.json" &&
    jq -r --arg d "$dir/" '.Issues[] | ["gosec", (.file | ltrimstr($d)), "\(.rule_id) \(.details)"] | @tsv' "$raw/gosec.json" &&
    jq -r 'select(.finding.trace[0].function) | .finding |
        ["govulncheck", .trace[0].module, "\(.osv) (called by our code)"] | @tsv' "$raw/govulncheck.json" | sort -u
  } >"$out.raw" || { echo "cannot read a scanner's output"; return 2; }
  LC_ALL=C sort -o "$out" "$out.raw"
}
(scan base) >"$WORK/base.err" 2>&1 & base_pid=$!
(scan head) >"$WORK/head.err" 2>&1 & head_pid=$!
wait "$base_pid" || { cat "$WORK/base.err"; blocked "the base scan did not complete"; }
wait "$head_pid" || { cat "$WORK/head.err"; blocked "the HEAD scan did not complete"; }

# Accepted risks: only unexpired entries with a ticket, and only as they stand in the base.
accepted=$(git show "$base:.security-exceptions.tsv" 2>/dev/null |
  awk -F'\t' -v today="$(date -u +%F)" '$1 ~ /^[A-Z]+-[A-Za-z0-9-]+$/ && $2 ~ /^[0-9-]+$/ && length($2) == 10 && $2 >= today && $3 != "" {print $1}')
LC_ALL=C comm -13 "$WORK/base.txt" "$WORK/head.txt" |
  awk -F'\t' -v ok="$accepted" 'BEGIN {n = split(ok, a, "\n"); for (i = 1; i <= n; i++) skip[a[i]] = 1}
    {id = $3; sub(/ .*/, "", id)} !(id in skip)' >"$WORK/new.txt"

# Changes that could hide a finding. The pattern is split so that it does not match this file.
config=$(git diff --name-only "$base" "$head" |
  grep -E '(^|/)(\.security-exceptions\.tsv|\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|\.trivyignore(\.yaml)?|trivy\.yaml)$')
marks='no''sem|#[[:space:]]*no''sec|gitleaks'':allow|gosec'':disable'
hidden=$(git diff -U0 "$base" "$head" -- . ':(exclude)*.md' | grep -E '^\+[^+]' | grep -E "$marks")
pipeline=$(git diff --name-only "$base" "$head" | grep -E '^(\.github/|\.claude/|CLAUDE\.md$|scripts/(pr-|install-security))')

show() { sed 's/^/  /; s/\t/ | /g'; }
echo "base $(git rev-parse --short "$base"), head $(git rev-parse --short "$head")"
echo "Already in the base: $(wc -l <"$WORK/base.txt"). Fixed here: $(LC_ALL=C comm -23 "$WORK/base.txt" "$WORK/head.txt" | wc -l). Added here: $(wc -l <"$WORK/new.txt")."
LC_ALL=C comm -12 "$WORK/base.txt" "$WORK/head.txt" | cut -f1,2 | uniq -c | sed 's/\t/ | /g; s/^/  still open:/'
[ -z "$pipeline" ] || { echo "Changes the pipeline itself, so a maintainer must read:"; echo "$pipeline" | show; }

failed=0
[ ! -s "$WORK/new.txt" ] || { echo "New findings:"; show <"$WORK/new.txt"; failed=1; }
[ -z "$config" ] || { echo "Scanner config or accepted risks changed. A maintainer decides:"; echo "$config" | show; failed=1; }
[ -z "$hidden" ] || { echo "New inline suppressions. A maintainer decides:"; echo "$hidden" | show; failed=1; }
[ "$failed" -eq 0 ] || { echo "SECURITY: FAIL"; exit 1; }
echo "SECURITY: PASS"
