#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 piyushppd and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1
#
# Installs the scanners that scripts/pr-security.sh needs, at fixed versions,
# into the given folder. Linux x64 only. On macOS: brew install gitleaks trivy
# semgrep gosec govulncheck jq.
#
#   scripts/install-security-tools.sh [folder]     default: ~/.local/bin
#
# To update, change the version and take the checksum from the release's
# checksums file.
set -euo pipefail
BIN="${1:-$HOME/.local/bin}"
mkdir -p "$BIN"
BIN=$(cd "$BIN" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

release() { # tool url sha256
  curl -sSfL -o "$TMP/$1.tgz" "$2"
  echo "$3  $TMP/$1.tgz" | sha256sum -c --quiet -
  tar -xzf "$TMP/$1.tgz" -C "$BIN" "$1"
}
release gitleaks \
  https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz \
  551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb & a=$!
release trivy \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 & b=$!
# Go checks these against its public checksum database.
(cd "$TMP" && GOBIN="$BIN" go install github.com/securego/gosec/v2/cmd/gosec@v2.31.0 &&
  GOBIN="$BIN" go install golang.org/x/vuln/cmd/govulncheck@v1.11.0) & c=$!
if command -v uv >/dev/null; then
  UV_TOOL_BIN_DIR="$BIN" uv tool install -q --force semgrep==1.190.0
else
  PIPX_BIN_DIR="$BIN" pipx install --force semgrep==1.190.0 >/dev/null
fi
wait "$a"; wait "$b"; wait "$c"
echo "Installed in $BIN. Make sure it is on PATH."
