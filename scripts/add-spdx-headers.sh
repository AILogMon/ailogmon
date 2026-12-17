#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 [LICENSOR LEGAL NAME] and AILogMon contributors
# SPDX-License-Identifier: BUSL-1.1
#
# Adds SPDX headers to tracked source files that lack one.
# Uses the REUSE tool (https://reuse.software): pip install reuse
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
HOLDER="[LICENSOR LEGAL NAME] and AILogMon contributors"
LICENSES=(--license "BUSL-1.1")
git ls-files -z -- '*.py' '*.go' '*.rs' '*.ts' '*.tsx' '*.js' '*.jsx' '*.java' '*.sh' '*.yml' '*.yaml' '*.toml' '*.proto' '*.sql' \
  | xargs -0 -r grep -L 'SPDX-License-Identifier' -- \
  | while read -r f; do
      reuse annotate --copyright "$HOLDER" --year 2026 "${LICENSES[@]}" --skip-unrecognised "$f"
    done
echo "Done. Review with: git diff --stat && reuse lint"
