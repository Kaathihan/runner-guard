#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if command -v runner-guard >/dev/null 2>&1; then
  CLI="runner-guard"
elif [[ -x "$REPO_ROOT/.venv/bin/runner-guard" ]]; then
  CLI="$REPO_ROOT/.venv/bin/runner-guard"
else
  echo "Error: runner-guard not found in PATH or $REPO_ROOT/.venv/bin/runner-guard" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$TMP_DIR"
"$CLI" init-policy --out policy.json
"$CLI" run \
  --policy policy.json \
  --md audit-report.md \
  -- python3 -c "print('clean build')"

echo ""
echo "Generated files in $TMP_DIR:"
ls -lh "$TMP_DIR"
echo ""
echo "Preview of audit-report.md:"
head -n 25 "$TMP_DIR/audit-report.md"
