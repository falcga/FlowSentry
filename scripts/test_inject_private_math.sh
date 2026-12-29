#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cp "$root/go.mod" "$tmp/go.mod"

if env -u PRIVATE_MATH_REPO -u PRIVATE_MATH_TOKEN GO_MODFILE="$tmp/go.mod" \
  "$root/scripts/inject_private_math.sh" >/dev/null 2>&1; then
  echo "FAIL: missing secrets should fail injection" >&2
  exit 1
fi

if PRIVATE_MATH_REPO="https://github.com/example/private-math.git" \
PRIVATE_MATH_TOKEN="test-token" \
GO_MODFILE="$tmp/go.mod" \
  "$root/scripts/inject_private_math.sh" >/dev/null; then
  :
else
  echo "FAIL: valid secrets should inject replace" >&2
  exit 1
fi

if ! grep -q 'replace flowsentry/private-math => github.com/example/private-math v0.0.0' "$tmp/go.mod"; then
  echo "FAIL: replace directive was not injected" >&2
  cat "$tmp/go.mod" >&2
  exit 1
fi

echo "OK: missing secret fails, valid secret injects replace into go.mod"
