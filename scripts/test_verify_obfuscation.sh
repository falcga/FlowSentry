#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cd "$root"
go test -c -o "$tmp/plain" ./internal/detectors

if ./scripts/verify_obfuscation.sh "$tmp/plain" >/dev/null 2>&1; then
  echo "FAIL: plain binary unexpectedly passed obfuscation check" >&2
  exit 1
fi

echo "OK: plain binary rejected because private-math symbols are visible"
