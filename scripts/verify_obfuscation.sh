#!/usr/bin/env bash
set -euo pipefail

bin="${1:-bin/flowsentry}"
if [ ! -f "$bin" ]; then
  echo "verify_obfuscation: binary not found: $bin" >&2
  exit 1
fi

leaks=0
if strings "$bin" | grep -E 'CalcJitter|CalcAsymmetry|CalcFFTPeak|CalcSigmaBytes|flowsentry/private-math' >/dev/null; then
  echo "verify_obfuscation: private-math names leaked in strings" >&2
  leaks=1
fi

if command -v objdump >/dev/null 2>&1; then
  if objdump -t "$bin" 2>/dev/null | grep -E 'CalcJitter|CalcAsymmetry|CalcFFTPeak|CalcSigmaBytes' >/dev/null; then
    echo "verify_obfuscation: private-math symbols leaked in objdump" >&2
    leaks=1
  fi
fi

if command -v go >/dev/null 2>&1; then
  if go tool nm "$bin" 2>/dev/null | grep -E 'CalcJitter|CalcAsymmetry|CalcFFTPeak|CalcSigmaBytes' >/dev/null; then
    echo "verify_obfuscation: private-math symbols leaked in go tool nm" >&2
    leaks=1
  fi
fi

if [ "$leaks" -ne 0 ]; then
  exit 1
fi
echo "verify_obfuscation: OK ($bin)"
