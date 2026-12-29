#!/usr/bin/env bash
set -euo pipefail

if [ -z "${PRIVATE_MATH_REPO:-}" ] || [ -z "${PRIVATE_MATH_TOKEN:-}" ]; then
  echo "ERROR: PRIVATE_MATH_REPO and PRIVATE_MATH_TOKEN secrets are required to inject private-math" >&2
  exit 1
fi

modfile="${GO_MODFILE:-go.mod}"
if [ ! -f "$modfile" ]; then
  echo "ERROR: go.mod not found: $modfile" >&2
  exit 1
fi

repo="$PRIVATE_MATH_REPO"
repo="${repo#https://}"
repo="${repo#http://}"
repo="${repo#ssh://git@}"
repo="${repo#git@}"
repo="${repo%.git}"
repo="${repo/:/\/}"
version="${PRIVATE_MATH_VERSION:-v0.0.0}"

if [ -z "$repo" ] || ! printf '%s' "$repo" | grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$'; then
  echo "ERROR: invalid PRIVATE_MATH_REPO value: $PRIVATE_MATH_REPO" >&2
  exit 1
fi

if [ -n "${GITHUB_ENV:-}" ]; then
  host="${repo%%/*}"
  {
    echo "GOPRIVATE=${host}/*"
    echo "GIT_CONFIG_COUNT=1"
    echo "GIT_CONFIG_KEY_0=url.https://x-access-token:${PRIVATE_MATH_TOKEN}@${host}/.insteadOf"
    echo "GIT_CONFIG_VALUE_0=https://${host}/"
  } >> "$GITHUB_ENV"
fi

go mod edit -modfile="$modfile" \
  -replace="flowsentry/private-math=${repo}@${version}"

echo "private-math replace injected into $modfile"
