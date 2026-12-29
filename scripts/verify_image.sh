#!/usr/bin/env bash
set -euo pipefail

image="${1:-flowsentry:5.2.0}"
max_mb="${MAX_IMAGE_MB:-20}"

size_bytes="$(docker image inspect --format '{{.Size}}' "$image")"
max_bytes=$((max_mb * 1024 * 1024))
if [ "$size_bytes" -ge "$max_bytes" ]; then
  echo "verify_image: FAIL: image size ${size_bytes} bytes >= ${max_mb} MiB" >&2
  exit 1
fi

cid="$(docker create "$image")"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true' EXIT
listing="$(docker export "$cid" | tar -tf -)"

for required in flowsentry etc/ssl/certs/ca-certificates.crt etc/flowsentry/config.yaml; do
  if ! printf '%s\n' "$listing" | grep -qx "$required"; then
    echo "verify_image: FAIL: missing /$required in image" >&2
    exit 1
  fi
done

if printf '%s\n' "$listing" | grep -Eq '^(bin/(sh|bash|ash|dash|zsh)|busybox)$'; then
  echo "verify_image: FAIL: shell found inside image" >&2
  exit 1
fi

for shell in /bin/sh /bin/bash; do
  if docker run --rm --entrypoint "$shell" "$image" -c 'exit 0' >/dev/null 2>&1; then
    echo "verify_image: FAIL: $shell is runnable inside image" >&2
    exit 1
  fi
done

size_mb="$(awk -v b="$size_bytes" 'BEGIN { printf "%.2f", b / 1048576 }')"
echo "verify_image: OK ($image: ${size_mb} MiB < ${max_mb} MiB, no shell, config and CA present)"
