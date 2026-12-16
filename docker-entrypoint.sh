#!/usr/bin/env bash
set -euo pipefail

mkdir -p /app/data /app/branding
# Seed default Option C branding files into /app/branding if empty
for f in /app/branding-defaults/*; do
  base="$(basename "$f")"
  if [ ! -e "/app/branding/$base" ]; then
    cp "$f" "/app/branding/$base"
  fi
done

if [ "$(id -u)" -eq 0 ]; then
  chown -R 1000:1000 /app/data /app/branding
  exec gosu 1000:1000 "$@"
fi

exec "$@"
