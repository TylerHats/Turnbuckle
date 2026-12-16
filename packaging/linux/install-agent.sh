#!/usr/bin/env bash
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

install -d -m 0755 /usr/local/bin /var/lib/turnbuckle /etc/turnbuckle
if [ -f "./turnbuckle-agent" ]; then
  install -m 0755 ./turnbuckle-agent /usr/local/bin/turnbuckle-agent
fi
if [ -f "./turnbuckle-tray" ]; then
  install -m 0755 ./turnbuckle-tray /usr/local/bin/turnbuckle-tray
fi

if [ -f "./turnbuckle-agent.service" ]; then
  install -m 0644 ./turnbuckle-agent.service /etc/systemd/system/turnbuckle-agent.service
  systemctl daemon-reload
  systemctl enable --now turnbuckle-agent
fi

if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && [ -f "./turnbuckle-tray.desktop" ]; then
  install -d -m 0755 /etc/xdg/autostart
  install -m 0644 ./turnbuckle-tray.desktop /etc/xdg/autostart/turnbuckle-tray.desktop
fi

echo "Turnbuckle Linux endpoint installed cleanly."
