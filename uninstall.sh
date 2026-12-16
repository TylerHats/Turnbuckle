#!/usr/bin/env bash
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "Run uninstall.sh as root (sudo ./uninstall.sh)." >&2
  exit 1
fi

systemctl disable --now turnbuckle-server 2>/dev/null || true
rm -f /etc/systemd/system/turnbuckle-server.service
systemctl daemon-reload
rm -f /usr/local/bin/turnbuckle-server /usr/local/bin/turnbuckle-agent
rm -rf /opt/turnbuckle

read -r -p "Purge database, vault keys, backups, and branding in /var/lib/turnbuckle and /etc/turnbuckle? [y/N] " reply
if [[ "${reply:-n}" =~ ^[Yy]$ ]]; then
  rm -rf /var/lib/turnbuckle /etc/turnbuckle
  userdel turnbuckle 2>/dev/null || true
  echo "Purged all Turnbuckle data."
fi

echo "Turnbuckle uninstalled cleanly."
