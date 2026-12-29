#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Tyler Hatfield
set -euo pipefail

VERSION="${1:-1.1.0}"
ARCH="${2:-amd64}" # amd64 | arm64
BIN_DIR="${3:-target/release}"
OUT_DIR="${4:-dist-linux}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/local/bin" \
         "$STAGE/lib/systemd/system" \
         "$STAGE/etc/xdg/autostart"

install -m 0755 "$BIN_DIR/turnbuckle-agent" "$STAGE/usr/local/bin/turnbuckle-agent"
install -m 0755 "$BIN_DIR/turnbuckle-tray" "$STAGE/usr/local/bin/turnbuckle-tray"
install -m 0644 packaging/linux/turnbuckle-agent.service "$STAGE/lib/systemd/system/turnbuckle-agent.service"
install -m 0644 packaging/linux/turnbuckle-tray.desktop "$STAGE/etc/xdg/autostart/turnbuckle-tray.desktop"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: turnbuckle-agent
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Maintainer: Turnbuckle Project <security@turnbuckle.io>
Depends: wireguard-tools, iproute2
Description: Turnbuckle Multi-Tenant Enterprise WireGuard VPN Agent & Tray
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/usr/bin/env bash
set -e
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable --now turnbuckle-agent.service >/dev/null 2>&1 || true
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/usr/bin/env bash
set -e
systemctl disable --now turnbuckle-agent.service >/dev/null 2>&1 || true
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

mkdir -p "$OUT_DIR"
dpkg-deb --build --root-owner-group "$STAGE" "$OUT_DIR/turnbuckle-agent_${VERSION}_${ARCH}.deb"
echo "Built $OUT_DIR/turnbuckle-agent_${VERSION}_${ARCH}.deb"
