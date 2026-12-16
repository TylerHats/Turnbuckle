#!/usr/bin/env bash
set -euo pipefail

APP_VERSION="${1:-0.1.0}"
OUT_DIR="${2:-dist-macos}"
STAGE="$(mktemp -d)"
SCRIPTS_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE" "$SCRIPTS_DIR"' EXIT

mkdir -p "$STAGE/usr/local/bin" "$STAGE/Library/LaunchDaemons" "$STAGE/Library/LaunchAgents"
cp target/universal-apple-darwin/release/turnbuckle-agent "$STAGE/usr/local/bin/turnbuckle-agent"
cp target/universal-apple-darwin/release/turnbuckle-tray "$STAGE/usr/local/bin/turnbuckle-tray"

if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp --sign "$APPLE_SIGNING_IDENTITY" \
    "$STAGE/usr/local/bin/turnbuckle-agent" "$STAGE/usr/local/bin/turnbuckle-tray"
fi

cat > "$STAGE/Library/LaunchDaemons/io.turnbuckle.agent.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.turnbuckle.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/turnbuckle-agent</string>
    <string>service</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF

cat > "$STAGE/Library/LaunchAgents/io.turnbuckle.tray.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>io.turnbuckle.tray</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/turnbuckle-tray</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
EOF

cat > "$SCRIPTS_DIR/postinstall" <<'EOF'
#!/usr/bin/env bash
set -e
launchctl bootout system/io.turnbuckle.agent >/dev/null 2>&1 || true
launchctl bootstrap system /Library/LaunchDaemons/io.turnbuckle.agent.plist >/dev/null 2>&1 || true
EOF
chmod 0755 "$SCRIPTS_DIR/postinstall"

mkdir -p "$OUT_DIR"
RAW_PKG="$OUT_DIR/Turnbuckle-${APP_VERSION}-universal-unsigned.pkg"
FINAL_PKG="$OUT_DIR/Turnbuckle-${APP_VERSION}-universal.pkg"

if [ -n "${APPLE_INSTALLER_IDENTITY:-}" ]; then
  pkgbuild --root "$STAGE" --scripts "$SCRIPTS_DIR" --identifier io.turnbuckle.agent --version "$APP_VERSION" "$RAW_PKG"
  productsign --sign "$APPLE_INSTALLER_IDENTITY" --timestamp "$RAW_PKG" "$FINAL_PKG"
  rm -f "$RAW_PKG"
else
  pkgbuild --root "$STAGE" --scripts "$SCRIPTS_DIR" --identifier io.turnbuckle.agent --version "$APP_VERSION" "$FINAL_PKG"
fi

if [ -n "${APPLE_NOTARY_APPLE_ID:-}" ] && [ -n "${APPLE_NOTARY_TEAM_ID:-}" ] && [ -n "${APPLE_NOTARY_PASSWORD:-}" ]; then
  xcrun notarytool submit "$FINAL_PKG" \
    --apple-id "$APPLE_NOTARY_APPLE_ID" \
    --team-id "$APPLE_NOTARY_TEAM_ID" \
    --password "$APPLE_NOTARY_PASSWORD" \
    --wait
  xcrun stapler staple "$FINAL_PKG"
fi
