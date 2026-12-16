#!/usr/bin/env bash
set -euo pipefail

APP_VERSION="${1:-0.1.0}"
OUT_DIR="${2:-dist-macos}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/usr/local/bin" "$STAGE/Library/LaunchDaemons"
cp target/universal-apple-darwin/release/turnbuckle-agent "$STAGE/usr/local/bin/turnbuckle-agent"
cp target/universal-apple-darwin/release/turnbuckle-tray "$STAGE/usr/local/bin/turnbuckle-tray"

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

mkdir -p "$OUT_DIR"
pkgbuild --root "$STAGE" --identifier io.turnbuckle.agent --version "$APP_VERSION" "$OUT_DIR/Turnbuckle-${APP_VERSION}-universal.pkg"
