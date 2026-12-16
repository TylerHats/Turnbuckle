#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0}"
BIN_DIR="${2:-target/release}"
OUT_DIR="${3:-dist-linux}"

if ! command -v rpmbuild >/dev/null 2>&1; then
  echo "rpmbuild not installed; skipping RPM package generation." >&2
  exit 1
fi

TOPDIR="$(mktemp -d)"
trap 'rm -rf "$TOPDIR"' EXIT
mkdir -p "$TOPDIR"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$OUT_DIR"

cp "$BIN_DIR/turnbuckle-agent" "$BIN_DIR/turnbuckle-tray" \
   packaging/linux/turnbuckle-agent.service packaging/linux/turnbuckle-tray.desktop \
   "$TOPDIR/SOURCES/"
cp packaging/linux/turnbuckle-agent.spec "$TOPDIR/SPECS/"

rpmbuild -bb --define "_topdir $TOPDIR" --define "_tb_version $VERSION" "$TOPDIR/SPECS/turnbuckle-agent.spec"
find "$TOPDIR/RPMS" -name '*.rpm' -exec cp {} "$OUT_DIR/" \;
