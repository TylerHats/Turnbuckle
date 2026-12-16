#!/usr/bin/env bash
set -euo pipefail

if [ "$EUID" -ne 0 ]; then
  echo "Run install.sh as root (sudo ./install.sh)." >&2
  exit 1
fi

echo "=== Turnbuckle Bare-Metal Debian/Ubuntu Installer ==="

apt-get update
apt-get install -y --no-install-recommends curl ca-certificates git build-essential pkg-config libssl-dev wireguard-tools

if ! id -u turnbuckle >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin turnbuckle
fi

INSTALL_DIR="/opt/turnbuckle"
DATA_DIR="/var/lib/turnbuckle"
BRANDING_DIR="/etc/turnbuckle/branding"
mkdir -p "$INSTALL_DIR" "$DATA_DIR" "$BRANDING_DIR"

if ! command -v cargo >/dev/null 2>&1; then
  echo "Installing Rust toolchain..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  export PATH="$HOME/.cargo/bin:$PATH"
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Installing Node.js 22 LTS..."
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
fi

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO_ROOT/web"
npm ci
npm run build

cd "$REPO_ROOT"
cargo build --release -p turnbuckle-server -p turnbuckle-agent

install -m 0755 target/release/turnbuckle-server /usr/local/bin/turnbuckle-server
install -m 0755 target/release/turnbuckle-agent /usr/local/bin/turnbuckle-agent
rm -rf "$INSTALL_DIR/web"
mkdir -p "$INSTALL_DIR/web"
cp -r web/dist "$INSTALL_DIR/web/dist"
cp -rn branding/* "$BRANDING_DIR/" || true

chown -R turnbuckle:turnbuckle "$DATA_DIR" "$BRANDING_DIR" "$INSTALL_DIR"
chmod 0700 "$DATA_DIR"

cat > /etc/systemd/system/turnbuckle-server.service <<EOF
[Unit]
Description=Turnbuckle Enterprise WireGuard Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=turnbuckle
Group=turnbuckle
ExecStart=/usr/local/bin/turnbuckle-server
Environment=TURNBUCKLE_BIND=127.0.0.1
Environment=TURNBUCKLE_PORT=8080
Environment=TURNBUCKLE_DATA_DIR=$DATA_DIR
Environment=TURNBUCKLE_BRANDING_DIR=$BRANDING_DIR
Environment=TURNBUCKLE_WEB_DIR=$INSTALL_DIR/web/dist
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR $BRANDING_DIR
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now turnbuckle-server
echo "Turnbuckle installed and listening on http://127.0.0.1:8080"
