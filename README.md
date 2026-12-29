# Turnbuckle

<p align="center">
  <img src="branding/logo.png" alt="Turnbuckle Logo" width="220" />
</p>

<p align="center">
  <strong>Self-Hosted, Multi-Tenant Enterprise WireGuard® VPN &amp; Zero-Trust Access Control Plane</strong><br/>
  Built from the ground up in Rust &amp; React for MSPs, IT teams, and privacy-first organizations — zero Headscale or third-party mesh dependencies.
</p>

<p align="center">
  <a href="https://github.com/TylerHats/Turnbuckle/releases/latest"><img src="https://img.shields.io/github/v/release/TylerHats/Turnbuckle?style=flat-square&labelColor=11161F&label=Release&color=2563EB&logo=github" alt="Latest release" /></a>
  <a href="https://github.com/TylerHats/Turnbuckle/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/TylerHats/Turnbuckle/ci.yml?branch=main&style=flat-square&labelColor=11161F&label=Build&logo=github" alt="Build status" /></a>
  <a href="https://hub.docker.com/r/tylerhats/turnbuckle"><img src="https://img.shields.io/docker/pulls/tylerhats/turnbuckle?style=flat-square&labelColor=11161F&label=Docker%20pulls&color=0EA5E9&logo=docker" alt="Docker Hub pulls" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/TylerHats/Turnbuckle?style=flat-square&labelColor=11161F&label=License&color=2DD4BF" alt="License" /></a>
  <img src="https://img.shields.io/badge/Backend-Rust%20%7C%20Axum%20%2B%20SQLx-0EA5E9?style=flat-square&labelColor=11161F&logo=rust" alt="Rust Axum" />
</p>

---

## 📖 Detailed Documentation (GitHub Wiki)

All deep architectural guides, reverse proxy examples, Authentik OIDC tutorials, and operational walkthroughs live in the [**GitHub Wiki**](https://github.com/TylerHats/Turnbuckle/wiki):

*   [**Installation & Setup**](https://github.com/TylerHats/Turnbuckle/wiki/Installation-and-Setup) — Bare-metal Debian/Ubuntu `systemd` deployment, multi-arch Docker Compose (`linux/amd64` & `linux/arm64`), Nginx/Caddy/Traefik reverse proxy setups, OOBE self-tests, and customizable STUN/STUNS/TURN/TURNS ports.
*   [**Architecture & Security**](https://github.com/TylerHats/Turnbuckle/wiki/Architecture-and-Security) — Native control plane, HKDF/AES-256-GCM SecretVault, Argon2id, CSRF/CSP hardening, Local + TOTP + Passkeys/Hardware Keys + Authentik OIDC SSO, 35-permission RBAC, and HMAC-SHA256 hash-chained audit logs + SIEM.
*   [**Multi-Tenancy, Bridging & Enterprise Modules**](https://github.com/TylerHats/Turnbuckle/wiki/Multi-Tenancy-Bridging-and-Modules) — Isolated `100.64.0.0/10` tenant CIDRs, Tray Tenant Switcher, temporary/permanent Cross-Tenant Bridges, and all 10 toggleable per-tenant modules.
*   [**Endpoints, Public Downloads & Tray App**](https://github.com/TylerHats/Turnbuckle/wiki/Endpoints-Downloads-and-Tray) — Public `/download` anti-abuse safety nets (ALTCHA PoW, Turnstile, PIN, rate limits), Generic vs. Pre-Keyed User/Floating-Slot installers, Headless auto-detection & CLI, White-Labeled Windows/Linux/macOS trays, and Rolling-Window session re-authentication.
*   [**Networking, Smart DNS, Escape & Exit Nodes**](https://github.com/TylerHats/Turnbuckle/wiki/Networking-DNS-Escape-and-Exit-Nodes) — Smart/Conditional DNS, local subnet/adapter auto-bypass, Trusted-Network Auto-Pause, Kill Switch, HA Escape Endpoints, Exit Nodes, Twingate-style FQDN resources, and Built-in vs. External Coturn relays.
*   [**Operations, Code Signing, Backups & Updates**](https://github.com/TylerHats/Turnbuckle/wiki/Operations-Signing-Backups-and-Updates) — EV Windows Code Signing API integration, System SMTP mailer, AES-256-GCM encrypted backups & restore, Stable vs. Alpha self-updater, and REST/WSS API reference.

---

## 🛠️ High-Level System Architecture

```mermaid
flowchart TD
    UI["Glassmorphic React 19 SPA<br/>(OOBE, Self-Service, Tenant Console, System Admin, /download)"] -->|HTTPS + CSRF + HttpOnly Cookie| API["Turnbuckle Control Plane (Rust / Axum)"]
    IdP["Identity Providers<br/>(Local Argon2id + TOTP + Passkeys / Authentik OIDC PKCE)"] <-->|Auth & Group Sync| API
    Agent["Endpoint Agents & White-Labeled Trays<br/>(Windows, Linux, macOS + Headless CLI)"] <-->|"WSS /ws/agent & HTTPS Sync"| API
    Agent <-->|"Direct WireGuard UDP / STUN / TURN / WSS /ws/relay"| Relay["Built-in STUN/STUNS/TURN/TURNS & WSS Relay<br/>(or External Coturn)"]
    Escape["HA Escape Endpoints & Exit Nodes<br/>(Subnet Routers, FQDN Connectors, Internet Redirect)"] <-->|Encrypted WireGuard Mesh| Agent
    API --> DB[("SQLite (WAL Mode) or PostgreSQL")]
    API --> Vault[("HKDF + AES-256-GCM Vault & Hash-Chained Audit")]
    API -->|Multipart POST /sign + PKCS#7 Check| Signer["Windows EV Code Signing API"]
    API -->|SMTP / JSON / CEF / Slack / Teams| Alerts["Email & SIEM Alerts"]
```

---

## ✨ Key Capabilities

| Area | Highlights |
| :--- | :--- |
| **Native Multi-Tenant WireGuard** | 100% native control plane with isolated per-tenant CIDRs (`100.64.0.0/10`), **Tray Tenant Switcher** for MSPs/multi-tenant users, and **System Admin Cross-Tenant Bridges** (temporary TTL or permanent, device or tenant scope, port-filtered & audited). |
| **Hardened Auth & Flexible Sessions** | Local Argon2id + RFC 6238 TOTP + WebAuthn **Passkeys & Hardware Keys** + **Authentik-ready OIDC (`S256` PKCE)** + **Admin Step-Up MFA modal** + SMTP password resets. Per-tenant session re-auth supports **Always-On (Tailscale mode)**, **Fixed Lifetime**, or **Rolling Inactivity Window** plus scheduled WireGuard key rotation & floating slot TTL cleanup. |
| **Zero-Trust, Telemetry & Adoption** | Tokenless enrollment **disabled by default** (`allow_tokenless_enrollment=false`); enroll via admin pre-keyed tokens, floating slots, or user **Self-Service Adoption Tokens**. Live WireGuard telemetry (`wg show dump`: Rx/Tx bytes, handshake age, transport mode, RTT), static peer ACL enforcement, and full **Visual + YAML/JSON** policy editors (ACLs, Posture, DNS, Roles, SIEM). |
| **Public & Pre-Keyed Downloads** | Public `/download` portal serves generic zero-tenant branded installers guarded by sliding-window rate limits, concurrent stream caps, IP allow/blocklist, self-hosted **ALTCHA SHA-256 Proof-of-Work**, optional Cloudflare Turnstile, and Download Access PIN. |
| **Built-in STUN / STUNS / TURN / TURNS & WSS Relay** | Integrated UDP/TCP/TLS STUN/TURN servers with customizable ports synced automatically to agents over HTTPS, plus DERP-style `/ws/relay` over port `443` behind any reverse proxy — or toggle off server-wide to point at external Coturn. |
| **Enterprise Zero-Trust & Networking Modules** | Toggleable per tenant: **Zero-Trust Micro-Segmentation ACLs** vs. flat Standard VPN, **Twingate-style FQDN/App Resources**, **HA Escape Endpoint Failover**, **Exit Nodes**, **Device Posture Checks** (Windows build, macOS/Linux kernel/agent min versions, disk encryption, firewall, MDM), **Smart/Conditional DNS**, **JIT Temporary Access**, **Standard WireGuard Export**, and **Hash-Chained Audit + SIEM**. |
| **White-Label Branding, Dynamic Tray & Packaging** | Customize app name, palette, theme mode, and personalized per-user **Tray Menu Layout (`tray_design`)** — mirrored live over WSS to native **Windows (`.exe`/MSI/Inno)**, **Linux (`.deb`/`.rpm`/GNOME/KDE SNI)**, and **macOS (Universal `.pkg` + Apple Sign/Notarize)** trays with native OS notifications. |
| **HA Cluster, Backups & Self-Updater** | First-boot **OOBE Setup Token (`X-Oobe-Token`)** wizard with proxy & relay self-tests, **Multi-Node HA Control-Plane Bus** (PostgreSQL `LISTEN/NOTIFY` & Redis Pub/Sub), **Real PostgreSQL `pg_dump`/`pg_restore`** + **AES-256-GCM encrypted backups** with **S3/SFTP off-box sync & archive verification**, **Windows EV Code Signing API**, and **Stable vs. Alpha** updater. |

---

## ⚡ Quick Start

### Option 1: Docker Compose (Recommended)

Multi-architecture images (`linux/amd64` + `linux/arm64`) are published on Docker Hub as [`tylerhats/turnbuckle`](https://hub.docker.com/r/tylerhats/turnbuckle) and `ghcr.io/tylerhats/turnbuckle`.

```bash
curl -fsSLO https://raw.githubusercontent.com/TylerHats/Turnbuckle/main/docker-compose.yml
docker compose up -d
```

`docker-compose.yml` pulls the published `tylerhats/turnbuckle:latest` image. From a git checkout, build that tag first before starting Compose:

```bash
docker build -t tylerhats/turnbuckle:latest .
docker compose up -d
```

Point your reverse proxy (Nginx, Caddy, or Traefik) to `127.0.0.1:8080` and visit your HTTPS URL to run the interactive **OOBE Setup Wizard**. `X-Forwarded-*` headers are honored only when the TCP peer is listed in `trusted_proxies` (in Docker bridge mode that peer is the bridge gateway such as `172.17.0.1`, not `127.0.0.1`; the setup self-test prints the detected peer address).

The control plane requires Rust 1.85+ and OpenSSL development headers (`pkg-config`, `libssl-dev`); `install.sh` installs missing build dependencies automatically.

### Option 2: Bare-Metal Debian / Ubuntu (`systemd`)

```bash
git clone https://github.com/TylerHats/Turnbuckle.git
cd Turnbuckle
sudo ./install.sh
```

`install.sh` builds the Web SPA and release binaries, configures a hardened non-root `turnbuckle` system user (`ProtectSystem=strict`, `UMask=0077`), and starts `turnbuckle-server.service` on `127.0.0.1:8080`.

---

## 📸 Interface & Cross-Platform Tray Tour

Turnbuckle ships a white-label web control plane paired with native Windows, Linux, and macOS tray agents that dynamically inherit branding, colors, theme mode, and custom STUN/TURN/WSS ports over HTTPS.

### First-Run OOBE, Downloads & Authentication

| Guided OOBE & Proxy Self-Test | Public Downloads (OS Auto-Detected + Steps) |
| :---: | :---: |
| ![Turnbuckle OOBE Wizard](docs/screenshots/ui-oobe.png) | ![Turnbuckle Public Downloads](docs/screenshots/ui-downloads-detected.png) |

### Tenant Self-Service, Console & System Administration

| User Self-Service & Passkeys/MFA | Tenant Zero-Trust Modules & Devices | System Admin & Encrypted Backups |
| :---: | :---: | :---: |
| ![User Self-Service](docs/screenshots/ui-self-service.png) | ![Tenant Console](docs/screenshots/ui-tenant.png) | ![System Admin](docs/screenshots/ui-admin.png) |

### OIDC Single Sign-On (Tested End-to-End with Authentik)

> See the step-by-step [OIDC SSO & Authentik Guide](https://github.com/TylerHats/Turnbuckle/wiki/OIDC-SSO-and-Authentik) in the Wiki for full provider, group-mapping, and device-approval setup.

| Turnbuckle SSO Login | Authentik Group Mapping Config | Device Sign-In Handoff |
| :---: | :---: | :---: |
| ![Turnbuckle Authentik Login](docs/screenshots/sso-login.png) | ![Authentik OIDC Configuration](docs/screenshots/sso-authentik-config.png) | ![Authentik Device Auth Approval](docs/screenshots/sso-device-auth.png) |

### Native Desktop Tray Agents (Windows 11, Ubuntu GNOME, macOS Sonoma)

| Windows 11 System Tray | Ubuntu 24.04 GNOME Indicator | macOS Sonoma Menu Bar |
| :---: | :---: | :---: |
| ![Windows 11 Tray](docs/screenshots/tray-windows.png) | ![Ubuntu 24.04 Tray](docs/screenshots/tray-ubuntu.png) | ![macOS Sonoma Tray](docs/screenshots/tray-macos.png) |

---

## ⚙️ Environment Variables & Secrets

| Variable | Default | Description |
| :--- | :--- | :--- |
| `TURNBUCKLE_BIND` | `127.0.0.1` (`0.0.0.0` in Docker container) | Bind address for HTTP/WS server. Bare metal defaults to loopback `127.0.0.1` behind a reverse proxy. |
| `TURNBUCKLE_PORT` | `8080` | Control plane HTTP + `/ws/agent` + `/ws/relay` port. |
| `DATABASE_URL` | `sqlite://<DATA_DIR>/turnbuckle.db` | Database connection URL (`sqlite://...` WAL mode or `postgres://...`). |
| `TURNBUCKLE_DATA_DIR` | `./data` (`/app/data` in Docker) | Persistent database, `.vault-key.json`, `.oobe-bootstrap-token`, encrypted backups, and agent slots. |
| `TURNBUCKLE_BRANDING_DIR` | `./branding` | Brand logo, favicons, and generated Light/Dark tray icons. |
| `TURNBUCKLE_MASTER_KEY` / `TURNBUCKLE_MASTER_KEY_FILE` | Auto-generated `0600` `.vault-key.json` | 32-byte hex/base64 master key or passphrase (derived via **Argon2id** `64 MiB` KDF) for HKDF subkeys, AES-256-GCM secret vault, and backup encryption. |
| `TURNBUCKLE_OOBE_TOKEN` | Auto-generated on first boot | Optional explicit first-boot setup token (`X-Oobe-Token`) required to run `/api/oobe/*` before initial setup completes (auto-generated into `<DATA_DIR>/.oobe-bootstrap-token` and printed to server logs when unset). |
| `TURNBUCKLE_HA_MODE` | `standalone` | Multi-node HA control-plane bus: `standalone`, `postgres` (`LISTEN/NOTIFY`), or `redis` (`TURNBUCKLE_REDIS_URL`). |
| `TURNBUCKLE_REDIS_URL` | *(optional)* | Redis connection URI when `TURNBUCKLE_HA_MODE=redis`. |
| `TURNBUCKLE_METRICS_TOKEN` | *(optional)* | Bearer token allowing remote Prometheus scrapes of `/metrics` (loopback `127.0.0.1`/`::1` allowed by default). |

---

## 🧹 Clean Uninstallation

```bash
sudo ./uninstall.sh
```

Stops and removes `turnbuckle-server.service`, binaries, and `/opt/turnbuckle`, with an interactive prompt before purging `/var/lib/turnbuckle` and `/etc/turnbuckle`.

---

## License

Copyright (C) 2026 Tyler Hatfield.

Released under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

---

### How this project is built:
_I'm not a classically trained developer. I'm more of a project architect and manager. I work with several AI agents to build out code bases, fix bugs and maintain my projects. I take great care in their design, testing and hardening, though my lack of a traditional software background may show from time to time, so I appreciate all feedback! Everything I post in issues, PRs, emails or chat messages is written directly by me, never an agent._
