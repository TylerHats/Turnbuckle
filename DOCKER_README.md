# Turnbuckle Docker Deployment

Multi-architecture images (`linux/amd64` + `linux/arm64`) are published at:
- **Docker Hub**: [`tylerhats/turnbuckle`](https://hub.docker.com/r/tylerhats/turnbuckle)
- **GitHub Container Registry**: `ghcr.io/tylerhats/turnbuckle`

## Quick Start

```bash
docker compose up -d
```

Compose pulls `tylerhats/turnbuckle:latest`. From a checkout of this repo, build that tag first:

```bash
docker build -t tylerhats/turnbuckle:latest .
docker compose up -d
```

Then point your reverse proxy (Nginx, Caddy, Traefik) to `127.0.0.1:8080` and open your configured HTTPS URL to complete the OOBE setup wizard (including live Reverse Proxy & STUN/STUNS/TURN/TURNS self-tests).

Published port `127.0.0.1:8080` does not make the in-container peer `127.0.0.1`. Docker presents the bridge gateway. The wizard self-test shows that address. Put that single address in `trusted_proxies` before relying on `X-Forwarded-For` or `X-Forwarded-Proto`. Trusting `172.16.0.0/12` lets every host in that range spoof the client IP.

## Ports

| Port | Protocol | Purpose |
| :--- | :--- | :--- |
| `8080` | TCP | Control Plane HTTP API, Web UI, `/ws/agent`, and DERP-style `/ws/relay` (bind `127.0.0.1` behind reverse proxy) |
| `3478` | UDP/TCP | Built-in STUN & TURN relay (customizable in OOBE / Admin Settings) |
| `5349` | TCP | Built-in TLS STUNS & TURNS relay (customizable in OOBE / Admin Settings) |

## Volumes & Non-Root Security

`docker-entrypoint.sh` seeds default branding into `/app/branding`, aligns permissions on `/app/data` and `/app/branding`, and drops privileges to `turnbuckle` (`UID 1000` / `GID 1000`).
