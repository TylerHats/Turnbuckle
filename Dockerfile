# Stage 1: Build Web SPA
FROM --platform=$BUILDPLATFORM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS web-builder
WORKDIR /build/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# Stage 2: Build Rust Control Plane (native cross-compile on BUILDPLATFORM — avoids slow QEMU emulation)
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS rust-builder
ARG TARGETARCH
WORKDIR /build
RUN if [ "$TARGETARCH" = "arm64" ]; then \
      dpkg --add-architecture arm64 && \
      apt-get update && apt-get install -y --no-install-recommends \
        pkg-config gcc-aarch64-linux-gnu libc6-dev-arm64-cross libssl-dev:arm64; \
    else \
      apt-get update && apt-get install -y --no-install-recommends \
        pkg-config libssl-dev; \
    fi && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY branding/ ./branding/
COPY crates/ ./crates/
RUN if [ "$TARGETARCH" = "arm64" ]; then \
      rustup target add aarch64-unknown-linux-gnu && \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      PKG_CONFIG_ALLOW_CROSS=1 \
      PKG_CONFIG_PATH=/usr/lib/aarch64-linux-gnu/pkgconfig \
      AARCH64_UNKNOWN_LINUX_GNU_OPENSSL_LIB_DIR=/usr/lib/aarch64-linux-gnu \
      AARCH64_UNKNOWN_LINUX_GNU_OPENSSL_INCLUDE_DIR=/usr/include \
      cargo build --release --target aarch64-unknown-linux-gnu -p turnbuckle-server && \
      cp target/aarch64-unknown-linux-gnu/release/turnbuckle-server /build/turnbuckle-server; \
    else \
      cargo build --release -p turnbuckle-server && \
      cp target/release/turnbuckle-server /build/turnbuckle-server; \
    fi

# Stage 3: Hardened Runtime Image
FROM debian:trixie-slim
ARG TURNBUCKLE_GIT_COMMIT=dev
LABEL org.opencontainers.image.source="https://github.com/TylerHats/Turnbuckle" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.revision="${TURNBUCKLE_GIT_COMMIT}"

RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends \
      ca-certificates curl gosu postgresql-client tini wireguard-tools \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 1000 turnbuckle \
    && useradd -u 1000 -g 1000 -m -s /usr/sbin/nologin turnbuckle

WORKDIR /app
COPY --from=rust-builder /build/turnbuckle-server /usr/local/bin/turnbuckle-server
COPY --from=web-builder /build/web/dist /app/web/dist
COPY branding/ /app/branding-defaults/
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /app/data /app/branding \
    && chown -R 1000:1000 /app

ENV TURNBUCKLE_BIND=0.0.0.0 \
    TURNBUCKLE_PORT=8080 \
    TURNBUCKLE_DATA_DIR=/app/data \
    TURNBUCKLE_BRANDING_DIR=/app/branding \
    TURNBUCKLE_WEB_DIR=/app/web/dist

EXPOSE 8080/tcp 3478/udp 3478/tcp 5349/tcp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/api/health || exit 1

VOLUME ["/app/data", "/app/branding"]
ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/turnbuckle-server"]
