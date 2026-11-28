# Stage 1: Build binary Rust độc lập (không cần Node.js)
FROM rust:1-slim-bookworm AS builder

WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release --bin muse-gateway --bin muse-license-server

# Stage 2: Lấy binary cloudflared chính thức (phiên bản cố định)
FROM cloudflare/cloudflared:2024.12.2 AS cloudflared

# Stage 3: Runtime image tối ưu cho Render Web Service
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    chromium \
    fonts-liberation \
    fonts-noto-core \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libx11-xcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    xdg-utils \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/muse-gateway /usr/local/bin/muse-gateway
COPY --from=builder /build/target/release/muse-license-server /usr/local/bin/muse-license-server
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared

RUN useradd -m -u 10001 museuser \
    && mkdir -p /app/data/media \
    && chown -R museuser:museuser /app/data

WORKDIR /app
USER museuser

ENV HOSTNAME=0.0.0.0 \
    PORT=10000 \
    MUSE_DATA_DIR=/app/data \
    MUSE_CHROME_PATH=/usr/bin/chromium \
    CLOUDFLARED_PATH=/usr/local/bin/cloudflared \
    MUSE_TUNNEL_AUTO_START=1 \
    RUST_LOG=muse_gateway=info,tower_http=info

EXPOSE 10000

ENTRYPOINT ["/usr/local/bin/muse-gateway"]
