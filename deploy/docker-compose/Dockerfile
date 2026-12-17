# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo build --release --bin control-plane --bin proxy --bin proxyctl && \
    mkdir -p /out && \
    cp /app/target/release/control-plane /app/target/release/proxy /app/target/release/proxyctl /out/

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/control-plane /usr/local/bin/control-plane
COPY --from=builder /out/proxy /usr/local/bin/proxy
COPY --from=builder /out/proxyctl /usr/local/bin/proxyctl

WORKDIR /data
