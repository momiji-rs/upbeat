# syntax=docker/dockerfile:1

FROM rust:1.89-bookworm AS builder
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends cmake pkg-config && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --bin upbeat

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home upbeat \
    && mkdir -p /data /etc/upbeat \
    && chown -R upbeat:upbeat /data /etc/upbeat

COPY --from=builder /app/target/release/upbeat /usr/local/bin/upbeat

USER upbeat
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/upbeat"]
CMD ["daemon", "--config", "/etc/upbeat/upbeat.toml", "--listen", "0.0.0.0:8080"]
