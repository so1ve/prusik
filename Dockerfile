# syntax=docker/dockerfile:1

# Multi-stage distroless images for `prusik-server` (default target `server`)
# and `prusik-ssh-gateway` (`--target ssh-gateway`).
# Build from repo root:
#   docker build -t prusik .
#   docker build --target ssh-gateway -t prusik-ssh-gateway .

ARG RUST_IMAGE=rustlang/rust:nightly-bookworm-slim
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${RUST_IMAGE} AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY sql ./sql

FROM builder AS builder-ssh-gateway
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin prusik-ssh-gateway \
    && install -Dm755 /src/target/release/prusik-ssh-gateway /out/prusik-ssh-gateway

FROM ${RUNTIME_IMAGE} AS ssh-gateway
COPY --from=builder-ssh-gateway /out/prusik-ssh-gateway /usr/local/bin/prusik-ssh-gateway

USER nonroot
WORKDIR /tmp
ENV PRUSIK_SSH_LISTEN=0.0.0.0:2222 \
    PRUSIK_PLC_URL=https://plc.directory \
    PRUSIK_LOG_JSON=true
EXPOSE 2222 8080
ENTRYPOINT ["/usr/local/bin/prusik-ssh-gateway"]

FROM builder AS builder-server
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin prusik-server \
    && install -Dm755 /src/target/release/prusik-server /out/prusik-server \
    && mkdir -p /data \
    && chown 65532:65532 /data

FROM ${RUNTIME_IMAGE} AS server
COPY --from=builder-server /out/prusik-server /usr/local/bin/prusik-server
COPY --from=builder-server --chown=65532:65532 /data /data

USER nonroot
WORKDIR /tmp
ENV PRUSIK_LISTEN=0.0.0.0:8080 \
    PRUSIK_DATA_DIR=/tmp/prusik-data \
    PRUSIK_LOG_JSON=true \
    PRUSIK_S3_REGION=auto
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/prusik-server"]
