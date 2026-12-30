# syntax=docker/dockerfile:1

# Multi-stage distroless image for the unified `prusik` binary
# (`serve`, `compute`, `ssh-gateway`, `admin`).
# Build from repo root:
#   docker build -t prusik .

ARG RUST_IMAGE=rustlang/rust:nightly-bookworm-slim
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot

FROM ${RUST_IMAGE} AS builder
WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY sql ./sql

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin prusik \
    && install -Dm755 /src/target/release/prusik /out/prusik \
    && mkdir -p /data \
    && chown 65532:65532 /data

FROM ${RUNTIME_IMAGE}
COPY --from=builder /out/prusik /usr/local/bin/prusik
COPY --from=builder --chown=65532:65532 /data /data

USER nonroot
WORKDIR /tmp
ENV PRUSIK_LISTEN=0.0.0.0:8080 \
    PRUSIK_DATA_DIR=/tmp/prusik-data \
    PRUSIK_LOG_JSON=true \
    PRUSIK_S3_REGION=auto
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/prusik"]
CMD ["serve"]
