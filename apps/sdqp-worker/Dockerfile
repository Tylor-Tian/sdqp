FROM rust:1-slim-bookworm AS builder

ARG RUSTUP_DIST_SERVER=https://static.rust-lang.org
ARG RUSTUP_UPDATE_ROOT=https://static.rust-lang.org/rustup

ENV RUSTUP_DIST_SERVER=${RUSTUP_DIST_SERVER} \
    RUSTUP_UPDATE_ROOT=${RUSTUP_UPDATE_ROOT}

WORKDIR /workspace

COPY Cargo.toml Cargo.lock rust-toolchain.toml clippy.toml deny.toml ./
COPY apps ./apps
COPY crates ./crates
COPY db ./db
COPY proto ./proto

RUN cargo build --release -p sdqp-worker

FROM apache/hive:4.0.0 AS hive-client

FROM debian:bookworm-slim AS runtime

ARG DEBIAN_MIRROR=http://deb.debian.org/debian
ARG DEBIAN_SECURITY_MIRROR=http://deb.debian.org/debian-security

RUN set -eux; \
    printf 'Acquire::Retries "6";\nAcquire::http::Timeout "60";\nAcquire::https::Timeout "60";\nAcquire::http::Pipeline-Depth "0";\n' > /etc/apt/apt.conf.d/80-sdqp-retries; \
    sed -i "s|http://deb.debian.org/debian-security|${DEBIAN_SECURITY_MIRROR}|g; s|http://deb.debian.org/debian|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl default-jre-headless procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /workspace/target/release/sdqp-worker /usr/local/bin/sdqp-worker
COPY configs /app/configs
COPY --from=hive-client /opt/hive /opt/hive
COPY --from=hive-client /opt/hadoop /opt/hadoop

ENV RUST_LOG=info \
    HIVE_HOME=/opt/hive \
    HADOOP_HOME=/opt/hadoop \
    PATH=/opt/hive/bin:/opt/hadoop/bin:${PATH} \
    SDQP_CONFIG_ROOT=/app/configs \
    SDQP_ENVIRONMENT=local-docker \
    SDQP_WORKER_HOST=0.0.0.0 \
    SDQP_WORKER_PORT=8081

EXPOSE 8081

HEALTHCHECK --interval=10s --timeout=5s --retries=12 CMD curl --fail --silent http://127.0.0.1:8081/healthz > /dev/null || exit 1

ENTRYPOINT ["sdqp-worker"]
