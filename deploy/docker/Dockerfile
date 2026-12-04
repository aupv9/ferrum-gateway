FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS build

RUN apt-get update \
    && apt-get install --no-install-recommends -y build-essential cmake libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo/config.toml .cargo/config.toml
COPY crates crates

ARG TARGETARCH
# Cargo features for ferrum-bin. The Kubernetes data plane image uses FERRUM_FEATURES=kubernetes.
ARG FERRUM_FEATURES=
# Refresh workspace timestamps before consulting Cargo's persistent target cache.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=ferrum-registry-${TARGETARCH},sharing=locked \
    --mount=type=cache,target=/src/target,id=ferrum-target-${TARGETARCH},sharing=locked \
    find crates -type f -exec touch {} + \
    && cargo build --locked --release -p ferrum-bin ${FERRUM_FEATURES:+--features "${FERRUM_FEATURES}"} -p ferrum-controller \
    && install -Dm555 target/release/ferrum /out/ferrum \
    && install -Dm555 target/release/ferrum-controller /out/ferrum-controller

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates curl libssl3t64 \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ferrum /usr/local/bin/ferrum
COPY --from=build /out/ferrum-controller /usr/local/bin/ferrum-controller

ENV FERRUM_METRICS_ADDR=127.0.0.1:9090
USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=5s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -q --fail --silent --show-error --noproxy '*' --max-time 2 "http://${FERRUM_METRICS_ADDR}/readyz"
ENTRYPOINT ["/usr/local/bin/ferrum"]
CMD ["run", "/etc/ferrum/ferrum.yaml"]
