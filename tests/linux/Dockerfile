# Linux evidence builder: the toolchain pinned by rust-toolchain.toml plus the
# packages the CI jobs install. Built locally by tests/linux/run.sh.
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7
RUN apt-get update \
    && apt-get install --no-install-recommends -y build-essential cmake libssl-dev pkg-config \
       python3 curl openssl procps ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && rustup component add clippy rustfmt
