# Native arm64/amd64 (host arch) cargo-fuzz runner image. Not used by the product build.
FROM rust:1-slim-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential pkg-config libssl-dev clang \
 && rm -rf /var/lib/apt/lists/*
RUN rustup toolchain install nightly --profile minimal --no-self-update \
 && cargo +nightly install cargo-fuzz --locked \
 && rm -rf /usr/local/cargo/registry /usr/local/cargo/git
ENV RUSTUP_TOOLCHAIN=nightly CARGO_INCREMENTAL=0 OPENSSL_NO_VENDOR=1
