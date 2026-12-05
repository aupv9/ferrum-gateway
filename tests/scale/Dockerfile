# Runtime image for the scale harness (tests/linux/run.sh scale up). Same base and runtime
# packages as deploy/docker/Dockerfile, plus python3 (load generator, driver) and iproute2.
# The ferrum binary is NOT baked in: it is mounted from the ferrum-scale-bin volume.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates curl libssl3t64 openssl python3 procps iproute2 \
    && rm -rf /var/lib/apt/lists/*
