# Ferrum Gateway

Ferrum Gateway is a Rust reverse proxy and API gateway built on Pingora. The `ferrum` binary validates (`check`, `check --deep`) and runs a standalone gateway: routing, TLS, weighted and least-active balancing, health checks, safe retries, circuit breaking, JWT/JWKS auth, local rate limits, header transforms, atomic reload, graceful drain, metrics, access logs, an admin API with persisted last-known-good config, OpenTelemetry tracing, and qualified WebSocket and gRPC proxying.

- [Configuration reference](docs/configuration.md), including CLI exit codes and the FR-15 qualification matrix
- [Admin API](docs/admin-api.md)
- [Roadmap and evidence](docs/ROADMAP.md)

```sh
ferrum check config/examples/api-gateway.yaml          # schema only, no secrets needed
ferrum check --deep config/examples/api-gateway.yaml   # also validates referenced files
ferrum run config/examples/standalone-http.yaml        # SIGHUP reloads, SIGTERM drains
```

## Develop locally

Install Rust with rustup. Cargo uses the version and components in [rust-toolchain.toml](rust-toolchain.toml).

```sh
cargo build --workspace --all-features --locked
cargo run --locked -- --version
cargo run --locked -- --help
```

## Run the Pingora protocol spike

Install the [native build and smoke test prerequisites](docs/spikes/F-002-pingora.md#reproduce) first. The smoke test starts a local echo server and the proxy on loopback, generates temporary TLS certificates, and checks HTTP/1.1, HTTP/2 and TLS verification.

```sh
cargo build --locked -p ferrum-proxy --example pingora_spike
python3 tests/integration/pingora_smoke.py target/debug/examples/pingora_spike
```

See the [F-002 report](docs/spikes/F-002-pingora.md) for prerequisites, the protocol matrix and the manual proxy command.

## Integration suites

Build the binary, then run each script with its path. CI runs all of them.

```sh
cargo build --workspace --all-features --locked
for t in standalone_smoke health_smoke failure_smoke lifecycle_smoke policy_smoke admin_smoke otel_smoke retry_smoke tls_sni_smoke; do
  python3 -B tests/integration/$t.py target/debug/ferrum
done
python3 -B tests/security/security_suite.py target/debug/ferrum
cargo test -p ferrum-bin --test fr15   # WebSocket and gRPC against local servers
```

## Workspace checks

Run the same checks configured for Linux amd64 and arm64 in [CI](.github/workflows/ci.yml).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

## Project layout

- [crates](crates) contains the CLI and library boundaries from the TDD. The admin and Kubernetes controller crates are reserved for later milestones.
- [config/examples](config/examples) contains the proposed YAML contract. The [standalone HTTP example](config/examples/standalone-http.yaml) is a design example until F-004 adds validation.
- [tests/integration](tests/integration) contains the protocol smoke test. `benchmarks/` and `deploy/` reserve paths for the Linux benchmark harness and deployment assets.

## Project documents

- [Product requirements](docs/PRD.md)
- [Technical design](docs/TDD.md)
- [Engineering roadmap](docs/ROADMAP.md)
- [Architecture decisions](docs/adr/README.md)
- [Dependency policy](docs/dependencies.md)

## Runtime budgets and shutdown

`ferrum run` reads these optional environment variables once at startup: `FERRUM_HEADER_TIMEOUT_MS` (10000), `FERRUM_KEEPALIVE_TIMEOUT_MS` (30000), `FERRUM_HANDSHAKE_TIMEOUT_MS` (5000), `FERRUM_DEADLINE_KILL_GRACE_MS` (1000) and `FERRUM_SHUTDOWN_GRACE_MS` (30000, the single deadline for unready, stop-accept and drain). See [docs/security-review.md](docs/security-review.md). Security and lifecycle checks: `python3 tests/security/security_suite.py target/debug/ferrum` and `python3 tests/integration/lifecycle_smoke.py target/debug/ferrum`.
