# Ferrum Gateway

Ferrum Gateway is a Rust reverse proxy and API gateway designed around Pingora. Milestone M0 includes the workspace foundation (F-001) and a loopback Pingora prototype (F-002). The `ferrum` binary currently exposes help and version information. Config validation is tracked in F-004.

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
