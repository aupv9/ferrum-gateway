# Contributing

Contributions are welcome: bug reports, documentation, tests and code. The full guide is [CONTRIBUTING.md](https://github.com/aupv9/ferrum-gateway/blob/main/CONTRIBUTING.md); this page is a summary.

## Set up

- Install [rustup](https://rustup.rs). The pinned toolchain in `rust-toolchain.toml` is selected automatically.
- Install a C compiler, CMake and OpenSSL development libraries (Debian/Ubuntu: `build-essential cmake libssl-dev pkg-config`).
- Python 3 runs the integration, security and pilot suites (standard library only).

```sh
cargo build --workspace --all-features --locked
cargo run --locked -- check config/examples/standalone-http.yaml
```

## Before you open a pull request

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

CI runs the same checks plus the integration and security suites on native Linux amd64 and arm64. Dependency changes must pass `cargo deny --all-features check`.

## Expectations

- Bug fixes come with a regression test that fails without the fix.
- No `unsafe` in product crates and no panics on request or reconcile paths.
- Every queue, buffer and label set is bounded.
- Configuration changes update the [configuration reference](../reference/configuration.md) and an example.
- Performance claims link to raw results and state the hardware they were measured on.

Participation is governed by the [Code of Conduct](https://github.com/aupv9/ferrum-gateway/blob/main/CODE_OF_CONDUCT.md). Contributions are licensed under the [Apache License 2.0](https://github.com/aupv9/ferrum-gateway/blob/main/LICENSE) (section 5); no contributor license agreement is required.
