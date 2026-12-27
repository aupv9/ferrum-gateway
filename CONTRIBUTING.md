# Contributing to Ferrum Gateway

Thank you for your interest in Ferrum Gateway. This guide explains how to set up a development environment, which checks a change must pass, and how to propose it.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security issues are not reported in public issues: see [SECURITY.md](SECURITY.md).

## Ways to contribute

- **Report a bug** with the bug report template: the Ferrum version (`ferrum --version` and the commit), your platform, a minimal configuration and the exact steps.
- **Propose a feature** with the feature request template. Larger changes (new configuration surface, new Kubernetes behaviour, new dependencies) start with an issue so the design can be agreed first; significant design choices are recorded as [architecture decision records](docs/adr/README.md).
- **Improve the documentation**: the user documentation is an [mdBook](docs/book/src/SUMMARY.md) under `docs/book`; the configuration and admin API references are `docs/configuration.md` and `docs/admin-api.md`.
- **Send a pull request** for an open issue. Comment on the issue first so work is not duplicated.

## Development environment

Ferrum is a Rust workspace built on [Pingora](https://github.com/cloudflare/pingora) and OpenSSL.

- **Rust**: install [rustup](https://rustup.rs). The pinned toolchain (`rust-toolchain.toml`, currently 1.98.1 with clippy and rustfmt) is selected automatically.
- **Native dependencies**: a C compiler, CMake and OpenSSL development libraries. Debian/Ubuntu: `sudo apt-get install -y build-essential cmake libssl-dev pkg-config`. macOS: Xcode command line tools plus Homebrew `cmake` and `openssl` (if the build does not find OpenSSL, `export OPENSSL_DIR="$(brew --prefix openssl@4)"`).
- **Python 3** for the integration, security and pilot suites (standard library only; `tests/scale` runs in its own container). Some suites also call the `openssl` CLI and `curl` built with HTTP/2.
- **Kubernetes work** additionally needs Docker, [k3d](https://k3d.io), `kubectl` and `helm`.

Build and run:

```sh
cargo build --workspace --all-features --locked
cargo run --locked -- --help
cargo run --locked -- check config/examples/standalone-http.yaml
```

> **Tip:** the debug target of this workspace is large. Building with
> `CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0` and always passing
> `--all-features` keeps `target/` at a few gigabytes instead of tens.

## Checks a change must pass

Continuous integration runs these on Linux amd64 and arm64 ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)); run them locally before you open a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml --target-dir target --bins --locked   # the fuzz targets still compile
cargo test --workspace --all-features --locked

cargo build --workspace --all-features --locked
for t in standalone health failure lifecycle policy retry stream admin admin_hardening otel tls_sni v03_routes \
         tenant_isolation tenant_ssrf tenant_listener connect_failure_metric; do
  python3 -B tests/integration/${t}_smoke.py target/debug/ferrum || break
done
python3 -B tests/security/security_suite.py target/debug/ferrum
python3 -B tests/security/tenant_security_suite.py target/debug/ferrum
python3 -B tests/pilot/tenant_pilot.py target/debug/ferrum
for t in tests/integration/helm_*.py; do   # need helm and PyYAML, skipped without them
  FERRUM_CONTROLLER=target/debug/ferrum-controller python3 -B "$t" || break
done
```

Dependency changes must also pass `cargo deny --all-features check` (policy in [`deny.toml`](deny.toml), rationale in [`docs/dependencies.md`](docs/dependencies.md)). Changes to the Kubernetes controller or chart should be checked against a local cluster with the smoke suite (`tests/k8s/run.sh`) and the Gateway API conformance suite (`tests/conformance/`); see [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) for how these are run. A native Linux run is available on macOS through `tests/linux/run.sh gate arm64`.

## Coding guidelines

- **No `unsafe`** in product crates, and no panics on request or reconcile paths: return errors and map them to a response or a status condition.
- **Bounded everything**: queues, buffers, label sets and caches have explicit limits; a new unbounded structure needs a justification in the pull request.
- **Tests come with the change.** A bug fix includes a regression test that fails without the fix. Tests are named after the requirement or defect they cover (for example `fr16_...` or `f045_...`, see [docs/ROADMAP.md](docs/ROADMAP.md)), so evidence can be traced from the roadmap to the code.
- **Configuration changes** update `docs/configuration.md` and an example under `config/examples/`, and keep `ferrum check` messages actionable.
- **Claims need evidence.** Performance or scale statements in docs link to raw results and say on what hardware they were measured.
- Keep commits focused and write messages that explain why, not only what.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make the change with tests and documentation.
3. Run the checks above.
4. Open a pull request using the template and describe the problem, the change and how you tested it.

A maintainer reviews every pull request. Expect questions about edge cases, failure behaviour and limits: they are part of the review, not a judgement of the contribution.

## License

Ferrum Gateway is licensed under the [Apache License, Version 2.0](LICENSE). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion is licensed under the same terms, as described in section 5 of the license, without any additional terms or conditions. No contributor license agreement is required.
