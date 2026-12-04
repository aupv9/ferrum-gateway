# F-002 Pingora protocol spike

The [loopback-only example](../../crates/ferrum-proxy/examples/pingora_spike.rs) uses one Pingora proxy service, a cleartext listener, a TLS listener and one fixed upstream. The main `ferrum` CLI retains its bootstrap commands. The spike exercises the protocol paths for FR-02 and FR-04.

## Reproduce

The build needs a C compiler, CMake and current OpenSSL development libraries. The smoke test needs Python 3, the `openssl` CLI, and curl with `HTTP2` in `curl -V`.

- macOS with Homebrew can use `export OPENSSL_DIR="$(brew --prefix openssl@4)"`. Install Xcode command line tools, CMake and OpenSSL if needed.
- On Ubuntu, install `build-essential cmake libssl-dev pkg-config openssl curl python3` and use the distribution's OpenSSL.

```sh
cargo build --locked -p ferrum-proxy --example pingora_spike
python3 tests/integration/pingora_smoke.py target/debug/examples/pingora_spike
```

The test starts its own echo server and proxy, allocates loopback ports, uses temporary certificates and stops both services on exit. To point the example at a separate local service, supply listener addresses, the upstream address and the listener's PEM files.

```sh
cargo run --locked -p ferrum-proxy --example pingora_spike -- \
  127.0.0.1:8080 127.0.0.1:8443 127.0.0.1:9000 server.pem server.key
```

Append `upstream-ca.pem upstream.example.test` to enable upstream TLS with explicit CA trust and hostname verification.

## Protocol evidence

Verified on macOS 15.3.1 arm64 with Rust 1.98.1, Pingora 0.9.1 and dynamically linked Homebrew OpenSSL 4.1.0. The same smoke test is configured in [CI](../../.github/workflows/ci.yml) for Linux amd64 and arm64. Hosted runner results are pending.

| Client to Pingora | Pingora to echo | Observed result |
| --- | --- | --- |
| HTTP/1.1 | HTTP/1.1 | 200, echo matched |
| TLS with HTTP/1.1 | HTTP/1.1 | 200, echo matched |
| TLS with HTTP/2 via ALPN | HTTP/1.1 | 200, curl reported HTTP/2 and echo matched |
| TLS with HTTP/2 via ALPN | TLS with HTTP/1.1 | 200, echo matched over verified upstream TLS |
| TLS without test CA trust | — | curl rejected the listener certificate |
| HTTP/1.1 | TLS with incorrect upstream hostname | 502 |
| HTTP/1.1 | TLS with unrelated upstream CA | 502 |

Each successful case verifies the POST method, the encoded path and repeated query parameters, and the complete 256 KiB binary payload. The matrix covers downstream HTTP/2 over TLS and HTTP/1.1 upstreams. Cleartext HTTP/2, HTTP/2 upstreams, certificate hot swap and production load limits remain open.

## Dependency review

- Pin [Pingora 0.9.1](https://github.com/cloudflare/pingora/releases/tag/0.9.1) in the workspace. The lockfile resolves the Pingora crates to 0.9.1 and `h2` to 0.4.21. Cloudflare lists 0.9.0 as the patched version for the HTTP/2 authority handling and HTTP/1 hop-by-hop forwarding advisories, and 0.8.1 for the HTTP/2 limit advisory. [Cloudflare security advisories](https://github.com/cloudflare/pingora/security/advisories)
- `cargo audit` 0.23.0 exited successfully. RustSec database revision `7a3b44c68` flagged [chrono](https://rustsec.org/advisories/RUSTSEC-2026-0543.html), [derivative](https://rustsec.org/advisories/RUSTSEC-2024-0388.html) and [unsafe-libyaml](https://rustsec.org/advisories/RUSTSEC-2024-0449.html) as unmaintained transitive dependencies.
- Pingora's vendored OpenSSL resolves to 3.6.3, which predates later fixes in the 3.6 series. [Cargo config](../../.cargo/config.toml) selects the host libraries by default. Host OpenSSL security updates are reviewed separately from the Cargo audit. [OpenSSL 3.6 advisories](https://openssl-library.org/news/vulnerabilities-3.6/)
