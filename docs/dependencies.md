# Dependency policy

- Declare shared direct dependencies under `[workspace.dependencies]` and opt in from each crate. Enable only the features each crate needs.
- Track the root `Cargo.lock` in Git. Use `--locked` in CI and release builds. Review the lockfile diff when adding or updating a dependency, including changes to transitive crates.
- Review advisories, licenses, enabled features and supported build targets for new dependencies. Once external crates are introduced, run `cargo audit` against the lockfile as part of dependency review and triage findings before release. Block release on unresolved critical findings and parser CVEs.
- Keep Pingora pinned to a reviewed release. Record the release, TLS backend, build targets, protocol matrix and advisory review in the [F-002 spike report](spikes/F-002-pingora.md). Check the host OpenSSL package alongside Rust dependencies.
- Generate an SBOM and sign published images once the release pipeline builds OCI images.

## v0.2 provisioned dependencies (Foundation step)

All are declared in `[workspace.dependencies]`; crates opt in with `x.workspace = true`. `Cargo.lock` was regenerated once for the whole set; later work should not need to touch it except for justified additions.

| Dependency | Used by | Rationale |
|---|---|---|
| `openssl` 0.10 | policy | JWT signature verification (RSA, RSA-PSS, ECDSA, Ed25519, HMAC) reuses the OpenSSL stack Pingora already links; no second crypto stack. |
| `base64` 0.22, `serde_json` 1 | policy, config | JWT segment and JWKS decoding. Both were already in the lockfile via Pingora. |
| `subtle` 2 | policy, admin | Constant-time comparison of HMAC signatures and the admin bearer token. Already in the lockfile. |
| `hyper` 1 (http1, server, client), `hyper-util`, `http-body-util` | admin, policy, telemetry | Admin HTTP server (loopback/unix socket, 8 routes, hand-routed), JWKS fetch and OTLP export client. Chosen over axum to avoid the tower/matchit/axum-core tree for a small fixed API. |
| `tokio-openssl` 0.6 | policy, telemetry | TLS for the https-only JWKS fetch and https OTLP endpoints, on the OpenSSL already in use (already in the lockfile via Pingora). |
| `tokio`, `bytes`, `http`, `arc-swap`, `serde` | various | Shared versions pinned centrally. |
| OTLP exporter | telemetry | Decision: hand-rolled bounded OTLP/HTTP JSON exporter (serde_json + hyper client, drop-on-full queue, timeout) instead of `opentelemetry-otlp`. The official stack brings tonic/prost/reqwest/tower and a second TLS stack; the gateway needs only span export with bounded memory and drop counters. Revisit if metrics/logs export is required. |
| `proptest` (dev) | policy, upstream, admin, proxy | Property tests for token bucket, circuit breaker, LB and config round-trips. `std` feature only. |
| `tokio-tungstenite` (dev), `h2` (dev) | proxy | WebSocket upgrade and gRPC (HTTP/2 trailers) integration tests (FR-15). `h2` is already in the lockfile via Pingora. |
| `tempfile` (dev) | policy, admin | Fixture directories for key files and persistence. |

Run `cargo audit` and review the lockfile diff when this set changes. New crates versus the v0.1 lockfile are mainly hyper, hyper-util, http-body-util, proptest and tokio-tungstenite plus their transitive dependencies.

## Integration step additions

No new external crates. `ferrum-bin` opts into workspace entries that already existed:
`tokio` and `async-trait` (admin extension), `ferrum-model`; dev-only `h2`, `tokio-tungstenite`,
`openssl`, `tokio-openssl` and `serde_json` for the FR-15 tests. `Cargo.lock` is unchanged apart
from `ferrum-bin`'s own dependency list.
