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

## v0.3 Kubernetes set (P0)

Declared in `[workspace.dependencies]` (design section 12); `Cargo.lock` regenerated once (263 -> 347 packages, +84).
Verified on rustc 1.98.1, edition 2024: `cargo check --workspace --all-features --locked` is clean, and
`cargo check`/`cargo test` of the existing workspace is unchanged.

| Dependency | Resolved | Features | Used by |
|---|---|---|---|
| `kube` | 5.2.0 | `default-features = false`, `client`, `runtime`, `derive`, `openssl-tls` | controller, provider |
| `k8s-openapi` | 0.29.0 | `v1_35` | gwapi, controller, provider |
| `gateway-api` | 0.23.0 | default (standard channel) | gwapi, controller |
| `futures` | 0.3 | `std`, `async-await` | controller, provider |
| `tracing`, `tracing-subscriber` | 0.1 / 0.3 | subscriber: `fmt`, `json`, `env-filter` | controller |
| `flate2` | 1 | `default-features = false`, `rust_backend` (miniz_oxide) | contract |
| `serde-saphyr` | 2.2 | `deserialize` | gwapi (dev); later config (decoder) and admin-client (`serialize`) |

Outcomes of the P0 checks:

- The `openssl-tls` pick works as designed: `hyper-openssl` 0.10.3 sits on the workspace `openssl` 0.10; there is no
  `rustls` or `ring` anywhere in the lockfile. No fallback was needed. Open question 16.1 is decided: `flate2`
  with the pure-Rust backend.
- `cargo tree -d` (normal edges): no duplicate `openssl`, `tokio`, `hyper`, `http`, `bytes`, `h2`. The only duplicates
  (getrandom, hashbrown, indexmap, libc, lock_api, parking_lot, parking_lot_core, syn) are identical to the v0.1/v0.2 baseline.
- `cargo tree -p ferrum-bin` without `--features kubernetes` is identical to the pre-P0 tree (compared against a clean
  checkout of HEAD, modulo checkout path). The kube client is only linked with `ferrum-bin --features kubernetes`
  (optional dependency `ferrum-k8s-provider`).
- `cargo audit` (cargo-audit 0.23.0, RustSec db 1597 advisories, 2026-12-04): no vulnerabilities; 3 "unmaintained"
  warnings, all pre-existing and all reached through Pingora 0.9.1: `chrono` 0.4.45 (RUSTSEC-2026-0543), `derivative` 2.2.0
  (RUSTSEC-2024-0388), `unsafe-libyaml` 0.2.11 via `serde_yaml` (RUSTSEC-2024-0449). None come from the new set.
- Crate notes: the Gateway API route type is exported as `HttpRoute` by `gateway-api`; `ferrum-gwapi` re-exports it as
  `HTTPRoute`. `ferrum-k8s-contract` depends only on `ferrum-model`, `flate2`, `openssl`, `serde`, `serde_json`.
- Review amendment (independent FR-16 review): `ferrum-gwapi` now depends on `ferrum-config` (previously a
  dev-dependency) so the translator can run `ferrum_config::validate_route_fragment` on every route it emits. No new
  external crate; `ferrum-config` was already linked into the controller image through the workspace.

## v0.4 multi-tenancy (ferrum-tenancy)

The new `ferrum-tenancy` crate adds no third-party dependencies: it depends only on `ferrum-model` and `serde` (already in the lockfile), with `serde_json` and `proptest` as dev-dependencies from the workspace. CIDR, host-claim, path-confinement and destination-policy logic is implemented in-tree on `std` (no `ipnet`, `ipnetwork` or `url` crates), and `Cargo.lock` gains only the workspace member entry. `ferrum-config`, `ferrum-admin`, `ferrum-proxy`, `ferrum-gwapi`, `ferrum-controller` and `ferrum-bin` depend on it; `ferrum-policy` and `ferrum-telemetry` deliberately do not.

## Configuration schema and admin client (ADR-008)

No new package in `Cargo.lock`: every crate below was already there. The lockfile gains the `ferrum-admin-client` member and new dependency edges only.

| Dependency | Features | Used by | Rationale |
|---|---|---|---|
| `schemars` 1.2.3 | `default-features = false`, `derive`, `std`; **optional** | model, config (feature `schema`) | Derives the structure of the JSON Schemas from the model types. Only the `schema` feature enables it (the schema tests and the regeneration command); no shipped build links it. Already in the lockfile through kube and gateway-api. Supersedes the "not added: schemars directly" note of the v0.3 design for this purpose. |
| `serde-saphyr` 2.2 | adds `serialize` | admin-client | YAML output of `ferrum admin` in canonical form. Its extra dependencies (`base64` 0.23, `nohash-hasher`, `zmij`) were already in the lockfile through kube; `base64` 0.23 and `nohash-hasher` are now also in the default `ferrum` build. |
| `regex` 1 (dev) | default | config | Patterns of the hand-written test validator in `crates/ferrum-config/tests/schema/validator.rs`. Already in the lockfile. |

Decisions:

- **No JSON Schema validator crate.** The schema tests use a small validator for exactly the keywords the generated schemas use; a test fails if a schema ever uses a keyword it does not implement. `jsonschema` (even without default features) would add about fifteen crates for a test.
- **No HTTP client crate for `ferrum admin`.** `ferrum-admin-client` uses hyper's HTTP/1 client connection, tokio-openssl and `UnixStream`, like the OTLP exporter and the JWKS fetch, and parses its arguments by hand like the other binaries.
- **No diff crate.** The line diff (Myers) is about 150 lines with a property test against a reference LCS.
