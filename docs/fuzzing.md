# Fuzzing (F-015)

Coverage-guided fuzzing of the code that parses or translates untrusted input, with `cargo-fuzz`
(libFuzzer, AddressSanitizer, overflow checks and debug assertions on). It is separate from the
proptests in `ferrum-proxy/tests/parse_fuzz.rs`, which stay in the normal test suite.

Layout: `fuzz/` (own `Cargo.toml` and `Cargo.lock`, its own `[workspace]`, **not** a member of the
root workspace, no product crate or workspace dependency is changed), `fuzz/fuzz_targets/*.rs`,
`fuzz/src/lib.rs` (shared helpers), `fuzz/corpus/<target>/` (small seeds, 440 KB in total),
`tests/fuzz/run.sh` and `tests/fuzz/Dockerfile` (runner). The nightly toolchain exists only inside the
runner image; `rust-toolchain.toml` (1.98.1) is untouched and the host has no nightly.

## Running

```
tests/fuzz/run.sh build                 # build image (rust:1-slim-bookworm + nightly + cargo-fuzz) and all targets
tests/fuzz/run.sh <target> 30           # one target, 30 s
tests/fuzz/run.sh all 600               # every target, 10 min each
tests/fuzz/run.sh clean                 # remove the two named volumes and the image
```

The script refuses to run below `FUZZ_MIN_FREE_GB` (default 15) free host disk, caps the container
(`FUZZ_MEMORY` 4g, `FUZZ_CPUS` 2), keeps `target/` and the working corpora in the named volumes
`ferrum-fuzz-target` and `ferrum-fuzz-data`, and runs libFuzzer with `-rss_limit_mb=2048
-timeout=10 -max_len=65536`. Seeds are copied from `fuzz/corpus/<target>/`; the grown corpus is not
written back. A crash is written to `fuzz/artifacts/<target>/` (git-ignored) and the script exits
non-zero. Reproduce with `cargo fuzz run -O <target> artifacts/<target>/<file>` inside the image, then
minimise with `cargo fuzz tmin`. Save a minimised reproducer under `fuzz/regressions/<target>/`.

CI does not fuzz. It only checks that every target compiles (`cargo check --manifest-path fuzz/Cargo.toml
--locked`), so a change to a product crate that a target uses, or to its dependencies, must update `fuzz/`
(`fuzz/Cargo.lock` included) in the same pull request.

## Targets

| Target | Entry points | Input | Properties checked besides "no panic, no OOM, no hang" |
|---|---|---|---|
| `config_parse` | `ferrum_config::parse`, `validate`, `ferrum_admin::redact_config` | arbitrary bytes (YAML or JSON) | accepted config validates again; JSON round trip parses to an equal config |
| `tenant_slice` | `parse_slice`, `slice_canonical_bytes`, `compose` (lenient and strict), `verify_composed`, `split_tenant_objects`, `redact_slice` | up to 3 slices split by 0x1E for tenants acme/globex/initech against a fixed 3-tenant platform | slice canonical round trip; compose deterministic; composed config passes `verify_composed` |
| `router_match` | `RouteIndex::compile`, `find`, `find_request` | `arbitrary`-decoded routes (host, path, method, header and query matches, scope, order) and requests from small pools | every compiled unscoped route is found again by its own host and path |
| `host_authority` | `normalize_authority`, `parse_route_host`, `dns_name`, `validate_route_path`, `normalize_host_pattern`, tenancy `normalize_host`/`covers`/`claims_overlap`, `TenantId::parse`, `classify_ref`, `Cidr::parse`/`overlaps`, `builtin_denied` | two newline separated strings | normalisation idempotent; `covers` implies overlap; overlap symmetric; CIDR contains its network address |
| `gwapi_translate` | `translate_class`, `translate_gateway` (with and without delegated tenancy, with and without a JWT policy that names every route), `lower_grpc_route` | JSON array of Gateway, HTTPRoute, GRPCRoute, Service, EndpointSlice, ReferenceGrant, Namespace, Secret objects | deterministic output; config serialises; a route the JWT policy names is never emitted without it; without tenancy the policy changes nothing but the authentication |
| `k8s_contract` | `decode_secret`, `digest`, `asset_id`, then `ferrum_config::parse` of the decoded config | raw map mode, and structured mode that builds a self-consistent gzip Secret so the digest check passes | a self-consistent Secret is accepted unless it hits a size, count or duplicate cap; config bytes unchanged in transit |
| `jwt_verify` | `JwtVerifier::verify`, `extract_token`, `authenticate`, `KeySet::parse`, `JwksStore::from_bytes` | raw token, JWS header, payload, JWKS (0x1E separated); header and payload are re-encoded and HMAC-signed with the verifier's secret so claim validation is reached | an accepted token has issuer `iss`, a not-expired `exp`, a valid `nbf`, and the required `sub` |
| `admin_body` | `ferrum_config::parse`, `parse_slice`, `redact_config`, `redact_slice` | arbitrary bytes | redaction idempotent; no URL credentials survive |

Not covered (honest gaps): the request path inside Pingora hooks (header and forwarded-header
rewriting in `ferrum-proxy`) is not exposed as pure functions, so it is covered only by the proptests
and the smoke suites; the admin HTTP handlers (`ferrum-admin/src/server.rs`, `tenant_http.rs`) are
async and bound to a socket, so only the documents they accept are fuzzed, not request framing,
`If-Match`, rollback bodies or the tenant token files; `compose` runs with a non-existent asset root,
so the TLS and file reference branches that need real files are only reached up to the first failing
open; JWT signature verification with valid RSA/EC keys is not reached (only HMAC signatures can be
forged by the harness).

## Campaign result

Single laptop, indicative only: macOS host running a colima Linux VM (6 vCPU, 12.5 GB), container
limited to 5 CPUs and 4 GB (`FUZZ_CPUS=5 FUZZ_JOBS=5`, default memory limit; the image build used
`FUZZ_MEMORY=9g`), arm64 native
(`aarch64-unknown-linux-gnu`), `rustc 1.102.0-nightly (61893d563 2026-12-04)`, `cargo-fuzz 0.13.2`,
one libFuzzer process per target, `tests/fuzz/run.sh all 600` on 2026-12-05 (08:36Z to 10:16Z), tree
`6fe9a74` plus the uncommitted fuzz harness. Seeds only, no dictionaries. Numbers are libFuzzer's final
line (`cov` = edges covered, `ft` = features, `corp` = corpus entries kept).

| Target | Executions | exec/s | cov | ft | corpus | peak rss | Findings |
|---|---:|---:|---:|---:|---:|---:|---|
| `admin_body` | 1,038,897 | 1011 | 18,537 | 51,162 | 4,220 | 515 MB | none |
| `config_parse` | 329,392 | 347 | 17,362 | 48,245 | 2,362 | 515 MB | none |
| `gwapi_translate` | 182,349 | 174 | 9,213 | 25,687 | 1,138 | 541 MB | none |
| `host_authority` | 16,225,630 | 26,997 | 703 | 2,025 | 410 | 569 MB | none |
| `jwt_verify` | 3,435,311 | 5,715 | 2,666 | 10,421 | 1,915 | 501 MB | none |
| `k8s_contract` | 1,961,380 | 3,263 | 9,514 | 29,433 | 4,042 | 444 MB | none |
| `router_match` | 3,257,440 | 5,420 | 2,383 | 12,665 | 1,751 | 517 MB | none |
| `tenant_slice` | 126,466 | 210 | 9,591 | 30,872 | 1,166 | 549 MB | none |

No crash, assertion failure, timeout (10 s), out-of-memory (2048 MB limit) or sanitizer report in any
target: **zero product bugs found** in about 27 million executions. Two things to know:

- libFuzzer reported one "slow unit" (`Slowest unit: 900 s`) in each of `admin_body`, `config_parse`
  and `gwapi_translate`, and those three runs took 949 to 1044 s of wall time instead of 600 s. The
  saved inputs replay in 0.03 to 0.05 s, so they are not input dependent. The other five runs
  finished in 601 s. The cause was not identified; a stall of the colima VM clock or the host is the
  likely explanation. They are recorded as an environment artefact, not as a product finding.
  Caveat (review): the runs used `-timeout=10`, which should have flagged a real 900 s unit as a timeout, so
  the clock-stall explanation is plausible but UNVERIFIED; the three affected targets are also the ones with the
  highest per-input cost. Treat the three results as valid but with an unexplained scheduling anomaly.
- Before the campaign, a first `jwt_verify` smoke run crashed on an empty input; that was a bug in the
  harness (verifier built without a JWKS store for non-HMAC algorithms, `NoKeySource`), fixed.

- `gwapi_translate` in this campaign did not enable `GRPCRoute` in its options, so the translator refused every
  GRPCRoute and only `lower_grpc_route` was covered. Fixed on 2026-12-27, together with the JWT policy checks. The
  target has had only short runs since then: three of 100 s on x86_64, 180,305 executions, cov 11,409, no finding.

The harness validates itself only by being green; it was not mutation tested, so absence of findings
shows that these entry points withstood about 10 minutes of coverage-guided input each from the seed
corpora, not that they are free of bugs. A longer run (hours per target, dictionaries for the
YAML and JWT shapes, a Linux amd64 runner) is the next step and reuses `tests/fuzz/run.sh <target>
<seconds>`.

Reproducibility limits (review, accepted, not changed): `tests/fuzz/Dockerfile` installs the floating `rust:1-slim-bookworm`
base, the current `nightly` and the current `cargo-fuzz`, so the nightly recorded above (rustc 1.102.0-nightly, 2026-12-04) cannot be rebuilt
later; the runner image tag/digest was not pinned. No dictionaries are used and the grown corpus is discarded after each run. "Zero bugs" therefore
means only: about 10 minutes per target from seeds, one run, unpinned toolchain.
