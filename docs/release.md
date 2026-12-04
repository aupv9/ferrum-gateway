# Release engineering evidence

Date of runs: 2026-12-04, host macOS arm64, Linux via colima (Ubuntu arm64 VM, 6 CPU, 12 GB). Source: commit 1b2b848 (`FERRUM_LINUX_SOURCE=head`, plus the uncommitted release-engineering files). Scripts: `tests/linux/run.sh`, `deploy/docker/*.sh`, `benchmarks/local_docker.py`.

## Status summary

| Item | Status |
|---|---|
| 1 Linux arm64 gate | Done, with one finding (intermittent security-suite failures, below) |
| 1 Linux amd64 `cargo test` | Done under QEMU: 343 passed, 9 failed (all `ferrum-bin --test fr15`); likely QEMU artefact, unconfirmed |
| 2 SBOM | Workspace SBOM done and validated; image SBOM script written, not run; CI job written, not run |
| 3 Multi-arch image, cosign | arm64-only rehearsal built and pushed; amd64 build and signing NOT completed (host disk filled, see Incident); release workflow written, untested |
| 4 audit / deny | Done locally; CI job written, not run |
| 5 Soak | Only ~36 minutes of two 2-hour runs completed before the incident; short evidence only; PRD 72 h soak still pending |
| 6 Benchmark | Harness written and smoke-tested (quick mode); the real runs were NOT done; `docs/benchmarks/local-indicative.md` states this |

## Incident (read first)

During the multi-arch (QEMU amd64) build, the macOS host volume reached 100 % full (~100 MiB free). The colima VM disk image could not grow, the docker data filesystem returned I/O errors (`containerd meta.db ... input/output error`, volume removals fail, `docker rmi` fails), both soak containers died, and the build was killed. Files created by this lane (`target/sbom`, `target/linux-evidence/.src.tar`) were removed to recover ~4 GB on the host. The VM docker store is still damaged (some of this lane's volumes, `ferrum-linux-*-amd64` and `buildx_buildkit_ferrum-release-builder0_state`, cannot be removed). Repairing it (colima restart or fsck) affects the shared daemon and the `ferrum` and `pos` k3d clusters, so it was not attempted from this lane. Operator action needed: free host disk space, restart colima, then remove the leftovers listed above. Re-run items 3, 5 and 6 afterwards. Lesson: budget host disk, not just VM disk; the VM image is sparse and grows on the host.

## 1. Linux evidence

arm64 (native, `tests/linux/run.sh gate arm64`, Debian trixie, rustc 1.98.1, debug info disabled to save space):
- `cargo fmt --check`, `clippy --workspace --all-targets --all-features -D warnings`: clean.
- `cargo test --workspace --all-features --locked`: 354 passed, 0 failed (summed from `test result` lines). Also `cargo test --workspace --locked --no-fail-fast` (default features): no failures.
- Python suites `standalone, health, failure, lifecycle, policy, retry, admin, otel, tls_sni`, `pingora_smoke.py`, `v03_routes_smoke.py`: all pass.
- `tests/security/security_suite.py`: **fails intermittently on Linux** (about 4 of 8 runs in a loop, 4 of 4 right after the gate; passes on macOS). Two distinct failures:
  1. `connection_budget`: "a connection above maxConnections was served". Reproduced in isolation (1 of 40 attempts): with `maxConnections=3`, one of the three held connections is the one closed at accept, and the fourth is served. The cap is still enforced (never more than 3 served at once), so this is a race in which connection wins the accept-time permit, and the test assumes the first three win. Test fix: confirm each held connection is admitted (e.g. a request on each) before probing; or assert on the counter only.
  2. `limits`: "chunked body above maxBodyBytes was accepted" (1 of 8): the upstream answered 200 before the body overflow was detected. Needs review by the owner of `crates/ferrum-proxy`/the suite: either the test must accept a racing 200, or the gateway must reject before forwarding.
  Neither was fixed here (not in this lane).

amd64 (QEMU user-mode on the arm64 VM, `tests/linux/run.sh amd64-test`, 60 min cap, never reached: 13 min to compile, 43 s to rerun): 343 passed, 9 failed, all in `ferrum-bin/tests/fr15.rs` (WebSocket upgrade and gRPC tests; the gateway returns 502 for upgrades, `InactiveStreamId` for gRPC). Deterministic under QEMU even with `--test-threads=1`. The same tests pass natively on arm64 and macOS, so QEMU syscall/emulation behaviour is the likely cause, but this is not proven; the ubuntu-24.04 amd64 job in `.github/workflows/ci.yml` is the authority. Treat amd64 as unverified until that job is green.

## 2. SBOM

- Workspace: `deploy/docker/sbom.sh OUT_DIR` (cargo-cyclonedx 0.5.10 in a rust:1.98.1 container). Produced 13 CycloneDX 1.5 JSON files; `ferrum-bin` lists 280 components. The Rust SBOM lists `openssl-src` because it is an optional build dependency of `openssl-sys`; it is not compiled into the binary (`OPENSSL_NO_VENDOR=1`).
- Image SBOM: `sbom.sh OUT_DIR IMAGE_REF` runs syft per platform. Not run (incident).
- CI: `.github/workflows/supply-chain.yml` job `sbom` (uploads artifacts, checks the binary links the system libssl) and `.github/workflows/release.yml` (syft image SBOM + `cosign attest`). Untested on GitHub.

## 3. Multi-arch image and signing

- `deploy/docker/release-local.sh` (local registry, buildx docker-container builder, ephemeral cosign v3.1.6 key outside the repo). Fixed during the arm64-only rehearsal: manifest check for single-platform pushes, key directory creation.
- Completed: arm64 image build with `FERRUM_FEATURES=kubernetes` (both binaries, release profile, 3m24 cold) and push to the local registry. Signing/verification steps had not yet run when the incident happened (the last rehearsal stopped at key generation due to a missing directory, since fixed). The amd64 build under QEMU was in progress and was killed. Signing, verification and the two-platform manifest check are therefore NOT evidenced.
- `.github/workflows/release.yml`: keyless cosign signing, SBOM attestation and verification by digest. UNTESTED.
- A local image `ferrum-gateway:bench-arm64` (kubernetes feature, built from the working tree at that time) exists.

## 4. cargo audit / cargo deny

- `cargo audit` (cargo-audit 0.23.0, 1597 advisories): 0 vulnerabilities, 3 warnings, all `unmaintained`, all through `pingora-core 0.9.1`:
  - RUSTSEC-2026-0543 `chrono 0.4.45`
  - RUSTSEC-2024-0388 `derivative 2.2.0` (proc-macro, build time)
  - RUSTSEC-2024-0449 `unsafe-libyaml 0.2.11` via `serde_yaml 0.9.34`
  Triage: none is a vulnerability; none can be replaced without a Pingora release (we do not patch Pingora). Residual risk: no security fixes if a flaw is found; `unsafe-libyaml` parses only Pingora's own server config, which Ferrum does not populate from untrusted input. Re-review on every Pingora bump. They are ignored explicitly (by ID, with reasons) in `deny.toml` and in the CI audit command, so any new warning fails CI.
- `cargo deny 0.20.2 --all-features check` with root `deny.toml`: advisories ok, bans ok, licenses ok, sources ok (9 duplicate-version warnings only). Licence allow-list: Apache-2.0, MIT, BSD-2/3, Unicode-3.0, Zlib, CC0-1.0, Apache-2.0 WITH LLVM-exception; workspace crates are unpublished and have no licence field (`licenses.private.ignore`); the product licence (Apache-2.0 proposed in the PRD) is still to be decided and added.
- Deviation: `openssl-src` cannot be a cargo-deny ban (it is in the graph as an optional build dependency); the vendoring guard is `OPENSSL_NO_VENDOR=1` plus the CI `ldd` check.
- CI: `.github/workflows/supply-chain.yml` (audit, deny, daily schedule). Untested on GitHub.

## 5. Soak

`tests/integration/soak.py` gained `--reload-seconds N` (rewrites the config with an alternated endpoint weight and sends SIGHUP) and a one-retry-on-keep-alive-reset client that reports `keepalive_retries` (a reload closes idle keep-alive connections, one retry per connection per reload, no failed requests). Release binary, linux/arm64, 8 workers, 400 rps target, 30 s RSS samples.

Partial results before the incident (about 36 minutes each, not the 2 hours planned):
- plain: 74 samples, RSS 21.2 MiB at start, min 16.7, max 22.1, last 16.9 (KiB values: 21220, 16748, 22104, 16892).
- reload every 30 s (about 70 reloads): 73 samples, 21228, min 17308, max 22588, last 17540.
No monotonic growth is visible in 36 minutes, but this is too short to support any leak claim. The final summary line (requests/errors) was never printed because the runs were killed. The 72 h soak (PRD) is still pending.

## 6. Benchmark

See `docs/benchmarks/local-indicative.md`: not run.

## Not done / follow-ups

Full 2 h soaks, image SBOM, two-platform image, cosign sign/verify evidence, benchmark numbers, and every GitHub workflow (never executed). Fix or relax the two intermittent security-suite assertions, and confirm amd64 fr15 on a native runner.
