# Release engineering evidence

Date of runs: 2026-12-04, host macOS arm64, Linux via colima (Ubuntu arm64 VM, 6 CPU, 12 GB). Source: commit 1b2b848 (`FERRUM_LINUX_SOURCE=head`, plus the uncommitted release-engineering files). Scripts: `tests/linux/run.sh`, `deploy/docker/*.sh`, `benchmarks/local_docker.py`.

## Status summary

| Item | Status |
|---|---|
| 1 Linux arm64 gate | Done, with one finding (intermittent security-suite failures, below) |
| 1 Linux amd64 `cargo test` | Done under QEMU: 343 passed, 9 failed (all `ferrum-bin --test fr15`); likely QEMU artefact, unconfirmed |
| 2 SBOM | Workspace SBOM done and validated; image SBOM script written, not run; CI job written, not run |
| 3 Image, cosign | Native linux/arm64 image built, pushed to a local registry, image SBOMs (CycloneDX + SPDX) generated, signed and attested with an ephemeral key, verified by digest (2026-12-05, see section 3). amd64 / multi-arch NOT built locally (CI only); release workflow actionlint-clean but never run on GitHub |
| 4 audit / deny | Done locally; CI job written, not run |
| 5 Soak | Only ~36 minutes of two 2-hour runs completed before the incident; short evidence only; PRD 72 h soak still pending |
| 6 Benchmark | Harness written and smoke-tested (quick mode); the real runs were NOT done; `docs/benchmarks/local-indicative.md` states this |

*(Update 2026-12-11: the release workflow has run on GitHub. Image, chart, binaries, SBOMs and signatures were published for `v0.1.0-rc.2` and verified from outside the workflow; see section 7. Items 2 and 3 below describe the earlier local rehearsal.)*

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

amd64 (QEMU user-mode on the arm64 VM, `tests/linux/run.sh amd64-test`, 60 min cap, never reached: 13 min to compile, 43 s to rerun): 343 passed, 9 failed, all in `ferrum-bin/tests/fr15.rs` (WebSocket upgrade and gRPC tests; the gateway returns 502 for upgrades, `InactiveStreamId` for gRPC). Deterministic under QEMU even with `--test-threads=1`. The same tests pass natively on arm64 and macOS, so QEMU syscall/emulation behaviour is the likely cause, but this is not proven; the ubuntu-24.04 amd64 job in `.github/workflows/ci.yml` is the authority. Treat amd64 as unverified until that job is green. *(It is green since 2026-12-07, ACCEPTANCE 16.8.)*

## 2. SBOM

- Workspace: `deploy/docker/sbom.sh OUT_DIR` (cargo-cyclonedx 0.5.10 in a rust:1.98.1 container). Produced 13 CycloneDX 1.5 JSON files; `ferrum-bin` lists 280 components. The Rust SBOM lists `openssl-src` because it is an optional build dependency of `openssl-sys`; it is not compiled into the binary (`OPENSSL_NO_VENDOR=1`).
- Image SBOM: generated by `release-local.sh` (syft v1.57.2 by digest, native platform), see section 3. `sbom.sh OUT_DIR IMAGE_REF` (per-platform syft) remains for multi-arch images.
- CI: `.github/workflows/supply-chain.yml` job `sbom` (uploads artifacts, checks the binary links the system libssl) and `.github/workflows/release.yml` (syft image SBOM + `cosign attest`). Untested on GitHub.

## 3. Image build, SBOM and signing (native platform)

`deploy/docker/release-local.sh [tag]` runs the whole flow for the docker server's native platform only (linux/arm64 here; it refuses a different `PLATFORMS`, multi-arch is CI's job because QEMU builds caused the incident above). It needs only docker: `registry:2` (throwaway container, published on the VM loopback), syft `anchore/syft:v1.57.2` and cosign `ghcr.io/sigstore/cosign/cosign:v2.5.3` run as containers. Keys live in a docker volume deleted on exit, never in the repository; public artefacts (SBOMs, public key) are copied to `OUT_DIR` outside the repository. It checks host free space (`MIN_FREE_GB`, default 8) first and builds with the default builder (no extra builder; reuses the BuildKit cache).

Run on 2026-12-05 (host macOS arm64, colima arm64 VM, Dockerfile with `FERRUM_FEATURES=kubernetes`, working tree on top of ea8645e), exit code 0:

- Pushed `localhost:5055/ferrum-gateway:v0.3-rehearsal`, digest `sha256:0eca4bf64ca8690b815611efb861f1a87015ab8889be15ff4f63fb8ddf098096` (OCI manifest, linux/arm64). The digest is specific to that build; a rebuild gives a different one.
- Image SBOMs by digest: CycloneDX 1.7 JSON with 2784 components, SPDX-2.3 JSON with 104 packages (about 1.0 MB and 2.3 MB, not committed).
- `cosign sign` (key, no tlog) and two `cosign attest` (types `cyclonedx` and `spdxjson`) against the digest.
- `cosign verify` and both `cosign verify-attestation` against the digest with the ephemeral public key: succeeded ("cosign claims were validated", "signatures were verified against the specified public key").
- `cosign verify` with a different key pair: rejected, as required.
- Clean-up: registry container, key volume and the local tag were removed by the script's exit trap.

Limits of this evidence: ephemeral key and no transparency log, so it proves the build/push/sign/attest/verify mechanics, not the keyless identity policy; amd64 and the two-platform index were not built.

`.github/workflows/release.yml` (keyless cosign signing, SBOM attestation, verify by certificate identity and issuer, all by digest) was reviewed on 2026-12-05: action SHAs are pinned with version comments, top-level permissions are `contents: read` with the job adding only `packages: write` and `id-token: write` (the unused `attestations: write` was removed), checkout does not persist credentials, QEMU/multi-arch is only used in CI. Fix made: the image name is now lowercased (`ghcr.io/${GITHUB_REPOSITORY,,}`), because ghcr.io rejects uppercase repository paths and `github.repository` keeps the owner's case. `actionlint` 1.7.7 (container) reports no findings for all three workflows. Still UNTESTED on GitHub: OIDC keyless flow, ghcr push, attestation; run on a pre-release tag first.

## 4. cargo audit / cargo deny

- `cargo audit` (cargo-audit 0.23.0, 1597 advisories): 0 vulnerabilities, 3 warnings, all `unmaintained`, all through `pingora-core 0.9.1`:
  - RUSTSEC-2026-0543 `chrono 0.4.45`
  - RUSTSEC-2024-0388 `derivative 2.2.0` (proc-macro, build time)
  - RUSTSEC-2024-0449 `unsafe-libyaml 0.2.11` via `serde_yaml 0.9.34`
  Triage: none is a vulnerability; none can be replaced without a Pingora release (we do not patch Pingora). Residual risk: no security fixes if a flaw is found; `unsafe-libyaml` parses only Pingora's own server config, which Ferrum does not populate from untrusted input. Re-review on every Pingora bump. They are ignored explicitly (by ID, with reasons) in `deny.toml` and in the CI audit command, so any new warning fails CI.
- `cargo deny 0.20.2 --all-features check` with root `deny.toml`: advisories ok, bans ok, licenses ok, sources ok (9 duplicate-version warnings only). Licence allow-list: Apache-2.0, MIT, BSD-2/3, Unicode-3.0, Zlib, CC0-1.0, Apache-2.0 WITH LLVM-exception; workspace crates are unpublished (`licenses.private.ignore`). *(Update 2026-12-08: the project is licensed Apache-2.0: `LICENSE`, `NOTICE` and `license = "Apache-2.0"` on every crate.)*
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

Full 2 h soaks, two-platform (amd64) image, benchmark numbers, and every GitHub workflow (never executed). Fix or relax the two intermittent security-suite assertions, and confirm amd64 fr15 on a native runner.

*(Update 2026-12-07, ACCEPTANCE 16.8: the CI and supply-chain workflows ran on GitHub for the first time and passed, including native amd64 (`ubuntu-24.04`): 749 Rust tests passed, and `fr15` passes there, so the QEMU fr15 failures above were emulation artefacts. Still never executed: the release workflow (ghcr push, keyless signing, attestation) and the two-platform image.)*

## 7. First release run on GitHub (2026-12-11)

`release.yml` was rewritten before its first run: each image platform is built natively (`ubuntu-24.04` and `ubuntu-24.04-arm`, pushed by digest and joined into one index) instead of arm64 under QEMU, and the workflow now also publishes the Helm chart (OCI), Linux binaries and a GitHub Release, and refuses a tag that disagrees with `Cargo.toml`, `Chart.yaml` or `CHANGELOG.md` or is not on `main`.

- `v0.1.0-rc.1` (run 48744679142, commit 396ba92): check, both image builds and both binary builds passed (about 5 minutes each, in parallel), the index was created, then `cosign sign` failed on Rekor answering `500 unexpected result from transparency log`, on the first attempt and again on a re-run. The image `v0.1.0-rc.1` is on ghcr.io without complete signatures and has no GitHub Release. Fix (d945be3): every cosign call is retried with backoff, and cosign is pinned to v3.1.6 (verification advisories fixed in that release).
- `v0.1.0-rc.2` (run 48746067832, commit d945be3): all 8 jobs passed in 8.7 minutes. Rekor failed 3 times (twice on `cosign sign`, once on `cosign sign-blob`) and each retry succeeded. Published: index `ghcr.io/aupv9/ferrum-gateway@sha256:99b4672d0716c33735f2360a9cba0ff23ec27325d127573bec749041a313b9e4` (linux/amd64 `sha256:2215a994...`, linux/arm64 `sha256:0997bb1d...`), chart `ghcr.io/aupv9/charts/ferrum-gateway@sha256:c0c61d0f4209ee137c371a74713ffbb0dad035c547dd3526561de2842eecd53c`, and a GitHub pre-release with 7 assets.
- Checked from a workstation, outside the workflow: anonymous pulls of the image and the chart answer 200 (both packages are public); `helm template oci://ghcr.io/aupv9/charts/ferrum-gateway --version 0.1.0-rc.2` pulls the chart by the published digest and renders `ghcr.io/aupv9/ferrum-gateway:v0.1.0-rc.2` for the controller and the data plane; `cosign verify` (v3.1.6) accepts the index and the chart for the release workflow identity and rejects them for another identity (`ci.yml@refs/heads/main`); `cosign verify-blob` accepts `SHA256SUMS`, and `shasum -c` matches the downloaded arm64 archive and chart; the arm64 binaries run on `ubuntu:24.04` with only `libssl3t64` installed (`ferrum 0.1.0`). Both binaries need glibc 2.39 (`readelf -V`).
- Not checked: installing the published chart on a cluster (the k3d harness uses locally built images), and running the amd64 binary outside the runner.

