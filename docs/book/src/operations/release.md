# Building and releasing

This page explains how to build Ferrum Gateway from source, how to build the container image, what the build pipelines do, and how versions work. Use it to produce your own binary or image, to audit how releases are meant to be made, or to contribute to the release process.

Releases are published from v0.1.0 on: a linux/amd64 and linux/arm64 image on `ghcr.io/aupv9/ferrum-gateway`, the Helm chart as `oci://ghcr.io/aupv9/charts/ferrum-gateway`, and Linux binaries, SBOMs and signed checksums on the [Releases page](https://github.com/aupv9/ferrum-gateway/releases). See [Installation](../getting-started/installation.md#install-a-release) to use them.

## Build from source

You need the Rust toolchain pinned in `rust-toolchain.toml` (1.98.1, installed automatically by `rustup`), `cmake`, `pkg-config` and the OpenSSL development package (`libssl-dev` on Debian and Ubuntu). From the repository root:

```sh
cargo build --locked --release -p ferrum-bin                       # standalone gateway: target/release/ferrum
cargo build --locked --release -p ferrum-bin --features kubernetes # adds `run --kubernetes-secret`
cargo build --locked --release -p ferrum-controller                # Gateway API controller
```

### Reproducible builds

The build is set up to be reproducible, in the sense that the same source and toolchain give the same inputs:

- `Cargo.lock` is committed and every build and CI job passes `--locked`.
- The toolchain is pinned (`rust-toolchain.toml`, `rust-version` in the workspace).
- The Dockerfile pins its Rust and Debian base images by digest.
- `.cargo/config.toml` sets `OPENSSL_NO_VENDOR=1`, so the binary links the system OpenSSL instead of a bundled copy, and CI checks that `ldd` shows `libssl.so.3`. OS security updates therefore reach the gateway, and the binary depends on the host's OpenSSL.

In one test, two builds of the same commit in the same build container produced an identical binary hash. Bit-for-bit reproducibility across different machines or base-image refreshes has not been verified.

## Container image

`deploy/docker/Dockerfile` is a two-stage build. It compiles `ferrum` and `ferrum-controller` and copies both into a `debian:trixie-slim` runtime image. The image runs as UID/GID 65532, exposes 8080, sets `FERRUM_METRICS_ADDR=127.0.0.1:9090` and a `HEALTHCHECK` on `/readyz`, uses `STOPSIGNAL SIGTERM`, and by default runs `ferrum run /etc/ferrum/ferrum.yaml`.

```sh
docker build --file deploy/docker/Dockerfile --tag ferrum-gateway:local .
bash deploy/docker/smoke.sh ferrum-gateway:local
```

Build the Kubernetes data-plane variant (the one the controller provisions) with the `kubernetes` feature:

```sh
docker build --file deploy/docker/Dockerfile --build-arg FERRUM_FEATURES=kubernetes --tag ferrum-gateway:local .
```

Run it as in [`deploy/docker/README.md`](https://github.com/aupv9/ferrum-gateway/blob/main/deploy/docker/README.md): mount your config read-only at `/etc/ferrum/ferrum.yaml`, drop capabilities, and use a read-only root filesystem. For both linux/amd64 and linux/arm64, use a Buildx builder (`docker buildx build --platform linux/amd64,linux/arm64 ...`). Cross-architecture builds under QEMU need a lot of disk and time, so the project builds multi-arch images natively in CI.

## SBOM and signing

| Tool | What it does |
|---|---|
| `deploy/docker/sbom.sh OUT_DIR [IMAGE_REF]` | Writes CycloneDX 1.5 SBOMs for the workspace crates (cargo-cyclonedx), and with an image reference, per-platform image SBOMs (syft). |
| `deploy/docker/release-local.sh [tag]` | Local rehearsal of the release for the **native** platform only: builds the image, pushes it to a throwaway local registry, generates image SBOMs (CycloneDX and SPDX), signs the digest and attests the SBOMs with an **ephemeral** cosign key, then verifies them by digest (and checks that a different key is rejected). Needs only Docker; keys never touch the repository. |

The local rehearsal was run once on arm64 and the sign, attest and verify steps succeeded. It proves the mechanics, not the keyless identity policy, because it uses an ephemeral key and no transparency log. The `deploy/docker/README.md` still says the script builds both platforms; the script itself builds only the native one, as its header explains. The evidence and its limits are in [`docs/release.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/release.md).

## GitHub workflows

| Workflow | Trigger | What it does | Status |
|---|---|---|---|
| `ci.yml` (CI) | every push and pull request | On `ubuntu-24.04` (amd64) and `ubuntu-24.04-arm` (arm64): `cargo fmt --check`, `cargo clippy ... -D warnings`, `cargo test --workspace --all-features --locked`, build, then the Python smoke suites (standalone, health, failure, lifecycle, policy, retry, admin, OTLP, SNI), the security suite and the Pingora spike test. | Green on both architectures since 2026-12-07 (749 Rust tests). |
| `supply-chain.yml` | push, pull request and manual (`workflow_dispatch`); there is no schedule | Jobs `audit` (`cargo audit --deny warnings` with three triaged Pingora-transitive ignores), `deny` (`cargo deny`) and `sbom` (workspace CycloneDX SBOMs, and a check that the release binary links the system libssl). | Green on first run, 2026-12-07. Run it by hand before a release, because new advisories appear without code changes. |
| `release.yml` | push of a tag `vX.Y.Z` or `vX.Y.Z-PRE` (a pre-release) | Checks that the tag, the workspace version, the chart version and a dated CHANGELOG section agree and that the commit is on `main`. Builds the image with the `kubernetes` feature natively on an amd64 and an arm64 runner, pushes each by digest with build provenance, and joins them into one index `ghcr.io/<owner>/<repo>:<tag>`. Generates a CycloneDX SBOM per platform, signs the index and both platform images with keyless cosign (Sigstore OIDC), attests the SBOMs and verifies everything against the workflow's certificate identity. Pushes the Helm chart to `oci://ghcr.io/<owner>/charts/ferrum-gateway` and signs it. Builds Linux binaries on both runners and creates the GitHub Release with notes from the changelog, the binaries, the SBOMs and a signed `SHA256SUMS`. Always addresses images by digest. | Ran on `v0.1.0-rc.2` and `v0.1.0` (2026-12-11). `v0.1.0-rc.1` stopped at signing when Rekor answered 500; every cosign call is now retried. |

Verify the signatures and attestations by digest before you rely on an artifact: the release notes print the digests and the `cosign` commands, with the certificate identity `https://github.com/<owner>/<repo>/.github/workflows/release.yml@refs/tags/<tag>`.

## Versioning

The workspace version is **0.1.0** (`ferrum version` prints it), released as `v0.1.0`. The policy:

- **Before 1.0**, minor releases may contain breaking changes to the config schema, the admin API, metrics names or the CLI. The config `apiVersion` is `ferrum.io/v1alpha1`, which signals the same thing. Read the [changelog](../project/changelog.md) before upgrading and canary the change.
- **From 1.0**, [Semantic Versioning](https://semver.org) applies: breaking changes only in a major release.
- The controller and the data-plane image must be rolled from the same tag, because the controller can emit config fields that an older data plane rejects.
- The release gates in the PRD are not all met yet: a 72-hour soak and dedicated-host benchmarks are still open ([Production checklist](production.md#known-limitations), [Roadmap and status](../project/roadmap.md)).

## Cutting a release

1. Confirm CI and `supply-chain.yml` are green on the commit on `main` (run the supply-chain workflow by hand if the last run is old: new advisories appear without code changes).
2. Set the version in `Cargo.toml` (`[workspace.package]`) and `deploy/helm/ferrum-gateway/Chart.yaml` (`version` and `appVersion`), and turn `[Unreleased]` in `CHANGELOG.md` into a dated `## [X.Y.Z] - YYYY-MM-DD` section. The workflow refuses a tag that disagrees with any of them.
3. Optionally tag `vX.Y.Z-rc.N` first: it runs the whole workflow and publishes a GitHub pre-release.
4. Tag `vX.Y.Z` on the same commit and push the tag (`git push origin vX.Y.Z`).
5. Check the release: pull the image and install the chart from `ghcr.io`, and run the `cosign verify` commands from the release notes.
