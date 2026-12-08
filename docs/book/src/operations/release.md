# Building and releasing

This page explains how to build Ferrum Gateway from source, how to build the container image, what the build pipelines do, and how versions work. Use it to produce your own binary or image, to audit how releases are meant to be made, or to contribute to the release process.

> **Note:** There is **no published image or binary yet**. The release workflow (signed multi-arch images on `ghcr.io`) is written but has never run. Today you build from source or build the container image locally.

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
| `release.yml` | push of a tag matching `v*.*.*` | Builds a linux/amd64 and linux/arm64 image with the `kubernetes` feature, pushes it to `ghcr.io/<owner>/<repo>:<tag>`, generates a CycloneDX image SBOM, signs the image digest with keyless cosign (Sigstore OIDC), attests the SBOM, and verifies both against the workflow's certificate identity. Always addresses the image by digest. | **Never executed.** Linted with `actionlint` and reviewed (pinned action SHAs, minimal permissions), but the OIDC flow, the registry push and the attestation have not run. Run it on a pre-release tag first. |

Because the release workflow is untested, treat a first tag as a rehearsal, and verify the signature and attestation with `cosign verify` and `cosign verify-attestation` using the certificate identity printed in the workflow before you rely on them.

## Versioning

The workspace version is **0.1.0** (`ferrum version` prints it). The intended policy:

- **Before 1.0**, minor releases may contain breaking changes to the config schema, the admin API, metrics names or the CLI. The config `apiVersion` is `ferrum.io/v1alpha1`, which signals the same thing. Read the [changelog](../project/changelog.md) before upgrading and canary the change.
- **From 1.0**, [Semantic Versioning](https://semver.org) applies: breaking changes only in a major release.
- The controller and the data-plane image must be rolled from the same tag, because the controller can emit config fields that an older data plane rejects.
- The release gates in the PRD are not all met yet: a 72-hour soak and dedicated-host benchmarks are still open ([Production checklist](production.md#known-limitations), [Roadmap and status](../project/roadmap.md)).

## Cutting a release (intended flow)

1. Run `supply-chain.yml` by hand and confirm CI is green on the commit.
2. Update the changelog and the workspace version.
3. Tag `vX.Y.Z` and push the tag. `release.yml` builds, pushes, signs and attests the image.
4. Verify the signature and attestation by digest, and publish the SBOM artifact.

Until `release.yml` has run successfully once on a pre-release tag, this flow is a plan, not a proven procedure.
