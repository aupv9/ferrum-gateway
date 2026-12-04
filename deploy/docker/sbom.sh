#!/usr/bin/env bash
# Generate CycloneDX SBOMs: one for the Rust workspace (cargo-cyclonedx, from Cargo.lock)
# and, when an image reference is given, one for the OCI image contents (syft).
#
# Usage: deploy/docker/sbom.sh OUT_DIR [IMAGE_REF]
# Runs in containers; nothing is installed on the host. Versions are pinned below.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
out=$(mkdir -p "${1:?usage: sbom.sh OUT_DIR [IMAGE_REF]}" && cd "$1" && pwd)
image=${2:-}
cyclonedx_version=0.5.10
syft_image=anchore/syft:v1.57.2
rust_image=rust:1.98.1-slim-trixie

# cargo-cyclonedx emits one bom per crate; --target-in-filename is avoided, files are
# collected from each crate directory in a scratch copy so the repository stays clean.
docker run --rm -v "$root:/src:ro" -v "$out:/out" "$rust_image" bash -euo pipefail -c "
    apt-get update -qq && apt-get install -y -qq --no-install-recommends build-essential cmake libssl-dev pkg-config >/dev/null
    cargo install --locked cargo-cyclonedx --version $cyclonedx_version >/dev/null 2>&1
    mkdir /work && cd /src && tar -c --exclude=./target . | tar -x -C /work && cd /work
    cargo cyclonedx --format json --all-features --spec-version 1.5
    mkdir -p /out/workspace && for f in crates/*/*.cdx.json; do cp \"\$f\" /out/workspace/; done
"
ls "$out/workspace"

if [ -n "$image" ]; then
    # One SBOM per platform of the image. --network host reaches a registry published on the
    # VM's loopback; the insecure-HTTP switch is only for that local rehearsal registry.
    for platform in linux/arm64 linux/amd64; do
        docker run --rm --network host -e SYFT_REGISTRY_INSECURE_USE_HTTP=true -v "$out:/out" "$syft_image" \
            --platform "$platform" "registry:$image" -o "cyclonedx-json=/out/image-${platform#linux/}.cdx.json"
    done
fi
