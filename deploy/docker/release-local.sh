#!/usr/bin/env bash
# Local rehearsal of the release pipeline for the NATIVE platform only: build, push to a
# throwaway local registry, image SBOMs (CycloneDX + SPDX via syft), cosign sign + SBOM
# attestation with an EPHEMERAL key pair, then verification by digest (including a
# negative check with a wrong key). Multi-arch builds are CI's job
# (.github/workflows/release.yml, keyless signing): cross-arch builds under QEMU need far more
# disk and time and once filled the host disk and corrupted the colima docker store.
#
# Usage: deploy/docker/release-local.sh [tag]      (needs docker only; syft and cosign run
#        from pinned container images, nothing is installed on the host)
# Env:   MIN_FREE_GB (default 8)    abort if the host volume has less free space
#        DISK_CHECK_PATH            path on the host volume to check (default $HOME)
#        REGISTRY_PORT (5055)       published on the docker VM's loopback only
#        OUT_DIR                    where SBOMs and the public key are copied on the host
#                                   (default: mktemp -d; keep outside the repository)
#        KEEP=1                     leave registry/volume running for inspection
# Keys live only in a docker volume (the docker VM cannot see arbitrary host paths) that is
# deleted on exit; they never touch the repository.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
tag=${1:-local}
port=${REGISTRY_PORT:-5055}
arch=$(docker version -f '{{.Server.Arch}}')
platform=linux/$arch
if [ -n "${PLATFORMS:-}" ] && [ "$PLATFORMS" != "$platform" ]; then
  echo "release-local.sh builds the native platform ($platform) only; multi-arch is built in CI." >&2
  exit 2
fi
cosign_image=ghcr.io/sigstore/cosign/cosign:v2.5.3
syft_image=anchore/syft:v1.57.2
registry_image=registry:2
helper_image=busybox:1.37

free_gb=$(df -Pk "${DISK_CHECK_PATH:-$HOME}" | awk 'NR==2 {print int($4/1048576)}')
if [ "$free_gb" -lt "${MIN_FREE_GB:-8}" ]; then
  echo "only ${free_gb} GB free on the host; need MIN_FREE_GB=${MIN_FREE_GB:-8}. Aborting." >&2
  exit 3
fi
out=${OUT_DIR:-$(mktemp -d)}
case $out in "$root"/*) echo "OUT_DIR must be outside the repository" >&2; exit 2 ;; esac
mkdir -p "$out"

registry_name=ferrum-release-registry
work_vol=ferrum-release-work
repo=localhost:$port/ferrum-gateway
export COSIGN_PASSWORD=ephemeral-demo

cleanup() {
    if [ "${KEEP:-0}" != 1 ]; then
        docker rm -f "$registry_name" >/dev/null 2>&1 || true
        docker volume rm -f "$work_vol" >/dev/null 2>&1 || true
        docker rmi "$repo:$tag" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# Tool wrappers: host networking reaches the registry published on the VM's loopback.
cosign() {
    docker run --rm --user 0 --network host -e COSIGN_PASSWORD -v "$work_vol:/work" -w /work \
        "$cosign_image" "$@"
}
syft() {
    docker run --rm --network host -e SYFT_REGISTRY_INSECURE_USE_HTTP=true -v "$work_vol:/work" \
        "$syft_image" "$@"
}

docker rm -f "$registry_name" >/dev/null 2>&1 || true
docker volume rm -f "$work_vol" >/dev/null 2>&1 || true
docker volume create "$work_vol" >/dev/null
docker run -d --name "$registry_name" -p "127.0.0.1:$port:5000" "$registry_image" >/dev/null

echo "== build ($platform, FERRUM_FEATURES=kubernetes)"
# Default builder, so the persistent BuildKit cache is reused and no extra builder is created.
docker build --platform "$platform" \
    --file "$root/deploy/docker/Dockerfile" --build-arg FERRUM_FEATURES=kubernetes \
    --provenance=false --tag "$repo:$tag" "$root"

echo "== push"
docker push "$repo:$tag"
digest=$(docker inspect --format '{{index .RepoDigests 0}}' "$repo:$tag" | sed 's/.*@//')
case $digest in sha256:*) ;; *) echo "could not determine the pushed digest" >&2; exit 1 ;; esac
ref=$repo@$digest
echo "image digest: $digest"

echo "== SBOM (syft, by digest)"
syft "registry:$ref" -o cyclonedx-json=/work/image.cdx.json -o spdx-json=/work/image.spdx.json

echo "== ephemeral key pair + sign + attest"
cosign generate-key-pair --output-key-prefix demo
cosign sign --yes --key demo.key --allow-insecure-registry --tlog-upload=false "$ref"
cosign attest --yes --key demo.key --allow-insecure-registry --tlog-upload=false \
    --type cyclonedx --predicate image.cdx.json "$ref"
cosign attest --yes --key demo.key --allow-insecure-registry --tlog-upload=false \
    --type spdxjson --predicate image.spdx.json "$ref"

echo "== verify signature (expected to succeed)"
cosign verify --key demo.pub --allow-insecure-registry --private-infrastructure "$ref"
echo "== verify CycloneDX attestation (expected to succeed)"
cosign verify-attestation --key demo.pub --type cyclonedx --allow-insecure-registry \
    --private-infrastructure "$ref" >/dev/null
echo "== verify SPDX attestation (expected to succeed)"
cosign verify-attestation --key demo.pub --type spdxjson --allow-insecure-registry \
    --private-infrastructure "$ref" >/dev/null
echo "== verify with a different key (expected to fail)"
COSIGN_PASSWORD=x cosign generate-key-pair --output-key-prefix other >/dev/null
if cosign verify --key other.pub --allow-insecure-registry --private-infrastructure "$ref" >/dev/null 2>&1; then
    echo "unexpected: verification with the wrong key succeeded" >&2; exit 1
fi
echo "wrong key rejected"

# Copy only public artefacts out (SBOMs, public key); private keys stay in the volume.
for f in image.cdx.json image.spdx.json demo.pub; do
    docker run --rm -v "$work_vol:/work:ro" "$helper_image" cat "/work/$f" > "$out/$f"
done
echo "$ref" > "$out/image-ref.txt"
echo "image: $ref (public artefacts in $out)"
