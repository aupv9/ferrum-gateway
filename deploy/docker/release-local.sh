#!/usr/bin/env bash
# Local rehearsal of the release pipeline: multi-arch build into a throwaway local
# registry, manifest check for both platforms, and signing/verification with an
# EPHEMERAL cosign key. The CI workflow (.github/workflows/release.yml) uses keyless
# signing instead; this script never touches a real registry and never commits keys.
#
# Usage: deploy/docker/release-local.sh [tag]      (requires docker buildx, cosign v2+/v3 on PATH)
# Env:   PLATFORMS (default: the docker server's native platform only; cross-arch builds run under
#        QEMU and need far more disk and time — leave them to CI unless you have >= 40 GB free),
#        MIN_FREE_GB (default 15), REGISTRY_PORT, KEEP=1 to leave registry/builder running,
#        KEY_DIR (default: mktemp -d; keep outside the repository)
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
tag=${1:-local}
port=${REGISTRY_PORT:-5055}
registry=localhost:$port
repo=$registry/ferrum-gateway
platforms=${PLATFORMS:-linux/$(docker version -f '{{.Server.Arch}}')}
# A local QEMU amd64 build once filled the host disk and corrupted the colima docker store.
free_gb=$(df -Pk "${DISK_CHECK_PATH:-$HOME}" | awk 'NR==2 {print int($4/1048576)}')
if [ "$free_gb" -lt "${MIN_FREE_GB:-15}" ]; then
  echo "only ${free_gb} GB free on the host; need MIN_FREE_GB=${MIN_FREE_GB:-15}. Aborting." >&2
  exit 3
fi
builder=ferrum-release-builder
registry_name=ferrum-release-registry
key_dir=${KEY_DIR:-$(mktemp -d)}
case $key_dir in "$root"/*) echo "KEY_DIR must be outside the repository" >&2; exit 2 ;; esac

cleanup() {
    if [ "${KEEP:-0}" != 1 ]; then
        docker rm -f "$registry_name" >/dev/null 2>&1 || true
        docker buildx rm "$builder" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

docker rm -f "$registry_name" >/dev/null 2>&1 || true
docker run -d --name "$registry_name" -p "127.0.0.1:$port:5000" registry:2 >/dev/null
# The docker-container driver is required for multi-platform output; host networking
# lets BuildKit push to the registry published on the VM's loopback.
docker buildx inspect "$builder" >/dev/null 2>&1 ||
    docker buildx create --name "$builder" --driver docker-container --driver-opt network=host >/dev/null

docker buildx build --builder "$builder" --platform "$platforms" \
    --file "$root/deploy/docker/Dockerfile" --build-arg FERRUM_FEATURES=kubernetes \
    --provenance=false --tag "$repo:$tag" --push "$root"

echo "== manifest"
docker buildx imagetools inspect "$repo:$tag"
# A multi-platform push is an OCI index; list its platforms and require exactly the requested set.
docker buildx imagetools inspect "$repo:$tag" --raw | python3 -c '
import json, sys
index = json.load(sys.stdin)
found = sorted("{os}/{architecture}".format(**m["platform"]) for m in index.get("manifests", []))
print("platforms:", found)
assert found == sorted(sys.argv[1].split(",")) or (len(sys.argv[1].split(",")) == 1 and "manifests" not in index), found
' "$platforms"
digest=$(docker buildx imagetools inspect "$repo:$tag" --format '{{.Manifest.Digest}}')
ref=$repo@$digest

umask 077; mkdir -p "$key_dir"
COSIGN_PASSWORD=${COSIGN_PASSWORD:-ephemeral-demo} cosign generate-key-pair --output-key-prefix "$key_dir/demo"
export COSIGN_PASSWORD=${COSIGN_PASSWORD:-ephemeral-demo}
cosign sign --yes --key "$key_dir/demo.key" --allow-insecure-registry --tlog-upload=false "$ref"
echo "== verify (expected to succeed)"
cosign verify --key "$key_dir/demo.pub" --allow-insecure-registry --private-infrastructure "$ref"
echo "== verify with a different key (expected to fail)"
COSIGN_PASSWORD=x cosign generate-key-pair --output-key-prefix "$key_dir/other" >/dev/null
if cosign verify --key "$key_dir/other.pub" --allow-insecure-registry --private-infrastructure "$ref" >/dev/null 2>&1; then
    echo "unexpected: verification with the wrong key succeeded" >&2; exit 1
fi
echo "wrong key rejected"
echo "$ref" > "$key_dir/image-ref.txt"
echo "image: $ref (keys in $key_dir; delete after the demo)"
