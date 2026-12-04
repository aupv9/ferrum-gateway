#!/usr/bin/env bash
# Build the ferrum-conformance-runner image (go test -c of the pinned suite, inside Docker) and import it into k3d.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/VERSION"
IMG="ferrum-conformance-runner:${GATEWAY_API_TAG}"
docker build --file "$HERE/Dockerfile.runner" \
  --build-arg GO_IMAGE="$GO_TOOLCHAIN_IMAGE" --build-arg GATEWAY_API_TAG="$GATEWAY_API_TAG" \
  --build-arg GATEWAY_API_SHA="$GATEWAY_API_SHA" --tag "$IMG" "$HERE"
if k3d cluster list "$K3D_CLUSTER" >/dev/null 2>&1; then
  k3d image import "$IMG" --cluster "$K3D_CLUSTER" --mode direct
fi
