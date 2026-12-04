#!/usr/bin/env bash
# Build the Ferrum image (native arch, via colima docker) and the conformance runner, import both into k3d.
# Usage: build-images.sh [--only ferrum|runner]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck disable=SC1091
. "$HERE/VERSION"
TAG="${FERRUM_IMAGE_TAG:-dev}"
ONLY="${2:-all}"
if [ "$ONLY" = all ] || [ "$ONLY" = ferrum ]; then
  docker build --file "$ROOT/deploy/docker/Dockerfile" --build-arg FERRUM_FEATURES=kubernetes \
    --tag "ferrum-gateway:$TAG" "$ROOT"
  k3d image import "ferrum-gateway:$TAG" --cluster "$K3D_CLUSTER" --mode direct
fi
if [ "$ONLY" = all ] || [ "$ONLY" = runner ]; then
  "$HERE/build-runner.sh"
fi
