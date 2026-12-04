#!/usr/bin/env bash
# helm upgrade --install the Ferrum chart into k3d cluster "ferrum" (namespace ferrum-system) with conformance values.
# Extra arguments are passed to helm (e.g. --set dataPlane.replicas=2).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck disable=SC1091
. "$HERE/VERSION"
helm --kube-context "k3d-$K3D_CLUSTER" upgrade --install ferrum "$ROOT/deploy/helm/ferrum-gateway" \
  --namespace ferrum-system --create-namespace --skip-crds -f "$HERE/values-conformance.yaml" \
  --set "image.tag=${FERRUM_IMAGE_TAG:-dev}" --wait --timeout 3m "$@"
kubectl --context "k3d-$K3D_CLUSTER" get gatewayclass ferrum
