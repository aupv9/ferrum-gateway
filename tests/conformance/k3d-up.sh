#!/usr/bin/env bash
# Create (idempotently) the k3d cluster "ferrum", install the pinned Gateway API standard CRDs,
# then optionally build/import images and helm-install Ferrum. Usage: k3d-up.sh [--no-build] [--no-helm]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
# shellcheck disable=SC1091
. "$HERE/VERSION"
BUILD=1; HELM=1
for a in "$@"; do case "$a" in --no-build) BUILD=0;; --no-helm) HELM=0;; *) echo "unknown arg $a" >&2; exit 2;; esac; done

if ! k3d cluster list "$K3D_CLUSTER" >/dev/null 2>&1; then
  k3d cluster create "$K3D_CLUSTER" --image "$K3S_IMAGE" --servers 1 --agents 2 --wait \
    --k3s-arg "--disable=traefik@server:*" --k3s-arg "--disable=servicelb@server:*"
else
  k3d cluster start "$K3D_CLUSTER" >/dev/null 2>&1 || true
fi
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
k3d kubeconfig merge "$K3D_CLUSTER" --kubeconfig-merge-default --kubeconfig-switch-context >/dev/null
CTX="k3d-$K3D_CLUSTER"
kubectl --context "$CTX" wait --for=condition=Ready nodes --all --timeout=180s

# CRDs: download, verify SHA-256, server-side apply.
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
local_copy="$HERE/gateway-api-standard-${GATEWAY_API_TAG}.yaml"
if [ -f "$local_copy" ]; then cp "$local_copy" "$tmp"; else curl -fsSL -o "$tmp" "$GATEWAY_API_CRDS_URL"; fi
got="$(shasum -a 256 "$tmp" | cut -d' ' -f1)"
[ "$got" = "$GATEWAY_API_CRDS_SHA256" ] || { echo "CRD checksum mismatch: $got" >&2; exit 1; }
kubectl --context "$CTX" apply --server-side --force-conflicts -f "$tmp"
kubectl --context "$CTX" wait --for=condition=Established crd --all --timeout=60s >/dev/null

if [ "$BUILD" = 1 ]; then "$HERE/build-images.sh"; fi
if [ "$HELM" = 1 ]; then "$HERE/install.sh"; fi
echo "cluster $K3D_CLUSTER ready (context $CTX)"
