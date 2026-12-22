#!/usr/bin/env bash
# FR-19 (RL-10) cluster lane: acceptance cases F (Kubernetes targets) and G (scaling and rollback) of
# docs/distributed-rate-limiting-plan.md against real data-plane pods, a TLS-only Redis 7.0.15 with a scoped ACL, and
# the chart's distributedRateLimit values. Runs on an ISOLATED k3d cluster (default "ferrum-drl", not the smoke and
# conformance cluster "ferrum"); the chart values are restored on exit, test credentials exist only in a 0700 run
# directory and in the cluster's Secrets, both removed on exit.
#
# Usage: distributed_rate_limit.sh [--create-cluster] [--delete-cluster] [--nested-sandbox] [--image-from DIR]
#                                  [--evidence-dir DIR] [--keep] [F] [G]
#   --create-cluster   create the k3d cluster (pinned K3S_IMAGE of tests/conformance/VERSION, 1 server + 2 agents) and
#                      install the pinned Gateway API CRDs and the chart with the conformance values
#   --delete-cluster   delete the cluster on exit (after the values are restored)
#   --nested-sandbox   runner quirks of nested containers (cgroup v1 host, no CAP_SYS_RESOURCE, nodes cannot pull):
#                      kubelet fail-cgroupv1=false, containerd restrict_oom_score_adj, kube-proxy conntrack untouched,
#                      and the k3s system images are imported instead of pulled
#   --image-from DIR   build ferrum-gateway:$FERRUM_IMAGE_TAG from prebuilt `ferrum` and `ferrum-controller` binaries in
#                      DIR (fixtures/distributed-rate-limit/Dockerfile.prebuilt) instead of deploy/docker/Dockerfile
#   --keep             keep the test namespaces (the chart values are still restored)
# Environment: DRL_CLUSTER (default ferrum-drl; DRL_CLUSTER=ferrum reuses the cluster of tests/conformance/k3d-up.sh),
# FERRUM_IMAGE_TAG (default dev).
# Needs docker, k3d, kubectl, helm, python3, openssl. Exit status 0 only when every check passed.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(cd "$HERE/../.." && pwd)"
FIX="$HERE/fixtures/distributed-rate-limit"
DRL_CLUSTER="${DRL_CLUSTER:-ferrum-drl}"
# shellcheck disable=SC1091
. "$ROOT/tests/conformance/VERSION"
export K3D_CLUSTER="$DRL_CLUSTER"
# shellcheck disable=SC1091
. "$HERE/lib.sh"
NS=drl-test; CACHE=drl-cache
TAG="${FERRUM_IMAGE_TAG:-dev}"
CREATE=0; DELETE=0; NESTED=0; IMAGE_FROM=""; KEEP=0; EVDIR=""; CASES=()
while [ $# -gt 0 ]; do case "$1" in
  --create-cluster) CREATE=1;; --delete-cluster) DELETE=1;; --nested-sandbox) NESTED=1;; --keep) KEEP=1;;
  --image-from) IMAGE_FROM="$2"; shift;; --evidence-dir) EVDIR="$2"; shift;;
  F|G) CASES+=("$1");; *) echo "unknown arg $1" >&2; exit 2;; esac; shift; done
[ ${#CASES[@]} -eq 0 ] && CASES=(F G)

WORK="$(mktemp -d "${TMPDIR:-/tmp}/drl-XXXXXX")"; chmod 700 "$WORK"
EVDIR="${EVDIR:-$WORK/evidence}"; mkdir -p "$EVDIR"
REALM="drl-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
REDIS_SN="redis.$CACHE.svc.cluster.local"
CHART="$ROOT/deploy/helm/ferrum-gateway"
HELM_BASE=(helm --kube-context "$CTX" upgrade --install ferrum "$CHART" --namespace "$SYS" --create-namespace --skip-crds
  -f "$ROOT/tests/conformance/values-conformance.yaml" --set "image.tag=$TAG" --wait)
SAVED_VALUES=""; RESTORE=0

cleanup() {
  local rc=$?
  if [ "$RESTORE" = 1 ]; then
    log "restoring the chart values"
    if [ -n "$SAVED_VALUES" ]; then
      helm --kube-context "$CTX" upgrade ferrum "$CHART" -n "$SYS" --skip-crds --reset-values -f "$SAVED_VALUES" --wait --timeout 4m >/dev/null 2>&1 \
        || log "WARN could not restore the saved chart values"
    else
      "${HELM_BASE[@]}" --timeout 4m >/dev/null 2>&1 || log "WARN could not restore the default chart values"
    fi
    K -n "$SYS" get configmap ferrum-ratelimit >/dev/null 2>&1 && log "WARN ratelimit ConfigMap still present after restore"
  fi
  if [ "$KEEP" = 0 ] && K get ns "$NS" >/dev/null 2>&1; then
    K delete namespace "$NS" "$CACHE" drl-platform drl-acme drl-globex --wait=false --ignore-not-found >/dev/null 2>&1
  fi
  rm -rf "$WORK/material" "$WORK"/values-*.json
  [ "$EVDIR" = "$WORK/evidence" ] || rm -rf "$WORK"
  if [ "$DELETE" = 1 ]; then k3d cluster delete "$CLUSTER" >/dev/null 2>&1 && log "deleted cluster $CLUSTER"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Import images into every node. `k3d image import` cannot export multi-platform images of Docker's containerd image
# store ("content digest not found"), so fall back to a single-platform `docker save` and `ctr import` per node.
import_images() {
  local img node tar="$WORK/images.tar"
  for img in "$@"; do docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null || return 1; done
  if k3d image import "$@" --cluster "$CLUSTER" --mode direct >/dev/null 2>&1; then return 0; fi
  docker save --platform "linux/$(docker version -f '{{.Server.Arch}}')" -o "$tar" "$@" || return 1
  for node in $(docker ps --filter "label=k3d.cluster=$CLUSTER" --filter label=k3d.role --format '{{.Names}} {{.Label "k3d.role"}}' \
      | awk '$2=="server"||$2=="agent"{print $1}'); do
    docker cp "$tar" "$node:/tmp/images.tar" >/dev/null && docker exec "$node" ctr -n k8s.io images import /tmp/images.tar >/dev/null 2>&1 \
      && docker exec "$node" rm -f /tmp/images.tar || return 1
  done
  rm -f "$tar"
}

create_cluster() {
  local args=(--image "$K3S_IMAGE" --servers 1 --agents 2 --wait --timeout 300s
    --k3s-arg "--disable=traefik@server:*" --k3s-arg "--disable=servicelb@server:*" --kubeconfig-update-default=false)
  if [ "$NESTED" = 1 ]; then
    args+=(--k3s-arg "--kubelet-arg=fail-cgroupv1=false@all:*" --k3s-arg "--kube-proxy-arg=conntrack-max-per-core=0@all:*"
      --volume "$FIX/containerd-oom.toml:/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/oom.toml@all")
  fi
  env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy k3d cluster create "$CLUSTER" "${args[@]}" || return 1
}

log "FR-19 cluster lane: cluster $CLUSTER, cases ${CASES[*]}, evidence $EVDIR"
for t in docker k3d kubectl helm python3 openssl; do command -v "$t" >/dev/null || { echo "missing tool: $t" >&2; exit 2; }; done
CREATED=0
if ! k3d cluster list "$CLUSTER" >/dev/null 2>&1; then
  [ "$CREATE" = 1 ] || { echo "cluster $CLUSTER missing: pass --create-cluster" >&2; exit 2; }
  log "creating cluster $CLUSTER ($K3S_IMAGE)"; create_cluster || { echo "cluster creation failed" >&2; exit 1; }
  CREATED=1
fi
k3d kubeconfig merge "$CLUSTER" --kubeconfig-merge-default >/dev/null
if [ "$NESTED" = 1 ] && [ "$CREATED" = 1 ]; then
  log "importing k3s system images (nodes cannot pull)"
  # shellcheck disable=SC2046
  import_images $(K get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' | sort -u) \
    "$(docker exec "k3d-$CLUSTER-server-0" sh -c "grep -o 'sandbox = \"[^\"]*' /var/lib/rancher/k3s/agent/etc/containerd/config.toml | cut -d'\"' -f2")" \
    || log "WARN system image import failed"
  K -n kube-system delete pod --all --wait=false >/dev/null 2>&1   # retry sandboxes that failed before the import
fi
K wait --for=condition=Ready nodes --all --timeout=180s >/dev/null || { echo "nodes not Ready" >&2; exit 1; }

log "images"
if [ -n "$IMAGE_FROM" ]; then
  docker build -q -f "$FIX/Dockerfile.prebuilt" -t "ferrum-gateway:$TAG" "$IMAGE_FROM" >/dev/null || { echo "image build failed" >&2; exit 1; }
elif ! docker image inspect "ferrum-gateway:$TAG" >/dev/null 2>&1; then
  docker build --file "$ROOT/deploy/docker/Dockerfile" --build-arg FERRUM_FEATURES=kubernetes -t "ferrum-gateway:$TAG" "$ROOT" || exit 1
fi
REDIS_IMAGE=redis:7.0.15; PY_IMAGE=python:3.13-slim-trixie; NGINX_IMAGE=nginx:1.27-alpine
import_images "ferrum-gateway:$TAG" "$REDIS_IMAGE" "$PY_IMAGE" "$CURL_IMAGE" "$ECHO_IMAGE" "$NGINX_IMAGE" \
  || { echo "image import failed" >&2; exit 1; }
IMAGE_ID="$(docker image inspect "ferrum-gateway:$TAG" -f '{{.Id}}')"

if ! K get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1; then
  log "Gateway API CRDs $GATEWAY_API_TAG"
  crds="$ROOT/tests/conformance/gateway-api-standard-${GATEWAY_API_TAG}.yaml"
  [ "$(shasum -a 256 "$crds" | cut -d' ' -f1)" = "$GATEWAY_API_CRDS_SHA256" ] || { echo "CRD checksum mismatch" >&2; exit 1; }
  K apply --server-side --force-conflicts -f "$crds" >/dev/null && K wait --for=condition=Established crd --all --timeout=60s >/dev/null
fi
if helm --kube-context "$CTX" -n "$SYS" status ferrum >/dev/null 2>&1; then
  SAVED_VALUES="$WORK/saved-values.yaml"; helm --kube-context "$CTX" -n "$SYS" get values ferrum -o yaml > "$SAVED_VALUES"
fi
RESTORE=1
log "chart with conformance values (image ferrum-gateway:$TAG)"
"${HELM_BASE[@]}" --timeout 4m >/dev/null || { echo "helm install failed" >&2; exit 1; }
K get gatewayclass ferrum >/dev/null || exit 1

if K get ns "$NS" "$CACHE" drl-platform drl-acme drl-globex --ignore-not-found -o name 2>/dev/null | grep -q .; then
  log "removing the namespaces of a previous run"
  K delete namespace "$NS" "$CACHE" drl-platform drl-acme drl-globex --ignore-not-found --wait=true --timeout=180s >/dev/null 2>&1
fi
log "Redis 7.0.15 (TLS only, scoped ACL, per-run CA and passwords) in $CACHE"
python3 -B -I "$FIX/drl.py" material --dir "$WORK/material" --server-name "$REDIS_SN" --realm "$REALM" >/dev/null || exit 1
K create namespace "$CACHE" --dry-run=client -o yaml | K apply -f - >/dev/null
K create namespace "$NS" --dry-run=client -o yaml | K apply -f - >/dev/null
M="$WORK/material"
K -n "$CACHE" create secret generic drl-redis-server --from-file="$M/server" >/dev/null || exit 1
K -n "$NS" create secret generic drl-redis-admin --from-file="$M/admin" >/dev/null || exit 1
K -n "$NS" create secret generic drl-redis-v1 --from-file=ca.crt="$M/backend-v1/ca.crt" \
  --from-file=username="$M/backend-v1/username" --from-file=password="$M/backend-v1/password" >/dev/null || exit 1
K -n "$CACHE" apply -f - >/dev/null <<YAML
apiVersion: apps/v1
kind: Deployment
metadata: {name: redis}
spec:
  replicas: 1
  selector: {matchLabels: {app: redis}}
  template:
    metadata: {labels: {app: redis}}
    spec:
      securityContext: {runAsUser: 999, runAsGroup: 999, fsGroup: 999, runAsNonRoot: true}
      containers:
        - name: redis
          image: $REDIS_IMAGE
          imagePullPolicy: IfNotPresent
          command: [redis-server, /conf/redis.conf]
          ports: [{containerPort: 6380}]
          readinessProbe: {tcpSocket: {port: 6380}, periodSeconds: 1}
          volumeMounts: [{name: conf, mountPath: /conf, readOnly: true}, {name: data, mountPath: /data}]
      volumes:
        - {name: conf, secret: {secretName: drl-redis-server, defaultMode: 0440}}
        - {name: data, emptyDir: {}}
---
apiVersion: v1
kind: Service
metadata: {name: redis}
spec:
  selector: {app: redis}
  ports: [{port: 6380, targetPort: 6380}]
YAML
K -n "$CACHE" rollout status deploy/redis --timeout=120s >/dev/null || { echo "Redis did not start" >&2; exit 1; }

log "fixtures in $NS: client, echo, counting upstream, h2c backend, load pod"
setup_namespace
K -n "$NS" create configmap drl-scripts --from-file="$FIX/drl.py" --from-file="$ROOT/tests/integration/redis_fixture.py" \
  --dry-run=client -o yaml | K apply -f - >/dev/null
K -n "$NS" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: drl-load, labels: {app: drl-load}}
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - name: py
      image: $PY_IMAGE
      imagePullPolicy: IfNotPresent
      command: [sleep, infinity]
      volumeMounts: [{name: scripts, mountPath: /drl}, {name: admin, mountPath: /etc/drl-admin, readOnly: true}]
    - {name: curl, image: $CURL_IMAGE, imagePullPolicy: IfNotPresent, command: [sleep, infinity]}
  volumes:
    - {name: scripts, configMap: {name: drl-scripts}}
    - {name: admin, secret: {secretName: drl-redis-admin, defaultMode: 0400}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: counter}
spec:
  replicas: 1
  selector: {matchLabels: {app: counter}}
  template:
    metadata: {labels: {app: counter}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: counter
          image: $PY_IMAGE
          imagePullPolicy: IfNotPresent
          command: [python3, -B, -I, /drl/drl.py, serve-counter]
          ports: [{containerPort: 8080}]
          readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 1}
          volumeMounts: [{name: scripts, mountPath: /drl}]
      volumes: [{name: scripts, configMap: {name: drl-scripts}}]
---
apiVersion: v1
kind: Service
metadata: {name: counter}
spec:
  selector: {app: counter}
  ports: [{port: 8080, targetPort: 8080}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: grpc-echo}
data:
  default.conf: |
    server {
      listen 8080 http2;
      location / { default_type application/grpc; add_header grpc-status 0 always; return 200 "grpc-marker"; }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: grpc-echo}
spec:
  replicas: 1
  selector: {matchLabels: {app: grpc-echo}}
  template:
    metadata: {labels: {app: grpc-echo}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: nginx
          image: $NGINX_IMAGE
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: 8080}]
          volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}]
          readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 1}
      volumes: [{name: conf, configMap: {name: grpc-echo}}]
---
apiVersion: v1
kind: Service
metadata: {name: grpc-echo}
spec:
  selector: {app: grpc-echo}
  ports: [{port: 8080, targetPort: 8080, appProtocol: kubernetes.io/h2c}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: drl-gw}
spec:
  gatewayClassName: ferrum
  listeners: [{name: http, port: 80, protocol: HTTP}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders}
spec:
  parentRefs: [{name: drl-gw}]
  hostnames: [a.drl.test, b.drl.test]
  rules:
    - matches: [{path: {type: PathPrefix, value: /v1}}, {path: {type: PathPrefix, value: /v2}}]
      backendRefs: [{name: counter, port: 8080}]
    - matches: [{path: {type: PathPrefix, value: /alt}, headers: [{name: x-alt, value: "1"}]}]
      backendRefs: [{name: counter, port: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: inventory}
spec:
  parentRefs: [{name: drl-gw}]
  hostnames: [inv.drl.test]
  rules: [{backendRefs: [{name: counter, port: 8080}]}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: free}
spec:
  parentRefs: [{name: drl-gw}]
  hostnames: [free.drl.test]
  rules: [{backendRefs: [{name: counter, port: 8080}]}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: orders}
spec:
  parentRefs: [{name: drl-gw}]
  rules:
    - matches: [{method: {service: pkg.Echo, method: Say}}]
      backendRefs: [{name: grpc-echo, port: 8080}]
YAML
for d in counter grpc-echo; do K -n "$NS" rollout status "deploy/$d" --timeout=120s >/dev/null || { echo "$d not ready" >&2; exit 1; }; done
K -n "$NS" wait --for=condition=Ready pod/drl-load --timeout=120s >/dev/null || { echo "drl-load not ready" >&2; exit 1; }
K -n "$NS" exec drl-load -c py -- python3 -B -I /drl/drl.py time "{\"redis\":\"$REDIS_SN\",\"serverName\":\"$REDIS_SN\"}" >/dev/null \
  || { echo "admin connection to Redis failed" >&2; exit 1; }
wait_programmed drl-gw 180s || { echo "Gateway drl-gw not Programmed" >&2; exit 1; }

log "enabling the FR-19 policy (backend drl-test/drl-gw, Secret drl-redis-v1, 2 data-plane replicas)"
POD_CIDR="$(KN get pod client -o jsonpath='{.status.podIP}' | awk -F. '{print $1"."$2".0.0/16"}')"
HELM_JSON="$(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${HELM_BASE[@]}")"
export DRL_CTX="$CTX" DRL_NS="$NS" DRL_SYS="$SYS" DRL_REALM="$REALM" DRL_REDIS_HOST="$REDIS_SN" DRL_HELM="$HELM_JSON" \
  DRL_WORK="$WORK" DRL_POD_CIDR="$POD_CIDR" DRL_EVIDENCE="$EVDIR/rl10-evidence.json" DRL_IMAGE_ID="$IMAGE_ID"
python3 -B -I - <<'PY' > "$WORK/values-initial.json" || exit 1
import json, os, sys
ns, realm, redis = os.environ["DRL_NS"], os.environ["DRL_REALM"], os.environ["DRL_REDIS_HOST"]
def pol(name, refs, rate, burst):
    return {"name": name, "targetRefs": [{"kind": k, "namespace": ns, "name": n} for k, n in refs],
            "requestsPerSecond": rate, "burst": burst, "generation": 1, "failureMode": "closed"}
print(json.dumps({"distributedRateLimit": {"enabled": True, "policy": {
    "backends": [{"gateway": f"{ns}/drl-gw", "realm": realm, "endpoint": f"{redis}:6380", "serverName": redis,
                  "secretName": "drl-redis-v1", "timeoutMs": 250, "maxConnections": 8}],
    "policies": [pol("orders", [("HTTPRoute", "orders"), ("HTTPRoute", "inventory")], 1, 6),
                 pol("orders-grpc", [("GRPCRoute", "orders")], 1, 4),
                 pol("load", [("HTTPRoute", "load")], 20, 40)]}}}))
PY
"${HELM_BASE[@]}" --timeout 4m -f "$WORK/values-initial.json" --set dataPlane.replicas=2 >/dev/null || { echo "helm upgrade with the policy failed" >&2; exit 1; }

log "running cases ${CASES[*]}"
python3 -B "$FIX/drl_suite.py" "${CASES[@]}"; rc=$?
if [ -s "$DRL_EVIDENCE" ]; then
  python3 -I - "$DRL_EVIDENCE" "$IMAGE_ID" "$(git -C "$ROOT" rev-parse HEAD 2>/dev/null)" "$(git -C "$ROOT" status --porcelain | wc -l | tr -d ' ')" <<'PY'
import json, sys
p, image, rev, dirty = sys.argv[1:]
ev = json.load(open(p)); ev.update(image_id=image, commit=rev, dirty_files=int(dirty)); json.dump(ev, open(p, "w"), indent=1, sort_keys=True)
PY
fi
log "evidence: $DRL_EVIDENCE"
exit "$rc"
