# Shared helpers for the Ferrum Kubernetes smoke suite (bash + kubectl + python3 + openssl). Sourced by run.sh.
# shellcheck shell=bash
CLUSTER="${K3D_CLUSTER:-ferrum}"
CTX="k3d-$CLUSTER"
NS=ferrum-smoke           # test namespace
SYS=ferrum-system         # controller namespace
K() { kubectl --context "$CTX" "$@"; }
KN() { kubectl --context "$CTX" -n "$NS" "$@"; }

PASSED=0; FAILED=0; FAILURES=()
log()  { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
pass() { PASSED=$((PASSED+1)); log "PASS $*"; }
fail() { FAILED=$((FAILED+1)); FAILURES+=("$*"); log "FAIL $*"; }
check() { # check "desc" cmd...   (cmd evaluated with eval-free argv)
  local d="$1"; shift
  if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi
}
retry() { # retry <seconds> <interval> cmd...  -> 0 once cmd succeeds
  local limit="$1" step="$2"; shift 2
  local end=$((SECONDS+limit))
  while :; do
    if "$@" >/dev/null 2>&1; then return 0; fi
    [ "$SECONDS" -ge "$end" ] && return 1
    sleep "$step"
  done
}

# hash8 = first 8 hex of sha256("<ns>/<name>"), the label ferrum.io/gateway-hash (contract ResourceNames)
gw_hash() { printf '%s/%s' "$1" "$2" | shasum -a 256 | cut -c1-8; }
gw_sel()  { echo "ferrum.io/gateway-hash=$(gw_hash "$1" "$2")"; }
# object name of a given kind provisioned for Gateway $NS/$1
gw_obj()  { KN get "$2" -l "$(gw_sel "$NS" "$1")" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null; }
gw_ip()   { KN get svc -l "$(gw_sel "$NS" "$1")" -o jsonpath='{.items[0].spec.clusterIP}' 2>/dev/null; }
gw_pods() { KN get pods -l "$(gw_sel "$NS" "$1")" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null; }
config_secret() { KN get secret -l "$(gw_sel "$NS" "$1")" -o jsonpath='{.items[0].metadata.name}'; }
status_cm()     { KN get configmap -l "$(gw_sel "$NS" "$1")" -o jsonpath='{.items[0].metadata.name}'; }

wait_programmed() { KN wait --for=condition=Programmed "gateway/$1" --timeout="${2:-120s}" >/dev/null 2>&1; }

# In-cluster client pod running curl (cluster addresses are ClusterIPs, unreachable from the macOS host).
CURL_IMAGE=curlimages/curl:8.10.1
ECHO_IMAGE=busybox:1.37
ensure_images() {
  local img
  for img in "$CURL_IMAGE" "$ECHO_IMAGE"; do
    docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img" >/dev/null
    k3d image import "$img" --cluster "$CLUSTER" --mode direct >/dev/null 2>&1 || true
  done
}
setup_namespace() {
  K create namespace "$NS" --dry-run=client -o yaml | K apply -f - >/dev/null
  KN apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: client, labels: {app: client}}
spec:
  terminationGracePeriodSeconds: 0
  containers:
    - {name: curl, image: $CURL_IMAGE, imagePullPolicy: IfNotPresent, command: [sleep, infinity]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: echo}
spec:
  replicas: 1
  selector: {matchLabels: {app: echo}}
  template:
    metadata: {labels: {app: echo}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: echo
          image: $ECHO_IMAGE
          imagePullPolicy: IfNotPresent
          command: [sh, -c, 'mkdir -p /www && echo "\$HOSTNAME" > /www/index.html && exec httpd -f -p 8080 -h /www']
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /, port: 8080}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: echo}
spec:
  selector: {app: echo}
  ports: [{port: 8080, targetPort: 8080}]
YAML
  KN wait --for=condition=Ready pod/client --timeout=120s >/dev/null
  KN rollout status deploy/echo --timeout=120s >/dev/null
}
# curl from the client pod; prints body
xcurl() { KN exec client -- curl -sS --max-time 3 "$@"; }
# http_ok <ip> <port> [path]
http_ok() { [ "$(KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 "http://$1:$2${3:-/}")" = 200 ]; }

# Background request loop inside the client pod. start_loop <name> <count> <url> [curl args...]; result in /tmp/<name>.
start_loop() {
  local n="$1" count="$2"; shift 2
  KN exec client -- sh -c "rm -f /tmp/$n; f=0; i=0; while [ \$i -lt $count ]; do \
    c=\$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 $* 2>/dev/null); [ \"\$c\" = 200 ] || f=\$((f+1)); i=\$((i+1)); sleep 0.1; done; echo \$f > /tmp/$n" \
    >/dev/null 2>&1 &
  LOOP_PIDS+=($!)
}
loop_failures() { # loop_failures <name> -> prints failure count (waits for completion)
  retry 120 1 KN exec client -- test -s "/tmp/$1" || { echo "timeout"; return; }
  KN exec client -- cat "/tmp/$1"
}
LOOP_PIDS=()

# Pod identity for "no restart" assertions
pod_ids() { KN get pods -l "$(gw_sel "$NS" "$1")" -o jsonpath='{range .items[*]}{.metadata.uid}:{.status.containerStatuses[0].restartCount}{"\n"}{end}' | sort; }

summary() {
  log "passed=$PASSED failed=$FAILED"
  for f in "${FAILURES[@]:-}"; do [ -n "$f" ] && log "  failed: $f"; done
  [ "$FAILED" -eq 0 ]
}
