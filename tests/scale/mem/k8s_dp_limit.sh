#!/usr/bin/env bash
# Data-plane memory limit validation (round 6, docs/benchmarks/memory.md "Data-plane resources").
# usage: k8s_dp_limit.sh prep                       # 5000 HTTPRoutes (10,000 compiled) on gateway ferrum-scale/scale
#        k8s_dp_limit.sh run <outdir> <limit|none> <conns> <hold_s>
#        k8s_dp_limit.sh restore                    # helm upgrade back to chart defaults
#        k8s_dp_limit.sh cleanup                    # delete load pod and (optionally) namespace ferrum-scale
# run: helm upgrade with dataPlane.resources.limits.memory=<limit> (rolls the data plane), waits for it to
# serve 5000 routes, starts a loadgen pod (tests/scale/loadgen.py, keep-alive touches) holding <conns>
# connections for <hold_s> s, and samples every 5 s: VmRSS/VmHWM, cgroup memory.current/memory.peak,
# restartCount, lastState reason. INDICATIVE: single macOS laptop, k3d in colima, generator on the same VM.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$HERE/../../.."; GEN="$HERE/../k8s/gen_routes.py"
CTX=k3d-ferrum; NS=ferrum-scale; LOADIMG=ferrum-scale:local
K() { kubectl --context $CTX "$@"; }; KN() { K -n $NS "$@"; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
hash8() { printf '%s/%s' "$NS" scale | shasum -a 256 | cut -c1-8; }
dp_pod() { KN get pods -l "ferrum.io/gateway-hash=$(hash8)" --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}' 2>/dev/null; }
dp_ip() { KN get svc -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[0].spec.clusterIP}'; }
serving() { [ "$(KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $1" "http://$2/" 2>/dev/null)" = 200 ]; }
sample() { # outfile tag
  local p; p=$(dp_pod); [ -z "$p" ] && { echo "{\"t\":$SECONDS,\"tag\":\"$2\",\"pod\":null}" >> "$1"; return; }
  local st; st=$(KN get pod "$p" -o jsonpath='{.status.containerStatuses[0].restartCount}{" "}{.status.containerStatuses[0].lastState.terminated.reason}{" "}{.status.containerStatuses[0].lastState.terminated.exitCode}' 2>/dev/null)
  local m; m=$(KN exec "$p" -- sh -c 'cat /proc/1/status; echo CG; cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.max 2>/dev/null' 2>/dev/null | awk '/^VmRSS/{r=$2}/^VmHWM/{h=$2}/^CG/{cg=1;next}cg{v[++n]=$1}END{printf "%d %d %s %s %s", r+0,h+0,v[1]+0,v[2]+0,v[3]}')
  read -r r h cur peak max <<<"$m"
  read -r rc lr ec <<<"$st"
  # same request as the liveness probe, timed (an exec: includes exec latency under host load)
  local hz; hz=$(KN exec "$p" -- curl -s -o /dev/null --max-time 5 -w '%{http_code} %{time_total}' http://127.0.0.1:9090/healthz 2>/dev/null || echo "fail 5")
  local la; la=$(uptime | sed 's/.*load averages*: //' | awk '{print $1}')
  echo "{\"t\":$SECONDS,\"tag\":\"$2\",\"pod\":\"$p\",\"vmrss_kib\":$r,\"vmhwm_kib\":$h,\"cg_current_b\":$cur,\"cg_peak_b\":$peak,\"cg_max\":\"$max\",\"restarts\":${rc:-0},\"last_reason\":\"${lr:-}\",\"last_exit\":\"${ec:-}\",\"healthz\":\"$hz\",\"host_load1\":\"$la\"}" >> "$1"
}
case "${1:-}" in
  prep)
    bash "$HERE/../k8s_churn.sh" setup >&2
    python3 "$GEN" 0 5000 | KN apply -f - >/dev/null
    last=$(python3 "$GEN" 4998 1 --hosts); ip=$(dp_ip); t0=$SECONDS
    until serving "$last" "$ip"; do [ $((SECONDS-t0)) -gt 900 ] && { log "timeout"; exit 1; }; sleep 3; done
    log "5000 routes serving after $((SECONDS-t0)) s" ;;
  run)
    OUT="$2"; LIM="$3"; CONNS="$4"; HOLD="$5"; mkdir -p "$OUT"; F="$OUT/samples.jsonl"; : > "$F"
    last=$(python3 "$GEN" 4998 1 --hosts)
    args=(); [ "$LIM" != none ] && args=(--set "dataPlane.resources.limits.memory=$LIM")
    "$ROOT/tests/conformance/install.sh" "${args[@]}" >&2
    ip=""; t0=$SECONDS
    # the Deployment rolls; wait until the pod serving 5000 routes is the only Running one
    while :; do ip=$(dp_ip); [ -n "$ip" ] && serving "$last" "$ip" && break
      [ $((SECONDS-t0)) -gt 900 ] && { log "timeout waiting for data plane"; exit 1; }; sleep 3; done
    KN rollout status deploy -l "ferrum.io/gateway-hash=$(hash8)" --timeout=300s >&2
    # fresh pod so VmHWM and cgroup memory.peak cover only this run
    KN rollout restart deploy -l "ferrum.io/gateway-hash=$(hash8)" >&2; sleep 3
    KN rollout status deploy -l "ferrum.io/gateway-hash=$(hash8)" --timeout=300s >&2
    until serving "$last" "$(dp_ip)"; do sleep 2; done
    log "data plane ready after $((SECONDS-t0)) s; limit=$LIM"
    KN get deploy -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[0].spec.template.spec.containers[0].resources}' > "$OUT/dp-resources.json"
    sample "$F" idle
    # Held connections target their own nginx backend (worker_connections 65536, keepalive 300 s). (Early attempts
    # on the shared busybox backends held only ~1000 connections; the cause was most likely the 1024-fd limit of the
    # data plane, fixed by raise_nofile_limit, see docs/benchmarks/memory.md. A RequestRedirect route sends
    # Connection: close, so it cannot hold connections.)
    host=hold.example.test
    # 5000 two-rule routes already fill the 10,000 compiled-route cap (the newest route is left out
    # with RouteLimitExceeded), so make room for the one-rule hold route by removing route 4999.
    python3 "$GEN" 4999 1 | KN delete -f - --ignore-not-found >/dev/null
    KN apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: hold-be}
data:
  nginx.conf: |
    worker_processes 2;
    worker_rlimit_nofile 200000;
    pid /tmp/nginx.pid;
    events { worker_connections 65536; }
    http {
      access_log off; client_body_temp_path /tmp/c; proxy_temp_path /tmp/p; fastcgi_temp_path /tmp/f; uwsgi_temp_path /tmp/u; scgi_temp_path /tmp/s;
      keepalive_timeout 300s; keepalive_requests 100000;
      server { listen 8080 backlog=4096; location / { return 200 "ok\n"; } }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: hold-be}
spec:
  replicas: 1
  selector: {matchLabels: {app: hold-be}}
  template:
    metadata: {labels: {app: hold-be}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: nginx
          image: nginx:1.27-alpine
          imagePullPolicy: IfNotPresent
          command: [nginx, -g, "daemon off;", -c, /etc/nginx-hold/nginx.conf]
          volumeMounts: [{name: conf, mountPath: /etc/nginx-hold}]
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /, port: 8080}, periodSeconds: 2}
      volumes: [{name: conf, configMap: {name: hold-be}}]
---
apiVersion: v1
kind: Service
metadata: {name: hold-be}
spec: {selector: {app: hold-be}, ports: [{port: 8080, targetPort: 8080}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: hold}
spec:
  parentRefs: [{name: scale}]
  hostnames: [$host]
  rules: [{backendRefs: [{name: hold-be, port: 8080}]}]
YAML
    KN rollout status deploy/hold-be --timeout=120s >&2
    until [ "$(KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $host" "http://$(dp_ip)/")" = 200 ]; do sleep 2; done
    KN delete pod load --ignore-not-found --wait=true >/dev/null 2>&1
    KN run load --image=$LOADIMG --image-pull-policy=Never --restart=Never --command -- sleep infinity >/dev/null
    KN wait --for=condition=Ready pod/load --timeout=120s >/dev/null
    KN exec -i load -- sh -c 'cat > /tmp/loadgen.py' < "$HERE/../loadgen.py"
    KN exec load -- sh -c "ulimit -n 1048576 2>/dev/null; nohup python3 /tmp/loadgen.py --target $ip:80 --host-header $host --conns $CONNS --rate 200 --duration $HOLD --touch-idle 10 --procs 2 --ramp-rate ${RAMP:-250} > /tmp/lg.json 2>/tmp/lg.err &"
    t1=$SECONDS
    while [ $((SECONDS-t1)) -lt $((HOLD+CONNS/1000+40)) ]; do sample "$F" load; sleep 5; done
    sleep 15; sample "$F" after
    KN exec load -- cat /tmp/lg.json > "$OUT/loadgen.json" 2>/dev/null; KN exec load -- tail -5 /tmp/lg.err > "$OUT/loadgen.err" 2>/dev/null
    KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o json | python3 -c '
import sys,json
for p in json.load(sys.stdin)["items"]:
    for c in p["status"].get("containerStatuses",[]): print(p["metadata"]["name"],c["restartCount"],json.dumps(c.get("lastState",{})))' > "$OUT/pods.txt"
    KN delete pod load --wait=false >/dev/null 2>&1; cat "$OUT/pods.txt" ;;
  restore) "$ROOT/tests/conformance/install.sh" >&2 ;;
  cleanup) KN delete pod load --ignore-not-found --wait=true >/dev/null 2>&1; K delete namespace $NS --wait=true --timeout=1200s ;;
  *) echo "usage: k8s_dp_limit.sh prep | run OUT LIMIT|none CONNS HOLD | restore | cleanup" >&2; exit 2 ;;
esac
