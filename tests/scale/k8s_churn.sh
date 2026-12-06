#!/usr/bin/env bash
# Ferrum Gateway Kubernetes scale + endpoint-churn soak (v0.3 design section 14 item 5). Indicative, single-host k3d on colima.
# Needs k3d cluster "ferrum" with the chart installed and ferrum-gateway:dev loaded. Uses its own namespace ferrum-scale only.
# usage: k8s_churn.sh <step> [args]
#   setup                 namespace, backends, client pod, Gateway; waits Programmed
#   scale                 apply 1000 HTTPRoutes, then a 100-route burst; prints timings (OUT dir: $OUT)
#   overflow <counts...>  grow the route set to each count and report Secret size/conditions (default 2000 4000 8000)
#   churn <minutes>       10 changes/s endpoint churn + continuous traffic, RSS sampled each minute
#   verify [args]         endpoint-correctness churn soak in its own namespace (ferrum-churn2): k8s/churn_verify.py run [--duration S --rate R ...]
#   cleanup               delete the namespace (everything this script created)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; GEN="$HERE/k8s/gen_routes.py"
CLUSTER="${K3D_CLUSTER:-ferrum}"; CTX="k3d-$CLUSTER"; NS=ferrum-scale; SYS=ferrum-system; GW=scale
OUT="${OUT:-/private/tmp/ferrum-k8s-scale}"; mkdir -p "$OUT"
K() { kubectl --context "$CTX" "$@"; }; KN() { K -n "$NS" "$@"; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }
now() { python3 -c 'import time;print(time.time())'; }
hash8() { printf '%s/%s' "$NS" "$GW" | shasum -a 256 | cut -c1-8; }
dp_pods() { KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[*].metadata.name}'; }
dp_ip() { KN get svc -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[0].spec.clusterIP}'; }
secret_bytes() { KN get secret -l "ferrum.io/gateway-hash=$(hash8)" -o json | python3 -c '
import sys,json,base64
d=json.load(sys.stdin)["items"][0]; print(sum(len(base64.b64decode(v)) for v in d.get("data",{}).values()), d["metadata"]["resourceVersion"])'; }
# routes with Accepted=True and ResolvedRefs=True (count), total
route_counts() { KN get httproute -o json | python3 -c '
import sys,json
it=json.load(sys.stdin)["items"]; acc=res=0
for r in it:
    for p in r.get("status",{}).get("parents",[]):
        c={x["type"]:x["status"] for x in p.get("conditions",[])}
        if c.get("Accepted")=="True": acc+=1
        if c.get("ResolvedRefs")=="True": res+=1
print(len(it),acc,res)'; }
dp_metric() { KN exec "$1" -- curl -s --max-time 3 http://127.0.0.1:9090/metrics; }
ctl_pods() { K -n $SYS get pods -l app.kubernetes.io/name=ferrum-controller -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || K -n $SYS get pods -o jsonpath='{.items[*].metadata.name}'; }
ctl_leader() { K -n $SYS get lease ferrum-controller-leader -o jsonpath='{.spec.holderIdentity}' | sed 's/_.*//'; }

setup() {
  K create namespace $NS --dry-run=client -o yaml | K apply -f - >/dev/null
  KN apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: client, labels: {app: client}}
spec:
  terminationGracePeriodSeconds: 0
  containers: [{name: curl, image: curlimages/curl:8.10.1, imagePullPolicy: IfNotPresent, command: [sleep, infinity]}]
$(for b in a b c; do
n=be-$b; r=1; [ $b = c ] && r=3
cat <<D
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $n}
spec:
  replicas: $r
  selector: {matchLabels: {app: $n}}
  template:
    metadata: {labels: {app: $n}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: echo
          image: busybox:1.37
          imagePullPolicy: IfNotPresent
          command: [sh, -c, 'mkdir -p /www && echo "\$HOSTNAME" > /www/index.html && exec httpd -f -p 8080 -h /www']
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /, port: 8080}, periodSeconds: 2}
D
[ $b != c ] && cat <<S
---
apiVersion: v1
kind: Service
metadata: {name: $n}
spec: {selector: {app: $n}, ports: [{port: 8080, targetPort: 8080}]}
S
done)
---
apiVersion: v1
kind: Service
metadata: {name: churn}
spec: {ports: [{port: 8080, targetPort: 8080}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: $GW}
spec:
  gatewayClassName: ferrum
  listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: Same}}}]
YAML
  KN wait --for=condition=Ready pod/client --timeout=180s >/dev/null
  for b in a b c; do KN rollout status deploy/be-$b --timeout=180s >/dev/null; done
  KN wait --for=condition=Programmed gateway/$GW --timeout=180s
  log "setup done: data plane $(dp_pods) ip $(dp_ip)"
}

# apply routes [start,count) and time: kubectl apply done, all Accepted+ResolvedRefs, last route reachable
apply_and_time() { # start count label
  local start=$1 count=$2 label=$3 t0 t1 t2 t3 acc res; local total=$((start+count))
  python3 "$GEN" "$start" "$count" > "$OUT/routes-$label.yaml"
  local lasthost; lasthost=$(python3 "$GEN" $((total-1)) 1 --hosts)
  t0=$(now); KN apply -f "$OUT/routes-$label.yaml" >/dev/null; t1=$(now)
  while :; do read -r _ acc res <<<"$(route_counts)"; [ "$acc" -ge "$total" ] && [ "$res" -ge "$total" ] && break; sleep 0.5; [ "$(python3 -c "print($(now)-$t0>600)")" = True ] && break; done; t2=$(now)
  local ip; ip=$(dp_ip)
  while :; do [ "$(KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 2 -H "Host: $lasthost" "http://$ip/")" = 200 ] && break; sleep 0.2; [ "$(python3 -c "print($(now)-$t0>600)")" = True ] && break; done; t3=$(now)
  python3 - "$label" "$count" "$t0" "$t1" "$t2" "$t3" <<'PY'
import sys,json
l,n,t0,t1,t2,t3=sys.argv[1],int(sys.argv[2]),*map(float,sys.argv[3:])
print(json.dumps({"label":l,"routes_applied":n,"kubectl_apply_s":round(t1-t0,2),"all_accepted_resolved_s":round(t2-t0,2),"last_route_serving_s":round(t3-t0,2)}))
PY
}

scale() {
  log "baseline"; KN top pods 2>/dev/null; K -n $SYS top pods 2>/dev/null
  apply_and_time 0 1000 base1000 | tee "$OUT/scale-base1000.json"
  log "secret bytes/rv: $(secret_bytes)"; sleep 20
  KN top pods 2>/dev/null; K -n $SYS top pods 2>/dev/null
  apply_and_time 1000 100 burst100 | tee "$OUT/scale-burst100.json"
  log "secret bytes/rv: $(secret_bytes)"; sleep 20
  KN top pods 2>/dev/null; K -n $SYS top pods 2>/dev/null
}

overflow() {
  local cur=1100 n label
  for n in "$@"; do
    [ "$n" -le "$cur" ] && continue
    apply_and_time "$cur" $((n-cur)) "to$n" | tee "$OUT/overflow-to$n.json"; cur=$n
    log "routes=$n secret bytes/rv: $(secret_bytes)"
    KN get gateway $GW -o jsonpath='{range .status.conditions[*]}{.type}={.status}:{.reason}:{.message}{"\n"}{end}'
  done
}

churn() {
  local minutes=${1:-60} ip pods ips port=8011 leader sec=$((${1:-60}*60)) end
  ip=$(dp_ip)
  ips=$(KN get pods -l app=be-c -o jsonpath='{range .items[*]}{.status.podIP}{","}{end}' | sed 's/,$//')
  python3 "$GEN" 0 1100 --hosts | awk 'NR%11==1' > "$OUT/hosts"   # 100 sample hosts (a third are churn-backed)
  KN exec -i client -- sh -c 'cat > /tmp/hosts' < "$OUT/hosts"; KN exec -i client -- sh -c 'cat > /tmp/traffic.sh' < "$HERE/k8s/traffic.sh"
  KN exec client -- sh -c "nohup sh /tmp/traffic.sh $ip >/dev/null 2>&1 &"
  kubectl --context "$CTX" proxy --port=$port >/dev/null 2>&1 & local proxy=$!
  sleep 2
  leader=$(ctl_leader); pods=$(dp_pods)
  log "churn start: leader=$leader dp=$pods ips=$ips minutes=$minutes"
  K -n $SYS get pods -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount}{"\n"}{end}' > "$OUT/restarts-start.txt"
  KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount}{"\n"}{end}' >> "$OUT/restarts-start.txt"
  for p in $leader; do kubectl --context "$CTX" get --raw "/api/v1/namespaces/$SYS/pods/$p:8081/proxy/metrics" > "$OUT/ctl-metrics-start.txt" 2>/dev/null; done
  dp_metric $pods > "$OUT/dp-metrics-start.txt"
  : > "$OUT/rss.tsv"; : > "$OUT/churn.jsonl"
  python3 "$HERE/k8s/churn.py" $port $NS 10 $sec "$ips" >> "$OUT/churn.jsonl" 2>"$OUT/churn.err" & local cpid=$!
  end=$((SECONDS+sec)); local m=0
  while [ $SECONDS -lt $end ]; do
    sample $m "$leader" "$pods"; m=$((m+1))
    local next=$((SECONDS/60*60+60)); sleep $((next-SECONDS)) 2>/dev/null || sleep 5
    kill -0 $cpid 2>/dev/null || break
  done
  wait $cpid; sample $m "$leader" "$pods"
  KN exec client -- touch /tmp/stop; sleep 2
  KN exec client -- cat /tmp/traffic.min > "$OUT/traffic.min"; KN exec client -- cat /tmp/traffic.err > "$OUT/traffic.err"
  K -n $SYS get pods -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount}{"\n"}{end}' > "$OUT/restarts-end.txt"
  KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{range .items[*]}{.metadata.name} restarts={.status.containerStatuses[0].restartCount}{"\n"}{end}' >> "$OUT/restarts-end.txt"
  kubectl --context "$CTX" get --raw "/api/v1/namespaces/$SYS/pods/$(ctl_leader):8081/proxy/metrics" > "$OUT/ctl-metrics-end.txt" 2>/dev/null
  dp_metric $(dp_pods) > "$OUT/dp-metrics-end.txt"
  kill $proxy 2>/dev/null
  log "churn done; results in $OUT"
}

# one RSS sample: kubectl top (metrics-server working set, 15s resolution) + /proc VmRSS of the data plane pid 1
sample() { # minute leader dppods
  local m=$1 line p
  for p in $(K -n $SYS get pods -o name | sed 's#pod/##'); do
    line=$(K -n $SYS top pod "$p" --no-headers 2>/dev/null | awk '{print $2"\t"$3}')
    printf '%s\t%s\tctl:%s\t%s\n' "$m" "$(date +%s)" "$p" "$line" >> "$OUT/rss.tsv"
  done
  for p in $3; do
    line=$(KN top pod "$p" --no-headers 2>/dev/null | awk '{print $2"\t"$3}')
    printf '%s\t%s\tdp:%s\t%s\t%s\n' "$m" "$(date +%s)" "$p" "$line" "$(KN exec "$p" -- sh -c 'grep VmRSS /proc/1/status' 2>/dev/null | awk '{print $2"kB"}')" >> "$OUT/rss.tsv"
  done
  printf '%s\t%s\tsecret\t%s\n' "$m" "$(date +%s)" "$(secret_bytes)" >> "$OUT/rss.tsv"
}

verify() { python3 "$HERE/k8s/churn_verify.py" run "$@"; }

cleanup() { K delete namespace $NS --wait=true --timeout=600s; }

"$@"
