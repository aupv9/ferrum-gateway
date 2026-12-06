#!/usr/bin/env bash
# Round-5 cluster verification (F-032 route overflow + F-033 memory limits) on the integrated image.
# usage: k8s_overflow.sh run <outdir> [routes=5000]   |   k8s_overflow.sh cleanup
# 1. grow to N HTTPRoutes (2 rules each => 2N compiled routes; N=5000 is exactly the 10,000 cap), sample RSS/limits
# 2. add ONE more route (the newest): expect only it to be excluded (Accepted=False, RouteLimitExceeded),
#    Gateway Programmed message warning, controller metric ferrum_controller_routes_excluded=1
# 3. scale backend be-a 1->2 while the overflow route exists: the new pod must be served on an included route
# 4. add a second newest route, delete an OLDER route: the first overflow route is readmitted (oldest-first), metric=1
# 5. delete the extra routes: metric 0, warning gone, Programmed=True
# INDICATIVE: single macOS laptop, k3d in colima. Results are JSON lines in <outdir>/events.jsonl.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; GEN="$HERE/../k8s/gen_routes.py"; CHURN="$HERE/../k8s_churn.sh"
CTX=k3d-ferrum; NS=ferrum-scale; SYS=ferrum-system; GW=scale; SETTLE="${SETTLE:-60}"
K() { kubectl --context $CTX "$@"; }; KN() { K -n $NS "$@"; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
hash8() { printf '%s/%s' "$NS" "$GW" | shasum -a 256 | cut -c1-8; }
dp_pods() { KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[*].metadata.name}'; }
dp_ip() { KN get svc -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[0].spec.clusterIP}'; }
leader() { K -n $SYS get lease ferrum-controller-leader -o jsonpath='{.spec.holderIdentity}' | sed 's/_.*//'; }
ev() { local d="${2:-}"; [ -n "$d" ] || d='{}'
  python3 -c 'import sys,json,time; d=json.loads(sys.argv[2]); d["event"]=sys.argv[1]; d["t"]=time.time(); print(json.dumps(d))' "$1" "$d" >> "$OUT/events.jsonl"; }
code() { KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $1" "http://$(dp_ip)/${2:-}" 2>/dev/null; }
body() { KN exec client -- curl -s --max-time 3 -H "Host: $1" "http://$(dp_ip)/" 2>/dev/null; }
accepted() { KN get httproute -o json | python3 -c '
import sys,json
it=json.load(sys.stdin)["items"]; a=0
for r in it:
    for p in r.get("status",{}).get("parents",[]):
        if any(c["type"]=="Accepted" and c["status"]=="True" for c in p.get("conditions",[])): a+=1
print(len(it),a)'; }
route_acc() { KN get httproute "$1" -o json 2>/dev/null | python3 -c '
import sys,json
try: r=json.load(sys.stdin)
except Exception: print("{}"); sys.exit()
for p in r.get("status",{}).get("parents",[]):
    for c in p.get("conditions",[]):
        if c["type"]=="Accepted": print(json.dumps({"status":c["status"],"reason":c["reason"],"message":c.get("message","")})); sys.exit()
print("{}")'; }
gw_prog() { KN get gateway $GW -o json | python3 -c '
import sys,json
g=json.load(sys.stdin)
for c in g["status"].get("conditions",[]):
    if c["type"]=="Programmed": print(json.dumps({"status":c["status"],"reason":c["reason"],"message":c.get("message","")}))'; }
secret_info() { KN get secret -l "ferrum.io/gateway-hash=$(hash8)" -o json | python3 -c '
import sys,json,base64
d=json.load(sys.stdin)["items"][0]; a=d["metadata"].get("annotations",{})
print(json.dumps({"bytes":sum(len(base64.b64decode(v)) for v in d.get("data",{}).values()),"rv":d["metadata"]["resourceVersion"],"ann":a}))'; }
metric() { # leader pod -> routes_excluded via port-forward
  local p; p=$(leader); K -n $SYS port-forward "pod/$p" 18091:8081 >/dev/null 2>&1 & local pf=$!; sleep 2
  curl -s --max-time 3 localhost:18091/metrics | awk '/^ferrum_controller_routes_excluded /{print $2}'; kill $pf 2>/dev/null; wait $pf 2>/dev/null; }
rss() { K -n "$1" exec "$2" -- cat /proc/1/status 2>/dev/null | awk '/^VmRSS/{r=$2}/^VmHWM/{h=$2}END{print r+0, h+0}'; }
sample() { # label
  local top; top=$( (K -n $SYS top pods --no-headers; KN top pods --no-headers) 2>/dev/null)
  local lead; lead=$(leader)
  for p in $(K -n $SYS get pods -o jsonpath='{.items[*].metadata.name}'); do
    read -r r h <<<"$(rss $SYS "$p")"
    st=$(K -n $SYS get pod "$p" -o jsonpath='{.status.containerStatuses[0].restartCount},{.status.containerStatuses[0].lastState.terminated.reason}')
    role=follower; [ "$p" = "$lead" ] && role=leader
    ev sample "{\"label\":\"$1\",\"kind\":\"controller-$role\",\"pod\":\"$p\",\"vmrss_kib\":$r,\"vmhwm_kib\":$h,\"top\":\"$(echo "$top" | awk -v p=$p '$1==p{print $3}')\",\"restarts_lastreason\":\"$st\"}"
  done
  for p in $(dp_pods); do
    read -r r h <<<"$(rss $NS "$p")"
    st=$(KN get pod "$p" -o jsonpath='{.status.containerStatuses[0].restartCount},{.status.containerStatuses[0].lastState.terminated.reason}')
    ev sample "{\"label\":\"$1\",\"kind\":\"dataplane\",\"pod\":\"$p\",\"vmrss_kib\":$r,\"vmhwm_kib\":$h,\"top\":\"$(echo "$top" | awk -v p=$p '$1==p{print $3}')\",\"restarts_lastreason\":\"$st\"}"
  done
}
excluded_route() { KN get httproute "$1" -o json 2>/dev/null | grep -q RouteLimitExceeded; }
wait_excluded() { # route seconds
  local t0=$SECONDS; until excluded_route "$1"; do [ $((SECONDS-t0)) -gt "$2" ] && return 1; sleep 2; done; }
case "${1:-}" in
  run)
    OUT="$2"; N="${3:-5000}"; mkdir -p "$OUT"; : > "$OUT/events.jsonl"
    ev start "{\"routes\":$N,\"image\":\"$(K -n $SYS get deploy ferrum-controller -o jsonpath='{.spec.template.spec.containers[0].image}')\"}"
    ev limits "{\"controller\":$(K -n $SYS get deploy ferrum-controller -o jsonpath='{.spec.template.spec.containers[0].resources}')}"
    bash "$CHURN" setup >&2
    sample baseline
    python3 "$GEN" 0 "$N" | KN apply -f - >/dev/null
    t0=$SECONDS; li=$((N-1)); [ $((li%3)) -eq 2 ] && li=$((li-1)); lasthost=$(python3 "$GEN" $li 1 --hosts)
    while :; do read -r tot acc <<<"$(accepted)"; [ "$tot" -eq "$N" ] && [ "$acc" -ge "$N" ] && break; [ $((SECONDS-t0)) -gt 1200 ] && break; sleep 3; done
    until [ "$(code "$lasthost")" = 200 ]; do [ $((SECONDS-t0)) -gt 1200 ] && break; sleep 2; done
    ev at_cap "{\"seconds\":$((SECONDS-t0)),\"programmed\":$(gw_prog),\"secret\":$(secret_info),\"excluded_metric\":\"$(metric)\"}"
    sleep "$SETTLE"; sample at_cap
    # 2. one more route (the newest)
    host0=$(python3 "$GEN" 0 1 --hosts); extra=$(printf 'r-%05d' "$N"); exhost=$(python3 "$GEN" "$N" 1 --hosts)
    python3 "$GEN" "$N" 1 | KN apply -f - >/dev/null; tx=$SECONDS
    wait_excluded "$extra" 300
    ev overflow_route "{\"name\":\"$extra\",\"seconds_to_excluded\":$((SECONDS-tx)),\"accepted\":$(route_acc $extra),\"programmed\":$(gw_prog),\"secret\":$(secret_info),\"excluded_metric\":\"$(metric)\",\"overflow_host_code\":\"$(code "$exhost")\",\"oldest_route_acc\":$(route_acc r-00000),\"last_included_route_acc\":$(route_acc r-$(printf '%05d' $((N-1))))}"
    # 3. endpoint change on an included route while the overflow route exists
    before=$(for i in 1 2 3 4 5 6; do body "$host0"; done | sort -u | tr '\n' ' ')
    KN scale deploy be-a --replicas=2 >/dev/null; te=$SECONDS
    until [ "$(for i in $(seq 1 12); do body "$host0"; done | sort -u | grep -c .)" -ge 2 ]; do [ $((SECONDS-te)) -gt 180 ] && break; sleep 1; done
    seen=$(for i in $(seq 1 12); do body "$host0"; done | sort -u | tr '\n' ' ')
    ev endpoint_change_during_overflow "{\"before\":\"$before\",\"after\":\"$seen\",\"seconds_to_second_pod\":$((SECONDS-te)),\"overflow_still_excluded\":$(route_acc $extra),\"excluded_metric\":\"$(metric)\"}"
    KN scale deploy be-a --replicas=1 >/dev/null
    # 4. readmission: second newest route, then delete an OLDER route
    extra2=$(printf 'r-%05d' $((N+1))); python3 "$GEN" $((N+1)) 1 | KN apply -f - >/dev/null
    wait_excluded "$extra2" 300
    ev two_excluded "{\"metric\":\"$(metric)\",\"programmed\":$(gw_prog)}"
    KN delete httproute r-00001 --wait=true >/dev/null; td=$SECONDS
    until [ "$(code "$exhost")" != 404 ] && [ "$(code "$exhost")" != 000 ]; do [ $((SECONDS-td)) -gt 300 ] && break; sleep 2; done
    ev readmit_after_older_delete "{\"seconds\":$((SECONDS-td)),\"first_overflow\":$(route_acc $extra),\"second_overflow\":$(route_acc $extra2),\"first_host_code\":\"$(code "$exhost")\",\"metric\":\"$(metric)\",\"programmed\":$(gw_prog)}"
    # 5. recovery
    KN delete httproute $extra $extra2 --wait=true >/dev/null; tr=$SECONDS
    until [ "$(metric)" = 0 ]; do [ $((SECONDS-tr)) -gt 300 ] && break; sleep 3; done
    ev recovered "{\"seconds\":$((SECONDS-tr)),\"metric\":\"$(metric)\",\"programmed\":$(gw_prog),\"secret\":$(secret_info)}"
    sleep 30; sample final
    ev end "{}"; cat "$OUT/events.jsonl" ;;
  cleanup) K delete namespace $NS --wait=true --timeout=1200s ;;
  *) echo "usage: k8s_overflow.sh run OUTDIR [routes] | cleanup" >&2; exit 2 ;;
esac
