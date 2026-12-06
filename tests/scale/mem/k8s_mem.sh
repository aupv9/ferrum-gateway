#!/usr/bin/env bash
# Controller + data-plane memory across a 1k -> 5000 -> 1k HTTPRoute ramp (lane M, docs/benchmarks/memory.md).
# usage: k8s_mem.sh run <outdir> [steps...]   (default steps: 1000 2000 3000 4000 5000 1000)
#        k8s_mem.sh cleanup
# Needs k3d cluster "ferrum" with the chart installed. Uses namespace ferrum-scale (created through
# tests/scale/k8s_churn.sh setup, read-only reuse) and tests/scale/k8s/gen_routes.py (read-only reuse).
# Each step: apply/delete routes to reach N HTTPRoutes (2 rules each => 2N compiled routes), wait until all
# are Accepted and the data plane serves the last one, settle SETTLE seconds (default 60), then sample per
# controller pod and data-plane pod: kubectl top, /proc/1/status VmRSS and VmHWM, restart count, last OOMKilled.
# INDICATIVE: single macOS laptop, k3d in colima; kubectl top is metrics-server working-set.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; GEN="$HERE/../k8s/gen_routes.py"; CHURN="$HERE/../k8s_churn.sh"
CTX=k3d-ferrum; NS=ferrum-scale; SYS=ferrum-system; SETTLE="${SETTLE:-60}"
K() { kubectl --context $CTX "$@"; }; KN() { K -n $NS "$@"; }
log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
hash8() { printf '%s/%s' "$NS" scale | shasum -a 256 | cut -c1-8; }
dp_pods() { KN get pods -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[*].metadata.name}'; }
dp_ip() { KN get svc -l "ferrum.io/gateway-hash=$(hash8)" -o jsonpath='{.items[0].spec.clusterIP}'; }
accepted() { KN get httproute -o json | python3 -c '
import sys,json
it=json.load(sys.stdin)["items"]; a=0
for r in it:
    for p in r.get("status",{}).get("parents",[]):
        if any(c["type"]=="Accepted" and c["status"]=="True" for c in p.get("conditions",[])): a+=1
print(len(it),a)'; }
rss() { # ns pod  -> "VmRSS VmHWM" kB
  K -n "$1" exec "$2" -- cat /proc/1/status 2>/dev/null | awk '/^VmRSS/{r=$2}/^VmHWM/{h=$2}END{print r+0, h+0}'; }
sample() { # label outfile
  local label=$1 out=$2 p r
  local leader; leader=$(K -n $SYS get lease ferrum-controller-leader -o jsonpath='{.spec.holderIdentity}' | sed 's/_.*//')
  K -n $SYS get pods -o json | python3 -c '
import sys,json
for p in json.load(sys.stdin)["items"]:
    cs=p["status"].get("containerStatuses",[{}])[0]
    last=cs.get("lastState",{}).get("terminated",{}).get("reason","")
    print(p["metadata"]["name"],cs.get("restartCount",0),last)' > "$out.$label.ctlstate"
  local top; top=$( (K -n $SYS top pods --no-headers; KN top pods --no-headers) 2>/dev/null)
  for p in $(K -n $SYS get pods -o jsonpath='{.items[*].metadata.name}'); do
    read -r r h <<<"$(rss $SYS "$p")"
    local mi; mi=$(echo "$top" | awk -v p="$p" '$1==p{print $3}')
    local role=follower; [ "$p" = "$leader" ] && role=leader
    local st; st=$(awk -v p="$p" '$1==p{print $2","$3}' "$out.$label.ctlstate")
    echo "{\"step\":\"$label\",\"kind\":\"controller-$role\",\"pod\":\"$p\",\"vmrss_kib\":$r,\"vmhwm_kib\":$h,\"top\":\"$mi\",\"restarts_lastreason\":\"$st\"}" >> "$out"
  done
  for p in $(dp_pods); do
    read -r r h <<<"$(rss $NS "$p")"
    local mi; mi=$(echo "$top" | awk -v p="$p" '$1==p{print $3}')
    echo "{\"step\":\"$label\",\"kind\":\"dataplane\",\"pod\":\"$p\",\"vmrss_kib\":$r,\"vmhwm_kib\":$h,\"top\":\"$mi\"}" >> "$out"
  done
  rm -f "$out.$label.ctlstate"
}
cur=0
goto() { # target count
  local n=$1
  if [ "$n" -gt "$cur" ]; then python3 "$GEN" "$cur" $((n-cur)) | KN apply -f - >/dev/null
  elif [ "$n" -lt "$cur" ]; then python3 "$GEN" "$n" $((cur-n)) | KN delete -f - --wait=false >/dev/null; fi
  cur=$n
  local t0=$SECONDS lasthost ip; local li=$((n-1)); [ $((li%3)) -eq 2 ] && li=$((li-1)) # backend "churn" (i%3==2) has no endpoints -> 503
  lasthost=$(python3 "$GEN" $li 1 --hosts); ip=$(dp_ip)
  while :; do
    read -r tot acc <<<"$(accepted)"
    [ "$tot" -eq "$n" ] && [ "$acc" -ge "$n" ] && break
    [ $((SECONDS-t0)) -gt 900 ] && { log "timeout waiting for $n routes (tot=$tot acc=$acc)"; break; }; sleep 2
  done
  while [ "$(KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $lasthost" "http://$ip/")" != 200 ]; do
    [ $((SECONDS-t0)) -gt 900 ] && { log "timeout serving $n"; break; }; sleep 2; done
  log "reached $n routes in $((SECONDS-t0)) s"
}
case "${1:-}" in
  run)
    OUT="$2"; shift 2; mkdir -p "$OUT"; F="$OUT/samples.jsonl"; : > "$F"
    steps=("$@"); [ ${#steps[@]} -eq 0 ] && steps=(1000 2000 3000 4000 5000 1000)
    bash "$CHURN" setup >&2
    sample baseline "$F"
    for n in "${steps[@]}"; do goto "$n"; sleep "$SETTLE"; sample "routes$n-$SECONDS" "$F"; done
    cat "$F" ;;
  cleanup)
    K delete namespace $NS --wait=true --timeout=1200s ;;
  *) echo "usage: k8s_mem.sh run OUTDIR [steps...] | cleanup" >&2; exit 2 ;;
esac
