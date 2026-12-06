#!/usr/bin/env bash
# Heavy-route-shape run into the config Secret byte cap (MAX_SECRET_BYTES, crates/ferrum-k8s-contract/src/lib.rs).
# usage: secret_cap.sh run <outfile.jsonl> [counts...]   (default 25 50 75 100 125 150 200)
# Needs namespace ferrum-scale + Gateway "scale" (tests/scale/k8s_churn.sh setup). Removes the standard scale routes first,
# grows the heavy HTTPRoute set (tests/scale/mem/gen_heavy.py) to each count, and after SETTLE s (default 25) records:
# Secret decoded size, revision, Gateway Accepted/Programmed conditions, routes Accepted, controller restarts.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; GEN="$HERE/gen_heavy.py"
CTX=k3d-ferrum; NS=ferrum-scale; SYS=ferrum-system; SETTLE="${SETTLE:-25}"
K() { kubectl --context $CTX "$@"; }; KN() { K -n $NS "$@"; }
hash8() { printf '%s/%s' "$NS" scale | shasum -a 256 | cut -c1-8; }
snap() { # count
  python3 - "$1" <<PY
import sys,json,base64,subprocess
def k(*a): return json.loads(subprocess.run(["kubectl","--context","$CTX",*a],capture_output=True,text=True).stdout or "{}")
n=int(sys.argv[1])
sec=k("-n","$NS","get","secret","-l","ferrum.io/gateway-hash=$(hash8)","-o","json").get("items",[{}])[0]
size=sum(len(base64.b64decode(v)) for v in sec.get("data",{}).values()) if sec else None
rev=json.loads(base64.b64decode(sec["data"]["meta.json"]))["revision"] if sec else None
gw=k("-n","$NS","get","gateway","scale","-o","json")
conds={c["type"]:f'{c["status"]}:{c["reason"]}:{c.get("message","")[:160]}' for c in gw.get("status",{}).get("conditions",[])}
rts=k("-n","$NS","get","httproute","-o","json")["items"]
acc=sum(1 for r in rts if any(c["type"]=="Accepted" and c["status"]=="True" for p in r.get("status",{}).get("parents",[]) for c in p.get("conditions",[])))
reasons={}
for r in rts:
    for p in r.get("status",{}).get("parents",[]):
        for c in p.get("conditions",[]):
            if c["type"]=="Accepted" and c["status"]!="True": reasons[c["reason"]+":"+c.get("message","")[:80]]=reasons.get(c["reason"]+":"+c.get("message","")[:80],0)+1
pods=k("-n","$SYS","get","pods","-o","json")["items"]
rs=[p["status"]["containerStatuses"][0]["restartCount"] for p in pods]
print(json.dumps({"heavy_httproutes":n,"secret_decoded_bytes":size,"secret_limit":1000000,"revision":rev,"gateway":conds,"routes_total":len(rts),"routes_accepted":acc,"not_accepted_reasons":reasons,"controller_restarts":rs}))
PY
}
case "${1:-}" in
  run)
    OUT="$2"; shift 2; : > "$OUT"; counts=("$@"); [ ${#counts[@]} -eq 0 ] && counts=(25 50 75 100 125 150 200)
    KN delete httproute -l ferrum-scale=1 --wait=true >/dev/null 2>&1
    sleep 10; cur=0
    for n in "${counts[@]}"; do
      python3 "$GEN" "$cur" $((n-cur)) | KN apply -f - >/dev/null; cur=$n
      sleep "$SETTLE"; snap "$n" | tee -a "$OUT"
    done ;;
  cleanup) KN delete httproute -l ferrum-scale=heavy --wait=true ;;
  *) echo "usage: secret_cap.sh run OUT [counts...] | cleanup" >&2; exit 2 ;;
esac
