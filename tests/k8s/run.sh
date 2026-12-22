#!/usr/bin/env bash
# Ferrum Kubernetes smoke suite (v0.3 design section 14, scenarios a-m; v0.4 multi-tenancy scenarios n-p; GRPCRoute scenario q; JWT
# policy scenario r). Runs against
# k3d cluster "ferrum" with the chart installed (tests/conformance/k3d-up.sh).
# Usage: run.sh [--keep] [scenario ...]   scenarios: a b c d e f g h i j k l m n o p q r
# q runs after tn_down (tenancy off): GRPCRoute exact-method routing to an h2c backend.
# n, o and p turn delegated multi-tenancy on (helm upgrade with tenancy.enabled) and restore the default values afterwards,
# so a-m always run with tenancy off.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/lib.sh"
KEEP=0; ONLY=()
for a in "$@"; do case "$a" in --keep) KEEP=1;; [a-r]) ONLY+=("$a");; *) echo "unknown arg $a" >&2; exit 2;; esac; done
want() { [ ${#ONLY[@]} -eq 0 ] && return 0; local s; for s in "${ONLY[@]}"; do [ "$s" = "$1" ] && return 0; done; return 1; }

gateway_yaml() { # gateway_yaml <name> <listeners-yaml>
  cat <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: $1, namespace: $NS}
spec:
  gatewayClassName: ferrum
  listeners:
$2
YAML
}
route_yaml() { # route_yaml <name> <gateway> [hostname]
  cat <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: $1, namespace: $NS}
spec:
  parentRefs: [{name: $2}]
  ${3:+hostnames: ["$3"]}
  rules:
    - backendRefs: [{name: echo, port: 8080}]
YAML
}
make_cert() { # make_cert <cn> <dir> -> $dir/tls.crt tls.key
  mkdir -p "$2"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$1" -addext "subjectAltName=DNS:$1" \
    -keyout "$2/tls.key" -out "$2/tls.crt" >/dev/null 2>&1
}
served_cn() { # served_cn <ip> <host>  -> certificate subject served on 443
  KN exec client -- curl -svk --max-time 3 --resolve "$2:443:$1" "https://$2/" 2>&1 | sed -n 's/.*subject: //p' | head -1
}

have_ip() { [ -n "$(gw_ip "$1")" ]; }
ready_is() { [ "$(KN get deploy "$1" -o jsonpath="{.status.readyReplicas}")" = "$2" ]; }
ctl_ready() { [ "$(K -n "$SYS" get deploy ferrum-controller -o jsonpath="{.status.readyReplicas}")" = 2 ]; }
TMPD="$(mktemp -d)"; trap 'rm -rf "$TMPD"' EXIT
log "preflight"
K get gatewayclass ferrum >/dev/null 2>&1 || { echo "GatewayClass ferrum missing: run tests/conformance/k3d-up.sh" >&2; exit 2; }
ensure_images; setup_namespace

# a) Gateway + HTTPRoute + echo backend, curl from an in-cluster pod
if want a; then
  log "== a) basic routing"
  { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null
  check "a: Gateway Programmed" wait_programmed smoke-a
  retry 30 1 have_ip smoke-a
  ipa="$(gw_ip smoke-a)"
  check "a: Gateway status.addresses is the Service ClusterIP" test "$(KN get gateway smoke-a -o jsonpath='{.status.addresses[0].value}')" = "$ipa"
  check "a: request through Gateway reaches echo backend" retry 30 1 http_ok "$ipa" 80
  check "a: HTTPRoute Accepted and ResolvedRefs" test "$(KN get httproute smoke-a -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}{.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}')" = TrueTrue
fi

# b) endpoint churn reflected within 5 s
if want b; then
  log "== b) endpoint churn"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  ipa="$(gw_ip smoke-a)"
  KN scale deploy/echo --replicas=3 >/dev/null; KN rollout status deploy/echo --timeout=120s >/dev/null
  distinct() { local i; for i in $(seq 1 30); do xcurl "http://$ipa/"; done | sort -u | wc -l | tr -d ' '; }
  seen3() { [ "$(distinct)" = 3 ]; }
  check "b: scale up to 3 pods all receive traffic within 5s of Ready" retry 5 1 seen3
  KN scale deploy/echo --replicas=1 >/dev/null; KN rollout status deploy/echo --timeout=120s >/dev/null
  KN wait --for=delete pod -l app=echo --field-selector=status.phase!=Running --timeout=60s >/dev/null 2>&1 || true
  one() { local out; out="$(for i in $(seq 1 20); do xcurl "http://$ipa/" || echo FAIL; done | sort -u)"; [ "$(echo "$out" | wc -l | tr -d ' ')" = 1 ] && ! echo "$out" | grep -q FAIL; }
  check "b: scale down to 1 pod leaves one backend and no failed requests within 5s" retry 5 1 one
fi

# c) TLS Secret rotation without restart
if want c; then
  log "== c) TLS rotation"
  make_cert rot1.example.com "$TMPD/c1"; make_cert rot2.example.com "$TMPD/c2"
  KN create secret tls tls-rot --cert="$TMPD/c1/tls.crt" --key="$TMPD/c1/tls.key" --dry-run=client -o yaml | KN apply -f - >/dev/null
  { gateway_yaml smoke-c "    - name: https
      port: 443
      protocol: HTTPS
      hostname: rot.example.com
      tls: {mode: Terminate, certificateRefs: [{name: tls-rot}]}"; echo ---; route_yaml smoke-c smoke-c rot.example.com; } | KN apply -f - >/dev/null
  check "c: HTTPS Gateway Programmed" wait_programmed smoke-c
  retry 30 1 have_ip smoke-c; ipc="$(gw_ip smoke-c)"
  is_rot1() { served_cn "$ipc" rot.example.com | grep -q rot1.example.com; }
  check "c: serves certificate rot1" retry 30 1 is_rot1
  before="$(pod_ids smoke-c)"
  LOOP_PIDS=(); start_loop rotloop 300 -k --resolve "rot.example.com:443:$ipc" https://rot.example.com/
  sleep 2
  KN create secret tls tls-rot --cert="$TMPD/c2/tls.crt" --key="$TMPD/c2/tls.key" --dry-run=client -o yaml | KN apply -f - >/dev/null
  is_rot2() { served_cn "$ipc" rot.example.com | grep -q rot2.example.com; }
  check "c: serves certificate rot2 within 30s" retry 30 1 is_rot2
  f="$(loop_failures rotloop)"; check "c: no failed requests during rotation (failures=$f)" test "$f" = 0
  check "c: data-plane pods not restarted" test "$before" = "$(pod_ids smoke-c)"
fi

# d) listener port change: rolling restart, traffic on unchanged port throughout
if want d; then
  log "== d) listener port change"
  { gateway_yaml smoke-d "    - {name: http, port: 80, protocol: HTTP}
    - {name: extra, port: 8081, protocol: HTTP}"; echo ---; route_yaml smoke-d smoke-d; } | KN apply -f - >/dev/null
  check "d: Gateway Programmed" wait_programmed smoke-d
  retry 30 1 have_ip smoke-d; ipd="$(gw_ip smoke-d)"
  check "d: both ports served" retry 30 1 http_ok "$ipd" 8081
  dep="$(gw_obj smoke-d deploy)"
  h1="$(KN get deploy "$dep" -o jsonpath='{.spec.template.metadata.annotations.ferrum\.io/listener-hash}')"
  LOOP_PIDS=(); start_loop portloop 400 "http://$ipd/"
  sleep 1
  KN patch gateway smoke-d --type=json -p '[{"op":"replace","path":"/spec/listeners/1/port","value":8082}]' >/dev/null
  changed() { [ "$(KN get deploy "$dep" -o jsonpath='{.spec.template.metadata.annotations.ferrum\.io/listener-hash}')" != "$h1" ]; }
  check "d: listener-hash annotation changed" retry 30 1 changed
  check "d: rollout completes" KN rollout status deploy/"$dep" --timeout=120s
  check "d: Gateway Programmed again" wait_programmed smoke-d
  svc_ports() { KN get svc -l "$(gw_sel "$NS" smoke-d)" -o jsonpath='{.items[0].spec.ports[*].port}'; }
  check "d: Service exposes 80 and 8082, not 8081" test "$(svc_ports | tr ' ' '\n' | sort | tr '\n' ' ')" = "80 8082 "
  check "d: new port served" retry 30 1 http_ok "$ipd" 8082
  f="$(loop_failures portloop)"; check "d: no failed requests on unchanged port during restart (failures=$f)" test "$f" = 0
fi

# e) corrupted config Secret: NACK, last good keeps serving, controller restores
if want e; then
  log "== e) NACK on corrupted Secret"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  ipa="$(gw_ip smoke-a)"; sec="$(config_secret smoke-a)"; cm="$(status_cm smoke-a)"
  meta0="$(KN get secret "$sec" -o jsonpath='{.data.meta\.json}' | base64 -d)"
  newmeta="$(python3 -I -c 'import json,sys,base64; m=json.loads(sys.argv[1]); m["revision"]+=100000; print(base64.b64encode(json.dumps(m).encode()).decode())' "$meta0")"
  garbage="$(printf 'not-gzip-data' | base64)"
  LOOP_PIDS=(); start_loop nackloop 150 "http://$ipa/"
  KN patch secret "$sec" --type=merge -p "{\"data\":{\"meta.json\":\"$newmeta\",\"config.json.gz\":\"$garbage\"}}" >/dev/null
  nacked() { KN get configmap "$cm" -o jsonpath='{.data}' | grep -q '\\"result\\":\\"rejected\\"\|"result":"rejected"'; }
  if retry 8 0.2 nacked; then pass "e: data plane reported a rejected ACK"; else log "WARN e: rejected ACK not observed (controller may have restored first)"; fi
  restored() { [ "$(KN get secret "$sec" -o jsonpath='{.data.config\.json\.gz}')" != "$garbage" ]; }
  check "e: controller restored desired Secret content within 30s" retry 30 1 restored
  check "e: traffic still served" http_ok "$ipa" 80
  f="$(loop_failures nackloop)"; check "e: no failed requests while Secret was corrupt (failures=$f)" test "$f" = 0
  check "e: Gateway Programmed" wait_programmed smoke-a 60s
fi

# h) RBAC of the data-plane ServiceAccount
if want h; then
  log "== h) RBAC can-i"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  sa="$(gw_obj smoke-a serviceaccount)"; sec="$(config_secret smoke-a)"; cm="$(status_cm smoke-a)"
  as="system:serviceaccount:$NS:$sa"
  can() { K auth can-i "$@" --as "$as" 2>/dev/null; }
  check "h: may get own config Secret" test "$(can get "secret/$sec" -n "$NS")" = yes
  check "h: may watch own config Secret" test "$(can watch "secret/$sec" -n "$NS")" = yes
  check "h: may NOT get another Secret (tls-rot)" test "$(can get secret/tls-rot -n "$NS")" = no
  check "h: may NOT list all Secrets" test "$(can list secrets -n "$NS")" = no
  check "h: may NOT get Secrets in kube-system" test "$(can get secrets -n kube-system)" = no
  check "h: may NOT update own config Secret" test "$(can update "secret/$sec" -n "$NS")" = no
  check "h: may patch own status ConfigMap" test "$(can patch "configmap/$cm" -n "$NS")" = yes
  check "h: may NOT patch another ConfigMap" test "$(can patch configmap/other -n "$NS")" = no
  check "h: may NOT read pods" test "$(can get pods -n "$NS")" = no
  check "h: may NOT create anything" test "$(can create deployments.apps -n "$NS")" = no
fi

# i) two replicas converge and Programmed reports the count
if want i; then
  log "== i) replica convergence"
  "$HERE/../conformance/install.sh" --set dataPlane.replicas=2 >/dev/null 2>&1 || fail "i: helm upgrade to 2 data-plane replicas"
  { gateway_yaml smoke-i "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-i smoke-i; } | KN apply -f - >/dev/null
  check "i: Gateway Programmed" wait_programmed smoke-i
  dep="$(gw_obj smoke-i deploy)"
  check "i: Deployment has 2 ready replicas" retry 90 2 ready_is "$dep" 2
  msg() { KN get gateway smoke-i -o jsonpath='{.status.conditions[?(@.type=="Programmed")].message}'; }
  check "i: Programmed message reports 2 of 2 replicas" retry 60 2 sh -c "kubectl --context $CTX -n $NS get gateway smoke-i -o jsonpath='{.status.conditions[?(@.type==\"Programmed\")].message}' | grep -q '2 of 2'"
  log "   message: $(msg)"
  "$HERE/../conformance/install.sh" >/dev/null 2>&1 || log "WARN i: could not restore dataPlane.replicas=1"
fi

# f) controller failover
if want f; then
  log "== f) controller failover"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  ipa="$(gw_ip smoke-a)"; sec="$(config_secret smoke-a)"
  holder() { K -n "$SYS" get lease ferrum-controller-leader -o jsonpath='{.spec.holderIdentity}' 2>/dev/null; }
  retry 60 1 test -n "$(holder)"
  h0="$(holder)"; log "   leader: $h0"
  rev0="$(KN get secret "$sec" -o jsonpath='{.metadata.resourceVersion}')"
  victim="$(K -n "$SYS" get pods -l app.kubernetes.io/name=ferrum-controller -o name | sed 's|pod/||' | while read -r p; do case "$h0" in *"$p"*) echo "$p";; esac; done | head -1)"
  if [ -z "$victim" ]; then fail "f: could not map lease holder '$h0' to a controller pod"; else
    LOOP_PIDS=(); start_loop failloop 250 "http://$ipa/"
    t0=$SECONDS
    K -n "$SYS" delete pod "$victim" --grace-period=0 --force >/dev/null 2>&1
    changed_holder() { [ -n "$(holder)" ] && [ "$(holder)" != "$h0" ]; }
    if retry 20 1 changed_holder; then pass "f: new leader elected in $((SECONDS-t0))s (<= 20s)"; else fail "f: no failover within 20s"; fi
    f="$(loop_failures failloop)"; check "f: traffic unaffected (failures=$f)" test "$f" = 0
    sleep 5
    check "f: no duplicate Secret write after failover" test "$(KN get secret "$sec" -o jsonpath='{.metadata.resourceVersion}')" = "$rev0"
    check "f: controller deployment recovers to 2 ready" retry 90 2 ctl_ready
  fi
fi

# g) Gateway deletion removes everything
if want g; then
  log "== g) Gateway deletion"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  sel="$(gw_sel "$NS" smoke-a)"
  check "g: objects exist before deletion" test -n "$(KN get deploy,svc,secret,configmap,sa,role,rolebinding -l "$sel" -o name)"
  KN delete gateway smoke-a --wait=true >/dev/null
  gone() { [ -z "$(KN get deploy,svc,secret,configmap,sa,role,rolebinding,pdb,pods -l "$sel" -o name 2>/dev/null)" ]; }
  check "g: all provisioned objects (including config Secret and key material) gone within 60s" retry 60 1 gone
fi

# j) review regressions: reserved ops port, tenant header values Ferrum rejects, Gateway that stops being ours
if want j; then
  log "== j) review regressions"
  { gateway_yaml smoke-j "    - {name: http, port: 80, protocol: HTTP}
    - {name: clash, port: 9090, protocol: HTTP}"; echo ---; route_yaml smoke-j smoke-j; } | KN apply -f - >/dev/null
  check "j: Gateway Programmed although a listener asks for the reserved ops port" wait_programmed smoke-j
  check "j: listener on 9090 is Accepted=False/PortUnavailable" retry 30 1 test "$(KN get gateway smoke-j -o jsonpath='{.status.listeners[?(@.name=="clash")].conditions[?(@.type=="Accepted")].reason}')" = PortUnavailable
  cat <<YAML | KN apply -f - >/dev/null
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: smoke-j-bad, namespace: $NS}
spec:
  parentRefs: [{name: smoke-j}]
  hostnames: ["bad.example.com"]
  rules:
    - filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Greeting, value: "h\u00e9llo"}]}}]
      backendRefs: [{name: echo, port: 8080}]
YAML
  bad_rejected() { [ "$(KN get httproute smoke-j-bad -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].reason}')" = UnsupportedValue ]; }
  check "j: HTTPRoute with a header value Ferrum rejects is Accepted=False/UnsupportedValue" retry 30 1 bad_rejected
  sleep 3
  check "j: Gateway stays Programmed (config not poisoned)" test "$(KN get gateway smoke-j -o jsonpath='{.status.conditions[?(@.type=="Programmed")].status}')" = True
  retry 30 1 have_ip smoke-j; ipj="$(gw_ip smoke-j)"
  check "j: other tenants' traffic still served" retry 30 1 http_ok "$ipj" 80
  selj="$(gw_sel "$NS" smoke-j)"
  KN patch gateway smoke-j --type=merge -p '{"spec":{"gatewayClassName":"not-ours"}}' >/dev/null
  gonej() { [ -z "$(KN get deploy,svc,secret,configmap,sa,role,rolebinding,pdb -l "$selj" -o name 2>/dev/null)" ]; }
  check "j: a Gateway that stops being ours loses its data plane and config Secret within 60s" retry 60 1 gonej
  KN delete gateway smoke-j --wait=false >/dev/null 2>&1
fi

# k) controller RBAC least privilege (ClusterRole and leader Role of the chart)
if want k; then
  log "== k) controller RBAC can-i"
  asc="system:serviceaccount:$SYS:ferrum-controller"
  ctl() { K auth can-i "$@" --as "$asc" 2>/dev/null; }
  check "k: may list gateways" test "$(ctl list gateways.gateway.networking.k8s.io -A)" = yes
  # `resource/name` would treat "status" as an object name; the subresource needs --subresource.
  check "k: may patch gateways/status" test "$(ctl patch gateways.gateway.networking.k8s.io --subresource=status -n "$NS")" = yes
  check "k: may NOT patch gateways (spec)" test "$(ctl patch gateways.gateway.networking.k8s.io -n "$NS")" = no
  check "k: may NOT delete gateways" test "$(ctl delete gateways.gateway.networking.k8s.io -n "$NS")" = no
  check "k: may NOT update httproutes (spec)" test "$(ctl update httproutes.gateway.networking.k8s.io -n "$NS")" = no
  check "k: may list grpcroutes" test "$(ctl list grpcroutes.gateway.networking.k8s.io -A)" = yes
  check "k: may patch grpcroutes/status" test "$(ctl patch grpcroutes.gateway.networking.k8s.io --subresource=status -n "$NS")" = yes
  check "k: may NOT update grpcroutes (spec)" test "$(ctl update grpcroutes.gateway.networking.k8s.io -n "$NS")" = no
  check "k: may NOT read pod logs/exec" test "$(ctl create pods/exec -n "$NS")" = no
  check "k: may NOT delete pods" test "$(ctl delete pods -n "$NS")" = no
  check "k: may NOT get nodes" test "$(ctl get nodes)" = no
  check "k: may NOT escalate or bind roles" test "$(ctl escalate clusterroles.rbac.authorization.k8s.io)$(ctl bind clusterroles.rbac.authorization.k8s.io)" = nono
  check "k: may NOT patch secrets (only create/update/delete)" test "$(ctl patch secrets -n "$NS")" = no
  check "k: may NOT update deployments (SSA patch only)" test "$(ctl update deployments.apps -n "$NS")" = no
  check "k: may NOT get leases outside its own name" test "$(ctl get leases.coordination.k8s.io/other -n "$SYS")" = no
  check "k: may update its own lease" test "$(ctl update leases.coordination.k8s.io/ferrum-controller-leader -n "$SYS")" = yes
fi

# l) ACK trust: a forged ACK key of a pod that does not exist is pruned and cannot change Programmed
if want l; then
  log "== l) forged ACK is not believed"
  KN get gateway smoke-a >/dev/null 2>&1 || { { gateway_yaml smoke-a "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-a smoke-a; } | KN apply -f - >/dev/null; wait_programmed smoke-a; }
  cm="$(status_cm smoke-a)"
  forged='{"format":1,"podUid":"forged","desiredRevision":999999,"appliedRevision":999999,"result":"applied","digest":"d","listenerHash":"h","reason":null,"message":"","observedAt":"2026-12-04T10:00:00Z","ferrumVersion":"0.3.0"}'
  python3 -I -c 'import json,sys; print(json.dumps({"data":{"forged-pod":sys.argv[1]}}))' "$forged" > "${TMPDIR:-/tmp}/ferrum-forged-ack.json"
  KN patch configmap "$cm" --type=merge --patch-file "${TMPDIR:-/tmp}/ferrum-forged-ack.json" >/dev/null
  rm -f "${TMPDIR:-/tmp}/ferrum-forged-ack.json"
  gone() { ! KN get configmap "$cm" -o jsonpath='{.data}' | grep -q forged-pod; }
  check "l: forged ACK key pruned by the controller within 30s" retry 30 1 gone
  sec="$(config_secret smoke-a)"
  rev() { KN get secret "$sec" -o jsonpath='{.metadata.annotations.ferrum\.io/revision}'; }
  check "l: revision not inflated by the forged ACK (< 1000)" test "$(rev)" -lt 1000
  check "l: Gateway still Programmed" wait_programmed smoke-a 30s
fi

# m) live enforcement of the opt-in ACK ValidatingAdmissionPolicy (dataPlane.ackPolicy.enabled). Helm is upgraded with the
# policy and two data-plane replicas, and restored afterwards. Requests use a pod-bound token of the data-plane ServiceAccount.
if want m; then
  log "== m) ACK admission policy, live enforcement"
  restore_m() { "$HERE/../conformance/install.sh" >/dev/null 2>&1 || log "WARN m: could not restore the default Helm values"; }
  if ! "$HERE/../conformance/install.sh" --set dataPlane.ackPolicy.enabled=true --set dataPlane.replicas=2 >/dev/null 2>&1; then
    fail "m: helm upgrade with dataPlane.ackPolicy.enabled=true"
  else
    pass "m: helm upgrade with the ACK policy enabled"
    { gateway_yaml smoke-m "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-m smoke-m; } | KN apply -f - >/dev/null
    check "m: Gateway Programmed with the policy active (controller writes are exempt)" wait_programmed smoke-m
    dep="$(gw_obj smoke-m deploy)"
    check "m: Deployment has 2 ready replicas" retry 120 2 ready_is "$dep" 2
    cm="$(status_cm smoke-m)"
    pods=($(gw_pods smoke-m)); p1="${pods[0]:-}"; p2="${pods[1]:-}"
    sa="$(KN get pod "$p1" -o jsonpath='{.spec.serviceAccountName}' 2>/dev/null)"
    log "   pods: $p1 $p2 serviceAccount: $sa configmap: $cm"
    check "m: policy binding exists" sh -c "kubectl --context $CTX get validatingadmissionpolicybinding -o name | grep -q ack-keys"
    if [ -z "$p2" ] || [ -z "$sa" ]; then fail "m: need two data-plane pods and their ServiceAccount (got '$p1' '$p2' '$sa')"; else
      TOK="$(K -n "$NS" create token "$sa" --bound-object-kind Pod --bound-object-name "$p1" --bound-object-uid "$(KN get pod "$p1" -o jsonpath='{.metadata.uid}')" --duration 600s 2>/dev/null)"
      PKC="$TMPD/pod-kubeconfig"
      K config view --raw --minify --flatten > "$PKC"
      KUBECONFIG="$PKC" kubectl config set-credentials podtok --token="$TOK" >/dev/null
      KUBECONFIG="$PKC" kubectl config set-context --current --user=podtok >/dev/null
      PK() { KUBECONFIG="$PKC" kubectl -n "$NS" "$@"; }
      check "m: token authenticates as the data-plane ServiceAccount" test "$(PK auth whoami -o jsonpath='{.status.userInfo.username}' 2>/dev/null)" = "system:serviceaccount:$NS:$sa"
      check "m: token carries the pod name" sh -c "KUBECONFIG='$PKC' kubectl auth whoami -o jsonpath='{.status.userInfo.extra}' | grep -q '$p1'"
      patch_key() { PK patch configmap "$cm" --type=merge -p "{\"data\":{\"$1\":\"$2\"}}"; }
      neighbour_denied() { ! patch_key "$p2" "forged-by-$p1"; }
      check "m: writing another pod's ACK key is DENIED" retry 60 2 neighbour_denied
      out="$(patch_key "$p2" "forged-by-$p1" 2>&1)"; log "   deny message: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
      check "m: the denial comes from the admission policy" sh -c "printf '%s' '$out' | grep -qi 'ack key\|admission policy'"
      check "m: neighbour key was not changed" sh -c "! kubectl --context $CTX -n $NS get configmap $cm -o jsonpath='{.data.$p2}' | grep -q forged-by"
      check "m: writing a new key that is not the pod's own is DENIED" sh -c "! KUBECONFIG='$PKC' kubectl -n $NS patch configmap $cm --type=merge -p '{\"data\":{\"invented-pod\":\"x\"}}'"
      check "m: writing its OWN ACK key is allowed" patch_key "$p1" "own-key-write"
      check "m: deleting its own key is allowed" PK patch configmap "$cm" --type=merge -p "{\"data\":{\"$p1\":null}}"
      check "m: deleting a neighbour's key is DENIED" sh -c "! KUBECONFIG='$PKC' kubectl -n $NS patch configmap $cm --type=merge -p '{\"data\":{\"$p2\":null}}'"
      check "m: removing the managed-by label is DENIED" sh -c "! KUBECONFIG='$PKC' kubectl -n $NS patch configmap $cm --type=merge -p '{\"metadata\":{\"labels\":{\"app.kubernetes.io/managed-by\":null}}}'"
      check "m: changing the managed-by label is DENIED" sh -c "! KUBECONFIG='$PKC' kubectl -n $NS patch configmap $cm --type=merge -p '{\"metadata\":{\"labels\":{\"app.kubernetes.io/managed-by\":\"someone\"}}}'"
      check "m: managed-by label still ferrum-controller" test "$(KN get configmap "$cm" -o jsonpath='{.metadata.labels.app\.kubernetes\.io/managed-by}')" = ferrum-controller
      check "m: Gateway still Programmed" wait_programmed smoke-m 60s
    fi
    restore_m
    check "m: policy removed after restoring the default Helm values" retry 30 1 sh -c "! kubectl --context $CTX get validatingadmissionpolicy -o name | grep -q ack-keys"
  fi
fi

# ---------------------------------------------------------------------------------------------------------------------
# v0.4 delegated multi-tenancy (FR-17, F-029, F-030). Scenarios n, o and p share one tenancy installation: the chart is
# upgraded with tenancy.enabled=true and a policy file, and restored to the default values (tenancy off) at the end.
#   platform namespace tn-platform (shared Gateway tn-shared)   tenants: acme (tn-acme), globex (tn-globex)
#   tn-free carries no tenant label.
# ---------------------------------------------------------------------------------------------------------------------
TN_UP=0
TN_PLATFORM=tn-platform; TN_GW=tn-shared
TN_POLICY_FILE="$TMPD/tenancy.yaml"
tn_policy() { # tn_policy <acme maxRoutes> [grants-yaml-lines] -> $TN_POLICY_FILE
  cat > "$TN_POLICY_FILE" <<YAML
platformNamespaces: [$TN_PLATFORM]
tenants:
  - id: acme
    hosts: ['acme.example.test', '*.acme.example.test']
    gateways: ['$TN_PLATFORM/$TN_GW']
    budgets: {maxRoutes: $1}
    destinations: {allowNetworks: ['$TN_POD_CIDR']}
  - id: globex
    hosts: ['globex.example.test']
    gateways: ['$TN_PLATFORM/$TN_GW']
    destinations: {allowNetworks: ['$TN_POD_CIDR']}
${2:+grants:
$2}
YAML
}
tn_apply_policy() { # replace the policy ConfigMap in place (the controller watches it)
  K -n "$SYS" create configmap ferrum-tenancy --from-file=tenancy.yaml="$TN_POLICY_FILE" --dry-run=client -o yaml | K apply -f - >/dev/null
}
tn_echo() { # tn_echo <namespace> <marker>: an echo backend answering "marker-<marker>" behind Service echo (8080)
  K -n "$1" apply -f - >/dev/null <<YAML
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
          command: [sh, -c, 'mkdir -p /www && echo "marker-$2" > /www/index.html && exec httpd -f -p 8080 -h /www']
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
}
tn_route() { # tn_route <namespace> <name> <host> <backend-ns> <backend-svc>
  K -n "$1" apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: $2, namespace: $1}
spec:
  parentRefs: [{name: $TN_GW, namespace: $TN_PLATFORM}]
  hostnames: ["$3"]
  rules:
    - backendRefs: [{name: $5, namespace: $4, port: 8080}]
YAML
}
rcond() { # rcond <ns> <route> <type> <status|reason>
  K -n "$1" get httproute "$2" -o jsonpath="{.status.parents[0].conditions[?(@.type==\"$3\")].$4}" 2>/dev/null
}
tn_ip() { K -n "$TN_PLATFORM" get svc -l "$(gw_sel "$TN_PLATFORM" "$TN_GW")" -o jsonpath='{.items[0].spec.clusterIP}' 2>/dev/null; }
tn_body() { # tn_body <host> [curl args]
  local h="$1"; shift
  KN exec client -- curl -s --max-time 3 -H "Host: $h" "$@" "http://$(tn_ip)/" 2>/dev/null
}
tn_code() { local h="$1"; shift; KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $h" "$@" "http://$(tn_ip)/" 2>/dev/null; }
body_is() { [ "$(tn_body "$1")" = "$2" ]; }
code_is() { [ "$(tn_code "$1")" = "$2" ]; }
cond_is() { [ "$(rcond "$1" "$2" "$3" "$4")" = "$5" ]; }
ctl_metric() { # sum of a controller metric line prefix over both replicas
  local pod total=0 v
  for pod in $(K -n "$SYS" get pods -l app.kubernetes.io/name=ferrum-controller -o jsonpath='{.items[*].metadata.name}'); do
    v="$(K get --raw "/api/v1/namespaces/$SYS/pods/$pod:8081/proxy/metrics" 2>/dev/null | awk -v p="$1" 'index($0,p)==1 {print $NF; exit}')"
    total=$((total + ${v:-0}))
  done
  echo "$total"
}
metric_is() { [ "$(ctl_metric "$1")" = "$2" ]; }
metric_ge() { [ "$(ctl_metric "$1")" -ge "$2" ]; }
metric_gt() { [ "$(ctl_metric "$1")" -gt "$2" ]; }

tn_up() { # idempotent: installs tenancy and the shared fixtures once per run
  [ "$TN_UP" = 1 ] && return 0
  TN_POD_CIDR="$(KN get pod client -o jsonpath='{.status.podIP}' | awk -F. '{print $1"."$2".0.0/16"}')"
  log "   tenancy policy: pod CIDR $TN_POD_CIDR"
  tn_policy 50
  if ! "$HERE/../conformance/install.sh" --set tenancy.enabled=true --set-file tenancy.policy="$TN_POLICY_FILE" >/dev/null 2>&1; then
    fail "tenancy: helm upgrade with tenancy.enabled=true (controller must start with the policy)"; return 1
  fi
  TN_UP=1
  pass "tenancy: helm upgrade with tenancy.enabled=true and a policy"
  retry 120 2 ctl_ready || log "WARN controller not fully ready"
  local ns
  for ns in "$TN_PLATFORM" tn-acme tn-globex tn-free; do K create namespace "$ns" --dry-run=client -o yaml | K apply -f - >/dev/null; done
  K label namespace tn-acme ferrum.io/tenant=acme --overwrite >/dev/null
  K label namespace tn-globex ferrum.io/tenant=globex --overwrite >/dev/null
  tn_echo tn-acme acme; tn_echo tn-globex globex; tn_echo tn-free free
  K -n "$TN_PLATFORM" apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: $TN_GW, namespace: $TN_PLATFORM}
spec:
  gatewayClassName: ferrum
  listeners:
    - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
YAML
  K -n "$TN_PLATFORM" wait --for=condition=Programmed "gateway/$TN_GW" --timeout=180s >/dev/null 2>&1
  for ns in tn-acme tn-globex tn-free; do K -n "$ns" rollout status deploy/echo --timeout=120s >/dev/null 2>&1; done
}
tn_down() { # restore the default values (tenancy off) and remove the fixtures
  [ "$TN_UP" = 1 ] || return 0
  K delete namespace tn-acme tn-globex tn-free "$TN_PLATFORM" --wait=false >/dev/null 2>&1
  "$HERE/../conformance/install.sh" >/dev/null 2>&1 || log "WARN tenancy: could not restore the default Helm values"
  check "tenancy: policy ConfigMap removed after restoring the default Helm values" retry 30 1 sh -c "! kubectl --context $CTX -n $SYS get configmap ferrum-tenancy"
  TN_UP=0
}

# n) two labelled namespaces on one shared Gateway
if want n; then
  log "== n) tenants: isolation on a shared Gateway"
  if tn_up; then
    tn_route tn-acme web acme.example.test tn-acme echo
    tn_route tn-globex web globex.example.test tn-globex echo
    # hijack attempt: acme claims globex's host; unlabeled namespace claims a host
    tn_route tn-acme hijack globex.example.test tn-acme echo
    tn_route tn-free web free.example.test tn-free echo
    check "n: acme route Accepted" retry 60 1 cond_is tn-acme web Accepted status True
    check "n: globex route Accepted" retry 60 1 cond_is tn-globex web Accepted status True
    check "n: acme traffic reaches the acme backend only" retry 60 1 body_is acme.example.test marker-acme
    check "n: globex traffic reaches the globex backend only" retry 60 1 body_is globex.example.test marker-globex
    check "n: acme claiming globex's host is Accepted=False/HostNotOwned" retry 60 1 cond_is tn-acme hijack Accepted reason HostNotOwned
    check "n: globex's host still answers from globex after the hijack attempt" body_is globex.example.test marker-globex
    check "n: unlabeled namespace is Accepted=False/TenantNotPermitted" retry 60 1 cond_is tn-free web Accepted reason TenantNotPermitted
    check "n: unlabeled namespace gets no traffic (404)" retry 30 1 code_is free.example.test 404
    check "n: a forged X-Tenant header does not change the tenant" test "$(tn_body acme.example.test -H 'X-Tenant: globex')" = marker-acme
    check "n: a forged X-Forwarded-Host does not move a request to another tenant" test "$(tn_body globex.example.test -H 'X-Forwarded-Host: acme.example.test')" = marker-globex
    check "n: a host nobody claims is not served (404)" code_is nobody.example.test 404
  fi
fi

# o) cross-tenant references: Service needs ReferenceGrant AND platform Grant; Secrets never; metadata addresses dropped
if want o; then
  log "== o) tenants: cross-tenant references and destination policy"
  if tn_up; then
    tn_policy 50
    tn_apply_policy
    # acme tries to use globex's Service
    tn_route tn-acme xt xt.acme.example.test tn-globex echo
    check "o: cross-tenant backend without grants -> ResolvedRefs=False/RefNotPermitted" retry 60 1 cond_is tn-acme xt ResolvedRefs reason RefNotPermitted
    K -n tn-globex apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {name: allow-acme, namespace: tn-globex}
spec:
  from: [{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: tn-acme}]
  to: [{group: "", kind: Service, name: echo}]
YAML
    sleep 3
    check "o: ReferenceGrant alone is not enough" retry 30 1 cond_is tn-acme xt ResolvedRefs reason RefNotPermitted
    tn_policy 50 "  - {owner: globex, kind: upstream, name: echo, to: acme}"
    tn_apply_policy
    check "o: ReferenceGrant plus platform Grant resolves the reference" retry 60 1 cond_is tn-acme xt ResolvedRefs status True
    check "o: granted cross-tenant backend serves traffic" retry 60 1 body_is xt.acme.example.test marker-globex
    K -n tn-globex delete referencegrant allow-acme >/dev/null
    check "o: platform Grant alone (ReferenceGrant removed) is denied again" retry 60 1 cond_is tn-acme xt ResolvedRefs reason RefNotPermitted
    tn_policy 50
    tn_apply_policy
    # cross-tenant TLS Secret: always denied, even with a ReferenceGrant
    make_cert tn.example.test "$TMPD/tn-cert"
    K -n tn-globex create secret tls tn-cert --cert="$TMPD/tn-cert/tls.crt" --key="$TMPD/tn-cert/tls.key" --dry-run=client -o yaml | K apply -f - >/dev/null
    K -n tn-globex apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1beta1
kind: ReferenceGrant
metadata: {name: allow-acme-gw-secret, namespace: tn-globex}
spec:
  from: [{group: gateway.networking.k8s.io, kind: Gateway, namespace: tn-acme}]
  to: [{group: "", kind: Secret}]
YAML
    K -n tn-acme apply -f - >/dev/null <<YAML
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: tn-tls-steal, namespace: tn-acme}
spec:
  gatewayClassName: ferrum
  listeners:
    - name: https
      port: 443
      protocol: HTTPS
      tls: {mode: Terminate, certificateRefs: [{name: tn-cert, namespace: tn-globex}]}
YAML
    lres() { K -n tn-acme get gateway tn-tls-steal -o jsonpath="{.status.listeners[0].conditions[?(@.type==\"$1\")].$2}" 2>/dev/null; }
    lcond_is() { [ "$(lres "$1" "$2")" = "$3" ]; }
    check "o: cross-tenant TLS Secret (even with a ReferenceGrant) -> listener ResolvedRefs=False/RefNotPermitted" retry 60 1 lcond_is ResolvedRefs reason RefNotPermitted
    check "o: ... and the listener is Programmed=False/Invalid" retry 30 1 lcond_is Programmed reason Invalid
    check "o: no data plane was provisioned for the rejected Gateway" test -z "$(K -n tn-acme get deploy -l "$(gw_sel tn-acme tn-tls-steal)" -o name 2>/dev/null)"
    check "o: the key bytes of the denied Secret are not in any config Secret of that Gateway" test -z "$(K -n tn-acme get secret -l "$(gw_sel tn-acme tn-tls-steal)" -o name 2>/dev/null)"
    # selector-less Service with a hand-written EndpointSlice at a cloud-metadata address
    K -n tn-acme apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Service
metadata: {name: meta}
spec:
  ports: [{port: 8080, targetPort: 8080}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata:
  name: meta-manual
  labels: {kubernetes.io/service-name: meta}
addressType: IPv4
ports: [{name: "", port: 8080, protocol: TCP}]
endpoints:
  - {addresses: ["169.254.169.254"], conditions: {ready: true}}
YAML
    tn_route tn-acme meta meta.acme.example.test tn-acme meta
    check "o: route to the metadata-address Service is Accepted (the address is silently dropped)" retry 60 1 cond_is tn-acme meta Accepted status True
    check "o: the metadata address receives no traffic (503 no endpoints, never a connection attempt)" retry 60 1 code_is meta.acme.example.test 503
    # RBAC evidence: tenants cannot relabel namespaces or edit the policy
    tsa="system:serviceaccount:tn-acme:default"
    check "o: auth can-i patch namespaces as a tenant ServiceAccount -> no" test "$(K auth can-i patch namespaces --as "$tsa" 2>/dev/null)" = no
    check "o: auth can-i create namespaces as a tenant ServiceAccount -> no" test "$(K auth can-i create namespaces --as "$tsa" 2>/dev/null)" = no
    check "o: auth can-i update the policy ConfigMap as a tenant ServiceAccount -> no" test "$(K -n "$SYS" auth can-i update configmaps/ferrum-tenancy --as "$tsa" 2>/dev/null)" = no
    check "o: platform admin (the test kubeconfig) can patch namespaces -> yes" test "$(K auth can-i patch namespaces 2>/dev/null)" = yes
    # relabelling takes effect: moving tn-free to acme makes its route acceptable for acme hosts only
    K label namespace tn-free ferrum.io/tenant=acme --overwrite >/dev/null
    check "o: relabelling tn-free to acme dirties the Gateway (route no longer TenantNotPermitted)" retry 60 1 sh -c "[ \"\$(kubectl --context $CTX -n tn-free get httproute web -o jsonpath='{.status.parents[0].conditions[?(@.type==\"Accepted\")].reason}' 2>/dev/null)\" = HostNotOwned ]"
    K label namespace tn-free ferrum.io/tenant- >/dev/null
    check "o: removing the label makes it TenantNotPermitted again" retry 60 1 cond_is tn-free web Accepted reason TenantNotPermitted
  fi
fi

# p) quotas and policy changes
if want p; then
  log "== p) tenants: quota exclusion, policy change and invalid policy"
  if tn_up; then
    tn_policy 1
    tn_apply_policy
    # self-contained: routes left by n/o would count against acme's budget of 1
    for ns in tn-acme tn-globex tn-free; do K -n "$ns" delete httproute --all >/dev/null 2>&1; done
    tn_route tn-globex gweb globex.example.test tn-globex echo
    tn_route tn-acme q1 q1.acme.example.test tn-acme echo
    sleep 1
    tn_route tn-acme q2 q2.acme.example.test tn-acme echo
    check "p: oldest route within the budget is Accepted" retry 60 1 cond_is tn-acme q1 Accepted status True
    check "p: the route over the budget is Accepted=False/TenantQuotaExceeded" retry 60 1 cond_is tn-acme q2 Accepted reason TenantQuotaExceeded
    check "p: the over-budget route gets no traffic (404)" retry 30 1 code_is q2.acme.example.test 404
    check "p: the in-budget route serves traffic" retry 30 1 body_is q1.acme.example.test marker-acme
    check "p: another tenant is unaffected by acme's quota" retry 30 1 body_is globex.example.test marker-globex
    check "p: ferrum_controller_tenant_excluded{tenant=\"acme\"} counts the excluded route(s)" retry 30 2 metric_ge 'ferrum_controller_tenant_excluded{tenant="acme"}' 1
    # recovery after a policy change
    tn_policy 50
    tn_apply_policy
    check "p: raising the budget re-admits the route (Accepted=True)" retry 60 1 cond_is tn-acme q2 Accepted status True
    check "p: the re-admitted route serves traffic" retry 60 1 body_is q2.acme.example.test marker-acme
    # invalid policy keeps the last good one
    before_invalid="$(ctl_metric ferrum_controller_tenancy_policy_invalid_total)"
    printf 'tenants: [\n' > "$TN_POLICY_FILE.bad"
    K -n "$SYS" create configmap ferrum-tenancy --from-file=tenancy.yaml="$TN_POLICY_FILE.bad" --dry-run=client -o yaml | K apply -f - >/dev/null
    rm -f "$TN_POLICY_FILE.bad"
    check "p: an invalid policy is counted (ferrum_controller_tenancy_policy_invalid_total increased)" retry 60 2 metric_gt ferrum_controller_tenancy_policy_invalid_total "$before_invalid"
    check "p: last good policy still in force: acme route still Accepted" cond_is tn-acme q2 Accepted status True
    check "p: last good policy still in force: traffic unchanged" retry 15 1 body_is q2.acme.example.test marker-acme
    check "p: controller did not crash on the invalid policy" ctl_ready
    # a policy that drops tenant acme entirely: its namespace becomes unassigned
    tn_policy 50
    sed -i.bak '/- id: acme/,/destinations: {allowNetworks: \[.*\]}/d' "$TN_POLICY_FILE" 2>/dev/null; rm -f "$TN_POLICY_FILE.bak"
    tn_apply_policy
    check "p: removing tenant acme from the policy makes its routes TenantNotPermitted" retry 60 1 cond_is tn-acme q2 Accepted reason TenantNotPermitted
    tn_policy 50
    tn_apply_policy
    check "p: restoring the policy restores the routes" retry 60 1 cond_is tn-acme q2 Accepted status True
  fi
fi

tn_down

# q) GRPCRoute: exact method and service-prefix routing to an h2c backend, status, and unsupported RegularExpression.
# The backend is nginx speaking cleartext HTTP/2 (prior knowledge) and answering "grpc-marker-<name>"; the client is
# curl --http2-prior-knowledge POSTing application/grpc to /<service>/<method>, which is what a gRPC call is on the wire.
# (Not run by the lane that added it: needs the nginx image and a cluster.)
if want q; then
  log "== q) GRPCRoute"
  # GRPCRoute kinds are advertised only when GRPCRoute is a supported feature: enable it for this scenario when the
  # chart defaults do not claim it yet (restored afterwards).
  Q_FEATURES_ON=0
  if ! K get gatewayclass ferrum -o jsonpath='{.status.supportedFeatures[*].name}' | tr ' ' '\n' | grep -qx GRPCRoute; then
    q_list="$(grep -v '^[[:space:]]*\(#\|$\)' "$HERE/../conformance/features.txt" | tr -d ' ' | paste -sd, -),GRPCRoute"
    if "$HERE/../conformance/install.sh" --set "controller.supportedFeatures={$q_list}" >/dev/null 2>&1; then
      Q_FEATURES_ON=1; retry 120 2 ctl_ready || log "WARN controller not fully ready"
      check "q: GatewayClass advertises GRPCRoute" retry 60 1 sh -c "kubectl --context $CTX get gatewayclass ferrum -o jsonpath='{.status.supportedFeatures[*].name}' | tr ' ' '\n' | grep -qx GRPCRoute"
    else
      fail "q: helm upgrade enabling GRPCRoute"
    fi
  fi
  NGINX_IMAGE=nginx:1.27-alpine
  docker image inspect "$NGINX_IMAGE" >/dev/null 2>&1 || docker pull -q "$NGINX_IMAGE" >/dev/null
  k3d image import "$NGINX_IMAGE" --cluster "$CLUSTER" --mode direct >/dev/null 2>&1 || true
  grpc_backend() { # grpc_backend <name>
    KN apply -f - >/dev/null <<YAML
apiVersion: v1
kind: ConfigMap
metadata: {name: $1}
data:
  default.conf: |
    server {
      listen 8080 http2;
      location / { default_type text/plain; return 200 "grpc-marker-$1"; }
      location /proto/ { default_type text/plain; return 200 "\$server_protocol"; }
    }
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: $1}
spec:
  replicas: 1
  selector: {matchLabels: {app: $1}}
  template:
    metadata: {labels: {app: $1}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: nginx
          image: $NGINX_IMAGE
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: 8080}]
          volumeMounts: [{name: conf, mountPath: /etc/nginx/conf.d}]
          readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 1}
      volumes: [{name: conf, configMap: {name: $1}}]
---
apiVersion: v1
kind: Service
metadata: {name: $1}
spec:
  selector: {app: $1}
  ports: [{port: 8080, targetPort: 8080, appProtocol: kubernetes.io/h2c}]
YAML
  }
  grpc_call() { # grpc_call <ip> <path>
    KN exec client -- curl -s --max-time 3 --http2-prior-knowledge -X POST -H 'content-type: application/grpc' -H 'te: trailers' \
      --data-binary '' "http://$1/$2" 2>/dev/null
  }
  grpc_is() { [ "$(grpc_call "$1" "$2")" = "$3" ]; }
  grpc_backend grpc-one; grpc_backend grpc-two
  { gateway_yaml smoke-q "    - {name: http, port: 80, protocol: HTTP}"; cat <<YAML
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: smoke-q, namespace: $NS}
spec:
  parentRefs: [{name: smoke-q}]
  rules:
    - matches: [{method: {service: pkg.Echo, method: Say}}]
      backendRefs: [{name: grpc-one, port: 8080}]
    - matches: [{method: {service: pkg.Other}}]
      backendRefs: [{name: grpc-two, port: 8080}]
    - matches: [{method: {service: proto}}]
      backendRefs: [{name: grpc-shared, port: 8080}]
---
# No appProtocol: the HTTPRoute speaks HTTP/1.1 to this Service and the GRPCRoute HTTP/2.
apiVersion: v1
kind: Service
metadata: {name: grpc-shared, namespace: $NS}
spec:
  selector: {app: grpc-one}
  ports: [{port: 8080, targetPort: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: smoke-q-http, namespace: $NS}
spec:
  parentRefs: [{name: smoke-q}]
  rules:
    - matches: [{path: {type: Exact, value: /proto/http}}]
      backendRefs: [{name: grpc-shared, port: 8080}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: smoke-q-regex, namespace: $NS}
spec:
  parentRefs: [{name: smoke-q}]
  rules:
    - matches: [{method: {type: RegularExpression, service: "pkg[.].*"}}]
      backendRefs: [{name: grpc-one, port: 8080}]
YAML
  } | KN apply -f - >/dev/null
  check "q: Gateway Programmed" wait_programmed smoke-q
  retry 30 1 have_ip smoke-q
  ipq="$(gw_ip smoke-q)"
  check "q: Gateway listener supports GRPCRoute and HTTPRoute" test "$(KN get gateway smoke-q -o jsonpath='{.status.listeners[0].supportedKinds[*].kind}')" = "HTTPRoute GRPCRoute"
  check "q: GRPCRoute Accepted and ResolvedRefs" retry 30 1 test "$(KN get grpcroute smoke-q -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].status}{.status.parents[0].conditions[?(@.type=="ResolvedRefs")].status}')" = TrueTrue
  check "q: exact method /pkg.Echo/Say reaches backend one over h2c" retry 30 1 grpc_is "$ipq" pkg.Echo/Say grpc-marker-grpc-one
  check "q: service match /pkg.Other/Any reaches backend two" retry 30 1 grpc_is "$ipq" pkg.Other/Any grpc-marker-grpc-two
  check "q: an unmatched method is not routed to a backend" test "$(grpc_call "$ipq" pkg.Echo/Nope)" != grpc-marker-grpc-one
  check "q: RegularExpression method is Accepted=False/UnsupportedValue" retry 30 1 test "$(KN get grpcroute smoke-q-regex -o jsonpath='{.status.parents[0].conditions[?(@.type=="Accepted")].reason}')" = UnsupportedValue
  q_http_is() { [ "$(KN exec client -- curl -s --max-time 3 "http://$ipq/proto/http" 2>/dev/null)" = "$1" ]; }
  check "q: a Service shared with an HTTPRoute gets HTTP/2 from the GRPCRoute" retry 30 1 grpc_is "$ipq" proto/Say HTTP/2.0
  check "q: ... and HTTP/1.1 from the HTTPRoute" retry 30 1 q_http_is HTTP/1.1
  KN delete grpcroute/smoke-q grpcroute/smoke-q-regex httproute/smoke-q-http service/grpc-shared --ignore-not-found >/dev/null 2>&1
  if [ "$Q_FEATURES_ON" = 1 ]; then "$HERE/../conformance/install.sh" >/dev/null 2>&1 || log "WARN q: could not restore the default Helm values"; fi
fi

# r) JWT policy (ADR 0009): the Helm policy protects the targeted HTTPRoute and GRPCRoute only; keys rotate by a policy
# change; an invalid policy keeps the running controller and the published policy; disabling it opens the routes again.
# Keys are Ed25519, made here and used inline (no identity provider needed). The policy is restored to off afterwards.
if want r; then
  log "== r) JWT policy"
  r_key() { openssl genpkey -algorithm ed25519 -out "$TMPD/$1.pem" 2>/dev/null; } # r_key <kid>
  r_b64() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
  r_x() { openssl pkey -in "$TMPD/$1.pem" -pubout -outform DER | tail -c 32 | r_b64; }
  r_token() { # r_token <kid> <audience> <exp>
    printf '%s.%s' "$(printf '{"alg":"EdDSA","kid":"%s"}' "$1" | r_b64)" \
      "$(printf '{"iss":"https://idp.test","aud":"%s","sub":"u1","exp":%s}' "$2" "$3" | r_b64)" > "$TMPD/input"
    openssl pkeyutl -sign -inkey "$TMPD/$1.pem" -rawin -in "$TMPD/input" -out "$TMPD/sig" 2>/dev/null
    printf '%s.%s' "$(cat "$TMPD/input")" "$(r_b64 < "$TMPD/sig")"
  }
  r_values() { # r_values <kid> <algorithm> -> $TMPD/jwt.yaml
    cat > "$TMPD/jwt.yaml" <<YAML
jwt:
  enabled: true
  policy:
    policies:
      - name: smoke
        targetRefs:
          - {kind: HTTPRoute, namespace: $NS, name: smoke-r}
          - {kind: GRPCRoute, namespace: $NS, name: smoke-r}
          - {kind: HTTPRoute, namespace: $NS, name: smoke-r-missing}
        issuers: ["https://idp.test"]
        audiences: [shop]
        algorithms: [$2]
        jwks:
          inline: '{"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "$1", "x": "$(r_x "$1")"}]}'
YAML
  }
  r_code() { # r_code <host> [token]: HTTP status through the Gateway
    KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 -H "Host: $1" ${2:+-H "Authorization: Bearer $2"} "http://$ipr/" 2>/dev/null
  }
  r_is() { [ "$(r_code "$1" "${3:-}")" = "$2" ]; } # r_is <host> <status> [token]
  r_grpc() { # r_grpc [token]: status of a call on the bound GRPCRoute (echo is no gRPC server: anything but 401 = let through)
    KN exec client -- curl -s -o /dev/null -w '%{http_code}' --max-time 3 --http2-prior-knowledge -X POST \
      -H 'Host: grpc.test' -H 'content-type: application/grpc' -H 'te: trailers' ${1:+-H "Authorization: Bearer $1"} --data-binary '' "http://$ipr/pkg.Echo/Say" 2>/dev/null
  }
  r_upgrade() { "$HERE/../conformance/install.sh" "$@" >/dev/null 2>&1 && retry 120 2 ctl_ready; }
  r_key k1; r_key k2; r_key k3; r_exp=$(( $(date +%s) + 3600 ))
  { gateway_yaml smoke-r "    - {name: http, port: 80, protocol: HTTP}"; echo ---; route_yaml smoke-r smoke-r secure.test; echo ---
    route_yaml smoke-r-open smoke-r open.test; cat <<YAML
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: smoke-r, namespace: $NS}
spec:
  parentRefs: [{name: smoke-r}]
  hostnames: [grpc.test]
  rules:
    - matches: [{method: {service: pkg.Echo}}]
      backendRefs: [{name: echo, port: 8080}] # shared with the HTTPRoutes, which must stay on HTTP/1.1
YAML
  } | KN apply -f - >/dev/null
  check "r: Gateway Programmed" wait_programmed smoke-r
  retry 30 1 have_ip smoke-r; ipr="$(gw_ip smoke-r)"
  check "r: without the policy the route is open" retry 30 1 r_is secure.test 200
  r_before="$(pod_ids smoke-r)"
  r_values k1 EdDSA
  check "r: helm upgrade with jwt.enabled=true" r_upgrade -f "$TMPD/jwt.yaml"
  check "r: a request without a token is refused (401)" retry 60 1 r_is secure.test 401
  r_good="$(r_token k1 shop "$r_exp")"
  check "r: a valid token is served (200)" r_is secure.test 200 "$r_good"
  check "r: another audience is refused (403)" r_is secure.test 403 "$(r_token k1 other "$r_exp")"
  check "r: an expired token is refused (401)" r_is secure.test 401 "$(r_token k1 shop $(( $(date +%s) - 3600 )))"
  check "r: a token signed with an unknown key is refused (401)" r_is secure.test 401 "$(r_token k3 shop "$r_exp")"
  check "r: the GRPCRoute without a token is refused (401)" test "$(r_grpc)" = 401
  check "r: the GRPCRoute with a valid token gets past authentication" sh -c "case '$(r_grpc "$r_good")' in 401|403|000|'') exit 1;; esac"
  check "r: a route no policy targets stays open" r_is open.test 200
  check "r: the leader counts both bound routes as active" retry 30 2 metric_is 'ferrum_controller_jwt_targets{state="active"}' 2
  r_values k2 EdDSA
  check "r: helm upgrade rotating the key" r_upgrade -f "$TMPD/jwt.yaml"
  check "r: a token of the new key is served" retry 60 1 r_is secure.test 200 "$(r_token k2 shop "$r_exp")"
  check "r: a token of the removed key is refused (401)" r_is secure.test 401 "$r_good"
  check "r: the data-plane pods were not restarted by policy changes" test "$(pod_ids smoke-r)" = "$r_before"
  # HS256 is not allowed: the new controller pod exits 1 and the rollout stops, the old one keeps running
  r_values k2 HS256
  check "r: helm upgrade with an invalid policy fails" sh -c "! '$HERE/../conformance/install.sh' -f '$TMPD/jwt.yaml' --timeout 30s >/dev/null 2>&1"
  check "r: ... and the published policy stays in force" r_is secure.test 401
  check "r: ... with a controller still ready" sh -c "[ '$(K -n "$SYS" get deploy ferrum-controller -o jsonpath='{.status.readyReplicas}')' -ge 1 ]"
  check "r: helm upgrade restoring the default values" r_upgrade
  check "r: without the policy the route is open again" retry 60 1 r_is secure.test 200
  KN delete gateway/smoke-r httproute/smoke-r httproute/smoke-r-open grpcroute/smoke-r --ignore-not-found >/dev/null 2>&1
fi

if [ "$KEEP" = 0 ]; then K delete namespace "$NS" --wait=false >/dev/null 2>&1; fi
summary
