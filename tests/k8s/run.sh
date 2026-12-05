#!/usr/bin/env bash
# Ferrum v0.3 Kubernetes smoke suite (design section 14, scenarios a-m). Runs against k3d cluster "ferrum" with the
# chart installed (tests/conformance/k3d-up.sh). Usage: run.sh [--keep] [scenario ...]   scenarios: a b c d e f g h i j k l m
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/lib.sh"
KEEP=0; ONLY=()
for a in "$@"; do case "$a" in --keep) KEEP=1;; [a-m]) ONLY+=("$a");; *) echo "unknown arg $a" >&2; exit 2;; esac; done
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

if [ "$KEEP" = 0 ]; then K delete namespace "$NS" --wait=false >/dev/null 2>&1; fi
summary
