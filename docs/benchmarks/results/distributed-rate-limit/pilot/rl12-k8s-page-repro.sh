#!/usr/bin/env bash
# RL-12: follow docs/book/src/kubernetes/distributed-rate-limiting.md on the kept k3d cluster "ferrum-drl".
# Mapping: page namespace "infra" -> drl-test, Gateway "public" -> drl-gw, chart release ferrum in ferrum-system.
# Redis: the lane's TLS Redis 7.0.15 in drl-cache with its scoped ACL user ferrum-gw (realm below).
set -uo pipefail
S=<scratch>
export PATH=$S/RL-10/bin:$S/RL-07/bin:$PATH
export KUBECONFIG_CTX=k3d-ferrum-drl
kubectl() { command kubectl --context k3d-ferrum-drl "$@"; }
helm() { command helm --kube-context k3d-ferrum-drl "$@"; }
CHART=/home/user/ferrum-gateway/deploy/helm/ferrum-gateway
REALM="${REALM:?}"
REDIS=redis.drl-cache.svc.cluster.local
W=$S/RL-12/k8s/work; rm -rf "$W"; mkdir -p "$W"; chmod 700 "$W"; cd "$W"
say() { printf '\n##### %s\n' "$*"; }
run() { printf '$ %s\n' "$*"; eval "$@"; local rc=$?; [ $rc = 0 ] || printf '(exit %s)\n' "$rc"; return 0; }
GWIP() { kubectl -n drl-test get svc -l gateway.networking.k8s.io/gateway-name=drl-gw -o jsonpath='{.items[0].spec.clusterIP}'; }
codes() { # codes <host> <path> <n>: n requests from the client pod, one status per request
  kubectl -n drl-test exec client -- sh -c "for i in \$(seq $3); do curl -s -o /dev/null -w '%{http_code} ' --max-time 3 -H 'Host: $1' http://$(GWIP)$2; done; echo"; }
hash() { printf '%s' "$(cat "$1")" | sha256sum | cut -d' ' -f1; }
acl() { # acl add|remove <hash> through the lane's admin pod
  kubectl -n drl-test exec drl-load -c py -- python3 -B -I /drl/drl.py acl "{\"redis\":\"$REDIS\",\"serverName\":\"$REDIS\",\"op\":\"$1\",\"hash\":\"$2\"}"; }
acl_file() { # rewrite the ACL file source (Secret drl-redis-server) so a Redis restart keeps the passwords
  local rules="$*"
  kubectl -n drl-cache get secret drl-redis-server -o json | python3 -I -c '
import base64, json, re, sys
s = json.load(sys.stdin); rules = sys.argv[1]
acl = base64.b64decode(s["data"]["users.acl"]).decode()
acl = re.sub(r"^(user ferrum-gw on )((?:#[0-9a-f]{64} )+)", lambda m: m.group(1) + rules + " ", acl, flags=re.M)
s["data"]["users.acl"] = base64.b64encode(acl.encode()).decode()
for k in ("resourceVersion", "uid", "creationTimestamp", "managedFields"): s["metadata"].pop(k, None)
print(json.dumps(s))' "$rules" | kubectl apply -f - >/dev/null && echo "ACL file source updated"; }
pods() { kubectl -n drl-test get pod -l gateway.networking.k8s.io/gateway-name=drl-gw -o name; }
podinfo() { kubectl -n drl-test get pod -l gateway.networking.k8s.io/gateway-name=drl-gw \
  -o jsonpath='{range .items[*]}{.metadata.name} {.status.phase} vols={.spec.volumes[*].name}{"\n"}{end}'; }
dpmetrics() { for p in $(pods); do echo "$p"; kubectl -n drl-test exec "$p" -c ferrum -- curl -s http://127.0.0.1:9090/metrics | grep -E "$1"; done; }
leader_metrics() { for p in $(kubectl -n ferrum-system get pod -l app.kubernetes.io/name=ferrum-controller -o name); do
  m=$(kubectl -n ferrum-system exec "$p" -- curl -s http://127.0.0.1:8081/metrics)
  echo "$p leader=$(echo "$m" | awk '/^ferrum_controller_leader /{print $2}')"; echo "$m" | grep -E '^ferrum_controller_ratelimit'; done; }
acks() { kubectl -n drl-test get cm -l gateway.networking.k8s.io/gateway-name=drl-gw -o yaml | grep -E 'result|appliedRevision' \
  | sed -E 's/.*"desiredRevision":([0-9]+),"appliedRevision":([0-9]+),"result":"([a-z-]+)","digest":"[0-9a-f]+","listenerHash":"[0-9a-f]+","reason":([^,]+),"message":("[^"]*").*/desired=\1 applied=\2 result=\3 reason=\4 message=\5/'; }
values() { # values <secretName> <policies-json>
  python3 -I -c '
import json, sys
realm, redis, secret, pols = sys.argv[1], sys.argv[2], sys.argv[3], json.loads(sys.argv[4])
print(json.dumps({"distributedRateLimit": {"enabled": True, "policy": {
  "backends": [{"gateway": "drl-test/drl-gw", "realm": realm, "endpoint": redis + ":6380", "serverName": redis,
                "secretName": secret}],
  "policies": pols}}}, indent=1))' "$REALM" "$REDIS" "$1" "$2"; }
pol() { echo "[{\"name\":\"orders\",\"targetRefs\":[{\"kind\":\"HTTPRoute\",\"namespace\":\"drl-test\",\"name\":\"orders\"}],\"requestsPerSecond\":1,\"burst\":$1,\"generation\":$2,\"failureMode\":\"closed\"}]"; }
upgrade() { reimport; local t0=$SECONDS; run "helm upgrade ferrum $CHART -n ferrum-system --reuse-values $* --wait --timeout 4m >/dev/null"; echo "(helm upgrade took $((SECONDS-t0)) s)"; }
reimport() { # kubelet image GC (host disk above 85%) removes unused images from k3d nodes: re-import before pods move
  local tar=<scratch>/RL-12/k8s/img/reimport.tar n
  for n in server-0 agent-0 agent-1; do
    docker exec "k3d-ferrum-drl-$n" sh -c 'ctr -n k8s.io images ls -q | grep -q redis:7.0.15 && ctr -n k8s.io images ls -q | grep -q ferrum-gateway:dev' 2>/dev/null && continue
    docker cp "$tar" "k3d-ferrum-drl-$n:/tmp/reimport.tar" >/dev/null && docker exec "k3d-ferrum-drl-$n" sh -c 'ctr -n k8s.io images import /tmp/reimport.tar >/dev/null 2>&1; rm -f /tmp/reimport.tar'
    echo "(re-imported images on $n)"
  done; }
settle() { sleep "${1:-8}"; kubectl -n drl-test rollout status deploy -l gateway.networking.k8s.io/gateway-name=drl-gw --timeout=180s >/dev/null; sleep 3; }

say "0. existing installation: chart with the feature off, data plane at 2 replicas"
kubectl -n drl-test delete secret ferrum-redis-drl-gw-v1 ferrum-redis-drl-gw-v2 --ignore-not-found >/dev/null
upgrade --set dataPlane.replicas=2 --set distributedRateLimit.enabled=false; settle
run podinfo; run leader_metrics; run acks
run "codes a.drl.test /v1/x 8"

say "2. prepare Redis and the backend Secret (password P1 added to the ACL file source and at runtime)"
(umask 077; openssl rand -hex 32 > password); printf 'ferrum-gw' > username
kubectl -n drl-test get secret drl-redis-v2 -o jsonpath='{.data.ca\.crt}' | base64 -d > ca.crt
H1=$(hash password)
run "acl_file '#$H1'"
reimport; run "kubectl -n drl-cache rollout restart deploy/redis >/dev/null && kubectl -n drl-cache rollout status deploy/redis --timeout=120s"
run "kubectl -n drl-test create secret generic ferrum-redis-drl-gw-v1 --from-file=ca.crt=./ca.crt --from-file=username=./username --from-file=password=./password"

say "3. stage the backend (no policies)"
values ferrum-redis-drl-gw-v1 '[]' > ratelimit-values.yaml; run "cat ratelimit-values.yaml"
CP0=$(kubectl -n ferrum-system get pod -l app.kubernetes.io/name=ferrum-controller -o name | sort | tr '\n' ' ')
DP0=$(pods | sort | tr '\n' ' ')
upgrade -f ratelimit-values.yaml; settle
echo "controller pods before: $CP0"; echo "controller pods after:  $(kubectl -n ferrum-system get pod -l app.kubernetes.io/name=ferrum-controller -o name | sort | tr '\n' ' ')"
echo "data-plane pods before: $DP0"; echo "data-plane pods after:  $(pods | sort | tr '\n' ' ')"
run podinfo; run "kubectl -n drl-test get pod -l gateway.networking.k8s.io/gateway-name=drl-gw -o jsonpath='{.items[0].spec.volumes}' | python3 -m json.tool | grep -A4 ratelimit-backend"
run "kubectl -n drl-test exec \$(pods | head -1) -c ferrum -- ls -ln /etc/ferrum/ratelimit-backend/"
run leader_metrics; run acks

say "4. add the policy (orders: HTTPRoute drl-test/orders, 1/s burst 5, generation 1, closed)"
values ferrum-redis-drl-gw-v1 "$(pol 5 1)" > ratelimit-values.yaml
DP0=$(pods | sort | tr '\n' ' ')
upgrade -f ratelimit-values.yaml; settle 10
echo "data-plane pods before: $DP0"; echo "data-plane pods after:  $(pods | sort | tr '\n' ' ')"

say "5. verify every pod (page commands)"
run acks
run "dpmetrics '^distributed_rate_limit_(policies|breaker_state)'"
run "kubectl -n ferrum-system exec deploy/ferrum-controller -- curl -s http://127.0.0.1:8081/metrics | grep -E '^ferrum_controller_(leader|ratelimit)'"
run leader_metrics
run "kubectl -n drl-test get httproute orders -o jsonpath='{range .status.parents[*].conditions[*]}{.type}={.status}/{.reason} {end}'; echo"
say "5b. traffic: one shared budget over both pods (burst 5), then a 429 with Retry-After"
run "codes a.drl.test /v1/x 8"
run "kubectl -n drl-test exec client -- curl -s -i --max-time 3 -H 'Host: b.drl.test' http://\$(GWIP)/v2/y | grep -iE '^(HTTP|retry-after)'"
run "codes inv.drl.test / 3"
run "dpmetrics '^distributed_rate_limit_checks_total'"

say "outage: Redis scaled to 0"
run "kubectl -n drl-cache scale deploy/redis --replicas=0 >/dev/null && kubectl -n drl-cache wait --for=delete pod -l app=redis --timeout=60s"
sleep 2
run "codes a.drl.test /v1/x 6"
run "kubectl -n drl-test exec client -- curl -s -i --max-time 3 -H 'Host: a.drl.test' http://\$(GWIP)/v1/x | grep -iE '^(HTTP|retry-after)'"
run "codes inv.drl.test / 3"
run "dpmetrics '^distributed_rate_limit_(breaker_state|checks_total.*failed)'"
say "recovery: Redis back (no persistence: state lost, full bucket)"
reimport; run "kubectl -n drl-cache scale deploy/redis --replicas=1 >/dev/null && kubectl -n drl-cache rollout status deploy/redis --timeout=120s"
sleep 7
run "codes a.drl.test /v1/x 8"
sleep 2
run "dpmetrics '^distributed_rate_limit_(breaker_state|connects_total)'"

say "change a limit WITHOUT raising generation (burst 5 -> 8, generation 1): refused"
values ferrum-redis-drl-gw-v1 "$(pol 8 1)" > ratelimit-values.yaml
upgrade -f ratelimit-values.yaml; sleep 15
run acks
run "kubectl -n drl-test get gateway drl-gw -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {end}'; echo"
sleep 2; run "codes a.drl.test /v1/x 8"
say "restart one pod while the refused revision is published (runbook limitation)"
reimport; VICTIM=$(pods | head -1); run "kubectl -n drl-test delete $VICTIM --wait=true >/dev/null"; settle 5
run podinfo; run acks
sleep 2; run "codes a.drl.test /v1/x 8"
run "dpmetrics '^distributed_rate_limit_checks_total'"
say "roll forward: burst 8 with generation 2"
values ferrum-redis-drl-gw-v1 "$(pol 8 2)" > ratelimit-values.yaml
upgrade -f ratelimit-values.yaml; sleep 15
run acks
run "kubectl -n drl-test get gateway drl-gw -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {end}'; echo"
sleep 9; run "codes a.drl.test /v1/x 10"
say "helm rollback to the previous release revision (burst 8, generation 1): lower generation"
PREV=$(( $(helm -n ferrum-system history ferrum -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[-1]["revision"])') - 1 ))
run "helm rollback ferrum $PREV -n ferrum-system --wait --timeout 4m >/dev/null"; sleep 15
run acks
run "kubectl -n drl-test get gateway drl-gw -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason} {end}'; echo"
say "roll forward again: burst 5 with generation 3"
values ferrum-redis-drl-gw-v1 "$(pol 5 3)" > ratelimit-values.yaml
upgrade -f ratelimit-values.yaml; sleep 15
run acks
sleep 9; run "codes a.drl.test /v1/x 8"

say "rotate the credentials v1 -> v2"
(umask 077; openssl rand -hex 32 > password.v2); H2=$(hash password.v2)
run "acl add $H2"
run "acl_file '#$H1 #$H2'"
mkdir v2; cp ca.crt username v2/; cp password.v2 v2/password; chmod 600 v2/password
run "kubectl -n drl-test create secret generic ferrum-redis-drl-gw-v2 --from-file=ca.crt=v2/ca.crt --from-file=username=v2/username --from-file=password=v2/password"
values ferrum-redis-drl-gw-v2 "$(pol 5 3)" > ratelimit-values.yaml
DP0=$(pods | sort | tr '\n' ' ')
upgrade -f ratelimit-values.yaml; settle 10
echo "data-plane pods before: $DP0"; echo "data-plane pods after:  $(pods | sort | tr '\n' ' ')"
run "kubectl -n drl-test get pod -l gateway.networking.k8s.io/gateway-name=drl-gw -o jsonpath='{range .items[*]}{.metadata.name} {.spec.volumes[?(@.name==\"ratelimit-backend\")].secret.secretName}{\"\\n\"}{end}'"
run acks
sleep 6; run "codes a.drl.test /v1/x 8"
run "dpmetrics '^distributed_rate_limit_connects_total'"
run "acl remove $H1"
run "acl_file '#$H2'"
run "kubectl -n drl-test delete secret ferrum-redis-drl-gw-v1"
sleep 6; run "codes a.drl.test /v1/x 8"
run "dpmetrics '^distributed_rate_limit_connects_total\\{result=\"auth\"'"

say "turn the feature off"
DP0=$(pods | sort | tr '\n' ' ')
upgrade --set distributedRateLimit.enabled=false; settle 10
echo "data-plane pods before: $DP0"; echo "data-plane pods after:  $(pods | sort | tr '\n' ' ')"
run podinfo; run acks
run "kubectl -n ferrum-system get configmap ferrum-ratelimit 2>&1 | tail -1"
run "kubectl -n ferrum-system get deploy ferrum-controller -o jsonpath='{.spec.template.spec.containers[0].args}' | tr ',' '\\n' | grep -c rate-limit-policy"
run "kubectl -n drl-test get secret -l gateway.networking.k8s.io/gateway-name=drl-gw -o jsonpath='{.items[0].data}' | python3 -c 'import base64,json,sys; d=json.load(sys.stdin); t=\"\".join(base64.b64decode(v).decode(\"utf-8\",\"replace\") for v in d.values()); print(\"FR-19 fields in config Secret:\", (\"rateLimitBackend\" in t) or (\"distributedRateLimits\" in t))'"
run "dpmetrics '^distributed_rate_limit_policies'"
run leader_metrics
run "codes a.drl.test /v1/x 8"
say "done"
rm -f password password.v2 v2/password
