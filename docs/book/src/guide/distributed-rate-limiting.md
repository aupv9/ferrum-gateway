# Distributed rate limiting

A distributed rate limit is one token bucket shared by every gateway process that serves a route: all replicas of a standalone fleet, or every data-plane pod of a Kubernetes `Gateway`. Each eligible request makes one atomic call to a Redis primary over TLS. This page explains when to use it, how it behaves, and walks through a working two-gateway setup from install to rollback. The operational detail (ACL design, alerts, failure trade-offs, known limitations) is in the [runbook](../operations/distributed-rate-limiting.md). On Kubernetes, read [Distributed rate limiting on Kubernetes](../kubernetes/distributed-rate-limiting.md).

> **Status:** pilot. The feature (FR-19) passed its acceptance cases and is approved for an **isolated pilot** with conditions, not for general production use. See the [pilot verdict](https://github.com/aupv9/ferrum-gateway/blob/main/docs/distributed-rate-limiting-pilot.md).

## When to use it

A local [`rateLimit`](policies.md#rate-limits) lives in one process. With three replicas behind a load balancer, "100 per second" admits up to 300 per second, and how much each replica sees depends on the balancer. Use a distributed limit when the total matters: a backend with a hard capacity, a contractual quota, or a tenant's aggregate budget.

| | Local `rateLimit` (FR-13) | Distributed limit (FR-19) |
|---|---|---|
| Scope of one bucket | one process | every process of the fleet or Gateway |
| Keyed by | route, client IP, header or JWT claim | the target only (a route group or a tenant) |
| Dependency | none | one Redis 7 primary, TLS only |
| Cost per request | in memory | one Redis round trip; about 55 to 125 µs of gateway CPU on the measured host |
| When the store is down | not applicable | your choice per policy: `failureMode: open` or `closed` |

Keep local limits as well: they run first, cost nothing, and still protect each process when Redis is unreachable. Per-client distributed keys are not supported; use a local `clientIp` or `jwtClaim` limit for those.

## How it works

- **Target and identity.** A bucket belongs to a target: a list of routes (`kind: route`) or every route of one tenant (`kind: tenant`). Its Redis key is `ferrum:rl:v1:<realm>:<hash>`, where the hash covers the gateway name (`standalone`, or `<namespace>/<name>` on Kubernetes), the owner (`platform` or the tenant), the kind and the entry `id`. Nothing from the request ever enters the key, and two owners or two Gateways never share a bucket.
- **One check per request.** The check runs after every local phase: admission, route match, tenant budgets, CORS preflight, JWT, the local rate limit, redirects and the backend pick. A request rejected earlier never reaches Redis. Retries, mirror copies and stream frames are never charged; a WebSocket upgrade and a gRPC call cost one check each.
- **Responses.** `429` with `Retry-After` when the bucket is empty. `504` when the route deadline ran out during the check. `503` with `Retry-After` when the store could not decide and the policy is `failureMode: closed`. With `failureMode: open` the request continues to the backend and the bypass is counted. The precedence is 429 > 504 > 503. Each of these responses closes the client connection.
- **Bounded.** A check waits at most `timeoutMs` (default 50 ms), clipped to the route's remaining deadline. Each process keeps at most `maxConnections` (default 8) connections, one command each, and a breaker stops calling Redis after `breaker.failures` consecutive failures for `breaker.openMs`.
- **State.** Only Redis holds bucket state. A reload never resets a bucket. A Redis restart without persistence, or a flush, gives every target a fresh full bucket.
- **Generations.** Each entry carries a `generation`. Raise it whenever `requestsPerSecond` or `burst` changes. Processes that still run the older generation obey the newer parameters as soon as one process has written them, and a change never grants a fresh burst.

The configuration keys and limits are listed in the [configuration reference](../reference/configuration.md#ratelimitbackend). Long-form rules are in [`docs/configuration.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/configuration.md#distributed-rate-limits-fr-19).

## Walkthrough: two gateways, one budget

This walkthrough runs on one machine with loopback addresses. It starts two gateway processes, adds a Redis primary with TLS and a least-privilege user, turns on a shared limit, and then exercises an outage, a credential rotation and a rollback. The commands and output come from a real run of this page (Redis 7.0.15, debug build of `ferrum`). Run every block from the same shell, in the directory the first block creates; it uses ports 6380, 8081, 8082, 9001, 9091 and 9092.

You need `ferrum`, `redis-server` and `redis-cli` 7.0 or newer, `openssl`, `curl` and `python3`. Set `FERRUM` to your binary:

```sh
export FERRUM="$PWD/target/debug/ferrum"   # from the repository root; or the path of a release binary
mkdir -p /tmp/ferrum-drl && cd /tmp/ferrum-drl
```

### 1. Install: an upstream and two gateways

Serve two paths from a small upstream:

```sh
mkdir -p site/open
echo "shared limit" > site/index.html
echo "fail-open route" > site/open/index.html
(cd site && exec python3 -m http.server 9001 --bind 127.0.0.1) >upstream.log 2>&1 &
echo $! > upstream.pid
```

Write the first gateway's configuration. It has two routes, `site` and `open`, and no distributed limit yet:

```sh
cat > gw1.yaml <<'EOF'
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '127.0.0.1:8081'
    protocol: http
routes:
  - id: open
    listener: public
    host: localhost
    pathPrefix: /open
    upstream: web
  - id: site
    listener: public
    host: localhost
    pathPrefix: /
    upstream: web
upstreams:
  - id: web
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
EOF
sed 's/8081/8082/' gw1.yaml > gw2.yaml
"$FERRUM" check gw1.yaml && "$FERRUM" check gw2.yaml
FERRUM_METRICS_ADDR=127.0.0.1:9091 "$FERRUM" run gw1.yaml >gw1.log 2>&1 &
echo $! > gw1.pid
FERRUM_METRICS_ADDR=127.0.0.1:9092 "$FERRUM" run gw2.yaml >gw2.log 2>&1 &
echo $! > gw2.pid
sleep 1
curl -s -H 'Host: localhost' http://127.0.0.1:8081/ http://127.0.0.1:8082/
```

```text
Configuration is valid.
Configuration is valid.
shared limit
shared limit
```

Two small helpers keep the rest short. `codes` sends requests and prints the status codes; `drl` prints the FR-19 metrics of one gateway:

```sh
codes() { port=$1; path=$2; n=$3; for _ in $(seq "$n"); do
  curl -s -o /dev/null -w '%{http_code} ' -H 'Host: localhost' "http://127.0.0.1:$port$path"; done; echo; }
drl() { curl -s "http://127.0.0.1:$1/metrics" | grep -E "^distributed_rate_limit_($2)" | grep -v ' 0$'; }
```

### 2. Prepare Redis: TLS and a scoped user

The gateway speaks only TLS to Redis and verifies the server certificate against the CA file you give it, never the system store. Create a private CA and a server certificate whose name is the one the gateway will verify (`redis.internal.example`). Use your own PKI in production.

```sh
mkdir -p redis && chmod 700 redis && cd redis
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=Example Redis CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=redis.internal.example" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:redis.internal.example\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 90 \
  -extfile server.ext -out server.crt 2>/dev/null
```

Generate two passwords, one for an administrator and one for the gateways, and an ACL file that stores only their SHA-256 hashes. The gateway user `ferrum-gw` may touch only keys under its realm's prefix and run only `EVALSHA`, `SCRIPT LOAD`, and the three commands the script itself calls (`TIME`, `GET`, `SET`). The default user is switched off.

```sh
(umask 077; openssl rand -hex 32 > admin.password; openssl rand -hex 32 > gw.password)
hash() { printf '%s' "$(cat "$1")" | sha256sum | cut -d' ' -f1; }
cat > users.acl <<EOF
user default off resetpass resetkeys resetchannels -@all
user admin on #$(hash admin.password) ~* &* +@all
user ferrum-gw on #$(hash gw.password) resetkeys ~ferrum:rl:v1:demo:* resetchannels -@all +evalsha +script|load +time +get +set
EOF
chmod 600 users.acl
cat > redis.conf <<EOF
bind 127.0.0.1
port 0
tls-port 6380
tls-cert-file $PWD/server.crt
tls-key-file $PWD/server.key
tls-ca-cert-file $PWD/ca.crt
tls-auth-clients no
tls-protocols "TLSv1.2 TLSv1.3"
aclfile $PWD/users.acl
dir $PWD
save ""
appendonly no
maxmemory-policy noeviction
EOF
redis-server redis.conf >redis.log 2>&1 &
echo $! > redis.pid
cd ..
rcli() { REDISCLI_AUTH="$(cat redis/admin.password)" redis-cli --no-auth-warning --tls \
  --cacert redis/ca.crt --sni redis.internal.example -h 127.0.0.1 -p 6380 --user admin "$@"; }
sleep 1; rcli ACL GETUSER ferrum-gw | grep -A1 -E '^(keys|commands)$'
```

```text
commands
-@all +set +evalsha +script|load +get +time
keys
~ferrum:rl:v1:demo:*
```

Notes on these settings:

- `port 0` turns plaintext off. `tls-auth-clients no` is required: the gateway authenticates with `AUTH`, not with a client certificate.
- `+time +get +set` are needed because Redis checks the commands a script runs against the calling user. The user cannot run `EVAL`, `KEYS`, `FLUSHALL` or `CONFIG`.
- `maxmemory-policy noeviction` keeps Redis from silently evicting buckets, which would reset them to full. Persistence (`save`, `appendonly`) is optional: a restart forgets at most one burst per target.

### 3. Write the credential files

The gateway reads the CA, the username and the password from files. The password file must not be readable by others or writable by the group (0600, 0640 and 0440 are accepted). Use a path that only the gateway's user can read.

```sh
mkdir -p creds && chmod 700 creds
cp redis/ca.crt creds/ca.crt
echo ferrum-gw > creds/username
(umask 077; cp redis/gw.password creds/password)
ls -l creds
```

```text
total 12
-rw-r--r-- 1 root root 599 Dec 20 21:55 ca.crt
-rw------- 1 root root  65 Dec 20 21:55 password
-rw-r--r-- 1 root root  10 Dec 20 21:55 username
```

### 4. Enable the shared limit

Add the backend and two entries to the first gateway's file: `site` fails closed, `open` fails open. Both allow 1 request per second with a burst of 8, shared by both gateways. The second file differs only in its port, so the two processes compute the same bucket keys.

```sh
cat >> gw1.yaml <<'EOF'
rateLimitBackend:
  realm: demo
  endpoint: 127.0.0.1:6380
  serverName: redis.internal.example
  caFile: creds/ca.crt
  usernameFile: creds/username
  passwordFile: creds/password
distributedRateLimits:
  - id: site
    routes: [site]
    requestsPerSecond: 1
    burst: 8
    generation: 1
    failureMode: closed
  - id: open
    routes: [open]
    requestsPerSecond: 1
    burst: 8
    generation: 1
    failureMode: open
EOF
sed 's/8081/8082/' gw1.yaml > gw2.yaml
"$FERRUM" check --deep gw1.yaml && "$FERRUM" check --deep gw2.yaml
kill -HUP "$(cat gw1.pid)" "$(cat gw2.pid)"; sleep 1
drl 9091 'policies|breaker'; drl 9092 'policies|breaker'
```

```text
Configuration is valid.
Configuration is valid.
distributed_rate_limit_policies 2
distributed_rate_limit_policies 2
```

`ferrum check --deep` reads and checks the CA and credential files but never connects to Redis. A reload that fails validation leaves the previous configuration serving. `distributed_rate_limit_policies` is the number of entries the process enforces; every process of the fleet must report the same value before you rely on the limit. The breaker gauge prints `0` (closed), so the filter above hides it.

### 5. Check that the budget is shared

Spend the burst on the first gateway, then ask the second:

```sh
codes 8081 / 8; codes 8082 / 3
curl -s -D - -o /dev/null -H 'Host: localhost' http://127.0.0.1:8082/ | grep -i -E '^(HTTP|retry-after)'
sleep 2; codes 8082 / 2
drl 9091 'checks_total'; drl 9092 'checks_total'
```

```text
200 200 200 200 200 200 200 200
429 429 429
HTTP/1.1 429 Too Many Requests
retry-after: 1
200 200
distributed_rate_limit_checks_total{kind="route",outcome="allowed",reason="none"} 8
distributed_rate_limit_checks_total{kind="route",outcome="allowed",reason="none"} 2
distributed_rate_limit_checks_total{kind="route",outcome="denied",reason="none"} 4
```

The second gateway never saw the first eight requests but still answered 429: both processes debit the same bucket. A denied request spends nothing, and the bucket refills one token per second, so two seconds later the second gateway admitted two more. The first gateway counted 8 allowed checks, the second 2 allowed and 4 denied (the three 429s and the header probe).

### 6. Simulate an outage

Stop Redis. The fail-closed route answers 503, the fail-open route keeps serving without the shared limit, and after five consecutive failures the breaker opens and stops calling Redis:

```sh
rcli DBSIZE
kill "$(cat redis/redis.pid)"; sleep 1
codes 8081 / 6; codes 8081 /open/ 3
curl -s -D - -o /dev/null -H 'Host: localhost' http://127.0.0.1:8081/ | grep -i -E '^(HTTP|retry-after)'
drl 9091 'breaker|checks_total\{kind="route",outcome="failed'
```

```text
1
503 503 503 503 503 503
200 200 200
HTTP/1.1 503 Service Unavailable
retry-after: 5
distributed_rate_limit_checks_total{kind="route",outcome="failed_open",reason="breaker_open"} 3
distributed_rate_limit_checks_total{kind="route",outcome="failed_closed",reason="connect"} 5
distributed_rate_limit_checks_total{kind="route",outcome="failed_closed",reason="breaker_open"} 2
distributed_rate_limit_breaker_state 2
```

While the breaker is open, a fail-closed 503 carries `Retry-After` with the rest of the open period. Readiness never depends on Redis: `/readyz` stays `200`. Restart Redis; the breaker admits one probe once the open period ends, and the first successful probe closes it:

```sh
redis-server redis/redis.conf >>redis/redis.log 2>&1 & echo $! > redis/redis.pid; sleep 6
rcli DBSIZE
codes 8081 / 3; drl 9091 'breaker'
codes 8082 / 9
```

```text
0
200 200 200
200 200 200 200 200 429 429 429 429
```

Before the outage Redis held one key, the bucket of `site` (the `open` route had not been used yet). Redis ran without persistence, so it came back empty (`DBSIZE` 0) and every bucket started full again: eight requests, three on the first gateway and five on the second, were admitted at once. This is the state-loss behaviour to plan for: a store restart or flush grants up to one extra burst per target. See the [runbook](../operations/distributed-rate-limiting.md#state-loss).

### 7. Rotate the gateway password

Redis users can hold several passwords at once, so add the new one, switch the gateways, then remove the old one. Nothing is refused in between.

```sh
OLD=$(hash creds/password)
(umask 077; openssl rand -hex 32 > creds/password.next)
rcli ACL SETUSER ferrum-gw "#$(hash creds/password.next)"
mv creds/password.next creds/password
"$FERRUM" check --deep gw1.yaml
kill -HUP "$(cat gw1.pid)" "$(cat gw2.pid)"; sleep 1
codes 8081 /open/ 2; codes 8082 /open/ 2
rcli ACL SETUSER ferrum-gw "!$OLD"
rcli ACL SAVE
curl -s http://127.0.0.1:9091/metrics | grep -E '^distributed_rate_limit_connects_total'
```

```text
OK
Configuration is valid.
200 200
200 200
OK
OK
distributed_rate_limit_connects_total{result="ok"} 3
distributed_rate_limit_connects_total{result="connect"} 1
distributed_rate_limit_connects_total{result="tls"} 0
distributed_rate_limit_connects_total{result="auth"} 0
```

A reload compares the backend block and the bytes of the CA and credential files. When they changed, the process starts a new client with fresh connections and retires the old one after its in-flight checks; bucket state is untouched. `connects_total{result="auth"}` stays at 0 through the rotation. The single `connect` failure is the outage of step 6: after a failed connect the client backs off (100 ms doubling to 5 s) and fails checks at once with the last error instead of dialling again, which is why five `failed_closed` checks cost one connection attempt. The three `ok` connects are the first use, the reconnect after the restart, and the new client after the rotation.

### 8. Change the limit, and roll it back

Raise the limit to 2 per second with a burst of 4. The generation must go up with it; a change without a higher generation is refused:

```sh
sed -i 's/requestsPerSecond: 1$/requestsPerSecond: 2/; s/burst: 8$/burst: 4/' gw1.yaml
"$FERRUM" check gw1.yaml; sed 's/8081/8082/' gw1.yaml > gw2.yaml
kill -HUP "$(cat gw1.pid)"; sleep 1; grep -i 'reload' gw1.log | tail -1
sed -i 's/generation: 1$/generation: 2/' gw1.yaml; sed 's/8081/8082/' gw1.yaml > gw2.yaml
kill -HUP "$(cat gw1.pid)" "$(cat gw2.pid)"; sleep 1
curl -s http://127.0.0.1:9091/metrics | grep -E '^reload_total'
```

```text
Configuration is valid.
Configuration reload rejected: distributedRateLimits[0].generation: requestsPerSecond or burst changed: generation must be higher than 1
reload_total{result="success"} 3
reload_total{result="failure"} 1
```

`ferrum check` validates one file and passes. The running process compares against its active configuration and refuses the first reload (`reload_total{result="failure"}`), logging `distributedRateLimits[0].generation: requestsPerSecond or burst changed: generation must be higher than 1`. The second reload, with generation 2, succeeds.

To go back to 1 per second and a burst of 8, do **not** restore the old file: its generation 1 is lower than the active 2 and is refused the same way (`generation must not decrease`). Roll forward instead, with the old values and a new, higher generation:

```sh
sed -i 's/requestsPerSecond: 2$/requestsPerSecond: 1/; s/burst: 4$/burst: 8/; s/generation: 2$/generation: 3/' gw1.yaml
sed 's/8081/8082/' gw1.yaml > gw2.yaml
kill -HUP "$(cat gw1.pid)" "$(cat gw2.pid)"; sleep 1
curl -s http://127.0.0.1:9091/metrics | grep -E '^reload_total'
```

```text
reload_total{result="success"} 4
reload_total{result="failure"} 1
```

Carried tokens are clamped to the new burst and never topped up, so a parameter change, in either direction, never grants a fresh burst. A process that has not reloaded yet keeps sending its older generation; Redis answers it with the newer stored parameters (counted in `distributed_rate_limit_stale_generation_total`). When two processes send the **same** generation with **different** values, the checks whose values differ from those stored in Redis get `conflict`: no decision, 503 on a fail-closed route. That happens only when a process starts (no active configuration to compare against) from a file edited without a generation bump, so keep one monotonic generation per entry.

### 9. Turn it off and clean up

Remove both sections and reload; checks stop at once and the local guards keep working. Then stop everything:

```sh
sed -i '/^rateLimitBackend:/,$d' gw1.yaml; sed 's/8081/8082/' gw1.yaml > gw2.yaml
kill -HUP "$(cat gw1.pid)" "$(cat gw2.pid)"; sleep 1
curl -s http://127.0.0.1:9091/metrics | grep -E '^distributed_rate_limit_(policies|breaker_state)'
kill "$(cat gw1.pid)" "$(cat gw2.pid)" "$(cat redis/redis.pid)" "$(cat upstream.pid)"
cd /tmp && rm -rf /tmp/ferrum-drl
```

```text
distributed_rate_limit_breaker_state 0
distributed_rate_limit_policies 0
```

The keys left in Redis expire on their own once they would have refilled (at most `burst / requestsPerSecond + 1` seconds).

## Choosing `failureMode`

There is no default; every entry states it.

- `closed`: when Redis cannot answer, the request gets `503`. Over-admission is impossible, but a Redis outage becomes an outage of every bound route. Use it where exceeding the limit is worse than refusing traffic, and pair it with a highly available Redis.
- `open`: the request continues to the backend without the shared limit and the bypass is counted (`outcome="failed_open"`). Local `rateLimit` and tenant budgets still apply. Use it where availability matters more than the exact total, and alert on the bypass rate.

The [runbook](../operations/distributed-rate-limiting.md#failuremode-open-or-closed) lists every failure case and its response.

## Tenants

With [delegated multi-tenancy](multi-tenancy.md) the platform can give a tenant one budget across all of its routes:

```yaml
distributedRateLimits:
  - id: acme-total
    kind: tenant
    owner: acme
    requestsPerSecond: 1000
    burst: 2000
    generation: 1
    failureMode: open
```

Or limit selected tenant routes by their composed ids (`routes: [acme/orders]`, with `owner: acme`). Only the platform writes these entries: a tenant slice cannot contain them, and a route's owner can never be claimed by a request header or host. A route can be covered by only one entry, so a tenant budget and a route entry on the same tenant route are refused together. Tenant-owned checks may hold at most `tenantSharePercent` (default 50%) of a process's Redis connections and waiters, and all tenants together leave `platformReservePercent` (default 25%) for platform routes. An entry that names a tenant route the tenant has not published yet binds nothing until it is published.

## Next steps

- [Runbook: operating distributed rate limits](../operations/distributed-rate-limiting.md)
- [Distributed rate limiting on Kubernetes](../kubernetes/distributed-rate-limiting.md)
- [Configuration reference](../reference/configuration.md#ratelimitbackend)
- [Metrics](../reference/metrics.md#distributed-rate-limits-fr-19)
