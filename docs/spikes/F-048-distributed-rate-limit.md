# F-048 distributed rate limit spike (FR-19, RL-00)

**Status** — proposed. Disposable harness outside the Cargo workspace; nothing here is product code.
Design: [distributed-rate-limiting-design.md](../distributed-rate-limiting-design.md). Decision:
[ADR-008](../adr/0008-distributed-rate-limiting.md). Issue brief: [F-048 issue](F-048-distributed-rate-limit-issue.md).

The spike answers the RL-00 questions of the [plan](../distributed-rate-limiting-plan.md): does
`TIME` work inside the script, do timestamps round-trip exactly, which ACL commands are needed, what
happens on cancellation and after a lost reply, what does one hot key cost, and do the candidate
drivers replay commands or bind to a runtime.

## Environment and versions

| Item | Value |
|---|---|
| Host | Linux 6.18.44 x86_64 VM, 4 vCPU Intel Xeon @ 2.30 GHz, 16 GiB; client and server on the same host over loopback (shared CPU, indicative only) |
| Server | Redis 7.0.15 (distribution build, jemalloc 5.3.0), standalone primary, `port 0`, TLS-only `tls-port`, `tls-protocols "TLSv1.2 TLSv1.3"`, `tls-auth-clients no`, ACL file, no persistence; plus one TLS replica for the replication check |
| TLS | OpenSSL 3.0.13 (server and client), throwaway P-256 CA and server certificate (SAN `redis.rl00.test`, `localhost`), a second unrelated CA |
| Toolchain | Rust 1.98.1, Tokio 1.54.2 (`rt`, `rt-multi-thread`, `net`, `time`, `sync`, `io-util`, `macros`) |
| Minimal client | own RESP2 client on `tokio-openssl` 0.6.5 + `openssl` 0.10.83 / `openssl-sys` 0.9.119; trust = only the configured CA (`X509StoreBuilder`), `SslVerifyMode::PEER`, hostname verification via `ConnectConfiguration::into_ssl(server_name)`, TLS ≥ 1.2, reply cap 4 KiB |
| Driver under test | `redis` 1.8.5 (BSD-3-Clause), `default-features = false`, features `script`, `tokio-native-tls-comp`, `connection-manager` (native-tls 0.2.18, tokio-native-tls 0.3.1) |
| Driver inspected only | `fred` 10.1.0 source (not compiled) |

The workspace lock pins `openssl` 0.10.82, `openssl-sys` 0.9.118, `tokio` 1.54.1 and `tokio-openssl`
0.6.5; the harness resolved newer patch releases. RL-03 re-runs the real-store checks on the locked versions.

## Reproduce

Throwaway PKI and an ACL file with ephemeral passwords (generated, mode 0600, never committed):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.crt -days 2 -subj "/CN=rl00 throwaway CA"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout other-ca.key -out other-ca.crt -days 2 -subj "/CN=rl00 unrelated CA"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj "/CN=redis.rl00.test"
printf "subjectAltName=DNS:redis.rl00.test,DNS:localhost\nextendedKeyUsage=serverAuth\n" > ext.cnf
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile ext.cnf
python3 -c "import secrets;print(secrets.token_hex(24))" > app.pass   # same for admin.pass
```

```text
# users.acl (passwords substituted from the files above)
user default off
user rl00-admin on >… ~* &* +@all
user ferrum-rl on >… resetkeys ~ferrum:rl:v1:spike:* resetchannels -@all +evalsha +script|load +time +get +set
```

`redis.conf`: `bind 127.0.0.1`, `port 0`, `tls-port <free port>`, `tls-cert-file`, `tls-key-file`,
`tls-ca-cert-file`, `tls-auth-clients no`, `tls-protocols "TLSv1.2 TLSv1.3"`, `aclfile users.acl`,
`save ""`, `appendonly no`. The replica adds `tls-replication yes`, `replicaof 127.0.0.1 <port>`,
`masteruser rl00-admin`, `masterauth …`.

The harness is a standalone Cargo package (`[workspace]` of its own) with three parts: the minimal
RESP2 client, a loopback TCP fault shim between client and Redis (modes: pass, delay every
server→client chunk, and drop-after-commit: forward the command, read and discard the reply, close
both sides), and the test driver. Its script is reproduced in the appendix (SHA-1
`e3677eeef8a5ffd0e8f3d66cd9430f8f2381ac63`). Server-side truth comes from an admin connection:
`INFO commandstats` (`cmdstat_evalsha calls`), `INFO clients`, `GET`/`PTTL` of the key, `TIME`.

```sh
cargo build --release
./target/release/rl00-spike tls acl vectors concurrent   # functional
./target/release/rl00-spike cancel lost                  # faults
./target/release/rl00-spike bench                        # closed-loop throughput, 5 s per step
./target/release/rl00-spike hop                          # paced, cross-runtime hand-off
```

All runs ended with `SUMMARY failures=0`.

## Results

### TLS and ACL

| Check | Result |
|---|---|
| Minimal client, trusted CA, matching server name | connects |
| Unrelated CA / wrong server name | rejected (`certificate verify failed`) |
| `redis` crate, trusted CA / unrelated CA / IP host without IP SAN | connects / rejected / rejected (`IP address mismatch`) |
| Wrong password | `WRONGPASS` |
| `EVALSHA` with `+evalsha +script\|load +time +get +set` on `~ferrum:rl:v1:spike:*` | works |
| Same user: `EVAL`, `KEYS`, `FLUSHALL`, `CONFIG GET`, `SCRIPT FLUSH`, `PING`, `GET other:key`, script on a key outside the pattern | `NOPERM` |
| `HELLO 2` without `+hello`; `AUTH` | allowed (no-auth commands) |
| `CLIENT SETINFO` | unknown subcommand on 7.0 (exists from 7.2) |
| Remove `+time`, `+get` or `+set` | the script fails with "The user executing the script can't run this command" |
| `SCRIPT FLUSH` (admin), then `EVALSHA` | `NOSCRIPT`; the app user re-loads with `SCRIPT LOAD` (needs `+script\|load`) |
| `redis` crate connect under the scoped ACL | connects; it pipelines `CLIENT SETINFO` on connect and ignores the error (on 7.2+ this would add `ACL LOG` entries unless granted) |

**Required ACL commands: `+evalsha +script|load +time +get +set`, keys `~ferrum:rl:v1:<realm>:*`,
`resetchannels -@all`.** Commands called inside a script are checked against the calling user.

Defect found and fixed in the draft script: `redis.pcall('GET')` turned an ACL `NOPERM` into the
`malformed` reply. The design now treats only `WRONGTYPE` as malformed and re-raises every other error.

### Script semantics

All twelve vectors of design section 4.5 passed against the server (frozen-time technique: stored
`updated_us` one hour ahead of server `TIME`). Highlights:

- `TIME` inside the script works under Redis 7 effects replication: on the replica, after two
  `EVALSHA` on the primary, `cmdstat_set calls=3` (two script effects plus one direct `SET`), no
  `evalsha`, identical value `1:1:5:10:8036280:1797669526121052`, PTTL 852 ms on the primary and 835 ms
  on the replica.
- Exact timestamps: reply `now_us` 1797669313934364 lay between admin `TIME` before
  (…934239) and after (…934468) and equalled the stored `updated_us` digit for digit
  (`string.format('%d')` and integer replies are exact below 2^53).
- Exact refill: a bucket emptied 2.5 s earlier returned 1500138 micro-tokens, equal to
  `(now_us − updated_us) − 1000000`.
- Denial writes nothing; `conflict`, `malformed` and `bad_args` write nothing; a stale generation
  keeps the stored generation; a higher generation clamps and never tops up.
- Out-of-range stored timestamp (`9999999999999999` > 2^53) is `malformed`.

### Concurrency (shape of case A)

Two Tokio runtimes on two threads, each with eight TLS connections, released behind a barrier
against one fresh key (rate 1/s, burst 8): **8 allowed of 16, 16 `EVALSHA` executions**, the
wave including connection setup lasted 54.8 ms (bound `8 + floor(1 × 0.0548)` = 8).

### Cancellation and lost replies

| Case | Client observation | Server truth | Connection |
|---|---|---|---|
| Minimal client, reply delayed 300 ms, 50 ms timeout, connection dropped | timeout | 1 execution, token spent (100 → 99) | server connections 2 → 1: torn down |
| `redis` `MultiplexedConnection`, request future dropped after 50 ms | timeout | 1 execution | kept; the next call on the same connection got **its own** reply (burst 7 → 6 tokens), late reply discarded by the driver |
| `redis` with `response_timeout` 50 ms | error kind `Io` | 1 execution | kept; next call aligned; no new TCP connection |
| Minimal client, drop after commit | `read: eof` | **1 execution**, 100 → 99 | closed |
| `redis` `MultiplexedConnection`, drop after commit | `Io` | **1 execution** | dead; reuse returns `Io` |
| `redis` `ConnectionManager`, drop after commit | `Io` | **1 execution before the next call** (no replay); reconnected in the background (2 new TCP connections); next explicit call executed normally | replaced |

Neither client replayed a debit or lost reply alignment. A cancelled or timed-out check may still
have spent its token; the design counts it once and never resends.

### Driver inspection

- `redis` 1.8.5: `ConnectionManager` reconnects with exponential backoff (6 retries by default,
  `connection_manager.rs`) and passes the failing command's error to the caller without resending.
  `Script::invoke_async` resends after `NOSCRIPT` only (`script.rs`), which is safe. The multiplexed
  driver task is `tokio::spawn`ed on the runtime current at connection time (`client.rs`,
  `aio/multiplexed_connection.rs`), so a connection created on one Pingora listener runtime dies with
  it. A timed-out request does not close the connection. TLS through native-tls means OpenSSL on Linux
  but Security.framework on macOS. 76 crates in its dependency tree with these features.
- `fred` 10.1.0: `max_command_attempts` defaults to 3 and is "incremented whenever the connection
  closes while the command is in-flight" (`src/types/config.rs`); in-flight commands go to a
  `retry_buffer` that is replayed after reconnect (`src/router/mod.rs`). Default settings would
  double-debit after a lost reply. Last release 2025-02-27.
- Pingora 0.9.1: every service gets its own runtime from `ServerConf` (`threads` 1, `work_stealing`
  true by default; ferrum sets neither), so each listener runs on its own one-worker runtime.

### Throughput and latency (indicative, shared host)

Closed loop, each connection one command at a time, rate and burst 1000000 so nearly every check
allows. Redis CPU is `used_cpu_user + used_cpu_sys` over wall time; `usec_per_call` is Redis'
server-side time per `EVALSHA` including `TIME`, `GET`, `SET`.

| Client | Connections / callers | Key | Checks/s | p50 | p95 | p99 | Redis CPU | µs/call |
|---|---|---|---:|---:|---:|---:|---:|---:|
| minimal | 2 | hot | 23,805 | 79 µs | 104 µs | 170 µs | 96% | 19.2 |
| minimal | 8 | hot | 40,526 | 184 µs | 290 µs | 424 µs | 97% | 11.4 |
| minimal | 16 | hot | 44,074 | 326 µs | 539 µs | 852 µs | 96% | 11.6 |
| minimal | 32 | hot | 53,888 | 528 µs | 905 µs | 1,813 µs | 95% | 9.5 |
| minimal | 16 | 2000 keys | 48,018 | 306 µs | 495 µs | 861 µs | 95% | 10.6 |
| `redis` multiplexed | 1 / 8 | hot | 41,254 | 169 µs | 325 µs | 471 µs | — | 11.4 |
| `redis` multiplexed | 1 / 32 | hot | 60,219 | 512 µs | 695 µs | 1,248 µs | — | 8.8 |
| `redis` multiplexed | 1 / 128 | hot | 87,323 | 1,283 µs | 2,519 µs | 4,010 µs | — | 9.2 |

A hot key costs the same as spread keys: the limit is the single Redis thread (TLS plus script), not
key contention. Pipelining raises the ceiling at the cost of head-of-line blocking on one connection.

Cross-runtime hand-off as proposed for the product: one dedicated current-thread runtime owns the
pool, two "listener" runtimes submit open-loop (paced by Tokio timers, which release arrivals in
1 ms bursts; latency measured from the actual send, timer lag excluded) over a bounded queue with
`try_send` (full queue = immediate `busy`).

| Pool | Queue | Offered | Achieved | `busy` | p50 | p95 | p99 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 8 | 32 | 2,000/s | 1,980/s | 0 | 175 µs | 558 µs | 1,559 µs |
| 8 | 32 | 10,000/s | 9,892/s | 34 | 257 µs | 601 µs | 1,712 µs |
| 8 | 32 | 20,000/s | 19,755/s | 1,927 | 371 µs | 990 µs | 2,234 µs |
| 8 | 256 | 20,000/s | 19,770/s | 0 | 342 µs | 1,045 µs | 2,472 µs |
| 8 | 256 | 30,000/s | 29,637/s | 2 | 432 µs | 1,887 µs | 3,589 µs |
| 16 | 256 | 30,000/s | 29,630/s | 0 | 469 µs | 1,155 µs | 2,333 µs |

## Decisions

| Topic | Decision | Evidence |
|---|---|---|
| Client | own minimal RESP2 client on `tokio-openssl`; one command per connection; no pipelining | no replay or misalignment in either client; OpenSSL per ADR-005; no new crates; an ambiguous exchange destroys one connection only |
| Runtime packaging | dedicated background service runtime owns all sockets; listeners hand off over a bounded queue + oneshot; no cargo feature | Pingora runtime per service; `redis` driver affinity; hop costs about 100 µs p50 at low load here |
| Timeout | `timeoutMs` 50 ms default (1..=1000), clipped to the route deadline | p99 ≤ 4 ms even at Redis saturation, so 50 ms is a stall detector, not a tail cutter |
| Pool | `maxConnections` 8 per process (1..=64); waiters `32 × maxConnections` | 8 connections reached about 40k checks/s closed-loop; 32× queue removed `busy` at 20k/s bursty arrivals, 4× did not |
| Fairness | tenant owner ≤ 50% of connections + waiters; platform reserve 25% | mirrors ADR-007 platform reserve; to be proven by RL-03 saturation test |
| ACL | `+evalsha +script\|load +time +get +set`, realm key pattern | ACL table above |
| Script | single key, `TIME`, integer micro-tokens, one final `SET … PX`, only `WRONGTYPE` is malformed | vectors V1–V12, replication check |
| Owner/target mapping and mixed generations | frozen in design sections 4.4, 7.3 and 9 | — |
| Envelope | until RL-11: plan for at most about 20k checks/s per Redis primary (half the measured ceiling) | throughput table |

## Not covered

- Separate client and server hosts, real network RTT, Redis on dedicated CPU: RL-11.
- Redis 7.2+ (`CLIENT SETINFO`, ACL changes), Valkey, managed services, failover and replica
  promotion (lost debits), `io-threads` with TLS.
- `helm`, `kubectl` and `k3d` are not installed here: no Kubernetes check was run.
- The 4 KiB reply cap, connect backoff, breaker and tenant shares were not exercised; they are
  RL-03 requirements.
- The harness used patch releases newer than the workspace lock (see above).

## Appendix: spike script

The candidate for RL-02 (`crates/ferrum-policy/src/distributed/bucket.lua`, proposed). RL-02 owns
the final text and its SHA-1.

```lua
-- FR-19 distributed token bucket, protocol 1 (RL-00 spike candidate; RL-02 owns the real file).
-- KEYS[1]  bucket key (derived from compiled identity, never from request data)
-- ARGV[1]  protocol version, must be "1"
-- ARGV[2]  rate, whole tokens per second, 1..1000000
-- ARGV[3]  burst, whole tokens, 1..1000000
-- ARGV[4]  generation, 1..4294967295
-- Reply    {code, allowed, micro_tokens, retry_after_us, now_us, generation}
--   code 0 ok, 1 stale (request generation lower: stored parameters applied),
--        2 conflict (same generation, other parameters: no write),
--        3 malformed state (no write), 4 bad arguments (no write)
-- State    string "1:<generation>:<rate>:<burst>:<micro_tokens>:<updated_us>", written with PX.
local SCALE = 1000000

local function int(s, max)
  if type(s) ~= 'string' or #s > 16 or not string.match(s, '^[1-9]%d*$') then
    return nil
  end
  local n = tonumber(s)
  if n > max then
    return nil
  end
  return n
end

local function nonneg(s, max)
  if s == '0' then
    return 0
  end
  return int(s, max)
end

-- Exact ceil(a / b) for 0 <= a, 1 <= b and a + b < 2^53.
local function ceil_div(a, b)
  local q = math.floor(a / b)
  while q * b > a do
    q = q - 1
  end
  while (q + 1) * b <= a do
    q = q + 1
  end
  if q * b < a then
    q = q + 1
  end
  return q
end

if #KEYS ~= 1 or #ARGV ~= 4 or ARGV[1] ~= '1' then
  return {4, 0, 0, 0, 0, 0}
end
local rate = int(ARGV[2], 1000000)
local burst = int(ARGV[3], 1000000)
local gen = int(ARGV[4], 4294967295)
if not rate or not burst or not gen then
  return {4, 0, 0, 0, 0, 0}
end

local clock = redis.call('TIME')
local now = tonumber(clock[1]) * SCALE + tonumber(clock[2])
local key = KEYS[1]
local raw = redis.pcall('GET', key)

local code = 0
local sg, sr, sb, tok, ts
if raw == false then
  sg, sr, sb, tok, ts = gen, rate, burst, burst * SCALE, now
elseif type(raw) == 'table' and raw.err then
  -- Only a wrong-typed key is malformed state; anything else (ACL, OOM) stays an error.
  if string.find(raw.err, 'WRONGTYPE', 1, true) then
    return {3, 0, 0, 0, now, 0}
  end
  return redis.error_reply(raw.err)
elseif type(raw) ~= 'string' then
  return {3, 0, 0, 0, now, 0}
else
  local a, b, c, d, e = string.match(raw, '^1:(%d+):(%d+):(%d+):(%d+):(%d+)$')
  sg, sr, sb = int(a, 4294967295), int(b, 1000000), int(c, 1000000)
  tok, ts = nonneg(d, 1000000000000), nonneg(e, 9007199254740991)
  if not sg or not sr or not sb or not tok or not ts or tok > sb * SCALE then
    return {3, 0, 0, 0, now, 0}
  end
end

if gen == sg and (rate ~= sr or burst ~= sb) then
  return {2, 0, 0, 0, now, sg}
end

-- Refill under the stored parameters; time never runs backwards.
local cap = sb * SCALE
if now > ts then
  if tok < cap then
    local fill = ceil_div(cap - tok, sr)
    local elapsed = now - ts
    if elapsed >= fill then
      tok = cap
    else
      tok = tok + elapsed * sr
    end
  end
  ts = now
end

local adopted = false
if gen > sg then
  -- Higher generation takes over; carried tokens are clamped, never topped up.
  sg, sr, sb = gen, rate, burst
  cap = sb * SCALE
  if tok > cap then
    tok = cap
  end
  adopted = true
elseif gen < sg then
  code = 1
end

local allowed = 0
local retry = 0
if tok >= SCALE then
  tok = tok - SCALE
  allowed = 1
else
  retry = ceil_div(SCALE - tok, sr)
end

if allowed == 1 or adopted or raw == false then
  local ttl = ceil_div(ceil_div(cap - tok, sr), 1000) + 1000
  redis.call('SET', key, string.format('1:%d:%d:%d:%d:%d', sg, sr, sb, tok, ts), 'PX', ttl)
end
return {code, allowed, tok, retry, now, sg}
```
