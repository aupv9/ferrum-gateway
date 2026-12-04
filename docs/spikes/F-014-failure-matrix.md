# F-014 failure matrix

These results exercise the standalone binary with synthetic loopback traffic on macOS arm64. The fixtures generate their own endpoints and certificates. Build the binary before running them.

```sh
cargo build --locked -p ferrum-bin
python3 -B tests/integration/health_smoke.py target/debug/ferrum
python3 -B tests/integration/failure_smoke.py target/debug/ferrum
```

| Requirement | Injection | Observed response |
| --- | --- | --- |
| FR-06 | Endpoint has no successful health probes | Gateway returns 503 when that pool has no eligible endpoint |
| FR-06 | Health path becomes unhealthy on one of two endpoints | Failed endpoint stops receiving new requests; healthy peer continues |
| FR-06 | Application path returns 404 while its health path succeeds | Endpoint remains eligible |
| FR-06 | All endpoints become unhealthy, then one recovers | Gateway returns 503 until the recovering endpoint passes its configured success threshold |
| FR-06 | Health path is served over TLS with a trusted test CA | Health admission, removal and recovery also pass over verified upstream TLS |
| FR-07 | TCP connection refused or upstream closes before response headers | Gateway returns 502 |
| FR-07 | Backend holds the response beyond a configured 200 ms deadline | Gateway returns 504 |
| FR-07 | `maxConnections: 1` and the only connection is held | Another connection cannot serve work until the first releases its slot |
| FR-02 | Public listener port already occupied by another socket | Startup exits with a nonzero status and identifies the listener address |
| FR-09 | SIGHUP with a dangling upstream reference | Failure counter increments, active revision stays at 1 and previous route keeps serving |
| FR-09 | SIGHUP replaces an upstream while a request is held | New requests use revision 2; the held request completes on its original upstream |
| FR-10 | SIGTERM with a held request | Readiness returns 503, the gateway rejects new work, the held request completes and the process exits successfully |

The health tests use the configured failure and success thresholds. Unit tests check the exact consecutive transition counts, including separation of active probe outcomes and passive connection failures.

## Bounded soak harness

```sh
python3 -B tests/integration/soak.py target/debug/ferrum \
  --seconds 60 --workers 4 --rate 100 --sample-seconds 5
```

The harness paces loopback HTTP/1.1 requests, reuses worker connections and emits elapsed time, RSS samples and request counts as JSON lines. It reports a failure if at least 0.1% of requests fail. The local five-second verification at 80 target requests per second completed 361 requests with zero errors and a peak RSS of 21,088 KiB.

The 72-hour release soak and resource comparisons on dedicated Linux hosts remain pending. The short run verifies harness operation.
