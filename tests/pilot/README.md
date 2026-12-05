# Multi-tenancy pilot

`tenant_pilot.py` is the F-030 pilot scenario of `docs/v0.4-multitenancy-design.md` (section 11): one shared gateway process
and three tenants (acme, globex, initech) driven only through the admin API with tenant credentials, plus the platform.

```sh
cargo build -p ferrum-bin --locked
python3 -B tests/pilot/tenant_pilot.py target/debug/ferrum
```

Self-contained: it picks free loopback ports, starts in-process echo backends, writes everything under a temporary
directory, and kills the gateway on exit. It never touches docker or a cluster. Run time is about 25 seconds.

| Step | What it proves |
|---|---|
| 1 onboard | the platform adds two tenants to a running gateway with `PUT /v1/config`; the new tenants' own tokens work at once (hot reload, no restart), a rotated token file replaces the old token immediately (old one 403) |
| 2 self-service publish | each tenant publishes a slice with its own token and is served only from its own upstream |
| 3 hostile tenant matrix | cross-tenant and platform upstream references, host and wildcard hijack, unknown listener, metadata and internal endpoints, asset traversal are all refused with 422 and a reason; platform-only endpoints give 403; another tenant and an unknown tenant are both 404; a forged `X-Tenant` header has no effect; live traffic is unchanged |
| 4 noisy neighbour | acme offers about 10x or more of its aggregate rate budget: it gets 429s while the other tenants and the platform see 0 errors and a bounded p99 |
| 5 platform lowers a budget | the over-budget routes are excluded in document order, visibly (tenant status), without affecting others, and return when the budget is restored |
| 6 tenant rollback | a rollback republishes the old slice as a NEW tenant revision |
| 7 offboarding | `PUT /v1/config` without a tenant that still has a slice is refused (`tenant_not_empty`) unless `?removeTenants=` names it; afterwards its host is not routed and its token is rejected at once (403) |

The script prints one `PASS` line per check, a final table with the measured numbers, and
`ALL TENANT PILOT CASES PASSED (n)`. Any failure aborts with `FAIL <case>`.

Related evidence scripts (same helpers in `tests/integration/tenant_common.py`):
`tests/integration/tenant_isolation_smoke.py`, `tests/integration/tenant_ssrf_smoke.py`,
`tests/security/tenant_security_suite.py`.

Limits of this pilot: loopback only (backends on 127.0.0.1 through an explicit narrow destination opt-out), one process,
no TLS for tenant traffic in the pilot (certificate rows are in the security suite), indicative latency numbers on a
developer machine, not a benchmark.
