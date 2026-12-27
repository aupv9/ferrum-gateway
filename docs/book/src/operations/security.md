# Security hardening

This page summarizes the threat model of Ferrum Gateway, what the gateway already enforces, and what you must configure to harden a deployment. It covers the data plane, the admin API, multi-tenancy, the supply chain and fuzzing. To report a vulnerability, follow the [Security policy](../project/security.md).

Ferrum is pre-1.0 and has had no independent security audit. The project reviewed its own standalone code against a threat model ([`docs/security-review.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/security-review.md)); treat that as an internal review, not a certification.

## Threat model in brief

| Asset | Boundary | Main threats | Where the mitigation is |
|---|---|---|---|
| Private keys and secrets | files on the host | Disclosure through config views, logs or loose file modes | Admin views redact secrets. Secret files must be owner-only. Key material never appears in admin output or audit logs. |
| Config authority | admin to config | An unauthorized or accidental config change | Admin API token or mTLS, `If-Match` revisions, audit log, validate before apply. |
| Service network | proxy to upstream | Request smuggling, SSRF, unverified upstream TLS | Strict HTTP framing, header stripping, upstream certificate verification, destination policy for tenants. |
| Availability | client to proxy | Slowloris, oversized requests, connection floods, resource exhaustion | Connection, header, body and in-flight limits, deadlines. |
| Tenant data (multi-tenant mode) | tenant to tenant | Cross-tenant config, traffic or metrics access, noisy neighbors | Scoped credentials, budgets, confinement. Logical isolation only. |

## What the gateway enforces without configuration

- **HTTP framing.** Ambiguous framing is rejected: a request with both `Content-Length` and `Transfer-Encoding` is only forwarded with a single framing, duplicate differing `Content-Length` and unsupported transfer codings are rejected, and so are absolute-URI versus `Host` mismatches and duplicate or missing `Host`. For HTTP/2, `:authority` and `Host` must agree. Framing is delegated to a pinned Pingora release.
- **Forwarding headers.** Client-supplied `X-Forwarded-*`, `Forwarded` and `X-Real-IP` are stripped before the request goes upstream, so a client cannot forge its address to your backends.
- **Upstream TLS.** With `tls: true` the upstream certificate and hostname are verified against `tlsName` (and `caFile` if given). There is no switch to turn verification off.
- **Config handling.** Config files are size-capped (1 MiB), unknown fields are rejected, and TLS material is read once through a size-capped reader and then used from memory, never reopened.
- **Request isolation across reloads.** A request keeps the immutable snapshot it started with; a failed validation never publishes a candidate.

The security regression suite (`tests/security/security_suite.py`) drives the real binary with hostile traffic for these cases and runs in CI, as does the multi-tenant one (`tests/security/tenant_security_suite.py`).

## Limits and slowloris budgets

All of these default to safe values; tighten them for internet-facing listeners. See the [Configuration reference](../reference/configuration.md#limits) and [Environment variables](../reference/environment.md).

| Control | Setting | Default |
|---|---|---|
| Header size | `limits.maxHeaderBytes` | 32768 |
| Body size | `limits.maxBodyBytes` | 10485760 |
| Concurrent connections (permit taken at accept, before TLS) | `limits.maxConnections` | 10000 |
| Concurrent requests | `limits.maxInFlight` | 10000 |
| Time to a complete first request | `FERRUM_HEADER_TIMEOUT_MS` | 10000 |
| Idle time between requests | `FERRUM_KEEPALIVE_TIMEOUT_MS` | 30000 |
| TLS handshake (at most 256 at once) | `FERRUM_HANDSHAKE_TIMEOUT_MS` | 5000 |
| Whole request | route `timeoutMs` | 30000 |
| Overrun before a forced close | `FERRUM_DEADLINE_KILL_GRACE_MS` | 1000 |

Counters `header_timeouts_total`, `tls_handshake_failures_total`, `connections_rejected_total`, `admission_rejected_total` and `deadline_connection_kills_total` show these controls firing ([Metrics](../reference/metrics.md)). A residual documented in the security review: Pingora 0.9.1 hard-codes a 1 MiB pre-parse header buffer, so `maxHeaderBytes` is enforced after parsing. Worst-case header memory is `limits.maxConnections` times 1 MiB for at most the header timeout, so size `maxConnections` accordingly. The budgets also bound each connection, not the aggregate work of a flood of well-formed connections, so put a network-level limit in front of internet-facing replicas.

## Authentication and rate limits

- Use short `algorithms` lists. `none` is not representable, and HS* cannot be mixed with asymmetric algorithms on one route (algorithm-confusion protection).
- Set `auth.jwt.preAuthRateLimit` on routes exposed to unauthenticated clients. It limits per client IP before any signature work, so garbage tokens cannot burn CPU.
- Use `jwks.url` only over https, and set `jwks.maxKeyAgeSecs` if you want tokens rejected when the key set cannot be refreshed. Only the gateway fetches the URL; tokens cannot select one.
- `rateLimit.key: header` is chosen by the client unless a trusted proxy sets the header. Prefer `clientIp` or `jwtClaim`. Behind another proxy, `clientIp` is the proxy's address.
- CORS: avoid `allowOrigins: ['*']` with `allowCredentials: true`. It reflects every origin with credentials allowed.

## TLS

- Use certificates from a CA you control or trust, and keep key files `chmod 600` and unencrypted (the gateway cannot prompt).
- Use `strictSni: true` when every client sends SNI and you do not want a default certificate served to unknown names.
- Sessions and tickets issued before a certificate change are not resumed afterwards: those clients do a full handshake with the new certificate.
- A rollback restores the certificate bytes that were validated for the target revision, as long as they have not expired, not what the files hold now. After a key compromise, do not roll back to a revision that served the compromised key.

## Admin API

The admin API can change what the gateway serves, so treat its token like a root credential.

- **Do not expose it.** Bind loopback or a unix socket (mode 0600). A non-loopback bind requires `admin.mtls`, and the gateway refuses to start without it.
- **Token file.** 32 to 4096 bytes, not readable by group or others (`ferrum check --deep` and `ferrum run` refuse a looser file with exit code 1 and never print it). Tokens are compared in constant time by SHA-256 digest. Generate with, for example, `head -c 48 /dev/urandom | base64 > admin.token; chmod 600 admin.token`.
- **mTLS identities.** Give each operator or automation its own certificate and map it to `readOnly` or `write`; a verified certificate without an entry is refused.
- **Brute-force throttle.** After 5 failed authentications from a source, requests are answered 429 with a growing backoff (1 s up to 300 s).
- **Audit.** Every action is logged without bodies or secrets to `audit.jsonl` (or standard error). Ship it off the host.
- **Unauthenticated endpoints.** Only `/healthz` and `/readyz`.

Details: [Admin API reference](../reference/admin-api.md).

## Operations port

`/healthz`, `/readyz` and `/metrics` on `FERRUM_METRICS_ADDR` have no authentication and are accepted only on loopback. Metrics contain route ids, listener names and tenant ids; do not forward them to untrusted readers.

## Multi-tenancy

In delegated mode tenants edit their own slice through scoped credentials. The platform keeps control of listeners, budgets, hostnames and the destination policy. Read the isolation limits before you accept untrusted tenants ([Multi-tenancy](../guide/multi-tenancy.md), [Multi-tenancy on Kubernetes](../kubernetes/multi-tenancy.md)).

**A shared process gives logical isolation only.** Tenants share CPU, file descriptors, memory and the TLS and HTTP parsers. A parser bug, a panic or resource exhaustion in the shared process can affect every tenant. Budgets bound the ordinary cases. For hostile tenants use a dedicated Gateway (Kubernetes) or a dedicated process.

Known residuals, from the design and acceptance records:

- Client connection caps cannot be attributed to a tenant before routing on a shared listener. Use a dedicated listener (with `budgets.maxConnections`), process or Gateway when you need a per-tenant connection bound.
- Traffic that matches no route still consumes global permits.
- `composedRevision` is visible to tenants and moves on every tenant's write, so it reveals aggregate activity.
- Asset directories provisioned by the platform have a time-of-check to time-of-use window; it only matters if something else can write there.
- Every publish recompiles the whole snapshot. That CPU is shared, bounded by the per-tenant write budget (`maxWritesPerMinute`).
- A tenant `redirect.hostname` can send clients to any hostname.

### SSRF destination policy

Tenants may define upstream endpoints and JWKS URLs, so every destination is checked against a policy (at compose, at publish, at connect time, for health probes and for JWKS fetches):

1. a built-in deny list: `0.0.0.0/8`, loopback, link-local including cloud metadata addresses, `100.100.100.200`, `192.0.0.0/24`, multicast, reserved ranges, `::`, `::1`, `fe80::/10`, `fc00::/7`, `ff00::/8`, `2002::/16`, with IPv4-mapped and NAT64 forms unwrapped and re-checked;
2. `tenancy.platform.denyNetworks` and the gateway's own listener, admin and operations addresses (no opt-out);
3. the tenant's `destinations.allowNetworks`. **Empty means the tenant may not define any endpoint.**
4. the port rule (`allowPorts`, default 80, 443 and 1024 to 65535).

RFC 1918 ranges are not in the built-in deny list: a tenant reaches them only through an explicit `allowNetworks` entry. Add your cluster API, node and admin ranges to `platform.denyNetworks`.

## Supply chain

- **Locked, audited dependencies.** `Cargo.lock` is committed and every build uses `--locked`. `cargo audit` and `cargo deny` (policy in [`deny.toml`](https://github.com/aupv9/ferrum-gateway/blob/main/deny.toml)) check advisories, licenses, bans and sources. At the last local run there were no vulnerabilities and three "unmaintained" warnings, all reached through Pingora 0.9.1 and ignored by ID with reasons (see [`docs/release.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/release.md)). Any new warning fails CI.
- **System OpenSSL.** The binary links the system OpenSSL (`OPENSSL_NO_VENDOR=1`), so security updates of the OS package apply. The supply-chain workflow checks the release binary links the system `libssl`. Rebuild the image with `--no-cache` to pick up Debian security updates.
- **Dependency policy.** New direct dependencies are reviewed for advisories, licenses and features ([`docs/dependencies.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/dependencies.md)). Pingora is pinned to a reviewed release. The project avoids a second crypto stack and hand-rolls small components (the admin server, the OTLP exporter) to keep the tree small.
- **SBOM and signing.** Each release signs the image (index and each platform), the Helm chart and `SHA256SUMS` with keyless cosign, attaches build provenance, and attests a CycloneDX SBOM to each platform image. Verify by digest before you deploy. See [Building and releasing](release.md) and [Installation](../getting-started/installation.md#verify-signatures).
- **Run `cargo audit` yourself** before each release you build: new advisories appear without code changes, and the scheduled run was turned off, so the supply-chain workflow runs on push, pull request and by hand.

## Fuzzing

Eight coverage-guided fuzz targets (`cargo-fuzz`, with AddressSanitizer) cover the code that parses untrusted input: config parsing, tenant slices and composition, route matching, host and authority parsing, Gateway API translation, the Kubernetes Secret contract, JWT and JWKS verification, and admin request documents. A 10-minute-per-target campaign on one laptop (about 27 million executions) found no crash, hang or sanitizer report. That shows the entry points survived a short run from seed corpora, not that they are bug-free. Not fuzzed: the request path inside the Pingora hooks, admin HTTP framing, and JWT verification with real RSA or EC keys. Run it yourself with `tests/fuzz/run.sh`; see [`docs/fuzzing.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/fuzzing.md).

## Hardening checklist

- [ ] Listeners expose only what you intend; TLS everywhere on the edge.
- [ ] Limits and timeouts tightened for internet-facing replicas.
- [ ] `preAuthRateLimit` on unauthenticated JWT routes.
- [ ] Admin API absent, or on loopback/unix socket, or behind mTLS with named identities.
- [ ] Token and key files mode 0600 and checked with `ferrum check --deep`.
- [ ] Container: non-root, read-only root filesystem, all capabilities dropped.
- [ ] Multi-tenant: hostile tenants get dedicated listeners or Gateways; `destinations.allowNetworks` set; cluster and admin ranges in `denyNetworks`.
- [ ] `cargo audit` and `cargo deny` clean on the commit you ship; image built from a pinned base.
