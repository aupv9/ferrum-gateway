# Acceptance guide

Audience: product owner. Scope: PRD FR-01..FR-17 (v0.1, v0.2, v0.3, v0.4-alpha; FR-17 is section 7) and FR-19 distributed rate limiting (pilot, section 17). Sections 1-5 were run locally on macOS (aarch64) against
`target/debug/ferrum`; section 6 (FR-16) ran against a k3d cluster named `ferrum` (k3s v1.35.11 in Docker on colima,
Ubuntu VM). Partial Linux evidence (a QEMU amd64 run at the pre-hardening commit 1b2b848) and indicative local benchmarks exist: see [release.md](release.md) and [benchmarks/local-indicative.md](benchmarks/local-indicative.md). Single-host indicative scale, fuzzing and churn-soak evidence is in section 13 ([benchmarks/local-scale.md](benchmarks/local-scale.md), [benchmarks/k8s-scale.md](benchmarks/k8s-scale.md), [fuzzing.md](fuzzing.md)). No dedicated-host benchmark or 72 h soak exists yet; see "Not done" and sections 3d and 13.

## 1. One-shot gate

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked          # 939 passed, 0 failed, 12 ignored at 1f610c7 (FR-19, section 17); 749 tests on the final round-7 tree after the lead verification (section 16.7), 748 after the review-fix pass (16.6), 747 after the integration pass (16.2), 741 on the final round-6 tree (section 15.2); 717 on the final round-5 tree (section 14.10; 716 before F-035, 704 on the final tree of section 13; 689 before the F-031 tests; 682 before the round-2 review fixes, 438 before v0.4, 354 before the hardening rounds)
cargo build -p ferrum-bin --locked --examples   # no-op: the pingora_spike binary comes from the workspace build
cd tests/integration
for t in standalone_smoke health_smoke failure_smoke lifecycle_smoke policy_smoke admin_smoke admin_hardening_smoke otel_smoke retry_smoke stream_smoke tls_sni_smoke v03_routes_smoke tenant_isolation_smoke tenant_ssrf_smoke; do
  python3 -B $t.py ../../target/debug/ferrum || break; done
python3 -B helm_ack_policy.py                  # needs helm
python3 -B helm_dataplane_resources.py         # needs helm
python3 -B pingora_smoke.py ../../target/debug/examples/pingora_spike
cd ../security && python3 -B security_suite.py ../../target/debug/ferrum   # ALL SECURITY CASES PASSED
python3 -B tenant_security_suite.py ../../target/debug/ferrum                # ALL TENANT SECURITY CASES PASSED (96)
cd ../pilot && python3 -B tenant_pilot.py ../../target/debug/ferrum         # ALL TENANT PILOT CASES PASSED (37)
# FR-19 (needs redis-server 7.0.15 built with TLS on PATH or in FERRUM_REDIS_SERVER; section 17)
cd ../integration && python3 -B redis_fixture.py --self-test --expect-version 7.0.15   # ALL REDIS FIXTURE CASES PASSED (46)
python3 -B distributed_rate_limit_smoke.py ../../target/debug/ferrum                   # ALL DISTRIBUTED RATE LIMIT CASES PASSED (5)
```

(Run the Python scripts with `-B` and from their own directory; they import sibling modules.)

## 2. Requirement status

| FR | Requirement | Status | Evidence (name / command) |
|---|---|---|---|
| FR-01 | Config validation (`ferrum check`) | Met | `cargo test -p ferrum-bin --test check` (5); `ferrum-config` tests (35); `lifecycle_smoke.py` check_bind_failures |
| FR-02 | HTTP/1.1 + HTTPS/H2 reverse proxy | Met | `standalone_smoke.py`, `pingora_smoke.py`, `security_suite.py` (framing, duplicate Content-Length) |
| FR-03 | Host/path routing, segment-prefix boundary | Met | `cargo test -p ferrum-router` (6); `standalone_smoke.py` (`/api` vs `/apix`); `ferrum-proxy/tests/parse_fuzz.rs` |
| FR-04 | TLS and SNI | Met | Upstream verify (untrusted CA, wrong host rejected): `pingora_smoke.py`, `security_suite.py`. SNI selection (exact, wildcard, default, no SNI, `strictSni`), h2 via ALPN on selected contexts, in-place certificate rotation by SIGHUP and by admin PUT/rollback with an established connection surviving, rejected invalid replacement with old certs kept: `tls_sni_smoke.py`. Unit: `ferrum-config` `tls_certificates` (14), `ferrum-proxy` `tls::tests` (4). Rollback restores the retained validated certificates and refuses ones that expired meanwhile (`fr04_review_rollback_*`). Admin mTLS exists (section 3c/3d); rotation of the admin mTLS listener certificate is not hot. Gaps: no post-hardening Linux run |
| FR-05 | Weighted RR and least-active balancing | Met | `ferrum-upstream` tests (`distributes_ten_thousand_requests_one_to_three`, `select_excluding_finds_low_weight_endpoint`); `standalone_smoke.py`; `policy_smoke.py` |
| FR-06 | Active/passive health checks | Met | `health_smoke.py` |
| FR-07 | Timeouts, slowloris, connection/handshake budgets | Met locally | `security_suite.py`, `failure_smoke.py` (connection cap), `ferrum-proxy` budget tests. Linux arm64 evidence (12.6) and indicative 10k/20k/50k/100k held-connection runs (section 13, with the pre-F-031 timeout workaround for the connection runs); no dedicated-host evidence |
| FR-08 | Safe retry with budget | Met (this round) | `retry_smoke.py`: GET retried past a refused endpoint, POST never replayed, `budgetPercent` bounds retries; unit `retry_budget_follows_budget_percent`. PUT/DELETE with an empty body are also replayed (RFC 9110 idempotent). Round 3 (section 12): retry floor buckets per distinct rate, budget carried across reloads, no budget spent on a retry that cannot fit the deadline; units `fr08_retry_floor_buckets_are_independent_per_rate`, `fr08_retry_budget_survives_a_pool_recompile`, `fr08_backoff_longer_than_deadline_does_not_spend_budget`; `retry_smoke.py` (6 PASS), `v03_routes_smoke.py` (accounting) |
| FR-09 | Atomic reload, last-known-good | Met | `ferrum-config` revision tests; `failure_smoke.py`; `admin_smoke.py` |
| FR-10 | Graceful drain | Met | `lifecycle_smoke.py` check_shutdown; `failure_smoke.py` SIGTERM case |
| FR-11 | Metrics, access logs, tracing | Met | `cargo test -p ferrum-telemetry` (20); `otel_smoke.py`; `policy_smoke.py` (no credentials in logs) |
| FR-12 | JWT/JWKS auth | Met | `cargo test -p ferrum-policy` (39); `policy_smoke.py` (wrong iss/aud/exp/alg/key rejected, JWKS rotation). The https JWKS fetch has a real-TLS test and a max key age (3c). Gap: private-CA JWKS endpoints are unsupported (system roots only) |
| FR-13 | Local rate limit | Met | `ferrum-policy` ratelimit tests; `policy_smoke.py` (429 + Retry-After + refill) |
| FR-14 | Admin API, rollback, circuit breaker | Met | `cargo test -p ferrum-admin` (19); `admin_smoke.py`; breaker: `policy_smoke.py`, `balance.rs` tests |
| FR-15 | WebSocket and gRPC | Met | `cargo test -p ferrum-bin --test fr15` (11). Not claimed: gRPC to TLS upstream, gRPC-Web, RFC 8441 |
| FR-16 | Kubernetes Gateway API (GatewayClass, Gateway, HTTPRoute, ReferenceGrant), controller, Helm | **Met: GATEWAY-HTTP Core + 28 Extended features, GATEWAY-GRPC Core + Extended (round 1: section 10)** (arm64 k3d evidence; open items in section 5) | Conformance v1.7.0, two consecutive full default runs on the final tree (after the round-2 review fixes): GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0 and GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0, "Core tests succeeded. Extended tests succeeded." for both profiles. Reports `tests/conformance/reports/v1.7.0/ferrum-20261205-132745.yaml` and `ferrum-20261205-132935.yaml` (identical to the earlier pair 125041/125216; the older 24-feature runs 082342/082457 are superseded); `known-failures.txt` empty. GatewayClass `status.supportedFeatures` = `features.txt` = Helm `controller.supportedFeatures`: Gateway, HTTPRoute, ReferenceGrant + HTTPRouteQueryParamMatching, HTTPRouteMethodMatching, HTTPRouteResponseHeaderModification, HTTPRouteBackendRequestHeaderModification, HTTPRoutePathRedirect, HTTPRouteSchemeRedirect, HTTPRoutePortRedirect, HTTPRouteHostRewrite, HTTPRoutePathRewrite, HTTPRoute303/307/308RedirectStatusCode, HTTPRouteRequestTimeout, HTTPRouteNamedRouteRule, HTTPRouteParentRefPort, GatewayPort8080, GatewayHTTPListenerIsolation, HTTPRouteBackendProtocolH2C, HTTPRouteBackendProtocolWebSocket, GatewayInfrastructure, plus (section 10) HTTPRouteRequestMirror, RequestMultipleMirrors, RequestPercentageMirror, HTTPRouteCORS, RetryCodes, RetryConnectionError, BackendTimeout and GRPCRoute (31 names). Smoke `tests/k8s/run.sh` a-q `passed=136 failed=0` (section 11). `cargo audit`: 0 vulnerabilities |
| FR-17 | Multi-tenancy: unauthorized routes, secrets, quota and upstream references denied (v0.4-alpha) | **Met (standalone/admin and Kubernetes delegated mode; details and gaps in section 9)** | `cargo test --workspace`: `fr17_*`, `f029_*`, `f030_*` tests (counts in section 9); `tenant_isolation_smoke.py` (89 PASS), `tenant_ssrf_smoke.py` (39), `tenant_security_suite.py` (87), `tenant_pilot.py` (33) against `target/debug/ferrum`; k3d `tests/k8s/run.sh` a-q `passed=136 failed=0` (n 11, o 17, p 14, q 8 checks); dedicated listeners with per-listener connection caps (`tenant_listener`, wired in section 10, hardened in section 11); `tenant_pilot.py` 37; conformance after the round-2 fixes: HTTP Core 40/0/0, Extended 33/0/0, GRPC Core 17/0/0, Extended 2/0/0 (`ferrum-20261205-132745.yaml`, `ferrum-20261205-132935.yaml`); all pre-existing suites unchanged and green. Round 3 (section 12): mirror copies are now charged to the tenant (`fr17_mirror_low_rate_tenant_is_sampled_at_a_quarter`, `fr17_mirror_rate_token_is_not_spent_by_refused_copies`), tenant-wide connection budget across dedicated listeners (CLOSED for standalone dedicated listeners, not for Kubernetes delegated tenants on shared listeners) |
| FR-19 | Distributed rate limits: explicit fail-open/closed, timeout, tenant namespace (pilot) | **Pilot: GO WITH CONDITIONS for an isolated canary** ([pilot verdict](distributed-rate-limiting-pilot.md)); not claimed for a stable release | Section 17: acceptance cases A-E (`distributed_rate_limit_smoke.py`, 5/5 and 331 checks, twice at `1f610c7`), F and G (`tests/k8s/distributed_rate_limit.sh`, 99/0 at `9628a17` and at `1f610c7`), real-store lane `rl03_real` (6/6), RL-11 gates (added p99 and zero `busy`/fail-open pass; disabled-path regression at most 5% inconclusive on the shared host), ten outage cycles, operator guides reproduced standalone and on k3d. Gaps: single shared host; `ci.yml` was red on GitHub until `2c0ce25` (test defects, 17.3) |

## 3. Fixes in this round (from independent review)

| Finding | Fix | Regression test |
|---|---|---|
| JWKS refresher tasks leaked on reload/shutdown | inner task wrapped in an abort-on-drop guard | `aborting_outer_task_stops_inner_refresher` |
| WRR + circuit breaker returned 503 with skewed weights (>256) | selection excludes breaker-rejected endpoints (`WeightedPool::select_excluding`); at most one attempt per endpoint | `skewed_weights_with_open_heavy_circuit_still_pick_light_endpoint`, `select_excluding_finds_low_weight_endpoint` |
| Gateway-generated 5xx (deadline 504) charged to breaker | `breaker_verdict`: Internal/Downstream errors are neutral | `local_errors_are_breaker_neutral` |
| `retry.budgetPercent` ignored | per-route percent drives retry credit | `retry_budget_follows_budget_percent`, `retry_smoke.py` |
| Admin `GET /v1/config` could not be PUT back (JWT `tokenSource` object redacted as a string) | redaction only masks scalar values | `redact` unit test; verified by the demo below |
| Revision committed before data plane applies it | **Not changed, by design**: committed vs applied is documented (TDD); `/v1/status` and `/readyz` show the gap, the next successful write fixes forward (`status_and_readyz_report_apply_failure_as_503`) | existing |
| FR-04 review: TLS session tickets survive certificate rotation (low) | **Not changed, documented**: resumed sessions keep the old trust until the ticket lifetime ends; restart to invalidate. Not a medium+ issue (`strictSni` is still enforced on resumption) | n/a |
| FR-04 review: routing publish and TLS swap not one atomic step (low) | **Rejected as a defect**: all writers (admin PUT/rollback and SIGHUP via the reload hook) hold the config service writer mutex, so publish/swap pairs cannot interleave; only a microsecond window of new routes with old certs remains, documented | n/a |
| FR-04 review: rollback re-reads certificate files, not old bytes (low) | **Superseded**: fixed in 3c and corrected in 3d (retained bytes are re-checked for expiry) | n/a |
| Rate limit only after JWT; header-keyed buckets attacker-chosen; no admin token throttling; unix socket chmod window | **Superseded** by 3c/3d (pre-auth limiter, jwtClaim key, admin throttle, mTLS). Use `key: clientIp`/`route`/`jwtClaim` for abuse-prone routes | n/a |

## 3b. FR-16 independent review (v0.3): findings and disposition

| Finding | Disposition | Regression test |
|---|---|---|
| HIGH: one tenant HTTPRoute with a CRD-valid but Ferrum-invalid value (non-ASCII header value, forbidden header name, bad header-match value) made the whole Gateway config invalid: pod NACK froze every tenant, a restarted pod crash-looped | **Fixed.** The translator validates every route it would emit with the real validator (`ferrum_config::validate_route_fragment`, new, same checks as `validate`) and reports `Accepted=False/UnsupportedValue`; the route is not emitted | `fr16_review_header_values_ferrum_rejects_do_not_poison_the_gateway` (ferrum-gwapi), smoke `j` (live: Gateway stays Programmed, other traffic served) |
| MEDIUM: next revision derived from unauthenticated ACK data; a pod could write `desiredRevision = u64::MAX`, wrapping to 0 and wedging the Gateway | **Fixed.** ACK revisions more than 10,000 ahead of the Secret are ignored; the increment saturates | `fr16_review_poisoned_ack_revision_does_not_wedge_the_gateway` |
| MEDIUM: transient API failure while fetching a TLS Secret dropped the HTTPS listener, restarted the data plane and removed the Service port | **Fixed.** A fetch error now fails the reconcile (requeue with backoff) and writes nothing | `fr16_review_tls_secret_fetch_error_changes_nothing` |
| MEDIUM: the Kubernetes source kept the 1 MiB standalone config cap while the controller wrote up to 8 MiB | **Fixed.** `ferrum_config::load_with_assets_limited` (new); the provider uses the contract cap (8 MiB). Standalone cap unchanged | `fr16_review_configs_above_the_standalone_cap_load_in_kubernetes_mode` (ferrum-k8s-provider) |
| MEDIUM: a Gateway that stopped being ours (class changed/deleted) kept its Deployment, Service and config Secret (TLS keys); routes kept stale status | **Fixed.** `release()` deletes the objects the informers saw as ours and clears our route status entries; also done when the Gateway object is gone | `fr16_review_unowned_gateway_releases_data_plane_and_config_secret`, smoke `j` |
| LOW: listener on 9090 collides with the loopback ops listener | **Fixed.** Port 9090 is reserved: `Accepted=False/PortUnavailable` | `fr16_review_reserved_operations_port_is_not_claimable`, smoke `j` |
| LOW: controller ClusterRole broader than needed | **Fixed.** Dropped `patch` on secrets, `update` on configmaps/services/serviceaccounts/deployments/PDBs/roles/rolebindings and the unused `events` rule. `delete` is kept: `release()` needs it. Cluster-wide Secret get/list/watch is still required (TLS Secrets can live in any namespace) | smoke a-j and conformance pass on the trimmed role; design table amended |
| LOW (plausible): lease renewal has no per-request timeout | **Fixed in part.** Each renewal attempt is bounded by `renew_deadline`. Workers are **not** fenced by a leadership token (open) | none (no hanging fake API); smoke `f` covers failover |
| LOW (plausible): ACK heartbeats dirty the Gateway every 30 s per pod | **Not changed.** The queue coalesces and no-op writes are suppressed; cost is CPU only. Revisit with the 1k-Gateway soak | n/a |
| LOW (plausible): parsed TLS key bytes stay in controller memory after the reference is removed; pod Role can patch ConfigMap metadata | **Not changed.** Cache is bounded (1024) and process-local; RBAC cannot restrict `patch` to the data key, and a pod can only touch its own Gateway's ConfigMap (`resourceNames`) | n/a |
| LOW (confirmed): ACCEPTANCE had no FR-16 row | **Fixed** (this document) | n/a |

Residual risks: superseded. The controller now validates the whole config before writing and leaves attributable routes out (3d).

### 3c. Round 4: open items closed in code (host-verified; cluster evidence added in 3e)

Host gate: fmt, clippy -D warnings and `cargo test --workspace --all-features --locked` (433 passed) are green; all Python suites pass. The k3d cluster could not be used (colima docker store damaged by a disk-full event), so the items marked "cluster pending" have no live evidence yet.

| Item | Status | Tests |
|---|---|---|
| Fencing of controller writes on lease loss | Fixed. `FencedApi` checks a lease-derived validity window (lease minus 20%) before each write and cancels in-flight writes; reconcile workers drop work. Residual: a request already on the wire cannot be recalled. | `fr16_fence_*` (11, ferrum-controller) |
| Whole-config validation before Secret write | Fixed. `ferrum_config::validate` runs on a TLS-stripped copy; on failure the last good Secret stays, `Programmed=False/Invalid`, the attributable route gets `Accepted=False/UnsupportedValue`. Corrected in 3d: the conflicting route is now left out instead of freezing the Gateway. | `fr16_validate_*` (6) |
| ACK spoofing | Fixed in the controller (live Pod + `podUid` + `listenerHash` trust, per-record clamp, pruning). Admission policy (`dataPlane.ackPolicy.enabled`, K8s 1.30+) is opt-in and its CEL is not yet applied to a live API server. | `fr16_ack_spoof_*` (4) |
| ACK heartbeats dirtying Gateways | Fixed (content fingerprint ignores `observedAt`). | `fr16_ack_heartbeat_does_not_dirty_the_gateway_but_content_changes_do` |
| TLS key cache never evicted | Fixed (reference sweep, 5 s grace, 600 s TTL, best-effort zeroing). | `fr16_secret_cache_*`, `fr16_index_reports_every_referenced_secret` |
| RBAC least privilege | Fixed in chart; verified live (smoke `k` 13/13, see 3e) | smoke `k` |
| Admin mTLS, remote bind, roles | Fixed. Non-loopback bind requires mTLS plus an identity table; bearer token still required. | `admin_review_mtls_*`, `admin_hardening_smoke.py` |
| Admin token brute force | Fixed (per-source backoff, 429 + Retry-After). Residual: a local process can lock out 127.0.0.1 for up to 5 min. | `admin_review_token_guessing_is_throttled_per_source` |
| Unix socket permission window | Fixed (0700 staging dir, chmod, atomic rename). | `admin_review_unix_socket_*` |
| Admin write failures not in `reload_total` | Fixed; Kubernetes mode counted via `ProxyPlane::install` and `record_rejected`. | `admin_review_rejected_writes_are_reported_to_the_applier` |
| FR-04: session tickets survive rotation | Fixed (ClientHello callback moves to the current generation context). | `tls_sni_smoke.py` |
| FR-04: rollback restores old bytes | Fixed for the last 16 revisions (in memory; file fallback after restart). | `fr04_review_rollback_*` |
| FR-04: publish/TLS swap not atomic | Documented, not closed (microsecond window under the writer mutex). | n/a |
| Policy: pre-auth limiter, `jwtClaim` rate-limit key, JWKS max key age, https JWKS test | Fixed and wired through `RoutePolicy::enforce`. Header-keyed buckets are client-chosen unless a trusted proxy sets the header: use `clientIp`, `route` or `jwtClaim`. No policy_smoke case yet for pre-auth/jwtClaim. | `fr13_review_*`, `fr12_review_*` |
| Supply chain | `cargo audit`: 0 vulnerabilities, 3 unmaintained warnings via Pingora; `cargo deny` clean (`deny.toml`); SBOM script and CI workflows written, CI not executed; image signing not evidenced. See `docs/release.md`. | n/a |
| Extended features (19 candidates) | Implemented; all 19 plus `GatewayInfrastructure` claimed after two consecutive full-profile runs (section 8) | `fr16_ext_*`, conformance reports |

Known failures found by Linux evidence (not fixed): `security_suite.py` `connection_budget` (test assumes first 3 connections win the permit) and `limits` (upstream answers 200 before chunked overflow is detected) fail intermittently; 9 `fr15` tests fail under QEMU amd64 only.

### 3d. Hardening round (round 5): independent review findings and all previously open items

Host gate for this round: `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` clean; `cargo test --workspace --all-features --locked` 438 passed, 0 failed; Python suites standalone, health, failure, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, pingora_smoke, security_suite, `helm_ack_policy.py` pass. **No cluster evidence for this round**: the colima docker store is corrupted (I/O error on a containerd blob; `docker system df` fails) and the k3d clusters `ferrum` and `pos` are stopped. Repairing it needs `colima restart`/VM data repair, which would also hit the unrelated `pos` cluster and was not authorized; the host disk is at 100% (about 1 GB free). `tests/k8s/run.sh`, the Core 40/40 re-run and every extended-feature claim are therefore **NOT RUN** and `features.txt` and the Helm `supportedFeatures` stay at Gateway, HTTPRoute, ReferenceGrant.

Review findings:

| # | Finding | Verdict | Disposition | Regression test |
|---|---|---|---|---|
| 1 | Rollback with retained assets could install an expired certificate; validation re-read the current files instead of the retained bytes | Confirmed | **Fixed.** `ferrum_config::revalidate_retained` validates against the retained bytes and refuses a certificate past `notAfter`; files on disk are not consulted for retained listeners/CAs | `fr04_review_rollback_refuses_an_expired_retained_certificate`, `fr04_review_rollback_validates_retained_bytes_not_the_disk` |
| 2 | ACK admission policy bypass by removing the managed-by label in the same patch | Confirmed | **Fixed in the chart.** The match reads `oldObject`; the label must survive the write. The CEL still has not been applied to a live API server (cluster) | `tests/integration/helm_ack_policy.py` (static render check) |
| 3 | One conflicting tenant route froze the Gateway for all tenants | Confirmed | **Fixed.** `filter_invalid_routes` drops the attributable route (`Accepted=False/UnsupportedValue`) and publishes the rest; unattributable errors still keep the last good Secret | `fr16_review_conflicting_route_is_excluded_and_does_not_freeze_the_gateway`, `fr16_review_unattributable_invalid_config_keeps_last_good_secret` |
| 4 | Four Core goldens changed (listener isolation) but the Core 40/40 was not re-run | Plausible, medium | **Closed (3e).** Core re-run on a recreated cluster with the isolation change: Passed 40, Failed 0, Skipped 0 (report `ferrum-20261205-003924.yaml`) | conformance Core run |
| 5 | ReadOnly mTLS identity could probe server files via `config:validate` | Confirmed | **Fixed.** `config:validate` requires the Write role | `admin_review_mtls_read_only_identity_cannot_write` (updated), `admin_hardening_smoke.py` |
| 6 | Admin throttle is per source (IPv6 /64 rotation, 1024-source LRU; unix socket is one shared source) | Confirmed, low | **Documented, not changed.** It is a design limit: the 256-bit-class token is the defence, a global limit would let anyone lock the operator out. Residual: a /48 attacker gets 5 guesses per /64; a local process can lock the unix socket for 5 minutes | n/a |
| 7 | Stale documentation | Confirmed | **Fixed** (this file, ROADMAP, design doc) | n/a |
| 8 | A compromised pod can overwrite a neighbour's ACK key (availability only) without the VAP | Plausible, low | **Documented** in the design doc ACK trust model; the opt-in policy closes it | n/a |
| 9 | Comment claimed revocation; no CRL; unauthenticated handshake failures write unbounded audit lines; no clientAuth EKU check | Confirmed | **Fixed in part.** Comment corrected (revoke by removing the identity or rotating the CA); handshake-denial audit is rate limited (10 per second, suppressed count reported); a certificate whose EKU excludes `clientAuth` is refused. No CRL/OCSP (documented) | `admin_review_failed_handshake_audit_is_rate_limited`, `admin_review_mtls_requires_client_auth_key_usage` |

### 3e. Lead verification after the disk-full recovery (2026-12-05)

The 3d note above describes the state during the incident. After freeing host disk, restarting colima, removing the release-lane leftovers and recreating the `ferrum` cluster (`pos` had been stopped since before this work and was not touched), the lead re-ran everything on this tree:

| Check | Result |
|---|---|
| `cargo fmt --check`, `cargo clippy ... -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 438 passed, 0 failed |
| Python suites (standalone, health, failure, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, pingora_smoke, helm_ack_policy) | all pass |
| `tests/security/security_suite.py` (macOS, 3 consecutive runs) | ALL SECURITY CASES PASSED x3 (Linux flakes in 3c remain) |
| `tests/k8s/run.sh` a-l on a recreated k3d cluster | 62/63 first run; the one failure was a test bug in `k` (`can-i patch gateways/status` treats `status` as an object name), fixed to `--subresource=status` plus a new "may NOT patch gateways (spec)" check; `k` re-run 13/13 |
| Conformance v1.7.0 GATEWAY-HTTP Core | Passed 40, Failed 0, Skipped 0 (`tests/conformance/reports/v1.7.0/ferrum-20261205-003924.yaml`) |
| ACK admission policy (`dataPlane.ackPolicy.enabled=true`) | `kubectl apply --dry-run=server` accepted both objects |

Still not done from this round (later closed in sections 7-8 where noted): extended feature claims and GatewayInfrastructure (closed, section 8); live ACK policy enforcement (closed, smoke `m`); native image SBOM + cosign sign/verify (closed for the native arch, `docs/release.md`); multi-arch image, 72 h soak and dedicated-host benchmarks (still open, section 5).

Previously open items (3, 3b, 3c, 5), status now:

| Item | Status |
|---|---|
| Fencing, ACK trust, heartbeats, key-cache eviction, admin mTLS/roles/throttle, unix socket, `reload_total`, FR-04 tickets, JWKS/policy items | Closed in code with host tests (3c); k8s smoke a-l green on the cluster (3e) |
| Whole-config validation | Closed (3d #3) |
| RBAC least privilege | Closed; live check smoke `k` 13/13 (3e) |
| ACK admission policy | Chart fixed (3d #2); server-side dry-run accepted by the API server (3e); smoke `l` (controller trust check) passes. Live enforcement verified by smoke `m` (18/18, pod-bound tokens) |
| `policy_smoke` case for pre-auth limit and `jwtClaim` key | Closed: `policy_smoke.py` cases "pre-auth per-IP limit fires before JWT verification" and "jwtClaim-keyed limit is per verified subject" pass |
| Intermittent `security_suite` `connection_budget`/`limits` on Linux; `fr15` under QEMU amd64 | **Remaining** (test-assumption issues, documented) |
| Reload/TLS publish-swap window | Documented residual (microseconds, under the writer mutex) |
| Extended features (19), `GatewayInfrastructure` | Closed: implemented and claimed (section 8) |
| 72 h soak, dedicated-host benchmarks ([benchmarks/local-indicative.md](benchmarks/local-indicative.md) is indicative only) | **Remaining**. Indicative single-host evidence now exists (section 13): 1 h k8s churn soak, local scale runs |
| Multi-arch image, cosign sign/verify, image SBOM, registry publishing ([release.md](release.md)) | **Remaining** (scripts and CI written, not executed) |

## 4. Quick-start demo (5 minutes)

```sh
cargo build -p ferrum-bin
mkdir -p /tmp/ferrum-demo/state /tmp/ferrum-demo/www/open /tmp/ferrum-demo/www/secure && cd /tmp/ferrum-demo
openssl rand -hex 24 > hmac.secret; openssl rand -hex 24 > admin.token; chmod 600 hmac.secret admin.token
echo open > www/open/index.html; echo secret > www/secure/index.html
(cd www && python3 -m http.server 9001 --bind 127.0.0.1 &)      # upstream
cd -  # back to the repo root
./target/debug/ferrum check --deep config/examples/demo-local.yaml
./target/debug/ferrum run config/examples/demo-local.yaml &      # :8080 data plane, :9901 admin
```

JWT (route `/secure`):

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: localhost' localhost:8080/secure/index.html          # 401
T=$(python3 tests/demo_jwt.py /tmp/ferrum-demo/hmac.secret)
curl -s -H 'Host: localhost' -H "Authorization: Bearer $T" localhost:8080/secure/index.html             # secret
B=$(python3 tests/demo_jwt.py /tmp/ferrum-demo/hmac.secret wrong-audience)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: localhost' -H "Authorization: Bearer $B" localhost:8080/secure/index.html   # 403
```

Rate limit (route `/open`, 1 rps, burst 3):

```sh
for i in 1 2 3 4 5; do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: localhost' localhost:8080/open/index.html; done; echo
# 200 200 200 429 429   (Retry-After header on 429)
```

Admin PUT and rollback:

```sh
A="Authorization: Bearer $(cat /tmp/ferrum-demo/admin.token)"
curl -s -D- -o /dev/null -H "$A" localhost:9901/v1/config | grep -i etag        # etag: "1"
curl -s -H "$A" localhost:9901/v1/config | python3 -c "import json,sys;d=json.load(sys.stdin)['config'];d['routes'][0]['rateLimit']['burst']=50;print(json.dumps(d))" > /tmp/ferrum-demo/new.json
curl -s -X PUT  -H "$A" -H 'Content-Type: application/json' -H 'If-Match: "1"' --data @/tmp/ferrum-demo/new.json localhost:9901/v1/config      # revision 2
curl -s -X POST -H "$A" -H 'Content-Type: application/json' -H 'If-Match: "2"' -d '{"targetRevision":1}' 'localhost:9901/v1/config:rollback'  # revision 3 (content of 1)
curl -s -H "$A" localhost:9901/v1/status
```

Clean up: `pkill -f 'ferrum run'; pkill -f 'http.server 9001'; rm -rf /tmp/ferrum-demo`.

## 6. v0.3 Kubernetes (FR-16): reproduce

Needs Docker (colima is fine), k3d 5.9, kubectl, helm 4. Nothing needs Go on the host. All commands from the repo root;
the cluster is named `ferrum` (an unrelated cluster named `pos` may exist; do not touch it).

```sh
tests/conformance/k3d-up.sh                    # create cluster ferrum, install pinned Gateway API v1.7.0 CRDs, build + import images, helm install
# or step by step:
tests/conformance/k3d-up.sh --no-build --no-helm
tests/conformance/build-images.sh              # ferrum-gateway:dev (features=kubernetes) + conformance runner, k3d image import
tests/conformance/install.sh                   # helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system
kubectl --context k3d-ferrum -n ferrum-system rollout restart deploy   # after re-importing the same tag
tests/k8s/run.sh                               # smoke scenarios a-m; expect "passed=82 failed=0"
tests/conformance/run.sh                       # GATEWAY-HTTP Core; expect Passed 40 / Failed 0, rc=0, report saved under reports/v1.7.0/
cargo test -p ferrum-gwapi -p ferrum-controller -p ferrum-k8s-provider -p ferrum-k8s-contract   # unit and golden tests (no cluster)
```

Smoke scenarios: a routing, b endpoint churn, c TLS Secret rotation, d listener port change (rolling restart), e corrupted
config Secret (NACK, last good serves, controller restores), f leader failover, g Gateway deletion, h data-plane RBAC
(`kubectl auth can-i --as`), i two replicas, j review regressions (reserved port, rejected header value, unowned Gateway).
The README has a Gateway and HTTPRoute quick start.

Final gate results for this round (2026-12-04, macOS arm64):

| Check | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 354 passed, 0 failed |
| Python suites (`standalone`, `health`, `failure`, `lifecycle`, `policy`, `admin`, `otel`, `retry`, `tls_sni`, `v03_routes`, `pingora`, `security_suite`) | all passed |
| `tests/k8s/run.sh` | passed=82 failed=0, scenarios a-m (one WARN may appear in `e`: the controller restored the Secret before the rejected ACK was observed) |
| `tests/conformance/run.sh` | rc=0, GATEWAY-HTTP Core 40 passed / 0 failed / 0 skipped, report `ferrum-20261204-224824.yaml` |

The k3d cluster `ferrum` is left running with the chart installed (release `ferrum`, namespace `ferrum-system`, two controller replicas).

## 5. Not done / out of scope

- **v0.4 multi-tenancy**: alpha foundations are implemented and evidenced for standalone and Kubernetes delegated mode (section 9; k8s smoke a-p 126/126 in 9.5). Per-tenant connection caps exist for tenant-dedicated listeners (per listener and, since section 12, a tenant-wide `budgets.maxConnections` across all of a tenant's dedicated listeners; CLOSED for standalone dedicated listeners). Still not done: a connection bound for Kubernetes delegated tenants on shared listeners (a connection cannot be attributed to a tenant before routing), tenant-authored grants, a CRD policy API, hard (process-level) isolation. Shared process = logical isolation only.
- **Round 7 status (section 16.6)**: TDD section 16 matrix measured one dimension at a time on one shared host (indicative); NGINX baseline, dedicated hosts and amd64 not measured. **72-hour soak**: NOT done. Evidence so far is ~36 min partial runs plus a 1 h endpoint-churn soak on k3d at 1100 routes (section 13.3; controller and data-plane memory flat, but it started at the high-water mark and the traffic was 4.85 req/s, so it is control-plane stability evidence only). The 72 h run on a dedicated host is pending.
- **Linux and benchmark evidence**: Linux arm64 (native container) full gate `GATE-OK` on the final round-5 tree (717 tests), with the tenant, security, `failure_smoke` and `fd_exhaustion_smoke` suites passing 3x there and the pilot passing (section 14.10; round 4 in 13.8, round 3 in 12.6); amd64 only via CI (never run). No dedicated-host benchmarks and no NGINX-relative measurement. 10k / 20k / 50k / 100k concurrent connections were held 3 of 3 times with the `--long-timeouts` workaround on one laptop-plus-VM host (indicative, `docs/benchmarks/local-scale.md`, section 13.2); at DEFAULT gateway timeouts after F-031 the 100k level held in only 2 of 12 runs in round 5 (10k to 50k always held); round 6 found the cause (upstream connect churn, F-041) and held 3 of 3 on the integrated binary on a shared host, which is not a demonstrated rate (sections 14.6 and 15.6); idle RSS, 1k-route apply, error rate and a rate sweep (3 x 60 s windows, not the full TDD section 16 timing, section 14.10) are measured on that host only. The PRD NGINX-relative targets and anything needing dedicated hosts remain NOT MEASURED.
- **Supply chain**: native arm64 image built, SBOM (CycloneDX + SPDX) generated, signed and attested with an ephemeral cosign key and verified by digest (`deploy/docker/release-local.sh`, `docs/release.md`). Keyless signing, ghcr publishing and multi-arch images exist only as CI workflows that have never run. *(Update 2026-12-11: the release workflow has run: `v0.1.0-rc.2` published a signed linux/amd64 + linux/arm64 image, the Helm chart, binaries and SBOMs, verified from outside the workflow; `docs/release.md` section 7.)* Fuzzing (F-015): 8 cargo-fuzz targets, 10 min each, about 26.6M executions from seed corpora, zero product findings; single run, unpinned runner toolchain, no dictionaries, harness not mutation tested (section 13.1, `docs/fuzzing.md`). It does not establish absence of bugs. Header handling and admin HTTP framing are not fuzz-reachable (only proptests and smoke suites).
- **Admin**: done (see 3c).
- **Policy**: no distributed rate limiting (local only).
- **Protocols**: no gRPC to TLS upstream, no gRPC-Web, no RFC 8441, no HTTP/3.
- **v0.3 Kubernetes, not done**:
  - Extended Gateway API features not claimed: `RegularExpression` matches (GRPCRoute method/header regex are answered
    `UnsupportedValue`), static addresses, client-cert validation, BackendTLSPolicy, ListenerSet, per-backendRef
    RequestMirror/CORS filters (answered with a 500 backend). RequestMirror, MultipleMirrors, PercentageMirror, CORS,
    RetryCodes, RetryConnectionError, BackendTimeout and GRPCRoute are CLAIMED (31 names, see the FR-16 row and the
    round-1 evidence below). Mirror drop/failure counters are not exported as Prometheus metrics.
  - Config reload counter, whole-config validation and fencing: done in code (3c, 3d); k8s smoke and Core 40/40 re-run green (3e).
  - 1k-Gateway soak and any multi-node or multi-arch run (only arm64 k3d was used). The 1k-route case is partly evidenced (section 13.3: 1000 and 5000 HTTPRoutes applied, 1100-route churn soak for 1 h); the PRD's 1 s config-apply target is NOT demonstrated end to end on Kubernetes (21 s for 1000 routes, API-server dominated), only locally (section 13.2).
  - Multi-arch image publishing and a real registry: the image is built locally (native arch) and imported into k3d.
  - Real cloud load-balancer addresses: Gateway `status.addresses` is the Service ClusterIP only.
  - TLSRoute/TCPRoute, GAMMA/mesh profile, several GatewayClasses per controller.
  - `cargo audit` / `cargo deny`: re-run in round 3 (section 12.3): 0 vulnerabilities, the same 3 allowed unmaintained warnings through Pingora.
- **Documented trust decisions** (not defects, by design):
  - Chunked bodies above `maxBodyBytes`: the gateway never forwards more than the limit and answers 413 while the response is not committed; if the upstream already answered (committed), the client may see that status and the stream is cut. `security_suite.py` `limits` asserts the bytes the upstream received.
  - `Gateway.spec.infrastructure` labels/annotations (minus reserved `ferrum.io/*`, `gateway.networking.k8s.io/*`, managed-by keys) are copied onto provisioned objects including the pod template; the Gateway owner is trusted for those values. Selectors never use them and the config Secret never receives them.
  - Route header modifiers are controlled by the route owner; hop-by-hop, Host and framing headers are refused by validation, and the modifiers run after the untrusted forwarded-header strip.

## 7. Cluster round 1 after the extended-conformance work (2026-12-05)

| Check | Result |
|---|---|
| fmt, clippy `-D warnings`, `cargo test --workspace --all-features --locked` | clean; 447 passed, 0 failed |
| Python suites incl. `security_suite.py` | all pass |
| `tests/k8s/run.sh` a-l (rebuilt image) | passed=64 failed=0 |
| `tests/k8s/run.sh m` (new): live enforcement of the opt-in ACK ValidatingAdmissionPolicy with a pod-bound token | passed=18 failed=0: neighbour key write/delete denied, invented key denied, own key write/delete allowed, removing or changing the managed-by label denied; Helm restored afterwards |
| Conformance, GATEWAY-HTTP, all 20 extended features claimed, run 1 | Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-010141.yaml`) |
| Conformance, same claims, run 2 (consecutive) | Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-010316.yaml`) |

Claimed (features.txt, Helm `controller.supportedFeatures`, GatewayClass status): the 19 earlier candidates plus
`GatewayInfrastructure`. Evidence is arm64 k3d only. Still not done: see section 5.

## 8. Lead verification after the review fixes (2026-12-05)

The review of section 7 found that a `ResponseHeaderModifier` was dropped on rules using `RequestRedirect` (fixed: the redirect response now applies the route's response header rules; regression `FR-16 R2-1` in `v03_routes_smoke.py`) and that `connection_budget` had been weakened (now requires exactly `maxConnections` served and the rest rejected). Because the redirect fix touches claimed features, everything was re-run on the final tree:

| Check | Result |
|---|---|
| fmt, clippy `-D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 447 passed, 0 failed |
| Python suites (11) + `pingora_smoke` + `helm_ack_policy` | all pass |
| `tests/security/security_suite.py` (macOS) | 15/15 consecutive runs pass |
| `tests/k8s/run.sh` a-m (rebuilt image, controllers restarted) | passed=82 failed=0 |
| Conformance run 1, all 23 features claimed | Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-082342.yaml`) |
| Conformance run 2 (consecutive) | Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-082457.yaml`) |
| GatewayClass `ferrum` `status.supportedFeatures` | 23 names, equal to `features.txt` and Helm values |

## 9. FR-17 and F-029/F-030: v0.4-alpha tenant foundations

Design: [v0.4-multitenancy-design.md](v0.4-multitenancy-design.md), decision [ADR-007](adr/0007-multi-tenancy.md), user docs
[configuration.md](configuration.md#multi-tenancy-v04) and [admin-api.md](admin-api.md). Everything below ran on macOS arm64 against
`target/debug/ferrum` on 2026-12-05. Delegated mode is off unless `tenancy` is configured; with it absent every v0.1-v0.3 path,
test and golden is unchanged.

### 9.1 Commands and exact results

| Check | Command | Result |
|---|---|---|
| Format | `cargo fmt --all -- --check` | clean |
| Lints | `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| Rust tests | `cargo test --workspace --all-features --locked` | **628 passed, 0 failed** (438 before v0.4; 622 at integration round 1, +6 net in the review-fix round, section 9.4) |
| `ferrum-tenancy` | `cargo test -p ferrum-tenancy` | 35 (ids, CIDR, builtin deny incl. mapped/NAT64/metadata, destination verdict order, host claim algebra with proptests, `confine_path`, report types) |
| `ferrum-model` | `cargo test -p ferrum-model` | 8 (5 named `fr17_*`/`f029_*`) |
| `ferrum-config` tenancy | `cargo test -p ferrum-config --test tenancy` | 48: one deny assertion and one positive control for each row of the design 5.1 matrix, exclusion isolation, strict vs lenient, quota order, determinism, `verify_composed` on hand-built violations, split/compose round trip, field paths, tenant fields rejected without `tenancy`, the shipped examples. `ferrum-config` total 105 |
| `ferrum-admin` tenants | `cargo test -p ferrum-admin --test tenants` | 22 (`ferrum-admin` total 66) |
| `ferrum-proxy` tenant | `cargo test -p ferrum-proxy --test tenant_isolation` | 11 (18 tenancy-named tests in the crate; total 55) |
| `ferrum-telemetry` | tenant metrics tests | 6 tenancy-named of 26 |
| `ferrum-policy` JWKS guard | `cargo test -p ferrum-policy jwks` | 4 (`fr17_jwks_guard_*`, `fr17_jwks_fetch_is_https_only...`, `f030_jwks_resolves_once...`; total 48) |
| `ferrum-gwapi` delegated | `cargo test -p ferrum-gwapi --test delegated` | 24; existing goldens with `tenancy: None` byte-identical (conformance 10, extended 17, rules 19 pass unmodified) |
| `ferrum-controller` | `cargo test -p ferrum-controller` | 114 (11 tenancy-named, including policy load and no-echo of invalid documents) |
| Existing Python suites | `standalone`, `health`, `failure`, `lifecycle`, `policy`, `admin`, `admin_hardening`, `otel`, `retry`, `tls_sni`, `v03_routes`, `helm_ack_policy`, `pingora_smoke`, `security_suite` | all rc=0 and their completion markers printed, unmodified |
| Isolation e2e | `python3 -B tests/integration/tenant_isolation_smoke.py target/debug/ferrum` | `ALL TENANT ISOLATION CASES PASSED (89)` (84 at round 1, +5 review-fix cases) |
| SSRF e2e | `python3 -B tests/integration/tenant_ssrf_smoke.py target/debug/ferrum` | `ALL TENANT SSRF CASES PASSED (39)` |
| Security suite | `python3 -B tests/security/tenant_security_suite.py target/debug/ferrum` | `ALL TENANT SECURITY CASES PASSED (96)` |
| Pilot | `python3 -B tests/pilot/tenant_pilot.py target/debug/ferrum` | `ALL TENANT PILOT CASES PASSED (37)`; noisy-neighbour step: one tenant offered roughly 110x its 100 rps budget in the recorded run (11042 rps, 43669 responses were 429), the target is at least 10x, the other tenants and the platform saw 0 errors and a bounded p99 (numbers are printed in the final table; indicative developer-machine values, not a benchmark) |
| Kubernetes smoke | `tests/k8s/run.sh` scenarios `n`, `o`, `p` | Integration round 1, k3d `ferrum`, image rebuilt from this tree: `tests/k8s/run.sh` all scenarios a-p `passed=126 failed=0` (n 11, o 17, p 14). Scenario p was made self-contained (it deleted nothing left by n/o, so routes from n/o consumed acme's budget of 1; fixed by clearing routes first) and its body checks now retry. Conformance re-run: Core 40/0/0, Extended 24/0/0 |
| Conformance | `tests/conformance/run.sh` | Core 40/0/0, Extended 24/0/0 on the final tree (9.5, `ferrum-20261205-112707.yaml`) |

What the end-to-end scripts demonstrate (each line is a printed `PASS` case): cross-tenant route, upstream, certificate, host and
asset references denied (422 at submit with a reason, objects excluded at compose); metadata, loopback, ULA, IPv4-mapped and NAT64
addresses denied at submit, at connect time (`tenant_rejected_total{reason="destination"}`, 502) and at JWKS fetch (a fake endpoint
that counts TCP accepts sees none; the opted-out control sees one); in-flight 429, aggregate pool 503 with the platform reserve
intact, aggregate rate 429, write-rate 429, and other tenants plus the platform served throughout; one tenant's invalid or
over-budget objects never block another; forged `X-Tenant`, `X-Forwarded-Host`, `Forwarded` headers have no effect; a tenant gets 404
for any other or unknown tenant and 403 on platform-only endpoints; metrics and audit carry only the owning tenant, and a sentinel
grep finds no token or key material in the audit log, process log, metrics, admin responses or asset listing; slices recover from the
sidecar after a restart; platform rollback and platform PUT leave slices untouched; `removeTenants` guards offboarding.

### 9.2 Deviations from the design (recorded, not hidden)

- `compose` pins the resolved asset directory into the composed configuration's `tenancy.tenants[].asset_dir`, so the deep check and
  `verify_composed` need no extra context. A composed config therefore differs from the platform base in that field.
- The composed form carries no certificate id: `split_tenant_objects` recovers it from the certificate file stem and relativises file
  paths by the asset-dir prefix, or the part after the tenant id, or the file name (best effort; the sidecar, not `split`, is the
  source of truth in admin mode).
- Grant matching in `verify_composed` accepts a grant `name` of `*`, the composed upstream id, or the id without its `<owner>/`
  prefix. Kubernetes-style upstream ids that do not follow `<owner>/<name>` need `*` grants or the same shape.
- Tenant slices may not set a route `scope` (listener isolation is a Kubernetes translator feature); `maxTimeoutMs` must be at least
  30000 (the default route timeout); a tagged listener certificate with empty `hosts` is accepted by the pure check and verified
  against its SAN names by the deep check.
- A platform PUT that carries a tenant-tagged object is refused with 422, but when the tagged object also violates ownership the
  error is the ownership error on that route (`invalid_config`, field `routes[i]...`), not `tenant_objects_not_allowed`. Reported to
  the control-plane package; the e2e accepts either form.
- CLOSED (lane T): tenant tokens hot reload. A tenant added, changed or removed by a platform write, or a rotated token file, takes
  effect on the next request with no restart; a removed tenant's token is 403 at once; changes are audited. Tests
  `fr17_a_tenant_added_at_runtime_gets_a_working_token_without_restart`, `fr17_a_removed_tenants_token_stops_working_immediately`,
  `fr17_a_rotated_token_file_replaces_the_old_token_at_once`, `fr17_an_unusable_token_file_fails_closed_and_recovers_when_fixed`
  (`crates/ferrum-admin/tests/tenant_tokens.rs`); the pilot no longer restarts the gateway.

### 9.3 Gaps and residual risk (design section 13)

- Client connection caps are attributable to a tenant only on a **tenant-dedicated listener** (`listeners[].tenant` with
  `maxConnections`, counted per listener at accept, before TLS and routing, with per-listener metrics; unit tests
  `fr17_listener_cap_is_enforced_per_listener_before_the_global_cap` and friends, config tests `fr17_dedicated_listener_*`). On a
  shared listener there is still no per-tenant connection cap, and traffic that matches no route still consumes global permits.
  The proxy wiring of `tenant_listener.rs` is described in that module.
- Shared process means logical isolation only: a parser, TLS or panic bug, CPU, memory and file descriptors are shared. Hostile
  tenants belong in separate processes or Gateways.
- Platform-provisioned asset directories are checked at publish, not continuously (time-of-check to time-of-use); symlinks created
  later inside a directory the platform wrote are caught only at the next publish.
- Grants are platform-authored only; there is no tenant-authored sharing and no CRD policy API; there is no tenant access-log API.
- Every publish recompiles the whole snapshot; that CPU is shared and bounded only by `maxRoutes`, `platform.maxTenantRoutes` and the
  per-tenant write-rate budget.
- `redirect.hostname` on a tenant route is a client-visible open redirect (not SSRF), documented as a trait of tenant routes.
- DNS rebinding is covered by construction (endpoints are IP literals; JWKS resolves once and connects to the checked address, unit
  tested in `ferrum-policy`) and is not exercised end to end because that needs a controllable resolver.
- Kubernetes smoke `n`-`p` ran in integration round 1 and was re-run by the lead on the final (post-review-fix) tree: see 9.5.
- Because tenant `maxRoutes` values must now sum to at most the platform route pool (9.4, R1), the default `maxRoutes` of 100 allows
  at most 100 tenants with default budgets before the platform lowers some budgets; larger fleets must set smaller budgets.

### 9.4 Independent review round: findings and disposition (2026-12-05)

Review found no confidentiality or privilege escalation across tenants. Six findings; five confirmed ones are fixed with regression
tests, the sixth (plausible, low, no trigger) is rejected with reasoning.

| # | Sev | Finding | Disposition | Regression test |
|---|---|---|---|---|
| R1 | medium | The platform route cap and the 64-certificate listener cap were allocated first-come by tenant id, so one tenant growing evicted another's live routes | **Fixed**: `validate_tenancy` rejects a platform config whose tenant `maxRoutes` sum exceeds the route pool (`min(platform.maxTenantRoutes, MAX_ROUTES - platform routes)`) and whose tenant `maxCertificates` sum on a TLS listener plus its platform certificates exceeds `MAX_LISTENER_CERTIFICATES`. Every tenant therefore owns a guaranteed share; the compose-time caps remain as defence in depth | `f029_oversubscribed_platform_route_pool_is_rejected`, `f030_a_tenant_growing_to_its_budget_never_evicts_another_tenants_routes` (the reviewer's aaa/zzz scenario), `f029_oversubscribed_listener_certificate_cap_is_rejected`; e2e `R1` cases in `tenant_isolation_smoke.py` |
| R2 | low | `config:validate` bypassed `maxWritesPerMinute` (full compose and preflight per call) | **Fixed**: validate spends the same per-tenant write bucket (429 `write_rate_exceeded`, `Retry-After`); other tenants and platform scope unaffected | `f029_validate_spends_the_tenant_write_budget`; e2e `R2` cases |
| R3 | low | Submit/publish reserved-address set omitted `FERRUM_METRICS_ADDR` while connect time denied it | **Fixed**: `reserved_addresses` in `ferrum-bin` takes the env value (parameterised for testing); a tenant upstream on the metrics port is now 422 at submit | `fr17_reserved_set_includes_the_metrics_address` (ferrum-bin unit); e2e `R3` case |
| R4 | low | Built-in deny list missed `::/96`, `::ffff:0:0:0/96` (SIIT), `64:ff9b:1::/48`, `2001::/32` (Teredo), `fec0::/10` | **Fixed** in `ferrum-tenancy::net::builtin_denied` | `fr17_builtin_denies_loopback_embedding_and_translation_prefixes` |
| R5 | low | Tenant `assetDir` values not checked for equality or nesting | **Fixed**: `validate_tenancy` rejects equal or nested `assetDir` across tenants (field `tenancy.tenants[j].assetDir`). Overlap with `persistenceDir` is not checked here (assetDir defaults beneath it by design) | `fr17_tenant_asset_dirs_must_be_disjoint` |
| R6 | low, PLAUSIBLE | A composed-config error not attributable to a tenant index becomes a platform error that fails every publish | **Rejected, not changed**: below the fix threshold (plausible, low) and the reviewer could not build a trigger; tenant objects are appended after platform objects and host claims are pairwise disjoint, so errors land on tenant indices. The fail-closed behaviour (nothing published) is the intended safe default. Recorded as residual risk | none (no trigger) |

Results after the fixes: `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
clean; `cargo test --workspace --all-features --locked` 628 passed, 0 failed; all pre-existing python suites rc=0 (standalone, health,
failure, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, helm_ack_policy, security_suite;
pingora_smoke 7 PASS using `target/debug/examples/pingora_spike`); `tenant_isolation_smoke` 89, `tenant_ssrf_smoke` 39,
`tenant_security_suite` 87, `tenant_pilot` 33, all passed. Kubernetes smoke and conformance were not run by the fixer (disk guard); the lead ran them afterwards (9.5).

Reproduce: `cargo test --workspace --all-features --locked`, then `cargo build -p ferrum-bin && for t in tests/integration/tenant_isolation_smoke.py
tests/integration/tenant_ssrf_smoke.py tests/security/tenant_security_suite.py tests/pilot/tenant_pilot.py; do python3 -B $t target/debug/ferrum; done`.

Residual risk, stated plainly: this is **logical isolation inside one shared process only**. Tenants share the parser, TLS stack,
CPU, memory and file descriptors; a memory-safety, panic or algorithmic-complexity bug is shared. Hostile tenants need separate
processes or Gateways. See the list above for the other known gaps.

### 9.5 Lead verification on the final tree (2026-12-05)

After freeing host disk (`cargo clean` of the 7.7 GB debug target, VM `fstrim`), everything was re-run on the final tree with the compact build profile (`CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0`):

| Check | Result |
|---|---|
| fmt, clippy `-D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 628 passed, 0 failed |
| Python suites (11 existing) + `pingora_smoke` + `helm_ack_policy` | all pass |
| `tenant_isolation_smoke.py` / `tenant_ssrf_smoke.py` | 89 / 39 cases pass |
| `tests/security/tenant_security_suite.py` | 87 cases pass |
| `tests/pilot/tenant_pilot.py` | 33 cases pass |
| `tests/security/security_suite.py` | 5/5 consecutive runs pass |
| `tests/k8s/run.sh` a-p (rebuilt image, controllers restarted) | passed=126 failed=0 |
| Conformance v1.7.0 GATEWAY-HTTP (23 claimed features) | Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-112707.yaml`) |

## 10. Round 1 of the v0.4 completeness work: HTTP extended features, GRPCRoute, tenant listeners (integration)

| Item | Result |
|---|---|
| Workspace gate | fmt, clippy `--workspace --all-features --all-targets -D warnings` clean; `cargo test --workspace --all-features`: 682 passed, 0 failed |
| Python suites (`target/debug/ferrum`) | standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, pingora_smoke: pass; tenant_isolation 89, tenant_ssrf 39, tenant_pilot 37, tenant_security 87: pass; security_suite 3 consecutive passes |
| Kubernetes smoke | `tests/k8s/run.sh` a-q `passed=136 failed=0` (q = GRPCRoute exact/prefix routing over h2c, status, regex rejected) |
| Conformance baseline before claiming | GATEWAY-HTTP Core 40/0/0, Extended 24/0/0 (`ferrum-20261205-123920.yaml`) |
| Conformance, 31 claimed features, run 1 | GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0; GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0 (`ferrum-20261205-125041.yaml`) |
| Conformance, run 2 (consecutive) | same counts (`ferrum-20261205-125216.yaml`) |
| Dedicated tenant listeners | `tenant_listener.rs` is wired into the accept path (per-listener cap before the global cap, `tenant_listener_*` metrics in the process and tenant-scoped bodies) |
| GRPCRoute | lowered to HTTPRoute (`ferrum_gwapi::grpc`), h2c forced for its backends, GRPCRoute advertised in listener `supportedKinds` only when `GRPCRoute` is a supported feature, ReferenceGrant `from.kind` honours GRPCRoute |

## 11. Round 2: independent-review fixes (2026-12-05)

The independent review of section 10 returned 12 findings (4 medium, 8 low; no critical or high). Every CONFIRMED one was verified against the
code and is fixed or, where a fix would change a conformance-claimed behaviour or is not possible with the Pingora hooks, recorded
below with reasoning. The one PLAUSIBLE finding (low) was also fixed because it was cheap. No finding was rejected as invalid.

### 11.1 Review-fix table

| # | Sev | Finding | Disposition | Regression test |
|---|---|---|---|---|
| 1 | medium | Hot reload ignored changes to a dedicated listener's `tenant` / `maxConnections`; the admission caps built at startup stayed stale | **Fixed**: `Immutables::check` compares `tenant` and `max_connections`; such a reload is refused with `restart-required` (also a Kubernetes `restart-required` NACK, pods roll). Documented in configuration.md | `fr17_reload_cannot_change_a_dedicated_listener_cap_or_owner` (`ferrum-proxy` `plane::tests`) |
| 2 | medium | The GRPCRoute marker was a user-controllable annotation trusted on every HTTPRoute (listener kinds, ReferenceGrant `from.kind`, forced h2c) | **Fixed**: `is_grpc` requires the lowered-name prefix as well as the annotation; the prefix contains `_`, which no Kubernetes object name can, so a user HTTPRoute can never qualify | `fr15_forged_lowered_annotation_on_an_httproute_is_ignored` |
| 3 | medium | Lowered key `grpcroute.<name>` collided with a real HTTPRoute of that name (dedup dropped one, status written to the wrong object) | **Fixed**: lowered name is now `grpcroute_<name>` (cannot be a valid object name, so no collision; the controller's `grpc_origin` can only match lowered keys) | `fr15_lowered_key_cannot_collide_with_an_httproute_name`, existing `fr15_*` goldens and controller tests updated to the new key |
| 4 | medium | `allowOrigins: ["*"]` + `allowCredentials: true` reflects any Origin with credentials | **Fixed for tenants**: refused for tenant routes (`FeatureNotPermitted`, `cors.allowCredentials`) in `route_policy_violation`. **Accepted for platform routes** and documented: the Gateway API conformance test `HTTPRouteCORS` (a claimed feature) exercises exactly that combination, so rejecting it everywhere would un-claim the feature. configuration.md carries the warning | `fr17_tenant_cors_wildcard_origin_with_credentials_is_refused` (`ferrum-config` `--test tenancy`) |
| 5 | low | Every unknown bearer token ran a full table sync (one stat per file-backed tenant) under a mutex | **Fixed**: unknown-token syncs go through a token bucket (burst 16, one per 50 ms); platform-config changes and rotations seen through a known token are never limited; a rotated token is delayed at most one refill period during a flood | `fr17_unknown_token_syncs_are_rate_bounded` (unit), `fr17_a_flood_of_unknown_tokens_does_not_lock_out_a_rotated_token` |
| 6 | low, PLAUSIBLE | On a failed read the fingerprint was taken after the read, so a file caught mid-rewrite stayed disabled | **Fixed**: the fingerprint is taken before the read, so a later rewrite changes it and the file is re-read. The remaining same-size, same-mtime-tick in-place rewrite window is inherent to stat-based change detection (atomic rename, as Kubernetes does, is unaffected) and is documented residual risk | existing `fr17_an_unusable_token_file_fails_closed_and_recovers_when_fixed`; the race itself has no deterministic trigger |
| 7 | low | One process-wide pool of 64 mirror copies shared across tenants; mirrors not counted against tenant budgets | **Fixed**: each tenant has its own mirror semaphore (8 in flight, charged to the tenant owning the primary route); a copy over the tenant or the process bound is dropped, never queued. Mirrors still bypass the tenant `rate` and `maxInFlight` (documented). **CLOSED in section 12**: copies now take a tenant mirror rate bucket (a quarter of `rate`) and a `maxInFlight` permit with half-free headroom, and the counters are exported | `fr17_mirror_copies_are_budgeted_per_tenant` (`ferrum-proxy` lib) |
| 8 | low | Gateway API retry uses `budgetPercent: 100` (budget effectively off), docs said retries stay bounded by it | **Documentation fixed** (configuration.md states the 4x amplification and that the backoff sleep holds the in-flight permit). Behaviour unchanged: it is the translation the conformance retry tests rely on. **CLOSED in section 12 (via section 10/12)**: the translation now uses `budgetPercent: 20` and `minRetriesPerSecond: 50` (the floor is what the conformance retry tests need), amplification at most 1.7x in the unit test | doc only (now `fr08_retry_amplification_is_bounded_under_a_failure_burst`) |
| 9 | low | `backendTimeoutMs` after response headers is enforced per read and at the next chunk; the 504 cannot change an already sent status | **Not changed, documented**: Pingora offers no hook to bound the total upstream body time after headers; the per-read timeout already equals the bound, so the overshoot is at most one read interval, and the cut is a reset. Conformance (`HTTPRouteBackendTimeout`) is unaffected | doc only |
| 10 | low | CORS preflight answered before route authentication and route-level rate limit | **By design, documented**: browsers send no credentials on a preflight; tenant admission and the tenant rate limit still run first, and the backend never sees the request | doc only |
| 11 | low | A tenant's `maxConnections` covers only its one capped dedicated listener | **Documented** (configuration.md): the cap is per listener; routing isolation on dedicated listeners is unaffected. **Partly CLOSED in section 12**: a tenant-wide `maxConnections` across dedicated listeners exists; Kubernetes delegated tenants on shared listeners still have none | doc only |
| 12 | low | Stale FR-16 evidence in this file; ineffective temporary cargo settings; extra reports | **Fixed**: FR-15/16/17 rows rewritten with the final numbers; the temporary `.cargo/config.toml` lines are the lead's to restore (they were never edited by this round; cargo ignores `feature-unification` on this stable toolchain, the disk saving came from `--all-features` discipline); the two review conformance reports (130219, 130354) were moved out of the repo | n/a |

### 11.2 Claims and re-verification

The fixes touched GRPCRoute lowering (finding 2/3) and mirror dispatch (7), both claimed features. They stay claimed because two consecutive full
default conformance runs passed again after the fixes (below). CORS, retry and backend timeout were not changed for platform routes.

### 11.3 Results on the final tree

| Check | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | **689 passed, 0 failed** (682 + 7 new regression tests) |
| Python suites with `target/debug/ferrum` | standalone, health, failure, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, helm_ack_policy: rc=0; `pingora_smoke.py` rc=0 with `target/debug/examples/pingora_spike` (not with `ferrum`) |
| Tenant and security suites | tenant_isolation 89, tenant_ssrf 39, tenant_security 87, tenant_pilot 37 all passed; `security_suite.py` passed 2 consecutive runs |
| k8s smoke (rebuilt image, controllers restarted) | `tests/k8s/run.sh` a-q `passed=136 failed=0` |
| Conformance run 1 | GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0 (`ferrum-20261205-132745.yaml`) |
| Conformance run 2 (consecutive) | identical counts (`ferrum-20261205-132935.yaml`) |

Reports `123920` (the pre-claim 24-feature baseline) and `125041`/`125216` (round-1 claim runs) are kept as history.

### 11.4 Not done (carried forward)

- CLOSED (section 10/12): `tenant_listener_smoke.py` (34 cases) drives real connections against capped dedicated listeners.
- (history) No end-to-end test drove connections against a capped dedicated listener when this was written.
- CLOSED (section 10/12): mirror counters are exported (`mirror_*_total`, `tenant_mirror_*_total`) and mirror copies are charged to the tenant rate and `maxInFlight` (history: they were not).
- PARTLY CLOSED (section 12): a tenant-wide `budgets.maxConnections` covers all of a tenant's dedicated listeners; delegated Kubernetes tenants on shared listeners remain unbounded by connections.
- Platform-authored CORS `*` with credentials is allowed (conformance requires it); tenants may not.
- `backendTimeoutMs` after headers is not a hard total bound (finding 9).
- CLOSED (section 12): Gateway API retry uses a 20% budget with a 50/s floor (finding 8).
- The whole list in section 5 still applies (soak, Linux/amd64, benchmarks, supply chain, TLSRoute/TCPRoute, BackendTLSPolicy, ListenerSet, regex matches).

### 11.5 Lead verification (independent re-run on the final tree)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 689 passed, 0 failed (53 suites) |
| Python suites (`target/debug/ferrum`) | standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, helm_ack_policy: rc=0; tenant_isolation 89, tenant_ssrf 39, tenant_security 87, tenant_pilot 37; `security_suite.py` 2 consecutive passes; `pingora_smoke.py` (pingora_spike) rc=0 |
| k8s smoke on the deployed image (built after the last source change, controllers restarted after the import) | `tests/k8s/run.sh` a-q `passed=136 failed=0` |
| Conformance, two more consecutive full runs | GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0; GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0 (`ferrum-20261205-134029.yaml`, `ferrum-20261205-134204.yaml`) |
| Claimed feature lists | `features.txt` = GatewayClass `status.supportedFeatures` = Helm `controller.supportedFeatures` (31 names) |

## 12. Round 3: gap-closing integration and independent-review fixes (2026-12-05)

### 12.1 What changed in this round

- Gateway API retry translation: `budgetPercent: 20` plus `minRetriesPerSecond: 50` (was `budgetPercent: 100`). Run 1 with floor 10 failed
  `HTTPRouteRetry` subtest 0 (each poll needs 2 retries at about 10 polls/s, more than floor 10 plus the 20% credit supplies); floor 50 fixed it.
  Nothing was un-claimed or weakened. Amplification stays at most 1.7x in `fr08_retry_amplification_is_bounded_under_a_failure_burst`.
- Tenant mirror admission: mirror copies are charged to the tenant (mirror slot, a quarter-of-`rate` bucket, a `maxInFlight` permit with half free afterwards); counters are exported.
- Tenant-wide `budgets.maxConnections` across a tenant's dedicated listeners; `TenantListeners::from_config` is wired in `run`; a reload that changes a tenant budget is refused as restart-required.
- `failure_smoke.py check_connection_limit` polls up to 3 s for the connection slot release (lane E found the flake, see 12.3).

### 12.2 Review-fix table (independent review of the integrated tree)

| # | Sev | Finding | Disposition | Regression test |
|---|---|---|---|---|
| 1 | medium | Floor bucket shared per upstream but rate read per route: a low-floor route clamped a high-floor route's tokens | **Fixed**: one bucket per distinct floor value (floor is validated 1..=100, so at most 100 buckets per upstream, bounded). A low floor can no longer shrink a high floor, a high floor cannot widen a low one. Bound is now the sum of the distinct floors | `fr08_retry_floor_buckets_are_independent_per_rate`; `retry_smoke.py` "a low floor on the same upstream does not shrink a high floor" (fails on the old code) |
| 2 | low | Budget spent and counted `allowed` before the backoff check, though the deadline could not fit the backoff | **Fixed**: `RequestContext::backoff_fits`; a retry that cannot fit its backoff is not charged and not counted. It still ends in the existing deadline 504 (no upstream contact, no amplification), so behaviour seen by clients is unchanged | `fr08_backoff_longer_than_deadline_does_not_spend_budget`; `v03_routes_smoke.py` (decision counter rises by exactly 1 for the t8 request, was 2) |
| 3 | low | New pool starts with a full floor bucket and zero credits; a settings change handed out a fresh burst | **Fixed for reloads**: `UpstreamPool::compile` carries the credits and the floor buckets over from the previous pool. A process restart still starts fresh (one second of each floor, at most 100 per distinct value); documented | `fr08_retry_budget_survives_a_pool_recompile` |
| 4 | low | Mirror rate token taken before the `maxInFlight` permit; `rate/4` floored to 1 so tenants with `rate` below 4 mirrored 100% to 200% of primaries | **Fixed**: the token is taken last (a refused copy never spends one); a tenant with `rate` below 4 samples one mirror candidate in four (at most 25%). Docs corrected. The `maxInFlight` 2 case leaves exactly half (one slot) for primaries, which is the stated rule | `fr17_mirror_low_rate_tenant_is_sampled_at_a_quarter`, `fr17_mirror_rate_token_is_not_spent_by_refused_copies` |
| 5 | low, PLAUSIBLE | Mirror copies hold tenant `in_flight` permits, inflating the in-flight gauge | **Not changed, documented**: below medium, and intended (a copy is real work on the tenant's capacity). The half-free rule keeps primary headroom, so it is a metrics semantic, not starvation. configuration.md now says so | doc only |
| 6 | low | ACCEPTANCE.md contradicted the new code | **Fixed**: FR-08/FR-17 rows, section 5, 11.1 rows 7/8/11 and 11.4 marked CLOSED or PARTLY CLOSED with pointers here; history kept | n/a |
| 7 | low | Stale integration-agent TODO text and line number in `tenant_listener.rs` module doc | **Fixed**: replaced by a description of the behaviour | n/a |
| 8 | low, PLAUSIBLE | `check_connection_limit` loosened | **Rejected**: not a weakening. It still asserts a 200 "limited" answer; lane E showed the slot release after the client closes is asynchronous (2 of 5 Linux arm64 runs reset the next connection), so the old immediate assert raced. Promptness of release is not a documented contract. Product code unchanged | the test itself (3 consecutive host passes, 6 PASS each) |
| 9 | low, PLAUSIBLE | New controller with an old data plane would be rejected (`deny_unknown_fields` on `minRetriesPerSecond`) | **Documented** (configuration.md upgrade note); not code-changed because the Helm chart rolls both from one image tag and the model is deliberately strict | doc only |
| 10 | low | Tenant `budgets.maxConnections` rejected for tenants without a dedicated listener, so k8s delegated tenants have no tenant-wide connection bound | **Documented, not fixable at this layer**: a connection on a shared listener cannot be attributed to a tenant before routing. Finding 11 of 11.1 is closed for standalone dedicated listeners only | existing config tests |

### 12.3 Lane E evidence (Linux arm64 and supply chain, tree 4ac177f)

- Linux arm64 (colima, native, kernel 6.8.0-117, rustc 1.98.1, Python 3.13.5, OpenSSL 3.5.10): fmt, clippy `-D warnings` and `cargo test --workspace --all-features --locked` (689 passed, 0 failed, 53 suites) passed; standalone and health smoke passed; the gate stopped at `failure_smoke.py check_connection_limit` (the test race above, 2 of 5 runs). The remaining suites were then run through `tests/linux/run.sh exec` and all passed (lifecycle, policy, retry, admin, otel, tls_sni, admin_hardening, tenant_isolation 89, tenant_ssrf 39, v03_routes, pingora, security_suite 17/17 x4, tenant_security 87 x2, pilot 37). `helm_ack_policy.py` printed no PASS lines on Linux (no helm); it passes on the host.
- The Linux gate was **not re-run after the test fix**; only the host run verifies it (3 consecutive passes).
- Supply chain: `cargo audit` 0 vulnerabilities, 3 allowed unmaintained warnings (chrono RUSTSEC-2026-0543, derivative RUSTSEC-2024-0388, unsafe-libyaml RUSTSEC-2024-0449, all only via pingora-core 0.9.1); `cargo deny --all-features check` advisories/bans/licenses/sources ok. Nothing new since section 3d.

### 12.4 Results on the final tree

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo test --workspace --all-features` | **702 passed, 0 failed** (697 + 5 new) |
| Python suites with `target/debug/ferrum` | standalone 3, health 9, failure 6, lifecycle 4, policy 10, retry 6, admin 14, admin_hardening 8, otel 7, tls_sni 13, v03_routes 24, tenant_isolation 90, tenant_ssrf 40 PASS; `tenant_listener_smoke.py` 34 cases, 3 consecutive passes; pingora_smoke (pingora_spike), helm_ack_policy ok; security_suite 18 PASS x2; tenant_security_suite 97 PASS; tenant_pilot 37 cases |
| k8s smoke (image rebuilt from this tree, controllers rolled) | `tests/k8s/run.sh` a-q `passed=136 failed=0` |
| Conformance run 1 / run 2 (consecutive) | both: GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0; supportedFeatures identical (31 claimed). Reports `ferrum-20261205-145909.yaml`, `ferrum-20261205-150044.yaml` (the only reports kept from this round) |

### 12.5 Not done (carried forward)

- CLOSED by the lead re-run (12.6): Linux arm64 gate on the final tree. amd64 still only via CI (never run).
- Kubernetes delegated tenants on shared listeners have no tenant-wide connection bound (cannot be attributed before routing).
- The retry floor bucket state is per pool generation across restarts (a restart gives one second of each floor).
- Mirror copies count in tenant in-flight metrics (finding 5, by design).
- The whole list in section 5 still applies (72 h soak, benchmarks, signing in CI, TLSRoute/TCPRoute, BackendTLSPolicy, ListenerSet, regex matches).

### 12.6 Lead verification (independent re-run on the final tree)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` (macOS arm64) | 702 passed, 0 failed (53 suites) |
| Python suites (macOS) | standalone 3, health 9, failure 6 (3 runs), lifecycle 4, policy 10, retry 6, admin 14, admin_hardening 8, otel 7, tls_sni 13, v03_routes 24, tenant_isolation 90, tenant_ssrf 40, tenant_listener_smoke 35 x3, security_suite 18 x2, tenant_security 97, tenant_pilot, pingora_smoke (pingora_spike), helm_ack_policy: all rc=0 |
| k8s smoke (image built after the last source change, controllers rolled after the import) | `tests/k8s/run.sh` a-q `passed=136 failed=0` |
| Conformance, two more consecutive full runs | GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0; GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0 (`ferrum-20261205-151104.yaml`, `ferrum-20261205-151240.yaml`) |
| Linux arm64 gate on this working tree (`tests/linux/run.sh gate arm64`, kernel 6.8.0-117, rustc 1.98.1) | `GATE-OK`: fmt, clippy, `cargo test` 702 passed / 0 failed, build, the gate's python suites, security_suite, pingora, v03_routes |
| Linux arm64, extra suites via `tests/linux/run.sh exec` | failure_smoke 6 PASS x3, tenant_listener_smoke 35 PASS x3, security_suite 18 PASS x3, tenant_isolation 90, tenant_ssrf 40, tenant_security 97, tenant_pilot, admin_hardening 8, retry 6: all rc=0; volumes/images removed afterwards (`run.sh clean`) |

## 13. Round 4: fuzzing campaign, local and Kubernetes scale evidence, F-031, review fixes (2026-12-05)

Everything in this section is single-host and INDICATIVE: a macOS laptop (Apple M4, 10 cores, 24 GiB) with a colima Linux VM (6 vCPU, 11.7 GiB, native arm64). The load generator,
gateway and upstream share that machine. These are not dedicated-host benchmarks, are not comparable with production, and no NGINX comparison was measured (NGINX was only the fixture upstream).

### 13.1 Fuzzing campaign (F-015, `docs/fuzzing.md`)

cargo-fuzz, libFuzzer with AddressSanitizer, 10 min per target (`-timeout=10`, 2048 MB rss limit), seeds in `fuzz/corpus/`, runner `tests/fuzz/run.sh`, native arm64 Linux container, nightly rustc 1.102.0 (2026-12-04).

| Target | Executions | Duration | Crashes / findings | Fixes |
|---|---:|---|---|---|
| `admin_body` | 1,038,897 | 600 s target (wall about 949-1044 s, see note) | 0 | none needed |
| `config_parse` | 329,392 | same | 0 | none needed |
| `gwapi_translate` | 182,349 | same | 0 | none needed |
| `host_authority` | 16,225,630 | 601 s | 0 | none needed |
| `jwt_verify` | 3,435,311 | 601 s | 0 | none needed (an earlier crash was a harness bug, fixed before the campaign) |
| `k8s_contract` | 1,961,380 | 601 s | 0 | none needed |
| `router_match` | 3,257,440 | 601 s | 0 | none needed |
| `tenant_slice` | 126,466 | 601 s | 0 | none needed |
| total | 26,556,865 | | 0 | no `f015_*` regression tests (nothing to reproduce) |

Caveats: zero findings means only about 10 minutes per target from seeds. The three slow-unit runs (`Slowest unit: 900 s`) are an unexplained anomaly (probably a VM clock stall, UNVERIFIED because `-timeout=10` should have flagged a real 900 s unit). The runner image is not pinned (floating base, nightly and cargo-fuzz), so the exact toolchain cannot be rebuilt; no dictionaries; the grown corpus is discarded; the harness was not mutation tested. Header handling and admin HTTP framing are not fuzz-reachable. Not run again after the F-031 change because transport.rs is not reachable from any target.

### 13.2 Local scale results versus each PRD target (`docs/benchmarks/local-scale.md`, commit 6fe9a74 plus F-031 for the re-measurement)

| PRD target | Result (indicative, 2 gateway cores) | Verdict | Caveats |
|---|---|---|---|
| 10k concurrent connections | 10,000 of 10,000 alive x3, 0 errors, RSS peak 244-245 MiB | MET (indicative) | ran with `FERRUM_HEADER_TIMEOUT_MS=120000` (pre-F-031 workaround) and was NOT re-run after the fix |
| 100k concurrent connections (stretch) | 100,000 of 100,000 held x3, 0 errors, RSS 2.2 GiB, about 200k gateway fds; 20k and 50k also held | MET (indicative) WITH the workaround only, ceiling not found; NOT held at default timeouts (section 14.6) | same workaround, re-run in round 5 review on the integrated binary (3 of 3 held); needs ulimit above about 200k and one listener port per 30k connections; not tested above 100k (superseded in round 6: about 1.0 fd per client connection since F-040, section 15.6) |
| Idle RSS <= 50 MiB | 22.4 MiB minimal (26.2 MiB with 1000 routes), 3 starts | MET | after 33 applies of 1000 routes RSS was 57-78 MiB: retention versus leak is undetermined |
| Config apply p99 <= 1 s at 1k routes | admin PUT p99 (= max, n=30) 28.7-32.1 ms; file rename + SIGHUP 29.9-31.5 ms; 180 applies, 0 failures | MET (indicative) | standalone only, excludes distribution; on Kubernetes the end-to-end figure is 21 s and the data-plane share is not separable (13.3) |
| Error rate < 0.1% | PRE-FIX: 0.0105-0.0134% in the plain 300 s runs but 0.11-0.25% in the TLS sweep (target not met at default config). POST-FIX (3 x 300 s, 2000 rps, 200 conns, default timeouts): 0 lost requests of 600,779 each; sweep 0 errors in all 10 steps | MET (indicative) after F-031 | the earlier MET claim excluded about 6k idle gateway closes per run; those were part of bug F-031. About 579 per run of deliberate recycling after 1000 requests per connection remain (not errors, no request lost). Sweep post-fix is 1 repetition |
| p99 <= 1.10x NGINX, throughput >= 0.90x, CPU/req <= 1.10x | not measured | NOT MEASURED | no identically configured NGINX proxy was run |
| 72 h soak, no monotonic memory growth | not run | NOT MEASURED | needs a dedicated host and 72 h |
| Dedicated Linux hosts | laptop plus VM | NOT MEASURED | generator, gateway and upstream share one machine |

Latency: the reported p50/p99 (about 2 ms p99 at every level) sit on the load generator's own timer floor (dispatch-lag p99 about 1.5 ms), so they do not describe gateway latency and level-to-level differences are not interpretable.
The TLS "saturates between 24k and 32k" statement in the first write-up was withdrawn: those steps were flagged generator-limited. Rate sweep (post-fix, 1 run, 30 s steps): offered 1k-12k rps all achieved within 0.1%, 0 errors; gateway CPU about 183 down to 50 us/req (TLS off) and 215 down to 54 us/req (TLS on). Commands and raw JSON: `docs/benchmarks/local-scale.md`, `docs/benchmarks/results/local-scale/` (pre-fix) and `results/local-scale-postfix/`.

### 13.3 Kubernetes scale and churn soak (`docs/benchmarks/k8s-scale.md`, k3d 1 server + 2 agents in colima)

| Item | Result | Caveat |
|---|---|---|
| 1000 HTTPRoutes (2000 compiled routes) | `kubectl apply` 19.3 s, all Accepted+ResolvedRefs 21.1 s, last route serving 21.5 s; 4000 routes: 42 s | API-server dominated; the 1 s apply target is NOT demonstrated end to end; 24 of 26 controller reconciles in the burst were <= 1 s, 2 were 1-5 s |
| Route cap | 5000 HTTPRoutes (10,000 compiled) Programmed; 5001 NACKed ("expected at most 10000 routes"), last good revision kept, self-recovered about 35 s after removal | round 4 behaviour, SUPERSEDED by F-032 (section 14): the cap used to NACK the whole Gateway; the Secret byte cap (1,000,000 B) was not reached for this route shape and was not exercised for heavier shapes |
| Memory | data plane 68 Mi at 1000 routes, 248 Mi at 5000; controller leader 142 Mi at 5000, 230 Mi retained at 1100 after shrinking | round 4 numbers; root cause found and fixed in round 5 (F-033, `docs/benchmarks/memory.md`, section 14) |
| Controller OOM | both replicas OOMKilled at the old 256Mi limit during the 5k-8k phases | round 4: mitigated by 128Mi / 1Gi (a guess). SUPERSEDED in round 5 (section 14): jemalloc + F-033 fixes, chart now request 256Mi (192Mi when validated, raised in review) / limit 512Mi, validated at the 10,000-compiled-route step |
| 1 h churn soak (10 changes/s, 36,001 changes, 1100 routes) | 0 API errors, 9509 reconciles with 0 errors, 7562 Secret revisions, 0 NACKs, 0 restarts; 17,751 OK and 4 x 503 (harness warm-up artifact, first 3 s); controller 230-231 Mi flat, data plane VmRSS flat after the first 12 min | control-plane stability only: the endpoint set can never contain a dead address by construction, traffic is one sequential curl loop at about 4.85 req/s that only checks for 200, convergence delay was not measured, the soak began at the memory high-water mark, and the reload counter (8302) is cumulative since pod start |

### 13.4 F-031 (found by the scale lane)

The custom accept loop (`crates/ferrum-proxy/src/transport.rs`) never set Pingora's socket digest, so `Session::client_addr()` was `None` on the real data path. Effects: every keep-alive connection was closed at `FERRUM_HEADER_TIMEOUT_MS`
(per-connection accounting never saw a request), and `clientIp` rate limiting and any per-IP policy shared one bucket across all clients. Fix: the digest is set with the accepted peer before the TLS handshake. Evidence after the fix: the 3 x 300 s error runs above, plus `security_suite.py` `f031_keepalive_survives_header_budget`.

### 13.5 Review-fix table (independent review of the round-4 tree)

| Finding | Severity | Disposition |
|---|---|---|
| TLS saturation conclusion rested on generator-limited steps | medium | Fixed (docs): conclusion withdrawn, flags quoted, only "0 errors up to 24k/32k offered" kept |
| Error-rate MET verdict unsupported by its own data; idle drops excluded and unexplained | medium | Fixed: error and sweep runs RE-MEASURED after F-031 (0 errors, default timeouts, 3 x 300 s plus a sweep); verdict split into pre-fix NOT MET and post-fix MET (indicative); the residual idle drops are explained by `keepalive_request_limit = 1000` (`crates/ferrum-proxy/src/lib.rs:1665`) |
| Latencies dominated by generator dispatch lag | low | Fixed (docs): generator floor section added; gateway-added latency stated only as the difference against the direct baseline, with the caveat |
| ACCEPTANCE stale (10k, fuzzing, links), k8s-scale says no product edits | low | Fixed: sections 5, 2 (FR-07), the header and this section updated; k8s-scale.md now records the chart change |
| F-031 had no Rust test; clientIp test SKIPs on macOS; TLS path not covered | medium | Fixed: `transport::tests::f031_plain_accept_records_peer_in_socket_digest` and `f031_tls_accept_records_peer_in_socket_digest` (real accept loop, real TLS handshake with a self-signed certificate, assert the application sees the client address). Verified to FAIL when the `set_socket_digest` call is removed. These run in `cargo test` on macOS. The Python clientIp case still SKIPs on macOS (needs 127.0.0.2) and has not been run on Linux in this round |
| Churn soak cannot detect stale endpoints; closed-loop 5 req/s; reload counter cumulative | medium | Fixed (docs): limits stated in k8s-scale.md and 13.3; the 7562 soak revisions are separated from the cumulative counter. No change to the soak itself (a correctness-checking churn soak is listed under not done) |
| "1 MiB Secret limit not binding" claim is shape-specific; real cap is 1,000,000 B; cap blast radius | low | Fixed (docs): claim restated, blast radius documented |
| Fuzz reproducibility and the slow-unit stall | low (PLAUSIBLE) | Partly accepted: both limits documented in `docs/fuzzing.md`. Not changed: pinning the runner needs a toolchain digest that cannot be verified retroactively, and a 10-minute-per-target campaign is by nature not exhaustive; a claim is not made beyond that |
| Controller 1Gi limit not derived or validated at the cap | low | Accepted as a documented mitigation; not validated at 10,000 routes (needs a long cluster run), see not done |

### 13.6 Results on the final tree

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | 704 passed, 0 failed, 53 suites (702 plus the two F-031 tests) |
| Python suites against `target/debug/ferrum` | all rc=0: standalone 3, health 9, failure 6, lifecycle 4, policy 10, admin 14, admin_hardening 8, otel 7, retry 6, tls_sni 13, v03_routes 24, tenant_isolation 90, tenant_ssrf 40, tenant_listener 35, helm_ack_policy, security_suite 19 PASS + 1 SKIP (clientIp, macOS), tenant_security 97, tenant_pilot 37 |
| Product binary | unchanged by this round (the F-031 fix was already in the image built before; this round adds only `#[cfg(test)]` code and a dev-dependency), so the image was not rebuilt, and k8s smoke a-q (136/0 on the F-031 image) and the two conformance runs (HTTP Core 40/0/0 + Extended 33/0/0, GRPC Core 17/0/0 + Extended 2/0/0; reports `ferrum-20261205-212300.yaml`, `ferrum-20261205-212435.yaml`) from the previous round stand |
| Post-fix scale re-measurement | 3 x 300 s errors and 1 sweep, image `ferrum-gateway:dev` (sha256 `06f7f1c0...`), binary `b64943c4...`; resources removed afterwards |

### 13.7 Not done (carried forward)

- 72 h soak, dedicated-host runs, NGINX-relative measurements, amd64 runs.
- Connection levels after F-031 (round 5 review, section 14.6): 10k, 20k and 50k hold at default timeouts every time; 100k holds with `--long-timeouts` (3 of 3) but NOT at default timeouts (2 of 12 runs, cause undetermined); no connection ceiling above 100k. (Superseded in round 6, section 15: one fd per client connection, F-040; pool default 1024, F-041.) The 2 fds per client connection and the upstream pool bound are ANSWERED (connection-killer `dup`, pool of 128 idle per listener; reproducible with `tests/scale/fd_pairing.py`, section 14.6); no per-upstream cap exists, none was added.
- (answered in round 5, section 14) RSS after repeated applies, controller/data-plane memory at 5k routes and the chart limit: see `docs/benchmarks/memory.md`.
- (answered in round 5, section 14.7) A churn soak that verifies endpoint correctness and convergence time under concurrent load: 60 minutes, PASS (with a documented blind spot for kill-type staleness); the Secret-size-bound test with a heavy route shape was run in round 5 (memory.md); the route-cap blast radius was changed in round 5 (F-032, section 14).
- fd exhaustion reaching clients as HTTP 400 (round 5: NOT reproduced, F-034, section 14). The Python `f031_client_ip_is_per_connection` now passes on Linux (13.8) but was not run against the pre-fix binary there (the Rust F-031 tests were).
- Fuzzing: longer runs (hours per target), dictionaries, pinned runner toolchain, mutation testing of the harness.
- The sweep re-measurement was one repetition, 30 s steps, not the TDD section 16 protocol (60 s warmup, 180 s windows, 5 repetitions); still not run (the harness supports `--protocol tdd16`, a quiet host is needed).

### 13.8 Lead verification (re-run by the lead on the final tree, 2026-12-05)

| Check | Result |
|---|---|
| Host gate | `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` clean; `cargo test --workspace --all-features --locked` 704 passed, 0 failed (53 suites) |
| F-031 Rust tests mutation check | with `stream.set_socket_digest(digest)` replaced by a no-op, both `transport::tests::f031_*` FAIL (2 failed); restored, both pass |
| Python suites (macOS, `target/debug/ferrum`) | all rc=0: standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, tenant_isolation (89), tenant_ssrf (39), tenant_listener (34), pingora_smoke, helm_ack_policy, security_suite (f031 keep-alive PASS, clientIp SKIP: no 127.0.0.2 on macOS), tenant_security (96), tenant_pilot (37) |
| Image | `tests/conformance/build-images.sh --only ferrum` rebuilt from the final tree: the release `ferrum` and `ferrum-controller` layers were byte-identical (cached) to the F-031 image, image `sha256:44ee28b9...` (manifest-list id; the post-fix benchmark quoted the `06f7f1c0...` id of the same 21:15 build). Its `/usr/local/bin/ferrum` sha256 is `b64943c4...`, the binary the post-fix scale runs in 13.2 measured. This confirms the Fix round changed only test code |
| Kubernetes | `tests/conformance/install.sh` (controller now request 128Mi / limit 1Gi), controllers rolled, `tests/k8s/run.sh` a-q `passed=136 failed=0` |
| Conformance | two consecutive full runs, both rc 0: GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0 (`ferrum-20261205-220707.yaml`, `ferrum-20261205-220838.yaml`) |
| Linux arm64 (native container) | first gate run failed once in `failure_smoke.py` `check_connection_limit` ("the held request never acquired the connection slot"); 6 of 6 standalone re-runs passed. Cause: a test race, not a product defect. `wait_for_listener` opens and closes a probe connection, and with `maxConnections: 1` that probe holds the only slot until the gateway sees the close. A held request sent in that window is correctly refused. The test now retries the held request (only on a refusal: ConnectionError or 503) for up to 5 s before asserting. The cap assertion (an extra connection is refused while the slot is held) and the slot-release assertion are unchanged. After the fix: full gate `GATE-OK`, 704 passed, 0 failed, including `PASS f031 clientIp rate limit buckets each source address separately` (first run of that case anywhere); then failure_smoke, tenant_isolation (89), tenant_ssrf (39), tenant_listener (34), security_suite and tenant_security (96) 3 of 3 runs each, tenant_pilot (37) once |
| Repository hygiene | the Integrate step had deleted 26 committed conformance reports that ACCEPTANCE, ROADMAP and `features*.txt` still cite as evidence; they were restored. The four new reports of this round (`212300`, `212435` from the Integrate step, `220707`, `220838` from this verification) are added. `.cargo/config.toml` unchanged |

## 14. Round 5: route overflow (F-032), memory (F-033), descriptor exhaustion (F-034), harnesses (2026-12-06)

All measurements are INDICATIVE: one macOS laptop (Apple M4), colima Linux VM with 6 vCPU, native arm64; generator, gateway, upstream and k3d share it. No dedicated-host and no NGINX-relative claim.

### 14.1 Defects and changes

| Id | Finding | Fix / status | Tests |
|---|---|---|---|
| F-032 | More than 10,000 compiled routes (or a Secret above 1,000,000 B) NACKed the whole Gateway, so one extra HTTPRoute froze all updates | oldest-first (creationTimestamp, then namespace/name) prefix is published; the rest get `Accepted=False` / `RouteLimitExceeded`; `Programmed` message carries a WARNING; new gauge `ferrum_controller_routes_excluded`. `crates/ferrum-controller/src/reconcile.rs` (`cap_route_count`, `cap_secret_bytes`), `health.rs` | `f032_*` in reconcile.rs (6) and `f032_routes_excluded_gauge_...` in health.rs; cluster check in 14.3 |
| F-033 | Memory retention: controller leader 419 MiB and data plane 268 MiB at the 10,000-compiled-route cap (glibc arenas, informer `managedFields`, status-writer cache of whole responses, 5 dead proxy Snapshots kept) | jemalloc allocator on Linux (`tikv-jemallocator`, passes `cargo deny`), `strip_managed_fields` (stores.rs), `slim_response` (status.rs), proxy snapshot history 5 to 0 (`PROXY_SNAPSHOT_HISTORY`, ferrum-proxy lib.rs); chart controller request 256Mi (validated at 192Mi, raised in review, section 14.5) / limit 512Mi | `f033_*` in stores.rs, status.rs, ferrum-proxy lib.rs |
| F-034 | EMFILE on upstream connect was charged to the endpoint (passive health ejection, circuit breaker open, 502 then 503); accept errors were invisible (flat 50 ms sleep, silent `dup()` failure) | local resource errors are 503 `error_class=internal`, neutral breaker verdict, no health charge, no retry; accept backoff 5 ms doubling to 250 ms; new counters `upstream_local_errors_total`, `accept_errors_total`. The round-4 HTTP 400 was NOT reproduced under fd exhaustion (about a dozen runs); it is explained by F-035 below | `f034_local_resource_exhaustion_is_not_an_endpoint_fault`; `tests/security/fd_exhaustion_smoke.py` (fails on the old code, added to the Linux gate) |
| F-035 (lead verification) | A client that hung up while the upstream was still answering was logged and counted as HTTP 400 `error_class=client`: `fail_to_proxy` mapped every downstream-source error to 400 and wrote it into the dead socket (Pingora's default answers nothing for `ConnectionClosed`/`ReadError`/`WriteError`). This is the round-4 "400 under fd exhaustion" (clients had given up) and the `status 400` lines of the failed 100k runs | `failure_status()` in `crates/ferrum-proxy/src/lib.rs`: those three downstream errors get no response (`status_class="none"`, `error_class=cancelled`); genuine downstream protocol errors keep 400 | `f035_dead_client_connection_gets_no_status`; `failure_smoke.py` `check_client_abort` (reproduced `status_class="4xx"` before the fix; both tests fail with the old arm) |

Integration notes: lane P and lane B both used F-032 in round 5; the descriptor work was renamed F-034 (tests, comments, `docs/benchmarks/local-scale.md`). A flake was hardened: `fr15.rs` `websocket_echo_binary_large_ping_and_close` read the backend handshake counter right after the upgrade and failed once under load (0 versus 1); it now waits up to 2 s for the counter (the assertion is unchanged). The `f032_secret_byte_cap_*` test depended on the zlib backend selected by feature unification (passed per crate, failed in the workspace run, all 12 objects fit); the objects are now 400 KB so the cap binds under any backend.

### 14.2 Gate on the integrated tree

| Check | Result |
|---|---|
| fmt, `clippy --workspace --all-targets --all-features --locked -D warnings`, `cargo deny --all-features check` | clean / ok (advisories, bans, licenses, sources) |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 716 passed, 0 failed |
| Python suites (macOS, `target/debug/ferrum`) | all rc=0: standalone, health, failure, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, tenant_isolation, tenant_ssrf, tenant_listener, helm_ack_policy, pingora_smoke, security_suite, tenant_security (96), fd_exhaustion_smoke, tenant_pilot (37) |
| Image | rebuilt with `build-images.sh --only ferrum` (`ferrum-gateway:dev`, docker id `sha256:5a5fd6d13cd1...`), `install.sh`, controllers rolled (`rollout restart`, 2/2 Running) |
| k8s smoke | `tests/k8s/run.sh a-q`: `passed=136 failed=0` |
| Conformance | two consecutive full runs, both rc 0: GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0, GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0; reports `tests/conformance/reports/v1.7.0/ferrum-20261206-094222.yaml` and `ferrum-20261206-094457.yaml` (added) |

### 14.3 Cluster checks of the round-5 behaviour

Details and tables: `docs/benchmarks/k8s-scale.md` "Round 5"; raw `docs/benchmarks/results/round5-overflow/events.jsonl`; script `tests/scale/mem/k8s_overflow.sh`.

- Overflow: at 5000 HTTPRoutes (10,000 compiled) adding one newest route excluded only that route (Accepted=False / RouteLimitExceeded in 2 s, 404 on its host), `Programmed` stayed True with the WARNING, the metric went 0 to 1; scaling a backend 1 to 2 replicas still reached the data plane on an included route (4 s); with a second overflow route, deleting an older route readmitted the first (oldest-first); deleting both extras restored metric 0 and the plain Programmed message.
- Memory at the chart limits (request 192Mi / limit 512Mi) at the 5000-route step: leader VmRSS 215.6 MiB, VmHWM 276.0 MiB (298.4 MiB after the overflow steps), follower 58 MiB, data plane 65 MiB RSS / 189 MiB peak; 0 restarts, no OOMKilled. One run here; four 5000-to-1000 cycles are in `docs/benchmarks/memory.md`. The 512Mi limit assumes the jemalloc build.
- Cleanup: namespace `ferrum-scale` deleted and awaited; the cluster holds only `ferrum-system` and `ferrum-conformance`.

### 14.4 Not done

- Multi-hour soak at the cap and the TDD section 16 sweep (`--protocol tdd16`) are for a quiet host. (The 60-minute endpoint-correctness run was completed after this list was first written: section 14.7. The 100k connection re-run was done in review: section 14.6, with a negative result at default timeouts.)
- The data plane has no memory request or limit in the chart (pod template unchanged).
- Possible controller transient cost (reconcile.rs: `serde_json::to_value(&*route)` per status pass, O(n^2) `outcome_routes.iter().find`) was read from code, not profiled; leader peak 252-298 MiB remains.
- Delete-and-recreate of a route at the cap changes its creationTimestamp without changing the compiled config; the order changes only when the digest also changes (not handled). Same-second ties (review, section 14.5): `creationTimestamp` has one-second resolution and ties sort by namespace/name, so a new route can displace an established boundary route created in the same second; the cap runs before invalid-route filtering, so invalid routes inside the kept prefix use slots until the digest changes. Both documented, not changed.
- The round-4 HTTP 400 under fd exhaustion is unexplained; the 2 fds per client connection (connection killer `dup`) remained at that point (fixed in round 6, F-040); HTTP/2 and TLS-upstream pools were not investigated.
- Not run on Linux arm64 in this round: the `tests/linux/run.sh gate` (the new fd smoke step was verified natively on macOS and by lane P on Linux).

### 14.5 Independent review of the round-5 tree: findings and disposition

Eight findings (1 high, 3 medium, 4 low). All were verified against the tree and the raw data before acting. No product behaviour changed in this review round (only the chart request, harness scripts and docs; one comment in `reconcile.rs`), so the image was not rebuilt and conformance was not re-run; see 14.8 for what was re-run.

| # | Sev | Finding | Verified | Disposition |
|---|---|---|---|---|
| 1 | high | Three untracked 100k runs at default timeouts FAILED and no doc mentioned them (docs said 100k MET, 400 not reproduced) | yes: `results/local-scale-r5/conns{1,2,3}` held 10k/20k/50k, 100k not held (66-69k established, 0 alive, error 0.73-0.998, 504s, generator lag up to 6 s) | Disclosed in `local-scale.md` ("Review: 100k connections at default timeouts") and here (14.6). Re-run 12 times on the integrated binary: 100k holds with `--long-timeouts` (3 of 3), NOT at default timeouts (2 of 12 in all). Verdict changed from "MET" to "MET only with the workaround". Cause undetermined (hypotheses written as such). `--touch-idle` default left at 10 s: no value was shown reliable. The `status 400 / error_class client` log lines in conns1/conns2 are the gateway's own log of requests whose client had left (generator `error_status` is empty): a candidate, unproven, explanation of the round-4 "400" |
| 2 | med | ACCEPTANCE 14.4 and 13.7 said the 60 min churn run was not done; a completed PASS run existed | yes | 13.7 and 14.4 corrected, ROADMAP F-014 row and README updated, result summarised in 14.7 |
| 3 | med | The fd table (31/831/832/820/158) had no script, command or raw file | yes | New `tests/scale/fd_pairing.py` + raw `docs/benchmarks/results/local-scale-r5/fd_pairing.json`; table in `local-scale.md` replaced with the committed run (827 fds with 400 idle clients = 2.00 per connection, 0 extra upstream connections for 1600 sequential requests, 399 for a 400-request burst, 154 fds = 26 + 128 idle pooled afterwards). The script's own development showed two traps (nofile 1024 caused EMFILE, a two-write upstream added 40 ms per request via Nagle and delayed ACK); both are fixed and recorded |
| 4 | med (plausible) | A kill-type stale address (removed from the slice AND pod dead) would be masked by gateway retries and not fail the churn verdict | accepted by reading: dead addresses refuse or time out and connect errors are retried on another endpoint, so the client sees a 200; the gateway's endpoint view is never queried; the reviewer's mutation shows only still-serving removals are caught | Not fixable in the harness alone (needs a gateway-side per-endpoint signal the product does not export). Documented as a blind spot in `k8s-churn-verify.md` section 7 and in `results.json` notes; stays in the not-done list |
| 5 | low | Same-second `creationTimestamp` ties sort by namespace/name, so a new route can evict an established boundary route; the "never evicts" claim only holds across seconds | yes (`publication_order`, creationTimestamp has 1 s resolution) | Claim corrected in `k8s-scale.md`, `v0.3-kubernetes-design.md` and the code comment; behaviour not changed (any tie-break by name has this property; a stable fix needs the previously published set as input, a design change) |
| 6 | low | The route cap runs before `filter_invalid_routes`, so invalid routes inside the kept prefix use slots until the digest changes | yes (`reconcile.rs` lines 873-874) | Documented in 14.4, not changed (capacity under-use only, no safety effect) |
| 7 | low | Chart derivation inconsistent with the data: request 192Mi below observed steady 207-216 MiB, limit headroom 1.7x not 2x over the 298 MiB peak | yes | Request raised to 256Mi, comment re-derived with all observed numbers, `memory.md`, `k8s-scale.md`, ROADMAP updated. The 512Mi limit validation was run with a 192Mi request and was not repeated (a request does not change memory behaviour); installed on the cluster afterwards, controllers rolled, smoke re-run (14.8) |
| 8 | low | Negative latency and schedule lag in the churn data: cause "not investigated", but visible in the code (wall clock) | yes, and measured: 10 of 540,000 rows with latency -99 to -116 ms at 10 offsets with the same sub-second phase, 1334 rows near t=1192 s with lag -107 to -121 ms: wall-clock steps of about 0.1 s | `churn_verify.py` now stamps everything with a wall-clock-anchored monotonic clock `now()`. A dry run of the new script (90 s, 9000 requests, PASS, 0 negative values, namespace deleted) is in `k8s-churn-verify.md` section 9. The 60 min run used the old script (sha in its doc) and was not repeated; its delay figures carry about 0.1 s of clock-step uncertainty, irrelevant against the 5 s bar |

### 14.6 Post-F-031 scale re-run versus the PRD targets, fd and pool answers (INDICATIVE: macOS M4 laptop, colima 6 vCPU VM, native arm64; gateway 2 cores, generator 2 cores, upstream, all on the one host)

| PRD target | Round-5 result | Verdict |
|---|---|---|
| 10k, 20k, 50k concurrent connections | default timeouts, post-F-031: held with 0 errors in every run (5 full runs: 3 earlier, 2 in review; RSS 244-279 MiB, 464-530 MiB, 1.1-1.34 GiB) | MET (indicative) |
| 100k concurrent connections (stretch) | `--long-timeouts`: held 3 of 3 on the integrated binary (2.54 GiB RSS, 0 errors) after 3 of 3 in round 4. Default timeouts: held 2 of 12 runs; failures are either idle drops by the generator's toucher (`conn_dropped_idle`, a harness limit) or, at the default 10 s touch, total collapse with 504s and the 2 gateway cores saturated during the ramp (0 of 100,000 alive at the end). Raw: `results/local-scale-r5/` and `followup/` | MET only with the workaround; NOT demonstrated at default configuration in round 5 (superseded: round 6 found the cause and held 3 of 3, section 15.6, which is still not a demonstrated rate) |
| Error rate < 0.1% | `errors1-3` (2000 rps, 200 connections, 300 s, default timeouts, post-F-031): 589,998 ok, 0 errors in each of 3 runs | MET (indicative) |
| Sweep, TDD section 16 protocol | Final binary (14.10): 7 rates x TLS off/on, 10 s warmup, 60 s windows, 3 repetitions, 0 errors in all 42 runs; p99 1.9-2.6 ms up to 16k rps (TLS off) and 8k rps (TLS on) against a 1.3-1.9 ms generator floor; higher steps generator-limited. Not the full tdd16 timing (60 s warmup, 180 s windows, 5 repetitions) | MEASURED with shorter timing (indicative); tdd16 timing NOT run |
| NGINX-relative, dedicated host, 72 h | not run | NOT MEASURED |

Descriptors and pool (F-034 follow-up, now reproducible: `tests/scale/fd_pairing.py`, raw `results/local-scale-r5/fd_pairing.json`): 2.00 fds per client connection are the connection killer's `dup`, not upstream pairing; the upstream pool is shared across client connections (0 extra connections for 1600 sequential requests over 400 clients); the idle pool is capped at 128 per listener (154 fds = 26 + 128 after the clients left); there is no gateway-side idle timeout and no per-upstream cap on in-use connections (bounded by `limits.maxInFlight`). No knob was added.

### 14.7 Endpoint-correctness churn soak (`docs/benchmarks/k8s-churn-verify.md`, raw `docs/benchmarks/results/k8s-churn-verify/`; INDICATIVE, one run, one seed, one data-plane replica)

60 minutes (2026-12-06 09:57 to 10:57), 100 routes over 4 Services (static, scaled 2-6 pods, readiness toggled, selector-less ghost slice with removed-then-killed addresses), 1,198 churn actions (0 failed), 150 req/s open loop over 24 keep-alive connections, image `ferrum-gateway:dev` of the round-5 tree. 540,000 requests: 539,009 valid, 991 stale-endpoint responses (all younger than 0.5 s, max 0.230 s), 0 requests sent 5 s or more after a backend left the set, 0 from a never-valid backend, 0 errors of any kind. Removal convergence n=807: p50 0.068 s, p99 0.148 s, max 0.230 s; addition first-seen n=804: p50 0.168 s, p99 0.402 s, max 0.573 s. All 10 checks pass against the 5 s design target (about 20x margin). 0 restarts, no NACKs; leader RSS 82.6-90.5 MiB, data plane 32.9-36.5 MiB (+2.5 MiB over the hour, not a leak claim). Caveats: wall-clock steps of about 0.1 s in the data (finding 8, harness fixed afterwards), kill-type staleness is not detectable by the verdict (finding 4), the 0.1% and 1% error bars were never exercised, one hour proves nothing about days.

### 14.8 Results on the final tree (review round)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `cargo deny --all-features check` | clean, clean, advisories/bans/licenses/sources ok |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 716 passed, 0 failed (53 suites); after the comment-only change in `reconcile.rs`: `cargo test -p ferrum-controller` 126 passed, clippy clean |
| Python suites (macOS, `target/debug/ferrum`) | all rc=0: standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, tenant_isolation, tenant_ssrf, tenant_listener, helm_ack_policy, pingora_smoke, security_suite (ALL SECURITY CASES PASSED), tenant_security_suite (96), fd_exhaustion_smoke (PASS f034), tenant_pilot (37) |
| Chart | `helm template` renders request 50m/256Mi, limit 512Mi; `tests/conformance/install.sh` applied, both controllers rolled and Running, 0 restarts |
| k8s smoke | `tests/k8s/run.sh` (all scenarios a-q) after the chart install: `passed=137 failed=0` (round-5 gate recorded 136; the runner's own count, the extra check was not traced) |
| Conformance | not re-run in this round: no product code or Gateway API behaviour changed since the two consecutive runs of 14.2 (Core 40/0/0, Extended 33/0/0, GRPC Core 17/0/0, Extended 2/0/0; reports `ferrum-20261206-094222.yaml`, `ferrum-20261206-094457.yaml`). The only Rust edit is a doc comment |
| Repository hygiene | no `D` entries in `git status`; no conformance report deleted; `.cargo/config.toml` and `rust-toolchain.toml` untouched |

### 14.9 Not done (after the review round)

- 100k connections at default gateway timeouts: (round 6, section 15: cause found, upstream connect churn F-041; held 3 of 3 on shared hosts, not demonstrated as a rate; the profile and generator fix requested here were done); the TDD section 16 sweep; multi-hour soaks; amd64; dedicated hosts; NGINX-relative runs.
- Kill-type stale-endpoint detection in the churn harness (needs a gateway-side per-endpoint signal); the 60 min churn run was not repeated with the monotonic-clock harness; 0.1% and 1% error bars unexercised.
- Same-second `creationTimestamp` tie-break and cap-before-invalid-filter capacity edge at the route cap; delete-and-recreate at the cap (all documented in 14.4 and 14.5).
- Controller reconcile hot spots (`serde_json::to_value` per status pass, O(n^2) outcome find) unprofiled; data plane has no memory request/limit in the chart; the 256Mi request was not re-measured at the cap (the 512Mi limit was validated at a 192Mi request).
- The round-4 HTTP 400: explained and fixed in lead verification (F-035, 14.10); not re-run under fd exhaustion itself.
- `tests/linux/run.sh gate` (Linux container): re-run by the lead on the final tree, `GATE-OK` (14.10).

### 14.10 Lead verification (re-run by the lead on the final tree, 2026-12-06)

One product change was made during lead verification: F-035 (14.1), found while reading the failed 100k runs. Everything below ran on the tree that includes it.

| Check | Result |
|---|---|
| Host gate (macOS): `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `cargo test --workspace --all-features --locked --no-fail-fast`, `cargo deny --all-features check` | clean, clean, **717 passed / 0 failed** (53 suites), advisories/bans/licenses/sources ok |
| F-035 mutation check | with the old 400 arm restored, `f035_dead_client_connection_gets_no_status` fails and `check_client_abort` fails with `status_class="4xx"`; with the fix both pass |
| Python suites (macOS, `target/debug/ferrum`) | all rc=0: standalone 3, health 9, failure 7, lifecycle 4, policy 9, retry 6, admin 13, admin_hardening 7, otel 6, tls_sni 12, v03_routes 23, tenant_isolation 89, tenant_ssrf 39, tenant_listener 34, pingora_smoke 7, helm_ack_policy ok, security_suite 18, tenant_security 96, fd_exhaustion_smoke, tenant_pilot 37 |
| Image | rebuilt (`build-images.sh --only ferrum`), binary sha256 `73d6ceaea3247b8b8d6e9d9d546d3dc61624aa75ddc7a13a7381e0a66c287253`; `install.sh` (chart request 256Mi / limit 512Mi), controllers rolled 2/2 |
| k8s smoke | `tests/k8s/run.sh` a-q: `passed=136 failed=0` |
| Conformance | two consecutive full runs on that image, both rc 0: GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0, GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0; reports `ferrum-20261206-125333.yaml`, `ferrum-20261206-125504.yaml` (added; no report deleted) |
| Local scale on the final binary (same sha256, quiet host; `docs/benchmarks/local-scale.md` "Round 5 final binary", raw `results/local-scale-r5/final/`) | sweep 7 rates x TLS off/on x 3 repetitions, 60 s windows: 0 errors in all 42 runs, p99 1.9-2.6 ms up to 16k rps (off) / 8k rps (on), above that generator-limited; connections at default timeouts: 10k / 20k / 50k held 3 of 3, 0 errors, peak RSS 279-281 / 528-530 / 1294-1315 MiB; errors run 2000 rps x 300 s: 590,000 ok, 0 errors |
| Linux arm64 gate (`tests/linux/run.sh gate arm64`) | `GATE-OK`, `cargo test` 717 passed / 0 failed |
| Linux arm64 extra suites x3 (`tests/linux/run.sh exec`) | failure_smoke 7 PASS, tenant_isolation 89, tenant_ssrf 39, tenant_listener 34, security_suite 19 PASS (includes the F-031 clientIp case, which needs 127.0.0.2), tenant_security 96, fd_exhaustion_smoke PASS f034: all rc=0 in each of 3 runs; tenant_pilot 37 |
| Repository hygiene | no `D` entries in `git status`; `.cargo/config.toml` unchanged; all earlier conformance reports kept |

Doc corrections made while checking numbers against raw files: the 10k/20k/50k RSS ranges are now quoted from the final-binary files (VmHWM), the verdict table in `local-scale.md` cites the final-binary runs, and the round-4 400 text points to F-035.

(Round 6, section 15, addressed or re-scoped: sticky admission and filter-before-cap F-036, hot spots profiled, kill-type signal F-037 with a cluster negative control, data-plane resources F-039, one fd per connection F-040; the 100k cause was found (F-041) and 100k held 3 of 3 on shared hosts, which is not a rate and not a demonstrated pass.) Still open after round 5, carried on: 100k at default timeouts needs a quiet or dedicated host and more repetitions (cause found, per-request cost growth unexplained); TDD section 16 sweep measured only for rates 1000/4000/8000 at 200 connections (section 15.6); multi-hour/72 h soak, amd64, dedicated host and NGINX-relative runs (these need a decision or hardware).

## 15. Round 6: sticky admission (F-036), connect-failure signal (F-037), data-plane resources and nofile (F-039), one fd per connection and pool churn (F-040 to F-042), route deletion after restart (F-043) (2026-12-06)

Four parallel lanes plus one integration pass. All measurements are single-host and indicative: macOS laptop (Apple M4), colima Linux VM with 6 vCPU, native arm64; generator, gateway and upstream share it, and other lanes ran on the same host during most runs. No dedicated-host or NGINX-relative result is claimed. Defect ids: F-036 sticky admission and reconcile hot spots; F-037 kill-type stale endpoints visible (the lane first called it f036 in tests and docs; renamed here to avoid the clash); F-038 unused; F-039 soft `RLIMIT_NOFILE` 1024 in the data plane; F-040 one fd per client connection; F-041 upstream idle-pool churn; F-042 redundant per-request watchdog; F-043 found by the integration cluster check.

### 15.1 What changed

| Id | Change | Evidence |
|---|---|---|
| F-036 | Route admission at the cap is sticky: admitted routes (in-memory fingerprint of namespace/name+uid, or `Accepted=True` of this controller in the route status after a restart) keep their slots; newcomers queue after them by (creationTimestamp, namespace/name); invalid routes are filtered before the cap so they use no slot. Reconcile hot spots: slim status writer, HashMap outcome lookup, no per-route parents clone | 8 `f036_*` unit tests; 10,000-route timing harness (first 366 to 183 ms, steady 268 to 90 ms, endpoint 295 to 118 ms medians, fake API, `k8s-scale.md`); cluster check 15.3 |
| F-037 | `upstream_connect_failures_total{kind="refused\|timeout\|unreachable\|other"}` on the data plane; the churn harness samples it and fails the verdict on a connect failure outside every removal window; `--negative-control` implemented | `f037_*` unit test, `tests/integration/connect_failure_metric_smoke.py`, `tests/scale/k8s/test_churn_verify_analysis.py` (8 synthetic cases); metric visible on a cluster data-plane pod (15.3). The negative control was later run on the cluster (15.5): verdict FAIL as intended, 89 late responses and 62 stale connect failures detected; the 60 minute soak with the signal passed 12 of 12 but its kill-type check is vacuous (0 connect failures over 131 kills) |
| F-039 | The data-plane process raises its soft `RLIMIT_NOFILE` to min(hard, 1,048,576) (safe `nix` API; was 1024, which killed the pod through the liveness probe at about 500 held connections). Chart `dataPlane.resources` (default request 25m/96Mi, no limit) and `--data-plane-resources` on the controller; a change rolls the data plane | `nfr_nofile_soft_limit_is_raised_to_hard_or_target`, `nfr_dp_resources_*`, `tests/integration/helm_dataplane_resources.py`; `memory.md` Round 6 (256Mi limit held 5000 connections, 128Mi OOMKilled); cluster check 15.3 |
| F-040 | Connection killer is a wrapper around the one socket (`ferrum-proxy/src/killable.rs`) instead of a `dup`: 1.00 fd per client connection (was 2.00) | 8 `f040_*` tests; `tests/scale/fd_pairing.py`; `docs/benchmarks/results/local-scale-r6/lane-a/fd_pairing.json`; a first version broke the cleartext HTTP/2 preface peek and was caught by `security_suite.py` and `fd_exhaustion_smoke.py`, fixed in `Killable::try_peek` |
| F-041 | Upstream idle pool per listener raised from 128 to 1024, knob `FERRUM_UPSTREAM_POOL_SIZE` (1..65535) | `f041_upstream_pool_size_default_and_bounds`; local-scale.md Round 6: CPU profile of failing 100k runs shows 86.5% kernel time in the ephemeral-port search of upstream `connect()` |
| F-042 | No second watchdog task when the route keeps the default deadline | `f042_default_route_timeout_keeps_the_entry_watchdog` (decision helper only) |
| F-043 | Routes delivered by the initial list or a re-list are indexed to their parent Gateways (`Events::index_listed_routes`) | `f043_deleting_a_route_from_the_initial_list_dirties_its_gateway` (fails without the fix); cluster check 15.3 |

### 15.2 Gates (integration pass, final tree)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`, `cargo deny --all-features check` | clean, clean, advisories/bans/licenses/sources ok (no new crate in `Cargo.lock`: `nix` was already locked through Pingora and is now also a direct dependency of `ferrum-bin`) |
| `cargo test --workspace --all-features --no-fail-fast` | **741 passed / 0 failed** (717 before round 6) |
| Python suites (macOS, `target/debug/ferrum`) | all rc=0: standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, tenant_isolation, tenant_ssrf, tenant_listener, connect_failure_metric, helm_ack_policy, helm_dataplane_resources, pingora_smoke, security_suite, tenant_security_suite, fd_exhaustion_smoke, tenant_pilot, test_churn_verify_analysis |
| Image | `build-images.sh --only ferrum`; binaries in the image: `ferrum` sha256 `6c520ccf28d0271483d7f83b085a9bd54178c4b4c4bacaa3d622b16739f2ca53`, `ferrum-controller` sha256 `91cbbf37fb6226690a8c83a83355cf7ee3f3ee72a1e9acc50c0423e6b55fe7e4`; `install.sh`, controllers rolled |
| k8s smoke | `tests/k8s/run.sh` a-q: `passed=136 failed=0` (also on the image before F-043: 136/0) |
| Conformance | two consecutive full runs on the final image, both rc 0: GATEWAY-HTTP Core 40/0/0 + Extended 33/0/0, GATEWAY-GRPC Core 17/0/0 + Extended 2/0/0; reports `ferrum-20261206-160503.yaml`, `ferrum-20261206-160638.yaml` (two more passing runs on the image before F-043: `ferrum-20261206-152621.yaml`, `ferrum-20261206-152756.yaml`; none deleted) |
| Linux arm64 gate | `tests/linux/run.sh gate arm64` (native arm64 container): `GATE-OK`, `cargo test` 741 passed / 0 failed, fmt and clippy clean, the standalone, health, failure, lifecycle, policy, retry, admin, otel, tls_sni suites, security_suite, fd_exhaustion_smoke, the new connect_failure_metric_smoke (added to the gate), pingora_smoke and v03_routes all pass |
| Hygiene | no `D` entries in `git status`; `.cargo/config.toml` and `rust-toolchain.toml` untouched |

### 15.3 Cluster checks on the integrated image (single k3d cluster in colima, indicative)

Command: `tests/scale/k8s_churn.sh setup`, then `python3 tests/scale/mem/k8s_sticky.py run docs/benchmarks/results/r6-sticky` (raw: `events.jsonl`; earlier runs kept: `events-run1-aborted.jsonl` script bug, `events-run2-before-f043.jsonl` found F-043). 4999 HTTPRoutes of 2 rules each, then boundary route plus newcomers (the final run on the F-043 image).

| Check | Observed |
|---|---|
| Newcomers created in the same second as the boundary route, with smaller names | `r-05000` (boundary, 10,000 compiled) and `a-00000..a-00002` all created at 09:08:15Z (attempt 1; attempt 0 crossed a second and was deleted, kept in the raw file). After settling: `r-05000` Accepted=True, the three `a-*` Accepted=False/RouteLimitExceeded, 5000 admitted of 5003. Under the round-5 rule the smaller names would have displaced the boundary route. Caveat: the 100 ms debounce means the boundary route must have been reconciled before the newcomers arrived (otherwise it would never have been admitted, because all four would have been newcomers tying on the timestamp), so this exercises the in-memory fingerprint path |
| Restart the controller leader | the full per-route Accepted/reason map (5003 routes) is identical before and after; Secret resourceVersion unchanged (597016); this exercises recovery from the route status |
| Delete an established route after that restart (found F-043) | on the image before F-043 the deletion was NOT applied (host still answered 200, newcomer still excluded) until an unrelated event; after the fix `r-00030` answered 404 and `a-00000` was admitted 3.6 s later |
| Endpoint change on an admitted route | `be-a` 1 to 2 replicas: the second pod answered through an admitted route 2.2 s later while newcomers stayed excluded |
| Delete and recreate an established route (`r-00020`) | documented behaviour confirmed: the recreated route has a new uid and is a newcomer; the waiting older newcomer `a-00001` took the freed slot and `r-00020` is RouteLimitExceeded |
| Invalid route inside the prefix does not consume a slot | NOT demonstrated on the cluster. The only invalid-route producer available (a cross-namespace route with the same host and path as an admitted route) was accepted by the translator and validator in this version, so it was not invalid and consumed a slot (`inv_zzx` Accepted=True, valid newcomer excluded). The behaviour is covered only by the unit test `f036_invalid_routes_do_not_consume_slots` |
| Leader memory at the cap | VmRSS 180 MiB, VmHWM 256.2 MiB at the cap (leader started clean, 32.9 MiB baseline); the first (aborted) run measured 262.4 MiB; round 5: 276 to 298 MiB (single runs; the 10-13% difference is within what this host's variation could explain, no claim of an improvement beyond the unit-level timing change); data plane VmHWM 126 MiB; a new leader after restart peaked at 154 MiB; 0 restarts, no OOMKilled |
| Chart data-plane resources (lane C) | default: provisioned Deployment and pod carry requests 25m/96Mi; `install.sh --set dataPlane.resources.requests.cpu=30m --set dataPlane.resources.requests.memory=128Mi --set dataPlane.resources.limits.memory=1Gi` rolled the data plane (new ReplicaSet, old pod gone) with the new values; restored to the defaults and rolled again (`chart-and-metric-checks.txt`) |
| Connect-failure metric (lane D) | the four `upstream_connect_failures_total{kind=...}` series are present on a data-plane pod's loopback `/metrics`, all 0 on a healthy run (increments covered by `connect_failure_metric_smoke.py`) |

The namespace was deleted and the deletion awaited; the cluster has the chart at default values, both controllers Running with 0 restarts.

### 15.4 Not done / open

- 100k connections at default timeouts: round 6 held 3 of 3 on the final lane-A binary on a disturbed shared host (pool 1024, F-042, touch 15 s), but 3 of 3 under disturbance is not a rate and the contributions of the pool size, F-042, the touch cadence and host load are not separated; quiet-host repetition pending (`local-scale.md`, Round 6). The per-request cost growth at 100k connections is unexplained. *(Superseded by 15.9: 13 of 13 held on the final production source, and the tail latency in multi-level runs is the generator's TIME_WAIT carryover; the contributions of the individual changes are still not separated.)*
- F-037: the negative control and a 60 minute soak with the connect-failure signal were run after the integration pass (15.5). Remaining limit: the counter has no per-endpoint label, the soak's kill-type check is vacuous (0 connect failures over 131 kills, window coverage 0.549), and the control proves detection of a 60 s propagation freeze only, not of a subtle single stale address.
- The invalid-route-in-prefix case has no cluster evidence (15.3). (Superseded in round 7: demonstrated on the cluster with an attributable invalid route; the controller-level filter is unreachable with HTTPRoutes, 16.1.) Tenant quota interplay with the new admission order is untested on a cluster.
- Chart data-plane resources are chart-wide (no per-Gateway override, `parametersRef` is rejected by design); the sizing formula is a heuristic from single runs; no 10,000+ connection, TLS or soak run against a memory limit.
- (Closed in round 7, section 16.) The `OnceLock` used to pass resources from `main.rs` to `provision::build` was replaced by `reconcile::Settings::data_plane_resources`.
- TDD section 16 timing was measured only for 3 rates at 200 connections (15.6; superseded in round 7, section 16.6); multi-hour or 72 h soak, amd64 (CI only), dedicated hosts and NGINX-relative runs still need a decision or hardware.

### 15.5 Churn soak and negative control (F-037 evidence, single host, indicative, one run each, one seed)

Integrated round-6 image, `tests/scale/k8s/churn_verify.py` (sha256 `01cbac64...3d46f67`, unchanged). Raw: `docs/benchmarks/results/k8s-churn-verify-r6/`; method and numbers in `docs/benchmarks/k8s-churn-verify.md` section 11.

| Run | Result |
|---|---|
| Negative control (controller scaled 2 to 0 for 60 s during churn, 240 s, 100 routes) | verdict FAIL, so the control PASSED (`detected_serving_removed` and `detected_kill_type` true): 89 requests to a removed backend after the window (stale up to 25.6 s), 62 stale connect failures after the window (timeout 51, unreachable 11), max removal convergence 25.56 s. Connect-failure totals: refused 2, timeout 270, unreachable 16 (the doc predicted `refused`; the check sums all kinds so detection is unaffected). Controller restored and checked (2/2 ready, 0 restarts) |
| 60 minute soak, normal mode (150 req/s, 540,000 requests) | PASS 12 of 12: 0 errors, 1196 churn actions (131 kills) with 0 failed, 927 stale responses all younger than 0.5 s (max 0.207 s), 0 requests to a removed backend after the window, 0 stale connect failures; removal convergence p99 0.140 s, max 0.207 s against the 5 s target; 0 restarts. Leader RSS 35.1 to 41.3 MB (peak 45.5), data plane 33.7 to 36.0 MB: no growth shown, plateau not proven |

Limits that must stay attached to the PASS: the soak's kill-type check is VACUOUS (all four counters stayed 0 over 131 kills, window coverage 0.549), so it is no positive evidence of kill-type correctness; the counter has no per-endpoint label; the control proves detection of a 60 s propagation freeze, not of a subtle single stale address; the "no live backend refuses connections in this harness" assumption is unproven. `negative-control/requests.csv.gz` has a later file mtime (19:59) than the other files of that run (18:56) because it was written into the directory afterwards; re-analysing the directory reproduces `results.json` byte for byte (checked in review).

### 15.6 Scale re-run on the integrated image against the PRD targets (single host, indicative)

Binary `ferrum` sha256 `6c520ccf28d0271483d7f83b085a9bd54178c4b4c4bacaa3d622b16739f2ca53` (the final image; no product code changed after it). Raw: `docs/benchmarks/results/local-scale-r6/`; method in `local-scale.md` "Round 6 re-measurement on the integrated image". Host load was not silent (load average 3.8 to 4.2 at start; macOS background jobs).

| PRD target | Result | Verdict |
|---|---|---|
| One fd per client connection (design goal) | 1.00 fds per client, 400 clients (round 5: 2.00) | MET (indicative) |
| 10k concurrent connections (MVP), default timeouts | 10k, 20k and 50k held in 3 of 3 runs, 0 errors, peak RSS 278-281 / 530 / 1288-1289 MiB | MET (indicative) |
| 100k concurrent connections (stretch), default timeouts | held in 3 of 3 runs (round 5: 0 of 3; the lane-A final-binary runs 3 of 3 as well), 0 errors, peak RSS 2.56-2.57 GiB, 102-103k fds; every 100k and 50k step has generator stalls of 0.8-1.9 s, so latency at 100k (p99 38-78 ms) is NOT interpreted. Cause of the earlier collapse: gateway-to-upstream connect churn (86.5% kernel time in the ephemeral-port search, F-041). | HELD 3 of 3 on a shared host, small n: NOT a demonstrated rate and not a pass of the stretch target; the contributions of pool 1024, F-042, the touch cadence and host load are not separated; quiet or dedicated host and more repetitions needed *(updated in 15.9: 13 of 13 held, p99 3.5-12 ms with a clean generator)* |
| Gateway-caused errors < 0.1% | 0 of 590,000 (2000 rps, 200 connections, 300 s) and 0 errors in 23,399,901 requests over 30 sweep steps | MET (indicative; rule-of-three bound about 5e-6 for this load shape on this host only) |
| TDD section 16 timing | 60 s warmup, 180 s windows, 5 repetitions, 200 connections, rates 1000 / 4000 / 8000, TLS off and on: median p99 1.97 to 2.43 ms, one TLS 8000 rps repetition at 6.19 ms (unexplained); every step is latency-floor dominated | rates 2000 and 12000 and other connection counts NOT MEASURED |
| Idle RSS, config apply, NGINX-relative, 72 h soak, dedicated host, amd64 | not measured this round (earlier results stand) | NOT MEASURED |

### 15.7 Review of round 6 (independent review) and disposition

| # | Severity | Finding | Disposition |
|---|---|---|---|
| 1 | medium | Docs said the F-037 negative control was not run and the 60 minute result predates the signal | Fixed: 15.1, 15.4, ROADMAP and `k8s-churn-verify.md` (sections 10 status, 11) now state both runs and keep the limits (15.5) |
| 2 | medium | 100k verdict upgraded to "MET" while other docs said "not a rate" | Fixed: the verdict is "held 3 of 3 on a shared host, small n, not a demonstrated rate" in `local-scale.md`, 15.6 and section 13/14 supersede notes; stale "cause undetermined, needs a CPU profile" wording removed; `f040_kill_interrupts_blocked_h2c_preface_peek_plain` added to the test list |
| 3 | low | `dataPlane.resources=null` rendered `--data-plane-resources=null`, which the controller rejects | Fixed in the chart: the flag is omitted when the value is null or empty (controller built-in default applies); `helm_dataplane_resources.py` asserts it and the `requests.cpu=null` key-drop; README documents that Helm merges maps. Chart-only change, no binary change |
| 4 | low, plausible | Leader change between the Secret publish and the route status write can evict a just-admitted route | Fixed in round 7 (F-044, section 16; unit-tested, not provoked on the cluster). Was: not fixed, documented as a narrow window (not reproduced): needs the cap, a leader death inside a sub-second window and an older waiting newcomer. Not a critical/high/medium finding |
| 5 | low, plausible | Invalid config without an attributable route may leave `Accepted=True` on unpublished routes, visible after a restart at the cap | Fixed in round 7 (F-044, section 16): reproduced by a unit test, routes not in the last published Secret now read `Accepted=False/Pending`. Was: not fixed, unverified |
| 6 | low, plausible | Sampler timestamp precedes a 2 s curl while slack is 1 s | Not fixed: bounded effect on window edges only; negative control and soak were not affected (coverage 1.0) |
| 7 | low | Soak kill-type check is vacuous | Documented (15.5): the PASS is not read as positive evidence for kill-type staleness |
| 8 | low, plausible | One waker per direction in the kill switch | Not fixed: Pingora drives a session from one task; the FIN-at-drop semantic is documented in `local-scale.md` |

### 15.8 Final-tree results

No Rust or binary change was made in the review-fix pass; the only code-adjacent change is the Helm template and its test. The measurements above therefore still apply to the final binary: `ferrum` sha256 `6c520ccf28d0271483d7f83b085a9bd54178c4b4c4bacaa3d622b16739f2ca53`, `ferrum-controller` sha256 `91cbbf37fb6226690a8c83a83355cf7ee3f3ee72a1e9acc50c0423e6b55fe7e4`. The k8s smoke 136/0 and the two conformance runs (15.2) were run on this binary; the Helm default rendering is unchanged (`helm_dataplane_resources.py`, `helm_ack_policy.py` pass), so they were not repeated. The final gate of this pass is recorded in the review-pass report (fmt, clippy, 741 tests, deny, Python suites). *(Superseded by 15.9: two test-only lead edits changed the image binaries; the final binaries are `ferrum` `ea6f1699...` and `ferrum-controller` `d20e9751...`, re-verified there.)*

### 15.9 Lead verification (2026-12-06)

Run by the lead on the final tree, not by a lane or review agent. Single host, indicative.

**Lead edits (test-only, no production change):** the F-035 comment in the `ferrum-proxy/src/lib.rs` tests had been separated from its test by the F-042 test, moved back; `nfr_nofile_soft_limit_is_raised_to_hard_or_target` now lowers the soft limit to 256 first and asserts the raise (the old test passed with `raise_nofile_limit` disabled whenever the runner already had a high soft limit, as on this host); the lane-A raw files that sat in an untracked top-level `results/` were moved to `docs/benchmarks/results/local-scale-r6/lane-a/` and the four references updated; "9 `f040_*` tests" corrected to 8; the dependency note in 15.2 made exact.

| Check | Result |
|---|---|
| Mutation checks (each fix disabled, its tests re-run, then restored and compared byte for byte) | F-040 kill wakes nothing: 5 `f040_kill_*` tests FAIL; F-040 peek not raced against the kill: `f040_kill_interrupts_blocked_h2c_preface_peek_plain` FAILS; F-036 admitted routes not ordered first: 4 of 8 `f036_*` FAIL (same-second tie, restart recovery, endpoint update after restart, byte cap); F-043 listed routes not indexed: `f043_*` FAILS; F-039 no raise: the strengthened nofile test FAILS (the old one did not); F-037 counter not recorded: `connect_failure_metric_smoke.py` FAILS ("refused connect not counted"). All restored files identical; restored smoke passes |
| Host gate (final tree) | fmt clean (after `cargo fmt` of the lead's test edit, which the first gate run flagged), clippy `-D warnings` clean, `cargo test --workspace --all-features`: 741 passed / 0 failed (53 suites), `cargo deny` ok |
| Python suites (macOS, `target/debug/ferrum`) | all 24 rc=0: standalone, health, failure, lifecycle, policy, retry, admin, admin_hardening, otel, tls_sni, v03_routes, tenant_isolation (89), tenant_ssrf (39), tenant_listener (34), connect_failure_metric, pingora_smoke, helm_ack_policy, helm_dataplane_resources, test_churn_verify_analysis, security_suite, tenant_security_suite (96), fd_exhaustion_smoke, tenant_pilot (37) |
| Image, final source | `ferrum` sha256 `ea6f16990ddecd9f404597508ff756b41d1a2d8b300a38f0872aee4f68bc551f`, `ferrum-controller` sha256 `d20e975150024243bfdcda54dbc6cab6d915f3f7dfb51d296b2befd7e1fb9d3f`; `install.sh`, controllers rolled; controller args carry `--data-plane-resources={"requests":{"cpu":"25m","memory":"96Mi"}}` and the provisioned data-plane Deployments carry those requests. The image rebuilt from the pre-fmt source gave `ferrum` `8276da7e...` (same production code); every check below was run on both |
| k8s smoke | `tests/k8s/run.sh` a-q: 136/0 on `ea6f1699`, 136/0 on `8276da7e` |
| Conformance | two consecutive runs on each binary, all four profiles success with 0 failed and 0 skipped (HTTP Core 40 + Extended 33, GRPC Core 17 + Extended 2): `ferrum-20261206-203702.yaml`, `ferrum-20261206-203833.yaml` (`ea6f1699`); `ferrum-20261206-202012.yaml`, `ferrum-20261206-202144.yaml` (`8276da7e`) |
| Linux arm64 gate | `tests/linux/run.sh gate arm64`: GATE-OK, 741 passed / 0 failed. Extra suites in the container (failure, connect_failure_metric, tenant_isolation, tenant_ssrf, tenant_listener, security_suite, tenant_security_suite, fd_exhaustion_smoke): 3 of 3 runs all rc=0 against the container's previous `target/debug/ferrum` (the first lead gate stopped at fmt before rebuilding; same production code) and 1 run all rc=0 after the final-tree gate build; tenant_pilot 37/37 both times |
| fd pairing | 1.00 fds per client connection on both binaries (400 clients) |
| 100k connections, default timeouts (`local-scale.md`, "Round 6 lead verification") | 10 of 10 held, 0 errors (`8276da7e` 3, `ea6f1699` 7); with the integrated-image runs, **13 of 13 on the final production source**. Runs starting with a clean generator (5): established in 25 s, generator stalls at most 0.17 s, **p99 3.5-12 ms**. Runs started right after another 100k run (5): the generator holds 65,536 TIME_WAIT sockets, establishment takes about 60 s, generator stalls 2.8-5.1 s, p99 45 ms to 2.55 s; a 90 s pause clears it (3 clean runs in a row), and a no-pause control on the same binary reproduces it. The degraded tail is generator-limited, and the integrated-image 100k p99 of 38-78 ms (100k level after 10k/20k/50k in one invocation) is consistent with the same carryover |
| Hygiene | no `D` entries in `git status`; `.cargo/config.toml` unchanged; no `ferrum-scale-*` container left; the IDE's untracked `.awb/` is not part of the commit |

Verdict: round 6 accepted by the lead. (Round 7 status of the items below: section 16.6.) Open after round 6 (carried): the `scale.py` drain wait for generator TIME_WAIT between levels and runs; a dedicated-host repetition and the NGINX baseline; TDD section 16 rates 2000 and 12000 and other connection counts; the per-request cost growth at 100k; the invalid-route-in-prefix cluster case; the two plausible low findings in 15.7 (leader change between Secret publish and status write; unattributable invalid config at the cap); 72 h soak, amd64 and P2 items need a decision.

## 16. Round 7: admission edges (F-044), access-log writer (F-045), TDD section 16 harness, per-request cost study (2026-12-07)

Three parallel lanes plus one integration pass. Everything below is single-host and indicative (macOS laptop, Apple M4, colima Linux VM with 6 vCPU, generator, gateway and upstream on the same VM). No dedicated-host or NGINX-relative claim is made.

### 16.1 What changed

| Item | Change | Evidence |
|---|---|---|
| F-044 (a) | After a restart or leader change the in-memory admitted set is empty; routes present in the published config Secret now count as established (`reconcile.rs` `Reconciler::established`). Fixes 15.7 #4 (leader change between Secret publish and status write evicting an admitted route). Residual: a route deleted and recreated under the same name inside that window keeps its predecessor's slot until the next recompute, never above the caps | `f044_leader_change_before_status_write_keeps_the_published_routes`, `f044_published_route_recreated_while_the_leader_runs_is_still_a_newcomer` |
| F-044 (b) | Invalid config with no attributable route: routes not in the last good Secret read `Accepted=False` reason `Pending` instead of the translator's `Accepted=True` (`SecretSync::Invalid.unpublished`). Fixes 15.7 #5 | `f044_unattributable_invalid_config_at_the_cap_leaves_no_accepted_true_on_unpublished_routes` |
| Cosmetic | `OnceLock` for data-plane resources replaced by `Settings::data_plane_resources` | `fr16_configured_data_plane_resources_reach_the_deployment_via_settings` |
| F-045 | Access-log writer coalesces for 2 ms and writes batches (one futex wake and one `write(2)` per request before). About 17% of gateway CPU samples at 200 connections; about -17% CPU per request at 200 and 10k connections (interleaved A/B, indicative); no gain claimed at 100k. A line reaches stderr up to about 2 ms later | `f045_access_log_writer_batches_lines_in_order_and_flushes_on_close`, `f045_access_log_writer_counts_each_line_a_failing_output_refuses`; `docs/benchmarks/per-request-cost.md` |
| Harness | `tests/scale` covers h2, response body sizes, route counts, a TIME_WAIT gate before every level, `--reps`, `--plan`; 10 `test_nfr_tdd16_*` tests. Dry runs only at the time of the integration pass; **superseded (16.6): the measurement pass then ran the matrix at TDD timing** | `local-scale.md` "Round 7 harness", `results/r7-harness-dry/` |
| Per-request cost | Why a request costs more CPU at 100k connections than at 200: first touch of cold per-connection state in Pingora, tokio and the kernel (profiles), not a defect in ferrum-proxy or ferrum-upstream. Hypotheses are labelled as such in the document | `per-request-cost.md`, `results/r7-cost/` |

ID note: lanes B and C both used F-044 independently; the integration pass kept F-044 for the admission edges and renumbered the access-log writer to F-045 (code, tests, documents).

A route with a rule the config validator rejects and the CRD admits is rejected by the translator (`translate.rs` `invalid_for_ferrum`) before it reaches the compiled config, so it never takes a slot. What reaches the controller's `filter_invalid_routes` is only router conflicts, and the router orders identical host/path routes instead of rejecting them, so with HTTPRoutes that controller-level filter is unreachable on the cluster; it rests on `f036_invalid_routes_do_not_consume_slots`.

### 16.2 Gates (integration pass, final tree)

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | empty output |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | clean |
| `cargo test --workspace --all-features` | 747 passed, 0 failed, 1 ignored (741 before, plus 4 lane B, plus 2 F-045) |
| `cargo deny --all-features check` | advisories, bans, licenses, sources ok |
| Python | all `tests/integration/*_smoke.py` (incl. failure and connect_failure_metric), helm_ack_policy, helm_dataplane_resources, pingora_smoke (with `pingora_spike`), security_suite, tenant_security_suite, fd_exhaustion_smoke, tenant_pilot, `test_churn_verify_analysis.py`, `tests/scale/test_harness.py` (1 skipped: no python3-h2 on the host): rc 0 |
| Mutation checks | each fix disabled once, its test failed, then restored: established fallback (`f044_leader_change...` FAILED), unpublished marking (`f044_unattributable...` FAILED), batching (`f045_..._batches_lines...` FAILED), settings resources (`fr16_configured...` FAILED) |
| Image | `ferrum` sha256 `e22d92feb4c736abe93a10ae1649f08a545546229edd576cc464e466f30888c6`, `ferrum-controller` sha256 `cb41bd32de001abc16e30a1188bd1444b83b545019c32327ddaa374d4db14ba1` (`ferrum-gateway:dev`, arm64). The `ferrum` sha differs from round 6 (`ea6f1699...`) because of F-045 |
| Kubernetes smoke a-q | passed=136 failed=0 |
| Conformance, two consecutive runs | `ferrum-20261206-234649.yaml` and `ferrum-20261206-234833.yaml`: GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0 (passed/failed/skipped). The `Pending` reason is therefore not contradicted by the suite |
| Linux arm64 gate | see 16.4 |

### 16.3 Cluster checks on the integrated image (single k3d cluster in colima, indicative)

Raw: `docs/benchmarks/results/r7-integrated-sticky/` (`events.jsonl`, `run.log`) and `docs/benchmarks/results/r7-churn-verify/`. Driver `tests/scale/mem/k8s_sticky.py` at the 10,000 compiled-route cap.

- Boundary route `r-04999` kept `Accepted=True` against 3 same-second newcomers (first attempt landed in the same second).
- Leader restart: 5003 routes, 0 changed, Secret resourceVersion unchanged (721325).
- Delete after restart: `r-00030` returned 404 and a waiting newcomer was admitted in 3.9 s. Endpoint change reached the data plane in 2.4 s. A deleted and recreated route became a newcomer.
- Invalid route in the kept prefix (`r-00010` edited to a non-ASCII header value): `UnsupportedValue`, its slots went to the waiting `w-07002` (counts 5001/5000/1 to 5001/5000/0, host 200 to 404 for `r-00010`, 404 to 200 for `w-07002`). A new invalid route at the full cap read `UnsupportedValue`, not `RouteLimitExceeded`.
- Leader VmRSS 172.2 MiB and VmHWM 239.0 MiB at the cap, 177.1 / 231.5 MiB at the end of the run (`r7-integrated-sticky/events.jsonl`; the new leader after the restart read 99.1 / 167.5 MiB). Controllers 0 restarts. (Superseded text, review fix R7-2: this line used to read 177-186 / 232-279 MiB, mixing in the 186.4 / 278.6 MiB of the separate lane run in `r7-sticky/events.jsonl`.)
- NOT exercised on the cluster: the F-044 leader-change fix. The window between the Secret publish and the status write is sub-second and cannot be timed reliably; it is covered by the unit test only.
- Endpoint churn regression signal (`churn_verify.py run --duration 900`, default rate 150 req/s, 100 routes, 135,000 requests): verdict PASS; worst removal convergence 0.238 s, p99 addition first seen 0.433 s, 0 errors, 0 stale connect failures, connect-failure sampling coverage 0.991. One 15 minute run, not a replacement for the 60 minute soak in 14.7.
- Cleanup: namespaces `ferrum-scale` and `ferrum-churn2` deleted and confirmed gone; `tests/k8s/run.sh a` run afterwards.

### 16.4 Linux arm64 gate

Run: `tests/linux/run.sh gate arm64` (native arm64, colima) ended with `GATE-OK` (log kept outside the repository). It ran on the tree that contains the F-044 and F-045 changes; docs were edited afterwards, no code.

### 16.5 Open after round 7

- Dedicated-host repetition and the NGINX baseline. (Superseded by 16.6: TDD section 16 runs at TDD timing were done for one dimension at a time; what is still open is the full 108-step cross product, about 38 h, a quiet AC-powered or dedicated host for the 12000 rps latency and the 100k tail, a 1 MiB saturation point and h2 at other rates and above 50 connections.)
- The F-044 leader-change fix on a real leader loss; the controller-level `filter_invalid_routes` is unreachable with HTTPRoutes (16.1).
- Monitor wake-ups at the default 30 s budget with connections used every 20 s (not measured); Pingora shutdown-waiter cost at 100k needs an upstream pingora-proxy change; `thp:always` showed 2 pairs only and was not adopted; notrack/conntrack experiment not done.
- A gateway-side protocol metric would strengthen the h2 verification (client side only today).
- 72 h soak, amd64 and P2 items need a decision.

### 16.6 Round 7 measurement pass and review-fix pass (2026-12-07)

This section supersedes parts of 16.1, 16.3 and 16.5 where stated. Everything is single-host and indicative (macOS laptop, Apple M4, colima VM with 6 vCPU, generator, gateway and upstream on the same VM, host not quiet and on battery for most steps).

**TDD section 16 matrix at TDD timing (60 s warmup, 180 s window, 5 repetitions)**, measurement pass, binary `ferrum` sha256 `e22d92feb4c736abe93a10ae1649f08a545546229edd576cc464e466f30888c6`; method, raw files and per-step tables in `docs/benchmarks/local-scale.md` "Round 7: TDD section 16 timing runs on one host" and `docs/benchmarks/results/local-scale-r7/`:

| TDD 16 dimension | Result vs target | Verdict |
|---|---|---|
| Gateway-caused errors < 0.1% | 0 errors in 47,401,881 ok requests over 12 sweep steps (60 repetitions) and in three 100k runs | MET (indicative) |
| H1 1 KiB, 200 connections, TLS off/on, 1000-8000 rps | achieved = offered, p99 about 2-3.4 ms; the 1000/4000/8000 rows are round 6 on binary `ea6f1699`, 2000 rps is round 7 | MEASURED (two binaries, 16.6 R7-5) |
| 12000 rps | achieved = offered, 0 errors; latency stalls (3 of 5 TLS-off and 5 of 5 TLS-on repetitions flagged) reproduce on an awake host, also with TLS off; cause undetermined, no gateway defect identified | THROUGHPUT only, latency NOT interpreted |
| 1 MiB bodies | 400 rps (419 MB/s), TLS off/on, p99 about 4 ms, one probe-chosen rate | MEASURED at one rate; saturation NOT measured |
| H2 | 4000 rps, 50 connections x 10 streams, h2c and h2 over TLS, negotiation verified on every repetition, client leg only. Gateway CPU 64.4 / 71.7 us per request; **no h2-vs-H1 CPU claim**: the earlier comparison against round-6 H1 rows used a different binary and was withdrawn (R7-3); on the same binary H1 TLS off costs 65.1 us | MEASURED at one rate |
| 10 / 100 / 1000 routes | 4000 rps TLS off, no route-count effect above noise; 1000-route coverage proven from the generator side only (128-label metric cap) | MEASURED |
| 1000 connections | 4000 rps, p99 1.9 ms, RSS 54.5 MiB | MEASURED |
| 100k connections, default timeouts | 3 of 3 held, 0 errors, 2.49-2.51 GiB; run 1 started with 1000/311 TIME_WAIT and run 2 and 3 started at 0/0 after a gate wait of 58.4 s and 56.9 s; latency not interpreted (and run 1 is not interpreted at all, R7-4) | HELD 3 of 3, small n, not a rate |
| NGINX-relative targets, dedicated hosts, 72 h soak, amd64, idle RSS and config-apply p99 re-measure | not run | NOT MEASURED |

**Per-request cost (lane C, `per-request-cost.md`)**: the access-log writer defect (F-045) is fixed, about -17% CPU per request at 200 and 10k connections; the growth from 200 to 100k connections is first touch of cold per-connection state in Pingora, tokio and the kernel (profiles), documented, not fixable in ferrum-proxy or ferrum-upstream. Hypotheses are labelled in that document.

**Independent review of the integrated tree: findings and disposition**

| # | Finding (severity) | Verdict | Disposition |
|---|---|---|---|
| R7-1 | ACCEPTANCE 16.1/16.5 contradicted `local-scale.md` (medium) | CONFIRMED | Fixed: 16.1 harness row, 16.5 first bullet, sections 1, 5, 15.4 and the 15.9 verdict line now carry supersede notes pointing here; ROADMAP F-014 row updated. Nothing was silently rewritten |
| R7-2 | 16.3 leader RSS/HWM mixed in another run (low) | CONFIRMED | Fixed: 16.3 now quotes `r7-integrated-sticky/events.jsonl` (172.2 / 239.0 MiB at the cap, 177.1 / 231.5 at the end); the old text is kept as a superseded note |
| R7-3 | h2 vs H1 CPU compared across binaries (low) | CONFIRMED | Fixed in `local-scale.md` item 5: comparison withdrawn, same-binary H1 (65.1 us) is equal to h2c (64.4 us), no h2 claim |
| R7-4 | 100k run 1 interpreted despite a non-drained start (low) | CONFIRMED | Fixed: "lowest tail" removed, run 1 is not interpreted; the gate threshold of 1000 admits a start up to 1000 sockets dirty |
| R7-5 | Coverage statement mixed binaries (low) | CONFIRMED | Fixed: statement and verdict row name `ea6f1699` (round 6) and `e22d92fe` (round 7) |
| R7-6 | Writer line-integrity claim without raw evidence (low) | CONFIRMED | Fixed: the unrecorded 100,197-line run is labelled "not evidence" in `per-request-cost.md`; new test `f045_access_log_writer_keeps_every_line_whole_under_concurrent_producers` (8 producers x 500 lines, 64-slot queue); mutation check: with the writer changed to reorder each batch, this test and `f045_..._batches_lines_in_order...` FAILED, restored byte-identical, 3 of 3 pass |
| R7-7 | Queued access-log lines lost at process exit for up to 2 ms plus the queue (low) | PLAUSIBLE, not fixed | Not reproduced. The writer thread was never joined, so the old per-line writer could also lose queued lines at exit; the new window is up to about 2 ms plus at most 1024 queued lines. Accepted as a documented low risk (not critical/high/medium) |
| R7-8 | F-044(b) credited with cluster evidence it lacks (low) | PLAUSIBLE, accepted | Fixed in text: ROADMAP F-044 row now says the cluster step used an attributable, translator-rejected route and that (a) and (b) are unit-tested only; conformance never exercises `Pending` |
| R7-9 | A Gateway recreated under the same name could inherit stale admission from an uncollected Secret (low) | PLAUSIBLE, not fixed | Not reproduced; ordering only, bounded by the caps; adds to the F-044 residual (route recreation inside the leader-change window). Documented here |
| R7-10 | TIME_WAIT gate covers the generator and gateway namespaces, not the nginx upstream's (low) | PLAUSIBLE, documented | Noted in `local-scale.md` item 6; the gateway is the usual closer |
| R7-11 | Above 128 routes the spread check proves ok responses per path only (low) | PLAUSIBLE, documented | Noted in `local-scale.md` item 6 |

**Dependency advisory found by the final gate (new defect-class item, not a code defect)**: `cargo deny` failed on RUSTSEC-2026-0649 (`serde_json` 1.0.154, RawValue deserialized from a `Map` skips validation). The advisory is newer than the integration pass. No ferrum crate uses `RawValue` (grep over `crates` and `tests`), so the code was not exposed, but the gate is fail-closed: `Cargo.lock` was updated to `serde_json` 1.0.157 (`cargo update -p serde_json --precise 1.0.157`, two lines in `Cargo.lock`, `Cargo.toml` unchanged, no new dependency). This changes the shipped binaries.

**Final tree**

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | empty output, rc 0 |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | **748 passed, 0 failed, 1 ignored** (747 plus the R7-6 test) |
| `cargo deny --all-features check` | advisories ok, bans ok, licenses ok, sources ok (failed before the `serde_json` update) |
| Python | all `tests/integration` smokes (standalone, health, failure, connect_failure_metric, lifecycle, policy, admin, admin_hardening, otel, retry, tls_sni, v03_routes, tenant_isolation, tenant_listener, tenant_ssrf), helm_ack_policy, helm_dataplane_resources, pingora_smoke (with `pingora_spike`), security_suite, tenant_security_suite (96), fd_exhaustion_smoke, tenant_pilot (37), `test_churn_verify_analysis.py`, `tests/scale/test_harness.py` (10 tests, 1 skipped: no python3-h2 on the host): rc 0 |
| Final image | `ferrum` sha256 `1474b373cb31b70e32bedd5b97cffe79cf464331f24f7c893164eadba8c95cb9`, `ferrum-controller` sha256 `d4a05e08d2febdebbe704946ca8bcafc70d5a01997caaeae3e7f63e5831532c4` (`ferrum-gateway:dev`, arm64, built with `tests/conformance/build-images.sh --only ferrum`, installed with `tests/conformance/install.sh`, controllers rolled and the controller sha read inside the pod). *(Superseded by 16.7: the lead's writer follow-up changed the final `ferrum` binary to `7d57ec82...`; the controller is unchanged)* |
| Kubernetes smoke a-q | **136 passed, 0 failed**, from two invocations: the full run gave 134 passed / 2 failed, both failures in scenario q because the `nginx:1.27-alpine` image was missing from the cluster nodes; after importing it, `tests/k8s/run.sh q` gave 7 passed / 0 failed. a-p were clean in the full run |
| Conformance, two consecutive runs | `ferrum-20261207-165841.yaml` and `ferrum-20261207-170122.yaml` (added; existing reports untouched): GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0 (passed/failed/skipped) |
| Linux arm64 gate | `tests/linux/run.sh gate arm64` (native arm64, colima): `GATE-OK` on the final tree (log kept outside the repository) |

**Environment repair (not a product issue)**: at the start of this pass the k3d cluster `ferrum` could not pull any image (coredns, local-path-provisioner, metrics-server, busybox and the conformance runner were missing from the nodes and in-cluster DNS was down since a colima VM restart, about 13:52 local, which the measurement pass also saw). `k3d image import` reported success without loading the images; I loaded the images from the host (or between nodes) with `ctr -n k8s.io images import` into the three `k3d-ferrum-*` nodes and re-created the kube-system pods. Only cluster `ferrum` was touched; the cluster `pos`/`hrm` and other containers were not. The first smoke attempt (no DNS) was discarded and is not counted.

**Which measurements no longer apply to the final binary**: the final `ferrum` sha256 is `1474b373...`; the same source plus `serde_json` 1.0.157 and no code change except a test. All round-7 measurements (the TDD 16 runs, the 100k runs, the 12000 rps investigation in `local-scale-r7/`, and the round-7 harness dry runs) ran on `e22d92fe...` (or `ea6f1699...` for the round-6 rows) and were **not re-run**; the cluster checks in 16.3 and `r7-churn-verify/` ran on `ferrum` `e22d92fe...` with controller `cb41bd32...`, also not re-run, and the per-request cost study used its own builds `b38ca5a8...` and `8f5ad961...`. Whether the `serde_json` bump changes any figure is not measured (hypothesis: no, the bump is a patch release of a parser used on control paths). Regression coverage on the final binary is the gates above only.

**Not done after round 7**: dedicated or quiet AC-powered host, NGINX baseline, the full 108-step cross product, 1 MiB saturation, h2 at other rates, 72 h soak, amd64; the F-044 leader-change fix and the `Pending` marking on a real cluster; a gateway-side protocol metric; R7-7 and R7-9 as above.

### 16.7 Lead verification (2026-12-07)

The lead re-checked the round on the final tree, changed one thing in the product (below), and re-ran every gate and the cluster and scale checks on the resulting binary. Everything is single-host and indicative, as above.

**Lead changes**

| Change | Why | Evidence |
|---|---|---|
| F-045 follow-up (`crates/ferrum-telemetry/src/access.rs`, `write_batches`): the writer no longer sleeps `LOG_COALESCE` after a batch that filled the 64 KiB cap | With the 2 ms sleep before every batch the writer could write at most one 64 KiB batch per 2 ms, about 100k-160k lines/s for 200-300 byte lines; above that rate the bounded queue fills and lines are dropped (counted in `access_log_dropped_total`), which the old per-line writer did not do. Behaviour below that rate is unchanged | New test `f045_access_log_writer_drains_a_backlog_without_sleeping_per_batch` (4000 queued 1 KiB lines, 100 ms coalesce): 0.11 s with the fix; with the sleep restored before every batch (mutation) it took 6.47 s and FAILED; restored byte-identical |
| `tests/linux/run.sh`: the Linux gate container also gets `CARGO_INCREMENTAL=0` | The gate's target volume had grown to 16.5 GB, 8.5 GB of it incremental-build cache; that filled the colima VM disk (see the environment note below) | Harness only; the cache was deleted (`ferrum-linux-target-arm64/debug/incremental`, Ferrum's own volume) |
| Docs: ROADMAP F-045 row and `per-request-cost.md` describe the follow-up | | |

**Mutation checks by the lead** (each mutant built and the `f044` tests run; every mutant was caught; the file was restored byte-identical and checked with `cmp`): (1) drop the published-Secret fallback in `established()` -> `f044_leader_change_before_status_write_keeps_the_published_routes` FAILED; (2) never mark unpublished routes `Pending` -> `f044_unattributable_invalid_config_at_the_cap_leaves_no_accepted_true_on_unpublished_routes` FAILED; (3) use the Secret fallback even with in-memory state -> `f044_published_route_recreated_while_the_leader_runs_is_still_a_newcomer` FAILED. Plus the F-045 backlog mutant above.

**Gates on the final tree**

| Gate | Result |
|---|---|
| `cargo fmt --all -- --check` | empty output (read in full) |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | clean |
| `cargo test --workspace --all-features --locked` | **749 passed, 0 failed, 1 ignored** (748 plus the backlog test) |
| `cargo deny --all-features check` | advisories ok, bans ok, licenses ok, sources ok |
| Python on the host (`target/debug/ferrum` of the final tree) | all rc 0: standalone, health, failure, lifecycle, policy, retry, admin (13), admin_hardening, otel, tls_sni, v03_routes (23), tenant_isolation (89), tenant_ssrf (39), tenant_listener (34), connect_failure_metric, pingora_smoke, helm_ack_policy, helm_dataplane_resources, `test_churn_verify_analysis.py`, `tests/scale/test_harness.py` (1 skipped, no python3-h2 on the host), security_suite, tenant_security_suite (96), fd_exhaustion_smoke, tenant_pilot (37) |
| Image (`tests/conformance/build-images.sh --only ferrum`) | **final `ferrum` sha256 `7d57ec828985e735de4b6ba739bdd29e4f1b9bcda93db3e4678bca70b6ba6533`**, `ferrum-controller` sha256 `d4a05e08d2febdebbe704946ca8bcafc70d5a01997caaeae3e7f63e5831532c4` (unchanged from 16.6); the sha inside a running data-plane pod and inside a controller pod was read and matches |
| Kubernetes smoke a-q | **136 passed, 0 failed** in one invocation (4 min), after the environment repair below. The first invocation gave 134/2 (c and e: the background traffic loop's result file never appeared, 120 retries of a slow `kubectl exec`) and a second attempt was stopped after a, b and d failed with the data-plane pod in `ImagePullBackOff` on node `k3d-ferrum-server-0`; both are attributed to the environment, not the product: see below |
| Conformance, two consecutive runs | `ferrum-20261207-215856.yaml` and `ferrum-20261207-220038.yaml` (added): GATEWAY-HTTP Core 40/0/0, Extended 33/0/0; GATEWAY-GRPC Core 17/0/0, Extended 2/0/0. They ran before the image repair; every data-plane pod that ran used the final image (the only `ferrum-gateway:dev` on the nodes, sha checked inside a pod) |
| Linux arm64 gate | `tests/linux/run.sh gate arm64`: `GATE-OK` on the final tree (before the harness-only `CARGO_INCREMENTAL=0` edit). Extra suites in the container: failure (7), connect_failure_metric, tenant_isolation (89), tenant_ssrf (39), tenant_listener (34), security_suite (19), tenant_security_suite (96), fd_exhaustion_smoke, tenant_pilot (37): all rc 0 |

**Environment repair (not a product issue).** The colima VM's Docker disk (59 GB, shared with the user's other projects) was at 83-85% used. Above 85% the kubelet's image garbage collection deletes unused images (`FreeDiskSpaceFailed` events on all three nodes), so `k3d image import` "succeeded" but `ferrum-gateway:dev` was missing on `k3d-ferrum-server-0` (this is also what the review-fix pass saw after the VM restart). Fix: the lead deleted the incremental-build cache inside Ferrum's own Linux gate volume (8.5 GB; nothing else touched), the VM disk went to 68%, the image was re-imported and confirmed on all three nodes with `crictl images` before and after the final smoke run.

**Scale checks on the final binary `7d57ec82`, on AC power** (`docs/benchmarks/local-scale.md` "Round 7 lead verification on the final binary", raw `results/local-scale-r7/lead-final/` and `lead-ab/`):

- Short sweep (10 s warmup, 60 s window, 3 repetitions, not TDD timing), H1 1 KiB, 200 connections, TLS off: 4000 rps p99 2.243 ms median; 12000 rps achieved 12000, 0 errors, p99 5.119 ms median (2.495..25.251), **0 of 3 repetitions flagged** (3 of 5 flagged in the measurement pass on battery). Not enough to close the 12000 rps question; consistent with host state contributing.
- 100k connections at default timeouts, TIME_WAIT 0/0 at every start: **held 3 of 3**, 0 errors, p99 38.6-56.9 ms, RSS peak 2.49 GiB.
- Because that tail is higher than the round-6 cooldown runs (4-8 ms), the lead ran an **interleaved A/B at 100k** (order A B B A A B, same harness, same host state): A = round-6 source `fa6bdb2`, B = final tree, both `cargo build --locked --release -p ferrum-bin` in `ferrum-linux-ci:local-arm64` (A `b38ca5a8...`, identical to lane C's `ferrum-base`; B `f661eef2...`). All 6 runs held 100,000 connections with 0 errors; A: CPU 5850 jiffies mean, p99 14.1-60.3 ms; B: CPU 5596 jiffies mean, p99 15.1-41.6 ms. **No regression from round 6 to round 7**; the 100k tail varies 14-60 ms run to run on this host for both binaries (cause undetermined; a ~100k-entry conntrack carryover is not it, run 1 started with 433 entries and had the highest p99).

**Which evidence applies to which binary.** Final `ferrum` = `7d57ec82`: gates, smoke, conformance (16.7), the short sweep and the 100k runs above. `e22d92fe`: the TDD 16 matrix of 16.6 and the cluster checks and churn run of 16.3. `1474b373`: the review-fix pass gates of 16.6. The only product difference between `e22d92fe` and `7d57ec82` is the `serde_json` patch release and the writer backlog change, which does not engage below about 100k log lines per second (every TDD 16 step here is at most 12000 rps).

**Verdict**: round 7 accepted by the lead. Carried open: dedicated or quiet host and NGINX baseline, the full TDD 16 cross product, 1 MiB saturation, h2 at other rates, the 12000 rps latency and 100k tail causes, the F-044 fixes on a real leader loss, a gateway-side protocol metric, R7-7 and R7-9 (16.6); gated on a decision: 72 h soak, amd64 CI (needs a remote), P2 items.

### 16.8 First GitHub CI run: native amd64 and arm64 (2026-12-07)

With the user's approval the repository was pushed to a private GitHub repository (`main` only, commit `45c1902`; history checked first: every commit by the project identity, no private keys or tokens, only test sentinels). The two push-triggered workflows ran for the first time:

| Workflow (run id) | Job | Result |
|---|---|---|
| CI (47870142332) | Rust (`ubuntu-24.04`, **native amd64**), 11 min | success: fmt, clippy `-D warnings`, `cargo test --workspace --all-features --locked` **749 passed, 0 failed, 1 ignored**, build, `ferrum --version`, standalone, health, failure, lifecycle, policy, retry, admin, otel, tls_sni, security_suite, pingora_smoke (95 `PASS` lines) |
| CI (47870142332) | Rust (`ubuntu-24.04-arm`, native arm64), 13 min | success: the same steps, 749 passed, 0 failed, 1 ignored |
| Supply chain (47870142022) | cargo audit, cargo deny, SBOM per workspace crate plus "release binary links the system OpenSSL" | success (all three) |

This is the first native amd64 evidence. `ferrum-bin/tests/fr15.rs` (WebSocket upgrade and gRPC through the proxy), which failed 9 tests under QEMU amd64 emulation (`docs/release.md`), passes on the amd64 runner (5 of 5 in the current file), so those failures were emulation artefacts. Not run: the release workflow (tag-triggered; ghcr push, keyless signing and attestation remain untested), and every amd64 performance measurement. The supply-chain workflow also runs daily (cron), which uses the private repository's Actions minutes. *(Removed on 2026-12-08 at the user's request: the supply-chain workflow now runs on push, pull request and by hand (`workflow_dispatch`), with no daily schedule, so new advisories are only caught by the next push or a manual run.)*

Follow-up the same night: the second CI run (47873209643, on the docs-only commit `9da9f37`) failed on the amd64 job with `No space left on device` during `cargo build`, after `cargo test` had passed; the debug target of this workspace outgrows the hosted runner's free disk (the same problem the local gates solve with `CARGO_INCREMENTAL=0` and debug=0). `ci.yml` now sets `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0` and `CARGO_PROFILE_TEST_DEBUG=0` (commit `90931e8`); the third run (CI 47876025102, Supply chain 47876025183) passed every job: amd64 749 passed / 0 failed / 1 ignored and 95 `PASS` lines in 12 min, arm64 the same in 9 min, cargo audit, cargo deny and the SBOM/libssl job green.

## 17. FR-19 distributed rate limiting: pilot evidence (RL-12)

Verdict: **GO WITH CONDITIONS** for an isolated canary pilot; not a stable-release claim. Rationale, gate-by-gate results and the pilot conditions P-1 to P-7 are in [distributed-rate-limiting-pilot.md](distributed-rate-limiting-pilot.md); the work packages are in [distributed-rate-limiting-plan.md](distributed-rate-limiting-plan.md). Operator documentation: [configuration.md](configuration.md#distributed-rate-limits-fr-19), the book's [guide](book/src/guide/distributed-rate-limiting.md), [Kubernetes page](book/src/kubernetes/distributed-rate-limiting.md) and [runbook](book/src/operations/distributed-rate-limiting.md).

Environment unless stated: one 4-vCPU Linux VM (kernel 6.18.44), pinned Rust toolchain, Python 3.13, Redis 7.0.15 built with TLS (the RL-08 fixture: own CA, scoped ACL user, fault shims), everything on loopback. Cluster rows: k3d v5.9.0, k3s v1.35.11 (1 server + 2 agents) in Docker on the same VM, `--nested-sandbox` quirks, kubectl v1.35.12, Helm v4.2.4, Redis 7.0.15 in the cluster with TLS and a scoped ACL. Raw artefacts in `docs/benchmarks/results/distributed-rate-limit/` (`pilot/` for this section); rows marked "session" kept their raw files only in the work session, with the numbers recorded in the named document.

### 17.1 Final evidence table

| Case / gate | Commit | Environment | Command | Pass / fail / skip | Raw artefact | Owner | Unresolved limitations |
|---|---|---|---|---|---|---|---|
| Integration gate | `1f610c7` | VM | fmt; clippy `--all-features` and default `-D warnings`; `cargo test --workspace --all-features --locked --offline --no-fail-fast`; build; standalone, policy, tenant_isolation, retry, stream smokes; `redis_fixture.py --self-test --expect-version 7.0.15` | tests 939 / 0 / 12 ignored; every smoke passed; fixture 46 / 0 / 0 | session (`integ/`) | Lead (after F-2) | RL-12 changed documentation only, so not re-run. RL-11's 933 came from a run without the `kubernetes` feature; `fbb000f` had 934 / 0 / 12 |
| A shared budget (exact) | `1f610c7` (RL-12 re-run); `967068f`/`fbb000f` (RL-09) | VM, 4 gateway processes | `python3 -B tests/integration/distributed_rate_limit_smoke.py target/debug/ferrum --evidence F` (twice) | pass 2 of 2: 8 x 200, 24 x 429 each with `Retry-After: 1`, 8 upstream hits, 32 `EVALSHA`, 0 errors; waves 33-60 ms of Redis time; skewed 20/4/4/4 same counts; refill on a second process | `pilot/rl09-suite-1f610c7-run{1,2}.{json,log}` | RL-09 | none |
| B ordering | same | VM | same run | pass (one store call per eligible primary request, including 4 upstream attempts, mirror, SSE, WebSocket; none for early exits) | same | RL-09 | gRPC streaming end to end through a bound route not exercised (no HTTP/2 client in the suite) |
| C isolation | same | VM | same run | pass | same | RL-09 | none |
| D failure and recovery | same | VM | same run | pass: every design section 5 row (429, 503 closed, served open, 504 after the route deadline, lost reply executed once, malformed and conflicting state, ACL revoked including inside the script, wrong CA, outage) | same | RL-09 | none |
| E revisions | same | VM | same run | pass: no new burst on reload, admin apply or restart; rate change without a generation bump and a lower-generation rollback refused (422); allows 27 <= bound 27 after interrupted requests | same | RL-09 | SIGHUP path covered by the RL-12 standalone reproduction, not by the suite |
| A-E totals | `1f610c7` | VM | same | 5 / 0 / 0 cases per run; 331 checks, 0 failed, 0 skipped, 0 inconclusive waves per run | same | RL-09 | - |
| F Kubernetes targets | `9628a17` (RL-10); `1f610c7` (RL-12 re-run) | k3d | `tests/k8s/distributed_rate_limit.sh --create-cluster --nested-sandbox --image-from DIR --keep --evidence-dir DIR` | pass, both runs (F and G together 99 / 0 / 0) | `pilot/rl10-cluster-1f610c7.{json,log}`; RL-10 run: session (`RL-10/evidence/final2`) | RL-10 | single host; image from prebuilt debug binaries (`Dockerfile.prebuilt`), not the release Dockerfile |
| G scaling and rollback | same | k3d | same | pass: S1 1,319 <= 1,319 (99.99% of the window); final cumulative 7,675 <= 7,816 at `1f610c7` (7,750 <= 7,894 at `9628a17`); 2 -> 5 -> 2 replicas, 90/10 split, endpoint churn, pod deletion, leader change, Secret rotation v1 -> v2 with no auth failure, rejected update kept the previous revision, removal and reapply | same | RL-10 | single host |
| K8s smoke and conformance | `9628a17` | k3d | `tests/k8s/run.sh`; `tests/conformance/run.sh` | smoke 136 / 0; HTTP Core 40 / 0, Extended 33 / 0; GRPC Core 17 / 0, Extended 2 / 0 | `tests/conformance/reports/v1.7.0/ferrum-20261220-183623.yaml` | RL-10 | not re-run at `1f610c7` (the changes after `9628a17` touch only the FR-19 Redis client) |
| Real-store lane (RL-03) | `1f610c7` (RL-12 re-run) | VM, fixture with shim | `cargo test -p ferrum-policy --all-features --locked --offline rl03_real -- --ignored --test-threads=1` | 6 / 0 / 0: two stores on one key 8 allowed / 72 denied / 80 executions; lost reply executed once; slow reply is a timeout that destroys the connection; outage then one half-open probe, connections warm 7 / outage 0 / recovery 8 (max 8); tenant saturation leaves the reserve usable; TLS and ACL failures map to `tls`/`auth` | `pilot/rl03-real-store-1f610c7.log` | RL-03 | - |
| RL-11 added p99 at most 5 ms | `9628a17` cand. vs `0c4b4b8` base | VM, Redis on loopback | `docs/benchmarks/distributed-rate-limit.md` (Method) | pass: +1.22 / +1.07 ms balanced, +0.62 / +0.38 ms skewed, worst pairing 2.80 ms | `compare/`, `sweep/` | RL-11 | loopback only; a real network adds at least one RTT (pilot condition P-4) |
| RL-11 zero `busy` / fail-open | same | VM | same | pass: 0 of 3,003,587 checks; 0 up to 20,000 rps | same | RL-11 | - |
| RL-11 disabled-path p99 and CPU at most 5% | same | VM | same | **inconclusive**: medians +3.4% / +0.6% p99, +2.4% / -10.7% CPU; spread 12-30% | `compare/` | RL-11 | target kept; measurement moved to pilot condition P-3 and to the stable-release requirements (TDD section 16 on a quiet host) |
| RL-11 sustained 60 s | same | VM | same | pass: 18,001 hits for 18,000.5 tokens (100.0%), 0 backend errors | `sustain/` | RL-11 | - |
| RL-11 ten outage cycles | same | VM | same | pass: breaker closed 2.27-2.28 s after each restore on the first probe; no growth in in-flight, connections, fds, threads or Redis clients | `outage/` | RL-11 | - |
| F-2 idle connection loss | `740445d` (fix), `1f610c7` (record) | VM, fixture shim | `review/stale_idle.py`, `review/stale_idle_fix.py` | before: 204 of 293 requests 503 over about 21 s with Redis healthy; after: 0 | `review/stale_idle*.json` | RL-11 / lead | no real NAT or load balancer tested; trade-off documented (runbook) |
| Supply chain | `1f610c7` | VM | cargo-audit 0.23.0: `cargo audit --deny warnings --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2024-0388 --ignore RUSTSEC-2024-0449`; cargo-deny 0.20.2: `cargo deny --all-features check` | audit exit 0 (1,666 advisories, 350 dependencies); deny: advisories, bans, licenses, sources ok, exit 0 (9 duplicate-version warnings, unchanged); `Cargo.lock` unchanged | session (`RL-12/logs`) | RL-12 | GitHub `supply-chain.yml` is green at the same commit ([run 50684493737](https://github.com/aupv9/ferrum-gateway/actions/runs/50684493737)) |
| Standalone guide reproduction | `1f610c7` | VM, own PKI and ACL | the `sh` blocks of `docs/book/src/guide/distributed-rate-limiting.md`, extracted in order (`pilot/rl12-extract-guide.py`), only the work directory substituted | 2 of 2 runs exit 0 with identical output: shared budget, outage (503 closed / 200 open, breaker 2, `Retry-After: 5`, recovery), state loss (keys 1 -> 0, full burst), rotation (`auth` 0), refused same-generation reload and roll-forward, removal | `pilot/rl12-standalone-guide-run{1,2}.log` | RL-12 | - |
| Kubernetes page reproduction | `1f610c7` | k3d (kept from the lane above), chart from the tree | the procedure of `docs/book/src/kubernetes/distributed-rate-limiting.md` (`pilot/rl12-k8s-page-repro.sh`) | pass after one environment retry (17.3): stage backend (controller restarted, pods rolled once, mount 0440, policy loaded), policy (pods not replaced, both ACK `applied`), shared budget `200 x 5, 429 x 3` across 2 pods, `Retry-After: 1`, unbound route 200; outage 503 closed and recovery with a full bucket; refused change, pod restart (`conflict`), roll-forward; `helm rollback` refused; rotation v1 -> v2 with `auth` 0; disable (ConfigMap, flag, mount and FR-19 fields gone) | `pilot/rl12-k8s-page-repro.log`, `pilot/rl12-k8s-page-repro-attempt1.log` | RL-12 | single host |
| Known limitations (a), (b) | `1f610c7` vs base `0c4b4b8` | VM, fixture | `python3 -B pilot/rl12-limitations.py REPO CAND BASE WORK OUT` | both reproduced; both procedures work | `pilot/rl12-limitations.json` | RL-12 | the delegated tenancy sidecar case of (b) not reproduced |
| GitHub FR-19 lane | `1f610c7` | GitHub `ubuntu-24.04` | `.github/workflows/distributed-ratelimit.yml` | pass: fixture self-test and all 5 cases (A-E) | [run 50684493784](https://github.com/aupv9/ferrum-gateway/actions/runs/50684493784) | RL-08 / RL-09 | red once, at `967068f` (1 of 5 cases), and green from `fbb000f` on |
| GitHub `ci.yml` | `efec2ea` to `1f610c7` | GitHub amd64 and arm64 | `.github/workflows/ci.yml` | **fail**: `fr19_backend_files_are_checked`; the later tests and smokes were not reached | [run 50684493754](https://github.com/aupv9/ferrum-gateway/actions/runs/50684493754) | RL-01 | test defects (17.3); green on both architectures at `2c0ce25` ([run 50945535604](https://github.com/aupv9/ferrum-gateway/actions/runs/50945535604)), which meets pilot condition P-1 |

### 17.2 What the reproductions showed (and the documentation fixed)

- Standalone guide: outputs that the guide predicted were wrong were replaced by the real ones (step 5 serves `200 200` after one second because a denial spends nothing; after the Redis restart eight requests pass, and `DBSIZE` was added to prove the state loss, since refill alone could explain a full bucket; the connect counters read `ok=3`, `connect=1` because of the backoff); a Redis restart line wrote its pid to the wrong path; a duplicated output line.
- Known limitation (a): rolling the platform back to composed revision 2 turned the entry's routes `[acme/a, acme/b]` into `[acme/a]`; `/b` went from `200 200 200 429 429` to six 200 with no store call. Re-applying the intended document restored both routes and the 429s.
- Known limitation (b): the base binary exited 1 with `admin state: persisted configuration is corrupt: .../state.json: unknown field 'rateLimitBackend'`, although the active revision had been cleaned through the admin API (the FR-19 fields were only in the history). With `state.json` and `state.prev.json` moved aside it served 200 at revision 1, and the FR-19 build later recovered the base binary's state.
- Kubernetes: the controller's target gauge is only meaningful on the leader (a follower printed `unmatched 1` while the leader printed `active 1`); `kubectl exec deploy/ferrum-controller` picks any replica, so the page now reads every replica and names the leader. A refused change followed by a pod deletion made the new pod ACK the refused revision as `applied`; the idle key had expired, so the new pod's parameters were stored and the **old** pod answered `conflict` (clients saw `200 503 200 503 200 200 503 503`); the page and runbook limitation 6 described only the new pod failing and were corrected. `helm rollback` to a lower generation is refused with `generation must not decrease (active generation 2)`, now quoted. ACL changes made with `ACL SETUSER` are lost on a Redis restart unless saved or written to the ACL file's source; added to the runbook and the rotation steps.
- Reference fixes: `--rate-limit-policy` was missing from the controller reference; the controller reference named chart version 0.3.0 (it is 0.1.0); the policies page and the FAQ said that no distributed limiter exists; `ferrum check --deep` did not mention the backend files.

### 17.3 Environment incidents (not product defects)

- First Kubernetes page attempt: the k3d nodes run kubelet image garbage collection because the host disk is above 85% used (252 GB, 17-22 GB free), so images that no running pod used were deleted from the nodes. The restarted Redis pod could not start (`ErrImagePull`; the nodes cannot pull), the old Redis kept serving with the previous ACL, and the gateways correctly answered `auth` failures: 503 fail-closed with `Retry-After: 1`, then the breaker opened (`breaker_open`, state 2, `Retry-After: 2`). The second attempt re-imports the images into every node before a pod can move and passed. Transcript: `pilot/rl12-k8s-page-repro-attempt1.log`.
- `ci.yml` was red on GitHub from RL-01 on, and the RL-12 evidence did not record it. `fr19_backend_files_are_checked` rewrote a file that it had set to mode 0400; root can do that, so it passed in the root work sessions, and the unprivileged GitHub runners failed with `Permission denied`. The helper now replaces the file. Checked by running every workspace test binary as uid 65534: 939 passed / 0 failed / 12 ignored, and that test fails there without the fix. The `ci.yml` steps that the failure had hidden (health, failure, lifecycle, admin, OTel, TLS SNI, security and Pingora suites) pass on the VM.
- The first CI run that got past that test (`2d6afa1`) showed two more test races. (1) `ferrum-bin/tests/distributed.rs` took ports from `bind(0)` and released them, so a parallel test could take one before the gateway bound it (`Address already in use`); it also did not wait for the operations listener or the SIGTERM handler. Ports now come from a block below the ephemeral range that each process claims. Under parallel load: 5 of 105 runs failed before, 0 of 97 after. (2) The `security_suite.py` `limits` failure recorded in section 3c: the test upstream answered a chunked POST before reading its body, so 200 could be committed before the gateway saw the overflow. The upstream now reads the body first and the 413 assertion is unchanged: 121 of about 16,400 requests got 200 before, 0 of about 16,700 after.
- `mdbook` is not installed on this host; the book was checked with `python3 -B tests/docs/linkcheck.py` (0 problems), not rendered.

### 17.4 Open after RL-12

Pilot conditions P-1 to P-7 ([pilot verdict](distributed-rate-limiting-pilot.md#pilot-conditions)); the FR-19 follow-up rows in the [ROADMAP](ROADMAP.md) (per-identity keys, budgets shared across Gateways, other stores, limitations (a) and (b), unrun checks); and, unchanged, the project's stable-release requirements: the 72 h soak and the NGINX baseline on dedicated hosts.
