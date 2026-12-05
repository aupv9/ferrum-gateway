# Acceptance guide

Audience: product owner. Scope: PRD FR-01..FR-17 (v0.1, v0.2, v0.3, v0.4-alpha; FR-17 is section 7). Sections 1-5 were run locally on macOS (aarch64) against
`target/debug/ferrum`; section 6 (FR-16) ran against a k3d cluster named `ferrum` (k3s v1.35.11 in Docker on colima,
Ubuntu VM). Partial Linux evidence (a QEMU amd64 run at the pre-hardening commit 1b2b848) and indicative local benchmarks exist: see [release.md](release.md) and [benchmarks/local-indicative.md](benchmarks/local-indicative.md). Single-host indicative scale, fuzzing and churn-soak evidence is in section 13 ([benchmarks/local-scale.md](benchmarks/local-scale.md), [benchmarks/k8s-scale.md](benchmarks/k8s-scale.md), [fuzzing.md](fuzzing.md)). No dedicated-host benchmark or 72 h soak exists yet; see "Not done" and sections 3d and 13.

## 1. One-shot gate

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked          # 704 tests on the final tree of section 13 (689 before the F-031 tests; 682 before the round-2 review fixes, 438 before v0.4, 354 before the hardening rounds)
cargo build -p ferrum-bin --locked --examples   # no-op: the pingora_spike binary comes from the workspace build
cd tests/integration
for t in standalone_smoke health_smoke failure_smoke lifecycle_smoke policy_smoke admin_smoke admin_hardening_smoke otel_smoke retry_smoke tls_sni_smoke v03_routes_smoke tenant_isolation_smoke tenant_ssrf_smoke; do
  python3 -B $t.py ../../target/debug/ferrum || break; done
python3 -B helm_ack_policy.py                  # needs helm
python3 -B pingora_smoke.py ../../target/debug/examples/pingora_spike
cd ../security && python3 -B security_suite.py ../../target/debug/ferrum   # ALL SECURITY CASES PASSED
python3 -B tenant_security_suite.py ../../target/debug/ferrum                # ALL TENANT SECURITY CASES PASSED (87)
cd ../pilot && python3 -B tenant_pilot.py ../../target/debug/ferrum         # ALL TENANT PILOT CASES PASSED (33)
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
- **72-hour soak**: NOT done. Evidence so far is ~36 min partial runs plus a 1 h endpoint-churn soak on k3d at 1100 routes (section 13.3; controller and data-plane memory flat, but it started at the high-water mark and the traffic was 4.85 req/s, so it is control-plane stability evidence only). The 72 h run on a dedicated host is pending.
- **Linux and benchmark evidence**: Linux arm64 (native container) full gate `GATE-OK` on the round-4 tree (704 tests), with the tenant, security and `failure_smoke` suites passing 3x there and the F-031 clientIp case passing (section 13.8; round 3 in section 12.6); amd64 only via CI (never run). No dedicated-host benchmarks and no NGINX-relative measurement. 10k / 20k / 50k / 100k concurrent connections were held 3 of 3 times on one laptop-plus-VM host (indicative, `docs/benchmarks/local-scale.md`, section 13.2); idle RSS, 1k-route apply, error rate and a rate sweep are measured on that host only. The PRD NGINX-relative targets and anything needing dedicated hosts remain NOT MEASURED.
- **Supply chain**: native arm64 image built, SBOM (CycloneDX + SPDX) generated, signed and attested with an ephemeral cosign key and verified by digest (`deploy/docker/release-local.sh`, `docs/release.md`). Keyless signing, ghcr publishing and multi-arch images exist only as CI workflows that have never run. Fuzzing (F-015): 8 cargo-fuzz targets, 10 min each, about 26.6M executions from seed corpora, zero product findings; single run, unpinned runner toolchain, no dictionaries, harness not mutation tested (section 13.1, `docs/fuzzing.md`). It does not establish absence of bugs. Header handling and admin HTTP framing are not fuzz-reachable (only proptests and smoke suites).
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
| Security suite | `python3 -B tests/security/tenant_security_suite.py target/debug/ferrum` | `ALL TENANT SECURITY CASES PASSED (87)` |
| Pilot | `python3 -B tests/pilot/tenant_pilot.py target/debug/ferrum` | `ALL TENANT PILOT CASES PASSED (33)`; noisy-neighbour step: one tenant offered roughly 110x its 100 rps budget in the recorded run (11042 rps, 43669 responses were 429), the target is at least 10x, the other tenants and the platform saw 0 errors and a bounded p99 (numbers are printed in the final table; indicative developer-machine values, not a benchmark) |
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
| 100k concurrent connections (stretch) | 100,000 of 100,000 held x3, 0 errors, RSS 2.2 GiB, about 200k gateway fds; 20k and 50k also held | MET (indicative), ceiling not found | same workaround, not re-run; needs ulimit above about 200k and one listener port per 30k connections; not tested above 100k |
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
| Route cap | 5000 HTTPRoutes (10,000 compiled) Programmed; 5001 NACKed ("expected at most 10000 routes"), last good revision kept, self-recovered about 35 s after removal | the cap NACKs the whole Gateway, so one extra route from any namespace freezes all other updates until removed; the Secret byte cap (1,000,000 B) was not reached for this route shape and was not exercised for heavier shapes |
| Memory | data plane 68 Mi at 1000 routes, 248 Mi at 5000; controller leader 142 Mi at 5000, 230 Mi retained at 1100 after shrinking | not released after shrink; root cause not investigated |
| Controller OOM | both replicas OOMKilled at the old 256Mi limit during the 5k-8k phases | mitigated by raising the chart default to request 128Mi / limit 1Gi; the 1Gi figure is a guess not validated at the 10,000-route cap |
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
- Connection levels were not re-run after F-031 (they used the timeout workaround); no connection ceiling above 100k; per-client idle upstream connection pairing (2 fds per client connection) and the upstream pool bound are not investigated.
- RSS after repeated applies (57-78 MiB versus 26 MiB idle): retention or leak undetermined. Controller and data-plane memory at 5k+ routes not profiled; the 1Gi chart limit is unvalidated at the 10,000-route cap.
- A churn soak that verifies endpoint correctness and convergence time under concurrent load; a Secret-size-bound test with a heavy route shape; the route-cap blast radius (one extra route NACKs the Gateway) is documented, not changed.
- fd exhaustion reaching clients as HTTP 400 (observation, not re-verified). The Python `f031_client_ip_is_per_connection` now passes on Linux (13.8) but was not run against the pre-fix binary there (the Rust F-031 tests were).
- Fuzzing: longer runs (hours per target), dictionaries, pinned runner toolchain, mutation testing of the harness.
- The sweep re-measurement was one repetition, 30 s steps, not the TDD section 16 protocol (60 s warmup, 180 s windows, 5 repetitions).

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
