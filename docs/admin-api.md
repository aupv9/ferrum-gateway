# Admin API (FR-14)

> The endpoint-by-endpoint reference with request and response bodies, status codes (including the 429 brute-force throttle) and server limits is in the documentation book: [docs/book/src/reference/admin-api.md](book/src/reference/admin-api.md).

The admin API validates, applies and rolls back the running configuration without restarting
the process. It is disabled unless the config has an `admin` section; there are no default
credentials. Evidence: `crates/ferrum-admin/tests/api.rs` (18 tests),
`crates/ferrum-admin/tests/tenants.rs` (21 tests, multi-tenant mode) and
`tests/integration/admin_smoke.py` (full `ferrum run` flow, see the end of this page).

## Enabling

```yaml
admin:
  bind: '127.0.0.1:9901'          # exactly one of bind / unixSocket
  authTokenFile: /etc/ferrum/admin.token
  persistenceDir: /var/lib/ferrum # last-known-good state + audit.jsonl
  historySize: 20                 # revisions kept for rollback (1..=1000)
  maxBodyBytes: 1048576           # request body cap (<= 16 MiB)
```

- The token file must be 32..=4096 bytes (trailing whitespace trimmed) and, on unix, not
  group- or world-accessible (`chmod 600`). A bad file stops startup with exit code 1 and the
  token is never echoed.
- Supported listeners: loopback TCP and a unix socket (created 0600). A non-loopback bind
  requires `admin.mtls` (client certificates, optional `identities` mapping a certificate to a
  role and, in multi-tenant mode, a tenant); see the tenancy section below.
- Changes to the `admin` section itself (or listeners, `limits.maxInFlight`,
  `limits.maxConnections`) need a restart. A candidate that changes them, or that leaves the
  `admin` section out, is rejected with 422 before anything is committed.
- File references inside a configuration uploaded through the API resolve against the process
  working directory, not a config file directory, so use absolute paths there.

## Endpoints

All except `/healthz` and `/readyz` need `Authorization: Bearer <token>`, including unknown
paths (route existence is not leaked). Errors are `{code, message, field, requestId}` plus an
`x-request-id` header.

| Method and path | Purpose | Notes |
|---|---|---|
| `GET /healthz` | liveness | no auth |
| `GET /readyz` | 200 only when every listener accepts and the committed revision is applied; 503 while starting, draining or after an apply failure | no auth; same readiness as the proxy operations port |
| `GET /v1/config` | active config (secrets redacted, file paths kept; see [Redaction](#redaction)) | `ETag: "N"` |
| `POST /v1/config:validate` | full validation incl. asset files and a dry-run compile against the live data plane | JSON or YAML body; changes nothing |
| `PUT /v1/config` | publish a new config | `If-Match: "N"` required |
| `POST /v1/config:rollback` | body `{"targetRevision": N}`; republishes retained content as a **new** revision | `If-Match` required; 404 if not retained |
| `GET /v1/status` | `committedRevision`, `appliedRevision`, `ready`, `retainedRevisions`, `persistence`, `recoveredFromBackup` | |
| `GET /metrics` | the gateway's Prometheus metrics (same body as the operations port) | |

Status codes: 400 syntax or bad `If-Match`; 401 missing/malformed credentials; 403 wrong token;
404 unknown path or non-retained rollback target; 405 with `Allow`; 412 stale `If-Match`;
413 oversize body; 415 bad content type; 422 semantic error (field path in `field`);
428 missing `If-Match`; 503 persistence or apply failure.

## Semantics

- One write path. SIGHUP reload, `PUT` and rollback all go through the same config service:
  validate (schema, assets, data-plane preflight), persist, publish the revision, install the
  immutable snapshot into the data plane. In-flight requests finish on the snapshot they
  started with; new requests see the new one atomically. When the admin API is enabled,
  SIGHUP re-reads the config file and submits it as a new revision.
- Revision numbers are owned by the config service and are what the access log, the
  `config_revision` metric and the API report.
- If the install step fails after the commit, the revision stays committed, the API returns
  503, `/readyz` returns 503 and `appliedRevision` lags `committedRevision`; a later `PUT`
  fixes forward.

## Redaction

A view (`GET /v1/config`, `?view=composed`, a tenant slice) shows `[redacted]` for the value of
every header or query entry `{name, value}` whose name says that it is a credential (it contains
`auth`, `key`, `token`, `secret`, `password`, `credential`, `cookie`, `session` or `signature`),
for inline secrets and for URL credentials. File paths stay. The view can be edited and sent back:
on `PUT` and `config:validate` the marker stands for the value of the same entry (same route,
backend upstream, list and header name) in the active configuration. A marker without such an
entry, for example under a renamed route, is 422 `redacted_value`. A saved view is therefore not a
complete configuration file.

## Persistence and recovery

`persistenceDir/state.json` holds the active revision and the retained history. A commit writes
a 0600 temp file, fsyncs, hard-links the old file to `state.prev.json`, renames, and fsyncs the
directory. On startup the persisted state wins over the file config (and is re-validated), except
for the settings that only a restart can change. They come from the file, in the recovered
revision, in the history and (multi-tenant mode) in the platform base:

- the `admin` section;
- the listener set with each listener's `bind`, `protocol`, `tenant` and `maxConnections`. A
  listener that both sides have keeps its persisted certificates; a new one is taken whole.
  Recovered routes whose listener is gone are left out and named on stderr;
- `limits.maxInFlight`, `limits.maxConnections` and `tenancy.tenants[].budgets.maxConnections`.

A change other than of the `admin` section is committed as a new revision. The rest of the file
takes effect with a SIGHUP or `PUT`, which is accepted now that the listeners match. A
damaged `state.json` falls back to `state.prev.json` (`recoveredFromBackup: true`); if every
generation is damaged startup fails with exit code 1 instead of silently using the file.

## Audit log

One JSON line per action to `persistenceDir/audit.jsonl` (rotated to `.1` at 10 MiB, bounded
queue, drops are counted) or to stderr (`audit {...}`) when no persistence dir is configured:
`{timestampMs, requestId, actor, action, priorRevision, newRevision, digest, result}`. No
bodies and no secrets. The actor is `token@<peer-ip>` or `token@unix` (single shared token, no
RBAC yet). A SIGHUP reload is recorded as action `reload` by actor `system:sighup`, also when the
file could not be loaded (`invalid`, without a digest).

## Multi-tenant mode (v0.4)

Design: [v0.4-multitenancy-design.md](v0.4-multitenancy-design.md) sections 2.2 and 4.2, decision
record [ADR-007](adr/0007-multi-tenancy.md). Everything below exists **only when the config has a
`tenancy` section** (delegated mode). Without it the API is exactly the one described above:
`/v1/tenants/...` answers 404 like any unknown path, audit lines carry no `tenant`/`scope` fields,
`/v1/status` has no `tenancy` object.

Delegated mode needs `admin.persistenceDir` (config error otherwise): the tenant slices live in the
sidecar described below.

### Scopes (who is calling)

The scope of a request is derived from the authenticated credential, never from the request.

| Listener | Platform scope | Tenant scope |
|---|---|---|
| token only (loopback, unix socket) | the platform token (`admin.authTokenFile`), role `write` | the token of a tenant (`tenancy.tenants[].tokenFile`), role `write` |
| mTLS | identity entry without `tenant`, plus the platform token | identity entry with `tenant: <id>` (role `write` or `readOnly`), plus **that tenant's** token |

- The platform token and every tenant token must all differ and each be 32..=4096 bytes, owner-only
  (same rules as the admin token; `ferrum check --deep` verifies them). Tokens are compared by
  SHA-256 digest in constant time. Tenant tokens **hot reload**: a tenant added, changed or removed by
  a platform write (`PUT /v1/config`, SIGHUP) or a rotated `tokenFile` takes effect on the next
  request, without restarting the admin server (the platform token `admin.authTokenFile` and
  `admin.mtls` are still read at start-up). A removed tenant's token, and the previous token after a
  rotation, are rejected with 403 at once. Token files are re-read only when their identity (device,
  inode, size, mtime, ctime, so a `chmod` counts) changes, with the same bounds as the admin token
  (regular file, 32..=4096 bytes, owner-only); a refused file is checked again on the next unknown
  token. A file that becomes unusable (missing, too short, group-readable, equal to
  another admin token) disables that tenant's token until it is fixed (fail closed). Each change is
  audited as `tenant:token:loaded|rotated|removed|rejected` by actor `system:tenant-token-reload`
  (tenant and a reason only, never a token or digest). A tenant token that was valid at start-up
  must still be readable then: an unusable file at start-up is a start-up error.
- With mTLS the certificate gives scope and role, and the bearer token must belong to the same scope:
  a tenant certificate with the platform token (or another tenant's token), or a platform certificate
  with a tenant token, is 403 (audit result `denied_scope`). A certificate that matches identity
  entries of different scopes is 403 for every request (`denied_scope`). A verified certificate
  with no entry stays 403 `denied_identity`.
- The existing per-source throttling covers tenant tokens too (a wrong token from a source counts
  against all scopes).
- Tenant scope may call only `/v1/tenants/{own}/...`, `/healthz` and `/readyz`. `/v1/config`,
  `/v1/config:validate`, `/v1/config:rollback`, `/v1/status`, `/metrics` and `GET /v1/tenants`
  answer 403 `platform_only`. Another tenant and an unknown tenant answer the **same** 404
  `not_found` ("unknown path", also what any unknown path answers), so tenants cannot enumerate each
  other. The platform scope gets a real 404 (`tenant not found`) for an unknown tenant. The tenant
  segment must match the tenant id grammar before anything is looked up.

### Endpoints

| Method and path | Scope | Notes |
|---|---|---|
| `GET /v1/config` | platform | the platform base: tenant objects stripped, `tenancy` section included, secrets redacted. `ETag: "<platformRevision>"`; body `{revision, composedRevision, config}`. `?view=composed` returns the redacted composed config (no ETag) |
| `PUT /v1/config` | platform write | body = platform base; `If-Match` = platform revision. Objects with `tenant` set are refused (422 `tenant_objects_not_allowed`); the `tenancy` section cannot be removed. Dropping a tenant that still owns objects needs `?removeTenants=a,b` (422 `tenant_not_empty` otherwise; 422 `invalid_remove_tenants` for names that are not removed). Exclusions of tenant objects are returned in the 200 body (`excluded`, at most 100) and are not an error |
| `POST /v1/config:validate` | platform write | dry run including compose; returns `{valid, digest, excluded}` (the exclusion preview) |
| `POST /v1/config:rollback` | platform write | body `{"targetRevision": N}` where N is a retained **composed** revision (as in `GET /v1/status.retainedRevisions`); only its platform-owned content is restored, as a new platform revision. Tenant slices are never touched |
| `GET /v1/tenants` | platform | JSON array of `{id, tenantRevision, usage, budgets, excludedCount}` |
| `GET /v1/tenants/{t}` | platform or own | the same record for one tenant |
| `GET /v1/tenants/{t}/config` | platform or own | `{tenant, revision, config}`, `ETag: "<tenantRevision>"`; redacted, and file references are shown as asset names only (no host paths) |
| `PUT /v1/tenants/{t}/config` | own write or platform | body = `TenantSlice` (JSON or YAML); `If-Match` = tenant revision; body cap `min(admin.maxBodyBytes, budgets.maxConfigBytes)`; **strict**: any violation in this slice is 422 `invalid_slice` with `field`, and `violations` (at most 20) and nothing is stored. 200 `{tenantRevision, composedRevision, usage, excluded}` |
| `POST /v1/tenants/{t}/config:validate` | own write or platform | the same strict compose plus the data plane preflight, nothing stored; 200 `{valid, usage, excluded}` |
| `POST /v1/tenants/{t}/config:rollback` | own write or platform | body `{"targetRevision": N}` from the tenant's own history (`admin.historySize` entries, at most 4 MiB), republished as a **new** tenant revision (strict like a PUT) |
| `GET /v1/tenants/{t}/status` | platform or own | `{tenantRevision, composedRevision, appliedRevision, ready, usage, budgets, runtime:{inFlight, websockets}, excluded, excludedTruncated}`; `excluded` lists only this tenant's objects |
| `GET /v1/tenants/{t}/audit?limit=N` | platform or own | JSON array of the tenant's last `N` (1..=256, default 100) audit records from a bounded in-memory ring (256 per tenant); the audit file keeps everything |
| `GET /v1/tenants/{t}/metrics` | platform or own | Prometheus text restricted to series with `tenant="{t}"` (503 `metrics_unavailable` without an exporter) |
| `PUT /v1/tenants/{t}/assets/{name}` | own write or platform | raw body, at most 1 MiB: a PEM certificate or unencrypted PEM private key, a JSON Web Key Set, or an HMAC secret of 32 to 4096 bytes (anything else is 422 `invalid_asset`); name `[a-z0-9._-]{1,64}`, no leading dot; written 0600 and atomically into the tenant asset directory (`<persistenceDir>/tenants/{t}/`, or `Tenant.assetDir`); at most 32 assets and 4 MiB per tenant (422 `asset_quota_exceeded`). Replacing an asset that the slice references republishes the composed config (`composedRevision` in the answer). An upload never takes a served object out of service: one half of a new certificate pair waits for the other (202 with `pending: true` and `message`, the old pair stays in use, the second upload puts both in place), and a file that would exclude an object is 422 `asset_unusable`. 200 `{name, kind, sha256?, bytes, notAfter?}`; `kind` is `certificate`, `privateKey`, `jwks` or `secret`, and a secret has no `sha256`, here or in the audit log |
| `GET /v1/tenants/{t}/assets` | platform or own | JSON array of `{name, kind?, sha256?, bytes, notAfter?, pending?}`. **Contents are never readable**: `GET .../assets/{name}` is 405 |
| `DELETE /v1/tenants/{t}/assets/{name}` | own write or platform | 409 `asset_in_use` while the live slice references the file; 404 if absent |

Rules shared by every tenant write:

- **Revisions.** Three independent counters: the platform revision (ETag of `GET /v1/config`, `If-Match`
  of platform PUT/rollback), one revision per tenant (ETag and `If-Match` of that tenant's slice) and
  the composed revision (the `ConfigService` revision: `/v1/status.committedRevision`, access log,
  `config_revision` metric). A tenant write never makes a platform `If-Match` stale and vice versa.
  A new tenant starts at revision 1 with an empty slice. Every writer (tenant PUT, rollback, assets,
  platform PUT, rollback, SIGHUP) goes through one mutex, so there is no cross-writer 412 noise.
- **Order.** Compose (strict for the submitting tenant, lenient for everyone else) and dry-run the
  whole composed config, commit the sidecar, then apply. A failed apply after the commit is 503
  `apply_unavailable`, the revision stays committed and a later write fixes forward (as on the
  platform endpoints). Only the submitting tenant's violations fail the submit; a slice that becomes
  invalid later (the platform lowers a budget, removes a listener) loses only the offending objects,
  with a visible `excluded` entry, and everyone else is published.
- **Write budget.** A tenant scope may do at most `budgets.maxWritesPerMinute` writes per minute
  (PUT, rollback, asset PUT/DELETE) from one token bucket per tenant: 429 `write_rate_exceeded` with
  `Retry-After`, audit result `quota`. The platform scope and reads are not limited. `config:validate`
  does not draw from the bucket (it is bounded by the body cap and the 64-connection admin cap).
- **ReadOnly role** (mTLS identities only): `GET` works inside the scope; PUT, validate, rollback and
  asset writes are 403 `read_only_identity`.
- **SIGHUP** re-reads the file and submits it through the platform PUT path (tagged objects are
  refused; tenant slices stay as the tenants left them). Reload outcomes feed `reload_total` as before.

### Persistence

`persistenceDir/tenancy-state.json` is the **source of truth for tenant slices** and holds
`{platformRevision, platformBase, tenants: {id: {revision, slice, history}}}`. It uses the same
protocol as `state.json` (0600 temp file, fsync, hard link of the old generation to
`tenancy-state.prev.json`, rename, directory fsync) and the same 64 MiB cap (the oldest tenant
history is dropped first to stay under it). It contains configuration, file names and
revisions, never token values or PEM contents (a test greps the sidecar and the audit for sentinel
secrets). On start the sidecar is loaded (falling back to `.prev`; every generation damaged is a
startup error, exit 1), the composed config is recomputed, and when it differs from the recovered
`state.json` (a crash between sidecar commit and apply) it is published as a new revision. Without a
sidecar a first start takes the platform base and any tagged objects from the file or the recovered
state. The data plane starts from the composed configuration, so a first start is revision 1.

### Audit

Records gain `tenant` (the tenant the call concerned) and `scope` (`platform` or `tenant`), both
omitted outside delegated mode, so single-tenant lines are unchanged. Actors are
`tenant:<id>:cert:<subject>@<ip>` and `tenant:<id>:token@<ip>`; platform actors keep their shape.
Denials are audited with result `denied_scope`, `denied_identity`, `denied_role` or `quota`; a tenant
addressing another tenant is audited with no `tenant` (so it never appears in the victim's ring).
Tenant records carry tenant revisions in `priorRevision`/`newRevision` and the SHA-256 of the slice;
platform records carry composed revisions as before. No bodies, no secrets.

### Limits and residuals

- `composedRevision` is visible to tenants (design) and moves on every tenant's write: a coarse
  activity counter of the whole gateway. Dedicated process or Gateway for tenants that must not
  learn that.
- mTLS identities (`admin.mtls`) are fixed at start-up; tenant bearer tokens are not (see above).
  Each unknown token presented triggers a re-check of at most one `stat` per tenant token file; the
  failed-attempt throttle bounds that work.
- Asset directories provisioned by the platform (`Tenant.assetDir`) are written by the same process:
  there is a time-of-check/time-of-use window between confinement and use that only matters if the
  platform lets something else write into those directories.
- Every publish recompiles the whole snapshot (bounded by the per-tenant budgets and the write
  bucket); this CPU is shared. Shared process means logical isolation only.

## Evidence run

`python3 tests/integration/admin_smoke.py target/debug/ferrum` prints one PASS line per case:
group-readable token refused (exit 1); auth 401/403; redacted view; admin `/metrics`;
validate good/bad; `If-Match` 428/400/412; invalid 422; listener change 422 before commit;
`PUT` applied to live traffic; rollback becomes a new revision; SIGHUP is a revision visible
through the API; audit entries without secrets; `/readyz` 503 while draining with exit 0;
persisted state wins on restart; corrupt `state.json` recovers from `state.prev.json`; all
generations corrupt exits 1.
