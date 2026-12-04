# Admin API (FR-14)

The admin API validates, applies and rolls back the running configuration without restarting
the process. It is disabled unless the config has an `admin` section; there are no default
credentials. Evidence: `crates/ferrum-admin/tests/api.rs` (18 tests) and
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
- Supported listeners: loopback TCP and a unix socket (created 0600). **Admin mTLS and
  non-loopback binds are not implemented in this build**; `ferrum run` refuses them.
- Changes to the `admin` section itself (or listeners, `limits.maxInFlight`,
  `limits.maxConnections`) need a restart. A candidate that changes them is rejected with 422
  before anything is committed.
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
| `GET /v1/config` | active config (secrets redacted, file paths kept) | `ETag: "N"` |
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

## Persistence and recovery

`persistenceDir/state.json` holds the active revision and the retained history. A commit writes
a 0600 temp file, fsyncs, hard-links the old file to `state.prev.json`, renames, and fsyncs the
directory. On startup the persisted state wins over the file config (and is re-validated). A
damaged `state.json` falls back to `state.prev.json` (`recoveredFromBackup: true`); if every
generation is damaged startup fails with exit code 1 instead of silently using the file.

## Audit log

One JSON line per action to `persistenceDir/audit.jsonl` (rotated to `.1` at 10 MiB, bounded
queue, drops are counted) or to stderr (`audit {...}`) when no persistence dir is configured:
`{timestampMs, requestId, actor, action, priorRevision, newRevision, digest, result}`. No
bodies and no secrets. The actor is `token@<peer-ip>` or `token@unix` (single shared token, no
RBAC yet).

## Evidence run

`python3 tests/integration/admin_smoke.py target/debug/ferrum` prints one PASS line per case:
group-readable token refused (exit 1); auth 401/403; redacted view; admin `/metrics`;
validate good/bad; `If-Match` 428/400/412; invalid 422; listener change 422 before commit;
`PUT` applied to live traffic; rollback becomes a new revision; SIGHUP is a revision visible
through the API; audit entries without secrets; `/readyz` 503 while draining with exit 0;
persisted state wins on restart; corrupt `state.json` recovers from `state.prev.json`; all
generations corrupt exits 1.
