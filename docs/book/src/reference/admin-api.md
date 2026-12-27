# Admin API reference

This page lists every endpoint of the gateway's admin API, with methods, headers, request and response bodies, status codes and the error format. Use it when you script config changes or build tooling on top of the API. For a task-oriented introduction (enabling it, a first publish, rollback) read [Admin API](../guide/admin-api.md).

The admin API is off unless the config has an `admin` section ([Configuration reference](configuration.md#admin)). It is not available in Kubernetes mode. The full prose reference, including tenant-mode rules and persistence format, is [`docs/admin-api.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/admin-api.md) in the repository.

## Transport and authentication

| Item | Value |
|---|---|
| Listener | Loopback TCP (`admin.bind`) or a unix socket (`admin.unixSocket`, mode 0600). A non-loopback bind requires `admin.mtls`. |
| Credentials | `Authorization: Bearer <token>`, where the token is the content of `admin.authTokenFile` (32 to 4096 bytes, owner-only). There are no default credentials. |
| mTLS | With `admin.mtls`, the client certificate maps to a role through `identities`: `write` (everything) or `readOnly` (`GET` endpoints only, not `config:validate`). The bearer token is still required. A verified certificate without an identity entry gets 403. |
| Unauthenticated paths | `/healthz` and `/readyz` only. Every other path, including unknown ones, needs the token (so route existence is not leaked). |
| Bodies | `application/json`, or `application/yaml`, `application/x-yaml`, `text/yaml`. No `Content-Type` means JSON. Anything else is 415. Default body cap 1 MiB (`admin.maxBodyBytes`, at most 16 MiB). |
| Limits | At most 64 concurrent connections, 5 s to send headers, 60 s per connection. |
| Brute-force throttle | After 5 failed authentications from one source (IPv6 per /64), further requests get 429 `too_many_failures` with `Retry-After`, with a backoff that doubles from 1 s up to 300 s. |
| Request id | Every response carries `x-request-id`, repeated as `requestId` in error bodies and in the audit log. |

Examples below use a token in `$TOKEN` and the default bind:

```sh
export TOKEN=$(cat /etc/ferrum/admin.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9901/v1/status
```

## Endpoints

| Method and path | Auth | Purpose |
|---|---|---|
| `GET /healthz`, `HEAD /healthz` | none | Liveness. `200 {"status":"ok"}`. |
| `GET /readyz`, `HEAD /readyz` | none | `200 {"ready":true}` when every listener accepts and the committed revision is applied. `503 {"ready":false}` while starting, while draining, or after a failed apply. |
| `GET /v1/config` | token | The active configuration with secrets and credential header values redacted and file paths kept. A redacted value sent back on `PUT` keeps the value in use. Body `{"revision": N, "config": {...}}`, header `ETag: "N"`. |
| `POST /v1/config:validate` | token | Full validation including asset files and a dry-run compile against the live data plane. Changes nothing. `200 {"valid": true, "digest": "..."}`. |
| `PUT /v1/config` | token, role `write` | Publish a new configuration. Requires `If-Match`. `200 {"revision", "previousRevision", "digest"}`. |
| `POST /v1/config:rollback` | token, role `write` | Body `{"targetRevision": N}`. Republishes retained content as a new revision. Requires `If-Match`. Same response as `PUT`. |
| `GET /v1/status` | token | `committedRevision`, `appliedRevision`, `ready`, `retainedRevisions`, `persistence`, `recoveredFromBackup`. |
| `GET /metrics` | token | The gateway's Prometheus metrics, same body as the operations port ([Metrics](metrics.md)). |

`If-Match` carries the revision you based your change on, as `"3"` (quotes and a leading `W/` are tolerated). The current revision is in the `ETag` of `GET /v1/config`. A missing header is 428, an unparsable one 400, a stale one 412.

A typical publish:

```sh
curl -s -D- -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9901/v1/config -o /dev/null | grep -i etag
curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'If-Match: "1"' \
  -H 'Content-Type: application/yaml' --data-binary @new-config.yaml \
  http://127.0.0.1:9901/v1/config
```

```json
{"revision": 2, "previousRevision": 1, "digest": "..."}
```

Changes to the `admin` section, to listeners, to `limits.maxInFlight` and to `limits.maxConnections` are rejected with 422 before anything is committed. File references in an uploaded config resolve against the process working directory, so use absolute paths.

## Status codes and errors

| Status | When |
|---|---|
| 200 | Success. |
| 202 | Tenant asset stored, but it waits for the other half of its certificate (`pending`). |
| 400 | Syntax error, invalid JSON body for rollback, bad `If-Match`. |
| 401 | Missing or malformed credentials. |
| 403 | Wrong token, or a certificate without an identity or role for this call. |
| 404 | Unknown path, or a rollback target that is not retained. |
| 405 | Wrong method. The `Allow` header lists the right ones. |
| 412 | `If-Match` does not match the current revision. |
| 413 | Body over the cap. |
| 415 | Unsupported content type. |
| 422 | The document parsed but failed validation, or it carries a `[redacted]` value with nothing to restore (`redacted_value`). `field` holds the path. |
| 428 | `If-Match` missing on `PUT` or rollback. |
| 429 | Authentication throttle (or, in tenant mode, a tenant write budget). |
| 500 | Internal error (a bug; please report it). |
| 503 | Persistence failure, the apply step failed after the commit, or `/metrics` without an exporter. |

Every error body has the same shape:

```json
{"code": "invalid_config", "message": "listeners: expected at least one listener", "field": "listeners", "requestId": "..."}
```

`code` is a stable machine-readable string, `message` is truncated to 1024 characters, and `field` is `null` when no field applies.

Codes you can see on the platform endpoints: `unauthenticated` (401), `forbidden` (403), `not_found` (404), `method_not_allowed` (405), `revision_conflict` (412), `payload_too_large` (413), `unsupported_media_type` (415), `empty_body`, `invalid_body`, `invalid_syntax` and `invalid_if_match` (400), `invalid_config` (422), `precondition_required` (428), `too_many_failures` (429), `revision_not_retained` (404), `apply_unavailable` (503), `metrics_unavailable` (503) and `internal_error` (500).

## Semantics

- **One write path.** SIGHUP, `PUT` and rollback all go through the same service: validate (schema, assets, data-plane preflight), persist, publish a revision, install the immutable snapshot. In-flight requests finish on the snapshot they started with.
- **Fix forward.** If the install step fails after the commit, the revision stays committed, the API answers 503, `/readyz` answers 503 and `appliedRevision` lags `committedRevision`. Submit a corrected config with `PUT`.
- **Rollback creates a revision.** `targetRevision` must be one of `retainedRevisions` (the last `admin.historySize` revisions). The old content is published as a new, higher revision.
- **Persistence.** With `admin.persistenceDir` the active revision and history survive a restart in `state.json` (previous generation in `state.prev.json`). On start the persisted state wins over the config file, except for the `admin` section, which always comes from the file. If every generation is damaged the process exits with code 1 instead of falling back silently.

## Audit log

One JSON line per action in `persistenceDir/audit.jsonl` (rotated to `.1` at 10 MiB), or on standard error prefixed `audit` when no persistence directory is set. Fields: `timestampMs`, `requestId`, `actor`, `action`, `priorRevision`, `newRevision`, `digest`, `result`. Bodies and secrets are never logged. The actor is `token@<peer-ip>` or `token@unix`, and `system:sighup` for a reload (action `reload`). The queue is bounded and drops are counted.

## Multi-tenant endpoints

These exist only when the config has a `tenancy` section; otherwise `/v1/tenants/...` answers 404 like any unknown path. The scope of a request comes from the credential: the platform token (or a certificate identity without `tenant`) has platform scope; a tenant's token (`tenancy.tenants[].tokenFile`) or a certificate identity with `tenant` has that tenant's scope. A tenant may only call `/v1/tenants/{own}/...`, `/healthz` and `/readyz`; platform-only endpoints answer 403 `platform_only`, and another tenant's path answers the same 404 as an unknown path.

| Method and path | Scope | Purpose |
|---|---|---|
| `GET /v1/tenants` | platform | List tenants with revision, usage, budgets and excluded count. |
| `GET /v1/tenants/{t}` | platform or own | The same record for one tenant. |
| `GET /v1/tenants/{t}/config` | platform or own | The tenant's slice, redacted. `ETag` is the tenant revision. |
| `PUT /v1/tenants/{t}/config` | platform or own `write` | Replace the slice. `If-Match` is the tenant revision. Strict: any violation is 422 `invalid_slice` and nothing is stored. |
| `POST /v1/tenants/{t}/config:validate` | platform or own `write` | Dry run of the same strict compose. |
| `POST /v1/tenants/{t}/config:rollback` | platform or own `write` | Body `{"targetRevision": N}` from the tenant's history. |
| `GET /v1/tenants/{t}/status` | platform or own | Revisions, readiness, usage, budgets, runtime counts and excluded objects. |
| `GET /v1/tenants/{t}/audit?limit=N` | platform or own | The tenant's last N audit records (1 to 256, default 100). |
| `GET /v1/tenants/{t}/metrics` | platform or own | Prometheus text limited to the tenant's series. |
| `PUT /v1/tenants/{t}/assets/{name}` | platform or own `write` | Upload a PEM certificate or key, a JSON Web Key Set or an HMAC secret (at most 1 MiB, 32 assets and 4 MiB per tenant). 202 while half of a new certificate pair waits for the other; 422 `asset_unusable` when the file would take a served object out. |
| `GET /v1/tenants/{t}/assets` | platform or own | List assets (name, kind, sha256 except for secrets, size, `notAfter`, `pending`). Contents are never readable. |
| `DELETE /v1/tenants/{t}/assets/{name}` | platform or own `write` | Delete an asset; 409 while the live slice references it. |

In tenant mode `GET /v1/config`, `PUT /v1/config` and the platform rollback work on the platform base config, and a tenant write is limited to `budgets.maxWritesPerMinute` per minute (429 `write_rate_exceeded` with `Retry-After`). The complete rules are in [Multi-tenancy](../guide/multi-tenancy.md) and in the repository reference linked above.
