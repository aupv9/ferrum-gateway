# Admin API

The admin API lets you inspect, validate, apply and roll back the running configuration without restarting the gateway or touching the file. This page shows how to enable it securely and walks through the common tasks with `curl`. The complete endpoint table, status codes and error format are in the [Admin API reference](../reference/admin-api.md).

The API is off unless the configuration has an `admin` section. There are no default credentials.

## Enable the API

### Loopback with a bearer token

The simplest secure setup binds the API to loopback and protects it with a token file.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: web
    listener: public
    host: '*'
    pathPrefix: /
    upstream: web
upstreams:
  - id: web
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
admin:
  bind: '127.0.0.1:9901'
  authTokenFile: /etc/ferrum/admin.token
  persistenceDir: /var/lib/ferrum
  historySize: 20
  maxBodyBytes: 1048576
```

1. Create the token. It must be 32 to 4096 bytes and readable only by its owner:

   ```sh
   umask 077
   head -c 48 /dev/urandom | base64 | tr -d '\n=/+' > /etc/ferrum/admin.token
   ```

2. Create the persistence directory, owned by the gateway user: `install -d -m 700 /var/lib/ferrum`.
3. Start the gateway and keep the token in an environment variable for the examples below:

   ```sh
   ferrum run gateway.yaml
   export ADMIN=http://127.0.0.1:9901
   export TOKEN="$(cat /etc/ferrum/admin.token)"
   ```

| Key | Default | Meaning |
|---|---|---|
| `bind` | none | Loopback `IP:port`. Set exactly one of `bind` and `unixSocket`. |
| `unixSocket` | none | Absolute path of a Unix socket, created owner-only (mode 0600). |
| `authTokenFile` | required | Bearer token file. A group- or world-readable or too-short file stops startup with exit code 1. |
| `persistenceDir` | none | Directory for the last-known-good state and the audit log. |
| `historySize` | 20 | Revisions retained for rollback, 1 to 1000. |
| `maxBodyBytes` | 1048576 | Largest accepted request body, up to 16 MiB. |
| `mtls` | none | Client certificate authentication. Required to bind a non-loopback address. |

The token is compared in constant time against a digest and is never logged or echoed. Repeated wrong tokens from one source are throttled: after five failures, requests from that source back off for 1 second, doubling up to 5 minutes, even if the next token is correct.

### Remote access with mutual TLS

A non-loopback `bind` is only accepted together with `mtls`. Clients then need a certificate signed by your CA, **and** the bearer token. The certificate selects a role.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: web
    listener: public
    host: '*'
    pathPrefix: /
    upstream: web
upstreams:
  - id: web
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
admin:
  bind: '0.0.0.0:9901'
  authTokenFile: /etc/ferrum/admin.token
  persistenceDir: /var/lib/ferrum
  mtls:
    certFile: admin-server.pem
    keyFile: admin-server-key.pem
    clientCaFile: client-ca.pem
    identities:
      - subject: ops-writer
        role: write
      - subject: ops-reader
        role: readOnly
```

- `certFile` and `keyFile` are the server certificate. `clientCaFile` is the CA that signs client certificates.
- Each `identities[].subject` is matched exactly against the client certificate's subject alternative names (DNS, URI, email) and common name. If several entries match, the least-privileged role wins.
- `write` may do everything. `readOnly` may use `GET` endpoints only. It cannot validate, apply or roll back, because validation errors reveal which files exist on the host.
- `identities` must not be empty when `mtls` is set (the gateway refuses to start, so a missing mapping fails closed). A valid certificate that matches no identity gets `403`.
- Client certificates must allow client authentication (the `clientAuth` extended key usage when the extension is present). There is no CRL or OCSP check: to revoke access, remove the identity or rotate the CA.
- A unix socket cannot be combined with `mtls`.

## Inspect the configuration

```sh
curl -s -H "Authorization: Bearer $TOKEN" $ADMIN/v1/status
```

```json
{"appliedRevision":1,"committedRevision":1,"persistence":true,"ready":true,"recoveredFromBackup":false,"retainedRevisions":[]}
```

`committedRevision` is what the gateway has accepted. `appliedRevision` is what the data plane serves. They differ only after a failed install (see [Recovering](#last-known-good-and-restart)).

```sh
curl -si -H "Authorization: Bearer $TOKEN" $ADMIN/v1/config
```

The response is `{"config": {...}, "revision": N}` with an `ETag: "N"` header. Secrets are redacted and file paths are kept, so the view is safe to paste into a ticket. That includes header values such as `x-api-key` or `authorization`: you can still edit the view and `PUT` it back, because `[redacted]` stands for the value that the same header of the same route has now. Do not save the view as your configuration file. Other read-only endpoints are `GET /healthz`, `GET /readyz` and `GET /metrics`. `/healthz` and `/readyz` need no token, and every other path needs one, including paths that do not exist.

## Apply a new configuration

Applying a change is a three-step flow: fetch the current revision, validate, then replace with a conditional write.

1. Fetch the current configuration and keep its revision. This example edits one value with `python3`:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" $ADMIN/v1/config > current.json
   python3 - <<'PY'
   import json
   doc = json.load(open("current.json"))
   cfg = doc["config"]
   cfg["routes"][0]["timeoutMs"] = 5000
   json.dump(cfg, open("candidate.json", "w"))
   print(doc["revision"])
   PY
   ```

2. Validate without changing anything. Validation covers the schema, referenced files and a trial compile against the live data plane:

   ```sh
   curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     --data-binary @candidate.json $ADMIN/v1/config:validate
   ```

   ```json
   {"digest":"56813dcd...","valid":true}
   ```

3. Apply, with `If-Match` set to the revision you edited:

   ```sh
   curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'If-Match: "1"' \
     -H 'Content-Type: application/json' --data-binary @candidate.json $ADMIN/v1/config
   ```

   ```json
   {"digest":"56813dcd...","previousRevision":1,"revision":2}
   ```

The body may be JSON (`Content-Type: application/json`) or YAML (`application/yaml`), so you can submit your configuration file directly. Relative file paths in an uploaded configuration resolve against the gateway's working directory, so use absolute paths. The config you fetch with `GET` already has absolute paths.

`If-Match` makes writes safe when several people or tools use the API:

| Response | Meaning |
|---|---|
| `200` | Applied. A new revision number is returned. |
| `428` | `If-Match` header missing. |
| `412` | Stale: another change landed first. Fetch the config again and redo the edit. |
| `422` | The configuration is invalid. `field` names the key, for example `routes[0].timeoutMs`. Nothing was changed. |
| `422 redacted_value` | A header value is `[redacted]`, but the active configuration has no such header on that route. Send the real value. |
| `422` | The change touches something that needs a restart (listeners, `limits.maxInFlight`, `limits.maxConnections`, the `admin` section). Nothing was changed. |

Revisions are applied atomically exactly as for a `SIGHUP` reload: see [Reload, drain and lifecycle](lifecycle.md#reload-a-configuration). Certificates can be rotated this way too ([Listeners and TLS](tls.md#hot-certificate-reload)).

## Roll back

The gateway retains the last `historySize` revisions. List them in `retainedRevisions` of `/v1/status`, then republish one:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'If-Match: "2"' \
  -H 'Content-Type: application/json' -d '{"targetRevision":1}' $ADMIN/v1/config:rollback
```

```json
{"digest":"3eea4a58...","previousRevision":2,"revision":3}
```

Rollback never rewinds the counter: the old content becomes a new revision (3 here). A target that is no longer retained is `404 revision_not_retained`.

## Audit log

Every admin action, successful or refused, is one JSON line. With `persistenceDir` set they go to `<persistenceDir>/audit.jsonl` (rotated to `audit.jsonl.1` at 10 MiB). Without it they go to stderr prefixed with `audit`.

```json
{"timestampMs":1796700774968,"requestId":"75161cf8-000005","actor":"token@127.0.0.1","action":"apply","priorRevision":1,"newRevision":2,"digest":"56813dcd...","result":"ok"}
```

- `actor` is `token@<peer-ip>` (or `token@unix`), or `mtls:<subject>@<peer-ip>` when a client certificate was used. There is one shared token, so the log cannot tell two token holders apart. Use mTLS identities for per-person attribution.
- A `SIGHUP` reload has `actor` `system:sighup` and `action` `reload`, whether it was applied or refused.
- `result` is `ok` or a refusal such as `conflict`, `unauthenticated`, `denied` or `denied_role`.
- The log holds no request bodies and no secrets. Writes go through a bounded queue, so under extreme pressure lines are dropped and counted rather than blocking requests.

## Last-known-good and restart

With `persistenceDir`, the gateway writes the active revision and the retained history to `state.json` with a crash-safe sequence (temporary file, fsync, rename, directory fsync) and keeps the previous generation as `state.prev.json`.

- **The persisted state wins at startup.** On restart the gateway starts from `state.json`, not from the configuration file, and validates it again. An edit to the file takes effect only after you submit it: send `SIGHUP`, or `PUT` it. The settings that [only a restart can change](lifecycle.md#what-needs-a-restart) are the exception: the `admin` section, the listeners with their addresses, `limits.maxInFlight` and `limits.maxConnections` always come from the file. To change one, edit the file, restart, then send `SIGHUP` to apply the rest of the file, such as the routes of a new listener. Recovered routes whose listener is no longer in the file are left out, and the gateway names them on stderr.
- A damaged `state.json` falls back to `state.prev.json` (`recoveredFromBackup: true` in `/v1/status`). If every generation is damaged, startup fails with exit code 1 instead of silently using the file.
- If the install step fails after a commit, the revision stays committed, the API answers `503`, `/readyz` answers `503`, and `appliedRevision` lags `committedRevision`. Fix forward with another `PUT`.

Without `persistenceDir` nothing is persisted: a restart returns to the configuration file and the history is lost.

## Tenant-scoped access

In multi-tenant mode the API also serves `/v1/tenants/{id}/...` endpoints with per-tenant tokens. See [Multi-tenancy](multi-tenancy.md#tenant-scoped-admin-access).

## Next steps

- [Admin API reference](../reference/admin-api.md)
- [Security hardening](../operations/security.md)
- [Observability](observability.md)
