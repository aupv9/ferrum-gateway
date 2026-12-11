# Managing a running gateway with `ferrum admin`

`ferrum admin` is the command-line client of the [Admin API](admin-api.md). It shows the state of a running gateway, prints its configuration, compares a file with it, and applies or rolls back changes safely. It is part of the `ferrum` binary. Use it instead of `curl` when you want a diff before every change and protection against overwriting someone else's change.

## Connect

Tell the client where the API listens and how to authenticate. Flags override environment variables, and there is no default server.

```sh
export FERRUM_ADMIN_URL=http://127.0.0.1:9901          # or https://host:port, or unix:///run/ferrum/admin.sock
export FERRUM_ADMIN_TOKEN_FILE=/etc/ferrum/admin.token  # owner-only file holding the bearer token
ferrum admin status
```

```text
ready:      yes
revision:   committed 3, applied 3
rollback:   1, 2
persistence: true
```

| Flag | Environment variable | Meaning |
|---|---|---|
| `--server URL` | `FERRUM_ADMIN_URL` | `http://` (loopback only), `https://host:port` or `unix:///path`. |
| `--token-file PATH` | `FERRUM_ADMIN_TOKEN_FILE` | File with the bearer token. `FERRUM_ADMIN_TOKEN` holds the token itself (for CI secrets). There is no `--token` flag, because command lines are visible to other users. |
| `--cacert PATH` | `FERRUM_ADMIN_CACERT` | Extra CA certificates to trust for `https://`, besides the system roots. |
| `--cert PATH`, `--key PATH` | `FERRUM_ADMIN_CERT`, `FERRUM_ADMIN_KEY` | Client certificate and key for mutual TLS. |
| `--tls-server-name NAME` | `FERRUM_ADMIN_TLS_SERVER_NAME` | Name to verify in the server certificate instead of the URL's host. |
| `--tenant ID` | `FERRUM_ADMIN_TENANT` | Tenant for the `tenant` commands and `metrics`. |
| `--timeout SECONDS` | | Time allowed per request (default 30). |

The client always verifies the server certificate. It refuses to send a token over plain `http://` to anything but a loopback address; the gateway itself only allows a non-loopback admin listener with mutual TLS.

## Read

```sh
ferrum admin get > live.yaml       # the configuration, as YAML; the revision goes to standard error
ferrum admin get -o json           # the same as JSON
ferrum admin get --composed        # tenancy mode: the composed configuration with every tenant's objects
```

The output is the canonical form the server stores: keys in a fixed order, defaults filled in, secrets redacted (credentials inside URLs). File paths are kept. What `get` prints can be edited and applied again.

## Change

Edit a file, compare it with the live configuration, then apply it:

```sh
ferrum admin diff -f gateway.yaml
```

```text
--- live configuration (revision 3)
+++ gateway.yaml
@@ -7,7 +7,7 @@
 - id: orders
   listener: public
   host: api.example.com
-  pathPrefix: /orders
+  pathPrefix: /v2/orders
   upstream: order-service
 upstreams:
 - id: order-service
```

Both sides are put in the same canonical form first, so the key order, comments, quoting or JSON-versus-YAML of your file never show up as differences. Only a change in meaning does.

```sh
ferrum admin apply -f gateway.yaml             # shows the diff and asks before writing
ferrum admin apply -f gateway.yaml --dry-run   # the server validates the file; nothing is written
ferrum admin apply -f gateway.yaml --yes       # no question (scripts, CI)
```

What `apply` does:

1. It decodes the file with the gateway's own strict parser, so a typo fails here with the field path.
2. It reads the live configuration and its revision, and shows the difference. When there is none, it prints `unchanged` and writes nothing (an identical write would still create a new revision).
3. It asks for confirmation on a terminal. Without a terminal it needs `--yes`.
4. It sends the file unchanged, with `If-Match` set to the revision it compared against. If anybody changed the configuration in between, the server refuses with 412 and `apply` stops with exit code 4: run it again to see the new difference.

`--dry-run` runs the server's full validation, including the checks that only the running gateway can do (TLS files on that host, listeners that need a restart). `ferrum admin validate -f FILE` does the same without the diff.

> **Note:** File paths in a configuration sent through the API are resolved on the gateway host, relative to the gateway's working directory. Use absolute paths. A gateway that loaded its configuration from a file shows the paths resolved against that file's directory, so a relative path in your copy appears in the diff.

## Roll back

```sh
ferrum admin status                  # lists the revisions you can roll back to
ferrum admin rollback --to 2         # asks first; --yes to skip the question
```

A rollback publishes the content of revision 2 as a new revision. The API cannot return an old revision's content, so `rollback` shows no diff; `get` afterwards shows the result.

## Tenants

With [multi-tenancy](multi-tenancy.md), a tenant manages its own slice with its own token:

```sh
export FERRUM_ADMIN_TENANT=acme FERRUM_ADMIN_TOKEN_FILE=/etc/ferrum/acme.token
ferrum admin tenant get > acme.yaml
ferrum admin tenant diff -f acme.yaml
ferrum admin tenant apply -f acme.yaml
ferrum admin tenant status
ferrum admin tenant audit --limit 20
ferrum admin tenant assets put web.pem -f web.pem
```

The platform token lists tenants with `ferrum admin tenants`. A tenant's `--dry-run` and `validate` spend the tenant's write budget, like a write. Objects of other tenants that the server excluded from the composed configuration are listed as warnings after a write.

## Output and exit codes

`-o json` prints the API's answer as JSON for scripts, `-o yaml` as YAML. `--no-color` (or `NO_COLOR`) turns off colour in diffs.

| Code | Meaning |
|---|---|
| 0 | Success, or `diff` found no difference. |
| 1 | Failure: the server could not be reached, refused the credentials or the change, or the file is invalid. The server's error code, field and request id are printed. |
| 2 | Usage error. |
| 3 | `diff` or `apply --dry-run` found differences. |
| 4 | The configuration changed since it was read (412). Safe to run again. |

In CI, `ferrum admin diff -f gateway.yaml` exits 3 when the gateway has drifted from the file in the repository, and `ferrum admin apply -f gateway.yaml --yes` deploys it.
