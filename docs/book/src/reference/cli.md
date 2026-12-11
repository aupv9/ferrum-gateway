# Command line

This page documents the `ferrum` binary: its commands, exit codes and the signals it handles while running. Use it when you start the gateway from a shell, a container or a service manager.

`ferrum` has no global flags besides `--help` and `--version`. The gateway itself is configured in the YAML file ([Configuration reference](configuration.md)) and a few [environment variables](environment.md). The Gateway API controller is a separate binary, `ferrum-controller`; see [Controller flags and Helm values](controller.md).

## Synopsis

```text
ferrum check [--deep] <config.yaml>
ferrum run <config.yaml>
ferrum run --kubernetes-secret <ns>/<name> [--kubernetes-status <ns>/<name>]
ferrum admin <command> [flags]
ferrum schema <config | tenant-slice | tenancy>
ferrum version
ferrum [--help | --version]
```

`ferrum --help` (also `-h`, `help`, or no arguments) prints:

```text
Ferrum Gateway

Usage:
  ferrum check [--deep] <config.yaml>
  ferrum run <config.yaml>
  ferrum admin <command> ...       (ferrum admin --help)
  ferrum schema <config | tenant-slice | tenancy>
  ferrum version
  ferrum [--help | --version]

`admin` inspects and changes a running gateway through its admin API: status, get, diff, apply, rollback.
`schema` prints the JSON Schema of a configuration document, for editors (yaml-language-server).

`run --kubernetes-secret` (build feature `kubernetes`) boots from a Kubernetes config Secret, watches it, and
reports ACK/NACK into the status ConfigMap; it excludes a config path.

`check` validates the schema and cross-references without reading secrets;
`check --deep` also validates referenced files (JWKS, HMAC and admin token files,
admin mTLS material) exactly as `run` does before serving.

Exit codes: 0 success, 1 invalid config or startup failure, 2 usage error (`admin` adds 3 and 4, see its help).
```

Only `ferrum admin` has its own help (`ferrum admin --help`); `ferrum run --help` is a usage error (exit 2).

## `ferrum check`

Validates a configuration file and exits. It binds no sockets and does not start the gateway.

| Form | What it checks |
|---|---|
| `ferrum check <config>` | Schema, limits and cross-references (listener, upstream and route ids). It reads listener TLS certificates, keys and upstream CA files, because their validity is part of the config. It does not read secrets. |
| `ferrum check --deep <config>` | Everything above, plus what `run` verifies before it serves: JWKS files, HMAC secret files, admin and tenant token files (size, owner-only mode) and admin mTLS material. |

`--deep` must come before the path. On success `check` prints `Configuration is valid.` to standard output and exits 0. On failure it prints one line to standard error with the file name, the field path and the reason, and exits 1:

```text
$ ferrum check bad.yaml
bad.yaml: listeners: expected at least one listener
```

Run `check --deep` in CI and again on the target host (secret files and modes can differ there).

## `ferrum run <config>`

Loads the file, runs the deep checks, recovers persisted admin state if the admin API has any, and starts serving. The path is made absolute first, so a changed working directory does not break file references. The gateway:

1. raises the soft open-file limit (`RLIMIT_NOFILE`) to the hard limit, capped at 1,048,576, and logs the change to standard error. If the resulting limit is below 8,192 it warns that about half that many concurrent connections will exhaust it, because each proxied connection needs two descriptors;
2. binds every listener (a bind failure exits 1 and names the address);
3. reports ready on `/readyz` only after every listener accepts connections (when `FERRUM_METRICS_ADDR` is set).

The process stays in the foreground and writes the JSON access log and diagnostics to standard error. There is no daemon mode and no pidfile.

### `--kubernetes-secret`

```sh
ferrum run --kubernetes-secret <namespace>/<name> [--kubernetes-status <namespace>/<name>]
```

Boots from a config Secret written by `ferrum-controller` instead of a file, watches it for new revisions, and (with `--kubernetes-status`) reports an acknowledgement into a status ConfigMap. This is how the provisioned data-plane pods run. Rules:

- It needs a build with the `kubernetes` cargo feature, which the container image has. A build without it exits 2 with `--kubernetes-secret and --kubernetes-status need a build with the kubernetes feature`.
- It excludes a config path. Both flags accept `--flag value` and `--flag=value`. A flag given twice, an unknown `--flag`, or `--kubernetes-status` without `--kubernetes-secret` exits 2.
- `--kubernetes-status` needs `FERRUM_POD_NAME`, `FERRUM_POD_NAMESPACE` and `FERRUM_POD_UID` in the environment.
- At boot it waits for the Secret and retries with backoff for up to 120 seconds, then exits 1. It uses the in-cluster service account, or `KUBECONFIG` outside a cluster.
- The admin API is not available in this mode (a config with an `admin` section is rejected), and listener changes need a pod restart. See [Data-plane provisioning](../kubernetes/data-plane.md).

> **Note:** Outside a cluster this command will contact whatever cluster your `KUBECONFIG` points to. Do not use it to try out the flag.

## `ferrum schema <document>`

Prints the JSON Schema (draft-07) of a configuration document to standard output and exits 0: `config` (the gateway configuration), `tenant-slice` (a tenant's slice) or `tenancy` (the tenancy policy). An unknown name is a usage error (exit 2). The schema matches the binary's version; see [Editor support](../guide/configuration.md#editor-support).

## `ferrum admin <command>`

The admin API client: `status`, `get`, `validate`, `diff`, `apply`, `rollback`, `metrics`, `tenants` and the `tenant` commands. It needs a running gateway with the admin API enabled. See [Managing a running gateway with `ferrum admin`](../guide/admin-cli.md) for the commands, connection flags and environment variables.

## `ferrum version`

`ferrum version`, `ferrum --version` and `ferrum -V` print `ferrum 0.1.0` (the crate version) and exit 0.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | `check` passed, `version` or `--help` printed, or `run` shut down cleanly after SIGTERM. |
| 1 | Invalid configuration, a failed asset check (unreadable or too-open secret file), a startup failure (listener bind failure, bad admin token, unrecoverable persisted state, invalid environment variable), or an abnormal failure while running. |
| 2 | Usage error: unknown command, missing config path, bad `--kubernetes-*` flags. The usage text goes to standard error. |
| 3, 4 | `ferrum admin` only: differences found (`diff`, `apply --dry-run`), and a configuration changed since it was read. See [its exit codes](../guide/admin-cli.md#output-and-exit-codes). |

## Signals

Handled by `ferrum run`:

| Signal | Behaviour |
|---|---|
| `SIGHUP` | Re-reads the config file and applies it as a new revision. Validation covers the schema, asset files and a dry-run compile. If anything fails the previous configuration and certificates stay active and the failure is counted in `reload_total{result="failure"}`; a success logs `Configuration applied (revision N).` Changes that need a restart (listeners, `limits.maxInFlight`, `limits.maxConnections`, `admin`) are rejected. With the admin API enabled, SIGHUP submits the file through the same path as `PUT /v1/config`. |
| `SIGTERM` | Graceful drain, bounded by `FERRUM_SHUTDOWN_GRACE_MS` (default 30 s) from the moment of the signal. In order: `/readyz` starts answering 503 `draining` and new requests are refused, the listeners stop accepting, then admitted requests finish. Queued trace spans are flushed within what remains of the deadline. If requests are still running at the deadline they are abandoned and their count is logged. Exit 0. |
| `SIGINT` | Same admission close and stop-accepting steps, but the process does not wait for in-flight requests. Use SIGTERM for a clean stop. |

Container runtimes and Kubernetes send SIGTERM by default; the image sets `STOPSIGNAL SIGTERM`. Set the pod's `terminationGracePeriodSeconds` above `FERRUM_SHUTDOWN_GRACE_MS` (the provisioned data planes use 45 s against the 30 s default). More in [Reload, drain and lifecycle](../guide/lifecycle.md).
