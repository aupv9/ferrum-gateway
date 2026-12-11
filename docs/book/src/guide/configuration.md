# Configuration overview

This page explains how a standalone Ferrum Gateway is configured: the file format, the top-level structure, how the `check` and `run` commands validate a file, how secrets are referenced and how a new configuration is applied. Read it first, then follow the task pages in this section. The key-by-key reference is the [configuration reference](../reference/configuration.md).

## File format

A configuration is one YAML document.

- The file must be UTF-8 and at most 1 MiB. JSON also works, because JSON is a subset of YAML.
- Keys are camelCase (`pathPrefix`, `timeoutMs`).
- Unknown keys are rejected, so a typo fails validation instead of being ignored. Duplicate keys, YAML merge keys (`<<`) and unsupported tags are rejected too.
- Booleans must be `true` or `false`. Values such as `yes` and `on` are not booleans.
- More than one YAML document in a file is an error.
- Errors carry a field path and, for syntax and schema problems, a line and column, for example `routes[0].timeoutMS: unknown field at line 5, column 86`.
- A relative file path inside the file (certificates, JWKS, secrets, CA files) resolves against the directory that holds the configuration file, not against the working directory.

## Structure

```yaml
# Skeleton, not a complete configuration
apiVersion: ferrum.io/v1alpha1   # required, the only accepted value
listeners: []                     # required, at least one
routes: []                        # required, may be empty
upstreams: []                     # required, may be empty
limits: {}                        # optional
admin: {}                         # optional
telemetry: {}                     # optional
tenancy: {}                       # optional
```

| Section | Purpose | Guide |
|---|---|---|
| `listeners` | Addresses the gateway binds. Each is `http` or `https`. | [Listeners and TLS](tls.md) |
| `routes` | Match a request (host, path, method, headers, query) and choose an action: forward to an upstream, split between upstreams, or redirect. Policies attach here. | [Routing](routing.md), [Authentication, rate limits and transforms](policies.md) |
| `upstreams` | Backend endpoints, load balancing, health checks, circuit breaker, TLS to the backend. | [Upstreams and load balancing](upstreams.md), [Health checks, retries and circuit breaking](resilience.md) |
| `limits` | Header size, body size, in-flight requests and connections. | [Reload, drain and lifecycle](lifecycle.md#limits-and-descriptors) |
| `admin` | The runtime management API. Off unless present. | [Admin API](admin-api.md) |
| `telemetry.otel` | OTLP trace export. Off unless enabled. | [Observability](observability.md) |
| `tenancy` | Delegated multi-tenancy. Off unless present. | [Multi-tenancy](multi-tenancy.md) |

Every object that other objects refer to has an `id` (`name` for listeners). Identifiers are non-empty, contain no whitespace or control characters and must be unique within their section. A route names its listener and its upstream by these identifiers, and validation fails if the target does not exist.

A minimal complete configuration:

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
```

Two things surprise newcomers:

- Endpoint addresses are `IP:port` socket addresses. Hostnames are not resolved, and `0.0.0.0` or port 0 is rejected.
- Settings that are not part of the file, such as shutdown grace and connection timeouts, are environment variables. See [Reload, drain and lifecycle](lifecycle.md#runtime-budgets) and the [environment variable reference](../reference/environment.md).

## Versioning

`apiVersion: ferrum.io/v1alpha1` is the only accepted value, and any other value fails with `apiVersion: expected ferrum.io/v1alpha1`. The schema is versioned and JSON-compatible by design ([ADR-0004](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0004-versioned-configuration.md)). Ferrum is pre-1.0 and the schema is alpha: new keys have been added release by release, but you should read the [changelog](../project/changelog.md) before upgrading.

The same schema and the same validation engine serve every configuration source: the YAML file, the [Admin API](admin-api.md) (`PUT /v1/config` takes the same document as JSON or YAML) and the Kubernetes controller. A configuration that passes `ferrum check` is therefore valid for all of them.

## Validate before you run

There are three levels of validation.

| Command | Checks | Reads secrets | Binds sockets |
|---|---|---|---|
| `ferrum check <file>` | Schema, cross-references, route precedence conflicts, TLS certificate and key files, upstream CA files | No | No |
| `ferrum check --deep <file>` | All of the above, plus JWKS files, HMAC secret files, the admin token file (size and permissions), admin mTLS material, tenant token files | Yes | No |
| `ferrum run <file>` | Everything in `--deep`, then restores persisted admin state if any and starts | Yes | Yes |

`check` prints `Configuration is valid.` and exits 0. On failure it prints the file, the field path and the reason to stderr and exits 1.

```text
$ ferrum check config/examples/api-gateway.yaml
Configuration is valid.
$ ferrum check broken.yaml
broken.yaml: listeners[1].bind: listener binding conflicts
```

Use `check` in CI, where secrets are not available. Use `check --deep` on the target host, or in a deployment step that has the real files. `run` refuses to start on any failure and exits 1, so a bad deep check is a failed start, never a half-started gateway. Exit code 2 means a usage error (unknown command or missing argument).

A secret file that is missing, too short or readable by group or others fails the deep check:

```text
$ ferrum check --deep gateway.yaml
gateway.yaml: routes[0].auth.jwt.hmacSecretFile: cannot access file (No such file or directory (os error 2))
```

What validation guarantees:

- Every `listener`, `upstream` and mirror reference exists.
- A TLS certificate chain parses, its key matches the leaf, and the leaf is inside its validity period (so an expired certificate fails `check` as well).
- Two routes that no request could tell apart on one listener are a conflict (`conflicts with an earlier route on this listener`). See [Routing](routing.md#precedence).
- Numeric ranges, header names and values, URLs and CIDRs are well formed.

What it cannot guarantee: that an upstream is reachable, that a JWKS URL answers, or that a certificate is trusted by your clients.

## Editor support

Ferrum publishes a JSON Schema for each configuration document, so an editor can complete keys, show what each one means and flag mistakes while you type. `ferrum schema` prints the schema that matches your binary:

```sh
ferrum schema config > ferrum.schema.json          # the gateway configuration
ferrum schema tenant-slice > slice.schema.json     # a tenant's slice (PUT /v1/tenants/{t}/config)
ferrum schema tenancy > tenancy.schema.json        # the tenancy policy (the Helm chart's tenancy.yaml)
```

Each release also attaches the three files, and they are in the repository under `crates/ferrum-config/schema/`. With VS Code and the YAML extension (yaml-language-server), point a file at a schema with a first-line comment:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/aupv9/ferrum-gateway/v0.1.0/crates/ferrum-config/schema/config.v1alpha1.json
apiVersion: ferrum.io/v1alpha1
```

or map file names in the editor settings:

```json
{
  "yaml.schemas": {
    "./ferrum.schema.json": ["ferrum.yaml", "gateways/*.yaml"],
    "./slice.schema.json": ["tenants/*.yaml"]
  }
}
```

The files in `config/examples/` carry such a comment already. Use the schema of the release you run; the URL above names the tag.

The schema checks structure and each field on its own: types, unknown keys, enum values, numeric limits, the format of hosts, ids, headers, addresses and URLs, and rules inside one object (`path` or `pathPrefix`, exactly one of `upstream`, `backends` and `redirect`, the JWT algorithm and key source, and so on). It does not check references between objects, duplicate ids, route conflicts, files or tenant policy, so `ferrum check` stays the final word. The schema is also stricter than the parser about scalar types: `id: 123` is flagged although Ferrum would read it as the string `"123"`; quote such values.

## Secrets and file references

Ferrum never takes secrets inline. Keys, tokens and certificates are files, referenced by path.

| Reference | Where | Rules |
|---|---|---|
| `tls.certFile`, `tls.keyFile`, `tls.certificates[]` | HTTPS listener | PEM, at most 1 MiB each, key unencrypted |
| `auth.jwt.jwks.file` | route | JSON Web Key Set with a `keys` array, within `maxKeys` and `maxBytes` |
| `auth.jwt.hmacSecretFile` | route | 32 to 4096 bytes after trimming whitespace, not accessible by group or others (`chmod 600`) |
| `admin.authTokenFile` | admin | same rules as the HMAC secret |
| `admin.mtls.*`, `tenancy.tenants[].tokenFile` | admin, tenancy | PEM files and token files with the same rules |
| `caFile` | upstream | PEM bundle that verifies the backend certificate |

Error messages never echo file contents, and the admin API redacts secrets (file paths stay visible, key material never does). Create a secret file with correct permissions like this:

```sh
umask 077
head -c 48 /dev/urandom | base64 | tr -d '\n=/+' > admin.token
```

Paths inside a configuration uploaded through the Admin API resolve against the process working directory because there is no file directory to anchor them. Use absolute paths there.

## Examples directory

The repository ships runnable examples in [`config/examples/`](https://github.com/aupv9/ferrum-gateway/tree/main/config/examples). All but two pass `ferrum check` from a checkout: `standalone-https.yaml` needs the certificate files it names (create them first), and `tenancy-slice.yaml` is a tenant slice, not a full configuration.

| File | What it shows |
|---|---|
| [`standalone-http.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/standalone-http.yaml) | Smallest realistic file: one HTTP listener, one route, two weighted endpoints, active health check, limits |
| [`standalone-https.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/standalone-https.yaml) | HTTPS listener with a default certificate and commented SNI options |
| [`api-gateway.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/api-gateway.yaml) | JWT authentication, rate limits, header transforms, circuit breaker, least-active balancing, retries, WebSocket opt-in, admin API, OTLP export |
| [`grpc.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/grpc.yaml) | gRPC (HTTP/2 upstream) and WebSocket routes |
| [`tenancy.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/tenancy.yaml) | Platform configuration with two tenants, budgets, destination policy and a grant |
| [`tenancy-slice.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/tenancy-slice.yaml) | The slice one tenant submits through the admin API |
| [`docker-http.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/docker-http.yaml) | A container-friendly HTTP configuration (listens on `0.0.0.0:8080`, routes `/echo`) |
| [`demo-local.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/demo-local.yaml) | A loopback demo with an HS256 JWT route, a rate limit and the admin API (see the acceptance document) |

Some examples reference secret files such as `jwks.json` or `/etc/ferrum/admin.token` that do not exist in a checkout. Plain `ferrum check` does not read secrets, so it passes anyway. To use `--deep`, create the files first.

## How a configuration is applied

You change a running gateway in one of three ways, and all of them use the same path:

1. Edit the file and send `SIGHUP`.
2. `PUT /v1/config` on the [Admin API](admin-api.md).
3. Roll back to a retained revision through the Admin API.

Each way validates the full candidate (schema, assets, and a trial compile against the live data plane), compiles it into an immutable routing snapshot and swaps that snapshot in with one atomic step. A request sees either the old configuration or the new one, never a mixture. Requests already in flight finish on the snapshot they started with. If any step fails, nothing changes and the previous configuration keeps serving (the last-known-good). The details, including which settings need a restart, are in [Reload, drain and lifecycle](lifecycle.md).

## Next steps

- [Listeners and TLS](tls.md)
- [Routing](routing.md)
- [Configuration reference](../reference/configuration.md) for every key
