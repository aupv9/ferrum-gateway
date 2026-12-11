# Configuration tooling: JSON Schema and `ferrum admin`

Status: implemented ([ACCEPTANCE](ACCEPTANCE.md) section 17); design of [ADR-008](adr/0008-config-schema-and-admin-client.md). Scope: an editor schema for the configuration
documents, and a command-line client for the admin API. Out of scope: a web UI, client context files, an endpoint for
old revision content, generating the reference tables from the schema, SchemaStore submission.

## 1. Facts the design rests on

- **Documents.** `ferrum_model::Config` (root of `ferrum check`), `TenantSlice` (body of `PUT /v1/tenants/{t}/config`)
  and `TenancyConfig` (the Helm chart's `tenancy.yaml`). 53 serde types in `crates/ferrum-model/src/lib.rs`, all with
  `rename_all = "camelCase", deny_unknown_fields`; one internally tagged enum (`PathModifier`, tag `type`); unit enums in
  camelCase or lowercase (`JwtAlgorithm` verbatim); defaults via `default = "fn"` and the `Default` impls of `Limits`
  and `TenantBudgets`; leaves are `SocketAddr`, `PathBuf`, integers, strings, one `f64`. No maps, no flatten, no
  untagged enums, no custom `Deserialize`.
- **Parser.** serde-saphyr, strict (no merge keys, strict booleans, one document, 1 MiB). JSON is accepted as YAML.
  Scalars are looser than JSON Schema: a quoted integer or an unquoted `123` for a string field parse.
- **Validation.** Ranges, patterns and cross-field rules are in `ferrum-config` (`lib.rs`, `v02.rs`, `v03.rs`,
  `tenancy/*`), `ferrum-tenancy` (ids, CIDR, hosts) and `ferrum-router` (route host grammar, conflicts). Some limits
  are named constants, some are inline literals.
- **Admin API.** See [admin-api.md](admin-api.md). Writes need `If-Match` (428 without, 412 on a stale revision); errors
  are `{code, message, field, requestId}` (tenant 422s add `violations`); identical writes mint a new revision; in
  tenancy mode the platform `ETag` is the platform revision while rollback targets a composed revision; there is no
  endpoint for an old revision's content. `GET /v1/config` returns the configuration through `redact_config`.
- **Client building blocks.** hyper `client::conn::http1` over `TcpStream`, tokio-openssl or `UnixStream`, as in
  `ferrum-telemetry/src/otlp.rs` and `ferrum-policy/src/jwks.rs`; an mTLS client in `ferrum-admin/tests/hardening.rs`.

## 2. JSON Schema

### 2.1 Generation

```
ferrum-model   [feature schema]  #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))] on every document type
ferrum-config  [feature schema]  src/schema/{mod,generate,overlay}.rs
               schema/config.v1alpha1.json, tenant-slice.v1alpha1.json, tenancy.v1alpha1.json   (committed)
               pub const CONFIG, TENANT_SLICE, TENANCY: &str = include_str!(...)               (always available)
ferrum-bin     `ferrum schema [config|tenant-slice|tenancy]` prints the committed text
```

`generate()` runs `SchemaSettings::draft07().for_deserialize()` on the root type, then:

1. removes every derived `description` (model doc comments are written for developers);
2. removes non-standard `format` values that schemars adds to integers (`uint16`, `uint64`, ...), keeping
   `minimum`/`maximum`;
3. applies the overlay;
4. for the tenant slice, copies `Route` and `Upstream` into `TenantRoute` and `TenantUpstream` without the fields a
   tenant may not set (`tenant`, `scope`; `dynamic` restricted to `false`);
5. adds `$id`, `title` and `$comment` (generated, do not edit).

Draft-07 is used because it is the draft that yaml-language-server, VS Code's JSON support and ajv all handle.

### 2.2 Overlay

A small typed API over `serde_json::Value`, applied per definition and property:

```rust
def("RetryPolicy")
    .describe("Retries of idempotent requests on another endpoint.")
    .prop("maxExtraAttempts", |p| p.describe("Extra attempts after the first.").range(0, MAX_EXTRA_ATTEMPTS))
    .rule(if_then(present("codes"), prop_max("maxExtraAttempts", MAX_EXTRA_ATTEMPTS_WITH_CODES)));
```

- Every helper panics when the definition or property does not exist, so renaming a field without updating the
  overlay fails the tests.
- Limits come from the validators' constants. Inline literals in validators become named constants shared by both.
- Rules: `exactly_one_of`, `at_most_one_of`, `requires(a, b)`, `if_then`, `pattern`, `range`, `max_items`, `enum_only`.
- Descriptions are user-facing, adapted from [the configuration reference](book/src/reference/configuration.md). A
  test requires one on every property of every definition.

### 2.3 What the schema expresses

Expressed: types, required fields, `additionalProperties: false`, enum values, `apiVersion` constant, the
`PathModifier` union, defaults (from code), every numeric range and array limit, id/host/header/method/CIDR/URL
patterns, and the per-object conditional rules (`path` xor `pathPrefix`; exactly one of `upstream`, `backends`,
`redirect`; `percent` xor `fraction`; `bind` xor `unixSocket`; `certFile` with `keyFile`; rate-limit key `header`
needs `header` and `jwtClaim` needs `claim`; HS* algorithms need `hmacSecretFile` and no `jwks`, others need `jwks`;
`jwks` needs `file` or `url`; `https` with `tls`, `tls` needs `tlsName`; retry attempt limits; endpoints unless
`dynamic`).

Not expressed (code only): uniqueness, cross references, route conflicts, bind overlaps, comparisons between fields,
file checks, tenancy composition and policy. Documentation says the schema is advisory and `ferrum check` decides.

Scalars are typed in their canonical form; the schema can flag `id: 123` that the parser accepts.

### 2.4 Tests (`crates/ferrum-config/tests/schema.rs`, `required-features = ["schema"]`)

- Golden: generated text equals the committed files (`UPDATE_GOLDEN=1` regenerates).
- Description coverage: every property has a description.
- Acceptance: every `config/examples/*.yaml`, every valid document of `fuzz/corpus/{config_parse,tenant_slice}`, and
  every complete YAML block (with `apiVersion`) in `docs/book` validates; blocks meant to be invalid carry a marker.
- Rejection: a table of invalid snippets, each rejected by the schema and by `ferrum_config::parse`.
- The validator is hand-written (`tests/schema/validator.rs`) for exactly the keywords the generated schemas use, and a
  test fails if a schema uses any other keyword. Patterns are written to mean the same in ECMA-262 and the `regex`
  crate. A validator crate (`jsonschema`, `boon`) was rejected as about fifteen new crates for a test
  ([dependencies.md](dependencies.md)).

### 2.5 Distribution

- `ferrum schema <document>` (offline, version-matched).
- `config/examples/*.yaml` carry a `# yaml-language-server: $schema=...` modeline with a relative path.
- The release attaches the three files; documentation shows `yaml.schemas` settings with
  `https://raw.githubusercontent.com/aupv9/ferrum-gateway/<tag>/crates/ferrum-config/schema/<file>`.

## 3. `ferrum admin`

### 3.1 Structure

```
ferrum-config        pub fn decode(&[u8]) -> Result<Config, ConfigError>   strict decode, no validation, no file access
                     pub mod redact   (moved from ferrum-admin, re-exported there; redacts strings only)
ferrum-admin-client  transport.rs  tcp | tls (tokio-openssl, optional client certificate) | unix
                     client.rs     typed endpoints, ETag handling, error decoding
                     diff.rs       Myers line diff, unified output
                     render.rs     YAML/JSON/text output
                     cli/          argument parsing and one module per command
ferrum-bin           ["admin", rest @ ..] => ferrum_admin_client::cli::run(rest)
```

### 3.2 Connection

Flags override environment variables; there is no implicit default server.

| Flag | Environment | Meaning |
|---|---|---|
| `--server URL` | `FERRUM_ADMIN_URL` | `http://127.0.0.1:9901`, `https://host:port`, `unix:///path/admin.sock` |
| `--token-file PATH` | `FERRUM_ADMIN_TOKEN_FILE`, `FERRUM_ADMIN_TOKEN` | bearer token; no `--token` flag (it would show in `ps`); warns if the file is readable by group or others |
| `--cert`, `--key`, `--cacert`, `--tls-server-name` | `FERRUM_ADMIN_CERT`, `_KEY`, `_CACERT`, `_TLS_SERVER_NAME` | mTLS |
| `--tenant ID` | `FERRUM_ADMIN_TENANT` | tenant endpoints |
| `-o yaml\|json\|text`, `--timeout SECS`, `--yes` | | |

Transport rules: one connection per request on a current-thread tokio runtime; 5 s connect timeout, 30 s request
timeout; responses capped at 16 MiB; no redirects; TLS always verifies the server (system roots plus `--cacert`); the
client refuses to send a token over `http://` to a host that is not loopback.

### 3.3 Commands

```
ferrum admin status
ferrum admin get [--composed] [-o yaml|json]
ferrum admin validate -f FILE
ferrum admin diff -f FILE
ferrum admin apply -f FILE [--dry-run] [--yes]
ferrum admin rollback --to N [--yes]
ferrum admin tenants
ferrum admin tenant (status|get|validate|diff|apply|rollback|audit [--limit N]) --tenant ID ...
ferrum admin tenant assets (list | put NAME -f FILE | delete NAME) --tenant ID
ferrum admin metrics [--tenant ID]
```

### 3.4 diff and apply

`diff`: read the file (at most 1 MiB) and `decode` it (errors carry the field path); redact it; `GET` the live
document and its revision; render both as YAML from `serde_json::Value`; print a unified diff (3 lines of context,
colour on a terminal).

`apply`: as `diff`, then

- no difference: print `unchanged (revision N)` and do not write, because an identical write would still mint a
  revision. Exception: when redaction changed the local document (credentials in a URL), equality cannot be decided,
  so the write goes ahead and the output says why;
- show the diff and ask for confirmation on a terminal; without a terminal `--yes` is required;
- `PUT` the file's bytes unchanged (content type from the extension or the first byte) with `If-Match: N`, so the server
  parses exactly what the author wrote;
- print `revision N -> M (digest ...)`; in tenancy mode the platform revision is used for `If-Match` and display.

`apply --dry-run`: diff, then `POST config:validate` (full server-side validation and preflight), no write. Tenant
validation spends the tenant's write budget, which the help text says.

`rollback --to N`: read `/v1/status`, check that N is retained (listing the valid targets otherwise), confirm, then
`POST config:rollback` with `If-Match` set to the current revision. There is no diff, because old revisions cannot be
read over the API.

Errors print as `error: <code>: <message> (field <f>, request <id>)`, plus `violations` for tenant 422s and the wait
for 429s.

### 3.5 Exit codes

| Code | Meaning |
|---|---|
| 0 | success; `diff` found no difference |
| 1 | failure: connection, authentication, rejected by the server, invalid file |
| 2 | usage error |
| 3 | `diff` or `apply --dry-run` found differences |
| 4 | the revision changed since it was read (412); safe to re-run |

### 3.6 Arguments

Parsed by hand like `ferrum-controller/src/config.rs`: long flags only, `--flag value` and `--flag=value`, environment
fallbacks, `--help` on every command.

## 4. Fixes made along the way

- `redact` turned `cors.allowCredentials: true` into `"[redacted]"`, so a document read with `GET` could not be written
  back. Only strings are redacted now.

Found and recorded, not changed here: the admin documentation says a read-only identity may call `config:validate`
(it gets 403), that tenant validation does not spend the write budget (it does), that changing the `admin` section is
refused with 422 (nothing refuses it), and implies `maxBodyBytes` above 1 MiB is useful for configuration bodies (the
parser caps them at 1 MiB). The first, second and fourth are documentation fixes; the third needs a decision.

## 5. Verification

- Workspace gate: fmt, clippy with all features, tests with all features, `cargo deny`, `cargo audit`, lockfile diff
  reviewed.
- Schema: golden, coverage, acceptance and rejection tests; manual check in VS Code with yaml-language-server.
- Client: in-process tests against `AdminServer` (TCP, mTLS, Unix socket; 401, 403, 412, 428, 429, read-only refusal,
  unchanged apply, rollback); `tests/integration/admin_cli_smoke.py` against the real binary, including a concurrent
  write between diff and apply (exit 4) and the tenant flows; all existing smoke and security suites.
