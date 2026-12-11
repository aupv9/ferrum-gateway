# ADR-008 Configuration schema and admin client

**Status** — Accepted (implemented; see [config-tooling-design.md](../config-tooling-design.md) and [ACCEPTANCE](../ACCEPTANCE.md) section 17).

## Context

Ferrum is configured by a YAML file (`ferrum check`, then `SIGHUP`) or through the admin API. Neither gives an author help
while writing: no completion, no inline errors, no way to see what a change will do to the running gateway before it
is applied. Operators drive the admin API with curl, and must handle `ETag`/`If-Match`, redaction and error bodies by
hand.

Facts that constrain the answer:

- The configuration documents (`Config`, `TenantSlice`, `TenancyConfig`) are plain serde types in `ferrum-model`:
  camelCase, `deny_unknown_fields` everywhere, one internally tagged enum, no hand-written `Deserialize`. Their
  structure can be derived. Their constraints cannot: ranges, patterns and conditional rules live in the validators
  of `ferrum-config`, `ferrum-tenancy` and `ferrum-router`.
- `schemars` 1.2.3 is already in `Cargo.lock` (through kube and gateway-api). The v0.3 design recorded "not added:
  schemars directly" in the context of CRD generation.
- The admin API speaks HTTP/1.1 with JSON or YAML bodies, requires `If-Match` on every write, never short-circuits an
  identical write, and has no endpoint that returns the content of an old revision.
- The workspace already has a hyper HTTP/1 client pattern over tokio, tokio-openssl and Unix sockets (OTLP exporter,
  JWKS fetch). The binaries parse their arguments by hand.

## Decision

1. **Publish a JSON Schema (draft-07) for each configuration document**: the gateway configuration, the tenant slice
   and the tenancy policy. They are generated, not hand-written: `schemars` derives the structure from the model types
   (optional `schema` feature, off in every shipped build), and an overlay in `ferrum-config` adds descriptions,
   ranges, patterns and conditional rules. The overlay takes its limits from the validators' own constants and fails
   when it names a property that no longer exists. The generated files are committed and checked by a golden test;
   `ferrum schema` prints them.
2. **The schema is advisory; `ferrum check` stays authoritative.** The schema covers structure and per-field rules.
   Uniqueness, cross references, route conflicts, file checks and tenant policy remain code. The schema may be stricter
   than the parser about scalar quoting (`id: 123` is flagged although it parses); it must never reject a document
   that the gateway accepts in its canonical form, which tests enforce against every example and corpus document.
3. **Ship an admin client as `ferrum admin`** in the existing binary, built on a new library crate
   `ferrum-admin-client`. It offers status, get, validate, diff, apply, rollback and the tenant equivalents. `apply`
   shows a diff, asks for confirmation (or `--yes`), skips a write when nothing changed, and always sends `If-Match`
   with the revision it diffed against, so a concurrent change fails with a dedicated exit code instead of being
   overwritten.
4. **No new runtime dependencies for the client.** It reuses hyper, tokio-openssl and openssl, parses arguments by hand
   like the other binaries, and implements its line diff itself. The only additions are `schemars` (optional, already in
   the lockfile), the `serialize` feature of `serde-saphyr` (its dependencies are already in the lockfile). The schema tests use a
   small hand-written validator for exactly the keywords the schemas use, not a validator crate.

## Consequences

- Editors validate configuration as it is typed; the schema is also the contract a future UI can build on.
- Every new configuration field needs a schema description and, if it has limits, an overlay entry; tests fail
  otherwise. Reviewers see schema changes as a diff of the committed files.
- The redaction used by `GET /v1/config` moves to `ferrum-config` so the client can apply it to a local file before
  diffing; it is corrected to redact only strings (it turned `allowCredentials: true` into a string that cannot be
  written back).
- `rollback` cannot show a diff until the API can return an old revision's content (a possible follow-up).
- Supersedes the "not added: schemars directly" note of the v0.3 design for this purpose; the Kubernetes CRDs are
  still the upstream Gateway API files.
