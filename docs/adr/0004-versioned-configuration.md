# ADR-004 Versioned configuration

**Status** — Accepted (implemented; see [ACCEPTANCE](../ACCEPTANCE.md)).

Use YAML for standalone configuration with a versioned, JSON-compatible schema. Use JSON for the future admin API. Validate and compile before publication.

Use a shared routing engine for file, admin and Kubernetes configuration sources. Kubernetes route precedence follows Gateway API semantics.
