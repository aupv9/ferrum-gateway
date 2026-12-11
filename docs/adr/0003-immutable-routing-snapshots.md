# ADR-003 Immutable routing snapshots

**Status** — Accepted (implemented in v0.1; see [ACCEPTANCE](../ACCEPTANCE.md)).

Compile configuration into immutable snapshots and use ArcSwap to publish them within a process. Serialize publication and retain one Arc per request for consistent routing across reloads.

Keep mutable health, connection pool and quota state outside snapshots. Bound their cardinality and limit snapshot retention.
