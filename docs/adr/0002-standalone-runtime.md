# ADR-002 Standalone runtime

**Status** — Accepted (implemented in v0.1; see [ACCEPTANCE](../ACCEPTANCE.md)).

Deploy one multithreaded process for standalone operation. Keep the default request path independent of databases, Redis and synchronous control-plane calls.

Introduce the Kubernetes controller as a separate reconciler in v0.3. It consumes configuration model and transport contracts.
