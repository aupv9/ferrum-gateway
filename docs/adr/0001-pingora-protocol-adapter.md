# ADR-001 Pingora protocol adapter

**Status** — Accepted for the loopback prototype.

Pingora owns protocol parsing, listeners, the proxy lifecycle and upstream pooling. Ferrum owns configuration, routing and policies. The `ferrum-proxy` crate is the adapter boundary.

Pin Pingora 0.9.1 from crates.io for the F-002 example. The [spike report](../spikes/F-002-pingora.md) records the verified protocol paths and advisory review.
