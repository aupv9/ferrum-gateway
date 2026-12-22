//! Ferrum Kubernetes controller (v0.3 design sections 8 and 9).
//!
//! Layout follows the design: `config` (flags), `stores` (informers, `ClusterView`, event index),
//! `queue` (coalescing work queue), `reconcile` (one Gateway), `provision` (data plane builders),
//! `status` (status merge and writer), `acks` (ACK ConfigMap and `Programmed`), `leader` (Lease),
//! `fence` (leadership fencing of writes), `health` (healthz, readyz, metrics). `api` is the seam over the Kubernetes API for writes.

pub mod acks;
pub mod api;
pub mod config;
pub mod fence;
pub mod health;
pub mod jwt_policy;
pub mod leader;
pub mod policy;
pub mod provision;
pub mod queue;
pub mod ratelimit_policy;
pub mod reconcile;
pub mod status;
pub mod stores;
pub mod util;
pub mod validate;

#[cfg(test)]
mod fake;
