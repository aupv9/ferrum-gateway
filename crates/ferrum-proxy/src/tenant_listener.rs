//! Tenant-dedicated listener admission (FR-17, F-029; closes the v0.4 gap "client connection
//! caps are not attributable to a tenant before routing").
//!
//! A listener with `tenant` set belongs to one tenant (the config layer guarantees that only
//! that tenant's routes attach, that platform routes are refused and that only that tenant's
//! host claims and certificates live on it). When it also sets `maxConnections`, that value is
//! the tenant's connection cap, counted per listener at accept time, before TLS and routing, so
//! a refusal is attributable to the tenant that owns the listener and a flood on it never
//! consumes the global connection permits of other listeners.
//!
//! Wiring (done by the integration agent, nothing here edits the other proxy files):
//!
//! 1. `lib.rs`: `mod tenant_listener;` and, in `run`, before the listener loop,
//!    `let dedicated = tenant_listener::TenantListeners::from_listeners(&config.listeners);`
//!    (clone `config.listeners` first because the loop consumes it).
//! 2. `lib.rs`, in the per-listener loop, pass
//!    `dedicated.admission(&listener.name, connections.clone())` to `BoundListener::bind`
//!    instead of `connections.clone()` (the operations listener passes
//!    `ListenerAdmission::global_only(Arc::new(Semaphore::new(16)))`).
//! 3. `transport.rs`: `BoundListener.connections` becomes a `ListenerAdmission`; the accept loop's
//!    `self.connections.clone().try_acquire_owned()` becomes `self.admission.try_admit()`:
//!    `Ok(permit)` is held for the connection's lifetime exactly like the old permit, and any
//!    `Err(_)` bumps `connections_rejected` and `continue`s as before.
//! 4. Metrics: append `dedicated.render()` to the process metrics body and
//!    `dedicated.render_for_tenant(tenant)` to the tenant-scoped body.
//!
//! Dedicated listeners cannot change at runtime (listener changes need a restart), so the caps
//! are built once.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use ferrum_model::Listener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why a connection was refused at accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The listener's own `maxConnections` (the owning tenant's cap) was reached.
    ListenerCap,
    /// The process-wide `limits.maxConnections` was reached.
    Global,
}

/// Held for the lifetime of an accepted connection.
#[derive(Debug)]
pub struct AdmissionPermit {
    _listener: Option<OwnedSemaphorePermit>,
    _global: OwnedSemaphorePermit,
}

/// Counters of one dedicated listener (bounded: one entry per configured listener).
#[derive(Debug)]
struct Stats {
    listener: String,
    tenant: String,
    limit: Option<usize>,
    cap: Option<Arc<Semaphore>>,
    accepted: AtomicU64,
    rejected_cap: AtomicU64,
    rejected_global: AtomicU64,
}

/// Connection admission of one listener: its optional per-listener cap, then the global cap.
#[derive(Clone, Debug)]
pub struct ListenerAdmission {
    global: Arc<Semaphore>,
    stats: Option<Arc<Stats>>,
}

impl ListenerAdmission {
    /// Admission with no per-listener cap and no counters (every non-dedicated listener).
    pub fn global_only(global: Arc<Semaphore>) -> Self {
        Self {
            global,
            stats: None,
        }
    }

    /// Try to admit one connection. The per-listener cap is checked first so that a refusal
    /// caused by a tenant's own cap never touches (or is blamed on) the global budget; the
    /// listener permit is released again when the global cap refuses.
    pub fn try_admit(&self) -> Result<AdmissionPermit, Refusal> {
        let listener = match self.stats.as_ref().and_then(|s| s.cap.as_ref()) {
            Some(cap) => match cap.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    if let Some(stats) = &self.stats {
                        stats.rejected_cap.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(Refusal::ListenerCap);
                }
            },
            None => None,
        };
        match self.global.clone().try_acquire_owned() {
            Ok(global) => {
                if let Some(stats) = &self.stats {
                    stats.accepted.fetch_add(1, Ordering::Relaxed);
                }
                Ok(AdmissionPermit {
                    _listener: listener,
                    _global: global,
                })
            }
            Err(_) => {
                if let Some(stats) = &self.stats {
                    stats.rejected_global.fetch_add(1, Ordering::Relaxed);
                }
                Err(Refusal::Global)
            }
        }
    }
}

/// Every dedicated listener of a configuration.
#[derive(Debug, Default)]
pub struct TenantListeners {
    by_listener: BTreeMap<String, Arc<Stats>>,
}

impl TenantListeners {
    /// Build from the (composed) listeners. Listeners without `tenant` are ignored; a
    /// `maxConnections` without `tenant` is ignored too (the config layer rejects it).
    pub fn from_listeners(listeners: &[Listener]) -> Self {
        let mut by_listener = BTreeMap::new();
        for listener in listeners {
            let Some(tenant) = &listener.tenant else {
                continue;
            };
            let limit = listener
                .max_connections
                .map(|n| n.clamp(1, Semaphore::MAX_PERMITS));
            by_listener.insert(
                listener.name.clone(),
                Arc::new(Stats {
                    listener: listener.name.clone(),
                    tenant: tenant.clone(),
                    limit,
                    cap: limit.map(|n| Arc::new(Semaphore::new(n))),
                    accepted: AtomicU64::new(0),
                    rejected_cap: AtomicU64::new(0),
                    rejected_global: AtomicU64::new(0),
                }),
            );
        }
        Self { by_listener }
    }

    /// Admission for the named listener on top of the process-wide `global` permits.
    pub fn admission(&self, listener: &str, global: Arc<Semaphore>) -> ListenerAdmission {
        ListenerAdmission {
            global,
            stats: self.by_listener.get(listener).cloned(),
        }
    }

    /// Prometheus text for every dedicated listener. Labels are the listener name and the
    /// owning tenant id, both validated identifiers, one series set per configured listener.
    pub fn render(&self) -> String {
        self.render_where(|_| true)
    }

    /// The same, restricted to one tenant's listeners (the tenant-scoped metrics body).
    pub fn render_for_tenant(&self, tenant: &str) -> String {
        self.render_where(|s| s.tenant == tenant)
    }

    fn render_where(&self, keep: impl Fn(&Stats) -> bool) -> String {
        let rows: Vec<&Arc<Stats>> = self
            .by_listener
            .values()
            .filter(|s| keep(s.as_ref()))
            .collect();
        if rows.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        let mut family = |name: &str, help: &str, kind: &str, value: &dyn Fn(&Stats) -> u64| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for s in &rows {
                let _ = writeln!(
                    out,
                    "{name}{{listener=\"{}\",tenant=\"{}\"}} {}",
                    s.listener,
                    s.tenant,
                    value(s)
                );
            }
        };
        family(
            "tenant_listener_connections",
            "Connections currently held on a tenant-dedicated listener.",
            "gauge",
            &|s| {
                match (&s.cap, s.limit) {
                    (Some(cap), Some(limit)) => limit.saturating_sub(cap.available_permits()),
                    _ => 0,
                }
                .try_into()
                .unwrap_or(u64::MAX)
            },
        );
        family(
            "tenant_listener_connection_limit",
            "Configured maxConnections of a tenant-dedicated listener (0 when uncapped).",
            "gauge",
            &|s| s.limit.map_or(0, |n| u64::try_from(n).unwrap_or(u64::MAX)),
        );
        family(
            "tenant_listener_connections_accepted_total",
            "Connections admitted on a tenant-dedicated listener.",
            "counter",
            &|s| s.accepted.load(Ordering::Relaxed),
        );
        family(
            "tenant_listener_connections_rejected_cap_total",
            "Connections refused at accept because the listener's maxConnections was reached.",
            "counter",
            &|s| s.rejected_cap.load(Ordering::Relaxed),
        );
        family(
            "tenant_listener_connections_rejected_global_total",
            "Connections refused at accept on a tenant-dedicated listener because limits.maxConnections was reached.",
            "counter",
            &|s| s.rejected_global.load(Ordering::Relaxed),
        );
        out
    }
}
