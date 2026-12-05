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
//! `run` builds the admission set with `TenantListeners::from_config`, each listener's accept
//! loop asks `ListenerAdmission::try_admit` instead of taking a global permit directly, and the
//! metrics bodies append `render()` / `render_for_tenant(tenant)`.
//!
//! Tenant-wide budget: a tenant may own several dedicated listeners and may set
//! `tenancy.tenants[].budgets.maxConnections`. That budget is one semaphore shared by every
//! dedicated listener of the tenant, so it is counted across all of them at accept time, before
//! TLS and routing. Admission order is: the listener's own `maxConnections`, then the tenant
//! budget, then the global `limits.maxConnections`; a refusal at one level never keeps a permit
//! of an earlier level. Shared (non-dedicated) listeners cannot attribute a connection to a
//! tenant before routing, so tenants are bounded there by `maxInFlight`/rate only.
//!
//! A reload that changes a tenant budget is refused as restart-required (`check_reload`, called
//! from `plane.rs` before a configuration is applied; a no-op for a set built with
//! `from_listeners`, which builds no tenant budgets).
//!
//! Dedicated listeners and their caps cannot change at runtime (a restart is required), so the
//! semaphores are built once.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use ferrum_model::{Config, Listener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Why a connection was refused at accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The listener's own `maxConnections` (the owning tenant's cap) was reached.
    ListenerCap,
    /// The owning tenant's `budgets.maxConnections` (across all its dedicated listeners) was
    /// reached.
    TenantCap,
    /// The process-wide `limits.maxConnections` was reached.
    Global,
}

/// Held for the lifetime of an accepted connection.
#[derive(Debug)]
pub struct AdmissionPermit {
    _listener: Option<OwnedSemaphorePermit>,
    _tenant: Option<OwnedSemaphorePermit>,
    _global: OwnedSemaphorePermit,
}

/// Tenant-wide connection budget shared by all of a tenant's dedicated listeners (bounded: one
/// entry per tenant that sets `budgets.maxConnections`).
#[derive(Debug)]
struct TenantBudget {
    tenant: String,
    limit: usize,
    sem: Arc<Semaphore>,
    rejected: AtomicU64,
}

impl TenantBudget {
    fn held(&self) -> u64 {
        u64::try_from(self.limit.saturating_sub(self.sem.available_permits())).unwrap_or(u64::MAX)
    }
}

/// Counters of one dedicated listener (bounded: one entry per configured listener).
#[derive(Debug)]
struct Stats {
    listener: String,
    tenant: String,
    budget: Option<Arc<TenantBudget>>,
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

    /// Try to admit one connection. The per-listener cap is checked first, then the tenant-wide
    /// budget, so a refusal caused by a tenant's own caps never touches (or is blamed on) the
    /// global budget; earlier permits are released again when a later level refuses.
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
        let tenant = match self.stats.as_ref().and_then(|s| s.budget.as_ref()) {
            Some(budget) => match budget.sem.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    budget.rejected.fetch_add(1, Ordering::Relaxed);
                    return Err(Refusal::TenantCap);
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
                    _tenant: tenant,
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
    budgets: BTreeMap<String, Arc<TenantBudget>>,
    /// `Some` when built by [`from_config`](Self::from_config): the startup tenant budgets, for
    /// the restart-required reload check.
    startup_limits: Option<BTreeMap<String, usize>>,
}

impl TenantListeners {
    /// Build from the (composed) listeners only: per-listener caps, no tenant-wide budgets.
    /// Listeners without `tenant` are ignored; a `maxConnections` without `tenant` is ignored
    /// too (the config layer rejects it).
    #[allow(dead_code)] // public API kept for per-listener-only embedders and tests
    pub fn from_listeners(listeners: &[Listener]) -> Self {
        Self::build(listeners, &BTreeMap::new(), None)
    }

    /// Build from a whole configuration: per-listener caps plus each tenant's
    /// `budgets.maxConnections`, shared by all of the tenant's dedicated listeners.
    pub fn from_config(config: &Config) -> Self {
        let limits = tenant_limits(config);
        Self::build(&config.listeners, &limits, Some(limits.clone()))
    }

    fn build(
        listeners: &[Listener],
        limits: &BTreeMap<String, usize>,
        startup_limits: Option<BTreeMap<String, usize>>,
    ) -> Self {
        let mut budgets: BTreeMap<String, Arc<TenantBudget>> = BTreeMap::new();
        let mut by_listener = BTreeMap::new();
        for listener in listeners {
            let Some(tenant) = &listener.tenant else {
                continue;
            };
            let limit = listener
                .max_connections
                .map(|n| n.clamp(1, Semaphore::MAX_PERMITS));
            // A budget only exists for tenants that own a dedicated listener (the only place a
            // connection is attributable); the config layer enforces the same.
            let budget = limits.get(tenant).map(|&n| {
                budgets
                    .entry(tenant.clone())
                    .or_insert_with(|| {
                        let n = n.clamp(1, Semaphore::MAX_PERMITS);
                        Arc::new(TenantBudget {
                            tenant: tenant.clone(),
                            limit: n,
                            sem: Arc::new(Semaphore::new(n)),
                            rejected: AtomicU64::new(0),
                        })
                    })
                    .clone()
            });
            by_listener.insert(
                listener.name.clone(),
                Arc::new(Stats {
                    listener: listener.name.clone(),
                    tenant: tenant.clone(),
                    budget,
                    limit,
                    cap: limit.map(|n| Arc::new(Semaphore::new(n))),
                    accepted: AtomicU64::new(0),
                    rejected_cap: AtomicU64::new(0),
                    rejected_global: AtomicU64::new(0),
                }),
            );
        }
        Self {
            by_listener,
            budgets,
            startup_limits,
        }
    }

    /// Reload guard: tenant-wide budgets are built once at startup, so a candidate configuration
    /// that adds, removes or changes one is refused (restart required). A no-op unless built with
    /// [`from_config`](Self::from_config).
    pub fn check_reload(&self, candidate: &Config) -> Result<(), String> {
        match &self.startup_limits {
            Some(startup) if *startup != tenant_limits(candidate) => {
                Err("tenancy.tenants[].budgets.maxConnections changed; restart the process".into())
            }
            _ => Ok(()),
        }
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
        let tenants: BTreeSet<&str> = rows.iter().map(|s| s.tenant.as_str()).collect();
        let budgets: Vec<&Arc<TenantBudget>> = self
            .budgets
            .values()
            .filter(|b| tenants.contains(b.tenant.as_str()))
            .collect();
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
        if !budgets.is_empty() {
            let mut tenant_family =
                |name: &str, help: &str, kind: &str, value: &dyn Fn(&TenantBudget) -> u64| {
                    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
                    for b in &budgets {
                        let _ = writeln!(out, "{name}{{tenant=\"{}\"}} {}", b.tenant, value(b));
                    }
                };
            tenant_family(
                "tenant_connections",
                "Connections currently held across all of a tenant's dedicated listeners.",
                "gauge",
                &|b| b.held(),
            );
            tenant_family(
                "tenant_connection_limit",
                "Configured tenant-wide budgets.maxConnections.",
                "gauge",
                &|b| u64::try_from(b.limit).unwrap_or(u64::MAX),
            );
            tenant_family(
                "tenant_connections_rejected_total",
                "Connections refused at accept because the tenant-wide budgets.maxConnections was reached.",
                "counter",
                &|b| b.rejected.load(Ordering::Relaxed),
            );
        }
        out
    }
}

/// Each tenant's `budgets.maxConnections` (only tenants that set it).
fn tenant_limits(config: &Config) -> BTreeMap<String, usize> {
    config
        .tenancy
        .as_ref()
        .map(|t| {
            t.tenants
                .iter()
                .filter_map(|tenant| Some((tenant.id.clone(), tenant.budgets.max_connections?)))
                .collect()
        })
        .unwrap_or_default()
}
