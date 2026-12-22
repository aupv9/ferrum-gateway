//! `/healthz`, `/readyz` and a hand-rolled text `/metrics` endpoint (design section 8).

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ferrum_gwapi::{JwtTargetState, TargetState};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Upper bounds (seconds) of the reconcile duration histogram.
const BOUNDS: [f64; 7] = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0];

#[derive(Default)]
pub struct Metrics {
    reconciles: AtomicU64,
    reconcile_errors: AtomicU64,
    duration_buckets: [AtomicU64; 8],
    duration_us_sum: AtomicU64,
    queue_depth: AtomicU64,
    revisions_written: AtomicU64,
    conflicts: AtomicU64,
    status_writes: AtomicU64,
    leader: AtomicBool,
    ready: AtomicBool,
    ack_lag: Mutex<HashMap<String, u64>>,
    tenancy_policy_invalid: AtomicU64,
    tenancy_policy_loaded: AtomicBool,
    /// Gateway -> tenant -> HTTPRoutes refused by tenancy (bounded by gateways x (tenants + 1)).
    tenant_excluded: Mutex<HashMap<String, BTreeMap<String, u64>>>,
    /// Gateway -> route objects left out because of the route or size limit (F-032).
    route_overflow: Mutex<HashMap<String, u64>>,
    /// FR-19: targets of the loaded distributed rate limit policy (`None` = no policy).
    ratelimit_policy_targets: Mutex<Option<usize>>,
    /// FR-19: Gateway -> (policy target index, state) of the targets present on it.
    ratelimit_targets: Mutex<HashMap<String, Vec<(usize, TargetState)>>>,
    /// Targets of the loaded JWT policy (`None` = no policy).
    jwt_policy_targets: Mutex<Option<usize>>,
    /// Gateway -> (JWT policy target index, state) of the targets present on it.
    jwt_targets: Mutex<HashMap<String, Vec<(usize, JwtTargetState)>>>,
}

/// Rendered tenant series are bounded regardless of what the translator reports.
const MAX_TENANT_SERIES: usize = 257;

impl Metrics {
    pub fn observe_reconcile(&self, d: Duration, ok: bool) {
        self.reconciles.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.reconcile_errors.fetch_add(1, Ordering::Relaxed);
        }
        let secs = d.as_secs_f64();
        let idx = BOUNDS
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(BOUNDS.len());
        self.duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.duration_us_sum.fetch_add(
            d.as_micros().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    pub fn set_queue_depth(&self, n: usize) {
        self.queue_depth.store(n as u64, Ordering::Relaxed);
    }
    pub fn inc_revision_written(&self) {
        self.revisions_written.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_conflict(&self) {
        self.conflicts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_status_write(&self) {
        self.status_writes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn set_leader(&self, v: bool) {
        self.leader.store(v, Ordering::Relaxed);
    }
    pub fn set_ready(&self, v: bool) {
        self.ready.store(v, Ordering::Relaxed);
    }
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }
    /// Revisions between what the Secret says and what the slowest pod has applied.
    pub fn set_ack_lag(&self, gateway: &str, lag: u64) {
        let mut g = self.ack_lag.lock().unwrap_or_else(|p| p.into_inner());
        if lag == 0 {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), lag);
        }
    }
    /// Route objects of one Gateway left out of its published config (route or size limit).
    pub fn set_route_overflow(&self, gateway: &str, n: u64) {
        let mut g = self
            .route_overflow
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if n == 0 {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), n);
        }
    }
    pub fn forget_gateway(&self, gateway: &str) {
        self.route_overflow
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
        self.ack_lag
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
        self.tenant_excluded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
        self.ratelimit_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
        self.jwt_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
    }
    /// A JWT policy with `targets` targets is loaded (`None`: none).
    pub fn set_jwt_policy(&self, targets: Option<usize>) {
        *self
            .jwt_policy_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = targets;
    }
    /// The JWT policy targets present on one Gateway.
    pub fn set_jwt_targets(&self, gateway: &str, states: &[(usize, JwtTargetState)]) {
        let mut g = self.jwt_targets.lock().unwrap_or_else(|p| p.into_inner());
        if states.is_empty() {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), states.to_vec());
        }
    }
    /// `ferrum_controller_jwt_targets` values, in [`JwtTargetState::ALL`] order: per-state sums over
    /// Gateways, and `unmatched` = targets of the policy present on no Gateway.
    pub fn jwt_target_counts(&self) -> Option<[u64; 4]> {
        let total = (*self
            .jwt_policy_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner()))?;
        let mut present = std::collections::BTreeSet::new();
        let targets = self.jwt_targets.lock().unwrap_or_else(|p| p.into_inner());
        let mut counts = JwtTargetState::ALL.map(|state| {
            let n = targets.values().flatten().filter(|(_, s)| *s == state);
            n.count() as u64
        });
        present.extend(targets.values().flatten().map(|(index, _)| *index));
        for (count, state) in counts.iter_mut().zip(JwtTargetState::ALL) {
            if state == JwtTargetState::Unmatched {
                *count = total.saturating_sub(present.len()) as u64;
            }
        }
        Some(counts)
    }
    /// FR-19: a distributed rate limit policy with `targets` targets is loaded (`None`: none).
    pub fn set_ratelimit_policy(&self, targets: Option<usize>) {
        *self
            .ratelimit_policy_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = targets;
    }
    /// FR-19: the targets present on one Gateway (`ferrum_gwapi::GatewayLimits::states`).
    pub fn set_ratelimit_targets(&self, gateway: &str, states: &[(usize, TargetState)]) {
        let mut g = self
            .ratelimit_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if states.is_empty() {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), states.to_vec());
        }
    }
    /// FR-19 `ferrum_controller_ratelimit_targets` values, in [`TargetState::ALL`] order: per-state
    /// sums over Gateways, and `unmatched` = targets of the policy present on no Gateway.
    pub fn ratelimit_target_counts(&self) -> Option<[u64; 5]> {
        let total = (*self
            .ratelimit_policy_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner()))?;
        let mut counts = [0u64; 5];
        let mut present = std::collections::BTreeSet::new();
        for states in self
            .ratelimit_targets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
        {
            for (index, state) in states {
                if *index < total {
                    present.insert(*index);
                }
                if let Some(slot) = TargetState::ALL.iter().position(|s| s == state) {
                    counts[slot] += 1;
                }
            }
        }
        let unmatched = TargetState::ALL
            .iter()
            .position(|s| *s == TargetState::Unmatched)
            .unwrap_or(2);
        counts[unmatched] = (total - present.len()) as u64;
        Some(counts)
    }
    pub fn inc_tenancy_policy_invalid(&self) {
        self.tenancy_policy_invalid.fetch_add(1, Ordering::Relaxed);
    }
    pub fn set_tenancy_policy_loaded(&self, v: bool) {
        self.tenancy_policy_loaded.store(v, Ordering::Relaxed);
    }
    /// Records, for one Gateway, how many routes of each tenant tenancy refused.
    pub fn set_tenant_excluded(&self, gateway: &str, per_tenant: &BTreeMap<String, u64>) {
        let mut g = self
            .tenant_excluded
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if per_tenant.is_empty() {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), per_tenant.clone());
        }
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let c = |s: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}");
        };
        let g = |s: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}");
        };
        let excluded: u64 = self
            .route_overflow
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .sum();
        g(
            &mut s,
            "ferrum_controller_routes_excluded",
            "Route objects left out of Gateways' published config because of the route (10000) or size (1000000 bytes) limit.",
            excluded,
        );
        c(
            &mut s,
            "ferrum_controller_reconcile_total",
            "Reconciles run.",
            self.reconciles.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_reconcile_errors_total",
            "Reconciles that returned an error.",
            self.reconcile_errors.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            s,
            "# HELP ferrum_controller_reconcile_duration_seconds Reconcile duration.\n# TYPE ferrum_controller_reconcile_duration_seconds histogram"
        );
        let mut cum = 0u64;
        for (i, b) in BOUNDS.iter().enumerate() {
            cum += self.duration_buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                s,
                "ferrum_controller_reconcile_duration_seconds_bucket{{le=\"{b}\"}} {cum}"
            );
        }
        cum += self.duration_buckets[BOUNDS.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_bucket{{le=\"+Inf\"}} {cum}"
        );
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_sum {}",
            self.duration_us_sum.load(Ordering::Relaxed) as f64 / 1e6
        );
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_count {cum}"
        );
        g(
            &mut s,
            "ferrum_controller_queue_depth",
            "Dirty keys waiting.",
            self.queue_depth.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_config_revisions_written_total",
            "Config Secret revisions written.",
            self.revisions_written.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_status_conflicts_total",
            "Status writes rejected with 409.",
            self.conflicts.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_status_writes_total",
            "Status patches sent.",
            self.status_writes.load(Ordering::Relaxed),
        );
        let lag = self
            .ack_lag
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .copied()
            .max()
            .unwrap_or(0);
        g(
            &mut s,
            "ferrum_controller_ack_lag_revisions",
            "Largest desired-minus-applied revision across Gateways.",
            lag,
        );
        g(
            &mut s,
            "ferrum_controller_leader",
            "1 when this replica holds the Lease.",
            u64::from(self.leader.load(Ordering::Relaxed)),
        );
        let ratelimit = self.ratelimit_target_counts();
        g(
            &mut s,
            "ferrum_controller_ratelimit_policy_loaded",
            "1 when a distributed rate limit policy is loaded.",
            u64::from(ratelimit.is_some()),
        );
        if let Some(counts) = ratelimit {
            let _ = writeln!(
                s,
                "# HELP ferrum_controller_ratelimit_targets Distributed rate limit targets by state, summed over Gateways (unmatched: on no Gateway).\n# TYPE ferrum_controller_ratelimit_targets gauge"
            );
            for (state, n) in TargetState::ALL.iter().zip(counts) {
                let _ = writeln!(
                    s,
                    "ferrum_controller_ratelimit_targets{{state=\"{}\"}} {n}",
                    state.as_str()
                );
            }
        }
        let jwt = self.jwt_target_counts();
        g(
            &mut s,
            "ferrum_controller_jwt_policy_loaded",
            "1 when a JWT authentication policy is loaded.",
            u64::from(jwt.is_some()),
        );
        if let Some(counts) = jwt {
            let _ = writeln!(
                s,
                "# HELP ferrum_controller_jwt_targets JWT policy targets by state, summed over Gateways (unmatched: on no Gateway).\n# TYPE ferrum_controller_jwt_targets gauge"
            );
            for (state, n) in JwtTargetState::ALL.iter().zip(counts) {
                let _ = writeln!(
                    s,
                    "ferrum_controller_jwt_targets{{state=\"{}\"}} {n}",
                    state.as_str()
                );
            }
        }
        if self.tenancy_policy_loaded.load(Ordering::Relaxed) {
            g(
                &mut s,
                "ferrum_controller_tenancy_policy_loaded",
                "1 when a multi-tenancy policy is active.",
                1,
            );
            c(
                &mut s,
                "ferrum_controller_tenancy_policy_invalid_total",
                "Policy ConfigMap updates rejected (the last good policy stays in force).",
                self.tenancy_policy_invalid.load(Ordering::Relaxed),
            );
            let mut per_tenant: BTreeMap<String, u64> = BTreeMap::new();
            for map in self
                .tenant_excluded
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .values()
            {
                for (tenant, n) in map {
                    *per_tenant.entry(tenant.clone()).or_insert(0) += n;
                }
            }
            let _ = writeln!(
                s,
                "# HELP ferrum_controller_tenant_excluded HTTPRoutes refused by tenancy (not permitted, host not owned, quota, reference).\n# TYPE ferrum_controller_tenant_excluded gauge"
            );
            for (tenant, n) in per_tenant.iter().take(MAX_TENANT_SERIES) {
                let label: String = tenant
                    .chars()
                    .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '-' || *ch == '_')
                    .take(64)
                    .collect();
                let _ = writeln!(
                    s,
                    "ferrum_controller_tenant_excluded{{tenant=\"{label}\"}} {n}"
                );
            }
        }
        s
    }
}

fn respond(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    r
}

fn route(metrics: &Metrics, path: &str) -> Response<Full<Bytes>> {
    match path {
        "/healthz" => respond(StatusCode::OK, "ok\n".into()),
        "/readyz" => {
            if metrics.is_ready() {
                respond(StatusCode::OK, "ok\n".into())
            } else {
                respond(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "informers not synced\n".into(),
                )
            }
        }
        "/metrics" => respond(StatusCode::OK, metrics.render()),
        _ => respond(StatusCode::NOT_FOUND, "not found\n".into()),
    }
}

/// Serves until the listener fails. At most 64 concurrent connections, 10 s per connection.
pub async fn serve(listener: TcpListener, metrics: Arc<Metrics>) {
    let permits = Arc::new(Semaphore::new(64));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "health accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue; // shed load: dropping the stream closes it
        };
        let m = metrics.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let m = m.clone();
                async move { Ok::<_, Infallible>(route(&m, req.uri().path())) }
            });
            let conn = http1::Builder::new().serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
            drop(permit);
        });
    }
}

pub async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn get(addr: SocketAddr, path: &str) -> String {
        let mut s = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => return format!("connect error {e}"),
        };
        let _ = s
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    }

    #[tokio::test]
    async fn fr16_health_endpoints_and_metrics() {
        let metrics = Arc::new(Metrics::default());
        let l = bind(
            "127.0.0.1:0"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0))),
        )
        .await
        .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(serve(l, metrics.clone()));
        assert!(get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 503"));
        metrics.set_ready(true);
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
        assert!(get(addr, "/nope").await.starts_with("HTTP/1.1 404"));
        metrics.observe_reconcile(Duration::from_millis(20), true);
        metrics.observe_reconcile(Duration::from_secs(60), false);
        metrics.set_leader(true);
        metrics.set_ack_lag("ns/a", 2);
        let body = get(addr, "/metrics").await;
        assert!(
            body.contains("ferrum_controller_reconcile_total 2"),
            "{body}"
        );
        assert!(body.contains("ferrum_controller_reconcile_errors_total 1"));
        assert!(body.contains("le=\"0.05\"} 1"));
        assert!(body.contains("le=\"+Inf\"} 2"));
        assert!(body.contains("ferrum_controller_ack_lag_revisions 2"));
        assert!(body.contains("ferrum_controller_leader 1"));
    }

    #[test]
    fn f032_routes_excluded_gauge_sums_gateways_clears_at_zero_and_on_forget() {
        let m = Metrics::default();
        assert!(m.render().contains("ferrum_controller_routes_excluded 0"));
        m.set_route_overflow("a/g1", 2);
        m.set_route_overflow("b/g2", 3);
        assert!(m.render().contains("ferrum_controller_routes_excluded 5"));
        m.set_route_overflow("a/g1", 0);
        assert!(m.render().contains("ferrum_controller_routes_excluded 3"));
        m.forget_gateway("b/g2");
        assert!(m.render().contains("ferrum_controller_routes_excluded 0"));
    }

    #[test]
    fn f029_tenant_excluded_metric_is_off_without_policy_aggregated_and_bounded() {
        let m = Metrics::default();
        let one: BTreeMap<String, u64> = [("acme".to_string(), 2)].into();
        m.set_tenant_excluded("a/g1", &one);
        // no policy: no tenancy series at all (single-tenant output unchanged)
        assert!(!m.render().contains("tenant"));
        m.set_tenancy_policy_loaded(true);
        m.set_tenant_excluded(
            "b/g2",
            &[("acme".to_string(), 3), ("_unassigned".to_string(), 1)].into(),
        );
        let body = m.render();
        assert!(
            body.contains("ferrum_controller_tenant_excluded{tenant=\"acme\"} 5"),
            "{body}"
        );
        assert!(body.contains("ferrum_controller_tenant_excluded{tenant=\"_unassigned\"} 1"));
        assert!(body.contains("ferrum_controller_tenancy_policy_invalid_total 0"));
        // forgetting a Gateway removes its share
        m.forget_gateway("b/g2");
        assert!(
            m.render()
                .contains("ferrum_controller_tenant_excluded{tenant=\"acme\"} 2")
        );
        // series count is capped even when a bug floods the map with tenants
        let many: BTreeMap<String, u64> = (0..1000).map(|i| (format!("t{i}"), 1)).collect();
        m.set_tenant_excluded("c/g3", &many);
        let series = m
            .render()
            .lines()
            .filter(|l| l.starts_with("ferrum_controller_tenant_excluded{"))
            .count();
        assert_eq!(series, MAX_TENANT_SERIES);
        // label values cannot break the exposition format
        m.set_tenant_excluded("d/g4", &[("a\"b\nc".to_string(), 1)].into());
        assert!(!m.render().contains("a\"b"));
    }

    fn ratelimit_series(m: &Metrics) -> Vec<String> {
        m.render()
            .lines()
            .filter(|l| l.starts_with("ferrum_controller_ratelimit"))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn fr19_ratelimit_gauges_are_off_without_policy_summed_over_gateways_and_forgotten() {
        let m = Metrics::default();
        // no policy: only the loaded gauge, at 0
        assert_eq!(
            ratelimit_series(&m),
            vec!["ferrum_controller_ratelimit_policy_loaded 0"]
        );
        m.set_ratelimit_targets("a/g1", &[(0, TargetState::Active)]);
        assert_eq!(ratelimit_series(&m).len(), 1);
        m.set_ratelimit_policy(Some(4));
        m.set_ratelimit_targets(
            "b/g2",
            &[(0, TargetState::Active), (1, TargetState::NoBackend)],
        );
        m.set_ratelimit_targets("c/g3", &[(2, TargetState::Pending)]);
        assert_eq!(
            ratelimit_series(&m),
            vec![
                "ferrum_controller_ratelimit_policy_loaded 1",
                "ferrum_controller_ratelimit_targets{state=\"active\"} 2",
                "ferrum_controller_ratelimit_targets{state=\"pending\"} 1",
                "ferrum_controller_ratelimit_targets{state=\"unmatched\"} 1",
                "ferrum_controller_ratelimit_targets{state=\"no_backend\"} 1",
                "ferrum_controller_ratelimit_targets{state=\"invalid\"} 0",
            ]
        );
        assert_eq!(m.ratelimit_target_counts(), Some([2, 1, 1, 1, 0]));
        // a Gateway that goes away (or reports nothing) no longer counts
        m.forget_gateway("c/g3");
        m.set_ratelimit_targets("b/g2", &[]);
        assert_eq!(m.ratelimit_target_counts(), Some([1, 0, 3, 0, 0]));
        // indexes beyond the policy never make unmatched negative
        m.set_ratelimit_targets("d/g4", &[(9, TargetState::Invalid)]);
        assert_eq!(m.ratelimit_target_counts(), Some([1, 0, 3, 0, 1]));
    }
}
