//! Least-active-requests balancer with RAII active-request guards (FR-05/FR-14).

use std::{
    net::SocketAddr,
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::breaker::{BreakerConfig, BreakerPermit, CircuitBreaker, Clock};

/// Why no endpoint could be selected. Both map to HTTP 503.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectError {
    /// No endpoint is healthy.
    NoHealthyEndpoint,
    /// Healthy endpoints exist but every one has an open circuit.
    CircuitOpen,
}

struct Slot {
    address: SocketAddr,
    weight: u64,
    healthy: bool,
    active: Arc<AtomicU64>,
    breaker: Option<Arc<CircuitBreaker>>,
}

struct State {
    slots: Vec<Slot>,
    /// Tie-break cursor: ties go to the first candidate at or after it.
    cursor: usize,
}

/// Picks the healthy endpoint with the lowest `active / weight`.
pub struct LeastActivePool {
    state: Mutex<State>,
}

impl LeastActivePool {
    pub fn new(addresses: impl IntoIterator<Item = (SocketAddr, NonZeroU32)>) -> Self {
        Self::build(addresses, None)
    }

    /// Same, with an independent circuit breaker per endpoint.
    pub fn with_circuit_breaker(
        addresses: impl IntoIterator<Item = (SocketAddr, NonZeroU32)>,
        config: BreakerConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::build(addresses, Some((config, clock)))
    }

    fn build(
        addresses: impl IntoIterator<Item = (SocketAddr, NonZeroU32)>,
        breaker: Option<(BreakerConfig, Arc<dyn Clock>)>,
    ) -> Self {
        let slots = addresses
            .into_iter()
            .map(|(address, weight)| Slot {
                address,
                weight: u64::from(weight.get()),
                healthy: true,
                active: Arc::new(AtomicU64::new(0)),
                breaker: breaker
                    .as_ref()
                    .map(|(c, clock)| Arc::new(CircuitBreaker::new(*c, clock.clone()))),
            })
            .collect();
        Self {
            state: Mutex::new(State { slots, cursor: 0 }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Mark an endpoint healthy/unhealthy (driven by health checks).
    pub fn set_healthy(&self, address: SocketAddr, healthy: bool) {
        for slot in self
            .lock()
            .slots
            .iter_mut()
            .filter(|s| s.address == address)
        {
            slot.healthy = healthy;
        }
    }

    /// Endpoint addresses in configuration order.
    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.lock().slots.iter().map(|s| s.address).collect()
    }

    /// The most severe breaker state across endpoints (None without breakers).
    pub fn worst_breaker_state(&self) -> Option<crate::breaker::BreakerState> {
        use crate::breaker::BreakerState::{Closed, HalfOpen, Open};
        let rank = |s| match s {
            Closed => 0,
            HalfOpen => 1,
            Open => 2,
        };
        self.lock()
            .slots
            .iter()
            .filter_map(|s| s.breaker.as_ref().map(|b| b.state()))
            .max_by_key(|s| rank(*s))
    }

    pub fn active_requests(&self, address: SocketAddr) -> u64 {
        self.lock()
            .slots
            .iter()
            .find(|s| s.address == address)
            .map_or(0, |s| s.active.load(Ordering::Acquire))
    }

    /// Select an endpoint; the returned lease counts as one active request until dropped.
    pub fn select(&self) -> Result<Lease, SelectError> {
        self.select_excluding(&[])
    }

    /// Same, without the endpoints listed in `excluded` (those a request has already tried).
    pub fn select_excluding(&self, excluded: &[SocketAddr]) -> Result<Lease, SelectError> {
        let mut state = self.lock();
        let n = state.slots.len();
        let cursor = state.cursor;
        let mut candidates: Vec<usize> = (0..n)
            .map(|k| (cursor + k) % n.max(1))
            .filter(|&i| state.slots[i].healthy && !excluded.contains(&state.slots[i].address))
            .collect();
        if candidates.is_empty() {
            return Err(SelectError::NoHealthyEndpoint);
        }
        // Stable sort keeps cursor order among ties. Compare a/w by cross-multiplication.
        candidates.sort_by(|&a, &b| {
            let (sa, sb) = (&state.slots[a], &state.slots[b]);
            let left = u128::from(sa.active.load(Ordering::Acquire)) * u128::from(sb.weight);
            let right = u128::from(sb.active.load(Ordering::Acquire)) * u128::from(sa.weight);
            left.cmp(&right)
        });
        for index in candidates {
            let slot = &state.slots[index];
            let permit = match &slot.breaker {
                Some(breaker) => match breaker.try_acquire() {
                    Ok(permit) => Some(permit),
                    Err(_) => continue,
                },
                None => None,
            };
            slot.active.fetch_add(1, Ordering::AcqRel);
            let lease = Lease {
                address: slot.address,
                guard: ActiveGuard(Arc::clone(&slot.active)),
                permit,
            };
            state.cursor = (index + 1) % n;
            return Ok(lease);
        }
        Err(SelectError::CircuitOpen)
    }
}

/// Decrements the active-request count on drop (also on cancellation).
pub struct ActiveGuard(Arc<AtomicU64>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A selected endpoint. Dropping releases the active count; report the outcome
/// with `success`/`failure` to feed the circuit breaker (dropping is neutral).
pub struct Lease {
    address: SocketAddr,
    guard: ActiveGuard,
    permit: Option<BreakerPermit>,
}

impl Lease {
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// See [`BreakerPermit::answered`].
    pub fn answered(&mut self, healthy: bool) {
        if let Some(p) = &mut self.permit {
            p.answered(healthy);
        }
    }

    pub fn success(self) {
        if let Some(p) = self.permit {
            p.success();
        }
        drop(self.guard);
    }

    pub fn failure(self) {
        if let Some(p) = self.permit {
            p.failure();
        }
        drop(self.guard);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::breaker::ManualClock;
    use std::time::Duration;

    fn addr(p: u16) -> SocketAddr {
        format!("127.0.0.1:{p}").parse().unwrap()
    }
    fn w(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).unwrap()
    }

    #[test]
    fn picks_min_load_and_guard_drop_releases() {
        let pool = LeastActivePool::new([(addr(1), w(1)), (addr(2), w(1))]);
        let a = pool.select().unwrap();
        let b = pool.select().unwrap();
        assert_ne!(a.address(), b.address());
        let a_addr = a.address();
        drop(a);
        assert_eq!(pool.active_requests(a_addr), 0);
        assert_eq!(pool.select().unwrap().address(), a_addr);
        drop(b);
    }

    #[test]
    fn respects_weights_under_load() {
        let pool = LeastActivePool::new([(addr(1), w(1)), (addr(2), w(3))]);
        let held: Vec<_> = (0..8).map(|_| pool.select().unwrap()).collect();
        assert_eq!(pool.active_requests(addr(1)), 2);
        assert_eq!(pool.active_requests(addr(2)), 6);
        drop(held);
        assert_eq!(pool.active_requests(addr(2)), 0);
    }

    #[test]
    fn ties_rotate_deterministically() {
        let pool = LeastActivePool::new([(addr(1), w(1)), (addr(2), w(1)), (addr(3), w(1))]);
        let seq: Vec<_> = (0..6).map(|_| pool.select().unwrap().address()).collect();
        assert_eq!(seq, [1, 2, 3, 1, 2, 3].map(addr));
    }

    #[test]
    fn skips_unhealthy_and_reports_errors() {
        let pool = LeastActivePool::new([(addr(1), w(1)), (addr(2), w(1))]);
        pool.set_healthy(addr(1), false);
        assert!((0..4).all(|_| pool.select().unwrap().address() == addr(2)));
        pool.set_healthy(addr(2), false);
        assert_eq!(pool.select().err(), Some(SelectError::NoHealthyEndpoint));
        assert_eq!(
            LeastActivePool::new([]).select().err(),
            Some(SelectError::NoHealthyEndpoint)
        );
    }

    #[test]
    fn open_circuit_endpoint_is_skipped_then_recovers() {
        let clock = Arc::new(ManualClock::default());
        let cfg = BreakerConfig {
            failure_threshold: 1,
            open_duration: Duration::from_secs(5),
            half_open_max_probes: 1,
        };
        let pool = LeastActivePool::with_circuit_breaker(
            [(addr(1), w(1)), (addr(2), w(1))],
            cfg,
            clock.clone(),
        );
        let first = pool.select().unwrap();
        let bad = first.address();
        first.failure();
        for _ in 0..4 {
            assert_ne!(pool.select().unwrap().address(), bad);
        }
        let other = if bad == addr(1) { addr(2) } else { addr(1) };
        pool.set_healthy(other, false);
        assert_eq!(pool.select().err(), Some(SelectError::CircuitOpen));
        clock.advance(Duration::from_secs(5));
        let probe = pool.select().unwrap();
        assert_eq!(probe.address(), bad);
        assert_eq!(pool.select().err(), Some(SelectError::CircuitOpen)); // probe cap
        probe.success();
        assert_eq!(pool.select().unwrap().address(), bad);
    }

    #[tokio::test]
    async fn guard_released_when_task_cancelled() {
        let pool = Arc::new(LeastActivePool::new([(addr(1), w(1))]));
        let p = pool.clone();
        let handle = tokio::spawn(async move {
            let _lease = p.select().unwrap();
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        while pool.active_requests(addr(1)) == 0 {
            tokio::task::yield_now().await;
        }
        handle.abort();
        let _ = handle.await;
        assert_eq!(pool.active_requests(addr(1)), 0);
    }
}
