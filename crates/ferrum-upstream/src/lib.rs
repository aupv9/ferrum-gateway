//! Endpoint health, balancing weights and pool identity.

pub mod breaker;
pub mod least_active;

pub use breaker::{
    BreakerConfig, BreakerPermit, BreakerState, CircuitBreaker, CircuitOpen, Clock, ManualClock,
    SystemClock,
};
pub use least_active::{ActiveGuard, Lease, LeastActivePool, SelectError};

use std::{collections::HashMap, net::SocketAddr, num::NonZeroU32, sync::Mutex};

/// Smooth weighted round robin for one upstream.
pub struct WeightedPool {
    endpoints: Mutex<Vec<Endpoint>>,
    health: Option<HealthPolicy>,
}

struct HealthPolicy {
    index: HashMap<SocketAddr, usize>,
    unhealthy_threshold: NonZeroU32,
    healthy_threshold: NonZeroU32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HealthState {
    Unknown,
    Healthy,
    Unhealthy,
}

struct Endpoint {
    address: SocketAddr,
    weight: i64,
    current: i64,
    health: HealthState,
    consecutive_successes: u32,
    consecutive_failures: u32,
    consecutive_connect_failures: u32,
}

impl Endpoint {
    fn set_health(&mut self, health: HealthState) {
        if self.health != health {
            self.current = 0;
            self.health = health;
        }
    }
}

impl WeightedPool {
    pub fn new(addresses: impl IntoIterator<Item = (SocketAddr, NonZeroU32)>) -> Self {
        Self {
            endpoints: Mutex::new(
                addresses
                    .into_iter()
                    .map(|(address, weight)| Endpoint {
                        address,
                        weight: i64::from(weight.get()),
                        current: 0,
                        health: HealthState::Healthy,
                        consecutive_successes: 0,
                        consecutive_failures: 0,
                        consecutive_connect_failures: 0,
                    })
                    .collect(),
            ),
            health: None,
        }
    }

    /// Require successful active probes before serving requests to an endpoint.
    pub fn with_health_check(
        mut self,
        unhealthy_threshold: NonZeroU32,
        healthy_threshold: NonZeroU32,
    ) -> Self {
        let endpoints = self.endpoints.get_mut().expect("endpoint pool lock");
        let index = endpoints
            .iter_mut()
            .enumerate()
            .map(|(index, endpoint)| {
                endpoint.set_health(HealthState::Unknown);
                endpoint.consecutive_successes = 0;
                endpoint.consecutive_failures = 0;
                endpoint.consecutive_connect_failures = 0;
                (endpoint.address, index)
            })
            .collect();
        self.health = Some(HealthPolicy {
            index,
            unhealthy_threshold,
            healthy_threshold,
        });
        self
    }

    pub fn eligible_count(&self) -> usize {
        self.endpoints
            .lock()
            .expect("endpoint pool lock")
            .iter()
            .filter(|endpoint| endpoint.health == HealthState::Healthy)
            .count()
    }

    /// Whether the endpoint may currently receive traffic.
    pub fn is_eligible(&self, address: SocketAddr) -> bool {
        self.endpoints
            .lock()
            .expect("endpoint pool lock")
            .iter()
            .any(|endpoint| endpoint.address == address && endpoint.health == HealthState::Healthy)
    }

    pub fn record_active_probe(&self, address: SocketAddr, passed: bool) {
        self.update_endpoint(address, |endpoint, policy| {
            if passed {
                endpoint.consecutive_failures = 0;
                endpoint.consecutive_connect_failures = 0;
                endpoint.consecutive_successes = endpoint.consecutive_successes.saturating_add(1);
                if endpoint.consecutive_successes >= policy.healthy_threshold.get() {
                    endpoint.set_health(HealthState::Healthy);
                }
            } else {
                endpoint.consecutive_successes = 0;
                endpoint.consecutive_failures = endpoint.consecutive_failures.saturating_add(1);
                if endpoint.consecutive_failures >= policy.unhealthy_threshold.get() {
                    endpoint.set_health(HealthState::Unhealthy);
                }
            }
        });
    }

    /// Track failures opening an upstream connection in a separate streak.
    pub fn record_connection_failure(&self, address: SocketAddr) {
        self.update_endpoint(address, |endpoint, policy| {
            endpoint.consecutive_connect_failures =
                endpoint.consecutive_connect_failures.saturating_add(1);
            if endpoint.consecutive_connect_failures >= policy.unhealthy_threshold.get() {
                endpoint.consecutive_successes = 0;
                endpoint.set_health(HealthState::Unhealthy);
            }
        });
    }

    /// A successful new connection clears the passive failure streak without admitting a peer.
    pub fn record_connection_success(&self, address: SocketAddr) {
        self.update_endpoint(address, |endpoint, _| {
            endpoint.consecutive_connect_failures = 0;
        });
    }

    fn update_endpoint(
        &self,
        address: SocketAddr,
        update: impl FnOnce(&mut Endpoint, &HealthPolicy),
    ) {
        if let Some(policy) = &self.health
            && let Some(&index) = policy.index.get(&address)
        {
            let mut endpoints = self.endpoints.lock().expect("endpoint pool lock");
            update(&mut endpoints[index], policy);
        }
    }

    pub fn select(&self) -> Option<SocketAddr> {
        self.select_excluding(&[])
    }

    /// Smooth WRR selection that skips healthy endpoints listed in `excluded` (e.g. those whose
    /// circuit is open), so callers can find any admissible endpoint in at most N attempts
    /// regardless of weight skew.
    pub fn select_excluding(&self, excluded: &[SocketAddr]) -> Option<SocketAddr> {
        let mut endpoints = self.endpoints.lock().expect("endpoint pool lock");
        let mut total = 0;
        let mut best: Option<(usize, i64)> = None;
        for (index, endpoint) in endpoints.iter_mut().enumerate() {
            if endpoint.health != HealthState::Healthy || excluded.contains(&endpoint.address) {
                continue;
            }
            endpoint.current += endpoint.weight;
            total += endpoint.weight;
            if best.is_none_or(|(_, current)| endpoint.current > current) {
                best = Some((index, endpoint.current));
            }
        }
        let (index, _) = best?;
        endpoints[index].current -= total;
        Some(endpoints[index].address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distributes_ten_thousand_requests_one_to_three() {
        let first: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:9002".parse().unwrap();
        let pool = WeightedPool::new([(first, NonZeroU32::MIN), (second, 3.try_into().unwrap())]);
        let mut first_count = 0;
        for _ in 0..2_500 {
            let cycle = std::array::from_fn::<_, 4, _>(|_| pool.select().unwrap());
            first_count += cycle.iter().filter(|&&address| address == first).count();
            assert!(cycle.contains(&first));
            assert!(cycle.contains(&second));
        }
        assert_eq!(first_count, 2_500);
    }

    // FR-05: excluding an endpoint never starves the others, even with skewed weights.
    #[test]
    fn select_excluding_finds_low_weight_endpoint() {
        let heavy: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let light: SocketAddr = "127.0.0.1:9002".parse().unwrap();
        let pool = WeightedPool::new([(heavy, 1000.try_into().unwrap()), (light, NonZeroU32::MIN)]);
        for _ in 0..50 {
            assert_eq!(pool.select_excluding(&[heavy]), Some(light));
        }
        assert_eq!(pool.select_excluding(&[heavy, light]), None);
    }

    #[test]
    fn empty_pool_has_no_peer() {
        assert_eq!(WeightedPool::new([]).select(), None);
    }

    #[test]
    fn consecutive_active_checks_control_removal_and_recovery() {
        let first: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let second: SocketAddr = "127.0.0.1:9002".parse().unwrap();
        let two = NonZeroU32::new(2).unwrap();
        let pool = WeightedPool::new([(first, NonZeroU32::MIN), (second, two)])
            .with_health_check(two, two);
        assert_eq!(pool.eligible_count(), 0);
        assert_eq!(pool.select(), None);

        pool.record_active_probe(first, true);
        pool.record_active_probe(second, true);
        assert_eq!(pool.select(), None);
        pool.record_active_probe(first, true);
        pool.record_active_probe(second, true);
        assert_eq!(pool.eligible_count(), 2);

        pool.record_active_probe(second, false);
        assert_eq!(pool.eligible_count(), 2);
        pool.record_active_probe(second, true);
        pool.record_active_probe(second, false);
        assert_eq!(pool.eligible_count(), 2);
        pool.record_active_probe(second, false);
        assert_eq!(pool.eligible_count(), 1);
        assert!((0..10).all(|_| pool.select() == Some(first)));

        pool.record_active_probe(second, true);
        assert_eq!(pool.eligible_count(), 1);
        pool.record_active_probe(second, false);
        pool.record_active_probe(second, true);
        assert_eq!(pool.eligible_count(), 1);
        pool.record_active_probe(second, true);
        assert_eq!(pool.eligible_count(), 2);
        assert!((0..3).any(|_| pool.select() == Some(second)));
    }

    #[test]
    fn passive_failures_require_a_streak_and_active_recovery() {
        let address: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let two = NonZeroU32::new(2).unwrap();
        let pool =
            WeightedPool::new([(address, NonZeroU32::MIN)]).with_health_check(two, NonZeroU32::MIN);
        pool.record_active_probe(address, true);
        pool.record_active_probe(address, false);
        pool.record_connection_failure(address);
        assert_eq!(pool.select(), Some(address));
        pool.record_connection_success(address);
        pool.record_connection_failure(address);
        assert_eq!(pool.select(), Some(address));
        pool.record_connection_failure(address);
        assert_eq!(pool.select(), None);
        pool.record_connection_success(address);
        assert_eq!(pool.select(), None);
        pool.record_active_probe(address, true);
        assert_eq!(pool.select(), Some(address));
    }

    #[test]
    fn health_observations_do_not_filter_unmonitored_pools() {
        let address: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let pool = WeightedPool::new([(address, NonZeroU32::MIN)]);
        pool.record_connection_failure(address);
        pool.record_active_probe(address, false);
        assert_eq!(pool.select(), Some(address));
    }

    // FR-05: weight bounds hold for any weights over a full smooth-WRR cycle.
    proptest::proptest! {
        #[test]
        fn weighted_selection_matches_weights_exactly(ws in proptest::collection::vec(1u32..=20, 1..6)) {
            let addrs: Vec<SocketAddr> =
                (0..ws.len()).map(|i| format!("127.0.0.1:{}", 9000 + i).parse().unwrap()).collect();
            let pool = WeightedPool::new(addrs.iter().copied().zip(ws.iter().map(|&w| NonZeroU32::new(w).unwrap())));
            let total: u32 = ws.iter().sum();
            let mut counts = vec![0u32; ws.len()];
            for _ in 0..total {
                let a = pool.select().unwrap();
                counts[addrs.iter().position(|x| *x == a).unwrap()] += 1;
            }
            proptest::prop_assert_eq!(counts, ws);
        }
    }
}
