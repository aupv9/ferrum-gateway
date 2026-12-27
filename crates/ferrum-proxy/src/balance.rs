//! Endpoint selection (weighted round robin or least active) with circuit breakers.

use std::{collections::HashMap, net::SocketAddr, num::NonZeroU32, sync::Arc};

use ferrum_model::{LoadBalancing, Upstream};
use ferrum_telemetry::BreakerState as MetricState;
use ferrum_upstream::{
    BreakerConfig, BreakerPermit, BreakerState, CircuitBreaker, Lease, LeastActivePool,
    SelectError, SystemClock, WeightedPool,
};

pub(crate) enum Selector {
    Weighted {
        breakers: HashMap<SocketAddr, Arc<CircuitBreaker>>,
    },
    LeastActive(LeastActivePool),
}

/// A selected endpoint. Dropping without reporting is neutral (cancellation).
pub(crate) enum Pick {
    Lease(Lease),
    Permit {
        address: SocketAddr,
        permit: Option<BreakerPermit>,
    },
}

impl Pick {
    pub(crate) fn address(&self) -> SocketAddr {
        match self {
            Self::Lease(lease) => lease.address(),
            Self::Permit { address, .. } => *address,
        }
    }

    /// The endpoint sent response headers; decides a half-open trial (FR-14).
    pub(crate) fn answered(&mut self, healthy: bool) {
        match self {
            Self::Lease(lease) => lease.answered(healthy),
            Self::Permit { permit, .. } => {
                if let Some(permit) = permit {
                    permit.answered(healthy);
                }
            }
        }
    }

    pub(crate) fn success(self) {
        match self {
            Self::Lease(lease) => lease.success(),
            Self::Permit { permit, .. } => {
                if let Some(permit) = permit {
                    permit.success();
                }
            }
        }
    }

    pub(crate) fn failure(self) {
        match self {
            Self::Lease(lease) => lease.failure(),
            Self::Permit { permit, .. } => {
                if let Some(permit) = permit {
                    permit.failure();
                }
            }
        }
    }
}

pub(crate) enum PickError {
    NoEndpoint,
    CircuitOpen,
}

impl Selector {
    pub(crate) fn build(upstream: &Upstream, addresses: &[(SocketAddr, NonZeroU32)]) -> Self {
        let breaker = upstream.circuit_breaker.as_ref().map(BreakerConfig::from);
        match upstream.load_balancing {
            LoadBalancing::LeastActiveRequests => Self::LeastActive(match breaker {
                Some(config) => LeastActivePool::with_circuit_breaker(
                    addresses.iter().copied(),
                    config,
                    Arc::new(SystemClock::new()),
                ),
                None => LeastActivePool::new(addresses.iter().copied()),
            }),
            LoadBalancing::WeightedRoundRobin => Self::Weighted {
                breakers: breaker
                    .map(|config| {
                        let clock: Arc<SystemClock> = Arc::new(SystemClock::new());
                        addresses
                            .iter()
                            .map(|(address, _)| {
                                (
                                    *address,
                                    Arc::new(CircuitBreaker::new(config, clock.clone())),
                                )
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            },
        }
    }

    /// Choose an endpoint. Those in `tried` (earlier attempts of the same request) are used only
    /// when no other endpoint is available (FR-08).
    pub(crate) fn pick(
        &self,
        health: &WeightedPool,
        tried: &[SocketAddr],
    ) -> Result<Pick, PickError> {
        if !tried.is_empty()
            && let Ok(pick) = self.pick_excluding(health, tried)
        {
            return Ok(pick);
        }
        self.pick_excluding(health, &[])
    }

    fn pick_excluding(
        &self,
        health: &WeightedPool,
        tried: &[SocketAddr],
    ) -> Result<Pick, PickError> {
        match self {
            Self::Weighted { breakers } => {
                // Each breaker-rejected endpoint is excluded from the next selection, so the loop
                // ends after at most one attempt per endpoint whatever the weights are.
                let mut excluded: Vec<SocketAddr> = tried.to_vec();
                loop {
                    let Some(address) = health.select_excluding(&excluded) else {
                        return Err(if excluded.is_empty() {
                            PickError::NoEndpoint
                        } else {
                            PickError::CircuitOpen
                        });
                    };
                    match breakers.get(&address) {
                        None => {
                            return Ok(Pick::Permit {
                                address,
                                permit: None,
                            });
                        }
                        Some(breaker) => match breaker.try_acquire() {
                            Ok(permit) => {
                                return Ok(Pick::Permit {
                                    address,
                                    permit: Some(permit),
                                });
                            }
                            Err(_) => excluded.push(address),
                        },
                    }
                }
            }
            Self::LeastActive(pool) => {
                for address in pool.addresses() {
                    pool.set_healthy(address, health.is_eligible(address));
                }
                pool.select_excluding(tried)
                    .map(Pick::Lease)
                    .map_err(|error| match error {
                        SelectError::NoHealthyEndpoint => PickError::NoEndpoint,
                        SelectError::CircuitOpen => PickError::CircuitOpen,
                    })
            }
        }
    }

    /// Worst breaker state across endpoints, or `None` when no breaker is configured.
    pub(crate) fn breaker_state(&self) -> Option<MetricState> {
        let state = match self {
            Self::Weighted { breakers, .. } => {
                let mut worst: Option<BreakerState> = None;
                for breaker in breakers.values() {
                    let state = breaker.state();
                    if worst.is_none_or(|w| rank(state) > rank(w)) {
                        worst = Some(state);
                    }
                }
                worst
            }
            Self::LeastActive(pool) => pool.worst_breaker_state(),
        }?;
        Some(match state {
            BreakerState::Closed => MetricState::Closed,
            BreakerState::HalfOpen => MetricState::HalfOpen,
            BreakerState::Open => MetricState::Open,
        })
    }
}

fn rank(state: BreakerState) -> u8 {
    match state {
        BreakerState::Closed => 0,
        BreakerState::HalfOpen => 1,
        BreakerState::Open => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::CircuitBreaker as Settings;

    fn upstream(lb: LoadBalancing, breaker: bool) -> (Upstream, Vec<(SocketAddr, NonZeroU32)>) {
        let a: SocketAddr = "127.0.0.1:9001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:9002".parse().unwrap();
        let upstream = Upstream {
            id: "u".into(),
            endpoints: vec![],
            tls: false,
            tls_name: None,
            ca_file: None,
            health_check: None,
            load_balancing: lb,
            protocol: ferrum_model::UpstreamProtocol::Http1,
            circuit_breaker: breaker.then_some(Settings {
                failure_threshold: 1,
                open_duration_ms: 60_000,
                half_open_max_probes: 1,
            }),
            ..Default::default()
        };
        (upstream, vec![(a, NonZeroU32::MIN), (b, NonZeroU32::MIN)])
    }

    // FR-14: an endpoint whose circuit is open is skipped; all open means CircuitOpen.
    #[test]
    fn open_circuits_are_skipped_for_both_balancers() {
        for lb in [
            LoadBalancing::WeightedRoundRobin,
            LoadBalancing::LeastActiveRequests,
        ] {
            let (settings, addresses) = upstream(lb, true);
            let health = WeightedPool::new(addresses.iter().copied());
            let selector = Selector::build(&settings, &addresses);
            let first = selector.pick(&health, &[]).ok().unwrap();
            let failed = first.address();
            first.failure();
            let second = selector.pick(&health, &[]).ok().unwrap();
            assert_ne!(second.address(), failed);
            second.failure();
            assert!(matches!(
                selector.pick(&health, &[]),
                Err(PickError::CircuitOpen)
            ));
            assert_eq!(selector.breaker_state(), Some(MetricState::Open));
        }
    }

    // FR-14/FR-05: with skewed weights (> 256 total) and the heavy endpoint's circuit open, the
    // healthy light endpoint must still be found on every pick.
    #[test]
    fn skewed_weights_with_open_heavy_circuit_still_pick_light_endpoint() {
        let (settings, mut addresses) = upstream(LoadBalancing::WeightedRoundRobin, true);
        addresses[1].1 = NonZeroU32::new(1000).unwrap();
        let (light, heavy) = (addresses[0].0, addresses[1].0);
        let health = WeightedPool::new(addresses.iter().copied());
        let selector = Selector::build(&settings, &addresses);
        // Trip the heavy endpoint's breaker.
        loop {
            let pick = selector.pick(&health, &[]).ok().unwrap();
            if pick.address() == heavy {
                pick.failure();
                break;
            }
            pick.success();
        }
        for _ in 0..100 {
            let pick = selector
                .pick(&health, &[])
                .ok()
                .expect("light endpoint is healthy");
            assert_eq!(pick.address(), light);
            pick.success();
        }
    }

    // FR-08: a retry goes to another endpoint whatever the weights and loads are, and back to the
    // same one only when there is no other.
    #[test]
    fn retry_avoids_the_endpoints_already_tried() {
        for lb in [
            LoadBalancing::WeightedRoundRobin,
            LoadBalancing::LeastActiveRequests,
        ] {
            let (settings, mut addresses) = upstream(lb, true);
            addresses[0].1 = NonZeroU32::new(1000).unwrap();
            let (heavy, light) = (addresses[0].0, addresses[1].0);
            let health = WeightedPool::new(addresses.iter().copied());
            let selector = Selector::build(&settings, &addresses);
            for _ in 0..20 {
                let retry = selector.pick(&health, &[heavy]).ok().unwrap();
                assert_eq!(retry.address(), light);
                retry.success();
            }
            let last = selector.pick(&health, &[heavy, light]).ok().unwrap();
            assert!([heavy, light].contains(&last.address()));
            last.success();
            // The other endpoint's circuit is open: the tried one is better than a 503.
            selector.pick(&health, &[heavy]).ok().unwrap().failure();
            let again = selector.pick(&health, &[heavy]).ok().unwrap();
            assert_eq!(again.address(), heavy);
        }
    }

    // FR-05: least-active prefers the endpoint with fewer in-flight requests.
    #[test]
    fn least_active_avoids_busy_endpoint() {
        let (settings, addresses) = upstream(LoadBalancing::LeastActiveRequests, false);
        let health = WeightedPool::new(addresses.iter().copied());
        let selector = Selector::build(&settings, &addresses);
        let busy = selector.pick(&health, &[]).ok().unwrap();
        for _ in 0..5 {
            let other = selector.pick(&health, &[]).ok().unwrap();
            assert_ne!(other.address(), busy.address());
            other.success();
        }
    }
}
