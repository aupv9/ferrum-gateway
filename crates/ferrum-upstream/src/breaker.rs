//! Per-upstream circuit breaker (FR-14): closed -> open -> half-open -> closed.

use std::{
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use ferrum_model::CircuitBreaker as CircuitBreakerSettings;

/// Monotonic time source, injectable for tests.
pub trait Clock: Send + Sync {
    /// Elapsed time since an arbitrary fixed origin; must never go backwards.
    fn now(&self) -> Duration;
}

/// Real monotonic clock.
pub struct SystemClock(Instant);

impl SystemClock {
    pub fn new() -> Self {
        Self(Instant::now())
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// Manually advanced clock for deterministic tests.
#[derive(Default)]
pub struct ManualClock(Mutex<Duration>);

impl ManualClock {
    pub fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap_or_else(|e| e.into_inner());
        *now = now.saturating_add(by);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerConfig {
    pub failure_threshold: u32,
    pub open_duration: Duration,
    pub half_open_max_probes: u32,
}

impl From<&CircuitBreakerSettings> for BreakerConfig {
    fn from(s: &CircuitBreakerSettings) -> Self {
        Self {
            failure_threshold: s.failure_threshold.max(1),
            open_duration: Duration::from_millis(s.open_duration_ms),
            half_open_max_probes: s.half_open_max_probes.max(1),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

/// The circuit rejected the request; the proxy should answer 503.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitOpen;

struct Inner {
    state: BreakerState,
    /// Bumped on every state change so stale permits cannot affect a newer state.
    generation: u64,
    consecutive_failures: u32,
    opened_at: Duration,
    probes_in_flight: u32,
}

pub struct CircuitBreaker {
    config: BreakerConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
}

impl CircuitBreaker {
    pub fn new(config: BreakerConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            config,
            clock,
            inner: Mutex::new(Inner {
                state: BreakerState::Closed,
                generation: 0,
                consecutive_failures: 0,
                opened_at: Duration::ZERO,
                probes_in_flight: 0,
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Current state (an expired open circuit reports `HalfOpen`).
    pub fn state(&self) -> BreakerState {
        let inner = self.lock();
        if inner.state == BreakerState::Open && self.expired(&inner) {
            BreakerState::HalfOpen
        } else {
            inner.state
        }
    }

    fn expired(&self, inner: &Inner) -> bool {
        self.clock.now().saturating_sub(inner.opened_at) >= self.config.open_duration
    }

    /// Ask permission to send one request. Report the outcome on the permit;
    /// dropping it unreported (cancellation) is neutral and frees a probe slot.
    pub fn try_acquire(self: &Arc<Self>) -> Result<BreakerPermit, CircuitOpen> {
        let mut inner = self.lock();
        if inner.state == BreakerState::Open {
            if !self.expired(&inner) {
                return Err(CircuitOpen);
            }
            inner.state = BreakerState::HalfOpen;
            inner.generation += 1;
            inner.probes_in_flight = 0;
        }
        let probe = inner.state == BreakerState::HalfOpen;
        if probe {
            if inner.probes_in_flight >= self.config.half_open_max_probes {
                return Err(CircuitOpen);
            }
            inner.probes_in_flight += 1;
        }
        Ok(BreakerPermit {
            breaker: Arc::clone(self),
            generation: inner.generation,
            probe,
            reported: false,
        })
    }

    fn trip(&self, inner: &mut Inner) {
        inner.state = BreakerState::Open;
        inner.generation += 1;
        inner.opened_at = self.clock.now();
        inner.probes_in_flight = 0;
    }

    fn report(&self, generation: u64, probe: bool, success: bool) {
        let mut inner = self.lock();
        if inner.generation != generation {
            return;
        }
        if probe {
            inner.probes_in_flight = inner.probes_in_flight.saturating_sub(1);
            if success {
                inner.state = BreakerState::Closed;
                inner.generation += 1;
                inner.consecutive_failures = 0;
                inner.probes_in_flight = 0;
            } else {
                self.trip(&mut inner);
            }
        } else if success {
            inner.consecutive_failures = 0;
        } else {
            inner.consecutive_failures = inner.consecutive_failures.saturating_add(1);
            if inner.consecutive_failures >= self.config.failure_threshold {
                inner.consecutive_failures = 0;
                self.trip(&mut inner);
            }
        }
    }

    fn release(&self, generation: u64, probe: bool) {
        if !probe {
            return;
        }
        let mut inner = self.lock();
        if inner.generation == generation {
            inner.probes_in_flight = inner.probes_in_flight.saturating_sub(1);
        }
    }
}

/// Permission for one request through the breaker.
#[must_use = "report success or failure"]
pub struct BreakerPermit {
    breaker: Arc<CircuitBreaker>,
    generation: u64,
    probe: bool,
    reported: bool,
}

impl BreakerPermit {
    /// The endpoint answered with response headers. This decides a half-open trial, so a
    /// long-lived response (WebSocket, event stream) does not hold the trial slot until it ends.
    ///
    /// A healthy answer closes the circuit on probation: until a request completes successfully,
    /// one failure opens it again, so an endpoint that breaks off its responses stays out. The
    /// permit then reports like any other. Without a trial this does nothing.
    pub fn answered(&mut self, healthy: bool) {
        if !self.probe {
            return;
        }
        let mut inner = self.breaker.lock();
        if inner.generation != self.generation {
            return;
        }
        if healthy {
            inner.state = BreakerState::Closed;
            inner.generation += 1;
            inner.consecutive_failures = self.breaker.config.failure_threshold.saturating_sub(1);
            inner.probes_in_flight = 0;
            self.generation = inner.generation;
            self.probe = false;
        } else {
            self.breaker.trip(&mut inner);
        }
    }

    pub fn success(mut self) {
        self.reported = true;
        self.breaker.report(self.generation, self.probe, true);
    }

    pub fn failure(mut self) {
        self.reported = true;
        self.breaker.report(self.generation, self.probe, false);
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        if !self.reported {
            self.breaker.release(self.generation, self.probe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(threshold: u32, probes: u32) -> (Arc<CircuitBreaker>, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::default());
        let breaker = Arc::new(CircuitBreaker::new(
            BreakerConfig {
                failure_threshold: threshold,
                open_duration: Duration::from_secs(10),
                half_open_max_probes: probes,
            },
            clock.clone(),
        ));
        (breaker, clock)
    }

    fn fail(b: &Arc<CircuitBreaker>) {
        b.try_acquire().unwrap().failure();
    }

    // FR-14: threshold consecutive failures open the circuit; success resets the streak.
    #[test]
    fn opens_after_consecutive_failures_only() {
        let (b, _) = make(3, 1);
        fail(&b);
        fail(&b);
        b.try_acquire().unwrap().success();
        fail(&b);
        fail(&b);
        assert_eq!(b.state(), BreakerState::Closed);
        fail(&b);
        assert_eq!(b.state(), BreakerState::Open);
        assert!(b.try_acquire().is_err());
    }

    // FR-14: open duration elapses -> half-open; bounded probes; success closes.
    #[test]
    fn half_open_probe_cap_and_recovery() {
        let (b, clock) = make(1, 2);
        fail(&b);
        clock.advance(Duration::from_secs(9));
        assert!(b.try_acquire().is_err());
        clock.advance(Duration::from_secs(1));
        assert_eq!(b.state(), BreakerState::HalfOpen);
        let p1 = b.try_acquire().unwrap();
        let p2 = b.try_acquire().unwrap();
        assert_eq!(b.try_acquire().err(), Some(CircuitOpen));
        p1.success();
        assert_eq!(b.state(), BreakerState::Closed);
        p2.failure(); // stale probe from the old generation is ignored
        assert_eq!(b.state(), BreakerState::Closed);
        assert!(b.try_acquire().is_ok());
    }

    #[test]
    fn failed_probe_reopens_with_fresh_timer() {
        let (b, clock) = make(1, 1);
        fail(&b);
        clock.advance(Duration::from_secs(10));
        b.try_acquire().unwrap().failure();
        assert_eq!(b.state(), BreakerState::Open);
        clock.advance(Duration::from_secs(5));
        assert!(b.try_acquire().is_err());
        clock.advance(Duration::from_secs(5));
        assert!(b.try_acquire().is_ok());
    }

    // FR-14: a stream answered by a half-open endpoint closes the circuit while it still runs.
    #[test]
    fn answered_probe_closes_the_circuit_before_it_ends() {
        let (b, clock) = make(3, 1);
        (0..3).for_each(|_| fail(&b));
        clock.advance(Duration::from_secs(10));
        let mut stream = b.try_acquire().unwrap();
        assert!(b.try_acquire().is_err(), "the only trial slot is taken");
        stream.answered(true);
        assert_eq!(b.state(), BreakerState::Closed);
        b.try_acquire().unwrap().success();
        // The probation ended with that success; the stream now counts as one ordinary failure.
        stream.failure();
        assert_eq!(b.state(), BreakerState::Closed);
    }

    #[test]
    fn a_response_broken_off_on_probation_reopens_the_circuit() {
        let (b, clock) = make(3, 1);
        (0..3).for_each(|_| fail(&b));
        clock.advance(Duration::from_secs(10));
        let mut trial = b.try_acquire().unwrap();
        trial.answered(true);
        trial.failure();
        assert_eq!(b.state(), BreakerState::Open);
    }

    #[test]
    fn a_server_error_answer_reopens_the_circuit_once() {
        let (b, clock) = make(1, 1);
        fail(&b);
        clock.advance(Duration::from_secs(10));
        let mut trial = b.try_acquire().unwrap();
        trial.answered(false);
        assert_eq!(b.state(), BreakerState::Open);
        clock.advance(Duration::from_secs(10));
        let next = b.try_acquire().unwrap();
        trial.failure();
        assert_eq!(
            b.state(),
            BreakerState::HalfOpen,
            "the late report is stale"
        );
        next.success();
    }

    #[test]
    fn answers_outside_a_trial_change_nothing() {
        let (b, _) = make(2, 1);
        fail(&b);
        let mut permit = b.try_acquire().unwrap();
        permit.answered(true);
        permit.answered(false);
        permit.failure();
        assert_eq!(b.state(), BreakerState::Open, "the streak was not reset");
    }

    #[test]
    fn dropped_probe_permit_frees_slot_without_changing_state() {
        let (b, clock) = make(1, 1);
        fail(&b);
        clock.advance(Duration::from_secs(10));
        drop(b.try_acquire().unwrap());
        assert_eq!(b.state(), BreakerState::HalfOpen);
        assert!(b.try_acquire().is_ok());
    }

    #[test]
    fn late_failure_from_closed_era_does_not_affect_half_open() {
        let (b, clock) = make(1, 1);
        let old = b.try_acquire().unwrap();
        fail(&b);
        clock.advance(Duration::from_secs(10));
        let probe = b.try_acquire().unwrap();
        old.failure();
        assert_eq!(b.state(), BreakerState::HalfOpen);
        probe.success();
        assert_eq!(b.state(), BreakerState::Closed);
    }
}
