//! Process-wide breaker of the backend client (design section 5, "Breaker"). **Owner: RL-03.**
//!
//! `failures` consecutive failed checks open it for `open`; then exactly one check is admitted
//! as the half-open probe: success closes it, failure reopens it for another `open`, and a
//! neutral probe result (cancelled, `busy`, `conflict`, `malformed`, a deadline-clipped timeout)
//! hands the probe to the next check. `busy`, `deadline`, `conflict` and `malformed` neither trip
//! nor reset it ([`Verdict::of`]). Results of checks admitted before the last state change are
//! ignored, so a late failure from an earlier period cannot reopen a recovered breaker.
//!
//! Separate from `ferrum-upstream`'s `CircuitBreaker`: a Redis outage never touches endpoint
//! health. Time comes from an injected [`Clock`], so tests drive it without sleeping.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{CheckError, CheckOutcome};

/// Source of "now" for the breaker.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// [`Instant::now`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Value of `distributed_rate_limit_breaker_state`: 0 closed, 1 half-open, 2 open (the order of
/// the upstream `circuit_breaker_state` gauge).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BreakerState {
    Closed = 0,
    HalfOpen = 1,
    Open = 2,
}

impl BreakerState {
    /// The gauge value.
    pub fn gauge(self) -> u64 {
        self as u64
    }
}

/// How one finished check counts for the breaker.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// A clean round trip with a decision.
    Success,
    /// `timeout`, `connect`, `tls`, `auth`, `reply` or `io`.
    Failure,
    /// Neither trips nor resets: `busy`, `conflict`, `malformed`, `breaker_open`, a cancelled
    /// check, or a timeout whose budget was clipped by the route deadline (`deadline`).
    Neutral,
}

impl Verdict {
    /// Design section 5. `clipped`: the check budget was shorter than `timeoutMs` because the
    /// route deadline was nearer, so its timeout is a `deadline`, not a store failure.
    pub fn of(result: &Result<CheckOutcome, CheckError>, clipped: bool) -> Self {
        match result {
            Ok(_) => Self::Success,
            Err(CheckError::Timeout) if clipped => Self::Neutral,
            Err(
                CheckError::Timeout
                | CheckError::Connect
                | CheckError::Tls
                | CheckError::Auth
                | CheckError::Reply
                | CheckError::Io,
            ) => Self::Failure,
            Err(
                CheckError::Busy
                | CheckError::Conflict
                | CheckError::Malformed
                | CheckError::BreakerOpen { .. },
            ) => Self::Neutral,
        }
    }
}

/// `breaker.failures` and `breaker.openMs`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BreakerConfig {
    /// Consecutive failures that open the breaker (at least 1).
    pub failures: u32,
    /// How long it stays open before one probe is admitted.
    pub open: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Closed { failures: u32 },
    Open { until: Instant },
    HalfOpen { probe_taken: bool },
}

struct Inner {
    phase: Phase,
    /// Incremented on every state change; a permit only counts in the epoch it was issued in.
    epoch: u64,
}

type Listener = Box<dyn Fn(BreakerState) + Send + Sync>;

/// The breaker. Cheap to consult: one uncontended mutex per check.
pub struct Breaker {
    config: BreakerConfig,
    clock: Arc<dyn Clock>,
    inner: Mutex<Inner>,
    listener: Listener,
}

impl fmt::Debug for Breaker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Breaker")
            .field("config", &self.config)
            .field("state", &self.state())
            .finish()
    }
}

impl Breaker {
    /// A closed breaker. `listener` sees every state change, in order, while the breaker's lock
    /// is held: it must be cheap and must not call back into the breaker.
    pub fn new(
        config: BreakerConfig,
        clock: Arc<dyn Clock>,
        listener: impl Fn(BreakerState) + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            config: BreakerConfig {
                failures: config.failures.max(1),
                open: config.open,
            },
            clock,
            inner: Mutex::new(Inner {
                phase: Phase::Closed { failures: 0 },
                epoch: 0,
            }),
            listener: Box::new(listener),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The current state (an open breaker whose period has ended still reads `Open` until the
    /// next check takes the probe).
    pub fn state(&self) -> BreakerState {
        match self.lock().phase {
            Phase::Closed { .. } => BreakerState::Closed,
            Phase::Open { .. } => BreakerState::Open,
            Phase::HalfOpen { .. } => BreakerState::HalfOpen,
        }
    }

    fn set(&self, inner: &mut Inner, phase: Phase) {
        let before = state_of(inner.phase);
        inner.phase = phase;
        inner.epoch += 1;
        let after = state_of(phase);
        if before != after {
            (self.listener)(after);
        }
    }

    /// Admit one check, or refuse it with the rest of the open period (zero when half-open with
    /// the probe taken; the caller rounds `Retry-After` up to at least one second).
    pub fn admit(self: &Arc<Self>) -> Result<BreakerPermit, Duration> {
        let now = self.clock.now();
        let mut inner = self.lock();
        let probe = match inner.phase {
            Phase::Closed { .. } => false,
            Phase::Open { until } if now < until => return Err(until - now),
            Phase::Open { .. } | Phase::HalfOpen { probe_taken: false } => {
                self.set(&mut inner, Phase::HalfOpen { probe_taken: true });
                true
            }
            Phase::HalfOpen { probe_taken: true } => return Err(Duration::ZERO),
        };
        Ok(BreakerPermit {
            breaker: Some(Arc::clone(self)),
            probe,
            epoch: inner.epoch,
        })
    }

    fn record(&self, probe: bool, epoch: u64, verdict: Verdict) {
        let now = self.clock.now();
        let mut inner = self.lock();
        if inner.epoch != epoch {
            return;
        }
        match (inner.phase, probe, verdict) {
            (Phase::HalfOpen { .. }, true, Verdict::Success) => {
                self.set(&mut inner, Phase::Closed { failures: 0 });
            }
            (Phase::HalfOpen { .. }, true, Verdict::Failure) => {
                let until = now + self.config.open;
                self.set(&mut inner, Phase::Open { until });
            }
            (Phase::HalfOpen { .. }, true, Verdict::Neutral) => {
                self.set(&mut inner, Phase::HalfOpen { probe_taken: false });
            }
            (Phase::Closed { failures }, false, Verdict::Failure) => {
                let failures = failures + 1;
                if failures >= self.config.failures {
                    let until = now + self.config.open;
                    self.set(&mut inner, Phase::Open { until });
                } else {
                    // Same state: no epoch change, other permits of this period keep counting.
                    inner.phase = Phase::Closed { failures };
                }
            }
            (Phase::Closed { .. }, false, Verdict::Success) => {
                inner.phase = Phase::Closed { failures: 0 };
            }
            _ => {}
        }
    }
}

fn state_of(phase: Phase) -> BreakerState {
    match phase {
        Phase::Closed { .. } => BreakerState::Closed,
        Phase::Open { .. } => BreakerState::Open,
        Phase::HalfOpen { .. } => BreakerState::HalfOpen,
    }
}

/// One admitted check. [`BreakerPermit::record`] reports its result; dropping it unrecorded
/// (cancellation) is [`Verdict::Neutral`], so an abandoned probe hands the probe on.
#[must_use]
pub struct BreakerPermit {
    breaker: Option<Arc<Breaker>>,
    probe: bool,
    epoch: u64,
}

impl fmt::Debug for BreakerPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreakerPermit")
            .field("probe", &self.probe)
            .finish()
    }
}

impl BreakerPermit {
    /// Whether this check is the half-open probe.
    pub fn is_probe(&self) -> bool {
        self.probe
    }

    pub fn record(mut self, verdict: Verdict) {
        if let Some(breaker) = self.breaker.take() {
            breaker.record(self.probe, self.epoch, verdict);
        }
    }
}

impl Drop for BreakerPermit {
    fn drop(&mut self) {
        if let Some(breaker) = self.breaker.take() {
            breaker.record(self.probe, self.epoch, Verdict::Neutral);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A clock that only moves when the test says so.
    pub(crate) struct ManualClock {
        base: Instant,
        offset_ms: AtomicU64,
    }

    impl ManualClock {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self {
                base: Instant::now(),
                offset_ms: AtomicU64::new(0),
            })
        }

        pub(crate) fn advance(&self, by: Duration) {
            let ms = u64::try_from(by.as_millis()).unwrap();
            self.offset_ms.fetch_add(ms, Ordering::SeqCst);
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> Instant {
            self.base + Duration::from_millis(self.offset_ms.load(Ordering::SeqCst))
        }
    }

    fn breaker(clock: &Arc<ManualClock>) -> (Arc<Breaker>, Arc<Mutex<Vec<BreakerState>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let clock: Arc<dyn Clock> = clock.clone();
        let breaker = Breaker::new(
            BreakerConfig {
                failures: 5,
                open: Duration::from_millis(5000),
            },
            clock,
            move |s| sink.lock().unwrap().push(s),
        );
        (breaker, seen)
    }

    fn fail(breaker: &Arc<Breaker>, n: usize) {
        for _ in 0..n {
            breaker.admit().unwrap().record(Verdict::Failure);
        }
    }

    #[test]
    fn opens_after_consecutive_failures_and_admits_exactly_one_probe() {
        let clock = ManualClock::new();
        let (breaker, seen) = breaker(&clock);
        fail(&breaker, 4);
        breaker.admit().unwrap().record(Verdict::Success);
        fail(&breaker, 4);
        assert_eq!(
            breaker.state(),
            BreakerState::Closed,
            "success reset the count"
        );
        fail(&breaker, 1);
        assert_eq!(breaker.state(), BreakerState::Open);
        assert_eq!(breaker.admit().unwrap_err(), Duration::from_millis(5000));
        clock.advance(Duration::from_millis(4999));
        assert_eq!(breaker.admit().unwrap_err(), Duration::from_millis(1));
        clock.advance(Duration::from_millis(1));
        let probe = breaker.admit().unwrap();
        assert!(probe.is_probe());
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        for _ in 0..10 {
            assert_eq!(
                breaker.admit().unwrap_err(),
                Duration::ZERO,
                "one probe only"
            );
        }
        probe.record(Verdict::Success);
        assert_eq!(breaker.state(), BreakerState::Closed);
        assert!(!breaker.admit().unwrap().is_probe());
        assert_eq!(
            *seen.lock().unwrap(),
            [
                BreakerState::Open,
                BreakerState::HalfOpen,
                BreakerState::Closed
            ]
        );
    }

    #[test]
    fn failed_probe_reopens_for_a_full_period() {
        let clock = ManualClock::new();
        let (breaker, seen) = breaker(&clock);
        fail(&breaker, 5);
        clock.advance(Duration::from_secs(6));
        breaker.admit().unwrap().record(Verdict::Failure);
        assert_eq!(breaker.state(), BreakerState::Open);
        assert_eq!(breaker.admit().unwrap_err(), Duration::from_millis(5000));
        clock.advance(Duration::from_secs(5));
        let probe = breaker.admit().unwrap();
        assert!(probe.is_probe());
        probe.record(Verdict::Success);
        assert_eq!(
            *seen.lock().unwrap(),
            [
                BreakerState::Open,
                BreakerState::HalfOpen,
                BreakerState::Open,
                BreakerState::HalfOpen,
                BreakerState::Closed
            ]
        );
    }

    #[test]
    fn neutral_or_dropped_probe_hands_the_probe_on() {
        let clock = ManualClock::new();
        let (breaker, _) = breaker(&clock);
        fail(&breaker, 5);
        clock.advance(Duration::from_secs(5));
        let probe = breaker.admit().unwrap();
        drop(probe);
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        let probe = breaker.admit().unwrap();
        assert!(probe.is_probe());
        assert!(breaker.admit().is_err());
        probe.record(Verdict::Neutral);
        let probe = breaker.admit().unwrap();
        assert!(probe.is_probe());
        probe.record(Verdict::Success);
        assert_eq!(breaker.state(), BreakerState::Closed);
    }

    #[test]
    fn neutral_results_neither_trip_nor_reset() {
        let clock = ManualClock::new();
        let (breaker, _) = breaker(&clock);
        fail(&breaker, 4);
        for _ in 0..100 {
            breaker.admit().unwrap().record(Verdict::Neutral);
        }
        fail(&breaker, 1);
        assert_eq!(breaker.state(), BreakerState::Open);
    }

    #[test]
    fn late_results_from_an_earlier_period_are_ignored() {
        let clock = ManualClock::new();
        let (breaker, _) = breaker(&clock);
        let late: Vec<_> = (0..5).map(|_| breaker.admit().unwrap()).collect();
        fail(&breaker, 5);
        clock.advance(Duration::from_secs(5));
        breaker.admit().unwrap().record(Verdict::Success);
        for permit in late {
            permit.record(Verdict::Failure);
        }
        assert_eq!(breaker.state(), BreakerState::Closed);
        // A non-probe permit issued while closed cannot close a half-open breaker either.
        let early = breaker.admit().unwrap();
        fail(&breaker, 5);
        clock.advance(Duration::from_secs(5));
        let probe = breaker.admit().unwrap();
        early.record(Verdict::Success);
        assert_eq!(breaker.state(), BreakerState::HalfOpen);
        probe.record(Verdict::Failure);
        assert_eq!(breaker.state(), BreakerState::Open);
    }

    #[test]
    fn verdicts_follow_the_failure_matrix() {
        use CheckError::*;
        let ok = Ok(CheckOutcome::Allowed { stale: false });
        assert_eq!(Verdict::of(&ok, false), Verdict::Success);
        let denied = Ok(CheckOutcome::Denied {
            retry_after: Duration::from_secs(1),
            stale: true,
        });
        assert_eq!(Verdict::of(&denied, true), Verdict::Success);
        for e in [Timeout, Connect, Tls, Auth, Reply, Io] {
            assert_eq!(Verdict::of(&Err(e), false), Verdict::Failure, "{e:?}");
        }
        assert_eq!(Verdict::of(&Err(Timeout), true), Verdict::Neutral);
        for e in [
            Busy,
            Conflict,
            Malformed,
            BreakerOpen {
                retry_after: Duration::ZERO,
            },
        ] {
            assert_eq!(Verdict::of(&Err(e), false), Verdict::Neutral, "{e:?}");
        }
    }
}
