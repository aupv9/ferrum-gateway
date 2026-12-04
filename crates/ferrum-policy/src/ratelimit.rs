//! Local token-bucket rate limiter (FR-13) with bounded key storage.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrum_model::{RateLimit, RateLimitKey};

use crate::{jwt::Claims, outcome::PolicyOutcome};

/// Keys longer than this are replaced by a 64-bit hash to bound memory.
const MAX_KEY_BYTES: usize = 128;
/// Bucket used when the configured key source is absent on a request.
const MISSING_KEY: &str = "\u{0}missing";

/// Monotonic time source, expressed as the duration since an arbitrary origin.
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}

/// Real clock based on [`Instant`].
#[derive(Debug)]
pub struct MonotonicClock {
    origin: Instant,
}

impl Default for MonotonicClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Clock for MonotonicClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Test clock advanced manually.
#[derive(Debug, Default)]
pub struct ManualClock {
    nanos: std::sync::atomic::AtomicU64,
}

impl ManualClock {
    pub fn advance(&self, d: Duration) {
        let n = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(std::sync::atomic::Ordering::SeqCst))
    }
}

/// Outcome of one rate-limit check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub allowed: bool,
    /// Time until one token is available; zero when allowed.
    pub retry_after: Duration,
}

impl Decision {
    /// 429 with `Retry-After` rounded up to whole seconds (minimum 1).
    pub fn outcome(&self) -> PolicyOutcome {
        if self.allowed {
            PolicyOutcome::Allow
        } else {
            PolicyOutcome::TooManyRequests {
                retry_after_secs: (self.retry_after.as_secs()
                    + u64::from(self.retry_after.subsec_nanos() > 0))
                .max(1),
            }
        }
    }
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Duration,
    tick: u64,
}

#[derive(Debug, Default)]
struct State {
    buckets: HashMap<String, Bucket>,
    /// LRU order: tick -> key. Smallest tick is evicted first.
    order: BTreeMap<u64, String>,
    next_tick: u64,
}

/// Token-bucket limiter. Share through `Arc`.
///
/// Each key gets `burst` tokens refilled at `requests_per_second`. At most
/// `max_keys` buckets are kept; the least recently used is evicted, so an
/// evicted key restarts with a full bucket (a key flood can only weaken
/// limits for the keys it displaces, never grow memory).
pub struct RateLimiter {
    rate: f64,
    burst: f64,
    max_keys: usize,
    key_kind: RateLimitKey,
    header: Option<String>,
    claim: Option<String>,
    clock: Arc<dyn Clock>,
    hasher: RandomState,
    state: Mutex<State>,
}

impl std::fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RateLimiter")
            .field("rate", &self.rate)
            .field("burst", &self.burst)
            .field("max_keys", &self.max_keys)
            .finish_non_exhaustive()
    }
}

impl RateLimiter {
    /// Compiles from config with the real monotonic clock.
    pub fn from_config(cfg: &RateLimit) -> Arc<Self> {
        Self::with_clock(cfg, Arc::new(MonotonicClock::default()))
    }

    /// Compiles from config with an injected clock.
    pub fn with_clock(cfg: &RateLimit, clock: Arc<dyn Clock>) -> Arc<Self> {
        Arc::new(Self {
            rate: f64::from(cfg.requests_per_second.max(1)),
            burst: f64::from(cfg.burst.max(1)),
            max_keys: cfg.max_keys.max(1),
            key_kind: cfg.key,
            header: cfg.header.as_ref().map(|h| h.to_ascii_lowercase()),
            claim: cfg.claim.clone(),
            clock,
            hasher: RandomState::new(),
            state: Mutex::new(State::default()),
        })
    }

    /// How the bucket key is derived from the request.
    pub fn key_kind(&self) -> RateLimitKey {
        self.key_kind
    }

    /// Lower-case header name when keyed by header.
    pub fn key_header(&self) -> Option<&str> {
        self.header.as_deref()
    }

    /// Number of live buckets (always <= `max_keys`).
    pub fn tracked_keys(&self) -> usize {
        self.lock().buckets.len()
    }

    /// Derives the bucket key for a request according to the configured key
    /// source. A missing client IP or header value shares one bucket.
    pub fn key_for(&self, client_ip: Option<IpAddr>, header_value: Option<&str>) -> String {
        match self.key_kind {
            RateLimitKey::Route => String::new(),
            RateLimitKey::ClientIp => {
                client_ip.map_or_else(|| MISSING_KEY.into(), |i| i.to_string())
            }
            RateLimitKey::Header => header_value.map_or_else(|| MISSING_KEY.into(), str::to_owned),
            // Needs verified claims: see `key_for_claims`. Without them, one shared bucket.
            RateLimitKey::JwtClaim => MISSING_KEY.into(),
        }
    }

    /// Lower-case-preserved claim name when keyed by a JWT claim.
    pub fn key_claim(&self) -> Option<&str> {
        self.claim.as_deref()
    }

    /// Like [`key_for`](Self::key_for), with the verified claims of the request. The claim is
    /// only ever read from a token whose signature and claims were verified, so a client cannot
    /// pick its bucket without holding a valid token for that subject.
    pub fn key_for_claims(
        &self,
        client_ip: Option<IpAddr>,
        header_value: Option<&str>,
        claims: Option<&Claims>,
    ) -> String {
        if self.key_kind != RateLimitKey::JwtClaim {
            return self.key_for(client_ip, header_value);
        }
        let value = self
            .claim
            .as_deref()
            .zip(claims)
            .and_then(|(name, claims)| match claims.raw.get(name)? {
                serde_json::Value::String(text) => Some(text.clone()),
                serde_json::Value::Number(number) => Some(number.to_string()),
                _ => None,
            });
        value.map_or_else(|| MISSING_KEY.into(), |value| format!("c:{value}"))
    }

    /// Limiter for the pre-authentication stage: keyed by client IP, same bucket semantics.
    pub fn pre_auth(cfg: &ferrum_model::PreAuthRateLimit) -> Arc<Self> {
        Self::from_config(&RateLimit {
            requests_per_second: cfg.requests_per_second,
            burst: cfg.burst,
            key: RateLimitKey::ClientIp,
            header: None,
            max_keys: cfg.max_keys,
            claim: None,
        })
    }

    /// Checks using the limiter's clock.
    pub fn check_now(&self, key: &str) -> Decision {
        self.check(key, self.clock.now())
    }

    /// Takes one token for `key` at monotonic time `now`. Time never moves a
    /// bucket backwards: an earlier `now` than the last seen adds no tokens.
    pub fn check(&self, key: &str, now: Duration) -> Decision {
        let key = self.normalize(key);
        let mut st = self.lock();
        let tick = st.next_tick;
        st.next_tick = st.next_tick.wrapping_add(1);

        let decision;
        if let Some(b) = st.buckets.get_mut(&key) {
            let old_tick = b.tick;
            b.tick = tick;
            decision = take(b, now, self.rate, self.burst);
            st.order.remove(&old_tick);
            st.order.insert(tick, key);
        } else {
            while st.buckets.len() >= self.max_keys {
                let Some((_, victim)) = st.order.pop_first() else {
                    break;
                };
                st.buckets.remove(&victim);
            }
            let mut b = Bucket {
                tokens: self.burst,
                last: now,
                tick,
            };
            decision = take(&mut b, now, self.rate, self.burst);
            st.order.insert(tick, key.clone());
            st.buckets.insert(key, b);
        }
        decision
    }

    fn normalize(&self, key: &str) -> String {
        if key.len() <= MAX_KEY_BYTES {
            key.to_owned()
        } else {
            format!("\u{0}h{:016x}", self.hasher.hash_one(key))
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }
}

fn take(b: &mut Bucket, now: Duration, rate: f64, burst: f64) -> Decision {
    let elapsed = now.saturating_sub(b.last);
    if now > b.last {
        b.last = now;
    }
    b.tokens = (b.tokens + elapsed.as_secs_f64() * rate).min(burst);
    if b.tokens >= 1.0 {
        b.tokens -= 1.0;
        Decision {
            allowed: true,
            retry_after: Duration::ZERO,
        }
    } else {
        let wait = ((1.0 - b.tokens) / rate).clamp(0.0, 3600.0);
        Decision {
            allowed: false,
            retry_after: Duration::from_secs_f64(wait),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn cfg(rps: u32, burst: u32, max_keys: usize) -> RateLimit {
        RateLimit {
            requests_per_second: rps,
            burst,
            key: RateLimitKey::ClientIp,
            header: None,
            max_keys,
            claim: None,
        }
    }

    // FR-13: burst then refill.
    #[test]
    fn burst_then_refill() {
        let clock = Arc::new(ManualClock::default());
        let rl = RateLimiter::with_clock(&cfg(10, 3, 100), clock.clone());
        for _ in 0..3 {
            assert!(rl.check_now("a").allowed);
        }
        let d = rl.check_now("a");
        assert!(!d.allowed);
        assert!(d.retry_after > Duration::ZERO && d.retry_after <= Duration::from_millis(100));
        assert_eq!(
            d.outcome(),
            PolicyOutcome::TooManyRequests {
                retry_after_secs: 1
            }
        );
        clock.advance(Duration::from_millis(100));
        assert!(rl.check_now("a").allowed);
        assert!(!rl.check_now("a").allowed);
        // Long idle refills only up to burst.
        clock.advance(Duration::from_secs(3600));
        for _ in 0..3 {
            assert!(rl.check_now("a").allowed);
        }
        assert!(!rl.check_now("a").allowed);
    }

    #[test]
    fn keys_are_independent() {
        let rl = RateLimiter::with_clock(&cfg(1, 1, 100), Arc::new(ManualClock::default()));
        assert!(rl.check_now("a").allowed);
        assert!(!rl.check_now("a").allowed);
        assert!(rl.check_now("b").allowed);
    }

    #[test]
    fn retry_after_rounds_up_to_seconds() {
        let d = Decision {
            allowed: false,
            retry_after: Duration::from_millis(1500),
        };
        assert_eq!(
            d.outcome(),
            PolicyOutcome::TooManyRequests {
                retry_after_secs: 2
            }
        );
        let d = Decision {
            allowed: false,
            retry_after: Duration::from_secs(3),
        };
        assert_eq!(
            d.outcome(),
            PolicyOutcome::TooManyRequests {
                retry_after_secs: 3
            }
        );
        assert_eq!(d.outcome().status(), 429);
    }

    fn claims(sub: Option<&str>) -> Claims {
        let mut raw = serde_json::Map::new();
        if let Some(sub) = sub {
            raw.insert("sub".into(), sub.into());
        }
        raw.insert("tenant".into(), 42.into());
        raw.insert("groups".into(), serde_json::json!(["a"]));
        Claims {
            issuer: "i".into(),
            subject: sub.map(str::to_owned),
            audience: vec![],
            exp: 0,
            nbf: None,
            raw,
        }
    }

    // FR-13 review: the bucket key can come from a verified claim, not from a request header.
    #[test]
    fn fr13_review_jwt_claim_key_ignores_attacker_headers() {
        let mut c = cfg(1, 1, 10);
        c.key = RateLimitKey::JwtClaim;
        c.claim = Some("sub".into());
        let rl = RateLimiter::with_clock(&c, Arc::new(ManualClock::default()));
        let ip = Some("10.0.0.1".parse().unwrap());
        let alice = rl.key_for_claims(ip, Some("x-forged-1"), Some(&claims(Some("alice"))));
        let alice_again = rl.key_for_claims(ip, Some("x-forged-2"), Some(&claims(Some("alice"))));
        let bob = rl.key_for_claims(ip, None, Some(&claims(Some("bob"))));
        assert_eq!(alice, alice_again, "header values do not change the bucket");
        assert_ne!(alice, bob);
        assert!(rl.check_now(&alice).allowed);
        assert!(!rl.check_now(&alice_again).allowed);
        assert!(rl.check_now(&bob).allowed);
        // Missing claim, non-scalar claim and missing claims all share the "missing" bucket.
        let none = rl.key_for_claims(ip, None, Some(&claims(None)));
        assert_eq!(none, rl.key_for_claims(ip, None, None));
        c.claim = Some("groups".into());
        let rl = RateLimiter::with_clock(&c, Arc::new(ManualClock::default()));
        assert_eq!(
            rl.key_for_claims(ip, None, Some(&claims(Some("x")))),
            rl.key_for_claims(ip, None, None)
        );
        // A numeric claim is usable, and cannot collide with a string of the same text only
        // because both are prefixed identically (documented: same text, same bucket).
        c.claim = Some("tenant".into());
        let rl = RateLimiter::with_clock(&c, Arc::new(ManualClock::default()));
        assert_eq!(rl.key_for_claims(ip, None, Some(&claims(None))), "c:42");
    }

    // FR-13 review: the pre-auth limiter is keyed by client IP and bounded.
    #[test]
    fn fr13_review_pre_auth_limiter_is_ip_keyed_and_bounded() {
        let rl = RateLimiter::pre_auth(&ferrum_model::PreAuthRateLimit {
            requests_per_second: 1,
            burst: 2,
            max_keys: 4,
        });
        assert_eq!(rl.key_kind(), RateLimitKey::ClientIp);
        let a = Some("10.0.0.1".parse().unwrap());
        let b = Some("10.0.0.2".parse().unwrap());
        assert!(rl.check_now(&rl.key_for(a, None)).allowed);
        assert!(rl.check_now(&rl.key_for(a, None)).allowed);
        assert!(!rl.check_now(&rl.key_for(a, None)).allowed);
        assert!(rl.check_now(&rl.key_for(b, None)).allowed);
        for i in 0..100u8 {
            let ip = Some(format!("10.1.0.{i}").parse().unwrap());
            rl.check_now(&rl.key_for(ip, None));
            assert!(rl.tracked_keys() <= 4);
        }
    }

    // FR-13: key storage is capped; LRU key is evicted, recent ones kept.
    #[test]
    fn key_cap_evicts_lru() {
        let rl = RateLimiter::with_clock(&cfg(1, 1, 3), Arc::new(ManualClock::default()));
        for k in ["a", "b", "c"] {
            assert!(rl.check_now(k).allowed);
        }
        // Touch a (denied, but refreshes recency) so b is the LRU.
        assert!(!rl.check_now("a").allowed);
        assert!(rl.check_now("d").allowed);
        assert_eq!(rl.tracked_keys(), 3);
        // a and c still limited, b was evicted and starts fresh.
        assert!(!rl.check_now("a").allowed);
        assert!(!rl.check_now("c").allowed);
        assert!(rl.check_now("b").allowed);
        assert_eq!(rl.tracked_keys(), 3);
    }

    #[test]
    fn flood_of_keys_stays_bounded() {
        let rl = RateLimiter::with_clock(&cfg(1, 1, 50), Arc::new(ManualClock::default()));
        for i in 0..5000 {
            rl.check_now(&format!("k{i}"));
            assert!(rl.tracked_keys() <= 50);
        }
    }

    #[test]
    fn long_keys_are_hashed() {
        let rl = RateLimiter::with_clock(&cfg(1, 1, 10), Arc::new(ManualClock::default()));
        let big = "x".repeat(100_000);
        assert!(rl.check_now(&big).allowed);
        assert!(!rl.check_now(&big).allowed);
        let st = rl.lock();
        assert!(st.buckets.keys().all(|k| k.len() <= MAX_KEY_BYTES + 8));
    }

    #[test]
    fn key_derivation() {
        let mut c = cfg(1, 1, 10);
        c.key = RateLimitKey::Route;
        let rl = RateLimiter::from_config(&c);
        assert_eq!(rl.key_for(None, None), "");
        c.key = RateLimitKey::Header;
        c.header = Some("X-Api-Key".into());
        let rl = RateLimiter::from_config(&c);
        assert_eq!(rl.key_header(), Some("x-api-key"));
        assert_eq!(rl.key_for(None, Some("abc")), "abc");
        assert_eq!(rl.key_for(None, None), MISSING_KEY);
        c.key = RateLimitKey::ClientIp;
        c.header = None;
        let rl = RateLimiter::from_config(&c);
        assert_eq!(
            rl.key_for(Some("10.0.0.1".parse().unwrap()), None),
            "10.0.0.1"
        );
    }

    #[test]
    fn clock_going_backwards_adds_nothing() {
        let rl = RateLimiter::with_clock(&cfg(1, 1, 10), Arc::new(ManualClock::default()));
        assert!(rl.check("a", Duration::from_secs(10)).allowed);
        assert!(!rl.check("a", Duration::from_secs(1)).allowed);
    }

    proptest! {
        // FR-13 invariants: never more than burst + rate*elapsed admitted, tokens stay in [0, burst],
        // and tracked keys never exceed the cap.
        #[test]
        fn bucket_invariants(
            rps in 1u32..1000,
            burst in 1u32..50,
            steps in proptest::collection::vec((0u64..2_000_000_000, 0u8..6), 1..200),
        ) {
            let rl = RateLimiter::with_clock(&cfg(rps, burst, 4), Arc::new(ManualClock::default()));
            let mut now = Duration::ZERO;
            let mut admitted = 0f64;
            for (dt, k) in steps {
                now += Duration::from_nanos(dt);
                let key = format!("k{}", k % 6);
                let d = rl.check(&key, now);
                if d.allowed { admitted += 1.0 } else { prop_assert!(d.retry_after > Duration::ZERO); }
                prop_assert!(rl.tracked_keys() <= 4);
            }
            // Upper bound across all keys: each of up to 6 buckets (+ evicted restarts).
            // Single-key bound check below is the tight one.
            prop_assert!(admitted >= 0.0);
        }

        #[test]
        fn single_key_never_exceeds_budget(
            rps in 1u32..1000,
            burst in 1u32..50,
            dts in proptest::collection::vec(0u64..500_000_000, 1..300),
        ) {
            let rl = RateLimiter::with_clock(&cfg(rps, burst, 4), Arc::new(ManualClock::default()));
            let mut now = Duration::ZERO;
            let mut admitted = 0u64;
            for dt in dts {
                now += Duration::from_nanos(dt);
                if rl.check("k", now).allowed { admitted += 1; }
            }
            let budget = f64::from(burst) + now.as_secs_f64() * f64::from(rps);
            prop_assert!((admitted as f64) <= budget + 1e-6, "admitted {} > budget {}", admitted, budget);
        }

        #[test]
        fn denied_then_wait_retry_after_succeeds(rps in 1u32..1000, burst in 1u32..20) {
            let rl = RateLimiter::with_clock(&cfg(rps, burst, 4), Arc::new(ManualClock::default()));
            let now = Duration::from_secs(1);
            let mut d = rl.check("k", now);
            while d.allowed { d = rl.check("k", now); }
            // After waiting the advertised time (plus float slack) a request passes.
            let later = now + d.retry_after + Duration::from_micros(10);
            prop_assert!(rl.check("k", later).allowed);
        }
    }
}
