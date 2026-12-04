//! Per-source backoff for failed admin authentication (brute-force protection).
//!
//! State is bounded: at most [`MAX_SOURCES`] sources are tracked, entries idle for
//! [`IDLE_EXPIRY`] are forgotten, and when the table is full the least recently seen source is
//! evicted. IPv6 sources are tracked per /64, so rotating the low 64 bits does not help.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    time::{Duration, Instant},
};

/// Failures allowed before backoff starts.
pub(crate) const FREE_FAILURES: u32 = 5;
const BASE_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const IDLE_EXPIRY: Duration = Duration::from_secs(900);
pub(crate) const MAX_SOURCES: usize = 1024;

/// A throttled source: `None` is the unix socket (one shared source).
pub(crate) type Source = Option<IpAddr>;

#[derive(Debug)]
struct Entry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

#[derive(Debug, Default)]
pub(crate) struct Throttle {
    sources: HashMap<Source, Entry>,
}

fn normalize(source: Source) -> Source {
    match source {
        Some(IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return Some(IpAddr::V4(v4));
            }
            let mut octets = v6.octets();
            octets[8..].fill(0);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        other => other,
    }
}

fn backoff(failures: u32) -> Option<Duration> {
    let over = failures.checked_sub(FREE_FAILURES)?;
    // 1 s, 2 s, 4 s ... capped.
    let secs = BASE_BACKOFF
        .as_secs()
        .checked_shl(over.min(16))
        .unwrap_or(u64::MAX);
    Some(Duration::from_secs(secs).min(MAX_BACKOFF))
}

impl Throttle {
    /// `Some(retry_after)` while `source` is backing off.
    pub(crate) fn blocked(&mut self, source: Source, now: Instant) -> Option<Duration> {
        let source = normalize(source);
        let entry = self.sources.get_mut(&source)?;
        if now.duration_since(entry.last_seen) > IDLE_EXPIRY {
            self.sources.remove(&source);
            return None;
        }
        let until = entry.blocked_until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// Record a wrong credential. Returns the backoff now in force, if any.
    pub(crate) fn failure(&mut self, source: Source, now: Instant) -> Option<Duration> {
        let source = normalize(source);
        if !self.sources.contains_key(&source) && self.sources.len() >= MAX_SOURCES {
            self.make_room(now);
        }
        let entry = self.sources.entry(source).or_insert(Entry {
            failures: 0,
            blocked_until: None,
            last_seen: now,
        });
        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;
        let wait = backoff(entry.failures);
        entry.blocked_until = wait.map(|w| now + w);
        wait
    }

    /// A correct credential clears the source's history.
    pub(crate) fn success(&mut self, source: Source) {
        self.sources.remove(&normalize(source));
    }

    fn make_room(&mut self, now: Instant) {
        self.sources
            .retain(|_, e| now.duration_since(e.last_seen) <= IDLE_EXPIRY);
        if self.sources.len() >= MAX_SOURCES
            && let Some(oldest) = self
                .sources
                .iter()
                .min_by_key(|(_, e)| e.last_seen)
                .map(|(k, _)| *k)
        {
            self.sources.remove(&oldest);
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Source {
        Some(text.parse().unwrap())
    }

    // Finding: admin bearer token brute force had no throttling.
    #[test]
    fn admin_review_backoff_starts_after_free_failures_and_doubles() {
        let mut t = Throttle::default();
        let now = Instant::now();
        for _ in 0..FREE_FAILURES - 1 {
            assert_eq!(t.failure(ip("10.0.0.1"), now), None);
        }
        assert_eq!(t.blocked(ip("10.0.0.1"), now), None);
        assert_eq!(t.failure(ip("10.0.0.1"), now), Some(Duration::from_secs(1)));
        assert_eq!(t.blocked(ip("10.0.0.1"), now), Some(Duration::from_secs(1)));
        assert_eq!(t.failure(ip("10.0.0.1"), now), Some(Duration::from_secs(2)));
        // Backoff elapses.
        assert_eq!(
            t.blocked(ip("10.0.0.1"), now + Duration::from_secs(3)),
            None
        );
        for _ in 0..40 {
            t.failure(ip("10.0.0.1"), now);
        }
        assert_eq!(t.failure(ip("10.0.0.1"), now), Some(MAX_BACKOFF));
        // Other sources are unaffected; success resets.
        assert_eq!(t.blocked(ip("10.0.0.2"), now), None);
        t.success(ip("10.0.0.1"));
        assert_eq!(t.blocked(ip("10.0.0.1"), now), None);
    }

    #[test]
    fn admin_review_state_is_bounded_and_ipv6_is_tracked_per_64() {
        let mut t = Throttle::default();
        let now = Instant::now();
        for i in 0..(MAX_SOURCES as u32 + 500) {
            let source = Some(IpAddr::from(std::net::Ipv4Addr::from(i)));
            t.failure(source, now + Duration::from_millis(u64::from(i)));
            assert!(t.len() <= MAX_SOURCES);
        }
        let mut t = Throttle::default();
        for i in 0..FREE_FAILURES {
            t.failure(ip(&format!("2001:db8::{i:x}")), now);
        }
        assert!(t.blocked(ip("2001:db8::ffff"), now).is_some());
        assert!(t.blocked(ip("2001:db9::1"), now).is_none());
        // IPv4-mapped addresses share the IPv4 entry.
        for _ in 0..FREE_FAILURES {
            t.failure(ip("10.9.9.9"), now);
        }
        assert!(t.blocked(ip("::ffff:10.9.9.9"), now).is_some());
    }

    #[test]
    fn admin_review_idle_sources_are_forgotten() {
        let mut t = Throttle::default();
        let now = Instant::now();
        for _ in 0..FREE_FAILURES + 3 {
            t.failure(None, now);
        }
        assert!(t.blocked(None, now).is_some());
        assert!(
            t.blocked(None, now + IDLE_EXPIRY + Duration::from_secs(1))
                .is_none()
        );
        assert_eq!(t.len(), 0);
    }
}
