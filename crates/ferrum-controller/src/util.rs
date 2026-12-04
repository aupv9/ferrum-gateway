//! Small helpers: clock, RFC 3339 formatting, JSON merge patch, jitter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

/// Wall clock used for `lastTransitionTime` and Lease times. Tests inject a fixed one.
pub trait Clock: Send + Sync {
    /// `2026-12-04T10:00:00Z`
    fn now_rfc3339(&self) -> String;
    /// `2026-12-04T10:00:00.123456Z` (Kubernetes MicroTime)
    fn now_micro(&self) -> String;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_rfc3339(&self) -> String {
        let (s, _) = unix_now();
        format_rfc3339(s, None)
    }
    fn now_micro(&self) -> String {
        let (s, us) = unix_now();
        format_rfc3339(s, Some(us))
    }
}

fn unix_now() -> (i64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_micros()),
        Err(_) => (0, 0),
    }
}

/// Days since 1970-01-01 -> (year, month, day). Howard Hinnant's civil_from_days.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_rfc3339(secs: i64, micros: Option<u32>) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    match micros {
        Some(us) => format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{us:06}Z"),
        None => format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"),
    }
}

/// RFC 7386 JSON merge patch (used by the in-memory fake API and tests).
pub fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(serde_json::Map::new());
            }
            if let Value::Object(t) = target {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                    }
                }
            }
        }
        other => *target = other.clone(),
    }
}

static JITTER_STATE: AtomicU64 = AtomicU64::new(0);

/// Pseudo-random value in `0..1000`. xorshift seeded from the clock; not for security.
pub fn jitter_permille() -> u64 {
    let mut cur = JITTER_STATE.load(Ordering::Relaxed);
    loop {
        let mut x = if cur == 0 {
            let (s, us) = unix_now();
            (s as u64) ^ ((us as u64) << 20) | 1
        } else {
            cur
        };
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        match JITTER_STATE.compare_exchange(cur, x, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return x % 1000,
            Err(actual) => cur = actual,
        }
    }
}

/// `base * 2^(failures-1)` capped at `max`, with +-20 % jitter when `jitter` is set.
pub fn backoff(failures: u32, base: Duration, max: Duration, jitter: bool) -> Duration {
    let shift = failures.saturating_sub(1).min(20);
    let raw = base.saturating_mul(1u32 << shift).min(max);
    if !jitter {
        return raw;
    }
    let j = jitter_permille(); // 0..1000
    let factor = 800 + (j * 400) / 1000; // 800..1200 permille
    raw.mul_f64(factor as f64 / 1000.0).min(max)
}

/// Truncates to at most `max` bytes on a char boundary and drops control characters.
pub fn sanitize_message(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_control() {
            continue;
        }
        if out.len() + c.len_utf8() > max {
            break;
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(format_rfc3339(0, None), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_796_378_400, None), "2026-12-04T10:00:00Z");
        assert_eq!(
            format_rfc3339(951_782_400, Some(5)),
            "2000-02-29T00:00:00.000005Z"
        );
    }

    #[test]
    fn merge_patch_follows_rfc7386() {
        let mut t = serde_json::json!({"a":{"b":1,"c":2},"d":[1],"e":1});
        merge_patch(
            &mut t,
            &serde_json::json!({"a":{"b":null,"x":3},"d":[2,3],"e":null}),
        );
        assert_eq!(t, serde_json::json!({"a":{"c":2,"x":3},"d":[2,3]}));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let b = Duration::from_secs(1);
        let m = Duration::from_secs(60);
        assert_eq!(backoff(1, b, m, false), Duration::from_secs(1));
        assert_eq!(backoff(3, b, m, false), Duration::from_secs(4));
        assert_eq!(backoff(30, b, m, false), m);
        let j = backoff(3, b, m, true);
        assert!(j >= Duration::from_millis(3200) && j <= Duration::from_millis(4800));
    }

    #[test]
    fn sanitize_strips_control_and_truncates() {
        assert_eq!(sanitize_message("a\nb\u{0}c", 10), "abc");
        assert_eq!(sanitize_message("héllo", 2), "h");
    }
}
