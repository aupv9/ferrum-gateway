//! Independent integer oracle for the bucket script (design sections 4.3 and 4.4).
//!
//! Written from the design, not from the script: exact `u128` arithmetic (no floating point, no
//! correction loops), canonical decimals recognised by a print round trip instead of a pattern,
//! and refill stated as a closed form, `min(cap, tokens + rate × max(0, now − updated))`. It
//! answers what one check must reply and write; [`OracleStore`] applies that to a keyspace with
//! Redis expiry so whole interleavings can be compared with the script adapter.

use std::collections::BTreeMap;

const MICRO: u128 = 1_000_000;
const MAX_RATE: u128 = 1_000_000;
const MAX_BURST: u128 = 1_000_000;
const MAX_GENERATION: u128 = u32::MAX as u128;
/// 2^53 − 1: the largest stored timestamp a Lua double holds exactly.
const MAX_UPDATED_US: u128 = (1 << 53) - 1;

/// What the key holds before the check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Stored {
    Absent,
    WrongType,
    Raw(String),
}

/// The required effect of one check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Expected {
    pub reply: [i64; 6],
    /// `SET key value PX ttl_ms`, or nothing.
    pub write: Option<(String, u64)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Bucket {
    generation: u128,
    rate: u128,
    burst: u128,
    micro_tokens: u128,
    updated_us: u128,
}

impl Bucket {
    fn cap(&self) -> u128 {
        self.burst * MICRO
    }

    fn render(&self) -> String {
        format!(
            "1:{}:{}:{}:{}:{}",
            self.generation, self.rate, self.burst, self.micro_tokens, self.updated_us
        )
    }
}

/// Canonical decimal in `lo..=hi`: it must print back to exactly the same text.
fn decimal(text: &str, lo: u128, hi: u128) -> Option<u128> {
    let n: u128 = text.parse().ok()?;
    (n.to_string() == text && (lo..=hi).contains(&n)).then_some(n)
}

fn parse_state(raw: &str) -> Option<Bucket> {
    let fields: Vec<&str> = raw.split(':').collect();
    let [version, g, r, b, t, u] = fields.as_slice() else {
        return None;
    };
    if *version != "1" {
        return None;
    }
    let generation = decimal(g, 1, MAX_GENERATION)?;
    let rate = decimal(r, 1, MAX_RATE)?;
    let burst = decimal(b, 1, MAX_BURST)?;
    let micro_tokens = decimal(t, 0, burst * MICRO)?;
    let updated_us = decimal(u, 0, MAX_UPDATED_US)?;
    Some(Bucket {
        generation,
        rate,
        burst,
        micro_tokens,
        updated_us,
    })
}

fn ints(v: [u128; 6]) -> [i64; 6] {
    v.map(|x| i64::try_from(x).expect("oracle values stay below 2^63"))
}

/// One check: `num_keys` keys, `argv`, server time `now_us`, key content `stored`.
pub(super) fn check(stored: &Stored, num_keys: usize, argv: &[&str], now_us: u64) -> Expected {
    let nothing = |reply| Expected { reply, write: None };
    let request = match (num_keys, argv) {
        (1, ["1", rate, burst, generation]) => (
            decimal(rate, 1, MAX_RATE),
            decimal(burst, 1, MAX_BURST),
            decimal(generation, 1, MAX_GENERATION),
        ),
        _ => (None, None, None),
    };
    let (Some(rate), Some(burst), Some(generation)) = request else {
        return nothing([4, 0, 0, 0, 0, 0]);
    };
    let now = u128::from(now_us);
    let malformed = ints([3, 0, 0, 0, now, 0]);

    let (previous, created) = match stored {
        Stored::Absent => (
            Bucket {
                generation,
                rate,
                burst,
                micro_tokens: burst * MICRO,
                updated_us: now,
            },
            true,
        ),
        Stored::WrongType => return nothing(malformed),
        Stored::Raw(raw) => match parse_state(raw) {
            Some(bucket) => (bucket, false),
            None => return nothing(malformed),
        },
    };

    if generation == previous.generation && (rate, burst) != (previous.rate, previous.burst) {
        return nothing(ints([2, 0, 0, 0, now, previous.generation]));
    }

    // Closed-form refill under the stored parameters; an earlier clock adds nothing.
    let elapsed = now.saturating_sub(previous.updated_us);
    let mut bucket = Bucket {
        micro_tokens: previous
            .cap()
            .min(previous.micro_tokens + previous.rate * elapsed),
        updated_us: previous.updated_us.max(now),
        ..previous
    };

    let adopted = generation > previous.generation;
    let stale = generation < previous.generation;
    if adopted {
        bucket.generation = generation;
        bucket.rate = rate;
        bucket.burst = burst;
        bucket.micro_tokens = bucket.micro_tokens.min(bucket.cap());
    }

    let allowed = bucket.micro_tokens >= MICRO;
    let retry_after_us = if allowed {
        bucket.micro_tokens -= MICRO;
        0
    } else {
        (MICRO - bucket.micro_tokens).div_ceil(bucket.rate)
    };

    let write = (allowed || adopted || created).then(|| {
        let full_in_us = (bucket.cap() - bucket.micro_tokens).div_ceil(bucket.rate);
        let ttl_ms = full_in_us.div_ceil(1000) + 1000;
        (
            bucket.render(),
            u64::try_from(ttl_ms).expect("ttl fits u64"),
        )
    });
    Expected {
        reply: ints([
            u128::from(stale),
            u128::from(allowed),
            bucket.micro_tokens,
            retry_after_us,
            now,
            bucket.generation,
        ]),
        write,
    }
}

/// A keyspace with Redis 7 expiry semantics (`now_ms > expire_at_ms` means gone).
#[derive(Clone, Debug, Default)]
pub(super) struct OracleStore {
    entries: BTreeMap<String, (Stored, Option<u64>)>,
}

impl OracleStore {
    pub fn put(&mut self, key: &str, stored: Stored) {
        self.entries.insert(key.to_owned(), (stored, None));
    }

    pub fn get(&mut self, key: &str, now_us: u64) -> Stored {
        if let Some((_, Some(at))) = self.entries.get(key)
            && now_us / 1000 > *at
        {
            self.entries.remove(key);
        }
        self.entries
            .get(key)
            .map_or(Stored::Absent, |(stored, _)| stored.clone())
    }

    pub fn pttl(&mut self, key: &str, now_us: u64) -> Option<u64> {
        self.get(key, now_us);
        self.entries
            .get(key)
            .and_then(|(_, at)| *at)
            .map(|at| at.saturating_sub(now_us / 1000))
    }

    pub fn check(&mut self, key: &str, argv: &[&str], now_us: u64) -> Expected {
        let stored = self.get(key, now_us);
        let expected = check(&stored, 1, argv, now_us);
        if let Some((value, ttl_ms)) = &expected.write {
            self.entries.insert(
                key.to_owned(),
                (Stored::Raw(value.clone()), Some(now_us / 1000 + ttl_ms)),
            );
        }
        expected
    }
}
