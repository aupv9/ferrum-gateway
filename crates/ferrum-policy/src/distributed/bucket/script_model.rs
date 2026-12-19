//! Test script adapter: `bucket.lua` ported statement by statement to Rust, running on a
//! simulated single-threaded Redis keyspace with a reference clock.
//!
//! The port keeps the production arithmetic: every Lua number is an `f64`, `tonumber` is
//! `str::parse::<f64>` (both round to nearest), `math.floor` is `f64::floor`, `ceil_div` keeps the
//! correction loops, the state is matched with the same pattern and written with `%d`, and reply
//! numbers are truncated to integers as Redis does. It is checked against the independent integer
//! oracle (`oracle.rs`) in `tests.rs`, and against the real script on Redis in `real_store.rs`.

use std::collections::BTreeMap;

const SCALE: f64 = 1_000_000.0;

/// What a key holds. `Hash` stands for any non-string type (`GET` answers `WRONGTYPE`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Value {
    Str(String),
    Hash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Entry {
    pub value: Value,
    /// Absolute expiry in server milliseconds (`PX` is relative to the write).
    pub expire_at_ms: Option<u64>,
}

/// One Redis primary: a keyspace, a count of `SET` calls, and optional ACL denials.
#[derive(Clone, Debug, Default)]
pub(super) struct SimStore {
    pub entries: BTreeMap<String, Entry>,
    /// `SET` executions (writes) so far.
    pub sets: usize,
    /// Commands the calling user may not run (lowercase: `time`, `get`, `set`).
    pub denied: Vec<&'static str>,
    /// `false` disables expiry (keys live forever), to compare against a store with expiry.
    pub no_expiry: bool,
}

/// What `EVALSHA` returns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ScriptReply {
    Ints([i64; 6]),
    /// An error reply (the script raised, or returned `redis.error_reply`).
    Error(String),
}

/// Error text Redis 7.0.15 gives a script for a command its user may not run (observed in the
/// real-store lane; `redis.call` appends the script SHA and line).
const ACL_DENIED_TEXT: &str =
    "ERR The user executing the script can't run this command or subcommand";
const WRONGTYPE_TEXT: &str = "WRONGTYPE Operation against a key holding the wrong kind of value";

impl SimStore {
    pub fn set_raw(&mut self, key: &str, raw: &str, expire_at_ms: Option<u64>) {
        self.entries.insert(
            key.to_owned(),
            Entry {
                value: Value::Str(raw.to_owned()),
                expire_at_ms,
            },
        );
    }

    pub fn set_hash(&mut self, key: &str) {
        self.entries.insert(
            key.to_owned(),
            Entry {
                value: Value::Hash,
                expire_at_ms: None,
            },
        );
    }

    /// The live entry at `now_us` (Redis 7: a key is expired when `now_ms > expire_at_ms`).
    pub fn live(&mut self, key: &str, now_us: u64) -> Option<&Entry> {
        let now_ms = now_us / 1000;
        if !self.no_expiry
            && self
                .entries
                .get(key)
                .and_then(|e| e.expire_at_ms)
                .is_some_and(|at| now_ms > at)
        {
            self.entries.remove(key);
        }
        self.entries.get(key)
    }

    pub fn raw(&mut self, key: &str, now_us: u64) -> Option<String> {
        match self.live(key, now_us) {
            Some(Entry {
                value: Value::Str(s),
                ..
            }) => Some(s.clone()),
            _ => None,
        }
    }

    /// `PTTL` in milliseconds (`None` for no key or no expiry).
    pub fn pttl(&mut self, key: &str, now_us: u64) -> Option<u64> {
        let now_ms = now_us / 1000;
        self.live(key, now_us)
            .and_then(|e| e.expire_at_ms)
            .map(|at| at.saturating_sub(now_ms))
    }

    /// `EVALSHA <sha> <#keys> keys… argv…` of `bucket.lua` at server time `now_us`.
    pub fn eval(&mut self, now_us: u64, keys: &[&str], argv: &[&str]) -> ScriptReply {
        match run(self, now_us, keys, argv) {
            Ok(ints) => ScriptReply::Ints(ints),
            Err(text) => ScriptReply::Error(text),
        }
    }

    fn check_acl(&self, command: &'static str) -> Result<(), String> {
        if self.denied.contains(&command) {
            Err(ACL_DENIED_TEXT.to_owned())
        } else {
            Ok(())
        }
    }
}

/// `GET` through `redis.pcall`: `Ok(None)` is Lua `false`, `Err` is the `{err=…}` table.
enum Got {
    Nil,
    Str(String),
    Err(String),
}

/// `local function int(s, max)`.
fn int(s: Option<&str>, max: f64) -> Option<f64> {
    let s = s?;
    // #s > 16 or not string.match(s, '^[1-9]%d*$')
    let bytes = s.as_bytes();
    if bytes.len() > 16
        || bytes.is_empty()
        || !matches!(bytes[0], b'1'..=b'9')
        || !bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    // tonumber(s)
    let n: f64 = s.parse().ok()?;
    if n > max {
        return None;
    }
    Some(n)
}

/// `local function nonneg(s, max)`.
fn nonneg(s: Option<&str>, max: f64) -> Option<f64> {
    if s == Some("0") {
        return Some(0.0);
    }
    int(s, max)
}

/// `local function ceil_div(a, b)`, loops included.
fn ceil_div(a: f64, b: f64) -> f64 {
    let mut q = (a / b).floor();
    while q * b > a {
        q -= 1.0;
    }
    while (q + 1.0) * b <= a {
        q += 1.0;
    }
    if q * b < a {
        q += 1.0;
    }
    q
}

/// `string.match(raw, '^1:(%d+):(%d+):(%d+):(%d+):(%d+)$')`: five captures or none.
fn match_state(raw: &str) -> Option<[&str; 5]> {
    let rest = raw.strip_prefix("1:")?;
    let mut parts = rest.split(':');
    let mut out = [""; 5];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Redis converts a Lua number in a reply table to an integer by truncation.
fn lua_int(n: f64) -> i64 {
    n as i64
}

fn reply(v: [f64; 6]) -> [i64; 6] {
    v.map(lua_int)
}

fn run(
    store: &mut SimStore,
    now_us: u64,
    keys: &[&str],
    argv: &[&str],
) -> Result<[i64; 6], String> {
    let arg = |i: usize| argv.get(i - 1).copied();

    // if #KEYS ~= 1 or #ARGV ~= 4 or ARGV[1] ~= '1' then
    if keys.len() != 1 || argv.len() != 4 || arg(1) != Some("1") {
        return Ok([4, 0, 0, 0, 0, 0]);
    }
    let rate = int(arg(2), 1_000_000.0);
    let burst = int(arg(3), 1_000_000.0);
    let gen_ = int(arg(4), 4_294_967_295.0);
    let (Some(rate), Some(burst), Some(gen_)) = (rate, burst, gen_) else {
        return Ok([4, 0, 0, 0, 0, 0]);
    };

    // local clock = redis.call('TIME')
    store.check_acl("time")?;
    let (sec, usec) = (now_us / 1_000_000, now_us % 1_000_000);
    let clock = [sec.to_string(), usec.to_string()];
    let now: f64 = clock[0].parse::<f64>().unwrap_or(f64::NAN) * SCALE
        + clock[1].parse::<f64>().unwrap_or(f64::NAN);
    let key = keys[0];
    // local raw = redis.pcall('GET', key)
    let raw = match store.check_acl("get") {
        Err(e) => Got::Err(e),
        Ok(()) => match store.live(key, now_us) {
            None => Got::Nil,
            Some(Entry {
                value: Value::Str(s),
                ..
            }) => Got::Str(s.clone()),
            Some(Entry {
                value: Value::Hash, ..
            }) => Got::Err(WRONGTYPE_TEXT.to_owned()),
        },
    };

    let mut code = 0.0;
    let (mut sg, mut sr, mut sb, mut tok, mut ts);
    let absent = matches!(raw, Got::Nil);
    match &raw {
        Got::Nil => {
            (sg, sr, sb, tok, ts) = (gen_, rate, burst, burst * SCALE, now);
        }
        Got::Err(err) => {
            if err.contains("WRONGTYPE") {
                return Ok(reply([3.0, 0.0, 0.0, 0.0, now, 0.0]));
            }
            return Err(err.clone());
        }
        Got::Str(raw) => {
            let caps = match_state(raw);
            let cap = |i: usize| caps.map(|c| c[i]);
            let parsed = (
                int(cap(0), 4_294_967_295.0),
                int(cap(1), 1_000_000.0),
                int(cap(2), 1_000_000.0),
                nonneg(cap(3), 1_000_000_000_000.0),
                nonneg(cap(4), 9_007_199_254_740_991.0),
            );
            let (Some(g), Some(r), Some(b), Some(t), Some(s)) = parsed else {
                return Ok(reply([3.0, 0.0, 0.0, 0.0, now, 0.0]));
            };
            if t > b * SCALE {
                return Ok(reply([3.0, 0.0, 0.0, 0.0, now, 0.0]));
            }
            (sg, sr, sb, tok, ts) = (g, r, b, t, s);
        }
    }

    // if gen == sg and (rate ~= sr or burst ~= sb) then
    if gen_ == sg && (rate != sr || burst != sb) {
        return Ok(reply([2.0, 0.0, 0.0, 0.0, now, sg]));
    }

    // Refill under the stored parameters; time never runs backwards.
    let mut cap = sb * SCALE;
    if now > ts {
        if tok < cap {
            let fill = ceil_div(cap - tok, sr);
            let elapsed = now - ts;
            if elapsed >= fill {
                tok = cap;
            } else {
                tok += elapsed * sr;
            }
        }
        ts = now;
    }

    let mut adopted = false;
    if gen_ > sg {
        (sg, sr, sb) = (gen_, rate, burst);
        cap = sb * SCALE;
        if tok > cap {
            tok = cap;
        }
        adopted = true;
    } else if gen_ < sg {
        code = 1.0;
    }

    let mut allowed = 0.0;
    let mut retry = 0.0;
    if tok >= SCALE {
        tok -= SCALE;
        allowed = 1.0;
    } else {
        retry = ceil_div(SCALE - tok, sr);
    }

    if allowed == 1.0 || adopted || absent {
        let ttl = ceil_div(ceil_div(cap - tok, sr), 1000.0) + 1000.0;
        // redis.call('SET', key, string.format('1:%d:%d:%d:%d:%d', …), 'PX', ttl)
        store.check_acl("set")?;
        let value = format!(
            "1:{}:{}:{}:{}:{}",
            lua_int(sg),
            lua_int(sr),
            lua_int(sb),
            lua_int(tok),
            lua_int(ts)
        );
        let ttl_ms =
            u64::try_from(lua_int(ttl)).map_err(|_| "ERR invalid expire time".to_owned())?;
        store.set_raw(key, &value, Some(now_us / 1000 + ttl_ms));
        store.sets += 1;
    }
    Ok(reply([code, allowed, tok, retry, now, sg]))
}
