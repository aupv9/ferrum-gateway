//! Atomic bucket script and its request/reply codec (design sections 4.3 to 4.5). **Owner: RL-02.**
//!
//! One check is one command, `EVALSHA <SCRIPT_SHA1> 1 <key> <argv…>` with [`encode_args`]; the
//! six-integer reply is turned into a decision or a typed failure by [`decode_reply`].
//!
//! [`SCRIPT`] (`bucket.lua`) is byte for byte the script tested against Redis 7.0.15 in the F-048
//! spike (appendix of `docs/spikes/F-048-distributed-rate-limit.md`), so its SHA-1 is unchanged.
//! Its contract, in short:
//!
//! - single key, server `TIME` only, integer micro-tokens (one token = 1 000 000), every value
//!   below 2^53 so Lua doubles are exact;
//! - refill under the **stored** parameters, `updated_us = max(updated_us, now_us)`: a clock that
//!   moves backwards adds nothing;
//! - generation fencing (design section 4.4): higher adopts (clamped, never topped up, always
//!   written), lower is `stale` (stored parameters decide), equal with other parameters is
//!   `conflict`;
//! - the only write is one final `SET key value PX ttl`: state and TTL change together, and an
//!   error earlier in the script leaves no partial state. A denial without adoption writes
//!   nothing, so a denial cannot mint tokens. `conflict`, `malformed` and `bad_args` write nothing;
//! - only `WRONGTYPE` becomes `malformed`; every other Redis error (`NOPERM`, `OOM`, …) is raised
//!   as an error reply.
//!
//! TTL is `ceil(ceil((cap − micro_tokens) / rate) / 1000) + 1000` ms, measured from the write: on
//! a server clock that only moves forward the key expires after the bucket would be full anyway,
//! so expiry is invisible. After the server clock stepped back by more than one second the stored
//! `updated_us` lies ahead of `TIME`; the bucket then refills nothing until `TIME` catches up, but
//! the key still expires once the TTL has passed in real time. Expiry can then hand back a full
//! bucket earlier than the frozen state would; never earlier than real elapsed time would.
//!
//! The reference integer model and the script adapter live in the test modules of this file.

use std::time::Duration;

use super::{CheckArgs, CheckError, CheckOutcome, ReplyCode};

/// `ARGV[1]` of every call.
pub const PROTOCOL: u32 = 1;
/// Integers in a reply: `{code, allowed, micro_tokens, retry_after_us, now_us, generation}`.
pub const REPLY_LEN: usize = 6;
/// `numkeys` of every `EVALSHA`: the script reads and writes exactly one key.
pub const NUM_KEYS: usize = 1;
/// Lua source sent with `SCRIPT LOAD` and run with `EVALSHA`.
pub const SCRIPT: &str = include_str!("bucket.lua");
/// Lowercase hex SHA-1 of [`SCRIPT`], the `EVALSHA` argument (and the `SCRIPT LOAD` reply).
pub const SCRIPT_SHA1: &str = "e3677eeef8a5ffd0e8f3d66cd9430f8f2381ac63";
/// Micro-tokens per token.
pub const MICRO_TOKENS_PER_TOKEN: u64 = 1_000_000;
/// Largest `retry_after_us` a denial can carry: one token at the lowest rate (1/s).
pub const MAX_RETRY_AFTER_US: u64 = MICRO_TOKENS_PER_TOKEN;

/// `ARGV` of one check: protocol, rate, burst, generation as canonical decimal strings. The key
/// is `KEYS[1]` and is not part of `ARGV`. Values outside the configuration bounds are encoded
/// as they are; the script answers them with `bad_args`.
pub fn encode_args(args: CheckArgs) -> [String; 4] {
    [
        PROTOCOL.to_string(),
        args.rate.to_string(),
        args.burst.to_string(),
        args.generation.to_string(),
    ]
}

/// A script reply of the right shape (design section 4.3).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Reply {
    pub code: ReplyCode,
    pub allowed: bool,
    /// Micro-tokens left after the decision (stored parameters for `stale`).
    pub micro_tokens: u64,
    /// Micro-seconds until one token is available; `0` when allowed.
    pub retry_after_us: u64,
    /// Server `TIME` in micro-seconds; `0` for `bad_args`. Evidence only, never decides.
    pub now_us: u64,
    /// Generation that decided (stored for `stale` and `conflict`, `0` for `malformed` and
    /// `bad_args`).
    pub generation: u32,
}

impl Reply {
    /// Checks the shape: exactly [`REPLY_LEN`] integers, `code` in 0..=4, `allowed` in 0..=1, no
    /// negative value, `generation` within `u32`, and for a decision (`ok`/`stale`) a
    /// `retry_after_us` that is `0` when allowed and 1..=[`MAX_RETRY_AFTER_US`] when denied.
    /// Anything else is [`CheckError::Reply`].
    pub fn parse(values: &[i64]) -> Result<Self, CheckError> {
        let &[
            code,
            allowed,
            micro_tokens,
            retry_after_us,
            now_us,
            generation,
        ] = values
        else {
            return Err(CheckError::Reply);
        };
        let code = ReplyCode::from_code(code).ok_or(CheckError::Reply)?;
        let allowed = match allowed {
            0 => false,
            1 => true,
            _ => return Err(CheckError::Reply),
        };
        let non_negative = |v: i64| u64::try_from(v).map_err(|_| CheckError::Reply);
        let reply = Self {
            code,
            allowed,
            micro_tokens: non_negative(micro_tokens)?,
            retry_after_us: non_negative(retry_after_us)?,
            now_us: non_negative(now_us)?,
            generation: u32::try_from(generation).map_err(|_| CheckError::Reply)?,
        };
        if matches!(code, ReplyCode::Ok | ReplyCode::Stale) {
            let retry_ok = if allowed {
                reply.retry_after_us == 0
            } else {
                (1..=MAX_RETRY_AFTER_US).contains(&reply.retry_after_us)
            };
            if !retry_ok {
                return Err(CheckError::Reply);
            }
        }
        Ok(reply)
    }

    /// The decision, or the failure the reply stands for: `conflict` and `malformed` keep their
    /// own errors (the connection is healthy), `bad_args` is a `reply` failure.
    pub fn outcome(&self) -> Result<CheckOutcome, CheckError> {
        let stale = match self.code {
            ReplyCode::Ok => false,
            ReplyCode::Stale => true,
            ReplyCode::Conflict => return Err(CheckError::Conflict),
            ReplyCode::Malformed => return Err(CheckError::Malformed),
            ReplyCode::BadArgs => return Err(CheckError::Reply),
        };
        Ok(if self.allowed {
            CheckOutcome::Allowed { stale }
        } else {
            CheckOutcome::Denied {
                retry_after: Duration::from_micros(self.retry_after_us),
                stale,
            }
        })
    }
}

/// [`Reply::parse`] then [`Reply::outcome`]. An error reply from Redis never reaches this
/// function; the client maps it (design section 5).
pub fn decode_reply(values: &[i64]) -> Result<CheckOutcome, CheckError> {
    Reply::parse(values)?.outcome()
}

#[cfg(test)]
mod oracle;
#[cfg(test)]
mod real_store;
#[cfg(test)]
mod script_model;
#[cfg(test)]
mod tests;
