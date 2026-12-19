//! Atomic bucket script and its request/reply codec (design sections 4.3 to 4.5).
//!
//! **Owner: RL-02.** RL-01 only predeclares this boundary: the protocol constants and the script
//! text. [`SCRIPT`] is a placeholder that answers every call with an error reply without touching
//! any key (a `reply` failure for the client, never an admission). Nothing runs it in this build:
//! the configuration activation guard refuses every distributed limit until RL-05.
//!
//! RL-02 replaces `bucket.lua`, adds the `ARGV` encoder for [`super::CheckArgs`] and the decoder
//! of the six-integer reply into [`super::ReplyCode`] / [`super::CheckOutcome`] /
//! [`super::CheckError`], and the reference model used by the test script adapter.

/// `ARGV[1]` of every call.
pub const PROTOCOL: u32 = 1;
/// Integers in a reply: `{code, allowed, micro_tokens, retry_after_us, now_us, generation}`.
pub const REPLY_LEN: usize = 6;
/// Lua source sent with `SCRIPT LOAD` and run with `EVALSHA`.
pub const SCRIPT: &str = include_str!("bucket.lua");
