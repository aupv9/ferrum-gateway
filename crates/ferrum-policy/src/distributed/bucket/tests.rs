//! RL-02 algorithm tests: script identity, codec, fixed vectors V1–V12 (design section 4.5) and
//! properties, all on the script adapter (`script_model.rs`) checked against the independent
//! integer oracle (`oracle.rs`). The reference clock is the test's own `now_us`.

use std::time::Duration;

use proptest::prelude::*;

use super::oracle::{self, OracleStore, Stored};
use super::script_model::{ScriptReply, SimStore, Value};
use super::*;
use crate::{Decision, PolicyOutcome};

/// A server time (µs) like the spike's.
const NOW: u64 = 1_797_669_313_934_364;
/// "Frozen": one hour ahead of server time, so refill is off and vectors are deterministic.
const F: u64 = NOW + 3_600_000_000;
const KEY: &str = "ferrum:rl:v1:test:00000000000000000000000000000000";
const MAX_SAFE: u64 = (1 << 53) - 1;

fn argv(rate: u32, burst: u32, generation: u32) -> Vec<String> {
    encode_args(CheckArgs {
        rate,
        burst,
        generation,
    })
    .to_vec()
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn sim_with(stored: &Stored) -> SimStore {
    let mut sim = SimStore::default();
    match stored {
        Stored::Absent => {}
        Stored::WrongType => sim.set_hash(KEY),
        Stored::Raw(raw) => sim.set_raw(KEY, raw, None),
    }
    sim
}

/// After one check on the adapter: the reply, the key's string value, its PTTL and `SET` count.
#[derive(Debug)]
struct Run {
    reply: [i64; 6],
    raw: Option<String>,
    pttl: Option<u64>,
    sets: usize,
}

/// Runs one check on the adapter and on the oracle and requires the same reply and the same
/// write (value and TTL), or no write at all.
fn both(stored: &Stored, num_keys: usize, argv: &[&str], now_us: u64) -> Run {
    let mut sim = sim_with(stored);
    let keys: Vec<&str> = [KEY, "ferrum:rl:v1:test:other"]
        .into_iter()
        .cycle()
        .take(num_keys)
        .collect();
    let ScriptReply::Ints(reply) = sim.eval(now_us, &keys, argv) else {
        panic!("adapter raised an error for {stored:?} {argv:?}");
    };
    let expected = oracle::check(stored, num_keys, argv, now_us);
    assert_eq!(
        reply, expected.reply,
        "reply for {stored:?} {argv:?} at {now_us}"
    );
    let raw = sim.raw(KEY, now_us);
    let pttl = sim.pttl(KEY, now_us);
    match &expected.write {
        Some((value, ttl)) => {
            assert_eq!(sim.sets, 1, "one SET for {stored:?} {argv:?}");
            assert_eq!(raw.as_deref(), Some(value.as_str()));
            assert_eq!(pttl, Some(*ttl), "state and TTL are written together");
        }
        None => {
            assert_eq!(sim.sets, 0, "no write for {stored:?} {argv:?}");
            assert_eq!(sim.entries, sim_with(stored).entries, "key untouched");
        }
    }
    // Every reply the script can give decodes without a shape error.
    let decoded = decode_reply(&reply);
    match reply[0] {
        0 | 1 => assert!(decoded.is_ok(), "{reply:?} decodes to a decision"),
        2 => assert_eq!(decoded, Err(CheckError::Conflict)),
        3 => assert_eq!(decoded, Err(CheckError::Malformed)),
        _ => assert_eq!(decoded, Err(CheckError::Reply)),
    }
    Run {
        reply,
        raw,
        pttl,
        sets: sim.sets,
    }
}

fn raw(s: &str) -> Stored {
    Stored::Raw(s.to_owned())
}

fn state(generation: u32, rate: u32, burst: u32, micro_tokens: u64, updated_us: u64) -> Stored {
    Stored::Raw(format!(
        "1:{generation}:{rate}:{burst}:{micro_tokens}:{updated_us}"
    ))
}

// ---------------------------------------------------------------------------------------------
// Script identity

#[test]
fn fr19_script_sha1_matches_the_constant() {
    let digest = openssl::sha::sha1(SCRIPT.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, SCRIPT_SHA1);
    assert_eq!(SCRIPT_SHA1, "e3677eeef8a5ffd0e8f3d66cd9430f8f2381ac63");
}

#[test]
fn fr19_script_is_the_spike_script_verbatim() {
    // The spike's real-store evidence (vectors, replication, ACL) applies to these exact bytes.
    let spike = include_str!("../../../../../docs/spikes/F-048-distributed-rate-limit.md");
    let block = format!("```lua\n{SCRIPT}```");
    assert!(
        spike.contains(&block),
        "bucket.lua differs from the spike appendix"
    );
}

#[test]
fn fr19_script_has_one_final_write_and_no_swallowed_errors() {
    let calls: Vec<&str> = SCRIPT
        .match_indices("redis.")
        .map(|(i, _)| SCRIPT[i..].split('(').next().unwrap_or(""))
        .collect();
    assert_eq!(
        calls,
        [
            "redis.call",
            "redis.pcall",
            "redis.error_reply",
            "redis.call"
        ],
        "TIME, GET (pcall, only WRONGTYPE folded), re-raise, SET"
    );
    assert!(SCRIPT.contains("redis.call('TIME')"));
    assert!(SCRIPT.contains("redis.pcall('GET', key)"));
    let set = SCRIPT.find("redis.call('SET', key,").unwrap();
    assert!(
        SCRIPT[set..].contains("'PX', ttl)"),
        "state and TTL in one SET"
    );
    assert_eq!(SCRIPT.matches("'SET'").count(), 1);
    assert!(
        SCRIPT[set..].trim_end().lines().count() <= 3,
        "SET is the last command"
    );
    assert!(SCRIPT.contains("'WRONGTYPE'"));
    assert_eq!(PROTOCOL, 1);
    assert_eq!(REPLY_LEN, 6);
    assert_eq!(NUM_KEYS, 1);
}

// ---------------------------------------------------------------------------------------------
// Codec

#[test]
fn fr19_args_are_canonical_decimals() {
    let args = CheckArgs {
        rate: 1_000_000,
        burst: 1,
        generation: u32::MAX,
    };
    assert_eq!(encode_args(args), ["1", "1000000", "1", "4294967295"]);
}

#[test]
fn fr19_reply_decodes_decisions() {
    assert_eq!(
        decode_reply(&[0, 1, 7_000_000, 0, NOW as i64, 1]),
        Ok(CheckOutcome::Allowed { stale: false })
    );
    assert_eq!(
        decode_reply(&[1, 1, 4_000_000, 0, NOW as i64, 3]),
        Ok(CheckOutcome::Allowed { stale: true })
    );
    assert_eq!(
        decode_reply(&[0, 0, 0, 1_000_000, NOW as i64, 1]),
        Ok(CheckOutcome::Denied {
            retry_after: Duration::from_secs(1),
            stale: false
        })
    );
    assert_eq!(
        decode_reply(&[1, 0, 999_999, 1, NOW as i64, 9]),
        Ok(CheckOutcome::Denied {
            retry_after: Duration::from_micros(1),
            stale: true
        })
    );
    let reply = Reply::parse(&[0, 1, 999_999_000_000, 0, NOW as i64, i64::from(u32::MAX)]);
    assert_eq!(
        reply,
        Ok(Reply {
            code: ReplyCode::Ok,
            allowed: true,
            micro_tokens: 999_999_000_000,
            retry_after_us: 0,
            now_us: NOW,
            generation: u32::MAX,
        })
    );
}

#[test]
fn fr19_reply_maps_conflict_malformed_and_bad_args() {
    assert_eq!(
        decode_reply(&[2, 0, 0, 0, NOW as i64, 2]),
        Err(CheckError::Conflict)
    );
    assert_eq!(
        decode_reply(&[3, 0, 0, 0, NOW as i64, 0]),
        Err(CheckError::Malformed)
    );
    assert_eq!(decode_reply(&[4, 0, 0, 0, 0, 0]), Err(CheckError::Reply));
}

#[test]
fn fr19_reply_of_the_wrong_shape_is_a_reply_failure() {
    let now = NOW as i64;
    let bad: &[&[i64]] = &[
        &[],
        &[0, 1, 0, 0, now],
        &[0, 1, 0, 0, now, 1, 0],
        &[5, 1, 0, 0, now, 1],
        &[-1, 1, 0, 0, now, 1],
        &[0, 2, 0, 0, now, 1],
        &[0, -1, 0, 0, now, 1],
        &[0, 1, -1, 0, now, 1],
        &[0, 1, 0, 0, -1, 1],
        &[0, 1, 0, 0, now, -1],
        &[0, 1, 0, 0, now, i64::from(u32::MAX) + 1],
        // allowed with a retry, denied without one or beyond one token at 1/s
        &[0, 1, 0, 1, now, 1],
        &[0, 0, 0, 0, now, 1],
        &[1, 0, 0, 1_000_001, now, 1],
        &[0, 0, 0, -5, now, 1],
    ];
    for values in bad {
        assert_eq!(decode_reply(values), Err(CheckError::Reply), "{values:?}");
    }
}

proptest! {
    /// `Retry-After` from a denial is `max(1, ceil(retry_after_us / 1e6))` seconds, exactly what
    /// the local limiter's `Decision::outcome` gives for the same duration.
    #[test]
    fn fr19_retry_after_rounding_matches_the_local_limiter(
        us in prop_oneof![1u64..=MAX_RETRY_AFTER_US, Just(1u64), Just(999_999), Just(1_000_000)],
        stale in any::<bool>(),
    ) {
        let reply = [i64::from(stale), 0, 0, us as i64, NOW as i64, 1];
        let outcome = decode_reply(&reply).unwrap();
        let local = Decision { allowed: false, retry_after: Duration::from_micros(us) }.outcome();
        prop_assert_eq!(outcome.policy_outcome(), local.clone());
        prop_assert_eq!(local, PolicyOutcome::TooManyRequests {
            retry_after_secs: us.div_ceil(1_000_000).max(1),
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Fixed vectors, design section 4.5 (adapter and oracle; the real-store lane repeats them).

#[test]
fn fr19_v1_first_use_creates_a_full_bucket_and_debits() {
    let run = both(&Stored::Absent, 1, &refs(&argv(1, 8, 1)), NOW);
    assert_eq!(run.reply, [0, 1, 7_000_000, 0, NOW as i64, 1]);
    assert_eq!(run.raw, Some(format!("1:1:1:8:7000000:{NOW}")));
    assert_eq!(run.pttl, Some(2000));
}

#[test]
fn fr19_v2_empty_bucket_denies_one_second_and_writes_nothing() {
    let run = both(&state(1, 1, 8, 0, F), 1, &refs(&argv(1, 8, 1)), NOW);
    assert_eq!(run.reply, [0, 0, 0, 1_000_000, NOW as i64, 1]);
    assert_eq!(run.sets, 0);
}

#[test]
fn fr19_v3_sub_token_deficit_rounds_retry_up() {
    let run = both(&state(1, 3, 8, 999_999, F), 1, &refs(&argv(3, 8, 1)), NOW);
    assert_eq!(run.reply, [0, 0, 999_999, 1, NOW as i64, 1]);
    assert_eq!(run.sets, 0);
}

#[test]
fn fr19_v4_same_generation_other_parameters_is_conflict() {
    let run = both(&state(2, 1, 8, 5_000_000, F), 1, &refs(&argv(2, 8, 2)), NOW);
    assert_eq!(run.reply, [2, 0, 0, 0, NOW as i64, 2]);
    assert_eq!(run.sets, 0);
}

#[test]
fn fr19_v5_lower_generation_is_decided_by_stored_parameters() {
    let run = both(
        &state(3, 1, 8, 5_000_000, F),
        1,
        &refs(&argv(100, 100, 2)),
        NOW,
    );
    assert_eq!(run.reply, [1, 1, 4_000_000, 0, NOW as i64, 3]);
    assert_eq!(run.raw, Some(format!("1:3:1:8:4000000:{F}")));
    assert_eq!(run.pttl, Some(5000));
}

#[test]
fn fr19_v6_higher_generation_clamps_to_the_new_burst() {
    let run = both(&state(1, 1, 8, 6_000_000, F), 1, &refs(&argv(1, 4, 2)), NOW);
    assert_eq!(run.reply, [0, 1, 3_000_000, 0, NOW as i64, 2]);
    assert_eq!(run.raw, Some(format!("1:2:1:4:3000000:{F}")));
}

#[test]
fn fr19_v7_higher_generation_never_tops_up() {
    let run = both(
        &state(1, 1, 2, 2_000_000, F),
        1,
        &refs(&argv(1, 10, 2)),
        NOW,
    );
    assert_eq!(run.reply, [0, 1, 1_000_000, 0, NOW as i64, 2]);
    assert_eq!(run.raw, Some(format!("1:2:1:10:1000000:{F}")));
}

#[test]
fn fr19_v8_malformed_state_is_reported_and_left_alone() {
    let cases = [
        raw("garbage"),
        Stored::WrongType,
        state(1, 1, 8, 9_000_000, F),
        raw(""),
        raw("1:1:1:8:0"),
        raw("1:1:1:8:0:1:2"),
        raw("2:1:1:8:0:1"),
        raw("1:0:1:8:0:1"),
        raw("1:4294967296:1:8:0:1"),
        raw("1:1:0:8:0:1"),
        raw("1:1:1000001:8:0:1"),
        raw("1:1:1:1000001:0:1"),
        raw("1:01:1:8:0:1"),
        raw("1:1:1:8:00:1"),
        raw("1:1:1:8:-1:1"),
        raw("1:1:1:8:0: 1"),
        raw("1:1:1:8:0:1\n"),
        raw("1:1:1:8:0:9007199254740992"),
        raw("1:1:1:8:0:9999999999999999"),
        raw("1:1:1:8:0:99999999999999999"),
    ];
    for stored in cases {
        let run = both(&stored, 1, &refs(&argv(1, 8, 1)), NOW);
        assert_eq!(run.reply, [3, 0, 0, 0, NOW as i64, 0], "{stored:?}");
        assert_eq!(run.sets, 0);
    }
    // Largest valid timestamp is accepted.
    let run = both(&state(1, 1, 8, 0, MAX_SAFE), 1, &refs(&argv(1, 8, 1)), NOW);
    assert_eq!(run.reply[0], 0);
}

#[test]
fn fr19_v9_bad_arguments_write_nothing() {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let mut cases: Vec<(usize, Vec<String>)> = Vec::new();
    for bad in ["0", "1e3", "-1", "01", " 1", "1 ", "+1", "", "1.0", "0x10"] {
        cases.push((1, s(&["1", bad, "8", "1"])));
        cases.push((1, s(&["1", "1", bad, "1"])));
        cases.push((1, s(&["1", "1", "8", bad])));
    }
    cases.push((1, s(&["1", "1000001", "8", "1"])));
    cases.push((1, s(&["1", "1", "1000001", "1"])));
    cases.push((1, s(&["1", "1", "8", "4294967296"])));
    cases.push((1, s(&["1", "1", "8", "99999999999999999"])));
    cases.push((1, s(&["2", "1", "8", "1"])));
    cases.push((1, s(&["01", "1", "8", "1"])));
    cases.push((1, s(&["1", "1", "8"])));
    cases.push((1, s(&["1", "1", "8", "1", "1"])));
    cases.push((1, s(&[])));
    cases.push((0, argv(1, 8, 1)));
    cases.push((2, argv(1, 8, 1)));
    for stored in [
        Stored::Absent,
        state(1, 1, 8, 5_000_000, F),
        Stored::WrongType,
    ] {
        for (num_keys, args) in &cases {
            let run = both(&stored, *num_keys, &refs(args), NOW);
            assert_eq!(run.reply, [4, 0, 0, 0, 0, 0], "{num_keys} {args:?}");
            assert_eq!(run.sets, 0);
        }
    }
}

#[test]
fn fr19_v10_refill_is_exact_to_the_micro_second() {
    let updated = NOW - 2_500_000;
    let run = both(&state(1, 1, 8, 0, updated), 1, &refs(&argv(1, 8, 1)), NOW);
    let tokens = (NOW - updated) - 1_000_000;
    assert_eq!(run.reply, [0, 1, tokens as i64, 0, NOW as i64, 1]);
    assert_eq!(run.raw, Some(format!("1:1:1:8:{tokens}:{NOW}")));
}

#[test]
fn fr19_v11_reply_time_is_the_stored_time() {
    let run = both(&Stored::Absent, 1, &refs(&argv(1, 8, 1)), NOW);
    assert_eq!(run.reply[4], NOW as i64);
    let stored_updated = run.raw.unwrap().rsplit(':').next().unwrap().to_owned();
    assert_eq!(stored_updated, NOW.to_string());
}

#[test]
fn fr19_v12_largest_parameters_are_exact() {
    let run = both(
        &Stored::Absent,
        1,
        &refs(&argv(1_000_000, 1_000_000, u32::MAX)),
        NOW,
    );
    assert_eq!(
        run.reply,
        [0, 1, 999_999_000_000, 0, NOW as i64, i64::from(u32::MAX)]
    );
    assert_eq!(
        run.raw,
        Some(format!("1:4294967295:1000000:1000000:999999000000:{NOW}"))
    );
    assert_eq!(run.pttl, Some(1001));
}

// ---------------------------------------------------------------------------------------------
// Errors from Redis propagate; only WRONGTYPE is malformed.

#[test]
fn fr19_acl_denials_are_errors_and_leave_no_partial_state() {
    let before = state(1, 1, 8, 5_000_000, 1);
    for command in ["time", "get", "set"] {
        let mut sim = sim_with(&before);
        sim.denied = vec![command];
        let reply = sim.eval(NOW, &[KEY], &refs(&argv(1, 8, 1)));
        assert!(
            matches!(&reply, ScriptReply::Error(e) if !e.contains("WRONGTYPE")),
            "{command}: {reply:?}"
        );
        assert_eq!(sim.sets, 0);
        assert_eq!(sim.entries, sim_with(&before).entries, "{command}");
    }
    // A denial of SET on an absent key leaves it absent.
    let mut sim = SimStore {
        denied: vec!["set"],
        ..SimStore::default()
    };
    assert!(matches!(
        sim.eval(NOW, &[KEY], &refs(&argv(1, 8, 1))),
        ScriptReply::Error(_)
    ));
    assert!(sim.entries.is_empty());
    // Bad arguments are answered before any command runs, even without permissions.
    let mut sim = SimStore {
        denied: vec!["time", "get", "set"],
        ..SimStore::default()
    };
    assert_eq!(
        sim.eval(NOW, &[KEY], &["1", "0", "8", "1"]),
        ScriptReply::Ints([4, 0, 0, 0, 0, 0])
    );
}

// ---------------------------------------------------------------------------------------------
// Properties

/// Interesting decimal texts around every bound the script checks.
fn edge_text() -> impl Strategy<Value = String> {
    proptest::sample::select(vec![
        "0",
        "00",
        "01",
        "1",
        "2",
        "3",
        "8",
        "999999",
        "1000000",
        "1000001",
        "4294967295",
        "4294967296",
        "1000000000000",
        "1000000000001",
        "9007199254740991",
        "9007199254740992",
        "9007199254740993",
        "9999999999999999",
        "99999999999999999",
        "",
        "-1",
        "+1",
        " 1",
        "1e3",
        "1.5",
    ])
    .prop_map(str::to_owned)
}

fn rate_or_burst() -> impl Strategy<Value = u32> {
    prop_oneof![Just(1u32), Just(1_000_000), 1u32..=16, 1u32..=1_000_000]
}

fn generation() -> impl Strategy<Value = u32> {
    prop_oneof![
        Just(1u32),
        Just(u32::MAX),
        Just(u32::MAX - 1),
        1u32..=4,
        1u32..
    ]
}

fn field(valid: BoxedStrategy<u64>) -> BoxedStrategy<String> {
    prop_oneof![4 => valid.prop_map(|n| n.to_string()), 1 => edge_text()].boxed()
}

/// A stored value near and across every validity bound, plus noise.
pub(super) fn stored_value(now: u64) -> BoxedStrategy<Stored> {
    let structured = (
        field(prop_oneof![Just(1u64), Just(u64::from(u32::MAX)), 1u64..=5].boxed()),
        field(rate_or_burst().prop_map(u64::from).boxed()),
        field(rate_or_burst().prop_map(u64::from).boxed()),
        field(
            prop_oneof![
                Just(0u64),
                Just(999_999),
                Just(1_000_000),
                0u64..=16_000_000,
                0u64..=1_000_000_000_000
            ]
            .boxed(),
        ),
        field(
            prop_oneof![
                Just(MAX_SAFE),
                (0u64..=20_000_000).prop_map(move |d| now.saturating_sub(d)),
                (0u64..=20_000_000).prop_map(move |d| now + d),
                0u64..=MAX_SAFE,
            ]
            .boxed(),
        ),
    )
        .prop_map(|(g, r, b, t, u)| Stored::Raw(format!("1:{g}:{r}:{b}:{t}:{u}")));
    prop_oneof![
        8 => structured,
        1 => Just(Stored::Absent),
        1 => Just(Stored::WrongType),
        1 => "[0-9:]{0,30}".prop_map(Stored::Raw),
        1 => ".{0,30}".prop_map(Stored::Raw),
    ]
    .boxed()
}

pub(super) fn arguments() -> impl Strategy<Value = (usize, Vec<String>)> {
    let valid =
        (rate_or_burst(), rate_or_burst(), generation()).prop_map(|(r, b, g)| argv(r, b, g));
    let mixed = proptest::collection::vec(
        prop_oneof![2 => (1u32..=5).prop_map(|n| n.to_string()), 1 => edge_text()],
        0..=5,
    );
    let num_keys = prop_oneof![8 => Just(1usize), 1 => Just(0usize), 1 => Just(2usize)];
    (num_keys, prop_oneof![4 => valid, 1 => mixed])
}

/// One client of a shared bucket: which key and what it sends.
#[derive(Clone, Debug)]
struct Client {
    key: usize,
    args: Vec<String>,
}

/// Clients over two keys. Per key a base `(rate, burst, generation)`; clients send the base, a
/// higher generation with other parameters, a lower generation, or a conflicting variant.
fn clients() -> impl Strategy<Value = Vec<Client>> {
    let base = (rate_or_burst(), rate_or_burst(), 2u32..=u32::MAX - 1);
    let variant = (0usize..2, 0u8..4, rate_or_burst(), rate_or_burst());
    (
        proptest::collection::vec(base, 2),
        proptest::collection::vec(variant, 1..=6),
    )
        .prop_map(|(bases, variants)| {
            variants
                .into_iter()
                .map(|(key, kind, r, b)| {
                    let (br, bb, bg) = bases[key];
                    let args = match kind {
                        0 => argv(br, bb, bg),
                        1 => argv(r, b, bg + 1),
                        2 => argv(r, b, bg - 1),
                        _ => argv(if br == 1 { 2 } else { br - 1 }, bb, bg),
                    };
                    Client { key, args }
                })
                .collect()
        })
}

#[derive(Clone, Debug)]
enum Event {
    /// Client `n % clients` checks after the clock moved by `dt_us` (may be negative).
    Check { client: usize, dt_us: i64 },
    /// An operator or a bug overwrites a key.
    Corrupt { key: usize, stored: Stored },
}

fn events() -> impl Strategy<Value = Vec<Event>> {
    let dt = prop_oneof![
        6 => 0i64..=2_000,
        3 => 0i64..=2_000_000,
        1 => 0i64..=40_000_000,
        1 => -3_000_000i64..=0,
        1 => Just(0i64),
    ];
    let event = prop_oneof![
        30 => (any::<usize>(), dt).prop_map(|(client, dt_us)| Event::Check { client, dt_us }),
        1 => (0usize..2, stored_value(NOW)).prop_map(|(key, stored)| Event::Corrupt { key, stored }),
    ];
    proptest::collection::vec(event, 1..120)
}

fn key_name(i: usize) -> String {
    format!("ferrum:rl:v1:test:{i:032x}")
}

fn parse_tokens(raw: &str) -> (u64, u64) {
    let f: Vec<u64> = raw.split(':').map(|x| x.parse().unwrap()).collect();
    (f[4], f[5])
}

fn check(sim: &mut SimStore, key: &str, args: &[String], now: u64) -> [i64; 6] {
    match sim.eval(now, &[key], &refs(args)) {
        ScriptReply::Ints(reply) => reply,
        ScriptReply::Error(e) => panic!("unexpected error {e}"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// One check from any stored value with any arguments: adapter and oracle agree on the
    /// reply, the written value and the TTL; rejected input writes nothing.
    #[test]
    fn fr19_any_single_check_matches_the_oracle(
        stored in stored_value(NOW),
        (num_keys, args) in arguments(),
        now in prop_oneof![Just(NOW), NOW - 20_000_000..=NOW + 20_000_000, 0u64..=MAX_SAFE],
    ) {
        both(&stored, num_keys, &refs(&args), now);
    }

    /// Arbitrary interleavings of several clients on two keys with backwards clock steps,
    /// generation changes, conflicts and corruption: every reply, stored value and TTL matches
    /// the oracle, and a denial without adoption never writes.
    #[test]
    fn fr19_interleavings_match_the_oracle(clients in clients(), events in events()) {
        let mut sim = SimStore::default();
        let mut oracle = OracleStore::default();
        let mut now = NOW;
        for event in events {
            match event {
                Event::Corrupt { key, stored } => {
                    let key = key_name(key);
                    match &stored {
                        Stored::Absent => { sim.entries.remove(&key); }
                        Stored::WrongType => sim.set_hash(&key),
                        Stored::Raw(raw) => sim.set_raw(&key, raw, None),
                    }
                    oracle.put(&key, stored);
                }
                Event::Check { client, dt_us } => {
                    now = now.saturating_add_signed(dt_us);
                    let client = &clients[client % clients.len()];
                    let key = key_name(client.key);
                    let before = sim.live(&key, now).cloned();
                    let sets = sim.sets;
                    let reply = check(&mut sim, &key, &client.args, now);
                    let expected = oracle.check(&key, &refs(&client.args), now);
                    prop_assert_eq!(reply, expected.reply);
                    let request_generation: i64 = client.args[3].parse().unwrap();
                    let adopted = reply[5] == request_generation
                        && before.as_ref().is_some_and(|e| matches!(&e.value,
                            Value::Str(s) if parse_generation(s)
                                .is_some_and(|g| g < request_generation)));
                    if reply[1] == 0 && !adopted && before.is_some() {
                        prop_assert_eq!(sim.sets, sets, "a denial wrote");
                    }
                }
            }
            for k in 0..2 {
                let key = key_name(k);
                let sim_value = sim.live(&key, now).map(|e| e.value.clone());
                let oracle_value = oracle.get(&key, now);
                let same = match (&sim_value, &oracle_value) {
                    (None, Stored::Absent) => true,
                    (Some(Value::Hash), Stored::WrongType) => true,
                    (Some(Value::Str(a)), Stored::Raw(b)) => a == b,
                    _ => false,
                };
                prop_assert!(same, "{:?} vs {:?}", sim_value, oracle_value);
                prop_assert_eq!(sim.pttl(&key, now), oracle.pttl(&key, now));
            }
        }
    }

    /// Fixed parameters, a clock that never moves backwards, any number of clients: admissions
    /// never exceed `burst + rate × elapsed`, and expiry is invisible (a store without expiry
    /// gives the same replies and values).
    #[test]
    fn fr19_budget_bound_and_expiry_never_mints(
        rate in rate_or_burst(),
        burst in rate_or_burst(),
        dts in proptest::collection::vec(prop_oneof![
            4 => 0u64..=1_000,
            2 => 0u64..=3_000_000,
            1 => 0u64..=60_000_000,
        ], 1..300),
    ) {
        let args = argv(rate, burst, 7);
        let mut with_expiry = SimStore::default();
        let mut without = SimStore { no_expiry: true, ..SimStore::default() };
        let mut now = NOW;
        let mut start = None;
        let mut admitted: u128 = 0;
        for dt in dts {
            now += dt;
            let start = *start.get_or_insert(now);
            let a = check(&mut with_expiry, KEY, &args, now);
            let b = check(&mut without, KEY, &args, now);
            prop_assert_eq!(a, b, "expiry changed a decision at {}", now);
            if let Some(value) = with_expiry.raw(KEY, now) {
                prop_assert_eq!(Some(value), without.raw(KEY, now));
            }
            admitted += a[1] as u128;
            let budget = u128::from(burst) + u128::from(rate) * u128::from(now - start) / 1_000_000;
            prop_assert!(admitted <= budget, "admitted {} > budget {}", admitted, budget);
        }
    }

    /// After any history and an idle period long enough to fill the bucket, exactly `burst`
    /// checks pass at one instant and the next waits `ceil(1e6 / rate)` µs.
    #[test]
    fn fr19_idle_saturation(
        rate in rate_or_burst(),
        burst in prop_oneof![1u32..=64, Just(64u32)],
        history in proptest::collection::vec(0u64..=2_000_000, 0..40),
    ) {
        let args = argv(rate, burst, 1);
        let mut sim = SimStore::default();
        let mut now = NOW;
        for dt in history {
            now += dt;
            check(&mut sim, KEY, &args, now);
        }
        now += (u64::from(burst) * 1_000_000).div_ceil(u64::from(rate));
        for i in 0..burst {
            let reply = check(&mut sim, KEY, &args, now);
            prop_assert_eq!(reply[1], 1, "check {} of a full bucket", i);
        }
        let reply = check(&mut sim, KEY, &args, now);
        let wait = 1_000_000u64.div_ceil(u64::from(rate)) as i64;
        prop_assert_eq!(&reply[..4], &[0, 0, 0, wait]);
    }

    /// From an empty bucket, a check after `e` µs (less than one token) is denied with the exact
    /// remaining wait; one µs before that it is still denied, at that instant it passes.
    #[test]
    fn fr19_sub_token_refill_is_exact(rate in rate_or_burst(), burst in rate_or_burst(), e_seed in any::<u64>()) {
        let one = 1_000_000u64.div_ceil(u64::from(rate));
        let e = e_seed % one;
        let args = argv(rate, burst, 1);
        let mut sim = SimStore::default();
        sim.set_raw(KEY, &format!("1:1:{rate}:{burst}:0:{NOW}"), None);
        let reply = check(&mut sim, KEY, &args, NOW + e);
        let wait = (1_000_000 - e * u64::from(rate)).div_ceil(u64::from(rate));
        prop_assert_eq!(reply, [0, 0, (e * u64::from(rate)) as i64, wait as i64, (NOW + e) as i64, 1]);
        prop_assert_eq!(sim.sets, 0);
        let reply = check(&mut sim, KEY, &args, NOW + e + wait - 1);
        prop_assert_eq!(reply[1], 0);
        let reply = check(&mut sim, KEY, &args, NOW + e + wait);
        prop_assert_eq!(reply[1], 1);
        let (tokens, updated) = parse_tokens(&sim.raw(KEY, NOW + e + wait).unwrap());
        let cap = u64::from(burst) * 1_000_000;
        prop_assert_eq!(tokens, ((e + wait) * u64::from(rate)).min(cap) - 1_000_000);
        prop_assert_eq!(updated, NOW + e + wait);
    }

    /// A check whose server time lies before the stored timestamp refills nothing: it decides
    /// exactly like a check at the stored timestamp, and the stored timestamp never moves back.
    #[test]
    fn fr19_backwards_time_adds_nothing(
        rate in rate_or_burst(),
        burst in rate_or_burst(),
        tokens_seed in any::<u64>(),
        back in 1u64..=10_000_000_000,
    ) {
        let tokens = tokens_seed % (u64::from(burst) * 1_000_000 + 1);
        let stored = format!("1:1:{rate}:{burst}:{tokens}:{NOW}");
        let args = argv(rate, burst, 1);
        let mut earlier = SimStore::default();
        earlier.set_raw(KEY, &stored, None);
        let mut same = earlier.clone();
        let a = check(&mut earlier, KEY, &args, NOW - back);
        let b = check(&mut same, KEY, &args, NOW);
        prop_assert_eq!(&a[..4], &b[..4]);
        prop_assert_eq!(a[5], b[5]);
        if let Some(value) = earlier.raw(KEY, NOW - back) {
            prop_assert_eq!(parse_tokens(&value).1, NOW, "updated_us moved backwards");
        }
        prop_assert!(a[2] as u64 <= tokens, "time going backwards minted tokens");
    }
}

fn parse_generation(raw: &str) -> Option<i64> {
    raw.split(':').nth(1)?.parse().ok()
}
