//! Real-store lane: `bucket.lua` on a real Redis, compared with the adapter and the oracle.
//!
//! Ignored by default; the default suite needs no Redis. Run with an **admin** connection (the
//! lane writes frozen states with `SET`/`HSET`, reads `PTTL` and creates throwaway ACL users):
//!
//! ```sh
//! FERRUM_REDIS_TEST_ADDR=unix:/path/redis.sock \
//!   cargo test -p ferrum-policy fr19_real_store -- --ignored --test-threads=1
//! ```
//!
//! | Variable | Meaning |
//! |---|---|
//! | `FERRUM_REDIS_TEST_ADDR` | `host:port` or `unix:<path>`; unset = every lane test is skipped |
//! | `FERRUM_REDIS_TEST_CA`, `FERRUM_REDIS_TEST_SERVER_NAME` | TLS: trusted CA file (PEM) and the name to verify; both or neither |
//! | `FERRUM_REDIS_TEST_USER`, `FERRUM_REDIS_TEST_PASSWORD_FILE` | `AUTH` (admin user), optional |
//! | `FERRUM_REDIS_TEST_SEED` | seed of the differential cases (default: from the clock, printed) |
//!
//! Keys are `ferrum:rl:v1:rl02test:<random>` and are deleted afterwards.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use super::oracle::{self, Stored};
use super::script_model::{ScriptReply, SimStore};
use super::tests::{arguments, stored_value};
use super::*;

trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Resp {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Resp>>),
}

impl Resp {
    fn int(&self) -> i64 {
        match self {
            Self::Int(n) => *n,
            other => panic!("expected an integer, got {other:?}"),
        }
    }

    fn text(&self) -> Option<String> {
        match self {
            Self::Bulk(Some(b)) => Some(String::from_utf8(b.clone()).unwrap()),
            Self::Simple(s) => Some(s.clone()),
            Self::Bulk(None) => None,
            other => panic!("expected a string, got {other:?}"),
        }
    }

    fn ints(&self) -> Vec<i64> {
        match self {
            Self::Array(Some(items)) => items.iter().map(Resp::int).collect(),
            other => panic!("expected an array, got {other:?}"),
        }
    }
}

struct Conn {
    io: BufReader<Box<dyn Stream>>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Conn {
    /// `None` when the lane is not configured.
    fn open() -> Option<Self> {
        let addr = env("FERRUM_REDIS_TEST_ADDR")?;
        let stream: Box<dyn Stream> = if let Some(path) = addr.strip_prefix("unix:") {
            Box::new(UnixStream::connect(path).expect("connect unix socket"))
        } else {
            let tcp = TcpStream::connect(&addr).expect("connect");
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            match (
                env("FERRUM_REDIS_TEST_CA"),
                env("FERRUM_REDIS_TEST_SERVER_NAME"),
            ) {
                (Some(ca), Some(name)) => {
                    use openssl::ssl::{SslConnector, SslMethod, SslVersion};
                    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
                    builder.set_ca_file(ca).expect("CA file");
                    builder
                        .set_min_proto_version(Some(SslVersion::TLS1_2))
                        .unwrap();
                    let tls = builder.build().connect(&name, tcp).expect("TLS handshake");
                    Box::new(tls)
                }
                (None, None) => Box::new(tcp),
                _ => panic!("set both FERRUM_REDIS_TEST_CA and FERRUM_REDIS_TEST_SERVER_NAME"),
            }
        };
        let mut conn = Self {
            io: BufReader::new(stream),
        };
        if let Some(user) = env("FERRUM_REDIS_TEST_USER") {
            let path = env("FERRUM_REDIS_TEST_PASSWORD_FILE").expect("password file");
            let password = std::fs::read_to_string(path).expect("read password file");
            let password = password.trim_end_matches(['\r', '\n']);
            assert_eq!(
                conn.cmd(&["AUTH", &user, password]),
                Resp::Simple("OK".into())
            );
        }
        Some(conn)
    }

    fn as_user(user: &str, password: &str) -> Self {
        let mut conn = Self::open().expect("lane configured");
        assert_eq!(
            conn.cmd(&["AUTH", user, password]),
            Resp::Simple("OK".into())
        );
        conn
    }

    fn cmd(&mut self, args: &[&str]) -> Resp {
        let mut out = format!("*{}\r\n", args.len()).into_bytes();
        for arg in args {
            out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            out.extend_from_slice(arg.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        let stream = self.io.get_mut();
        stream.write_all(&out).unwrap();
        stream.flush().unwrap();
        self.read()
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.io.read_line(&mut line).unwrap();
        assert!(line.ends_with("\r\n"), "short read: {line:?}");
        line.truncate(line.len() - 2);
        line
    }

    fn read(&mut self) -> Resp {
        let line = self.line();
        let (kind, rest) = line.split_at(1);
        match kind {
            "+" => Resp::Simple(rest.to_owned()),
            "-" => Resp::Error(rest.to_owned()),
            ":" => Resp::Int(rest.parse().unwrap()),
            "$" => {
                let len: i64 = rest.parse().unwrap();
                if len < 0 {
                    return Resp::Bulk(None);
                }
                let mut buf = vec![0; usize::try_from(len).unwrap() + 2];
                self.io.read_exact(&mut buf).unwrap();
                buf.truncate(buf.len() - 2);
                Resp::Bulk(Some(buf))
            }
            "*" => {
                let len: i64 = rest.parse().unwrap();
                if len < 0 {
                    return Resp::Array(None);
                }
                Resp::Array(Some((0..len).map(|_| self.read()).collect()))
            }
            _ => panic!("unexpected reply line {line:?}"),
        }
    }

    fn time_us(&mut self) -> u64 {
        let Resp::Array(Some(parts)) = self.cmd(&["TIME"]) else {
            panic!("TIME")
        };
        let n = |r: &Resp| r.text().unwrap().parse::<u64>().unwrap();
        n(&parts[0]) * 1_000_000 + n(&parts[1])
    }

    fn evalsha(&mut self, keys: &[&str], argv: &[&str]) -> Resp {
        let num_keys = keys.len().to_string();
        let mut args = vec!["EVALSHA", SCRIPT_SHA1, num_keys.as_str()];
        args.extend_from_slice(keys);
        args.extend_from_slice(argv);
        let reply = self.cmd(&args);
        if matches!(&reply, Resp::Error(e) if e.starts_with("NOSCRIPT")) {
            assert_eq!(
                self.cmd(&["SCRIPT", "LOAD", SCRIPT]).text().as_deref(),
                Some(SCRIPT_SHA1)
            );
            return self.cmd(&args);
        }
        reply
    }

    fn put(&mut self, key: &str, stored: &Stored) {
        self.cmd(&["DEL", key]);
        match stored {
            Stored::Absent => {}
            Stored::WrongType => assert_eq!(self.cmd(&["HSET", key, "f", "v"]).int(), 1),
            Stored::Raw(raw) => assert_eq!(self.cmd(&["SET", key, raw]), Resp::Simple("OK".into())),
        }
    }

    fn snapshot(&mut self, key: &str) -> (String, Option<String>, i64) {
        let kind = self.cmd(&["TYPE", key]).text().unwrap();
        let value = (kind == "string")
            .then(|| self.cmd(&["GET", key]).text())
            .flatten();
        (kind, value, self.cmd(&["PTTL", key]).int())
    }
}

/// A fresh name part: clock, process and a counter, hashed.
fn random_hex() -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let input = format!("{}:{}:{n}", clock_seed(), std::process::id());
    openssl::sha::sha256(input.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn clock_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

fn seed_bytes(seed: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    bytes
}

/// Deletes the lane's keys and users at the end, also after a failed assertion.
struct Cleanup {
    keys: Vec<String>,
    users: Vec<String>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(mut conn) = Conn::open() {
            for key in &self.keys {
                conn.cmd(&["DEL", key]);
            }
            for user in &self.users {
                conn.cmd(&["ACL", "DELUSER", user]);
            }
        }
    }
}

macro_rules! lane {
    () => {
        match Conn::open() {
            Some(conn) => conn,
            None => {
                eprintln!("real-store lane skipped: FERRUM_REDIS_TEST_ADDR is not set");
                return;
            }
        }
    };
}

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

/// Runs one check on Redis from `stored` and requires the adapter (at the reply's server time)
/// and the oracle to give the same reply, the same value and a matching TTL. Rejected input
/// must leave the key exactly as it was (value, type and no TTL).
fn differential(
    conn: &mut Conn,
    key: &str,
    stored: &Stored,
    num_keys: usize,
    argv: &[&str],
) -> Vec<i64> {
    conn.put(key, stored);
    let before = conn.snapshot(key);
    let keys: Vec<&str> = [key, "ferrum:rl:v1:rl02test:second"]
        .into_iter()
        .take(num_keys)
        .collect();
    let reply = conn.evalsha(&keys, argv).ints();
    let after = conn.snapshot(key);
    let after_ms = conn.time_us() / 1000;

    // Bad arguments answer before TIME: use the current time for the adapter (it is not read).
    let now = u64::try_from(reply[4]).unwrap();
    let mut sim = SimStore::default();
    match stored {
        Stored::Absent => {}
        Stored::WrongType => sim.set_hash(key),
        Stored::Raw(raw) => sim.set_raw(key, raw, None),
    }
    let adapter_keys: Vec<&str> = keys.clone();
    let ScriptReply::Ints(model) = sim.eval(now, &adapter_keys, argv) else {
        panic!("adapter error")
    };
    assert_eq!(reply, model, "redis vs adapter for {stored:?} {argv:?}");
    let expected = oracle::check(stored, num_keys, argv, now);
    assert_eq!(reply, expected.reply.to_vec(), "redis vs oracle");
    match expected.write {
        Some((value, ttl)) => {
            assert_eq!(after.0, "string");
            assert_eq!(
                after.1.as_deref(),
                Some(value.as_str()),
                "{stored:?} {argv:?}"
            );
            let ttl = i64::try_from(ttl).unwrap();
            let waited = i64::try_from(after_ms - now / 1000).unwrap();
            assert!(
                after.2 <= ttl && after.2 >= ttl - waited - 2,
                "PTTL {} for ttl {ttl} after {waited} ms",
                after.2
            );
        }
        None => assert_eq!(after, before, "nothing written for {stored:?} {argv:?}"),
    }
    reply
}

#[test]
#[ignore = "real-store lane: needs FERRUM_REDIS_TEST_ADDR (admin connection)"]
fn fr19_real_store_vectors() {
    let mut conn = lane!();
    let key = format!("ferrum:rl:v1:rl02test:{}", random_hex());
    let _cleanup = Cleanup {
        keys: vec![key.clone()],
        users: vec![],
    };
    assert_eq!(
        conn.cmd(&["SCRIPT", "LOAD", SCRIPT]).text().as_deref(),
        Some(SCRIPT_SHA1)
    );
    let f = conn.time_us() + 3_600_000_000;
    let st = |g: u32, r: u32, b: u32, t: u64, u: u64| Stored::Raw(format!("1:{g}:{r}:{b}:{t}:{u}"));
    let tail = |r: &[i64]| [r[0], r[1], r[2], r[3], r[5]];

    // V1 and V11: first use; reply time between TIME before and after, equal to the stored one.
    let t0 = conn.time_us();
    let r = differential(&mut conn, &key, &Stored::Absent, 1, &refs(&argv(1, 8, 1)));
    let t1 = conn.time_us();
    assert_eq!(tail(&r), [0, 1, 7_000_000, 0, 1]);
    let now = u64::try_from(r[4]).unwrap();
    assert!((t0..=t1).contains(&now), "{t0} <= {now} <= {t1}");
    let (_, value, pttl) = conn.snapshot(&key);
    assert_eq!(value, Some(format!("1:1:1:8:7000000:{now}")));
    assert!((1900..=2000).contains(&pttl), "V1 PTTL {pttl}");
    // V2..V7
    let cases: [(Stored, Vec<String>, [i64; 5]); 6] = [
        (st(1, 1, 8, 0, f), argv(1, 8, 1), [0, 0, 0, 1_000_000, 1]),
        (
            st(1, 3, 8, 999_999, f),
            argv(3, 8, 1),
            [0, 0, 999_999, 1, 1],
        ),
        (st(2, 1, 8, 5_000_000, f), argv(2, 8, 2), [2, 0, 0, 0, 2]),
        (
            st(3, 1, 8, 5_000_000, f),
            argv(100, 100, 2),
            [1, 1, 4_000_000, 0, 3],
        ),
        (
            st(1, 1, 8, 6_000_000, f),
            argv(1, 4, 2),
            [0, 1, 3_000_000, 0, 2],
        ),
        (
            st(1, 1, 2, 2_000_000, f),
            argv(1, 10, 2),
            [0, 1, 1_000_000, 0, 2],
        ),
    ];
    for (stored, args, expected) in &cases {
        let r = differential(&mut conn, &key, stored, 1, &refs(args));
        assert_eq!(tail(&r), *expected, "{stored:?}");
    }
    // V8
    for stored in [
        Stored::Raw("garbage".into()),
        Stored::WrongType,
        st(1, 1, 8, 9_000_000, f),
        Stored::Raw("1:1:1:8:0:9999999999999999".into()),
    ] {
        let r = differential(&mut conn, &key, &stored, 1, &refs(&argv(1, 8, 1)));
        assert_eq!(tail(&r), [3, 0, 0, 0, 0]);
    }
    // V9
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let bad = [
        s(&["1", "0", "8", "1"]),
        s(&["1", "1e3", "8", "1"]),
        s(&["1", "-1", "8", "1"]),
        s(&["1", "01", "8", "1"]),
        s(&["1", " 1", "8", "1"]),
        s(&["1", "1", "1000001", "1"]),
        s(&["1", "1", "8", "4294967296"]),
        s(&["2", "1", "8", "1"]),
        s(&["1", "1", "8"]),
        s(&["1", "1", "8", "1", "1"]),
    ];
    for stored in [Stored::Absent, st(1, 1, 8, 5_000_000, f)] {
        for args in &bad {
            let r = differential(&mut conn, &key, &stored, 1, &refs(args));
            assert_eq!(r, [4, 0, 0, 0, 0, 0]);
        }
        for num_keys in [0, 2] {
            let r = differential(&mut conn, &key, &stored, num_keys, &refs(&argv(1, 8, 1)));
            assert_eq!(r, [4, 0, 0, 0, 0, 0]);
        }
    }
    // V10: exact refill over 2.5 s of server time.
    let updated = conn.time_us() - 2_500_000;
    let r = differential(
        &mut conn,
        &key,
        &st(1, 1, 8, 0, updated),
        1,
        &refs(&argv(1, 8, 1)),
    );
    let now = u64::try_from(r[4]).unwrap();
    assert_eq!(r[1], 1);
    assert_eq!(u64::try_from(r[2]).unwrap(), (now - updated) - 1_000_000);
    // V12
    let r = differential(
        &mut conn,
        &key,
        &Stored::Absent,
        1,
        &refs(&argv(1_000_000, 1_000_000, u32::MAX)),
    );
    assert_eq!(tail(&r), [0, 1, 999_999_000_000, 0, i64::from(u32::MAX)]);
    eprintln!("real-store lane: vectors V1-V12 passed");
}

#[test]
#[ignore = "real-store lane: needs FERRUM_REDIS_TEST_ADDR (admin connection)"]
fn fr19_real_store_matches_the_adapter_on_random_cases() {
    let mut conn = lane!();
    let key = format!("ferrum:rl:v1:rl02test:{}", random_hex());
    let _cleanup = Cleanup {
        keys: vec![key.clone()],
        users: vec![],
    };
    let seed = env("FERRUM_REDIS_TEST_SEED").map_or_else(clock_seed, |s| s.parse().unwrap());
    let cases: u32 = env("FERRUM_REDIS_TEST_CASES").map_or(2000, |s| s.parse().unwrap());
    eprintln!("real-store lane: differential seed {seed}, {cases} cases");
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed_bytes(seed)),
    );
    let mut codes = [0u32; 5];
    for _ in 0..cases {
        let now = conn.time_us();
        let stored = stored_value(now).new_tree(&mut runner).unwrap().current();
        let (num_keys, args) = arguments().new_tree(&mut runner).unwrap().current();
        let reply = differential(&mut conn, &key, &stored, num_keys, &refs(&args));
        codes[usize::try_from(reply[0]).unwrap()] += 1;
    }
    eprintln!("real-store lane: differential passed, replies by code {codes:?}");
}

#[test]
#[ignore = "real-store lane: needs FERRUM_REDIS_TEST_ADDR (admin connection)"]
fn fr19_real_store_concurrent_clients_never_exceed_the_budget() {
    let mut conn = lane!();
    let key = format!("ferrum:rl:v1:rl02test:{}", random_hex());
    let _cleanup = Cleanup {
        keys: vec![key.clone()],
        users: vec![],
    };
    let (rate, burst, threads, per_thread) = (20u32, 8u32, 8usize, 100usize);
    conn.cmd(&["DEL", &key]);
    let start = conn.time_us();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let key = key.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let mut conn = Conn::open().unwrap();
                let args = argv(rate, burst, 1);
                barrier.wait();
                let mut allowed = 0u64;
                for _ in 0..per_thread {
                    let reply = conn.evalsha(&[&key], &refs(&args)).ints();
                    assert!(decode_reply(&reply).is_ok(), "{reply:?}");
                    allowed += u64::try_from(reply[1]).unwrap();
                }
                allowed
            })
        })
        .collect();
    let allowed: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    let end = conn.time_us();
    let budget = u64::from(burst) + u64::from(rate) * (end - start) / 1_000_000;
    eprintln!(
        "real-store lane: {threads}x{per_thread} checks in {} us, allowed {allowed}, budget {budget}",
        end - start
    );
    assert!(
        allowed >= u64::from(burst),
        "a fresh bucket admits its burst"
    );
    assert!(allowed <= budget, "allowed {allowed} > budget {budget}");
}

#[test]
#[ignore = "real-store lane: needs FERRUM_REDIS_TEST_ADDR (admin connection with ACL rights)"]
fn fr19_real_store_errors_propagate_without_partial_writes() {
    let mut conn = lane!();
    let suffix = random_hex();
    let prefix = format!("ferrum:rl:v1:rl02test:{suffix}");
    let key = format!("{prefix}:k");
    let password = format!("rl02-{suffix}-{}", random_hex());
    let users: Vec<(String, &str)> = [
        ("noset", "+evalsha +time +get"),
        ("noget", "+evalsha +time +set"),
        ("notime", "+evalsha +get +set"),
        ("all", "+evalsha +time +get +set"),
    ]
    .into_iter()
    .map(|(name, grants)| (format!("rl02-{suffix}-{name}"), grants))
    .collect();
    let _cleanup = Cleanup {
        keys: vec![key.clone()],
        users: users.iter().map(|(u, _)| u.clone()).collect(),
    };
    for (user, grants) in &users {
        let mut args = vec!["ACL", "SETUSER", user.as_str(), "on", "resetkeys", "-@all"];
        let pass = format!(">{password}");
        let pattern = format!("~{prefix}:*");
        args.push(&pass);
        args.push(&pattern);
        args.extend(grants.split(' '));
        assert_eq!(conn.cmd(&args), Resp::Simple("OK".into()));
    }
    let args = argv(1, 8, 1);
    for stored in [Stored::Absent, Stored::Raw("1:1:1:8:5000000:1".into())] {
        for (user, _) in &users[..3] {
            conn.put(&key, &stored);
            let before = conn.snapshot(&key);
            let mut limited = Conn::as_user(user, &password);
            let reply = limited.evalsha(&[&key], &refs(&args));
            eprintln!("real-store lane: {user}: {reply:?}");
            assert!(matches!(&reply, Resp::Error(_)), "{user}: {reply:?}");
            assert_eq!(conn.snapshot(&key), before, "{user} left a partial write");
        }
    }
    // The scoped user with all grants works; a key outside its pattern is NOPERM.
    let mut scoped = Conn::as_user(&users[3].0, &password);
    conn.cmd(&["DEL", &key]);
    assert_eq!(scoped.evalsha(&[&key], &refs(&args)).ints()[..2], [0, 1]);
    let outside = format!("ferrum:rl:v1:rl02other:{suffix}");
    let reply = scoped.evalsha(&[&outside], &refs(&args));
    eprintln!("real-store lane: key outside the pattern: {reply:?}");
    assert!(matches!(&reply, Resp::Error(e) if e.starts_with("NOPERM")));
    assert_eq!(conn.cmd(&["EXISTS", &outside]).int(), 0);
}
