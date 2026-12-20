//! RL-03 real-store lane: [`RedisStore`] against the RL-08 fixture (real Redis, real TLS, the
//! design ACL, fault shims). Ignored by default; the default suite needs no Redis.
//!
//! ```sh
//! python3 -B tests/integration/redis_fixture.py run --stdin-lifetime --shims 1 \
//!     --descriptor /tmp/rl03/fixture.json [--admin-credentials] &
//! FERRUM_RL03_FIXTURE=/tmp/rl03/fixture.json \
//!   cargo test -p ferrum-policy rl03_real -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! `FERRUM_RL03_FIXTURE` names the descriptor file the fixture wrote. Shim 0 must exist. With
//! `--admin-credentials` (test only) the ACL case also proves that a script command the user may
//! not run maps to `auth`. Evidence lines start with `RL03-EVIDENCE`.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use openssl::x509::X509;
use serde_json::{Value as Json, json};
use tokio::task::JoinSet;

use super::*;
use crate::distributed::bucket::SCRIPT;
use crate::distributed::{CheckArgs, OwnerClass};

struct Fixture {
    d: Json,
}

fn fixture() -> Option<Fixture> {
    let path = std::env::var("FERRUM_RL03_FIXTURE").ok()?;
    let text = std::fs::read_to_string(path).expect("read the fixture descriptor");
    let fixture = Fixture {
        d: serde_json::from_str(&text).expect("descriptor JSON"),
    };
    fixture.reset();
    let sha = fixture.admin(&["SCRIPT", "LOAD", SCRIPT]);
    assert_eq!(sha.as_str(), Some(crate::distributed::bucket::SCRIPT_SHA1));
    Some(fixture)
}

macro_rules! fixture_or_skip {
    () => {
        match fixture() {
            Some(f) => f,
            None => {
                eprintln!("FERRUM_RL03_FIXTURE not set: skipped");
                return;
            }
        }
    };
}

fn strip_newline(raw: &str) -> &str {
    raw.strip_suffix("\r\n")
        .or_else(|| raw.strip_suffix('\n'))
        .unwrap_or(raw)
}

impl Fixture {
    fn s(&self, field: &str) -> String {
        self.d[field].as_str().expect(field).to_owned()
    }

    fn file(&self, field: &str) -> PathBuf {
        PathBuf::from(self.s(field))
    }

    fn ctl(&self, request: Json) -> Json {
        let mut sock = UnixStream::connect(self.s("control")).expect("control socket");
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        sock.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(sock).read_line(&mut line).unwrap();
        let reply: Json = serde_json::from_str(&line).unwrap();
        assert_eq!(
            reply["ok"],
            json!(true),
            "control request {request} failed: {reply}"
        );
        reply
    }

    fn admin(&self, argv: &[&str]) -> Json {
        self.ctl(json!({"op": "admin", "argv": argv}))["reply"].clone()
    }

    fn executions(&self) -> u64 {
        self.ctl(json!({"op": "executions"}))["commandstats"]["evalsha"]["calls"]
            .as_u64()
            .unwrap_or(0)
    }

    fn shim(&self) -> String {
        self.d["shims"][0]["endpoint"]
            .as_str()
            .expect("start the fixture with --shims 1")
            .to_owned()
    }

    fn shim_stats(&self) -> Json {
        self.ctl(json!({"op": "stats", "shim": 0}))["stats"].clone()
    }

    fn reset(&self) {
        if self.d["shims"].as_array().is_some_and(|s| !s.is_empty()) {
            self.ctl(json!({"op": "clear", "shim": 0}));
            self.ctl(json!({"op": "outage", "shim": 0, "on": false}));
        }
    }

    fn key(&self) -> String {
        let mut bytes = [0u8; 16];
        openssl::rand::rand_bytes(&mut bytes).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!("{}{hex}", self.s("keyPrefix"))
    }

    /// `ferrum_config::read_backend_files` equivalent (ferrum-policy does not depend on
    /// ferrum-config); the fixture writes files that pass it.
    fn secrets_with_ca(&self, ca: &Path) -> BackendSecrets {
        let pem = std::fs::read(ca).unwrap();
        let username = std::fs::read_to_string(self.file("usernameFile")).unwrap();
        let password = std::fs::read_to_string(self.file("passwordFile")).unwrap();
        BackendSecrets {
            ca: X509::stack_from_pem(&pem).unwrap(),
            username: strip_newline(&username).to_owned(),
            password: strip_newline(&password).as_bytes().to_vec(),
        }
    }

    fn secrets(&self) -> BackendSecrets {
        self.secrets_with_ca(&self.file("caFile"))
    }

    fn settings(&self, endpoint: &str) -> ClientSettings {
        ClientSettings {
            endpoint: endpoint.to_owned(),
            server_name: self.s("serverName"),
            timeout: Duration::from_millis(1000),
            connect_timeout: Duration::from_millis(1000),
            max_connections: 8,
            tenant_share_percent: 50,
            platform_reserve_percent: 25,
            breaker: BreakerConfig {
                failures: 5,
                open: Duration::from_millis(5000),
            },
        }
    }

    fn store(&self, settings: ClientSettings) -> Arc<RedisStore> {
        Arc::new(RedisStore::start(settings, self.secrets(), Arc::new(NoopObserver)).unwrap())
    }
}

fn check(key: &str, owner: OwnerClass, rate: u32, burst: u32, budget_ms: u64) -> CheckRequest {
    CheckRequest {
        key: Arc::from(key),
        args: CheckArgs {
            rate,
            burst,
            generation: 1,
        },
        owner,
        budget: Duration::from_millis(budget_ms),
    }
}

fn tenant(name: &str) -> OwnerClass {
    OwnerClass::Tenant(Arc::from(name))
}

fn stored_tokens(f: &Fixture, key: &str) -> u64 {
    let value = f.admin(&["GET", key]);
    let text = value.as_str().expect("bucket state");
    text.split(':').nth(4).unwrap().parse().unwrap()
}

const ALLOWED: Result<CheckOutcome, CheckError> = Ok(CheckOutcome::Allowed { stale: false });

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_two_processes_on_one_key_never_exceed_the_budget() {
    let f = fixture_or_skip!();
    let key = f.key();
    let stores = [
        f.store(f.settings(&f.s("endpoint"))),
        f.store(f.settings(&f.s("endpoint"))),
    ];
    let before = f.executions();
    let started = Instant::now();
    let mut tasks = JoinSet::new();
    for store in &stores {
        for _ in 0..40 {
            let store = Arc::clone(store);
            let key = key.clone();
            tasks.spawn(async move {
                store
                    .check(check(&key, OwnerClass::Platform, 1, 8, 1000))
                    .await
            });
        }
    }
    let mut results = Vec::new();
    while let Some(r) = tasks.join_next().await {
        results.push(r.unwrap());
    }
    let elapsed = started.elapsed();
    let allowed = results
        .iter()
        .filter(|r| r.is_ok_and(|o| o.is_allowed()))
        .count();
    let denied = results
        .iter()
        .filter(|r| r.is_ok_and(|o| !o.is_allowed()))
        .count();
    let bound = 8 + elapsed.as_secs() as usize;
    eprintln!(
        "RL03-EVIDENCE concurrent: 2 stores x 40 checks, rate 1/s burst 8, wave {elapsed:?}: \
         allowed {allowed}, denied {denied}, other {}, evalsha executions {}, bound {bound}",
        results.len() - allowed - denied,
        f.executions() - before
    );
    assert!(allowed <= bound && allowed >= 8);
    assert_eq!(allowed + denied, 80);
    assert_eq!(f.executions() - before, 80, "one execution per check");
    for store in &stores {
        assert!(store.stats().pool.peak_open <= 8);
    }
}

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_lost_reply_executes_once_and_is_never_replayed() {
    let f = fixture_or_skip!();
    let key = f.key();
    let store = f.store(f.settings(&f.shim()));
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 1000))
            .await,
        ALLOWED
    );
    let tokens = stored_tokens(&f, &key);
    f.ctl(json!({"op": "fault", "shim": 0, "mode": "drop_after_commit", "count": 1, "skip": 1}));
    let before = f.executions();
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 1000))
            .await,
        Err(CheckError::Io)
    );
    let executed = f.executions() - before;
    let spent = tokens - stored_tokens(&f, &key);
    eprintln!(
        "RL03-EVIDENCE drop_after_commit: client io, server evalsha executions {executed}, \
         tokens {tokens} -> {} (refill may add up to the elapsed micro-tokens)",
        stored_tokens(&f, &key)
    );
    assert_eq!(executed, 1, "executed exactly once, never replayed");
    assert!(spent > 0, "the lost check spent its token");
    assert_eq!(f.shim_stats()["dropped_after_commit"], json!(1));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(f.executions() - before, 1, "no background replay");
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 1000))
            .await,
        ALLOWED
    );
    assert_eq!(f.executions() - before, 2);
    assert_eq!(store.stats().pool.destroyed, 1);
}

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_slow_reply_is_a_timeout_and_destroys_the_connection() {
    let f = fixture_or_skip!();
    let key = f.key();
    let mut settings = f.settings(&f.shim());
    settings.timeout = Duration::from_millis(50);
    let store = f.store(settings);
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 50))
            .await,
        ALLOWED
    );
    let connections = f.shim_stats()["connections"].as_u64().unwrap();
    f.ctl(json!({"op": "fault", "shim": 0, "mode": "delay", "delay_ms": 300, "count": 1}));
    let before = f.executions();
    let started = Instant::now();
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 50))
            .await,
        Err(CheckError::Timeout)
    );
    let took = started.elapsed();
    let mut open = u64::MAX;
    for _ in 0..200 {
        open = f.shim_stats()["open"].as_u64().unwrap();
        if open == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    eprintln!(
        "RL03-EVIDENCE delay 300 ms > timeout 50 ms: timeout after {took:?}, executions {}, \
         shim connections open afterwards {open}, pool destroyed {}",
        f.executions() - before,
        store.stats().pool.destroyed
    );
    assert!(took < Duration::from_millis(100));
    assert_eq!(open, 0, "the timed-out connection was closed");
    assert_eq!(f.executions() - before, 1);
    assert_eq!(
        store
            .check(check(&key, OwnerClass::Platform, 1, 100, 50))
            .await,
        ALLOWED
    );
    assert_eq!(
        f.shim_stats()["connections"].as_u64().unwrap(),
        connections + 1,
        "a new connection for the next check"
    );
}

/// A minimal blocking admin connection (needs `--admin-credentials`).
fn admin_command(f: &Fixture, args: &[&str]) -> Option<String> {
    let user = std::fs::read_to_string(f.d["adminUsernameFile"].as_str()?).ok()?;
    let password = std::fs::read_to_string(f.d["adminPasswordFile"].as_str()?).ok()?;
    let tcp = std::net::TcpStream::connect(f.s("endpoint")).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut builder =
        openssl::ssl::SslConnector::builder(openssl::ssl::SslMethod::tls_client()).unwrap();
    builder.set_ca_file(f.file("caFile")).unwrap();
    let mut tls = builder.build().connect(&f.s("serverName"), tcp).unwrap();
    let mut send = |args: &[&str]| {
        let refs: Vec<&[u8]> = args.iter().map(|a| a.as_bytes()).collect();
        tls.write_all(&resp::encode(&refs)).unwrap();
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            tls.read_exact(&mut byte).unwrap();
            line.push(byte[0]);
        }
        String::from_utf8(line).unwrap()
    };
    assert_eq!(
        send(&["AUTH", strip_newline(&user), strip_newline(&password)]),
        "+OK\r\n"
    );
    Some(send(args))
}

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_tls_and_credentials_are_verified() {
    let f = fixture_or_skip!();
    let key = f.key();
    let endpoint = f.s("endpoint");
    let before = f.executions();
    let request = || check(&key, OwnerClass::Platform, 1, 8, 1000);

    let wrong_ca = RedisStore::start(
        f.settings(&endpoint),
        f.secrets_with_ca(&f.file("wrongCaFile")),
        Arc::new(NoopObserver),
    )
    .unwrap();
    assert_eq!(wrong_ca.check(request()).await, Err(CheckError::Tls));

    let mut wrong_name = f.settings(&endpoint);
    wrong_name.server_name = "wrong.ferrum.test".into();
    assert_eq!(
        f.store(wrong_name).check(request()).await,
        Err(CheckError::Tls)
    );

    let mut secrets = f.secrets();
    secrets.password = b"wrong-password-0123456789abcdef0123456789".to_vec();
    let bad = RedisStore::start(f.settings(&endpoint), secrets, Arc::new(NoopObserver)).unwrap();
    assert_eq!(bad.check(request()).await, Err(CheckError::Auth));

    let mut secrets = f.secrets();
    secrets.username = "nobody".into();
    let bad = RedisStore::start(f.settings(&endpoint), secrets, Arc::new(NoopObserver)).unwrap();
    assert_eq!(bad.check(request()).await, Err(CheckError::Auth));
    assert_eq!(
        f.executions() - before,
        0,
        "nothing ran before verification and AUTH"
    );

    // A key outside the realm's ACL pattern: NOPERM, `auth`, connection destroyed.
    let store = f.store(f.settings(&endpoint));
    let outside = format!("ferrum:rl:v1:elsewhere:{}", &key[key.len() - 32..]);
    assert_eq!(
        store
            .check(check(&outside, OwnerClass::Platform, 1, 8, 1000))
            .await,
        Err(CheckError::Auth)
    );
    assert_eq!(store.stats().pool.destroyed, 1);
    assert_eq!(store.check(request()).await, ALLOWED);
    eprintln!(
        "RL03-EVIDENCE verification: unrelated CA tls, wrong server name tls, wrong password \
         auth, unknown user auth, key outside the ACL pattern auth; executions before AUTH 0"
    );

    // The script's own commands are checked against the calling user (design 4.1): without
    // `+get` or `+time` the script fails with the ACL `ERR`, which maps to `auth`.
    let password = {
        let mut bytes = [0u8; 24];
        openssl::rand::rand_bytes(&mut bytes).unwrap();
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let pattern = format!("~{}*", f.s("keyPrefix"));
    let pass = format!(">{password}");
    let mut seen = Vec::new();
    for (user, missing) in [("rl03-noget", "+get"), ("rl03-notime", "+time")] {
        let mut acl = vec![
            "ACL",
            "SETUSER",
            user,
            "on",
            &pass,
            "resetkeys",
            &pattern,
            "resetchannels",
            "-@all",
        ];
        acl.extend(
            ["+evalsha", "+script|load", "+time", "+get", "+set"]
                .into_iter()
                .filter(|c| *c != missing),
        );
        let Some(reply) = admin_command(&f, &acl) else {
            eprintln!(
                "no admin credentials (run the fixture with --admin-credentials): ACL case skipped"
            );
            return;
        };
        assert_eq!(reply, "+OK\r\n");
        let mut secrets = f.secrets();
        secrets.username = user.into();
        secrets.password = password.as_bytes().to_vec();
        let store =
            RedisStore::start(f.settings(&endpoint), secrets, Arc::new(NoopObserver)).unwrap();
        let result = store
            .check(check(&f.key(), OwnerClass::Platform, 1, 8, 1000))
            .await;
        admin_command(&f, &["ACL", "DELUSER", user]);
        assert_eq!(result, Err(CheckError::Auth), "{user}");
        seen.push(format!("{user}: {}", result.unwrap_err().reason()));
    }
    eprintln!("RL03-EVIDENCE script ACL errors: {seen:?}");
}

async fn burst(
    store: &Arc<RedisStore>,
    key: &str,
    n: usize,
) -> Vec<Result<CheckOutcome, CheckError>> {
    let mut tasks = JoinSet::new();
    for _ in 0..n {
        let store = Arc::clone(store);
        let key = key.to_owned();
        tasks.spawn(async move {
            store
                .check(check(
                    &key,
                    OwnerClass::Platform,
                    1_000_000,
                    1_000_000,
                    1000,
                ))
                .await
        });
    }
    let mut out = Vec::new();
    while let Some(r) = tasks.join_next().await {
        out.push(r.unwrap());
    }
    out
}

fn tally(
    results: &[Result<CheckOutcome, CheckError>],
) -> std::collections::BTreeMap<&'static str, usize> {
    let mut map = std::collections::BTreeMap::new();
    for r in results {
        let label = match r {
            Ok(o) if o.is_allowed() => "allowed",
            Ok(_) => "denied",
            Err(e) => e.reason(),
        };
        *map.entry(label).or_insert(0) += 1;
    }
    map
}

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_outage_and_recovery_with_the_breaker_and_one_probe() {
    let f = fixture_or_skip!();
    let key = f.key();
    let mut settings = f.settings(&f.shim());
    settings.breaker.open = Duration::from_millis(500);
    let store = f.store(settings);
    let warm = burst(&store, &key, 32).await;
    assert!(warm.iter().all(|r| *r == ALLOWED));
    let peak_warm = store.take_peak_connections();

    // Outage: existing connections are cut, new ones reset.
    f.ctl(json!({"op": "outage", "shim": 0, "on": true}));
    f.ctl(json!({"op": "disconnect", "shim": 0}));
    let connects_before = store.stats().pool.connects_failed;
    let shim_before = f.shim_stats()["refused"].as_u64().unwrap();
    // The first burst finds the cut connections dead before sending anything.
    let mut during = burst(&store, &key, 8).await;
    let discarded = store.stats().pool.stale_discarded;
    store.take_peak_connections();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(2) {
        during.extend(burst(&store, &key, 8).await);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let peak_outage = store.take_peak_connections();
    let refused = f.shim_stats()["refused"].as_u64().unwrap() - shim_before;
    let failed_connects = store.stats().pool.connects_failed - connects_before;
    eprintln!(
        "RL03-EVIDENCE outage 2 s: {} checks {:?}; breaker {:?}; dead idle connections discarded \
         unsent {discarded}; peak established connections during the outage {peak_outage}; \
         connect attempts {failed_connects} (shim refused {refused})",
        during.len(),
        tally(&during),
        store.stats().breaker,
    );
    assert!(during.iter().all(|r| r.is_err()));
    assert!(
        !during.contains(&Err(CheckError::Io)),
        "nothing sent on a dead socket"
    );
    assert!(tally(&during).get("breaker_open").copied().unwrap_or(0) > during.len() / 2);
    assert_eq!(peak_outage, 0, "no connection survives an outage");
    // Breaker and backoff bound the attempts: far fewer than checks.
    assert!(failed_connects < 20, "{failed_connects}");

    // Recovery: wait for the open period, then a burst sees exactly one probe.
    assert_eq!(
        store.stats().breaker,
        BreakerState::Open,
        "every probe failed during the outage"
    );
    f.ctl(json!({"op": "outage", "shim": 0, "on": false}));
    tokio::time::sleep(Duration::from_millis(600)).await;
    let before = f.executions();
    let probe_burst = burst(&store, &key, 20).await;
    let t = tally(&probe_burst);
    eprintln!(
        "RL03-EVIDENCE recovery burst of 20 after the open period: {t:?}; executions {}; breaker {:?}",
        f.executions() - before,
        store.stats().breaker
    );
    assert_eq!(t.get("allowed"), Some(&1), "exactly one probe");
    assert_eq!(t.get("breaker_open"), Some(&19));
    assert_eq!(f.executions() - before, 1);
    assert_eq!(store.stats().breaker, BreakerState::Closed);
    let after = burst(&store, &key, 64).await;
    let peak_recovery = store.take_peak_connections();
    eprintln!(
        "RL03-EVIDENCE after recovery: 64 checks {:?}; peak connections warm {peak_warm}, \
         outage {peak_outage}, recovery {peak_recovery} (maxConnections 8)",
        tally(&after)
    );
    assert!(after.iter().all(|r| *r == ALLOWED));
    assert!(peak_warm <= 8 && peak_recovery <= 8);
}

#[tokio::test]
#[ignore = "real-store lane: needs FERRUM_REDIS fixture (FERRUM_RL03_FIXTURE)"]
async fn rl03_real_a_saturating_tenant_leaves_the_reserved_capacity() {
    let f = fixture_or_skip!();
    let store = f.store(f.settings(&f.shim()));
    // Warm the pool so the slow phase measures queueing, not connects.
    let warm_key = f.key();
    assert!(
        burst(&store, &warm_key, 16)
            .await
            .iter()
            .all(|r| *r == ALLOWED)
    );
    // Every command now takes 100 ms in Redis' reply direction.
    f.ctl(json!({"op": "fault", "shim": 0, "mode": "delay", "delay_ms": 100}));
    let acme_key = f.key();
    let mut acme = JoinSet::new();
    for _ in 0..400 {
        let store = Arc::clone(&store);
        let key = acme_key.clone();
        acme.spawn(async move {
            store
                .check(check(&key, tenant("acme"), 1_000_000, 1_000_000, 1000))
                .await
        });
    }
    let until = Instant::now() + Duration::from_secs(5);
    while store.shared.admission.held_by(&tenant("acme")) < 132 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    let held = store.shared.admission.held_by(&tenant("acme"));
    let mut others = Vec::new();
    for (name, owner) in [
        ("globex", tenant("globex")),
        ("platform", OwnerClass::Platform),
        ("initech", tenant("initech")),
    ] {
        let key = f.key();
        let started = Instant::now();
        let result = store
            .check(check(&key, owner, 1_000_000, 1_000_000, 1000))
            .await;
        others.push((name, result, started.elapsed()));
    }
    let mut results = Vec::new();
    while let Some(r) = acme.join_next().await {
        results.push(r.unwrap());
    }
    f.ctl(json!({"op": "clear", "shim": 0}));
    eprintln!(
        "RL03-EVIDENCE tenant saturation (delay 100 ms per command, 8 connections, 264 tickets): \
         acme 400 checks {:?}, acme tickets held at peak {held} (share 132); others while \
         saturated: {:?}",
        tally(&results),
        others
    );
    assert_eq!(held, 132);
    assert!(tally(&results)["busy"] >= 268);
    for (name, result, took) in others {
        assert_eq!(result, ALLOWED, "{name}");
        assert!(took < Duration::from_millis(400), "{name} waited {took:?}");
    }
}
