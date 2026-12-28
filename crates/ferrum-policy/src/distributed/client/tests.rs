//! RL-03 unit tests against the scripted TLS server of [`super::fake`]. No Redis needed.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrum_model::{BackendBreaker, RateLimitBackend};
use openssl::ssl::SslVersion;
use tokio::task::JoinSet;

use super::fake::{
    self, Action, FakeServer, FakeStats, Options, PASSWORD, SERVER_NAME, USER, allow_all, allowed,
    denied, reply,
};
use super::*;
use crate::distributed::breaker::tests::ManualClock;
use crate::distributed::pool::{IDLE_MAX, IDLE_SUSPECT};
use crate::distributed::{CheckArgs, OwnerClass};

const KEY: &str = "ferrum:rl:v1:test:0123456789abcdef0123456789abcdef";

fn settings(addr: SocketAddr, max_connections: usize) -> ClientSettings {
    ClientSettings {
        endpoint: addr.to_string(),
        server_name: SERVER_NAME.into(),
        timeout: Duration::from_millis(1000),
        connect_timeout: Duration::from_millis(1000),
        max_connections,
        tenant_share_percent: 50,
        platform_reserve_percent: 25,
        breaker: BreakerConfig {
            failures: 5,
            open: Duration::from_millis(5000),
        },
    }
}

fn secrets() -> BackendSecrets {
    BackendSecrets {
        ca: vec![fake::pki().ca.clone()],
        username: USER.into(),
        password: PASSWORD.as_bytes().to_vec(),
    }
}

#[derive(Debug, Default)]
struct Recorder {
    connects: Mutex<Vec<ConnectResult>>,
    breaker: Mutex<Vec<BreakerState>>,
    connections: Mutex<Vec<(usize, usize)>>,
}

impl StoreObserver for Recorder {
    fn connect(&self, result: ConnectResult) {
        self.connects.lock().unwrap().push(result);
    }
    fn connections(&self, idle: usize, busy: usize) {
        self.connections.lock().unwrap().push((idle, busy));
    }
    fn breaker(&self, state: BreakerState) {
        self.breaker.lock().unwrap().push(state);
    }
}

fn store(settings: ClientSettings) -> (Arc<RedisStore>, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let store = RedisStore::start(settings, secrets(), recorder.clone()).unwrap();
    (Arc::new(store), recorder)
}

fn tenant(name: &str) -> OwnerClass {
    OwnerClass::Tenant(Arc::from(name))
}

fn request(owner: OwnerClass, budget: Duration) -> CheckRequest {
    request_for(KEY, owner, budget)
}

fn request_for(key: &str, owner: OwnerClass, budget: Duration) -> CheckRequest {
    CheckRequest {
        key: Arc::from(key),
        args: CheckArgs {
            rate: 1,
            burst: 8,
            generation: 1,
        },
        owner,
        budget,
    }
}

fn platform(budget_ms: u64) -> CheckRequest {
    request(OwnerClass::Platform, Duration::from_millis(budget_ms))
}

async fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < until, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// No ticket, waiter or busy connection is left once nothing runs.
async fn settled(store: &RedisStore) {
    eventually("store settled", || {
        let s = store.stats();
        s.in_flight == 0 && s.pool.waiters == 0 && s.pool.busy == 0
    })
    .await;
}

fn n(counter: &std::sync::atomic::AtomicUsize) -> usize {
    FakeStats::get(counter)
}

const ALLOWED: Result<CheckOutcome, CheckError> = Ok(CheckOutcome::Allowed { stale: false });

#[tokio::test]
async fn decisions_reuse_one_authenticated_connection() {
    let server = FakeServer::start(allow_all());
    let (store, recorder) = store(settings(server.addr, 8));
    for _ in 0..10 {
        assert_eq!(store.check(platform(1000)).await, ALLOWED);
    }
    server.set_handler(Arc::new(|_| Action::Reply(denied(500_000))));
    assert_eq!(
        store.check(platform(1000)).await,
        Ok(CheckOutcome::Denied {
            retry_after: Duration::from_micros(500_000),
            stale: false
        })
    );
    server.set_handler(Arc::new(|_| {
        Action::Reply(reply([1, 1, 3_000_000, 0, 1, 3]))
    }));
    assert_eq!(
        store.check(platform(1000)).await,
        Ok(CheckOutcome::Allowed { stale: true })
    );
    assert_eq!(n(&server.stats.accepted), 1);
    assert_eq!(n(&server.stats.auth_ok), 1, "AUTH once per connection");
    assert_eq!(server.count("EVALSHA"), 12, "one send per check");
    assert_eq!(server.count("SCRIPT"), 0);
    // Only EVALSHA after AUTH: no HELLO, CLIENT, PING or SELECT.
    assert!(server.commands().iter().all(|(_, name)| name == "EVALSHA"));
    settled(&store).await;
    assert_eq!(*recorder.connects.lock().unwrap(), [ConnectResult::Ok]);
    assert_eq!(recorder.connections.lock().unwrap().last(), Some(&(1, 0)));
    assert_eq!(*recorder.breaker.lock().unwrap(), [BreakerState::Closed]);
}

#[tokio::test]
async fn noscript_loads_the_script_and_resends_exactly_once() {
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let flag = Arc::clone(&first);
    let server = FakeServer::start(Arc::new(move |_| {
        if flag.swap(false, Ordering::SeqCst) {
            Action::Reply(b"-NOSCRIPT No matching script. Please use EVAL.\r\n".to_vec())
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 8));
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(
        server
            .commands()
            .iter()
            .map(|(_, n)| n.as_str())
            .collect::<Vec<_>>(),
        ["EVALSHA", "SCRIPT", "EVALSHA"]
    );
    // A clean reply after the reload: the connection is reused.
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(n(&server.stats.accepted), 1);

    // NOSCRIPT again after the reload: `reply`, no third send, connection destroyed.
    server.set_handler(Arc::new(|_| {
        Action::Reply(b"-NOSCRIPT No matching script.\r\n".to_vec())
    }));
    let before = server.count("EVALSHA");
    assert_eq!(store.check(platform(1000)).await, Err(CheckError::Reply));
    assert_eq!(server.count("EVALSHA") - before, 2);
    eventually("connection closed", || n(&server.stats.closed) == 1).await;
    settled(&store).await;
}

#[tokio::test]
async fn ambiguous_or_bad_replies_destroy_the_connection_and_are_never_resent() {
    let oversized_error = {
        let mut e = b"-ERR ".to_vec();
        e.extend(std::iter::repeat_n(b'x', 1100));
        e.extend_from_slice(b"\r\n");
        e
    };
    let oversized_bulk = {
        let mut e = b"$1100\r\n".to_vec();
        e.extend(std::iter::repeat_n(b'y', 1100));
        e.extend_from_slice(b"\r\n");
        e
    };
    let mut trailing = allowed();
    trailing.extend_from_slice(&denied(777));
    let cases: Vec<(&str, Action, CheckError)> = vec![
        ("eof after commit", Action::Close, CheckError::Io),
        ("garbage", Action::Reply(b"!x\r\n".to_vec()), CheckError::Reply),
        ("error reply", Action::Reply(b"-ERR boom\r\n".to_vec()), CheckError::Reply),
        (
            "oom",
            Action::Reply(b"-OOM command not allowed\r\n".to_vec()),
            CheckError::Reply,
        ),
        (
            "noperm",
            Action::Reply(b"-NOPERM this user has no permissions to access one of the keys\r\n".to_vec()),
            CheckError::Auth,
        ),
        (
            "script acl",
            Action::Reply(
                b"-ERR The user executing the script can't run this command or subcommand script: e3677eeef8a5ffd0e8f3d66cd9430f8f2381ac63, on @user_script:63.\r\n"
                    .to_vec(),
            ),
            CheckError::Auth,
        ),
        ("short array", Action::Reply(b"*2\r\n:0\r\n:1\r\n".to_vec()), CheckError::Reply),
        (
            "string element",
            Action::Reply(b"*6\r\n:0\r\n:1\r\n$1\r\n7\r\n:0\r\n:1\r\n:1\r\n".to_vec()),
            CheckError::Reply,
        ),
        ("bad_args", Action::Reply(reply([4, 0, 0, 0, 0, 0])), CheckError::Reply),
        ("code 9", Action::Reply(reply([9, 0, 0, 0, 0, 0])), CheckError::Reply),
        ("simple string", Action::Reply(b"+OK\r\n".to_vec()), CheckError::Reply),
        ("two replies", Action::Reply(trailing), CheckError::Reply),
        ("oversized error", Action::Reply(oversized_error), CheckError::Reply),
        ("oversized bulk", Action::Reply(oversized_bulk), CheckError::Reply),
    ];
    for (name, action, expected) in cases {
        let server = FakeServer::start(Arc::new(move |_| action.clone()));
        let (store, _) = store(settings(server.addr, 8));
        assert_eq!(store.check(platform(1000)).await, Err(expected), "{name}");
        assert_eq!(
            server.count("EVALSHA"),
            1,
            "{name}: sent once, never replayed"
        );
        eventually(name, || n(&server.stats.closed) == 1).await;
        settled(&store).await;
        assert_eq!(store.stats().pool.destroyed, 1, "{name}");
        server.set_handler(allow_all());
        assert_eq!(store.check(platform(1000)).await, ALLOWED, "{name}");
        assert_eq!(n(&server.stats.accepted), 2, "{name}: a fresh connection");
    }
}

#[tokio::test]
async fn conflict_and_malformed_keep_the_connection() {
    let server = FakeServer::start(Arc::new(|_| Action::Reply(reply([2, 0, 0, 0, 1, 2]))));
    let (store, _) = store(settings(server.addr, 8));
    assert_eq!(store.check(platform(1000)).await, Err(CheckError::Conflict));
    server.set_handler(Arc::new(|_| Action::Reply(reply([3, 0, 0, 0, 1, 0]))));
    assert_eq!(
        store.check(platform(1000)).await,
        Err(CheckError::Malformed)
    );
    server.set_handler(allow_all());
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(n(&server.stats.accepted), 1);
    assert_eq!(store.stats().pool.destroyed, 0);
    assert_eq!(store.stats().breaker, BreakerState::Closed);
}

#[tokio::test]
async fn timeout_destroys_the_connection_and_no_late_reply_is_ever_read() {
    // The second check's reply (a denial) arrives after its budget; the next check must get its
    // own reply (allowed) on a new connection.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let server = FakeServer::start(Arc::new(move |_| {
        if seen.fetch_add(1, Ordering::SeqCst) == 1 {
            Action::After(Duration::from_millis(300), denied(777))
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 8));
    // Warm the pool so the 50 ms budget covers only the exchange.
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    let started = Instant::now();
    assert_eq!(store.check(platform(50)).await, Err(CheckError::Timeout));
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(50) + CALLER_GRACE + Duration::from_millis(40),
        "{took:?}"
    );
    assert_eq!(server.count("EVALSHA"), 2);
    eventually("timed-out connection closed", || {
        n(&server.stats.closed) == 1
    })
    .await;
    for _ in 0..3 {
        assert_eq!(store.check(platform(1000)).await, ALLOWED);
    }
    assert_eq!(server.count("EVALSHA"), 5);
    assert_eq!(n(&server.stats.accepted), 2);
    settled(&store).await;
}

#[tokio::test]
async fn cancellation_while_reading_releases_everything() {
    let server = FakeServer::start(Arc::new(|c| {
        if c.conn == 1 {
            Action::After(Duration::from_millis(300), denied(777))
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 8));
    let reading = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.check(platform(1000)).await })
    };
    eventually("command sent", || server.count("EVALSHA") == 1).await;
    reading.abort();
    assert!(
        reading.await.unwrap_err().is_cancelled(),
        "dropped mid-read"
    );
    settled(&store).await;
    eventually("cancelled connection closed", || {
        n(&server.stats.closed) == 1
    })
    .await;
    assert_eq!(store.stats().pool.destroyed, 1);
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(server.count("EVALSHA"), 2);
    // Cancellation is neutral for the breaker.
    assert_eq!(store.stats().breaker, BreakerState::Closed);
}

#[tokio::test]
async fn cancellation_while_waiting_for_a_connection_releases_the_slot() {
    let server = FakeServer::start(Arc::new(|c| {
        if c.key() == b"hang" {
            Action::Hang
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 1));
    let holder = {
        let store = Arc::clone(&store);
        tokio::spawn(async move {
            store
                .check(request_for(
                    "hang",
                    OwnerClass::Platform,
                    Duration::from_millis(400),
                ))
                .await
        })
    };
    eventually("hanging check sent", || server.count("EVALSHA") == 1).await;
    let waiting =
        tokio::time::timeout(Duration::from_millis(30), store.check(platform(1000))).await;
    assert!(waiting.is_err());
    eventually("waiter gone", || {
        let s = store.stats();
        s.in_flight == 1 && s.pool.waiters == 0
    })
    .await;
    assert_eq!(
        server.count("EVALSHA"),
        1,
        "the cancelled waiter never sent"
    );
    assert_eq!(holder.await.unwrap(), Err(CheckError::Timeout));
    settled(&store).await;
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
}

#[tokio::test]
async fn cancellation_while_connecting_releases_the_slot_and_warms_the_pool() {
    let server = FakeServer::with_options(
        allow_all(),
        Options {
            handshake_delay: Duration::from_millis(200),
            ..Options::default()
        },
    );
    let (store, recorder) = store(settings(server.addr, 8));
    let dropped =
        tokio::time::timeout(Duration::from_millis(30), store.check(platform(1000))).await;
    assert!(dropped.is_err());
    eventually("slot released", || store.stats().in_flight == 0).await;
    assert_eq!(store.stats().pool.connecting, 1, "the connect carries on");
    eventually("pool warmed", || store.stats().pool.idle == 1).await;
    assert_eq!(*recorder.connects.lock().unwrap(), [ConnectResult::Ok]);
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(n(&server.stats.accepted), 1);
    assert_eq!(server.count("EVALSHA"), 1);
}

#[tokio::test]
async fn waiters_are_bounded_and_overflow_is_busy_at_once() {
    let server = FakeServer::start(Arc::new(|_| Action::Hang));
    let (store, _) = store(settings(server.addr, 1)); // 1 connection + 32 waiters
    let mut tasks = JoinSet::new();
    for _ in 0..33 {
        let store = Arc::clone(&store);
        tasks.spawn(async move { store.check(platform(3000)).await });
    }
    eventually("33 admitted, one command sent", || {
        let s = store.stats();
        s.in_flight == 33 && s.pool.waiters == 32 && server.count("EVALSHA") == 1
    })
    .await;
    for _ in 0..50 {
        let started = Instant::now();
        assert_eq!(store.check(platform(3000)).await, Err(CheckError::Busy));
        assert!(started.elapsed() < Duration::from_millis(50));
    }
    assert_eq!(
        server.count("EVALSHA"),
        1,
        "one connection, one command in flight"
    );
    assert!(store.stats().pool.waiters <= 32);
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    settled(&store).await;
    eventually("hung connection destroyed", || n(&server.stats.closed) == 1).await;
    // Repeated cancel/admit cycles never grow the waiter queue.
    for _ in 0..5 {
        let mut tasks = JoinSet::new();
        for _ in 0..33 {
            let store = Arc::clone(&store);
            tasks.spawn(async move { store.check(platform(3000)).await });
        }
        eventually("admitted", || store.stats().in_flight == 33).await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        settled(&store).await;
    }
    server.set_handler(allow_all());
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
}

#[tokio::test]
async fn a_saturating_tenant_leaves_capacity_to_other_tenants_and_the_platform() {
    // Slow key: every check on it holds its connection for 300 ms.
    let server = FakeServer::start(Arc::new(|c| {
        if c.key() == b"slow" {
            Action::After(Duration::from_millis(300), allowed())
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 8)); // 264 tickets: tenant 132, tenants 198
    let shares = store.shared.admission.shares();
    assert_eq!(
        (shares.total, shares.tenant, shares.tenants),
        (264, 132, 198)
    );
    let mut acme = JoinSet::new();
    for _ in 0..300 {
        let store = Arc::clone(&store);
        acme.spawn(async move {
            store
                .check(request_for(
                    "slow",
                    tenant("acme"),
                    Duration::from_millis(1000),
                ))
                .await
        });
    }
    eventually("acme at its share", || {
        store.shared.admission.held_by(&tenant("acme")) == 132
    })
    .await;
    // Another tenant and the platform are served at once.
    for owner in [tenant("globex"), OwnerClass::Platform, tenant("initech")] {
        let started = Instant::now();
        assert_eq!(
            store
                .check(request(owner.clone(), Duration::from_millis(1000)))
                .await,
            ALLOWED,
            "{owner:?}"
        );
        assert!(started.elapsed() < Duration::from_millis(250), "{owner:?}");
    }
    let mut results = Vec::new();
    while let Some(r) = acme.join_next().await {
        results.push(r.unwrap());
    }
    let busy = results
        .iter()
        .filter(|r| **r == Err(CheckError::Busy))
        .count();
    let ok = results.iter().filter(|r| **r == ALLOWED).count();
    assert_eq!(
        busy + ok
            + results
                .iter()
                .filter(|r| **r == Err(CheckError::Timeout))
                .count(),
        300
    );
    assert!(
        busy >= 168,
        "beyond its 132 tickets acme is busy at once: {busy}"
    );
    // At most 4 connections (50% of 8) ever worked for acme at the same time.
    assert!(
        n(&server.stats.peak_in_progress) <= 4 + 1,
        "peak {}",
        n(&server.stats.peak_in_progress)
    );
    settled(&store).await;
}

#[tokio::test]
async fn two_saturating_tenants_cannot_take_the_platform_reserve() {
    let server = FakeServer::start(Arc::new(|c| {
        if c.key() == b"slow" {
            Action::After(Duration::from_millis(300), allowed())
        } else {
            Action::Reply(allowed())
        }
    }));
    let (store, _) = store(settings(server.addr, 8));
    let mut tasks = JoinSet::new();
    for owner in ["acme", "globex"] {
        for _ in 0..150 {
            let store = Arc::clone(&store);
            tasks.spawn(async move {
                store
                    .check(request_for(
                        "slow",
                        tenant(owner),
                        Duration::from_millis(1000),
                    ))
                    .await
            });
        }
    }
    eventually("tenants at their combined share", || {
        store.shared.admission.held_by(&tenant("acme"))
            + store.shared.admission.held_by(&tenant("globex"))
            == 198
    })
    .await;
    eventually("tenants hold 6 connections", || {
        n(&server.stats.in_progress) == 6
    })
    .await;
    assert_eq!(
        store
            .check(request(tenant("initech"), Duration::from_millis(1000)))
            .await,
        Err(CheckError::Busy)
    );
    for _ in 0..5 {
        let started = Instant::now();
        assert_eq!(store.check(platform(1000)).await, ALLOWED);
        assert!(started.elapsed() < Duration::from_millis(250));
    }
    assert!(
        n(&server.stats.peak_in_progress) <= 7,
        "6 tenant + 1 platform"
    );
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    settled(&store).await;
}

#[tokio::test]
async fn an_owner_back_under_its_share_takes_an_idle_connection() {
    let server = FakeServer::start(Arc::new(|c| match c.key() {
        b"warm" => Action::After(Duration::from_millis(100), allowed()),
        b"slow" => Action::After(Duration::from_millis(600), allowed()),
        b"fail" => Action::After(Duration::from_millis(100), b"-ERR boom\r\n".to_vec()),
        _ => Action::Reply(allowed()),
    }));
    let (store, _) = store(settings(server.addr, 8)); // acme may lease 4 connections
    let mut warm = JoinSet::new();
    for _ in 0..16 {
        let store = Arc::clone(&store);
        warm.spawn(async move {
            store
                .check(request_for(
                    "warm",
                    OwnerClass::Platform,
                    Duration::from_millis(1000),
                ))
                .await
        });
    }
    while warm.join_next().await.is_some() {}
    eventually("8 idle connections", || store.stats().pool.idle == 8).await;
    let accepted = n(&server.stats.accepted);
    let mut acme = JoinSet::new();
    for key in ["slow", "slow", "slow", "fail"] {
        let store = Arc::clone(&store);
        acme.spawn(async move {
            store
                .check(request_for(
                    key,
                    tenant("acme"),
                    Duration::from_millis(1000),
                ))
                .await
        });
    }
    eventually("acme at its connection share", || {
        store.stats().pool.busy == 4
    })
    .await;
    // Queued behind acme's share although four connections are idle.
    let started = Instant::now();
    assert_eq!(
        store
            .check(request_for(
                "fast",
                tenant("acme"),
                Duration::from_millis(1000)
            ))
            .await,
        ALLOWED
    );
    let took = started.elapsed();
    assert!(
        took < Duration::from_millis(400),
        "{took:?}: served when `fail` freed a slot"
    );
    assert_eq!(
        n(&server.stats.accepted),
        accepted,
        "an idle connection, not a new one"
    );
    while acme.join_next().await.is_some() {}
    settled(&store).await;
}

#[tokio::test]
async fn breaker_opens_on_failures_and_admits_one_probe() {
    let server = FakeServer::start(Arc::new(|_| Action::Reply(b"-ERR boom\r\n".to_vec())));
    let clock = ManualClock::new();
    let recorder = Arc::new(Recorder::default());
    let store = Arc::new(
        RedisStore::start_with_clock(
            settings(server.addr, 8),
            secrets(),
            recorder.clone(),
            clock.clone(),
        )
        .unwrap(),
    );
    for _ in 0..5 {
        assert_eq!(store.check(platform(1000)).await, Err(CheckError::Reply));
    }
    assert_eq!(store.stats().breaker, BreakerState::Open);
    let sent = server.count("EVALSHA");
    assert_eq!(
        store.check(platform(1000)).await,
        Err(CheckError::BreakerOpen {
            retry_after: Duration::from_millis(5000)
        })
    );
    clock.advance(Duration::from_millis(3000));
    assert_eq!(
        store.check(platform(1000)).await,
        Err(CheckError::BreakerOpen {
            retry_after: Duration::from_millis(2000)
        })
    );
    assert_eq!(server.count("EVALSHA"), sent, "nothing sent while open");
    clock.advance(Duration::from_millis(2000));
    server.set_handler(Arc::new(|_| {
        Action::After(Duration::from_millis(200), allowed())
    }));
    let probe = {
        let store = Arc::clone(&store);
        tokio::spawn(async move { store.check(platform(1000)).await })
    };
    eventually("probe sent", || server.count("EVALSHA") == sent + 1).await;
    for _ in 0..10 {
        assert_eq!(
            store.check(platform(1000)).await,
            Err(CheckError::BreakerOpen {
                retry_after: Duration::ZERO
            }),
            "exactly one probe while half-open"
        );
    }
    assert_eq!(probe.await.unwrap(), ALLOWED);
    assert_eq!(store.stats().breaker, BreakerState::Closed);
    assert_eq!(server.count("EVALSHA"), sent + 1);
    server.set_handler(allow_all());
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(
        *recorder.breaker.lock().unwrap(),
        [
            BreakerState::Closed,
            BreakerState::Open,
            BreakerState::HalfOpen,
            BreakerState::Closed
        ]
    );
}

#[tokio::test]
async fn busy_and_clipped_timeouts_do_not_trip_the_breaker() {
    let server = FakeServer::start(Arc::new(|_| {
        Action::After(Duration::from_millis(200), allowed())
    }));
    let (store, _) = store(settings(server.addr, 8));
    // Budget below timeoutMs: the route deadline clipped it, so its timeout is a `deadline`.
    for _ in 0..8 {
        assert_eq!(store.check(platform(20)).await, Err(CheckError::Timeout));
    }
    assert_eq!(store.stats().breaker, BreakerState::Closed);
    // Full budget: real timeouts count.
    let mut s = settings(server.addr, 8);
    s.timeout = Duration::from_millis(20);
    let (store, _) = self::store(s);
    for _ in 0..5 {
        assert_eq!(store.check(platform(20)).await, Err(CheckError::Timeout));
    }
    // Under load the caller can give up (`CALLER_GRACE`) just before the runtime records.
    eventually("breaker open", || {
        store.stats().breaker == BreakerState::Open
    })
    .await;
}

#[tokio::test]
async fn connect_failures_are_typed_and_back_off() {
    // Refused: nothing listens on the port.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut refused = settings(port, 8);
    refused.breaker.failures = 100;
    let (store, recorder) = store(refused);
    assert_eq!(store.check(platform(1000)).await, Err(CheckError::Connect));
    // Within the backoff with no connection: fail at once, no new attempt.
    for _ in 0..20 {
        assert_eq!(store.check(platform(1000)).await, Err(CheckError::Connect));
    }
    assert_eq!(store.stats().pool.connects_failed, 1);
    assert_eq!(*recorder.connects.lock().unwrap(), [ConnectResult::Connect]);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(store.check(platform(1000)).await, Err(CheckError::Connect));
    assert_eq!(
        store.stats().pool.connects_failed,
        2,
        "one attempt after 100 ms"
    );

    let server = FakeServer::start(allow_all());
    // Unrelated CA.
    let wrong_ca = BackendSecrets {
        ca: vec![fake::pki().other_ca.clone()],
        ..secrets()
    };
    let recorder = Arc::new(Recorder::default());
    let s = RedisStore::start(settings(server.addr, 8), wrong_ca, recorder.clone()).unwrap();
    assert_eq!(s.check(platform(1000)).await, Err(CheckError::Tls));
    assert_eq!(*recorder.connects.lock().unwrap(), [ConnectResult::Tls]);
    // Wrong server name.
    let mut wrong_name = settings(server.addr, 8);
    wrong_name.server_name = "other.fake.test".into();
    let (s, _) = self::store(wrong_name);
    assert_eq!(s.check(platform(1000)).await, Err(CheckError::Tls));
    // Wrong password.
    let bad = BackendSecrets {
        password: b"not-the-password-0123456789abcdef0123".to_vec(),
        ..secrets()
    };
    let recorder = Arc::new(Recorder::default());
    let s = RedisStore::start(settings(server.addr, 8), bad, recorder.clone()).unwrap();
    assert_eq!(s.check(platform(1000)).await, Err(CheckError::Auth));
    assert_eq!(*recorder.connects.lock().unwrap(), [ConnectResult::Auth]);
    assert_eq!(n(&server.stats.auth_failed), 1);
    assert_eq!(
        server.count("EVALSHA"),
        0,
        "no command before a verified, authenticated connection"
    );
    eventually("both handshakes refused", || {
        n(&server.stats.handshake_failed) == 2
    })
    .await;

    // A server offering at most TLS 1.1 is refused.
    let old = FakeServer::with_options(
        allow_all(),
        Options {
            max_tls: Some(SslVersion::TLS1_1),
            ..Options::default()
        },
    );
    let (s, _) = self::store(settings(old.addr, 8));
    assert_eq!(s.check(platform(1000)).await, Err(CheckError::Tls));
    assert_eq!(old.count("EVALSHA"), 0);
}

#[tokio::test]
async fn a_blackholed_endpoint_times_out_and_counts() {
    let server = FakeServer::with_options(
        allow_all(),
        Options {
            handshake_delay: Duration::from_millis(500),
            ..Options::default()
        },
    );
    let mut s = settings(server.addr, 8);
    s.timeout = Duration::from_millis(30);
    let (store, _) = store(s);
    assert_eq!(store.check(platform(30)).await, Err(CheckError::Timeout));
    assert_eq!(server.count("EVALSHA"), 0);
}

#[tokio::test]
async fn at_most_two_connects_run_at_once() {
    let server = FakeServer::with_options(
        allow_all(),
        Options {
            handshake_delay: Duration::from_millis(100),
            ..Options::default()
        },
    );
    let (store, _) = store(settings(server.addr, 8));
    let mut tasks = JoinSet::new();
    for _ in 0..16 {
        let store = Arc::clone(&store);
        tasks.spawn(async move { store.check(platform(1000)).await });
    }
    while let Some(r) = tasks.join_next().await {
        assert_eq!(r.unwrap(), ALLOWED);
    }
    assert!(
        n(&server.stats.peak_handshaking) <= 2,
        "{}",
        n(&server.stats.peak_handshaking)
    );
    assert!(n(&server.stats.accepted) <= 8);
    assert!(store.take_peak_connections() <= 8);
}

#[tokio::test]
async fn a_closed_idle_connection_is_replaced_before_anything_is_sent() {
    let server = FakeServer::start(allow_all());
    let (store, _) = store(settings(server.addr, 8));
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    server.disconnect_all();
    eventually("server closed it", || n(&server.stats.closed) == 1).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(store.check(platform(1000)).await, ALLOWED, "not `io`");
    assert_eq!(store.stats().pool.stale_discarded, 1);
    assert_eq!(server.count("EVALSHA"), 2);
    assert_eq!(n(&server.stats.accepted), 2);
}

/// A store on a [`ManualClock`] (breaker and idle ages), `timeoutMs` = `timeout`.
fn clocked_store(
    addr: SocketAddr,
    timeout: Duration,
    failures: u32,
) -> (Arc<RedisStore>, Arc<ManualClock>) {
    let mut s = settings(addr, 8);
    s.timeout = timeout;
    s.breaker.failures = failures;
    let clock = ManualClock::new();
    let store =
        RedisStore::start_with_clock(s, secrets(), Arc::new(NoopObserver), clock.clone()).unwrap();
    (Arc::new(store), clock)
}

/// EVALSHA commands the server received on connections `1..=last`.
fn evalsha_on(server: &FakeServer, last: u64) -> usize {
    server
        .commands()
        .iter()
        .filter(|(conn, name)| *conn <= last && name == "EVALSHA")
        .count()
}

#[tokio::test]
async fn idle_connections_past_the_age_cap_are_closed_without_a_send() {
    // F-2: a middlebox dropped every idle flow silently. Connections idle longer than `IDLE_MAX`
    // must be closed unused; the check opens a fresh one inside its budget.
    let server = FakeServer::start(Arc::new(|_| {
        Action::After(Duration::from_millis(30), allowed())
    }));
    let (store, clock) = clocked_store(server.addr, Duration::from_millis(1000), 5);
    let mut tasks = JoinSet::new();
    for _ in 0..3 {
        let store = Arc::clone(&store);
        tasks.spawn(async move { store.check(platform(1000)).await });
    }
    while let Some(r) = tasks.join_next().await {
        assert_eq!(r.unwrap(), ALLOWED);
    }
    settled(&store).await;
    let warm = store.stats().pool.idle;
    assert!(warm >= 2, "{warm}");
    assert_eq!(n(&server.stats.accepted), warm);
    server.set_handler(allow_all());

    // Younger than the cap: reused, nothing closed.
    clock.advance(IDLE_MAX - Duration::from_secs(1));
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(n(&server.stats.accepted), warm, "reused");
    assert_eq!(store.stats().pool.idle_expired, 0);
    assert_eq!(store.stats().pool.idle, warm);

    // Every existing connection now swallows commands (the flow is gone); new ones are healthy.
    let last = warm as u64;
    server.set_handler(Arc::new(move |c| {
        if c.conn <= last {
            Action::Hang
        } else {
            Action::Reply(allowed())
        }
    }));
    let sent_on_old = evalsha_on(&server, last);
    clock.advance(IDLE_MAX + Duration::from_secs(1));
    let started = Instant::now();
    assert_eq!(store.check(platform(1000)).await, ALLOWED, "not a timeout");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(
        evalsha_on(&server, last),
        sent_on_old,
        "nothing sent on an aged-out connection"
    );
    assert_eq!(n(&server.stats.accepted), warm + 1, "one fresh connection");
    let stats = store.stats().pool;
    assert_eq!(
        stats.idle_expired, warm as u64,
        "the whole pool aged out at once"
    );
    assert_eq!(stats.destroyed, warm as u64);
    assert_eq!(stats.stale_discarded, 0);
    assert_eq!(stats.idle, 1, "the pool shrank to what the traffic uses");
    assert_eq!(store.stats().breaker, BreakerState::Closed);
    eventually("server saw the aged-out connections close", || {
        n(&server.stats.closed) == warm
    })
    .await;
    // The fresh connection is reused while young.
    clock.advance(Duration::from_secs(5));
    assert_eq!(store.check(platform(1000)).await, ALLOWED);
    assert_eq!(n(&server.stats.accepted), warm + 1);
    settled(&store).await;
}

#[tokio::test]
async fn a_silent_loss_on_a_long_idle_connection_does_not_count_for_the_breaker() {
    // `breaker.failures` 1: any counted failure opens it. Budget = `timeoutMs` (not clipped).
    let timeout = Duration::from_millis(100);
    let server = FakeServer::start(allow_all());
    let (store, clock) = clocked_store(server.addr, timeout, 1);
    let check = || store.check(platform(100));
    assert_eq!(check().await, ALLOWED);

    // EOF before any reply byte on a connection idle for `IDLE_SUSPECT` (below `IDLE_MAX`).
    server.set_handler(Arc::new(|_| Action::Close));
    clock.advance(IDLE_SUSPECT + Duration::from_secs(1));
    assert_eq!(check().await, Err(CheckError::Io));
    assert_eq!(store.stats().breaker, BreakerState::Closed, "io: neutral");

    // Fresh connection, then idle; the reply never comes.
    server.set_handler(allow_all());
    assert_eq!(check().await, ALLOWED);
    server.set_handler(Arc::new(|_| Action::Hang));
    clock.advance(IDLE_SUSPECT + Duration::from_secs(1));
    assert_eq!(check().await, Err(CheckError::Timeout));
    assert_eq!(
        store.stats().breaker,
        BreakerState::Closed,
        "timeout: neutral"
    );
    assert_eq!(
        store.stats().pool.idle,
        0,
        "both suspect connections destroyed"
    );

    // Bounded: the next check needs a fresh connection, and its timeout counts.
    assert_eq!(check().await, Err(CheckError::Timeout));
    assert_eq!(store.stats().breaker, BreakerState::Open);
    assert_eq!(
        server.count("EVALSHA"),
        5,
        "every check sent once, nothing replayed"
    );
    assert_eq!(n(&server.stats.accepted), 3);
}

#[tokio::test]
async fn failures_on_recently_used_or_answering_connections_still_count() {
    let timeout = Duration::from_millis(100);
    // Recently used (idle < `IDLE_SUSPECT`): the timeout counts.
    let server = FakeServer::start(allow_all());
    let (store, clock) = clocked_store(server.addr, timeout, 1);
    assert_eq!(store.check(platform(100)).await, ALLOWED);
    server.set_handler(Arc::new(|_| Action::Hang));
    clock.advance(IDLE_SUSPECT - Duration::from_millis(1));
    assert_eq!(store.check(platform(100)).await, Err(CheckError::Timeout));
    assert_eq!(store.stats().breaker, BreakerState::Open);

    // Long idle, but the server answered (`NOSCRIPT`) before going silent: the path is alive,
    // so the timeout counts.
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&calls);
    let server = FakeServer::start(Arc::new(move |_| {
        match seen.fetch_add(1, Ordering::SeqCst) {
            0 => Action::Reply(allowed()),
            1 => Action::Reply(b"-NOSCRIPT No matching script.\r\n".to_vec()),
            _ => Action::Hang,
        }
    }));
    let (store, clock) = clocked_store(server.addr, timeout, 1);
    assert_eq!(store.check(platform(100)).await, ALLOWED);
    clock.advance(IDLE_SUSPECT + Duration::from_secs(1));
    assert_eq!(store.check(platform(100)).await, Err(CheckError::Timeout));
    assert_eq!(store.stats().breaker, BreakerState::Open);
    assert_eq!(server.count("EVALSHA"), 3, "the NOSCRIPT resend only");
    assert_eq!(server.count("SCRIPT"), 1);
}

#[tokio::test]
async fn new_connections_enable_tcp_keepalive() {
    let server = FakeServer::start(allow_all());
    let connector = conn::Connector::new(
        &[fake::pki().ca.clone()],
        &server.addr.to_string(),
        SERVER_NAME,
        USER,
        PASSWORD.as_bytes(),
        Duration::from_millis(1000),
    )
    .unwrap();
    let conn = connector.connect().await.unwrap();
    let (on, port) = conn.keepalive();
    assert!(on, "SO_KEEPALIVE");
    // On Linux the idle socket's pending timer is the keepalive timer, due within
    // `TCP_KEEPIDLE` (the system default would be two hours). Fields of `/proc/net/tcp`:
    // `local_address`, `rem_address`, ..., `tr:tm->when` in USER_HZ (100) ticks. The local port
    // alone does not name the socket: a closed connection to another server may have had the same
    // one, and stays in the table for a minute (TIME_WAIT).
    #[cfg(target_os = "linux")]
    if std::fs::metadata("/proc/net/tcp").is_ok() {
        let ends = [
            format!("0100007F:{port:04X}"),
            format!("0100007F:{:04X}", server.addr.port()),
        ];
        let timer = || {
            let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
            let line = table
                .lines()
                .find(|l| l.split_whitespace().skip(1).take(2).eq(ends.iter()))
                .expect("socket listed")
                .to_owned();
            let field = line.split_whitespace().nth(5).unwrap().to_owned();
            (field, line)
        };
        // Until the last ACK of the handshake settles, another timer may be pending.
        eventually("keepalive timer pending", || timer().0.starts_with("02:")).await;
        let (field, line) = timer();
        let ticks = u64::from_str_radix(&field[3..], 16).unwrap();
        assert!(
            ticks <= conn::KEEPALIVE_IDLE.as_secs() * 100,
            "due in {ticks} ticks: {line}"
        );
    }
    drop(conn);
}

#[tokio::test]
async fn close_drains_and_closes_every_connection() {
    let server = FakeServer::start(allow_all());
    let (store, _) = store(settings(server.addr, 8));
    let mut tasks = JoinSet::new();
    for _ in 0..8 {
        let store = Arc::clone(&store);
        tasks.spawn(async move { store.check(platform(1000)).await });
    }
    while tasks.join_next().await.is_some() {}
    assert!(store.stats().pool.idle >= 1);
    let joined = {
        let store = Arc::clone(&store);
        tokio::task::spawn_blocking(move || store.close_and_join())
    };
    joined.await.unwrap();
    assert!(!store.stats().running);
    assert_eq!(store.check(platform(1000)).await, Err(CheckError::Busy));
    eventually("server saw every connection close", || {
        // A background connect cut by the shutdown ends as a failed handshake.
        n(&server.stats.open) == 0
            && n(&server.stats.handshaking) == 0
            && n(&server.stats.closed) + n(&server.stats.handshake_failed)
                == n(&server.stats.accepted)
    })
    .await;
}

#[test]
fn settings_come_from_the_backend_block() {
    let backend = RateLimitBackend {
        realm: "prod".into(),
        gateway: None,
        endpoint: "redis.internal.example:6380".into(),
        server_name: None,
        ca_file: "/ca".into(),
        username_file: "/u".into(),
        password_file: "/p".into(),
        timeout_ms: 50,
        connect_timeout_ms: 1000,
        max_connections: 8,
        tenant_share_percent: 50,
        platform_reserve_percent: 25,
        breaker: BackendBreaker::default(),
    };
    let s = ClientSettings::from_backend(&backend).unwrap();
    assert_eq!(s.server_name, "redis.internal.example");
    assert_eq!(s.timeout, Duration::from_millis(50));
    assert_eq!(
        s.breaker,
        BreakerConfig {
            failures: 5,
            open: Duration::from_millis(5000)
        }
    );
    let debug = format!("{s:?}");
    assert!(!debug.contains("redis.internal"), "{debug}");
    let ip = RateLimitBackend {
        endpoint: "10.0.0.1:6380".into(),
        ..backend.clone()
    };
    assert_eq!(ClientSettings::from_backend(&ip), Err(StartError::Settings));
    let ip = RateLimitBackend {
        server_name: Some("redis.internal.example".into()),
        ..ip
    };
    assert!(ClientSettings::from_backend(&ip).is_ok());
    let v6 = RateLimitBackend {
        endpoint: "[::1]:6380".into(),
        ..backend.clone()
    };
    assert_eq!(ClientSettings::from_backend(&v6), Err(StartError::Settings));
    for bad in ["redis", "redis:0", "redis:x", ":6380"] {
        let b = RateLimitBackend {
            endpoint: bad.into(),
            ..backend.clone()
        };
        assert_eq!(
            ClientSettings::from_backend(&b),
            Err(StartError::Settings),
            "{bad}"
        );
    }
}

#[test]
fn secrets_are_never_printed_and_bad_inputs_refuse_to_start() {
    let s = secrets();
    let debug = format!("{s:?}");
    assert!(
        !debug.contains(PASSWORD) && !debug.contains(USER),
        "{debug}"
    );
    let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let start =
        |secrets| RedisStore::start(settings(addr, 8), secrets, Arc::new(NoopObserver)).map(|_| ());
    assert_eq!(
        start(BackendSecrets {
            ca: vec![],
            ..secrets()
        }),
        Err(StartError::Tls)
    );
    assert_eq!(
        start(BackendSecrets {
            username: "a b".into(),
            ..secrets()
        }),
        Err(StartError::Credentials)
    );
    assert_eq!(
        start(BackendSecrets {
            password: b"line\nbreak".to_vec(),
            ..secrets()
        }),
        Err(StartError::Credentials)
    );
    let store = RedisStore::start(settings(addr, 8), secrets(), Arc::new(NoopObserver)).unwrap();
    let debug = format!("{store:?}");
    assert!(
        !debug.contains(PASSWORD) && !debug.contains("127.0.0.1"),
        "{debug}"
    );
    assert_eq!(
        StartError::Credentials.to_string(),
        "rateLimitBackend: unusable credentials"
    );
}

#[tokio::test]
async fn zero_budget_sends_nothing() {
    let server = FakeServer::start(allow_all());
    let (store, _) = store(settings(server.addr, 8));
    assert_eq!(store.check(platform(0)).await, Err(CheckError::Timeout));
    assert_eq!(n(&server.stats.accepted), 0);
}
