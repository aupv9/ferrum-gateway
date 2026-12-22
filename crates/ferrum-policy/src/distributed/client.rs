//! Minimal RESP2 client over `tokio-openssl` (design sections 4.1, 5 and 11). **Owner: RL-03.**
//!
//! [`RedisStore`] implements [`DistributedStore`]. One store per process and backend serves every
//! listener:
//!
//! - **Runtime.** [`RedisStore::start`] spawns one thread, `ferrum-ratelimit`, running a
//!   current-thread Tokio runtime that owns the [`Pool`] and every socket. Listener runtimes never
//!   touch a socket: [`DistributedStore::check`] takes a breaker permit and an admission
//!   [`Ticket`] synchronously, hands the check over a bounded queue (`try_send`, never waits) and
//!   awaits a oneshot reply. A cancelled request drops only its receiver; the runtime notices and
//!   stops the check.
//! - **Commands.** Per connection `AUTH` once, then one command at a time: `EVALSHA` of the
//!   bucket script; after `NOSCRIPT` (the script did not run) `SCRIPT LOAD` and the same
//!   `EVALSHA` once more, inside the same budget. That is the only resend. Nothing else is ever
//!   replayed: after a send, a failure is final.
//! - **Connections.** A connection goes back to the pool only after a complete, well-formed reply
//!   (a decision, `conflict` or `malformed`). Timeout, cancellation after the send, I/O error, an
//!   error reply, an oversized (> 1 KiB) or malformed reply, or trailing bytes destroy it. Sockets
//!   have TCP keepalive; a connection idle longer than [`IDLE_MAX`] is closed unused at checkout
//!   and the check opens a fresh one inside its budget (review finding F-2, `pool.rs`).
//! - **Silent loss on a long-idle connection.** A `timeout` or `io` on a connection that sat idle
//!   for at least [`IDLE_SUSPECT`] before the check, with no reply byte received, is reported to
//!   the caller as usual (the route's failure mode applies, nothing is resent) but is neutral for
//!   the breaker: it is most likely a flow a middlebox dropped while Redis is healthy. The
//!   connection is destroyed, so this applies at most once per idle connection; failures on fresh
//!   or recently used connections, or after any reply byte, count as before.
//! - **Budget.** The whole check (queue, connection wait, send, reply) ends at
//!   `request.budget`; the caller additionally stops waiting [`CALLER_GRACE`] later in case the
//!   background runtime is stalled.
//! - **Diagnostics.** No error carries server or driver text, key, endpoint or credential: every
//!   failure is a [`CheckError`] variant, every connect result a [`ConnectResult`].
//!
//! Error mapping (design section 5): budget ended after a connection was leased → `Timeout`;
//! budget ended while waiting for a connection → `Busy` when at least one connection is
//! established (all were in use), `Timeout` when none is (still connecting); admission, waiter cap
//! or owner share exhausted → `Busy`; resolve/TCP/connect timeout → `Connect`; handshake or
//! verification → `Tls`; `AUTH` refused, `NOPERM`, `WRONGPASS`, `NOAUTH`, or the script's
//! `ERR The user executing the script can't run this command or subcommand` → `Auth`; any other
//! error reply, a reply of the wrong shape or size, a second `NOSCRIPT`, or `bad_args` → `Reply`;
//! EOF/reset after the send → `Io`; `conflict`/`malformed` → `Conflict`/`Malformed`; breaker
//! open → `BreakerOpen`. While no connection exists and the connect backoff runs, a check fails
//! at once with the last connect failure (`Connect`, `Tls` or `Auth`), nothing sent.

pub(crate) mod conn;
mod resp;

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ferrum_model::RateLimitBackend;
use openssl::x509::X509;
use tokio::sync::{Notify, mpsc, oneshot};

use self::conn::{Connector, Wire};
use self::resp::{ServerError, Value};
use super::breaker::{Breaker, BreakerConfig, BreakerPermit, Verdict};
use super::bucket::{SCRIPT, SCRIPT_SHA1, decode_reply, encode_args};
#[cfg(doc)]
use super::pool::IDLE_MAX;
use super::pool::{Admission, IDLE_SUSPECT, Pool, PoolStats, Ticket};
use super::{CheckError, CheckOutcome, CheckRequest, DistributedStore};

pub use super::breaker::{BreakerState, Clock, SystemClock};

/// How long the caller waits past `request.budget` before giving up on a stalled background
/// runtime. The runtime itself always answers at the budget.
pub const CALLER_GRACE: Duration = Duration::from_millis(5);
/// Name of the background thread that owns every socket.
pub const THREAD_NAME: &str = "ferrum-ratelimit";
/// How long shutdown waits for in-flight checks (the largest `timeoutMs`).
const DRAIN: Duration = Duration::from_millis(1000);

/// Result of one connect attempt: the `result` label of
/// `distributed_rate_limit_connects_total` (`ferrum_telemetry::DistributedConnectResult`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ConnectResult {
    Ok,
    Connect,
    Tls,
    Auth,
}

impl ConnectResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Auth => "auth",
        }
    }
}

/// Receives pool, connect and breaker events so the data plane can forward them to
/// `ferrum-telemetry` (this crate does not depend on it). Called on the `ferrum-ratelimit` thread
/// (and, for breaker changes, on the listener thread that caused them), while internal locks are
/// held: implementations must be cheap, must not block and must not call back into the store.
pub trait StoreObserver: Send + Sync {
    /// One finished connect attempt (`record_distributed_connect`).
    fn connect(&self, result: ConnectResult) {
        let _ = result;
    }
    /// Current sockets: idle in the pool and busy with a check (`set_distributed_connections`).
    fn connections(&self, idle: usize, busy: usize) {
        let _ = (idle, busy);
    }
    /// Breaker state change (`set_distributed_breaker_state`; [`BreakerState::gauge`]).
    fn breaker(&self, state: BreakerState) {
        let _ = state;
    }
}

/// Ignores every event.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopObserver;

impl StoreObserver for NoopObserver {}

/// Why a store could not be started. Carries no path, endpoint or file content.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum StartError {
    /// Endpoint, server name or a numeric setting is unusable.
    Settings,
    /// No CA certificate, or the TLS context could not be built.
    Tls,
    /// Username or password unusable.
    Credentials,
    /// The background runtime or thread could not be created.
    Runtime,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Settings => "rateLimitBackend: unusable settings",
            Self::Tls => "rateLimitBackend: unusable CA certificates",
            Self::Credentials => "rateLimitBackend: unusable credentials",
            Self::Runtime => "rateLimitBackend: could not start the ferrum-ratelimit runtime",
        })
    }
}

impl std::error::Error for StartError {}

/// The operator files after `ferrum_config::read_backend_files` (field for field its
/// `BackendFiles`). `Debug` shows neither credential.
pub struct BackendSecrets {
    /// Trust anchors; the only ones used.
    pub ca: Vec<X509>,
    pub username: String,
    pub password: Vec<u8>,
}

impl fmt::Debug for BackendSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendSecrets")
            .field("ca", &self.ca.len())
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Client settings from a validated `rateLimitBackend`.
#[derive(Clone, Eq, PartialEq)]
pub struct ClientSettings {
    /// `host:port`; resolved on every connect attempt.
    pub endpoint: String,
    /// SNI and the verified host name.
    pub server_name: String,
    /// `timeoutMs`: the largest check budget. A request budget below it was clipped by the route
    /// deadline, so its timeout does not count for the breaker.
    pub timeout: Duration,
    pub connect_timeout: Duration,
    pub max_connections: usize,
    pub tenant_share_percent: u8,
    pub platform_reserve_percent: u8,
    pub breaker: BreakerConfig,
}

impl fmt::Debug for ClientSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSettings")
            .field("timeout", &self.timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("max_connections", &self.max_connections)
            .field("tenant_share_percent", &self.tenant_share_percent)
            .field("platform_reserve_percent", &self.platform_reserve_percent)
            .field("breaker", &self.breaker)
            .finish_non_exhaustive()
    }
}

impl ClientSettings {
    /// `serverName` defaults to the endpoint host, which must then be a DNS name.
    pub fn from_backend(backend: &RateLimitBackend) -> Result<Self, StartError> {
        let (host, port) = backend
            .endpoint
            .rsplit_once(':')
            .ok_or(StartError::Settings)?;
        if !port.parse::<u16>().is_ok_and(|p| p != 0) || host.is_empty() {
            return Err(StartError::Settings);
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let server_name = match &backend.server_name {
            Some(name) => name.clone(),
            None if bare.parse::<IpAddr>().is_ok() => return Err(StartError::Settings),
            None => bare.to_owned(),
        };
        if server_name.is_empty()
            || server_name.parse::<IpAddr>().is_ok()
            || backend.timeout_ms == 0
            || backend.connect_timeout_ms == 0
            || backend.max_connections == 0
            || backend.breaker.open_ms == 0
        {
            return Err(StartError::Settings);
        }
        Ok(Self {
            endpoint: backend.endpoint.clone(),
            server_name,
            timeout: Duration::from_millis(backend.timeout_ms),
            connect_timeout: Duration::from_millis(backend.connect_timeout_ms),
            max_connections: backend.max_connections,
            tenant_share_percent: backend.tenant_share_percent,
            platform_reserve_percent: backend.platform_reserve_percent,
            breaker: BreakerConfig {
                failures: backend.breaker.failures,
                open: Duration::from_millis(backend.breaker.open_ms),
            },
        })
    }
}

/// A point-in-time view of the store (evidence, tests, health pages).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreStats {
    pub pool: PoolStats,
    /// Checks admitted and not finished (waiting or running).
    pub in_flight: usize,
    pub breaker: BreakerState,
    /// `false` once the background runtime has stopped.
    pub running: bool,
}

struct Shared {
    timeout: Duration,
    breaker: Arc<Breaker>,
    admission: Arc<Admission>,
    pool: Arc<Pool>,
}

/// The shared store of one process: one pool, one breaker, one background runtime. Dropping it
/// (or [`RedisStore::close`]) stops admission; in-flight checks finish within their budget, then
/// the runtime closes every connection and exits.
pub struct RedisStore {
    shared: Arc<Shared>,
    queue: mpsc::Sender<Job>,
    shutdown: Arc<Notify>,
    running: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for RedisStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisStore")
            .field("stats", &self.stats())
            .finish()
    }
}

impl RedisStore {
    /// Start the store: build the TLS context, spawn `ferrum-ratelimit`. Opens no connection;
    /// the first check does. Call once per process and backend; share the result as
    /// `Arc<dyn DistributedStore>` across all listeners.
    pub fn start(
        settings: ClientSettings,
        secrets: BackendSecrets,
        observer: Arc<dyn StoreObserver>,
    ) -> Result<Self, StartError> {
        Self::start_with_clock(settings, secrets, observer, Arc::new(SystemClock))
    }

    /// [`RedisStore::start`] with the breaker on `clock` (tests drive it by hand).
    pub fn start_with_clock(
        settings: ClientSettings,
        secrets: BackendSecrets,
        observer: Arc<dyn StoreObserver>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, StartError> {
        if settings.max_connections == 0 || settings.timeout.is_zero() {
            return Err(StartError::Settings);
        }
        let connector = Arc::new(Connector::new(
            &secrets.ca,
            &settings.endpoint,
            &settings.server_name,
            &secrets.username,
            &secrets.password,
            settings.connect_timeout,
        )?);
        drop(secrets);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .max_blocking_threads(2)
            .thread_name(THREAD_NAME)
            .build()
            .map_err(|_| StartError::Runtime)?;
        let pool = Pool::new(
            connector,
            runtime.handle().clone(),
            settings.max_connections,
            settings.tenant_share_percent,
            settings.platform_reserve_percent,
            Arc::clone(&observer),
            Arc::clone(&clock),
        );
        let admission = Admission::new(
            settings.max_connections,
            settings.tenant_share_percent,
            settings.platform_reserve_percent,
        );
        let breaker_observer = Arc::clone(&observer);
        let breaker = Breaker::new(settings.breaker, clock, move |state| {
            breaker_observer.breaker(state)
        });
        observer.breaker(BreakerState::Closed);
        observer.connections(0, 0);
        let shared = Arc::new(Shared {
            timeout: settings.timeout,
            breaker,
            admission: Arc::clone(&admission),
            pool,
        });
        let (queue, jobs) = mpsc::channel(admission.shares().total);
        let shutdown = Arc::new(Notify::new());
        let running = Arc::new(AtomicBool::new(true));
        let thread = {
            let shared = Arc::clone(&shared);
            let shutdown = Arc::clone(&shutdown);
            let running = Arc::clone(&running);
            std::thread::Builder::new()
                .name(THREAD_NAME.into())
                .spawn(move || {
                    runtime.block_on(serve(shared, jobs, shutdown));
                    // Dropping the runtime cancels background connects and closes their sockets.
                    drop(runtime);
                    running.store(false, Ordering::Release);
                })
                .map_err(|_| StartError::Runtime)?
        };
        Ok(Self {
            shared,
            queue,
            shutdown,
            running,
            thread: Mutex::new(Some(thread)),
        })
    }

    pub fn stats(&self) -> StoreStats {
        StoreStats {
            pool: self.shared.pool.stats(),
            in_flight: self.shared.admission.in_flight(),
            breaker: self.shared.breaker.state(),
            running: self.running.load(Ordering::Acquire),
        }
    }

    /// Peak established connections since start or the previous call; tracking restarts from
    /// the current count.
    pub fn take_peak_connections(&self) -> usize {
        self.shared.pool.take_peak()
    }

    /// Stop admitting checks (they answer `busy`) and let the runtime drain and exit.
    pub fn close(&self) {
        self.shared.admission.close();
        self.shutdown.notify_one();
    }

    /// [`RedisStore::close`], then wait for the runtime thread (blocking; at most about one
    /// second). Do not call from an async context.
    pub fn close_and_join(&self) {
        self.close();
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

impl Drop for RedisStore {
    fn drop(&mut self) {
        self.close();
    }
}

#[async_trait]
impl DistributedStore for RedisStore {
    async fn check(&self, request: CheckRequest) -> Result<CheckOutcome, CheckError> {
        if request.budget.is_zero() {
            return Err(CheckError::Timeout);
        }
        let deadline = Instant::now() + request.budget;
        let clipped = request.budget < self.shared.timeout;
        let permit = self
            .shared
            .breaker
            .admit()
            .map_err(|retry_after| CheckError::BreakerOpen { retry_after })?;
        let ticket = self
            .shared
            .admission
            .admit(&request.owner)
            .ok_or(CheckError::Busy)?;
        let (tx, rx) = oneshot::channel();
        let job = Job {
            request,
            deadline,
            clipped,
            permit,
            ticket,
            reply: ReplyGuard {
                tx: Some(tx),
                sent: Arc::new(AtomicBool::new(false)),
            },
        };
        if self.queue.try_send(job).is_err() {
            return Err(CheckError::Busy);
        }
        let until = tokio::time::Instant::from_std(deadline + CALLER_GRACE);
        match tokio::time::timeout_at(until, rx).await {
            Ok(Ok(result)) => result,
            // The runtime dropped the check without answering (shutdown); it may have sent.
            Ok(Err(_)) => Err(CheckError::Io),
            Err(_) => Err(CheckError::Timeout),
        }
    }
}

/// One check travelling to the runtime. Dropping it anywhere releases the ticket, hands a probe
/// on, and answers the caller (if still waiting) with `busy` or, after a send, `io`.
struct Job {
    request: CheckRequest,
    deadline: Instant,
    clipped: bool,
    permit: BreakerPermit,
    ticket: Ticket,
    reply: ReplyGuard,
}

struct ReplyGuard {
    tx: Option<oneshot::Sender<Result<CheckOutcome, CheckError>>>,
    sent: Arc<AtomicBool>,
}

impl ReplyGuard {
    async fn closed(&mut self) {
        match &mut self.tx {
            Some(tx) => tx.closed().await,
            None => std::future::pending().await,
        }
    }

    fn send(&mut self, result: Result<CheckOutcome, CheckError>) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(result);
        }
    }
}

impl Drop for ReplyGuard {
    fn drop(&mut self) {
        let error = if self.sent.load(Ordering::Acquire) {
            CheckError::Io
        } else {
            CheckError::Busy
        };
        self.send(Err(error));
    }
}

async fn serve(shared: Arc<Shared>, mut jobs: mpsc::Receiver<Job>, shutdown: Arc<Notify>) {
    loop {
        tokio::select! {
            job = jobs.recv() => match job {
                Some(job) => {
                    tokio::spawn(run(Arc::clone(&shared), job));
                }
                None => break,
            },
            () = shutdown.notified() => break,
        }
    }
    jobs.close();
    while jobs.try_recv().is_ok() {}
    let until = tokio::time::Instant::now() + DRAIN;
    while shared.admission.in_flight() > 0 && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    shared.pool.close();
}

const QUEUED: u8 = 0;
const LEASED: u8 = 1;

async fn run(shared: Arc<Shared>, job: Job) {
    let Job {
        request,
        deadline,
        clipped,
        permit,
        ticket,
        mut reply,
    } = job;
    let stage = AtomicU8::new(QUEUED);
    let sent = Arc::clone(&reply.sent);
    // The leased connection had been idle for at least `IDLE_SUSPECT`, and no reply byte arrived.
    let long_idle = AtomicBool::new(false);
    let replied = AtomicBool::new(false);
    let probe = permit.is_probe();
    let work = async {
        let mut lease = shared.pool.acquire(&request.owner, probe).await?;
        stage.store(LEASED, Ordering::Release);
        long_idle.store(lease.idle_for() >= IDLE_SUSPECT, Ordering::Release);
        exchange(&mut lease, &request, &sent, &replied).await
        // `lease` drops here: back to the pool if clean, destroyed if dirty.
    };
    let result = tokio::select! {
        biased;
        result = work => Some(result),
        () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
            Some(Err(if stage.load(Ordering::Acquire) == QUEUED && shared.pool.has_open() {
                // Every connection was in use for the whole budget: nothing was sent.
                CheckError::Busy
            } else {
                CheckError::Timeout
            }))
        }
        // The caller went away (request cancelled): stop now. A lease in the middle of an
        // exchange is dirty and its connection is destroyed with the dropped future.
        () = reply.closed() => None,
    };
    match result {
        Some(result) => {
            let silent_loss = matches!(result, Err(CheckError::Timeout | CheckError::Io))
                && long_idle.load(Ordering::Acquire)
                && !replied.load(Ordering::Acquire);
            permit.record(if silent_loss {
                // Most likely a flow dropped by a middlebox; the connection is gone now.
                Verdict::Neutral
            } else {
                Verdict::of(&result, clipped)
            });
            reply.send(result);
        }
        None => permit.record(Verdict::Neutral),
    }
    drop(ticket);
}

fn wire(error: Wire) -> CheckError {
    match error {
        Wire::Io => CheckError::Io,
        Wire::Reply => CheckError::Reply,
    }
}

async fn exchange(
    lease: &mut super::pool::Lease,
    request: &CheckRequest,
    sent: &AtomicBool,
    replied: &AtomicBool,
) -> Result<CheckOutcome, CheckError> {
    let [protocol, rate, burst, generation] = encode_args(request.args);
    let evalsha: [&[u8]; 8] = [
        b"EVALSHA",
        SCRIPT_SHA1.as_bytes(),
        b"1",
        request.key.as_bytes(),
        protocol.as_bytes(),
        rate.as_bytes(),
        burst.as_bytes(),
        generation.as_bytes(),
    ];
    lease.set_dirty(true);
    sent.store(true, Ordering::Release);
    let mut reply = lease
        .conn()
        .command_noting(&evalsha, Some(replied))
        .await
        .map_err(wire)?;
    if reply == Value::Error(ServerError::NoScript) {
        // The script did not run: load it and send the same check once more.
        match lease
            .conn()
            .command_noting(&[b"SCRIPT", b"LOAD", SCRIPT.as_bytes()], Some(replied))
            .await
            .map_err(wire)?
        {
            Value::Bulk(Some(sha)) if sha == SCRIPT_SHA1.as_bytes() => {}
            Value::Error(ServerError::Auth) => return Err(CheckError::Auth),
            _ => return Err(CheckError::Reply),
        }
        reply = lease
            .conn()
            .command_noting(&evalsha, Some(replied))
            .await
            .map_err(wire)?;
    }
    let result = match reply {
        Value::Array(Some(items)) => items
            .iter()
            .map(|item| match item {
                Value::Int(n) => Some(*n),
                _ => None,
            })
            .collect::<Option<Vec<i64>>>()
            .ok_or(CheckError::Reply)
            .and_then(|values| decode_reply(&values)),
        Value::Error(ServerError::Auth) => Err(CheckError::Auth),
        _ => Err(CheckError::Reply),
    };
    if matches!(
        result,
        Ok(_) | Err(CheckError::Conflict | CheckError::Malformed)
    ) {
        // A complete, well-formed reply: the connection can be reused.
        lease.set_dirty(false);
    }
    result
}

#[cfg(test)]
mod fake;
#[cfg(test)]
mod real_store;
#[cfg(test)]
mod tests;
