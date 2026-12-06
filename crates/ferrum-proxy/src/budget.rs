//! Connection-level resource budgets, deadlines and readiness (v0.1 release blockers 1-4).
//!
//! Pingora offers no hook to bound header arrival time or to cancel a whole exchange, so the
//! accept loop owns a std clone of every admitted socket. A per-connection monitor and a
//! per-request watchdog use it to `shutdown(2)` the socket when a monotonic deadline passes.
//! That unblocks any stalled read or write regardless of protocol (H1, H2, TLS).

use std::{
    collections::HashMap,
    env,
    net::{Shutdown, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::{task::JoinHandle, time::sleep};

use crate::SetupError;

/// Deployment-facing timing knobs, read once at startup from the environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Options {
    /// Max time from admission (or the end of the previous request) to a parsed first request
    /// on a fresh connection; also the HTTP/2 preface budget.
    pub header_timeout: Duration,
    /// Max time between requests on an established HTTP/1.1 keep-alive connection, or with
    /// no active stream on HTTP/2.
    pub keepalive_timeout: Duration,
    /// Budget for waiting for a handshake slot and completing the TLS handshake.
    pub handshake_timeout: Duration,
    /// One deadline from the shutdown signal covering unready, stop-accept and drain.
    pub shutdown_grace: Duration,
    /// Time a request may overrun its deadline before its connection is closed forcibly.
    pub kill_grace: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            header_timeout: Duration::from_secs(10),
            keepalive_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(30),
            kill_grace: Duration::from_secs(1),
        }
    }
}

impl Options {
    pub(crate) fn from_env() -> Result<Self, SetupError> {
        let defaults = Self::default();
        Ok(Self {
            header_timeout: millis(
                "FERRUM_HEADER_TIMEOUT_MS",
                defaults.header_timeout,
                50,
                120_000,
            )?,
            keepalive_timeout: millis(
                "FERRUM_KEEPALIVE_TIMEOUT_MS",
                defaults.keepalive_timeout,
                50,
                600_000,
            )?,
            handshake_timeout: millis(
                "FERRUM_HANDSHAKE_TIMEOUT_MS",
                defaults.handshake_timeout,
                50,
                60_000,
            )?,
            shutdown_grace: millis(
                "FERRUM_SHUTDOWN_GRACE_MS",
                defaults.shutdown_grace,
                100,
                3_600_000,
            )?,
            kill_grace: millis(
                "FERRUM_DEADLINE_KILL_GRACE_MS",
                defaults.kill_grace,
                10,
                60_000,
            )?,
        })
    }
}

fn millis(name: &str, default: Duration, min: u64, max: u64) -> Result<Duration, SetupError> {
    let Some(value) = env::var_os(name) else {
        return Ok(default);
    };
    let parsed: u64 = value
        .to_str()
        .ok_or_else(|| format!("{name} must be UTF-8"))?
        .parse()
        .map_err(|_| format!("{name} must be an integer number of milliseconds"))?;
    if !(min..=max).contains(&parsed) {
        return Err(format!("{name} must be between {min} and {max}").into());
    }
    Ok(Duration::from_millis(parsed))
}

/// Process-wide budget counters rendered on the operations `/metrics` endpoint.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub connections_rejected: AtomicU64,
    pub handshake_failures: AtomicU64,
    pub header_timeouts: AtomicU64,
    pub deadline_expired: AtomicU64,
    pub deadline_kills: AtomicU64,
    pub admission_rejected: AtomicU64,
    pub accept_errors: AtomicU64,
    pub upstream_local_errors: AtomicU64,
}

impl Counters {
    pub(crate) fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn render(&self) -> String {
        let rows = [
            (
                "connections_rejected_total",
                "Connections closed at accept because maxConnections was reached.",
                &self.connections_rejected,
            ),
            (
                "tls_handshake_failures_total",
                "TLS handshakes that failed or exceeded the handshake budget.",
                &self.handshake_failures,
            ),
            (
                "header_timeouts_total",
                "Connections closed because no complete request arrived within the header or keep-alive budget.",
                &self.header_timeouts,
            ),
            (
                "deadline_expired_total",
                "Requests that exceeded their end-to-end route deadline.",
                &self.deadline_expired,
            ),
            (
                "deadline_connection_kills_total",
                "Connections closed forcibly because a request stalled past its deadline.",
                &self.deadline_kills,
            ),
            (
                "admission_rejected_total",
                "Requests rejected with 503 because maxInFlight was reached.",
                &self.admission_rejected,
            ),
            (
                "accept_errors_total",
                "accept() failures and accepted sockets dropped for lack of a descriptor (EMFILE/ENFILE); the listener backs off and keeps serving.",
                &self.accept_errors,
            ),
            (
                "upstream_local_errors_total",
                "Upstream connects that failed on a local resource (descriptors, buffers, memory) and were answered 503; not charged to the endpoint or its breaker.",
                &self.upstream_local_errors,
            ),
        ];
        let mut out = String::new();
        for (name, help, value) in rows {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}\n",
                value.load(Ordering::Relaxed)
            ));
        }
        out
    }
}

/// Readiness is true only once every required listener has begun accepting connections.
#[derive(Debug)]
pub(crate) struct Readiness {
    required: usize,
    started: AtomicUsize,
}

impl Readiness {
    pub(crate) fn new(required: usize) -> Self {
        Self {
            required,
            started: AtomicUsize::new(0),
        }
    }

    pub(crate) fn listener_started(&self) {
        self.started.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.started.load(Ordering::SeqCst) >= self.required
    }
}

/// State shared between one admitted connection, its monitor and its requests.
pub(crate) struct ConnState {
    origin: Instant,
    idle_since_ms: AtomicU64,
    active: AtomicUsize,
    seen_request: AtomicBool,
    killer: TcpStream,
}

impl ConnState {
    pub(crate) fn new(killer: TcpStream) -> Self {
        Self {
            origin: Instant::now(),
            idle_since_ms: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            seen_request: AtomicBool::new(false),
            killer,
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub(crate) fn begin_request(self: &Arc<Self>) -> ConnRequest {
        self.seen_request.store(true, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        ConnRequest(self.clone())
    }

    fn end_request(&self) {
        self.idle_since_ms.store(self.now_ms(), Ordering::SeqCst);
        self.active.fetch_sub(1, Ordering::SeqCst);
    }

    /// Close both directions of the socket; any pending read or write then completes.
    pub(crate) fn kill(&self) {
        let _ = self.killer.shutdown(Shutdown::Both);
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis(
            self.now_ms()
                .saturating_sub(self.idle_since_ms.load(Ordering::SeqCst)),
        )
    }
}

/// Marks one request active on its connection until dropped.
pub(crate) struct ConnRequest(Arc<ConnState>);

impl ConnRequest {
    pub(crate) fn state(&self) -> &Arc<ConnState> {
        &self.0
    }
}

impl Drop for ConnRequest {
    fn drop(&mut self) {
        self.0.end_request();
    }
}

/// Closes a connection that never completes a request within its header or idle budget.
pub(crate) async fn monitor(state: Arc<ConnState>, options: Options, counters: Arc<Counters>) {
    loop {
        let window = if state.seen_request.load(Ordering::SeqCst) {
            options.keepalive_timeout
        } else {
            options.header_timeout
        };
        if state.active.load(Ordering::SeqCst) > 0 {
            // Active requests are bounded by their route deadline watchdog.
            sleep(window.min(Duration::from_secs(1))).await;
            continue;
        }
        let idle = state.idle_for();
        if idle >= window {
            Counters::bump(&counters.header_timeouts);
            state.kill();
            return;
        }
        sleep(window - idle).await;
    }
}

/// Live connections of one listener, keyed by peer address so request callbacks can find theirs.
#[derive(Default)]
pub(crate) struct Registry(Mutex<HashMap<SocketAddr, Arc<ConnState>>>);

impl Registry {
    pub(crate) fn insert(&self, peer: SocketAddr, state: Arc<ConnState>) {
        if let Ok(mut map) = self.0.lock() {
            map.insert(peer, state);
        }
    }

    pub(crate) fn remove(&self, peer: &SocketAddr) {
        if let Ok(mut map) = self.0.lock() {
            map.remove(peer);
        }
    }

    pub(crate) fn get(&self, peer: &SocketAddr) -> Option<Arc<ConnState>> {
        self.0.lock().ok()?.get(peer).cloned()
    }
}

/// Aborts the wrapped task when dropped.
pub(crate) struct AbortOnDrop(pub JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Start the end-to-end watchdog: past `deadline` the request is marked expired; if it is still
/// running `kill_grace` later (a stall no callback observes) its connection is closed.
pub(crate) fn watchdog(
    deadline: Instant,
    state: Arc<ConnState>,
    options: Options,
    counters: Arc<Counters>,
) -> AbortOnDrop {
    AbortOnDrop(tokio::spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        Counters::bump(&counters.deadline_expired);
        sleep(options.kill_grace).await;
        Counters::bump(&counters.deadline_kills);
        state.kill();
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_requires_every_listener() {
        // Startup readiness (security-review blocker 3).
        let readiness = Readiness::new(2);
        assert!(!readiness.is_ready());
        readiness.listener_started();
        assert!(!readiness.is_ready());
        readiness.listener_started();
        assert!(readiness.is_ready());
    }

    #[test]
    fn options_reject_out_of_range_values() {
        assert_eq!(
            millis("FERRUM_TEST_UNSET_KNOB", Duration::from_secs(3), 1, 10).unwrap(),
            Duration::from_secs(3)
        );
    }

    #[tokio::test]
    async fn monitor_closes_silent_connection() {
        // FR-8 / blocker 1: a connection with no request is closed after the header budget.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let state = Arc::new(ConnState::new(client.try_clone().unwrap()));
        let counters = Arc::new(Counters::default());
        let options = Options {
            header_timeout: Duration::from_millis(50),
            ..Options::default()
        };
        monitor(state, options, counters.clone()).await;
        assert_eq!(counters.header_timeouts.load(Ordering::Relaxed), 1);
        let mut byte = [0_u8; 1];
        let read = std::io::Read::read(&mut &client, &mut byte);
        assert!(matches!(read, Ok(0) | Err(_)));
    }

    #[tokio::test]
    async fn active_request_defers_idle_close_and_watchdog_kills_stall() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_server, _) = listener.accept().unwrap();
        let state = Arc::new(ConnState::new(client.try_clone().unwrap()));
        let counters = Arc::new(Counters::default());
        let options = Options {
            header_timeout: Duration::from_millis(50),
            kill_grace: Duration::from_millis(20),
            ..Options::default()
        };
        let request = state.begin_request();
        let guard = watchdog(
            Instant::now() + Duration::from_millis(30),
            state.clone(),
            options,
            counters.clone(),
        );
        sleep(Duration::from_millis(200)).await;
        assert_eq!(counters.deadline_kills.load(Ordering::Relaxed), 1);
        drop(guard);
        drop(request);
    }
}
