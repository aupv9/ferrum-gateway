//! Bounded connection pool and owner shares (design section 5, "Capacity"). **Owner: RL-03.**
//!
//! Two layers, both bounded and both split by [`OwnerClass`] with the same percentages:
//!
//! - [`Admission`] (listener side, synchronous): a check holds a [`Ticket`] from submission until
//!   it finishes or is dropped. At most `maxConnections + 32 × maxConnections` tickets exist
//!   (connections plus waiters); one tenant owner holds at most `tenantSharePercent` of them and
//!   all tenant owners together at most `100 − platformReservePercent` percent. Anything beyond
//!   is `busy` at once, before anything is queued or sent. The platform is only bounded by the
//!   total.
//! - [`Pool`] (runtime side): at most `maxConnections` sockets, handed out one command at a time
//!   in FIFO order to the first waiter whose owner is still under its connection share (same
//!   percentages of `maxConnections`). So a saturating tenant can never hold the connections
//!   reserved for the platform or for other tenants. At most two connects run at once, with
//!   exponential backoff (100 ms doubling to 5 s) after failures; a connect outlives the check
//!   that triggered it and warms the pool.
//!
//! A [`Lease`] returns its connection to the pool when dropped clean and destroys it when dropped
//! dirty (a command was written and its reply not completely read), so cancellation at any point
//! neither leaks a slot nor leaves a stale reply on a reused connection.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::time::Instant;

use super::client::conn::{Conn, ConnectFailure, Connector};
use super::client::{ConnectResult, StoreObserver};
use super::{CheckError, OwnerClass};

/// Waiters per connection (design section 5).
pub const WAITERS_PER_CONNECTION: usize = 32;
/// Concurrent connect attempts.
pub const MAX_CONCURRENT_CONNECTS: usize = 2;
/// First backoff step after a failed connect.
pub const BACKOFF_INITIAL: Duration = Duration::from_millis(100);
/// Backoff ceiling.
pub const BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Per-owner limits of one capacity (tickets or connections).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Shares {
    /// Whole capacity; the platform may use all of it.
    pub total: usize,
    /// What one tenant owner may hold: `max(1, floor(total × tenantSharePercent / 100))`.
    pub tenant: usize,
    /// What all tenant owners together may hold:
    /// `max(1, floor(total × (100 − platformReservePercent) / 100))`. With a capacity of one the
    /// reserve cannot be honoured; validation allows it, so tenants still get the one slot.
    pub tenants: usize,
}

impl Shares {
    pub fn new(total: usize, tenant_share_percent: u8, platform_reserve_percent: u8) -> Self {
        let share = usize::from(tenant_share_percent.min(100));
        let reserve = usize::from(platform_reserve_percent.min(100));
        let total = total.max(1);
        Self {
            total,
            tenant: (total * share / 100).clamp(1, total),
            tenants: (total * (100 - reserve) / 100).clamp(1, total),
        }
    }

    fn allows(&self, counts: &ClassCounts, class: &OwnerClass) -> bool {
        if counts.total >= self.total {
            return false;
        }
        match class {
            OwnerClass::Platform => true,
            OwnerClass::Tenant(t) => {
                counts.tenants < self.tenants
                    && counts.by_tenant.get(t).copied().unwrap_or(0) < self.tenant
            }
        }
    }
}

/// Holdings by owner class. The tenant map only holds owners with a non-zero count, so its size
/// is bounded by the capacity.
#[derive(Debug, Default)]
struct ClassCounts {
    total: usize,
    tenants: usize,
    by_tenant: HashMap<Arc<str>, usize>,
}

impl ClassCounts {
    fn add(&mut self, class: &OwnerClass) {
        self.total += 1;
        if let OwnerClass::Tenant(t) = class {
            self.tenants += 1;
            *self.by_tenant.entry(Arc::clone(t)).or_insert(0) += 1;
        }
    }

    fn remove(&mut self, class: &OwnerClass) {
        self.total = self.total.saturating_sub(1);
        if let OwnerClass::Tenant(t) = class {
            self.tenants = self.tenants.saturating_sub(1);
            if let Some(n) = self.by_tenant.get_mut(t) {
                *n -= 1;
                if *n == 0 {
                    self.by_tenant.remove(t);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------- admission

/// Listener-side admission of checks (connections + waiters).
pub struct Admission {
    shares: Shares,
    counts: Mutex<ClassCounts>,
    closed: std::sync::atomic::AtomicBool,
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("shares", &self.shares)
            .field("in_flight", &self.in_flight())
            .finish()
    }
}

impl Admission {
    /// `max_connections × (1 + 32)` tickets split by the given percentages.
    pub fn new(
        max_connections: usize,
        tenant_share_percent: u8,
        platform_reserve_percent: u8,
    ) -> Arc<Self> {
        let total = max_connections.max(1) * (1 + WAITERS_PER_CONNECTION);
        Arc::new(Self {
            shares: Shares::new(total, tenant_share_percent, platform_reserve_percent),
            counts: Mutex::new(ClassCounts::default()),
            closed: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn shares(&self) -> Shares {
        self.shares
    }

    fn lock(&self) -> MutexGuard<'_, ClassCounts> {
        self.counts.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A ticket, or `None` (`busy`) when the owner's share or the total is exhausted, or after
    /// [`Admission::close`].
    pub fn admit(self: &Arc<Self>, class: &OwnerClass) -> Option<Ticket> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        let mut counts = self.lock();
        if !self.shares.allows(&counts, class) {
            return None;
        }
        counts.add(class);
        Some(Ticket {
            admission: Arc::clone(self),
            class: class.clone(),
        })
    }

    /// Stop admitting; tickets already issued stay valid.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    /// Tickets held now (checks waiting or running).
    pub fn in_flight(&self) -> usize {
        self.lock().total
    }

    /// Tickets held now by one class.
    pub fn held_by(&self, class: &OwnerClass) -> usize {
        let counts = self.lock();
        match class {
            OwnerClass::Platform => counts.total - counts.tenants,
            OwnerClass::Tenant(t) => counts.by_tenant.get(t).copied().unwrap_or(0),
        }
    }
}

/// One admitted check. Released on drop.
pub struct Ticket {
    admission: Arc<Admission>,
    class: OwnerClass,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ticket")
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.admission.lock().remove(&self.class);
    }
}

// --------------------------------------------------------------------------------------- pool

type Handoff = Result<Lease, CheckError>;

struct Waiter {
    class: OwnerClass,
    tx: oneshot::Sender<Handoff>,
}

struct PoolState {
    idle: Vec<Conn>,
    /// Established connections: idle plus leased.
    open: usize,
    connecting: usize,
    leased: ClassCounts,
    waiters: VecDeque<Waiter>,
    failures: u32,
    retry_at: Option<Instant>,
    last_error: Option<ConnectFailure>,
    wake_scheduled: bool,
    peak_open: usize,
    closed: bool,
}

/// Counters for evidence and tests ([`PoolStats`]).
#[derive(Debug, Default)]
struct Counters {
    connects_ok: AtomicU64,
    connects_failed: AtomicU64,
    destroyed: AtomicU64,
    stale_discarded: AtomicU64,
}

/// A point-in-time view of the pool.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PoolStats {
    pub idle: usize,
    pub busy: usize,
    pub connecting: usize,
    /// Waiters still waiting (cancelled ones excluded).
    pub waiters: usize,
    /// Highest number of established connections since start or the last
    /// [`Pool::take_peak`].
    pub peak_open: usize,
    pub connects_ok: u64,
    pub connects_failed: u64,
    /// Connections closed after an ambiguous or failed exchange, or at shutdown.
    pub destroyed: u64,
    /// Idle connections found closed or holding unexpected bytes before reuse (nothing sent).
    pub stale_discarded: u64,
}

/// The connection pool. Lives on the `ferrum-ratelimit` runtime; every socket is created and
/// polled there.
pub struct Pool {
    connector: Arc<Connector>,
    handle: Handle,
    shares: Shares,
    max_waiters: usize,
    observer: Arc<dyn StoreObserver>,
    state: Mutex<PoolState>,
    counters: Counters,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pool")
            .field("shares", &self.shares)
            .field("stats", &self.stats())
            .finish()
    }
}

impl Pool {
    pub(crate) fn new(
        connector: Arc<Connector>,
        handle: Handle,
        max_connections: usize,
        tenant_share_percent: u8,
        platform_reserve_percent: u8,
        observer: Arc<dyn StoreObserver>,
    ) -> Arc<Self> {
        let max_connections = max_connections.max(1);
        Arc::new(Self {
            connector,
            handle,
            shares: Shares::new(
                max_connections,
                tenant_share_percent,
                platform_reserve_percent,
            ),
            // Admission already bounds live waiters; this caps the queue including cancelled
            // entries not yet purged (every check may wait while the pool is still cold).
            max_waiters: max_connections * (1 + WAITERS_PER_CONNECTION),
            observer,
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                open: 0,
                connecting: 0,
                leased: ClassCounts::default(),
                waiters: VecDeque::new(),
                failures: 0,
                retry_at: None,
                last_error: None,
                wake_scheduled: false,
                peak_open: 0,
                closed: false,
            }),
            counters: Counters::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn shares(&self) -> Shares {
        self.shares
    }

    pub fn stats(&self) -> PoolStats {
        let s = self.lock();
        PoolStats {
            idle: s.idle.len(),
            busy: s.open - s.idle.len(),
            connecting: s.connecting,
            waiters: s.waiters.iter().filter(|w| !w.tx.is_closed()).count(),
            peak_open: s.peak_open,
            connects_ok: self.counters.connects_ok.load(Ordering::Relaxed),
            connects_failed: self.counters.connects_failed.load(Ordering::Relaxed),
            destroyed: self.counters.destroyed.load(Ordering::Relaxed),
            stale_discarded: self.counters.stale_discarded.load(Ordering::Relaxed),
        }
    }

    /// The peak so far, then restart peak tracking from the current number of connections.
    pub fn take_peak(&self) -> usize {
        let mut s = self.lock();
        let peak = s.peak_open;
        s.peak_open = s.open;
        peak
    }

    /// Whether at least one connection is established (idle or busy).
    pub fn has_open(&self) -> bool {
        self.lock().open > 0
    }

    fn publish(&self, s: &PoolState) {
        self.observer
            .connections(s.idle.len(), s.open - s.idle.len());
    }

    /// A connection for one check. Fails fast with the last connect failure while no connection
    /// exists and the backoff runs (`probe` ignores the backoff: the half-open probe always gets
    /// one real attempt). Cancel-safe: dropping the future leaves a closed waiter that is skipped
    /// and purged; a connection already handed to it comes back through [`Lease`]'s drop.
    pub(crate) async fn acquire(self: &Arc<Self>, class: &OwnerClass, probe: bool) -> Handoff {
        let rx = {
            let mut s = self.lock();
            if s.closed {
                return Err(CheckError::Busy);
            }
            if self.shares.allows(&s.leased, class)
                && let Some(conn) = self.take_live_idle(&mut s)
            {
                s.leased.add(class);
                self.publish(&s);
                return Ok(Lease::new(conn, class.clone(), Arc::clone(self)));
            }
            let now = Instant::now();
            let backing_off = s.retry_at.is_some_and(|at| now < at);
            if !probe && s.open == 0 && s.connecting == 0 && backing_off {
                return Err(failure_error(s.last_error));
            }
            if probe && backing_off {
                s.retry_at = None;
            }
            if s.waiters.len() >= self.max_waiters {
                s.waiters.retain(|w| !w.tx.is_closed());
                if s.waiters.len() >= self.max_waiters {
                    return Err(CheckError::Busy);
                }
            }
            let (tx, rx) = oneshot::channel();
            s.waiters.push_back(Waiter {
                class: class.clone(),
                tx,
            });
            self.publish(&s);
            self.start_connects(&mut s);
            rx
        };
        rx.await.unwrap_or(Err(CheckError::Busy))
    }

    /// An idle connection that is still open and clean; dead ones are closed on the way
    /// (nothing was sent on them).
    fn take_live_idle(&self, s: &mut PoolState) -> Option<Conn> {
        while let Some(mut conn) = s.idle.pop() {
            if !conn.is_stale() {
                return Some(conn);
            }
            s.open -= 1;
            self.counters
                .stale_discarded
                .fetch_add(1, Ordering::Relaxed);
            self.counters.destroyed.fetch_add(1, Ordering::Relaxed);
        }
        None
    }

    /// Start connects while live waiters outnumber idle connections, within `maxConnections`,
    /// [`MAX_CONCURRENT_CONNECTS`] and the backoff.
    fn start_connects(self: &Arc<Self>, s: &mut PoolState) {
        if s.closed {
            return;
        }
        let now = Instant::now();
        if let Some(at) = s.retry_at.filter(|at| now < *at) {
            if !s.wake_scheduled && !s.waiters.is_empty() {
                s.wake_scheduled = true;
                let pool = Arc::clone(self);
                self.handle.spawn(async move {
                    tokio::time::sleep_until(at).await;
                    let mut s = pool.lock();
                    s.wake_scheduled = false;
                    pool.start_connects(&mut s);
                });
            }
            return;
        }
        let wanted = s.waiters.iter().filter(|w| !w.tx.is_closed()).count();
        while s.connecting < wanted
            && s.connecting < MAX_CONCURRENT_CONNECTS
            && s.open + s.connecting < self.shares.total
        {
            s.connecting += 1;
            let pool = Arc::clone(self);
            self.handle.spawn(async move {
                let result = pool.connector.connect().await;
                pool.connected(result);
            });
        }
    }

    fn connected(self: &Arc<Self>, result: Result<Conn, ConnectFailure>) {
        let mut s = self.lock();
        s.connecting -= 1;
        match result {
            Ok(conn) => {
                self.counters.connects_ok.fetch_add(1, Ordering::Relaxed);
                self.observer.connect(ConnectResult::Ok);
                s.failures = 0;
                s.retry_at = None;
                s.last_error = None;
                if s.closed {
                    self.counters.destroyed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                s.open += 1;
                s.peak_open = s.peak_open.max(s.open);
                self.dispatch(&mut s, conn);
            }
            Err(failure) => {
                self.counters
                    .connects_failed
                    .fetch_add(1, Ordering::Relaxed);
                self.observer.connect(failure.result());
                s.failures = s.failures.saturating_add(1);
                s.retry_at = Some(Instant::now() + backoff(s.failures));
                s.last_error = Some(failure);
                if s.open == 0 && s.connecting == 0 {
                    // Nothing can serve the waiters before the backoff ends: fail them now.
                    for waiter in std::mem::take(&mut s.waiters) {
                        let _ = waiter.tx.send(Err(failure_error(Some(failure))));
                    }
                }
            }
        }
        self.start_connects(&mut s);
        self.publish(&s);
    }

    /// Hand a clean connection to the first live waiter under its share, else park it idle.
    fn dispatch(self: &Arc<Self>, s: &mut PoolState, mut conn: Conn) {
        let mut index = 0;
        while index < s.waiters.len() {
            if s.waiters[index].tx.is_closed() {
                s.waiters.remove(index);
                continue;
            }
            if !self.shares.allows(&s.leased, &s.waiters[index].class) {
                index += 1;
                continue;
            }
            let Some(waiter) = s.waiters.remove(index) else {
                break;
            };
            s.leased.add(&waiter.class);
            let lease = Lease::new(conn, waiter.class.clone(), Arc::clone(self));
            match waiter.tx.send(Ok(lease)) {
                Ok(()) => return,
                Err(returned) => {
                    s.leased.remove(&waiter.class);
                    match returned.map(Lease::disarm) {
                        Ok(Some(back)) => conn = back,
                        _ => return,
                    }
                }
            }
        }
        s.idle.push(conn);
    }

    fn release(self: &Arc<Self>, conn: Conn, class: &OwnerClass, dirty: bool) {
        let mut s = self.lock();
        s.leased.remove(class);
        if dirty || s.closed {
            s.open -= 1;
            self.counters.destroyed.fetch_add(1, Ordering::Relaxed);
            // The owner just dropped below its share: a waiter of it may take an idle
            // connection that earlier waiters could not.
            if !s.closed
                && let Some(idle) = self.take_live_idle(&mut s)
            {
                self.dispatch(&mut s, idle);
            }
            self.start_connects(&mut s);
            self.publish(&s);
            drop(s);
            drop(conn);
            return;
        }
        self.dispatch(&mut s, conn);
        self.publish(&s);
    }

    /// Stop handing out connections and close the idle ones; leased ones close when released.
    pub(crate) fn close(&self) {
        let idle = {
            let mut s = self.lock();
            s.closed = true;
            for waiter in std::mem::take(&mut s.waiters) {
                let _ = waiter.tx.send(Err(CheckError::Busy));
            }
            let idle = std::mem::take(&mut s.idle);
            s.open -= idle.len();
            self.counters
                .destroyed
                .fetch_add(idle.len() as u64, Ordering::Relaxed);
            self.publish(&s);
            idle
        };
        drop(idle);
    }
}

fn failure_error(failure: Option<ConnectFailure>) -> CheckError {
    match failure {
        Some(ConnectFailure::Tls) => CheckError::Tls,
        Some(ConnectFailure::Auth) => CheckError::Auth,
        Some(ConnectFailure::Connect) | None => CheckError::Connect,
    }
}

/// `100 ms × 2^(failures − 1)`, at most 5 s.
pub fn backoff(failures: u32) -> Duration {
    let exp = failures.saturating_sub(1).min(16);
    BACKOFF_INITIAL.saturating_mul(1 << exp).min(BACKOFF_MAX)
}

/// A connection lent to one check.
pub(crate) struct Lease {
    conn: Option<Conn>,
    class: OwnerClass,
    pool: Arc<Pool>,
    dirty: bool,
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease").field("dirty", &self.dirty).finish()
    }
}

impl Lease {
    fn new(conn: Conn, class: OwnerClass, pool: Arc<Pool>) -> Self {
        Self {
            conn: Some(conn),
            class,
            pool,
            dirty: false,
        }
    }

    /// The connection; call [`Lease::set_dirty`] before writing to it.
    pub(crate) fn conn(&mut self) -> &mut Conn {
        self.conn
            .as_mut()
            .unwrap_or_else(|| unreachable!("a live lease holds a connection"))
    }

    /// `true` once a command is written and until its reply was read cleanly; a dirty lease
    /// destroys its connection when dropped.
    pub(crate) fn set_dirty(&mut self, dirty: bool) {
        self.dirty = dirty;
    }

    fn disarm(mut self) -> Option<Conn> {
        self.conn.take()
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            self.pool.release(conn, &self.class, self.dirty);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant(name: &str) -> OwnerClass {
        OwnerClass::Tenant(Arc::from(name))
    }

    #[test]
    fn shares_follow_the_design_defaults() {
        assert_eq!(
            Shares::new(8, 50, 25),
            Shares {
                total: 8,
                tenant: 4,
                tenants: 6
            }
        );
        assert_eq!(
            Shares::new(8 * 33, 50, 25),
            Shares {
                total: 264,
                tenant: 132,
                tenants: 198
            }
        );
        assert_eq!(
            Shares::new(1, 50, 25),
            Shares {
                total: 1,
                tenant: 1,
                tenants: 1
            }
        );
        assert_eq!(Shares::new(10, 100, 0).tenants, 10);
        assert_eq!(Shares::new(10, 100, 90).tenants, 1);
    }

    #[test]
    fn admission_is_bounded_and_split_by_owner() {
        let admission = Admission::new(1, 50, 25); // 33 tickets: tenant 16, tenants 24
        let acme: Vec<_> = (0..40)
            .filter_map(|_| admission.admit(&tenant("acme")))
            .collect();
        assert_eq!(acme.len(), 16);
        let globex: Vec<_> = (0..40)
            .filter_map(|_| admission.admit(&tenant("globex")))
            .collect();
        assert_eq!(globex.len(), 8, "all tenants together stop at 24");
        assert!(admission.admit(&tenant("initech")).is_none());
        let platform: Vec<_> = (0..40)
            .filter_map(|_| admission.admit(&OwnerClass::Platform))
            .collect();
        assert_eq!(platform.len(), 9, "the platform gets the reserved rest");
        assert_eq!(admission.in_flight(), 33);
        assert!(admission.admit(&OwnerClass::Platform).is_none());
        drop(acme);
        assert_eq!(admission.held_by(&tenant("acme")), 0);
        assert_eq!(admission.in_flight(), 17);
        assert!(admission.admit(&tenant("initech")).is_some());
        drop((globex, platform));
        assert_eq!(admission.in_flight(), 0);
        admission.close();
        assert!(admission.admit(&OwnerClass::Platform).is_none());
    }

    #[test]
    fn backoff_doubles_to_five_seconds() {
        let steps: Vec<_> = (1..=9).map(|n| backoff(n).as_millis()).collect();
        assert_eq!(steps, [100, 200, 400, 800, 1600, 3200, 5000, 5000, 5000]);
        assert_eq!(backoff(u32::MAX), BACKOFF_MAX);
    }
}
