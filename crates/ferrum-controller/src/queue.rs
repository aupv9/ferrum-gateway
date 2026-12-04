//! Coalescing dirty-key work queue (design section 8).
//!
//! A key is eligible once it has been quiet for `debounce` (or has waited `max_wait` since it first
//! became dirty), at least `min_interval` after its previous start, after its error backoff, and
//! only when it is not in flight. Events that arrive while a key is in flight re-mark it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

use crate::util::backoff;

#[derive(Clone, Debug)]
pub struct QueueConfig {
    pub debounce: Duration,
    pub max_wait: Duration,
    pub min_interval: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub jitter: bool,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(100),
            max_wait: Duration::from_secs(1),
            min_interval: Duration::from_millis(250),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            jitter: true,
        }
    }
}

struct Dirty {
    first: Instant,
    last: Instant,
}

struct Inner<K> {
    dirty: BTreeMap<K, Dirty>,
    in_flight: BTreeSet<K>,
    not_before: HashMap<K, Instant>,
    failures: HashMap<K, u32>,
}

pub struct WorkQueue<K> {
    cfg: QueueConfig,
    inner: Mutex<Inner<K>>,
    notify: Notify,
}

impl<K: Ord + Clone + std::hash::Hash + Eq> WorkQueue<K> {
    pub fn new(cfg: QueueConfig) -> Self {
        Self {
            cfg,
            inner: Mutex::new(Inner {
                dirty: BTreeMap::new(),
                in_flight: BTreeSet::new(),
                not_before: HashMap::new(),
                failures: HashMap::new(),
            }),
            notify: Notify::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner<K>> {
        // A poisoned lock only means a panic elsewhere; the maps stay structurally valid.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Marks `key` dirty.
    pub fn mark(&self, key: K) {
        let now = Instant::now();
        {
            let mut g = self.lock();
            g.dirty
                .entry(key)
                .and_modify(|d| d.last = now)
                .or_insert(Dirty {
                    first: now,
                    last: now,
                });
        }
        self.notify.notify_waiters();
    }

    /// Number of dirty (not yet started) keys.
    pub fn len(&self) -> usize {
        self.lock().dirty.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drops all bookkeeping for a key that no longer exists.
    pub fn forget(&self, key: &K) {
        let mut g = self.lock();
        g.dirty.remove(key);
        g.not_before.remove(key);
        g.failures.remove(key);
    }

    /// Waits for the next eligible key and marks it in flight.
    pub async fn next(&self) -> K {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let wake = {
                let now = Instant::now();
                let mut g = self.lock();
                let mut ready: Option<K> = None;
                let mut wake: Option<Instant> = None;
                for (k, d) in &g.dirty {
                    if g.in_flight.contains(k) {
                        continue;
                    }
                    let quiet = d.last + self.cfg.debounce;
                    let cap = d.first + self.cfg.max_wait;
                    let mut at = quiet.min(cap);
                    if let Some(nb) = g.not_before.get(k) {
                        at = at.max(*nb);
                    }
                    if at <= now {
                        ready = Some(k.clone());
                        break;
                    }
                    wake = Some(wake.map_or(at, |w| w.min(at)));
                }
                if let Some(k) = ready {
                    g.dirty.remove(&k);
                    g.in_flight.insert(k.clone());
                    g.not_before.insert(k.clone(), now + self.cfg.min_interval);
                    return k;
                }
                wake
            };
            match wake {
                Some(at) => {
                    tokio::select! {
                        _ = &mut notified => {}
                        _ = tokio::time::sleep_until(at) => {}
                    }
                }
                None => notified.await,
            }
        }
    }

    /// Reports the end of a reconcile. On failure the key is re-marked with an exponential backoff.
    pub fn done(&self, key: &K, ok: bool) {
        let now = Instant::now();
        {
            let mut g = self.lock();
            g.in_flight.remove(key);
            if ok {
                g.failures.remove(key);
            } else {
                let n = {
                    let f = g.failures.entry(key.clone()).or_insert(0);
                    *f = f.saturating_add(1);
                    *f
                };
                let delay = backoff(
                    n,
                    self.cfg.backoff_base,
                    self.cfg.backoff_max,
                    self.cfg.jitter,
                );
                let nb = g.not_before.entry(key.clone()).or_insert(now);
                *nb = (*nb).max(now + delay);
                g.dirty.entry(key.clone()).or_insert(Dirty {
                    first: now,
                    last: now,
                });
            }
            if g.not_before.len() > 256 {
                let Inner {
                    dirty,
                    in_flight,
                    not_before,
                    ..
                } = &mut *g;
                not_before
                    .retain(|k, t| *t > now || dirty.contains_key(k) || in_flight.contains(k));
            }
        }
        self.notify.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn cfg() -> QueueConfig {
        QueueConfig {
            jitter: false,
            ..QueueConfig::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_coalesces_and_debounces() {
        let q = WorkQueue::new(cfg());
        let t0 = Instant::now();
        q.mark("a");
        tokio::time::sleep(Duration::from_millis(50)).await;
        q.mark("a");
        let k = q.next().await;
        assert_eq!(k, "a");
        // quiet period restarted by the second mark: 50 + 100 ms
        assert_eq!(t0.elapsed(), Duration::from_millis(150));
        q.done(&k, true);
        assert!(q.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_max_wait_caps_a_noisy_key() {
        let q = Arc::new(WorkQueue::new(cfg()));
        let t0 = Instant::now();
        let q2 = q.clone();
        let h = tokio::spawn(async move {
            let _ = q2.next().await;
            t0.elapsed()
        });
        q.mark("a");
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(60)).await;
            q.mark("a");
        }
        let el = h.await.unwrap_or_default();
        // 1 s since the first event, not 100 ms after the last one
        assert_eq!(el, Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_min_interval_and_in_flight_exclusion() {
        let q = Arc::new(WorkQueue::new(cfg()));
        q.mark("a");
        let k = q.next().await;
        let start = Instant::now();
        // re-marked while in flight: must not be handed out until done
        q.mark("a");
        let q2 = q.clone();
        let h = tokio::spawn(async move { q2.next().await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!h.is_finished());
        q.done(&k, true);
        let k2 = h.await.unwrap_or("none");
        assert_eq!(k2, "a");
        // start-to-start spacing >= 250 ms (already satisfied after 5 s of waiting)
        assert!(start.elapsed() >= Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_min_interval_between_starts() {
        let q = WorkQueue::new(cfg());
        q.mark("a");
        let k = q.next().await;
        let t_start = Instant::now();
        q.done(&k, true);
        q.mark("a");
        let k = q.next().await;
        assert_eq!(k, "a");
        assert_eq!(t_start.elapsed(), Duration::from_millis(250));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_error_backoff_doubles() {
        let q = WorkQueue::new(cfg());
        q.mark("a");
        let k = q.next().await;
        let t = Instant::now();
        q.done(&k, false);
        let k = q.next().await;
        assert_eq!(t.elapsed(), Duration::from_secs(1));
        let t = Instant::now();
        q.done(&k, false);
        let k = q.next().await;
        assert_eq!(t.elapsed(), Duration::from_secs(2));
        q.done(&k, true);
        q.mark("a");
        let t = Instant::now();
        let _ = q.next().await;
        // success cleared the failure counter: only debounce/min-interval apply
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_queue_runs_distinct_keys_concurrently() {
        let q = WorkQueue::new(cfg());
        q.mark("a");
        q.mark("b");
        let a = q.next().await;
        let b = q.next().await;
        assert_ne!(a, b);
        assert_eq!(q.len(), 0);
    }
}
