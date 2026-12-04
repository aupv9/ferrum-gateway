//! Leadership fencing (FR-16 hardening, ACCEPTANCE section 3 "workers are not fenced").
//!
//! The elector grants a [`Fence`] a validity window every time it acquires or renews the Lease.
//! The window ends `lease_duration - margin` after the *start* of the successful attempt, i.e.
//! strictly before any other replica can judge the Lease expired (they time the record from the
//! moment they observe it, which is after our write). [`FencedApi`] checks the fence before every
//! write and abandons a write that is still in flight when the fence closes, so a replica that
//! lost (or can no longer prove) leadership issues no Secret, status or provisioning write.
//! Reads are not fenced.

use std::sync::{Arc, Mutex};

use tokio::sync::watch;
use tokio::time::Instant;

use crate::api::{ApiError, BoxFut, Kind, KubeApi};

/// Identifies one leadership term. A token from an earlier term is never valid again.
pub type Epoch = u64;

#[derive(Clone, Copy, Debug)]
enum State {
    /// Not leader (initial, revoked or lost).
    Closed,
    /// Leader until the instant (monotonic), unless revoked earlier.
    Until(Instant),
    /// Leader election is disabled: always leader.
    Unconditional,
}

pub struct Fence {
    state: Mutex<(Epoch, State)>,
    tx: watch::Sender<Epoch>,
}

impl Fence {
    /// Closed: no write is allowed until [`Fence::grant`].
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, State::Closed)),
            tx: watch::channel(0).0,
        }
    }

    /// For `--leader-election=false`: always open.
    pub fn unconditional() -> Self {
        Self {
            state: Mutex::new((1, State::Unconditional)),
            tx: watch::channel(1).0,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (Epoch, State)> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Opens (or extends) the current term until `valid_until`. A grant after a revoke or an
    /// expiry starts a new term, so work that began in the old term stays fenced.
    pub fn grant(&self, valid_until: Instant) -> Epoch {
        let mut g = self.lock();
        let still_ours = matches!(g.1, State::Until(t) if t > Instant::now());
        if !still_ours {
            g.0 += 1;
        }
        g.1 = State::Until(valid_until);
        let e = g.0;
        drop(g);
        self.tx.send_replace(e);
        e
    }

    /// Closes the fence (lease taken, renewal deadline passed, shutdown).
    pub fn revoke(&self) {
        let mut g = self.lock();
        if matches!(g.1, State::Unconditional) {
            return;
        }
        g.0 += 1;
        g.1 = State::Closed;
        let e = g.0;
        drop(g);
        self.tx.send_replace(e);
    }

    /// The current term, if we are leader right now.
    pub fn current(&self) -> Result<Epoch, ApiError> {
        let g = self.lock();
        match g.1 {
            State::Unconditional => Ok(g.0),
            State::Until(t) if t > Instant::now() => Ok(g.0),
            _ => Err(ApiError::not_leader()),
        }
    }

    /// True while `epoch` is the current term and still valid.
    pub fn is_valid(&self, epoch: Epoch) -> bool {
        self.current().is_ok_and(|e| e == epoch)
    }

    /// Resolves when `epoch` is no longer valid (revoked, superseded or expired).
    pub async fn lost(&self, epoch: Epoch) {
        let mut rx = self.tx.subscribe();
        loop {
            let deadline = {
                let g = self.lock();
                if g.0 != epoch {
                    return;
                }
                match g.1 {
                    State::Closed => return,
                    State::Until(t) => {
                        if t <= Instant::now() {
                            return;
                        }
                        Some(t)
                    }
                    State::Unconditional => None,
                }
            };
            match deadline {
                Some(t) => {
                    tokio::select! {
                        _ = tokio::time::sleep_until(t) => {}
                        r = rx.changed() => { if r.is_err() { return; } }
                    }
                }
                None => {
                    if rx.changed().await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

impl Default for Fence {
    fn default() -> Self {
        Self::new()
    }
}

/// `KubeApi` whose writes are fenced. Reads go straight through.
pub struct FencedApi {
    inner: Arc<dyn KubeApi>,
    fence: Arc<Fence>,
}

impl FencedApi {
    pub fn new(inner: Arc<dyn KubeApi>, fence: Arc<Fence>) -> Self {
        Self { inner, fence }
    }

    /// Checks the fence, then runs the write, abandoning it if the fence closes meanwhile.
    async fn guard<T>(&self, fut: BoxFut<'_, Result<T, ApiError>>) -> Result<T, ApiError> {
        let epoch = self.fence.current()?;
        tokio::select! {
            biased;
            _ = self.fence.lost(epoch) => Err(ApiError::not_leader()),
            r = fut => r,
        }
    }
}

impl KubeApi for FencedApi {
    fn get<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<Option<serde_json::Value>, ApiError>> {
        self.inner.get(kind, ns, name)
    }

    fn create<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        body: &'a serde_json::Value,
    ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move { self.guard(self.inner.create(kind, ns, body)).await })
    }

    fn replace<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a serde_json::Value,
    ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move { self.guard(self.inner.replace(kind, ns, name, body)).await })
    }

    fn apply<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a serde_json::Value,
    ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move { self.guard(self.inner.apply(kind, ns, name, body)).await })
    }

    fn merge_patch<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        status: bool,
        patch: &'a serde_json::Value,
    ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
        Box::pin(async move {
            self.guard(self.inner.merge_patch(kind, ns, name, status, patch))
                .await
        })
    }

    fn delete<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<(), ApiError>> {
        Box::pin(async move { self.guard(self.inner.delete(kind, ns, name)).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeApi;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Every write hangs forever and is counted when it starts.
    struct HangApi(AtomicUsize);

    impl KubeApi for HangApi {
        fn get<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a str,
        ) -> BoxFut<'a, Result<Option<serde_json::Value>, ApiError>> {
            Box::pin(async { Ok(None) })
        }
        fn create<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a serde_json::Value,
        ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
        fn replace<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a serde_json::Value,
        ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
            Box::pin(std::future::pending())
        }
        fn apply<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a str,
            _: &'a serde_json::Value,
        ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
            Box::pin(std::future::pending())
        }
        fn merge_patch<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a str,
            _: bool,
            _: &'a serde_json::Value,
        ) -> BoxFut<'a, Result<serde_json::Value, ApiError>> {
            Box::pin(std::future::pending())
        }
        fn delete<'a>(
            &'a self,
            _: Kind,
            _: Option<&'a str>,
            _: &'a str,
        ) -> BoxFut<'a, Result<(), ApiError>> {
            Box::pin(std::future::pending())
        }
    }

    fn body() -> serde_json::Value {
        json!({"metadata": {"name": "x"}})
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_closed_fence_issues_no_write() {
        let fake = Arc::new(FakeApi::new());
        let api = FencedApi::new(fake.clone(), Arc::new(Fence::new()));
        let e = api
            .create(Kind::Secret, Some("ns"), &body())
            .await
            .expect_err("must be fenced");
        assert!(e.is_not_leader());
        assert!(
            api.apply(Kind::Service, Some("ns"), "x", &body())
                .await
                .is_err()
        );
        assert!(api.delete(Kind::Service, Some("ns"), "x").await.is_err());
        assert!(
            api.merge_patch(Kind::Gateway, Some("ns"), "x", true, &body())
                .await
                .is_err()
        );
        assert!(
            api.replace(Kind::Secret, Some("ns"), "x", &body())
                .await
                .is_err()
        );
        assert_eq!(fake.calls(), vec![], "nothing may reach the API server");
        // reads are not fenced
        assert!(api.get(Kind::Secret, Some("ns"), "x").await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_open_until_the_window_ends_then_closed_without_renewal() {
        let fake = Arc::new(FakeApi::new());
        let fence = Arc::new(Fence::new());
        let api = FencedApi::new(fake.clone(), fence.clone());
        fence.grant(Instant::now() + Duration::from_secs(12));
        assert!(api.create(Kind::Secret, Some("ns"), &body()).await.is_ok());
        tokio::time::sleep(Duration::from_secs(11)).await;
        assert!(fence.current().is_ok());
        tokio::time::sleep(Duration::from_secs(2)).await;
        // no renewal arrived: the replica can no longer prove leadership
        assert!(fence.current().is_err());
        assert!(
            api.apply(Kind::Service, Some("ns"), "x", &body())
                .await
                .is_err()
        );
        assert_eq!(fake.count("apply", Kind::Service), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_revoke_blocks_further_writes_and_a_regrant_is_a_new_term() {
        let fence = Arc::new(Fence::new());
        let e1 = fence.grant(Instant::now() + Duration::from_secs(12));
        assert_eq!(
            fence.grant(Instant::now() + Duration::from_secs(12)),
            e1,
            "renewal keeps the term"
        );
        fence.revoke();
        assert!(fence.current().is_err());
        let e2 = fence.grant(Instant::now() + Duration::from_secs(12));
        assert_ne!(e1, e2);
        assert!(!fence.is_valid(e1), "work of the old term stays fenced");
        assert!(fence.is_valid(e2));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_in_flight_write_is_cancelled_when_leadership_is_lost() {
        let hang = Arc::new(HangApi(AtomicUsize::new(0)));
        let fence = Arc::new(Fence::new());
        fence.grant(Instant::now() + Duration::from_secs(12));
        let api = Arc::new(FencedApi::new(hang.clone(), fence.clone()));
        let a2 = api.clone();
        let t = tokio::spawn(async move { a2.create(Kind::Secret, Some("ns"), &body()).await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(hang.0.load(Ordering::SeqCst), 1, "the write is in flight");
        fence.revoke();
        let r = t.await.expect("join");
        assert!(r.expect_err("cancelled").is_not_leader());
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_in_flight_write_is_cancelled_when_the_window_expires() {
        let hang = Arc::new(HangApi(AtomicUsize::new(0)));
        let fence = Arc::new(Fence::new());
        fence.grant(Instant::now() + Duration::from_secs(12));
        let api = FencedApi::new(hang, fence);
        let t = Instant::now();
        let r = api.create(Kind::Secret, Some("ns"), &body()).await;
        assert!(r.expect_err("expired").is_not_leader());
        assert_eq!(t.elapsed(), Duration::from_secs(12));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_unconditional_is_always_open() {
        let fake = Arc::new(FakeApi::new());
        let fence = Arc::new(Fence::unconditional());
        let api = FencedApi::new(fake, fence.clone());
        tokio::time::sleep(Duration::from_secs(3600)).await;
        assert!(api.create(Kind::Secret, Some("ns"), &body()).await.is_ok());
        fence.revoke();
        assert!(fence.current().is_ok());
    }
}
