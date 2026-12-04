//! Hand-rolled Lease leader election (design D10). The controller exits when it loses the Lease.
//!
//! Expiry is judged by local observation (the record did not change for `lease_duration` on our
//! monotonic clock), so clock skew between replicas does not matter and no time parsing is needed.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::time::Instant;

use crate::api::{ApiError, Kind, KubeApi};
use crate::fence::Fence;
use crate::util::Clock;

#[derive(Clone, Debug)]
pub struct LeaderConfig {
    pub namespace: String,
    pub name: String,
    pub identity: String,
    pub lease_duration: Duration,
    pub renew_period: Duration,
    pub retry_period: Duration,
    /// Give up (lost) when renewals keep failing for this long.
    pub renew_deadline: Duration,
}

impl LeaderConfig {
    pub fn new(namespace: String, name: String, identity: String) -> Self {
        Self {
            namespace,
            name,
            identity,
            lease_duration: Duration::from_secs(15),
            renew_period: Duration::from_secs(5),
            retry_period: Duration::from_secs(2),
            renew_deadline: Duration::from_secs(10),
        }
    }
}

struct Observed {
    holder: String,
    renew_time: String,
    rv: String,
    at: Instant,
}

pub struct Elector {
    api: Arc<dyn KubeApi>,
    cfg: LeaderConfig,
    clock: Arc<dyn Clock>,
    observed: Mutex<Option<Observed>>,
    fence: Option<Arc<Fence>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Lost {
    /// Another identity holds the Lease.
    Taken,
    /// Renewals failed past the deadline.
    RenewDeadline,
}

impl Elector {
    pub fn new(api: Arc<dyn KubeApi>, cfg: LeaderConfig, clock: Arc<dyn Clock>) -> Self {
        Self {
            api,
            cfg,
            clock,
            observed: Mutex::new(None),
            fence: None,
        }
    }

    /// Opens `fence` on every successful acquire/renew and closes it as soon as the Lease is
    /// lost, so that writers can be fenced (see `fence.rs`).
    pub fn with_fence(mut self, fence: Arc<Fence>) -> Self {
        self.fence = Some(fence);
        self
    }

    /// A successful attempt that *started* at `started` keeps the fence open until that instant
    /// plus the lease duration minus a safety margin (a fifth): other replicas time the record
    /// from when they observe it, which is later than `started`.
    fn granted(&self, started: Instant) {
        if let Some(f) = &self.fence {
            let margin = self.cfg.lease_duration / 5;
            f.grant(started + self.cfg.lease_duration.saturating_sub(margin));
        }
    }

    fn revoked(&self) {
        if let Some(f) = &self.fence {
            f.revoke();
        }
    }

    fn lease_body(
        &self,
        holder: &str,
        acquire_time: &str,
        transitions: i64,
        rv: Option<&str>,
    ) -> Value {
        let mut meta = json!({"name": self.cfg.name, "namespace": self.cfg.namespace});
        if let Some(rv) = rv {
            meta["resourceVersion"] = json!(rv);
        }
        json!({
            "apiVersion": Kind::Lease.api_version(),
            "kind": "Lease",
            "metadata": meta,
            "spec": {
                "holderIdentity": holder,
                "leaseDurationSeconds": self.cfg.lease_duration.as_secs(),
                "acquireTime": if acquire_time.is_empty() { Value::Null } else { json!(acquire_time) },
                "renewTime": self.clock.now_micro(),
                "leaseTransitions": transitions,
            }
        })
    }

    /// One acquire-or-renew attempt. `Ok(true)` = we hold the Lease after this call.
    pub async fn try_once(&self) -> Result<bool, ApiError> {
        let started = Instant::now();
        let r = self.try_once_inner().await;
        match &r {
            Ok(true) => self.granted(started),
            // Somebody else holds it (or the record is not ours): never write again.
            Ok(false) => self.revoked(),
            // Transient error: the window simply runs out if renewals keep failing.
            Err(_) => {}
        }
        r
    }

    async fn try_once_inner(&self) -> Result<bool, ApiError> {
        let ns = Some(self.cfg.namespace.as_str());
        let cur = self.api.get(Kind::Lease, ns, &self.cfg.name).await?;
        let Some(cur) = cur else {
            let body = self.lease_body(&self.cfg.identity, &self.clock.now_micro(), 0, None);
            return match self.api.create(Kind::Lease, ns, &body).await {
                Ok(_) => Ok(true),
                Err(e) if e.is_conflict() => Ok(false),
                Err(e) => Err(e),
            };
        };
        let holder = cur["spec"]["holderIdentity"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let renew = cur["spec"]["renewTime"].as_str().unwrap_or("").to_string();
        let rv = cur["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let transitions = cur["spec"]["leaseTransitions"].as_i64().unwrap_or(0);
        let acquire = cur["spec"]["acquireTime"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let now = Instant::now();
        let expired = {
            let mut o = self.observed.lock().unwrap_or_else(|p| p.into_inner());
            let changed = !matches!(&*o, Some(x) if x.holder == holder && x.renew_time == renew && x.rv == rv);
            if changed {
                *o = Some(Observed {
                    holder: holder.clone(),
                    renew_time: renew,
                    rv: rv.clone(),
                    at: now,
                });
            }
            holder.is_empty()
                || o.as_ref()
                    .is_some_and(|x| now.duration_since(x.at) >= self.cfg.lease_duration)
        };
        if holder == self.cfg.identity {
            let body = self.lease_body(&holder, &acquire, transitions, Some(&rv));
            self.api
                .replace(Kind::Lease, ns, &self.cfg.name, &body)
                .await?;
            return Ok(true);
        }
        if !expired {
            return Ok(false);
        }
        let body = self.lease_body(
            &self.cfg.identity,
            &self.clock.now_micro(),
            transitions + 1,
            Some(&rv),
        );
        match self
            .api
            .replace(Kind::Lease, ns, &self.cfg.name, &body)
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.is_conflict() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Blocks until this identity holds the Lease.
    pub async fn acquire(&self) {
        loop {
            match self.try_once().await {
                Ok(true) => return,
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "leader election attempt failed"),
            }
            tokio::time::sleep(self.cfg.retry_period).await;
        }
    }

    /// Renews until the Lease is lost.
    pub async fn hold(&self) -> Lost {
        let mut last_ok = Instant::now();
        loop {
            tokio::time::sleep(self.cfg.renew_period).await;
            loop {
                // A request hanging on a half-open connection must not outlive the deadline.
                let attempt = tokio::time::timeout(self.cfg.renew_deadline, self.try_once())
                    .await
                    .unwrap_or_else(|_| {
                        Err(ApiError {
                            code: 0,
                            reason: "Timeout".into(),
                            message: "lease renewal timed out".into(),
                        })
                    });
                match attempt {
                    Ok(true) => {
                        last_ok = Instant::now();
                        break;
                    }
                    Ok(false) => {
                        self.revoked();
                        return Lost::Taken;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "lease renewal failed");
                        if last_ok.elapsed() >= self.cfg.renew_deadline {
                            self.revoked();
                            return Lost::RenewDeadline;
                        }
                        tokio::time::sleep(self.cfg.retry_period).await;
                    }
                }
            }
        }
    }

    /// Best-effort release for a fast failover on graceful shutdown.
    pub async fn release(&self) {
        self.revoked();
        let ns = Some(self.cfg.namespace.as_str());
        if let Ok(Some(cur)) = self.api.get(Kind::Lease, ns, &self.cfg.name).await
            && cur["spec"]["holderIdentity"].as_str() == Some(self.cfg.identity.as_str())
        {
            let rv = cur["metadata"]["resourceVersion"].as_str().unwrap_or("");
            let transitions = cur["spec"]["leaseTransitions"].as_i64().unwrap_or(0);
            let body = self.lease_body("", "", transitions, Some(rv));
            let _ = self
                .api
                .replace(Kind::Lease, ns, &self.cfg.name, &body)
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeApi, FixedClock};

    fn elector(api: &Arc<FakeApi>, id: &str) -> Elector {
        Elector::new(
            api.clone(),
            LeaderConfig::new("ns".into(), "lease".into(), id.into()),
            Arc::new(FixedClock("2026-12-04T10:00:00Z")),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_first_replica_creates_the_lease() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        assert!(matches!(a.try_once().await, Ok(true)));
        let l = api
            .peek(Kind::Lease, Some("ns"), "lease")
            .unwrap_or_default();
        assert_eq!(l["spec"]["holderIdentity"], "a");
        assert_eq!(l["spec"]["leaseDurationSeconds"], 15);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_second_replica_waits_then_takes_over_after_expiry() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        let b = elector(&api, "b");
        assert!(matches!(a.try_once().await, Ok(true)));
        // b observes the record; not expired yet
        assert!(matches!(b.try_once().await, Ok(false)));
        tokio::time::sleep(Duration::from_secs(14)).await;
        assert!(matches!(b.try_once().await, Ok(false)));
        tokio::time::sleep(Duration::from_secs(2)).await;
        // a never renewed: record unchanged for >= 15 s on b's clock
        assert!(matches!(b.try_once().await, Ok(true)));
        let l = api
            .peek(Kind::Lease, Some("ns"), "lease")
            .unwrap_or_default();
        assert_eq!(l["spec"]["holderIdentity"], "b");
        assert_eq!(l["spec"]["leaseTransitions"], 1);
        // a now sees someone else
        assert!(matches!(a.try_once().await, Ok(false)));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_renewal_keeps_the_lease_and_resets_expiry() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        let b = elector(&api, "b");
        assert!(matches!(a.try_once().await, Ok(true)));
        assert!(matches!(b.try_once().await, Ok(false)));
        for _ in 0..4 {
            tokio::time::sleep(Duration::from_secs(8)).await;
            assert!(matches!(a.try_once().await, Ok(true)));
            assert!(matches!(b.try_once().await, Ok(false)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_hold_returns_taken_when_another_holder_appears() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        a.acquire().await;
        let mut l = api
            .peek(Kind::Lease, Some("ns"), "lease")
            .unwrap_or_default();
        l["spec"]["holderIdentity"] = json!("thief");
        api.put(Kind::Lease, Some("ns"), "lease", l);
        assert_eq!(a.hold().await, Lost::Taken);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_hold_gives_up_after_renew_deadline() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        a.acquire().await;
        api.fail_next("get", 1000, ApiError::other("apiserver down"));
        let t = Instant::now();
        assert_eq!(a.hold().await, Lost::RenewDeadline);
        let el = t.elapsed();
        assert!(
            el >= Duration::from_secs(10) && el <= Duration::from_secs(20),
            "{el:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_leader_release_clears_holder() {
        let api = Arc::new(FakeApi::new());
        let a = elector(&api, "a");
        let b = elector(&api, "b");
        a.acquire().await;
        a.release().await;
        // an empty holder is immediately takeable
        assert!(matches!(b.try_once().await, Ok(true)));
    }

    fn fenced(api: &Arc<FakeApi>, id: &str) -> (Arc<Elector>, Arc<Fence>) {
        let fence = Arc::new(Fence::new());
        let e = Arc::new(elector(api, id).with_fence(fence.clone()));
        (e, fence)
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_leader_opens_on_acquire_and_stays_open_while_renewing() {
        let api = Arc::new(FakeApi::new());
        let (a, fence) = fenced(&api, "a");
        assert!(fence.current().is_err(), "closed before acquiring");
        a.acquire().await;
        assert!(fence.current().is_ok());
        let a2 = a.clone();
        let hold = tokio::spawn(async move { a2.hold().await });
        // 60 s of healthy renewals: far past the 12 s window of a single grant
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert!(fence.current().is_ok());
        }
        hold.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_closes_the_moment_another_holder_appears() {
        let api = Arc::new(FakeApi::new());
        let (a, fence) = fenced(&api, "a");
        a.acquire().await;
        let epoch = fence.current().expect("leader");
        let mut l = api
            .peek(Kind::Lease, Some("ns"), "lease")
            .unwrap_or_default();
        l["spec"]["holderIdentity"] = json!("thief");
        api.put(Kind::Lease, Some("ns"), "lease", l);
        assert_eq!(a.hold().await, Lost::Taken);
        assert!(fence.current().is_err());
        assert!(!fence.is_valid(epoch));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_closes_before_a_standby_can_take_over_when_renewals_fail() {
        let api = Arc::new(FakeApi::new());
        let (a, fence) = fenced(&api, "a");
        let b = elector(&api, "b");
        a.acquire().await; // lease record written at t0
        assert!(matches!(b.try_once().await, Ok(false))); // b starts timing the record at t0
        api.fail_next("get", 1000, ApiError::other("apiserver unreachable"));
        let t0 = Instant::now();
        // a keeps failing to renew; the fence must be closed no later than b may acquire (15 s)
        tokio::time::sleep(Duration::from_secs(13)).await;
        assert!(fence.current().is_err(), "window ended at 12 s");
        assert!(t0.elapsed() < Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_release_closes_the_fence() {
        let api = Arc::new(FakeApi::new());
        let (a, fence) = fenced(&api, "a");
        a.acquire().await;
        assert!(fence.current().is_ok());
        a.release().await;
        assert!(fence.current().is_err());
    }
}
