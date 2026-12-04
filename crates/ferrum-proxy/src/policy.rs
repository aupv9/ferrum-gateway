//! Route policies compiled into the immutable snapshot (TDD section 10).

use std::{collections::HashMap, sync::Arc};

use ferrum_model::{HeaderRules, JwtAuth, RateLimit, Route};
use ferrum_policy::{JwksStore, JwtVerifier, RateLimiter};
use http::HeaderValue;

use crate::SetupError;

/// Header rules prepared once; names/values were validated by config validation.
#[derive(Default)]
pub(crate) struct Rules {
    remove: Vec<String>,
    set: Vec<(String, HeaderValue)>,
    add: Vec<(String, HeaderValue)>,
}

impl Rules {
    pub(crate) fn compile(rules: &HeaderRules) -> Result<Self, SetupError> {
        let convert = |entries: &[ferrum_model::HeaderEntry]| {
            entries
                .iter()
                .map(|entry| {
                    HeaderValue::from_str(&entry.value)
                        .map(|value| (entry.name.to_ascii_lowercase(), value))
                        .map_err(|_| -> SetupError { "invalid header value".into() })
                })
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Self {
            remove: rules
                .remove
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .collect(),
            set: convert(&rules.set)?,
            add: convert(&rules.add)?,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.set.is_empty() && self.add.is_empty()
    }

    /// Order: remove, then set (replace), then add (append).
    pub(crate) fn apply_request(&self, header: &mut pingora::http::RequestHeader) {
        for name in &self.remove {
            header.remove_header(name.as_str());
        }
        for (name, value) in &self.set {
            let _ = header.insert_header(name.clone(), value.clone());
        }
        for (name, value) in &self.add {
            let _ = header.append_header(name.clone(), value.clone());
        }
    }

    pub(crate) fn apply_response(&self, header: &mut pingora::http::ResponseHeader) {
        for name in &self.remove {
            header.remove_header(name.as_str());
        }
        for (name, value) in &self.set {
            let _ = header.insert_header(name.clone(), value.clone());
        }
        for (name, value) in &self.add {
            let _ = header.append_header(name.clone(), value.clone());
        }
    }
}

pub(crate) struct RoutePolicy {
    pub jwt: Option<Arc<JwtVerifier>>,
    pub limiter: Option<Arc<RateLimiter>>,
    pub request: Rules,
    pub response: Rules,
    /// `None` keeps the default retry behaviour.
    pub max_extra_attempts: Option<u32>,
    /// `None` keeps the default retry budget.
    pub budget_percent: Option<u32>,
    jwt_config: Option<JwtAuth>,
    limit_config: Option<RateLimit>,
}

impl RoutePolicy {
    fn is_trivial(&self) -> bool {
        self.jwt.is_none()
            && self.limiter.is_none()
            && self.request.is_empty()
            && self.response.is_empty()
            && self.max_extra_attempts.is_none()
            && self.budget_percent.is_none()
    }
}

pub(crate) struct Policies {
    pub routes: HashMap<String, Arc<RoutePolicy>>,
    /// JWKS stores that need a background refresher.
    pub stores: Vec<Arc<JwksStore>>,
}

impl Policies {
    /// Verifiers and limiters are reused from `previous` when their config is unchanged, so
    /// token-bucket state survives a reload. A reused verifier re-reads its JWKS file so key
    /// rotation by file takes effect on reload; a failure rejects the reload.
    pub(crate) fn compile(routes: &[Route], previous: Option<&Self>) -> Result<Self, SetupError> {
        let mut compiled = HashMap::new();
        let mut stores = Vec::new();
        for route in routes {
            let old = previous.and_then(|p| p.routes.get(&route.id));
            let jwt_config = route.auth.as_ref().and_then(|a| a.jwt.clone());
            let jwt = match &jwt_config {
                None => None,
                Some(config) => {
                    let reusable = old
                        .filter(|o| o.jwt_config.as_ref() == Some(config))
                        .and_then(|o| o.jwt.clone());
                    Some(match reusable {
                        Some(verifier) => {
                            if let Some(store) = verifier.jwks_store()
                                && config.jwks.as_ref().is_some_and(|j| j.url.is_none())
                            {
                                store.reload_file().map_err(|error| {
                                    format!("route {}: JWKS reload failed: {error}", route.id)
                                })?;
                            }
                            verifier
                        }
                        None => JwtVerifier::from_config(config)
                            .map_err(|e| format!("route {}: {e}", route.id))?,
                    })
                }
            };
            if let Some(store) = jwt.as_ref().and_then(|v| v.jwks_store()) {
                stores.push(store.clone());
            }
            let limit_config = route.rate_limit.clone();
            let limiter = limit_config.as_ref().map(|config| {
                old.filter(|o| o.limit_config.as_ref() == Some(config))
                    .and_then(|o| o.limiter.clone())
                    .unwrap_or_else(|| RateLimiter::from_config(config))
            });
            let transforms = route.headers.as_ref();
            let policy = RoutePolicy {
                jwt,
                limiter,
                request: transforms
                    .and_then(|t| t.request.as_ref())
                    .map(Rules::compile)
                    .transpose()?
                    .unwrap_or_default(),
                response: transforms
                    .and_then(|t| t.response.as_ref())
                    .map(Rules::compile)
                    .transpose()?
                    .unwrap_or_default(),
                max_extra_attempts: route.retry.as_ref().map(|r| r.max_extra_attempts),
                budget_percent: route.retry.as_ref().map(|r| r.budget_percent),
                jwt_config,
                limit_config,
            };
            if !policy.is_trivial() {
                compiled.insert(route.id.clone(), Arc::new(policy));
            }
        }
        Ok(Self {
            routes: compiled,
            stores,
        })
    }
}

/// Aborts the wrapped task when dropped. Dropping a tokio `JoinHandle` merely detaches the task,
/// so without this, aborting an outer task would leak the inner refresher loop forever.
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Keeps one refresher task per JWKS store alive, restarting them when a reload swaps stores.
pub(crate) struct JwksService {
    stores: tokio::sync::watch::Receiver<Vec<Arc<JwksStore>>>,
}

impl JwksService {
    pub(crate) fn new(stores: tokio::sync::watch::Receiver<Vec<Arc<JwksStore>>>) -> Self {
        Self { stores }
    }
}

#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for JwksService {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let mut updates = self.stores.clone();
        let mut running: Vec<(Arc<JwksStore>, tokio::task::JoinHandle<()>)> = Vec::new();
        loop {
            let wanted = updates.borrow_and_update().clone();
            running.retain(|(store, handle)| {
                let keep = wanted.iter().any(|w| Arc::ptr_eq(w, store));
                if !keep {
                    handle.abort();
                }
                keep
            });
            for store in wanted {
                if running.iter().any(|(s, _)| Arc::ptr_eq(s, &store)) {
                    continue;
                }
                let worker = store.clone();
                // Fetch once immediately so a URL-only store does not fail closed for a full
                // refresh interval, then refresh periodically.
                let handle = tokio::spawn(async move {
                    let _ = worker.refresh().await;
                    let mut periodic = AbortOnDrop(worker.spawn_refresher());
                    let _ = (&mut periodic.0).await;
                });
                running.push((store, handle));
            }
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                changed = updates.changed() => if changed.is_err() { break },
            }
        }
        for (_, handle) in running {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::{RateLimit, RateLimitKey};

    // FR-12: aborting the outer refresher task must stop the inner loop (no leaked refreshers).
    #[tokio::test]
    async fn aborting_outer_task_stops_inner_refresher() {
        let alive = Arc::new(());
        let probe = alive.clone();
        let outer = tokio::spawn(async move {
            let mut inner = AbortOnDrop(tokio::spawn(async move {
                let _held = probe;
                std::future::pending::<()>().await;
            }));
            let _ = (&mut inner.0).await;
        });
        tokio::task::yield_now().await;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(Arc::strong_count(&alive), 2);
        outer.abort();
        for _ in 0..50 {
            if Arc::strong_count(&alive) == 1 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("inner refresher task leaked after outer abort");
    }

    fn limited(rps: u32) -> Route {
        Route {
            id: "r".into(),
            rate_limit: Some(RateLimit {
                requests_per_second: rps,
                burst: 2,
                key: RateLimitKey::Route,
                header: None,
                max_keys: 10,
            }),
            ..Route::default()
        }
    }

    // FR-13: limiter state (token buckets) survives a reload when the route's limit is unchanged.
    #[test]
    fn limiter_is_reused_only_when_config_is_unchanged() {
        let first = Policies::compile(&[limited(5)], None).unwrap();
        let same = Policies::compile(&[limited(5)], Some(&first)).unwrap();
        let changed = Policies::compile(&[limited(6)], Some(&first)).unwrap();
        let get = |p: &Policies| p.routes["r"].limiter.clone().unwrap();
        assert!(Arc::ptr_eq(&get(&first), &get(&same)));
        assert!(!Arc::ptr_eq(&get(&first), &get(&changed)));
    }

    // Header transform order: remove, set, add.
    #[test]
    fn header_rules_apply_in_order() {
        let rules = Rules {
            remove: vec!["x-a".into()],
            set: vec![("x-b".into(), HeaderValue::from_static("new"))],
            add: vec![("x-b".into(), HeaderValue::from_static("extra"))],
        };
        let mut header = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("x-a", "1").unwrap();
        header.insert_header("x-b", "old").unwrap();
        rules.apply_request(&mut header);
        assert!(header.headers.get("x-a").is_none());
        let values: Vec<_> = header.headers.get_all("x-b").iter().collect();
        assert_eq!(values, ["new", "extra"]);
    }
}
