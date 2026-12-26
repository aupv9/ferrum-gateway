//! Route policies compiled into the immutable snapshot (TDD section 10).

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use ferrum_model::{HeaderRules, JwksConfig, JwtAuth, RateLimit, Route};
use ferrum_policy::{
    AuthError, Claims, JwksError, JwksStore, JwtVerifier, PolicyOutcome, RateLimiter,
};
use ferrum_tenancy::{CompiledDestination, Verdict};
use http::HeaderValue;

use crate::{SetupError, tenant::TenantSet};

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

/// Why [`RoutePolicy::enforce`] refused a request.
#[derive(Debug)]
pub(crate) enum Rejection {
    /// Token missing or invalid (counted as a policy reject).
    Auth(AuthError),
    /// The per-client pre-auth limit fired before any token was parsed.
    PreAuthLimited(PolicyOutcome),
    /// The route's rate limit fired (after authentication).
    Limited(PolicyOutcome),
}

impl Rejection {
    pub(crate) fn outcome(&self) -> PolicyOutcome {
        match self {
            Self::Auth(error) => error.outcome(),
            Self::PreAuthLimited(outcome) | Self::Limited(outcome) => outcome.clone(),
        }
    }
}

pub(crate) struct RoutePolicy {
    pub jwt: Option<Arc<JwtVerifier>>,
    /// Per-client-IP limiter that runs BEFORE JWT verification (bounds unauthenticated CPU).
    pub pre_auth: Option<Arc<RateLimiter>>,
    pub limiter: Option<Arc<RateLimiter>>,
    pub request: Rules,
    pub response: Rules,
    /// `None` keeps the default retry behaviour.
    pub max_extra_attempts: Option<u32>,
    /// `None` keeps the default retry budget.
    pub budget_percent: Option<u32>,
    /// Retry floor per second (`route.retry.minRetriesPerSecond`); 0 means none.
    pub min_retries_per_second: u32,
    /// Upstream status codes that trigger a retry (`route.retry.codes`).
    pub retry_codes: Box<[u16]>,
    /// Base delay before a retry (`route.retry.backoffMs`); doubles per retry.
    pub retry_backoff: Option<std::time::Duration>,
    jwt_config: Option<JwtAuth>,
    limit_config: Option<RateLimit>,
    /// Destination policy the JWKS fetch of a tenant route is bound to (`None`: platform route).
    jwks_dest: Option<Arc<CompiledDestination>>,
}

impl RoutePolicy {
    /// Policy phases in order: pre-auth rate limit, JWT, route rate limit. The route limiter
    /// may key on a claim of the token that was just verified.
    pub(crate) fn enforce(
        &self,
        headers: &http::HeaderMap,
        client_ip: Option<std::net::IpAddr>,
        now_unix: i64,
    ) -> Result<(), Rejection> {
        if let Some(limiter) = &self.pre_auth {
            let outcome = limiter
                .check_now(&limiter.key_for(client_ip, None))
                .outcome();
            if !outcome.is_allow() {
                return Err(Rejection::PreAuthLimited(outcome));
            }
        }
        let mut claims: Option<Claims> = None;
        if let Some(jwt) = &self.jwt {
            let mut values = headers.get_all(jwt.header_name()).iter();
            let first = values.next();
            if values.next().is_some() {
                return Err(Rejection::Auth(AuthError::Malformed));
            }
            let value = first
                .map(|value| value.to_str().map_err(|_| AuthError::Malformed))
                .transpose()
                .map_err(Rejection::Auth)?;
            claims = Some(jwt.authenticate(value, now_unix).map_err(Rejection::Auth)?);
        }
        if let Some(limiter) = &self.limiter {
            let value = limiter
                .key_header()
                .and_then(|name| headers.get(name))
                .and_then(|value| value.to_str().ok());
            let key = limiter.key_for_claims(client_ip, value, claims.as_ref());
            let outcome = limiter.check_now(&key).outcome();
            if !outcome.is_allow() {
                return Err(Rejection::Limited(outcome));
            }
        }
        Ok(())
    }

    fn is_trivial(&self) -> bool {
        self.jwt.is_none()
            && self.pre_auth.is_none()
            && self.limiter.is_none()
            && self.request.is_empty()
            && self.response.is_empty()
            && self.max_extra_attempts.is_none()
            && self.budget_percent.is_none()
            && self.min_retries_per_second == 0
            && self.retry_codes.is_empty()
            && self.retry_backoff.is_none()
    }
}

/// JWKS stores by source. Routes with the same `jwks` block and the same destination policy (so
/// the same tenant) share one URL store: one HTTPRoute compiles to many routes, which would
/// otherwise each poll the identity provider, and a route added by a reload would reject every
/// token until its own first fetch. File stores are not shared: they are re-read per reload.
#[derive(Default)]
struct SharedStores {
    by_url: HashMap<String, Vec<SharedStore>>,
}

struct SharedStore {
    config: JwksConfig,
    dest: Option<Arc<CompiledDestination>>,
    store: Arc<JwksStore>,
}

impl SharedStores {
    fn from_previous(previous: Option<&Policies>) -> Self {
        let mut shared = Self::default();
        for policy in previous.iter().flat_map(|p| p.routes.values()) {
            let config = policy.jwt_config.as_ref().and_then(|c| c.jwks.as_ref());
            let store = policy.jwt.as_ref().and_then(|v| v.jwks_store());
            if let (Some(config), Some(store)) = (config, store)
                && shared.find(config, policy.jwks_dest.as_ref()).is_none()
            {
                shared.insert(config, policy.jwks_dest.as_ref(), store);
            }
        }
        shared
    }

    fn find(
        &self,
        config: &JwksConfig,
        dest: Option<&Arc<CompiledDestination>>,
    ) -> Option<Arc<JwksStore>> {
        self.by_url
            .get(config.url.as_deref()?)?
            .iter()
            .find(|s| s.config == *config && same_dest(s.dest.as_ref(), dest))
            .map(|s| s.store.clone())
    }

    fn insert(
        &mut self,
        config: &JwksConfig,
        dest: Option<&Arc<CompiledDestination>>,
        store: &Arc<JwksStore>,
    ) {
        if let (None, Some(url)) = (&config.file, &config.url) {
            self.by_url
                .entry(url.clone())
                .or_default()
                .push(SharedStore {
                    config: config.clone(),
                    dest: dest.cloned(),
                    store: store.clone(),
                });
        }
    }

    fn get(
        &mut self,
        config: &JwksConfig,
        dest: Option<&Arc<CompiledDestination>>,
    ) -> Result<Arc<JwksStore>, JwksError> {
        if let Some(store) = self.find(config, dest) {
            return Ok(store);
        }
        let mut store = JwksStore::new(config)?;
        if let Some(dest) = dest.cloned() {
            store =
                store.with_address_guard(Arc::new(move |ip| dest.check_ip(ip) == Verdict::Allowed));
        }
        let store = Arc::new(store);
        self.insert(config, dest, &store);
        Ok(store)
    }
}

/// The same compiled destination policy, or none on both sides.
fn same_dest(a: Option<&Arc<CompiledDestination>>, b: Option<&Arc<CompiledDestination>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

pub(crate) struct Policies {
    pub routes: HashMap<String, Arc<RoutePolicy>>,
    /// JWKS stores that need a background refresher.
    pub stores: Vec<Arc<JwksStore>>,
}

impl Policies {
    /// Verifiers and limiters are reused from `previous` when their config is unchanged, so
    /// token-bucket state survives a reload. A reused verifier re-reads its JWKS file, and a
    /// verifier with an HMAC secret file is always built anew (it holds no other state), so key
    /// rotation by file takes effect on reload; a failure rejects the reload.
    #[cfg(test)]
    pub(crate) fn compile(routes: &[Route], previous: Option<&Self>) -> Result<Self, SetupError> {
        Self::compile_for(routes, None, previous)
    }

    /// [`compile`](Self::compile) with the snapshot's tenant runtimes: JWKS fetches of tenant
    /// routes are bound to the tenant's destination policy.
    pub(crate) fn compile_for(
        routes: &[Route],
        tenants: Option<&TenantSet>,
        previous: Option<&Self>,
    ) -> Result<Self, SetupError> {
        let mut compiled = HashMap::new();
        let mut stores = Vec::new();
        let mut listed = HashSet::new();
        let mut shared = SharedStores::from_previous(previous);
        for route in routes {
            let old = previous.and_then(|p| p.routes.get(&route.id));
            let jwt_config = route.auth.as_ref().and_then(|a| a.jwt.clone());
            // Tenant routes fetch JWKS only from allowed hosts and only to allowed addresses.
            let jwks_dest = match route.tenant.as_deref() {
                None => None,
                Some(tenant) => Some(
                    tenants
                        .and_then(|set| set.get(tenant))
                        .map(|runtime| runtime.dest.clone())
                        .ok_or_else(|| format!("route {}: unknown tenant", route.id))?,
                ),
            };
            let jwt = match &jwt_config {
                None => None,
                Some(config) => {
                    let url_host = config
                        .jwks
                        .as_ref()
                        .and_then(|j| j.url.as_deref())
                        .map(|url| (url, ferrum_policy::jwks_url_host(url)));
                    if let (Some(dest), Some((_, host))) = (&jwks_dest, &url_host)
                        && !host.as_deref().is_some_and(|h| dest.jwks_host_allowed(h))
                    {
                        return Err(format!(
                            "route {}: jwks.url host is not permitted for this tenant",
                            route.id
                        )
                        .into());
                    }
                    let reusable = old
                        .filter(|o| o.jwt_config.as_ref() == Some(config))
                        // The config names the secret file only: equal configs do not mean an
                        // equal secret, and a reused verifier would keep accepting the old one.
                        .filter(|_| config.hmac_secret_file.is_none())
                        .filter(|o| {
                            url_host.is_none()
                                || same_dest(o.jwks_dest.as_ref(), jwks_dest.as_ref())
                        })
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
                        None => match &config.jwks {
                            Some(jwks) => {
                                let store = shared
                                    .get(jwks, jwks_dest.as_ref())
                                    .map_err(|e| format!("route {}: {e}", route.id))?;
                                JwtVerifier::with_store(config, store)
                                    .map_err(|e| format!("route {}: {e}", route.id))?
                            }
                            None => JwtVerifier::from_config(config)
                                .map_err(|e| format!("route {}: {e}", route.id))?,
                        },
                    })
                }
            };
            if let Some(store) = jwt.as_ref().and_then(|v| v.jwks_store())
                && listed.insert(Arc::as_ptr(store))
            {
                stores.push(store.clone());
            }
            let pre_auth = jwt_config
                .as_ref()
                .and_then(|config| config.pre_auth_rate_limit.as_ref())
                .map(|config| {
                    old.filter(|o| {
                        o.jwt_config
                            .as_ref()
                            .and_then(|c| c.pre_auth_rate_limit.as_ref())
                            == Some(config)
                    })
                    .and_then(|o| o.pre_auth.clone())
                    .unwrap_or_else(|| RateLimiter::pre_auth(config))
                });
            let limit_config = route.rate_limit.clone();
            let limiter = limit_config.as_ref().map(|config| {
                old.filter(|o| o.limit_config.as_ref() == Some(config))
                    .and_then(|o| o.limiter.clone())
                    .unwrap_or_else(|| RateLimiter::from_config(config))
            });
            let transforms = route.headers.as_ref();
            let policy = RoutePolicy {
                jwt,
                pre_auth,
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
                min_retries_per_second: route
                    .retry
                    .as_ref()
                    .map_or(0, |r| r.min_retries_per_second),
                retry_codes: route
                    .retry
                    .as_ref()
                    .map(|r| r.codes.clone().into_boxed_slice())
                    .unwrap_or_default(),
                retry_backoff: route
                    .retry
                    .as_ref()
                    .and_then(|r| r.backoff_ms)
                    .map(std::time::Duration::from_millis),
                jwt_config,
                limit_config,
                jwks_dest,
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
pub(crate) mod tests {
    use super::*;
    use ferrum_model::{JwtAuth, RateLimit, RateLimitKey};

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
                claim: None,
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

    fn b64url(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().fold(0u32, |acc, b| (acc << 8) | u32::from(*b))
                << (8 * (3 - chunk.len()));
            for i in 0..=chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }

    pub(crate) fn hs256(secret: &[u8], sub: &str) -> String {
        use pingora::tls::hash::{MessageDigest, hash};
        let header = b64url(br#"{"alg":"HS256","typ":"JWT"}"#);
        let claims = format!(
            r#"{{"iss":"i","aud":"a","sub":"{sub}","exp":{}}}"#,
            4_000_000_000u64
        );
        let input = format!("{header}.{}", b64url(claims.as_bytes()));
        // HMAC-SHA256 (RFC 2104), 64-byte block.
        let mut block = [0u8; 64];
        block[..secret.len()].copy_from_slice(secret);
        let inner: Vec<u8> = block
            .iter()
            .map(|b| b ^ 0x36)
            .chain(input.bytes())
            .collect();
        let inner = hash(MessageDigest::sha256(), &inner).unwrap();
        let outer: Vec<u8> = block
            .iter()
            .map(|b| b ^ 0x5c)
            .chain(inner.iter().copied())
            .collect();
        let mac = hash(MessageDigest::sha256(), &outer).unwrap();
        format!("{input}.{}", b64url(&mac))
    }

    fn jwt_route(dir: &std::path::Path, pre_auth: Option<(u32, u32)>, claim_key: bool) -> Route {
        let secret = dir.join("secret");
        std::fs::write(&secret, [7u8; 40]).unwrap();
        let mut limit = RateLimit {
            requests_per_second: 1,
            burst: 1,
            key: if claim_key {
                RateLimitKey::JwtClaim
            } else {
                RateLimitKey::Header
            },
            header: (!claim_key).then(|| "x-user".to_owned()),
            max_keys: 100,
            claim: claim_key.then(|| "sub".to_owned()),
        };
        limit.max_keys = 100;
        Route {
            id: "j".into(),
            auth: Some(ferrum_model::RouteAuth {
                jwt: Some(JwtAuth {
                    issuers: vec!["i".into()],
                    audiences: vec!["a".into()],
                    algorithms: vec![ferrum_model::JwtAlgorithm::HS256],
                    jwks: None,
                    hmac_secret_file: Some(secret),
                    clock_skew_secs: 0,
                    required_claims: vec![],
                    token_source: ferrum_model::JwtTokenSource::default(),
                    pre_auth_rate_limit: pre_auth.map(|(rps, burst)| {
                        ferrum_model::PreAuthRateLimit {
                            requests_per_second: rps,
                            burst,
                            max_keys: 100,
                        }
                    }),
                }),
            }),
            rate_limit: Some(limit),
            ..Route::default()
        }
    }

    fn request(token: &str, forged: &str) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers.insert("x-user", forged.parse().unwrap());
        headers
    }

    // FR-12/13 review: the pre-auth limiter fires before any token is parsed or verified, so
    // an unauthenticated client cannot burn unlimited CPU on signature checks.
    #[test]
    fn fr13_review_pre_auth_limit_runs_before_jwt_verification() {
        let dir = tempfile::tempdir().unwrap();
        let policies =
            Policies::compile(&[jwt_route(dir.path(), Some((1, 2)), true)], None).unwrap();
        let policy = &policies.routes["j"];
        let ip_a: Option<std::net::IpAddr> = Some("10.0.0.1".parse().unwrap());
        let ip_b: Option<std::net::IpAddr> = Some("10.0.0.2".parse().unwrap());
        let garbage = request("not.a.jwt", "x");
        for _ in 0..2 {
            assert!(matches!(
                policy.enforce(&garbage, ip_a, 1_800_000_000),
                Err(Rejection::Auth(_))
            ));
        }
        assert!(matches!(
            policy.enforce(&garbage, ip_a, 1_800_000_000),
            Err(Rejection::PreAuthLimited(
                PolicyOutcome::TooManyRequests { .. }
            ))
        ));
        // Even a perfectly valid token is refused cheaply once the client is over its budget.
        let valid = request(&hs256(&[7u8; 40], "alice"), "x");
        assert!(matches!(
            policy.enforce(&valid, ip_a, 1_800_000_000),
            Err(Rejection::PreAuthLimited(_))
        ));
        // Other clients are unaffected.
        assert!(policy.enforce(&valid, ip_b, 1_800_000_000).is_ok());
    }

    // FR-12: a secret replaced in place (same path, unchanged config) takes effect on reload and
    // retires the old one, while the rate-limit buckets of the route survive.
    #[test]
    fn fr12_reload_rereads_an_hmac_secret_rotated_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let ip: Option<std::net::IpAddr> = Some("10.0.0.1".parse().unwrap());
        let now = 1_800_000_000;
        let routes = [jwt_route(dir.path(), Some((1, 100)), true)];
        let first = Policies::compile(&routes, None).unwrap();
        let old = request(&hs256(&[7u8; 40], "alice"), "x");
        assert!(first.routes["j"].enforce(&old, ip, now).is_ok());

        std::fs::write(dir.path().join("secret"), [9u8; 40]).unwrap();
        let second = Policies::compile(&routes, Some(&first)).unwrap();
        let policy = &second.routes["j"];
        assert!(matches!(
            policy.enforce(&old, ip, now),
            Err(Rejection::Auth(_))
        ));
        let bob = request(&hs256(&[9u8; 40], "bob"), "x");
        assert!(policy.enforce(&bob, ip, now).is_ok());
        // Alice spent her only token before the reload.
        let alice = request(&hs256(&[9u8; 40], "alice"), "x");
        assert!(matches!(
            policy.enforce(&alice, ip, now),
            Err(Rejection::Limited(_))
        ));
        assert!(Arc::ptr_eq(
            first.routes["j"].pre_auth.as_ref().unwrap(),
            policy.pre_auth.as_ref().unwrap()
        ));

        // An unusable secret rejects the reload instead of keeping the old one silently.
        std::fs::write(dir.path().join("secret"), b"short").unwrap();
        assert!(Policies::compile(&routes, Some(&second)).is_err());
    }

    // Without the optional pre-auth limit the behaviour is unchanged (no limiter compiled).
    #[test]
    fn fr13_review_pre_auth_limit_is_optional() {
        let dir = tempfile::tempdir().unwrap();
        let policies = Policies::compile(&[jwt_route(dir.path(), None, true)], None).unwrap();
        assert!(policies.routes["j"].pre_auth.is_none());
    }

    // FR-13 review: with `key: jwtClaim` the bucket follows the verified `sub`, not a header the
    // client can vary; with `key: header` the same forged-header trick evades the limit.
    #[test]
    fn fr13_review_claim_keyed_bucket_cannot_be_chosen_by_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let ip: Option<std::net::IpAddr> = Some("10.0.0.1".parse().unwrap());
        let alice = hs256(&[7u8; 40], "alice");
        let bob = hs256(&[7u8; 40], "bob");

        let claim = Policies::compile(&[jwt_route(dir.path(), None, true)], None).unwrap();
        let policy = &claim.routes["j"];
        assert!(
            policy
                .enforce(&request(&alice, "one"), ip, 1_800_000_000)
                .is_ok()
        );
        assert!(matches!(
            policy.enforce(&request(&alice, "two"), ip, 1_800_000_000),
            Err(Rejection::Limited(_))
        ));
        assert!(
            policy
                .enforce(&request(&bob, "one"), ip, 1_800_000_000)
                .is_ok()
        );

        // Documented caveat: a header-keyed bucket is attacker-selectable.
        let header = Policies::compile(&[jwt_route(dir.path(), None, false)], None).unwrap();
        let policy = &header.routes["j"];
        assert!(
            policy
                .enforce(&request(&alice, "one"), ip, 1_800_000_000)
                .is_ok()
        );
        assert!(
            policy
                .enforce(&request(&alice, "two"), ip, 1_800_000_000)
                .is_ok()
        );
    }

    // The pre-auth limiter keeps its state across a reload with an unchanged config.
    #[test]
    fn fr13_review_pre_auth_limiter_is_reused_when_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let first = Policies::compile(&[jwt_route(dir.path(), Some((1, 2)), true)], None).unwrap();
        let same =
            Policies::compile(&[jwt_route(dir.path(), Some((1, 2)), true)], Some(&first)).unwrap();
        let changed =
            Policies::compile(&[jwt_route(dir.path(), Some((5, 2)), true)], Some(&first)).unwrap();
        let get = |p: &Policies| p.routes["j"].pre_auth.clone().unwrap();
        assert!(Arc::ptr_eq(&get(&first), &get(&same)));
        assert!(!Arc::ptr_eq(&get(&first), &get(&changed)));
    }

    fn url_route(id: &str, jwks: &JwksConfig) -> Route {
        let jwt = JwtAuth {
            issuers: vec!["i".into()],
            audiences: vec![id.into()],
            algorithms: vec![ferrum_model::JwtAlgorithm::RS256],
            jwks: Some(jwks.clone()),
            hmac_secret_file: None,
            clock_skew_secs: 60,
            required_claims: vec![],
            token_source: Default::default(),
            pre_auth_rate_limit: None,
        };
        Route {
            id: id.into(),
            auth: Some(ferrum_model::RouteAuth { jwt: Some(jwt) }),
            ..Route::default()
        }
    }

    // One HTTPRoute compiles to many routes: they poll the identity provider once, and a route
    // added by a reload starts with the keys that are already there.
    #[test]
    fn fr12_routes_with_the_same_jwks_url_settings_share_one_store() {
        let jwks = JwksConfig::from_url("https://idp.example.com/jwks.json");
        let slower = JwksConfig {
            refresh_interval_secs: 600,
            ..jwks.clone()
        };
        let store = |p: &Policies, id: &str| {
            let jwt = p.routes[id].jwt.clone().unwrap();
            jwt.jwks_store().unwrap().clone()
        };
        let routes = [
            url_route("a", &jwks),
            url_route("b", &jwks),
            url_route("c", &slower),
        ];
        let first = Policies::compile(&routes, None).unwrap();
        assert_eq!(first.stores.len(), 2);
        assert!(Arc::ptr_eq(&store(&first, "a"), &store(&first, "b")));
        assert!(!Arc::ptr_eq(&store(&first, "a"), &store(&first, "c")));

        let mut changed = url_route("a", &jwks);
        let jwt = changed.auth.as_mut().and_then(|a| a.jwt.as_mut()).unwrap();
        jwt.issuers = vec!["other".into()];
        let next = Policies::compile(&[changed, url_route("new", &jwks)], Some(&first)).unwrap();
        assert_eq!(next.stores.len(), 1);
        for id in ["a", "new"] {
            assert!(Arc::ptr_eq(&store(&first, "a"), &store(&next, id)), "{id}");
        }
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
