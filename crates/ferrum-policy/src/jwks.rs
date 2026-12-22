//! JWKS key store with file reload and bounded https fetch (FR-12).
//!
//! Keys only ever come from operator-configured sources. Tokens cannot select a
//! URL (`jku`, `x5u`, `jwk`, `x5c` headers are ignored).

use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use ferrum_model::{JwksConfig, JwtAlgorithm};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::Request;
use hyper_util::rt::TokioIo;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rsa::Rsa;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use openssl::x509::X509;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;

/// Smallest accepted RSA modulus.
const MIN_RSA_BITS: u32 = 2048;
/// Minimum gap between two refresh attempts (also bounds unknown-kid refresh storms).
const MIN_REFRESH_GAP: Duration = Duration::from_secs(10);

/// Why a JWKS could not be loaded. Never contains key material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JwksError {
    Io(String),
    TooLarge,
    Parse(String),
    TooManyKeys,
    DuplicateKid,
    Fetch(String),
    NoSource,
}

impl std::fmt::Display for JwksError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(m) => write!(f, "jwks io error: {m}"),
            Self::TooLarge => write!(f, "jwks exceeds maxBytes"),
            Self::Parse(m) => write!(f, "jwks parse error: {m}"),
            Self::TooManyKeys => write!(f, "jwks exceeds maxKeys"),
            Self::DuplicateKid => write!(f, "jwks contains duplicate kid"),
            Self::Fetch(m) => write!(f, "jwks fetch failed: {m}"),
            Self::NoSource => write!(f, "jwks has no file or url"),
        }
    }
}

impl std::error::Error for JwksError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyFamily {
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

impl KeyFamily {
    fn accepts(self, alg: JwtAlgorithm) -> bool {
        use JwtAlgorithm::*;
        match self {
            Self::Rsa => matches!(alg, RS256 | RS384 | RS512 | PS256 | PS384 | PS512),
            Self::EcP256 => alg == ES256,
            Self::EcP384 => alg == ES384,
            Self::Ed25519 => alg == EdDSA,
        }
    }
}

pub(crate) struct VerifyKey {
    pub(crate) kid: Option<String>,
    pub(crate) alg: Option<JwtAlgorithm>,
    pub(crate) family: KeyFamily,
    pub(crate) key: PKey<Public>,
}

impl std::fmt::Debug for VerifyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyKey")
            .field("kid", &self.kid)
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

/// An immutable, parsed set of public keys.
#[derive(Debug, Default)]
pub struct KeySet {
    keys: Vec<VerifyKey>,
}

impl KeySet {
    /// Parses a JWKS document. Unsupported or unusable keys (unknown `kty`,
    /// `use` other than `sig`, RSA under 2048 bits, malformed) are skipped;
    /// the set as a whole is rejected if it is oversized or has duplicate kids.
    pub fn parse(bytes: &[u8], max_keys: usize, max_bytes: usize) -> Result<Self, JwksError> {
        if bytes.len() > max_bytes {
            return Err(JwksError::TooLarge);
        }
        let doc: Value =
            serde_json::from_slice(bytes).map_err(|_| JwksError::Parse("invalid json".into()))?;
        let arr = doc
            .get("keys")
            .and_then(Value::as_array)
            .ok_or_else(|| JwksError::Parse("missing keys array".into()))?;
        if arr.len() > max_keys {
            return Err(JwksError::TooManyKeys);
        }
        let mut seen = HashSet::new();
        let mut keys = Vec::new();
        for jwk in arr {
            if let Some(kid) = jwk.get("kid").and_then(Value::as_str)
                && !seen.insert(kid.to_owned())
            {
                return Err(JwksError::DuplicateKid);
            }
            if let Some(k) = parse_jwk(jwk) {
                keys.push(k);
            }
        }
        Ok(Self { keys })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Some key can verify a token signed with `alg`.
    pub fn supports(&self, alg: JwtAlgorithm) -> bool {
        self.keys
            .iter()
            .any(|k| k.family.accepts(alg) && k.alg.is_none_or(|a| a == alg))
    }

    /// Finds the key to verify `alg` with. With a `kid` the match must be exact;
    /// without one, only a sole compatible key is used.
    pub(crate) fn select(&self, kid: Option<&str>, alg: JwtAlgorithm) -> Option<&VerifyKey> {
        let compatible = |k: &&VerifyKey| k.family.accepts(alg) && k.alg.is_none_or(|a| a == alg);
        match kid {
            Some(kid) => self
                .keys
                .iter()
                .filter(compatible)
                .find(|k| k.kid.as_deref() == Some(kid)),
            None => {
                let mut it = self.keys.iter().filter(compatible);
                match (it.next(), it.next()) {
                    (Some(k), None) => Some(k),
                    _ => None,
                }
            }
        }
    }
}

fn b64(v: &Value, field: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(v.get(field)?.as_str()?).ok()
}

fn parse_jwk(jwk: &Value) -> Option<VerifyKey> {
    if let Some(u) = jwk.get("use")
        && u.as_str() != Some("sig")
    {
        return None;
    }
    let kid = jwk.get("kid").and_then(Value::as_str).map(str::to_owned);
    let alg = match jwk.get("alg") {
        None => None,
        Some(a) => Some(serde_json::from_value::<JwtAlgorithm>(a.clone()).ok()?),
    };
    let (family, key) = match jwk.get("kty")?.as_str()? {
        "RSA" => {
            let n = BigNum::from_slice(&b64(jwk, "n")?).ok()?;
            let e = BigNum::from_slice(&b64(jwk, "e")?).ok()?;
            let rsa = Rsa::from_public_components(n, e).ok()?;
            let key = PKey::from_rsa(rsa).ok()?;
            if key.bits() < MIN_RSA_BITS {
                return None;
            }
            (KeyFamily::Rsa, key)
        }
        "EC" => {
            let (family, nid, len) = match jwk.get("crv")?.as_str()? {
                "P-256" => (KeyFamily::EcP256, Nid::X9_62_PRIME256V1, 32),
                "P-384" => (KeyFamily::EcP384, Nid::SECP384R1, 48),
                _ => return None,
            };
            let x = b64(jwk, "x")?;
            let y = b64(jwk, "y")?;
            if x.len() != len || y.len() != len {
                return None;
            }
            let x_bn = BigNum::from_slice(&x).ok()?;
            let y_bn = BigNum::from_slice(&y).ok()?;
            let group = EcGroup::from_curve_name(nid).ok()?;
            let ec = EcKey::from_public_key_affine_coordinates(&group, &x_bn, &y_bn).ok()?;
            // Validates the point is on the curve.
            ec.check_key().ok()?;
            (family, PKey::from_ec_key(ec).ok()?)
        }
        "OKP" => {
            if jwk.get("crv")?.as_str()? != "Ed25519" {
                return None;
            }
            let x = b64(jwk, "x")?;
            (
                KeyFamily::Ed25519,
                PKey::public_key_from_raw_bytes(&x, Id::ED25519).ok()?,
            )
        }
        _ => return None,
    };
    Some(VerifyKey {
        kid,
        alg,
        family,
        key,
    })
}

/// Shared JWKS key store. Cheap to read; replaced atomically on refresh.
pub struct JwksStore {
    file: Option<PathBuf>,
    url: Option<String>,
    refresh_interval: Duration,
    fetch_timeout: Duration,
    max_keys: usize,
    max_bytes: usize,
    current: RwLock<Arc<KeySet>>,
    refresh_lock: tokio::sync::Mutex<()>,
    notify: Notify,
    last_error: Mutex<Option<String>>,
    /// Keys not (re)loaded within this long are no longer trusted.
    max_key_age: Option<Duration>,
    /// When the current key set was installed.
    loaded_at: Mutex<Option<Instant>>,
    /// Extra trust anchors for the https fetch (a private CA in front of the IdP).
    trusted_roots: Vec<X509>,
    /// Destination policy for resolved fetch addresses (multi-tenancy, FR-17). `None` = no
    /// restriction (platform-owned routes, v0.3 behaviour).
    address_guard: Option<AddressGuard>,
    /// Test seam: replaces DNS resolution so rebinding answers can be simulated.
    resolver: Option<Resolver>,
}

/// Verdict function for a resolved fetch address: `true` = may connect.
pub type AddressGuard = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;
type Resolver = Arc<dyn Fn(&str, u16) -> Vec<SocketAddr> + Send + Sync>;

impl std::fmt::Debug for JwksStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwksStore")
            .field("keys", &self.current().len())
            .finish_non_exhaustive()
    }
}

impl JwksStore {
    /// Builds a store and loads the file source synchronously, if configured.
    /// A URL-only store starts empty (fail closed) until [`refresh`](Self::refresh)
    /// succeeds. A file that fails to load is an error at construction time.
    pub fn new(cfg: &JwksConfig) -> Result<Self, JwksError> {
        if cfg.file.is_none() && cfg.url.is_none() {
            return Err(JwksError::NoSource);
        }
        let store = Self {
            file: cfg.file.clone(),
            url: cfg.url.clone(),
            refresh_interval: Duration::from_secs(cfg.refresh_interval_secs.max(1)),
            fetch_timeout: Duration::from_millis(cfg.fetch_timeout_ms.max(1)),
            max_keys: cfg.max_keys,
            max_bytes: cfg.max_bytes,
            current: RwLock::new(Arc::new(KeySet::default())),
            refresh_lock: tokio::sync::Mutex::new(()),
            notify: Notify::new(),
            last_error: Mutex::new(None),
            max_key_age: cfg.max_key_age_secs.map(Duration::from_secs),
            loaded_at: Mutex::new(None),
            trusted_roots: Vec::new(),
            address_guard: None,
            resolver: None,
        };
        if store.file.is_some() {
            store.reload_file()?;
        }
        Ok(store)
    }

    /// Store pre-populated from raw JWKS bytes (no source); used by tests and embedders.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, JwksError> {
        let set = KeySet::parse(bytes, 256, 1 << 20)?;
        Ok(Self {
            file: None,
            url: None,
            refresh_interval: Duration::from_secs(300),
            fetch_timeout: Duration::from_secs(2),
            max_keys: 256,
            max_bytes: 1 << 20,
            current: RwLock::new(Arc::new(set)),
            refresh_lock: tokio::sync::Mutex::new(()),
            notify: Notify::new(),
            last_error: Mutex::new(None),
            max_key_age: None,
            loaded_at: Mutex::new(Some(Instant::now())),
            trusted_roots: Vec::new(),
            address_guard: None,
            resolver: None,
        })
    }

    /// Trust these CA certificates (in addition to the system roots) when fetching the URL.
    #[must_use]
    pub fn with_trusted_roots(mut self, roots: Vec<X509>) -> Self {
        self.trusted_roots = roots;
        self
    }

    /// Fail closed unless every address the fetch host resolves to passes `guard`. The host
    /// is resolved once and the connection goes to the checked address (no second lookup),
    /// so a DNS answer that changes between check and connect has no effect.
    #[must_use]
    pub fn with_address_guard(mut self, guard: AddressGuard) -> Self {
        self.address_guard = Some(guard);
        self
    }

    #[cfg(test)]
    fn with_resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Resolve `host` once and return the single address to connect to. Any resolved address
    /// that the guard denies fails the whole fetch with a generic error.
    async fn resolve_checked(&self, host: &str, port: u16) -> Result<SocketAddr, JwksError> {
        let addrs: Vec<SocketAddr> = match &self.resolver {
            Some(resolver) => resolver(host, port),
            None => tokio::net::lookup_host((host, port))
                .await
                .map_err(|_| JwksError::Fetch("dns".into()))?
                .take(16)
                .collect(),
        };
        if let Some(guard) = &self.address_guard
            && addrs.iter().any(|addr| !guard(addr.ip()))
        {
            return Err(JwksError::Fetch("destination not permitted".into()));
        }
        addrs
            .into_iter()
            .next()
            .ok_or_else(|| JwksError::Fetch("dns".into()))
    }

    /// Override the maximum key age (the config value is in whole seconds).
    #[must_use]
    pub fn with_max_key_age(mut self, age: Duration) -> Self {
        self.max_key_age = Some(age);
        self
    }

    /// True once the installed keys are older than `maxKeyAgeSecs`. A store that never
    /// loaded keys is not stale (it is simply empty and rejects everything).
    pub fn is_stale(&self) -> bool {
        let Some(max) = self.max_key_age else {
            return false;
        };
        let loaded = match self.loaded_at.lock() {
            Ok(g) => *g,
            Err(p) => *p.into_inner(),
        };
        loaded.is_some_and(|at| at.elapsed() > max)
    }

    /// Current key snapshot. Stale keys (past `maxKeyAgeSecs`) are not served: the snapshot is
    /// empty, so tokens fail closed, and a refresh is requested.
    pub fn current(&self) -> Arc<KeySet> {
        if self.is_stale() {
            self.request_refresh();
            return Arc::new(KeySet::default());
        }
        match self.current.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    fn install(&self, set: KeySet) {
        let new = Arc::new(set);
        match self.current.write() {
            Ok(mut g) => *g = new,
            Err(p) => *p.into_inner() = new,
        }
        match self.loaded_at.lock() {
            Ok(mut g) => *g = Some(Instant::now()),
            Err(p) => *p.into_inner() = Some(Instant::now()),
        }
    }

    /// Last refresh error text, if the most recent attempt failed.
    pub fn last_error(&self) -> Option<String> {
        match self.last_error.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    /// Remembers the outcome of a refresh and logs it when it changed: a failing source is reported
    /// once per distinct error, not once per attempt.
    fn record(&self, r: &Result<usize, JwksError>) {
        if let Some(line) = self.outcome_change(r) {
            eprintln!("{line}");
        }
    }

    /// The log line of a refresh outcome that differs from the previous one. It names the host or
    /// the file, never key material.
    fn outcome_change(&self, r: &Result<usize, JwksError>) -> Option<String> {
        let new = r.as_ref().err().map(ToString::to_string);
        let old = {
            let mut last = self.last_error.lock().unwrap_or_else(|p| p.into_inner());
            if *last == new {
                return None;
            }
            std::mem::replace(&mut *last, new.clone())
        };
        let source = match (self.url.as_deref().and_then(jwks_url_host), &self.file) {
            (Some(host), _) => host,
            (None, Some(file)) => file.display().to_string(),
            (None, None) => "unknown source".to_owned(),
        };
        Some(match (new, old) {
            (Some(error), _) => format!(
                "ferrum: JWKS refresh from {source} failed: {error}. {}",
                if self.current().is_empty() {
                    "No keys are loaded: every token is rejected."
                } else {
                    "The keys loaded before stay in use (at most maxKeyAgeSecs, when set)."
                }
            ),
            (None, _) => format!("ferrum: JWKS refresh from {source} works again."),
        })
    }

    /// Re-reads the JWKS file (blocking, bounded by `maxBytes`). On failure the
    /// previous key set stays active.
    pub fn reload_file(&self) -> Result<usize, JwksError> {
        let path = self.file.as_ref().ok_or(JwksError::NoSource)?;
        let f = std::fs::File::open(path).map_err(|e| JwksError::Io(e.kind().to_string()))?;
        let mut buf = Vec::new();
        f.take(self.max_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| JwksError::Io(e.kind().to_string()))?;
        let r = KeySet::parse(&buf, self.max_keys, self.max_bytes);
        let r = r.map(|s| {
            let n = s.len();
            self.install(s);
            n
        });
        self.record(&r);
        r
    }

    /// Refreshes from the URL when configured, otherwise from the file. On
    /// failure the previous keys stay active and the error is returned.
    pub async fn refresh(&self) -> Result<usize, JwksError> {
        let _g = self.refresh_lock.lock().await;
        let r = match &self.url {
            Some(url) => self.fetch_url(url).await,
            None => self.reload_file(),
        };
        self.record(&r);
        r
    }

    async fn fetch_url(&self, url: &str) -> Result<usize, JwksError> {
        let target = parse_https_url(url).ok_or_else(|| JwksError::Fetch("bad url".into()))?;
        let max_bytes = self.max_bytes;
        let fut = async {
            let addr = self.resolve_checked(&target.host, target.port).await?;
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|_| JwksError::Fetch("connect".into()))?;
            let mut b = SslConnector::builder(SslMethod::tls_client())
                .map_err(|_| JwksError::Fetch("tls".into()))?;
            b.set_verify(SslVerifyMode::PEER);
            for root in &self.trusted_roots {
                b.cert_store_mut()
                    .add_cert(root.clone())
                    .map_err(|_| JwksError::Fetch("tls".into()))?;
            }
            let ssl = b
                .build()
                .configure()
                .and_then(|c| c.into_ssl(&target.host))
                .map_err(|_| JwksError::Fetch("tls".into()))?;
            let mut tls = tokio_openssl::SslStream::new(ssl, tcp)
                .map_err(|_| JwksError::Fetch("tls".into()))?;
            Pin::new(&mut tls)
                .connect()
                .await
                .map_err(|_| JwksError::Fetch("tls handshake".into()))?;
            fetch_over(tls, &target.authority, &target.path, max_bytes).await
        };
        let body = tokio::time::timeout(self.fetch_timeout, fut)
            .await
            .map_err(|_| JwksError::Fetch("timeout".into()))??;
        let set = KeySet::parse(&body, self.max_keys, self.max_bytes)?;
        let n = set.len();
        self.install(set);
        Ok(n)
    }

    /// Asks the refresher to refresh soon (called on unknown `kid`). Cheap,
    /// idempotent, and rate-limited by the refresher loop.
    pub fn request_refresh(&self) {
        self.notify.notify_one();
    }

    /// Spawns the background refresher: refreshes every `refreshIntervalSecs`
    /// and on [`request_refresh`](Self::request_refresh), never more often than
    /// once per 10 s. Must be called inside a tokio runtime; abort the handle
    /// to stop it. Only useful when a URL is configured or the file may change.
    pub fn spawn_refresher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(me.refresh_interval) => {}
                    () = me.notify.notified() => {}
                }
                let _ = me.refresh().await;
                tokio::time::sleep(MIN_REFRESH_GAP).await;
            }
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct HttpsTarget {
    pub host: String,
    pub port: u16,
    pub authority: String,
    pub path: String,
}

/// Host name of an https JWKS URL (no port, no brackets), for allow-list checks.
pub fn jwks_url_host(url: &str) -> Option<String> {
    parse_https_url(url).map(|target| target.host)
}

/// Parses `https://host[:port]/path`. Rejects userinfo, query and fragment.
pub(crate) fn parse_https_url(url: &str) -> Option<HttpsTarget> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || path.contains(['?', '#'])
        || authority.contains(['?', '#'])
    {
        return None;
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, tail) = r.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if tail.is_empty() => 443,
            None => return None,
        };
        (h.to_owned(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().ok()?),
            None => (authority.to_owned(), 443),
        }
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some(HttpsTarget {
        host,
        port,
        authority: authority.to_owned(),
        path: path.to_owned(),
    })
}

/// Issues `GET path` over an established connection and reads at most
/// `max_bytes` of a 200 response.
pub(crate) async fn fetch_over<S>(
    io: S,
    authority: &str,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, JwksError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|_| JwksError::Fetch("http handshake".into()))?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("host", authority)
        .header("accept", "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|_| JwksError::Fetch("request".into()))?;
    let result = async {
        let resp = sender
            .send_request(req)
            .await
            .map_err(|_| JwksError::Fetch("request failed".into()))?;
        if resp.status() != hyper::StatusCode::OK {
            return Err(JwksError::Fetch(format!(
                "status {}",
                resp.status().as_u16()
            )));
        }
        let limited = Limited::new(resp.into_body(), max_bytes);
        let collected = limited.collect().await.map_err(|_| JwksError::TooLarge)?;
        Ok(collected.to_bytes().to_vec())
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::*;

    #[test]
    fn parse_url_forms() {
        let t = parse_https_url("https://idp.example.com/.well-known/jwks.json").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("idp.example.com", 443));
        assert_eq!(t.path, "/.well-known/jwks.json");
        let t = parse_https_url("https://idp.example.com:8443").unwrap();
        assert_eq!((t.port, t.path.as_str()), (8443, "/"));
        let t = parse_https_url("https://[::1]:9/k").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 9));
        assert!(parse_https_url("http://a/b").is_none());
        assert!(parse_https_url("https://u:p@a/b").is_none());
        assert!(parse_https_url("https://a/b?x=1").is_none());
        assert!(parse_https_url("https://a:0/b").is_none());
        assert!(parse_https_url("https:///b").is_none());
    }

    // FR-12: oversized and malformed key sets are rejected, duplicates fail closed.
    #[test]
    fn keyset_limits() {
        let k = TestKey::rsa();
        let doc = jwks_doc(&[k.jwk(Some("a"))]);
        assert!(KeySet::parse(doc.as_bytes(), 1, 1 << 20).is_ok());
        assert_eq!(
            KeySet::parse(doc.as_bytes(), 1, 10).unwrap_err(),
            JwksError::TooLarge
        );
        let two = jwks_doc(&[k.jwk(Some("a")), k.jwk(Some("b"))]);
        assert_eq!(
            KeySet::parse(two.as_bytes(), 1, 1 << 20).unwrap_err(),
            JwksError::TooManyKeys
        );
        let dup = jwks_doc(&[k.jwk(Some("a")), k.jwk(Some("a"))]);
        assert_eq!(
            KeySet::parse(dup.as_bytes(), 8, 1 << 20).unwrap_err(),
            JwksError::DuplicateKid
        );
        assert!(KeySet::parse(b"{}", 8, 100).is_err());
        assert!(KeySet::parse(b"nope", 8, 100).is_err());
    }

    #[test]
    fn unsupported_keys_skipped() {
        let doc = r#"{"keys":[{"kty":"oct","k":"AAAA","kid":"s"},{"kty":"RSA","use":"enc","n":"AQAB","e":"AQAB"}]}"#;
        let s = KeySet::parse(doc.as_bytes(), 8, 4096).unwrap();
        assert!(s.is_empty());
    }

    #[test]
    fn file_reload_rotates_and_keeps_old_on_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        let k1 = TestKey::ec256();
        std::fs::write(&path, jwks_doc(&[k1.jwk(Some("k1"))])).unwrap();
        let cfg = ferrum_model::JwksConfig {
            file: Some(path.clone()),
            url: None,
            refresh_interval_secs: 300,
            fetch_timeout_ms: 2000,
            max_keys: 8,
            max_bytes: 65536,
            max_key_age_secs: None,
        };
        let store = JwksStore::new(&cfg).unwrap();
        assert!(
            store
                .current()
                .select(Some("k1"), JwtAlgorithm::ES256)
                .is_some()
        );
        let k2 = TestKey::ec256();
        std::fs::write(&path, jwks_doc(&[k2.jwk(Some("k2"))])).unwrap();
        assert_eq!(store.reload_file().unwrap(), 1);
        assert!(
            store
                .current()
                .select(Some("k1"), JwtAlgorithm::ES256)
                .is_none()
        );
        assert!(
            store
                .current()
                .select(Some("k2"), JwtAlgorithm::ES256)
                .is_some()
        );
        std::fs::write(&path, "garbage").unwrap();
        assert!(store.reload_file().is_err());
        assert!(store.last_error().is_some());
        assert!(
            store
                .current()
                .select(Some("k2"), JwtAlgorithm::ES256)
                .is_some()
        );
    }

    // FR-12: an unreachable identity provider is visible in the log, once per distinct outcome.
    #[test]
    fn refresh_outcomes_are_reported_when_they_change() {
        let store = JwksStore::new(&JwksConfig::from_url("https://idp.test/keys")).unwrap();
        let failed = |e: &str| Err(JwksError::Fetch(e.into()));
        assert_eq!(store.outcome_change(&Ok(1)), None, "nothing to report");
        let line = store.outcome_change(&failed("connect")).unwrap();
        assert!(
            line.contains("idp.test") && line.contains("connect"),
            "{line}"
        );
        assert!(line.contains("every token is rejected"), "{line}");
        assert_eq!(store.outcome_change(&failed("connect")), None);
        let keys = jwks_doc(&[TestKey::ec256().jwk(Some("k"))]);
        store.install(KeySet::parse(keys.as_bytes(), 8, 1 << 20).unwrap());
        let line = store.outcome_change(&failed("timeout")).unwrap();
        assert!(line.contains("stay in use"), "{line}");
        let line = store.outcome_change(&Ok(1)).unwrap();
        assert!(line.contains("works again"), "{line}");
        assert_eq!(store.outcome_change(&Ok(1)), None);
    }

    #[test]
    fn select_enforces_family_and_jwk_alg() {
        let rsa = TestKey::rsa();
        let mut j = rsa.jwk(Some("r"));
        j["alg"] = "RS256".into();
        let set = KeySet::parse(jwks_doc(&[j]).as_bytes(), 8, 1 << 20).unwrap();
        assert!(set.select(Some("r"), JwtAlgorithm::RS256).is_some());
        assert!(set.select(Some("r"), JwtAlgorithm::RS512).is_none());
        assert!(set.select(Some("r"), JwtAlgorithm::ES256).is_none());
        // No kid: sole compatible key is used.
        assert!(set.select(None, JwtAlgorithm::RS256).is_some());
    }

    #[tokio::test]
    async fn fetch_over_enforces_size_and_status() {
        use http_body_util::Full;
        use hyper::service::service_fn;
        async fn serve(body: Vec<u8>, status: u16) -> tokio::io::DuplexStream {
            let (client, server) = tokio::io::duplex(1 << 16);
            tokio::spawn(async move {
                let svc = service_fn(move |_req| {
                    let body = body.clone();
                    async move {
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(status)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(server), svc)
                    .await;
            });
            client
        }
        let ok = fetch_over(serve(b"hello".to_vec(), 200).await, "h", "/", 100).await;
        assert_eq!(ok.unwrap(), b"hello");
        let big = fetch_over(serve(vec![b'x'; 5000], 200).await, "h", "/", 100).await;
        assert_eq!(big.unwrap_err(), JwksError::TooLarge);
        let bad = fetch_over(serve(b"x".to_vec(), 500).await, "h", "/", 100).await;
        assert!(matches!(bad.unwrap_err(), JwksError::Fetch(_)));
    }

    #[tokio::test]
    async fn url_store_starts_empty_and_bad_host_fails_closed() {
        let cfg = ferrum_model::JwksConfig {
            file: None,
            url: Some("https://127.0.0.1:1/jwks".into()),
            refresh_interval_secs: 300,
            fetch_timeout_ms: 500,
            max_keys: 8,
            max_bytes: 65536,
            max_key_age_secs: None,
        };
        let store = JwksStore::new(&cfg).unwrap();
        assert!(store.current().is_empty());
        assert!(store.refresh().await.is_err());
        assert!(store.current().is_empty());
    }

    /// Serves `body` as a JWKS over TLS with `cert`/`key` on a random loopback port.
    async fn tls_jwks_server(
        cert: openssl::x509::X509,
        key: openssl::pkey::PKey<openssl::pkey::Private>,
        body: String,
    ) -> u16 {
        use http_body_util::Full;
        use hyper::service::service_fn;
        use openssl::ssl::{Ssl, SslAcceptor};
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let ssl = Ssl::new(acceptor.context()).unwrap();
                let body = body.clone();
                tokio::spawn(async move {
                    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
                    if Pin::new(&mut tls).accept().await.is_err() {
                        return;
                    }
                    let svc = service_fn(move |_req| {
                        let body = body.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                                Bytes::from(body),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });
        port
    }

    fn url_cfg(port: u16) -> ferrum_model::JwksConfig {
        ferrum_model::JwksConfig {
            file: None,
            url: Some(format!("https://127.0.0.1:{port}/jwks.json")),
            refresh_interval_secs: 300,
            fetch_timeout_ms: 3000,
            max_keys: 8,
            max_bytes: 65536,
            max_key_age_secs: None,
        }
    }

    // FR-12 review: the https JWKS fetch works against a real TLS server whose certificate is
    // issued by a CA we trust, and fails closed for an unknown CA or a name mismatch.
    #[tokio::test]
    async fn fr12_review_https_jwks_fetch_verifies_the_server_certificate() {
        let ca = pki::Ca::new("jwks test ca");
        let key = TestKey::ec256();
        let doc = jwks_doc(&[key.jwk(Some("k1"))]);
        let (cert, cert_key) = ca.leaf("localhost", &[("ip", "127.0.0.1")], -60, 3600);
        let port = tls_jwks_server(cert, cert_key, doc.clone()).await;

        let trusted = JwksStore::new(&url_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()]);
        assert_eq!(trusted.refresh().await.unwrap(), 1);
        assert!(
            trusted
                .current()
                .select(Some("k1"), JwtAlgorithm::ES256)
                .is_some()
        );

        // No trust anchor for the issuing CA: handshake fails, no keys installed.
        let untrusted = JwksStore::new(&url_cfg(port)).unwrap();
        assert!(matches!(
            untrusted.refresh().await.unwrap_err(),
            JwksError::Fetch(_)
        ));
        assert!(untrusted.current().is_empty());

        // Right CA, but the certificate does not cover the host we connect to.
        let (wrong, wrong_key) = ca.leaf("other", &[("dns", "other.example")], -60, 3600);
        let port = tls_jwks_server(wrong, wrong_key, doc.clone()).await;
        let mismatch = JwksStore::new(&url_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()]);
        assert!(mismatch.refresh().await.is_err());
        assert!(mismatch.current().is_empty());

        // An expired server certificate is refused too.
        let (old, old_key) = ca.leaf("localhost", &[("ip", "127.0.0.1")], -7200, -3600);
        let port = tls_jwks_server(old, old_key, doc).await;
        let expired = JwksStore::new(&url_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()]);
        assert!(expired.refresh().await.is_err());
    }

    fn host_cfg(port: u16) -> ferrum_model::JwksConfig {
        let mut cfg = url_cfg(port);
        cfg.url = Some(format!("https://jwks.test:{port}/jwks.json"));
        cfg
    }

    // FR-17: a resolved address the guard denies is never connected to, and the error does not
    // reveal the address.
    #[tokio::test]
    async fn fr17_jwks_guard_denied_address_is_never_connected() {
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let counter = accepted.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });
        let store = JwksStore::new(&host_cfg(port))
            .unwrap()
            .with_resolver(Arc::new(move |_, p| {
                vec![SocketAddr::from(([127, 0, 0, 1], p))]
            }))
            .with_address_guard(Arc::new(|ip| !ip.is_loopback()));
        let err = store.refresh().await.unwrap_err();
        assert!(matches!(err, JwksError::Fetch(_)));
        assert!(!err.to_string().contains("127.0.0.1"));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(store.current().is_empty());
    }

    // FR-17: any denied answer among several fails the fetch closed, even when the first is fine.
    #[tokio::test]
    async fn fr17_jwks_guard_denies_when_any_answer_is_denied() {
        let ca = pki::Ca::new("jwks guard ca");
        let key = TestKey::ec256();
        let doc = jwks_doc(&[key.jwk(Some("k1"))]);
        let (cert, cert_key) = ca.leaf(
            "jwks.test",
            &[("dns", "jwks.test"), ("ip", "127.0.0.1")],
            -60,
            3600,
        );
        let port = tls_jwks_server(cert, cert_key, doc).await;
        let store = JwksStore::new(&host_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()])
            .with_resolver(Arc::new(|_, p| {
                vec![
                    SocketAddr::from(([127, 0, 0, 1], p)),
                    SocketAddr::from(([169, 254, 169, 254], p)),
                ]
            }))
            .with_address_guard(Arc::new(
                |ip| !matches!(ip, IpAddr::V4(v4) if v4.is_link_local()),
            ));
        assert!(store.refresh().await.is_err());
        assert!(store.current().is_empty());
    }

    // FR-17 / F-030: DNS rebinding. The host resolves once; the connection goes to the checked
    // address even though a second lookup would have answered with a denied one.
    #[tokio::test]
    async fn f030_jwks_resolves_once_and_connects_to_the_checked_address() {
        let ca = pki::Ca::new("jwks rebind ca");
        let key = TestKey::ec256();
        let doc = jwks_doc(&[key.jwk(Some("k1"))]);
        let (cert, cert_key) = ca.leaf(
            "jwks.test",
            &[("dns", "jwks.test"), ("ip", "127.0.0.1")],
            -60,
            3600,
        );
        let port = tls_jwks_server(cert, cert_key, doc).await;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = calls.clone();
        let guarded = Arc::new(Mutex::new(Vec::<IpAddr>::new()));
        let record = guarded.clone();
        let store = JwksStore::new(&host_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()])
            .with_resolver(Arc::new(move |_, p| {
                if seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    vec![SocketAddr::from(([127, 0, 0, 1], p))]
                } else {
                    vec![SocketAddr::from(([169, 254, 169, 254], p))]
                }
            }))
            .with_address_guard(Arc::new(move |ip| {
                record.lock().unwrap().push(ip);
                ip.is_loopback()
            }));
        assert_eq!(store.refresh().await.unwrap(), 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        // The guard saw exactly the address that was connected to.
        assert_eq!(*guarded.lock().unwrap(), vec![IpAddr::from([127, 0, 0, 1])]);
        // Positive control without a guard: unchanged v0.3 behaviour.
        let plain = JwksStore::new(&url_cfg(port))
            .unwrap()
            .with_trusted_roots(vec![ca.cert.clone()]);
        assert_eq!(plain.refresh().await.unwrap(), 1);
    }

    // FR-17: only https URLs are fetched and redirects are not followed.
    #[tokio::test]
    async fn fr17_jwks_fetch_is_https_only_and_does_not_follow_redirects() {
        assert!(parse_https_url("http://localhost/jwks.json").is_none());
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut server = server;
            let mut buf = [0u8; 1024];
            let _ = server.read(&mut buf).await;
            let _ = server
                .write_all(
                    b"HTTP/1.1 302 Found\r\nlocation: https://169.254.169.254/\r\ncontent-length: 0\r\n\r\n",
                )
                .await;
        });
        let err = fetch_over(client, "h", "/jwks.json", 1024)
            .await
            .unwrap_err();
        assert_eq!(err, JwksError::Fetch("status 302".into()));
    }

    // FR-12 review: keys older than maxKeyAgeSecs stop being served until a refresh succeeds.
    #[test]
    fn fr12_review_max_key_age_fails_closed_until_refreshed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("jwks.json");
        let key = TestKey::ec256();
        std::fs::write(&path, jwks_doc(&[key.jwk(Some("k"))])).unwrap();
        let cfg = ferrum_model::JwksConfig {
            file: Some(path),
            url: None,
            refresh_interval_secs: 300,
            fetch_timeout_ms: 2000,
            max_keys: 8,
            max_bytes: 65536,
            max_key_age_secs: Some(3600),
        };
        let store = JwksStore::new(&cfg)
            .unwrap()
            .with_max_key_age(Duration::from_millis(150));
        assert!(!store.is_stale());
        assert!(
            store
                .current()
                .select(Some("k"), JwtAlgorithm::ES256)
                .is_some()
        );
        std::thread::sleep(Duration::from_millis(250));
        assert!(store.is_stale());
        assert!(store.current().is_empty(), "stale keys must not be served");
        // A successful reload makes the keys trusted again.
        store.reload_file().unwrap();
        assert!(!store.is_stale());
        assert!(
            store
                .current()
                .select(Some("k"), JwtAlgorithm::ES256)
                .is_some()
        );
        // Unlimited age by default.
        let forever = JwksStore::from_bytes(jwks_doc(&[key.jwk(Some("k"))]).as_bytes()).unwrap();
        assert!(!forever.is_stale());
    }

    // FR-12 review: a stale store asks the refresher for a forced refresh and recovers.
    #[tokio::test]
    async fn fr12_review_stale_store_forces_a_refresh() {
        let ca = pki::Ca::new("jwks test ca");
        let key = TestKey::ec256();
        let (cert, cert_key) = ca.leaf("localhost", &[("ip", "127.0.0.1")], -60, 3600);
        let port = tls_jwks_server(cert, cert_key, jwks_doc(&[key.jwk(Some("k"))])).await;
        let store = Arc::new(
            JwksStore::new(&url_cfg(port))
                .unwrap()
                .with_trusted_roots(vec![ca.cert.clone()])
                .with_max_key_age(Duration::from_millis(100)),
        );
        store.refresh().await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(store.current().is_empty());
        // `current()` queued a refresh request; the refresher serves it without waiting for
        // the (300 s) interval.
        let refresher = store.spawn_refresher();
        for _ in 0..100 {
            if !store.current().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        refresher.abort();
        assert!(!store.current().is_empty());
    }

    #[test]
    fn ed25519_jwk_parses() {
        let k = TestKey::ed25519();
        let set = KeySet::parse(jwks_doc(&[k.jwk(Some("e"))]).as_bytes(), 8, 1 << 20).unwrap();
        assert!(set.select(Some("e"), JwtAlgorithm::EdDSA).is_some());
    }
}
