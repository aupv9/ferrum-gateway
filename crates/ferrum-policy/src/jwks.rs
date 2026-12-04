//! JWKS key store with file reload and bounded https fetch (FR-12).
//!
//! Keys only ever come from operator-configured sources. Tokens cannot select a
//! URL (`jku`, `x5u`, `jwk`, `x5c` headers are ignored).

use std::collections::HashSet;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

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
}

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
        })
    }

    /// Current key snapshot.
    pub fn current(&self) -> Arc<KeySet> {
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
    }

    /// Last refresh error text, if the most recent attempt failed.
    pub fn last_error(&self) -> Option<String> {
        match self.last_error.lock() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    fn record(&self, r: &Result<usize, JwksError>) {
        let v = r.as_ref().err().map(ToString::to_string);
        match self.last_error.lock() {
            Ok(mut g) => *g = v,
            Err(p) => *p.into_inner() = v,
        }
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
            let addr = tokio::net::lookup_host((target.host.as_str(), target.port))
                .await
                .map_err(|_| JwksError::Fetch("dns".into()))?
                .next()
                .ok_or_else(|| JwksError::Fetch("dns".into()))?;
            let tcp = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|_| JwksError::Fetch("connect".into()))?;
            let mut b = SslConnector::builder(SslMethod::tls_client())
                .map_err(|_| JwksError::Fetch("tls".into()))?;
            b.set_verify(SslVerifyMode::PEER);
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
        };
        let store = JwksStore::new(&cfg).unwrap();
        assert!(store.current().is_empty());
        assert!(store.refresh().await.is_err());
        assert!(store.current().is_empty());
    }

    #[test]
    fn ed25519_jwk_parses() {
        let k = TestKey::ed25519();
        let set = KeySet::parse(jwks_doc(&[k.jwk(Some("e"))]).as_bytes(), 8, 1 << 20).unwrap();
        assert!(set.select(Some("e"), JwtAlgorithm::EdDSA).is_some());
    }
}
