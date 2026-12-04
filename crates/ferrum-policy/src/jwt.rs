//! JWT verification (FR-12): compiled once per route, shared via `Arc`.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferrum_model::{JwtAlgorithm, JwtAuth};
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

use crate::jwks::{JwksError, JwksStore};
use crate::outcome::PolicyOutcome;

/// Hard cap on the compact token size we are willing to parse.
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MIN_HMAC_SECRET_BYTES: usize = 32;

/// Why a request was not authenticated. Messages never contain token content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthError {
    MissingToken,
    Malformed,
    /// `alg` is `none`, unknown, or uses an unsupported header extension (`crit`).
    UnsupportedAlgorithm,
    /// Known algorithm that this route does not allow.
    AlgorithmNotAllowed,
    UnknownKey,
    BadSignature,
    Expired,
    NotYetValid,
    WrongIssuer,
    WrongAudience,
    MissingClaim(String),
}

impl AuthError {
    /// Maps the error to the response the proxy must send.
    ///
    /// Anything that fails to prove authenticity is 401. Once the signature is
    /// valid, a token that is simply not meant for this route (issuer, audience,
    /// required claims) is 403.
    pub fn outcome(&self) -> PolicyOutcome {
        let desc = match self {
            Self::MissingToken => {
                return PolicyOutcome::Unauthorized {
                    www_authenticate: "Bearer realm=\"ferrum\"".into(),
                };
            }
            Self::WrongIssuer | Self::WrongAudience | Self::MissingClaim(_) => {
                return PolicyOutcome::Forbidden;
            }
            Self::Expired => "token expired",
            Self::NotYetValid => "token not yet valid",
            _ => "invalid token",
        };
        PolicyOutcome::Unauthorized {
            www_authenticate: format!(
                "Bearer realm=\"ferrum\", error=\"invalid_token\", error_description=\"{desc}\""
            ),
        }
    }

    /// Short stable label for metrics and logs.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::MissingToken => "missing_token",
            Self::Malformed => "malformed",
            Self::UnsupportedAlgorithm => "unsupported_alg",
            Self::AlgorithmNotAllowed => "alg_not_allowed",
            Self::UnknownKey => "unknown_key",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::WrongIssuer => "wrong_issuer",
            Self::WrongAudience => "wrong_audience",
            Self::MissingClaim(_) => "missing_claim",
        }
    }
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "jwt rejected: {}", self.reason())
    }
}

impl std::error::Error for AuthError {}

/// Failure to compile a verifier from config.
#[derive(Debug)]
pub enum BuildError {
    Jwks(JwksError),
    SecretFile(String),
    SecretTooShort,
    NoKeySource,
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Jwks(e) => write!(f, "{e}"),
            Self::SecretFile(m) => write!(f, "cannot read hmac secret file: {m}"),
            Self::SecretTooShort => write!(f, "hmac secret must be at least 32 bytes"),
            Self::NoKeySource => write!(f, "jwt policy has no key source"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Verified claims.
#[derive(Clone, Debug, PartialEq)]
pub struct Claims {
    pub issuer: String,
    pub subject: Option<String>,
    pub audience: Vec<String>,
    pub exp: i64,
    pub nbf: Option<i64>,
    /// All claims as received.
    pub raw: Map<String, Value>,
}

/// A JWT policy compiled from [`JwtAuth`].
pub struct JwtVerifier {
    issuers: Vec<String>,
    audiences: Vec<String>,
    algorithms: Vec<JwtAlgorithm>,
    clock_skew: i64,
    required_claims: Vec<String>,
    header_name: String,
    prefix: String,
    hmac_secret: Option<Vec<u8>>,
    jwks: Option<Arc<JwksStore>>,
}

impl std::fmt::Debug for JwtVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtVerifier")
            .field("issuers", &self.issuers)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

impl JwtVerifier {
    /// Compiles the policy: reads the HMAC secret file and the JWKS file (if
    /// any). Does not touch the network; a URL-only JWKS starts empty (all
    /// tokens rejected) until [`JwksStore::refresh`] succeeds. Call
    /// `jwks_store().spawn_refresher()` once running inside tokio.
    pub fn from_config(cfg: &JwtAuth) -> Result<Arc<Self>, BuildError> {
        let jwks = match &cfg.jwks {
            Some(j) => Some(Arc::new(JwksStore::new(j).map_err(BuildError::Jwks)?)),
            None => None,
        };
        Self::build(cfg, jwks)
    }

    /// Like [`from_config`](Self::from_config) but with a caller-supplied key store.
    pub fn with_store(cfg: &JwtAuth, store: Arc<JwksStore>) -> Result<Arc<Self>, BuildError> {
        Self::build(cfg, Some(store))
    }

    fn build(cfg: &JwtAuth, jwks: Option<Arc<JwksStore>>) -> Result<Arc<Self>, BuildError> {
        let hmac_secret = match &cfg.hmac_secret_file {
            Some(p) => {
                let mut b =
                    std::fs::read(p).map_err(|e| BuildError::SecretFile(e.kind().to_string()))?;
                while matches!(b.last(), Some(b'\n' | b'\r')) {
                    b.pop();
                }
                if b.len() < MIN_HMAC_SECRET_BYTES {
                    return Err(BuildError::SecretTooShort);
                }
                Some(b)
            }
            None => None,
        };
        let needs_hmac = cfg.algorithms.iter().any(|a| a.is_hmac());
        let needs_jwks = cfg.algorithms.iter().any(|a| !a.is_hmac());
        if (needs_hmac && hmac_secret.is_none()) || (needs_jwks && jwks.is_none()) {
            return Err(BuildError::NoKeySource);
        }
        Ok(Arc::new(Self {
            issuers: cfg.issuers.clone(),
            audiences: cfg.audiences.clone(),
            algorithms: cfg.algorithms.clone(),
            clock_skew: i64::try_from(cfg.clock_skew_secs).unwrap_or(0),
            required_claims: cfg.required_claims.clone(),
            header_name: cfg.token_source.header.to_ascii_lowercase(),
            prefix: cfg.token_source.prefix.clone(),
            hmac_secret,
            jwks,
        }))
    }

    /// The JWKS store, for spawning the refresher or manual reload.
    pub fn jwks_store(&self) -> Option<&Arc<JwksStore>> {
        self.jwks.as_ref()
    }

    /// Lower-case name of the header the token is read from.
    pub fn header_name(&self) -> &str {
        &self.header_name
    }

    /// Extracts the token from the configured header's value (scheme prefix
    /// match is case-insensitive and requires one space).
    pub fn extract_token<'a>(&self, header_value: Option<&'a str>) -> Result<&'a str, AuthError> {
        let v = header_value.ok_or(AuthError::MissingToken)?.trim();
        if v.is_empty() {
            return Err(AuthError::MissingToken);
        }
        if self.prefix.is_empty() {
            return Ok(v);
        }
        let n = self.prefix.len();
        let head = v.get(..n).ok_or(AuthError::Malformed)?;
        if !head.eq_ignore_ascii_case(&self.prefix) || v.as_bytes().get(n) != Some(&b' ') {
            return Err(AuthError::Malformed);
        }
        let t = v[n + 1..].trim_start();
        if t.is_empty() {
            return Err(AuthError::MissingToken);
        }
        Ok(t)
    }

    /// Convenience: extract the token from the header value and verify it.
    pub fn authenticate(
        &self,
        header_value: Option<&str>,
        now_unix: i64,
    ) -> Result<Claims, AuthError> {
        let token = self.extract_token(header_value)?;
        self.verify(token, now_unix)
    }

    /// Verifies a compact JWS at `now_unix` (seconds since epoch).
    pub fn verify(&self, token: &str, now_unix: i64) -> Result<Claims, AuthError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(AuthError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::Malformed);
        };
        let header = decode_json(h)?;
        let payload = decode_json(p)?;
        let sig = URL_SAFE_NO_PAD
            .decode(s)
            .map_err(|_| AuthError::Malformed)?;

        // crit lists extensions we would have to understand; we understand none.
        if header.contains_key("crit") {
            return Err(AuthError::UnsupportedAlgorithm);
        }
        let alg_str = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(AuthError::Malformed)?;
        // `none` (any case) and unknown names do not deserialize.
        let alg: JwtAlgorithm = serde_json::from_value(Value::String(alg_str.to_owned()))
            .map_err(|_| AuthError::UnsupportedAlgorithm)?;
        if !self.algorithms.contains(&alg) {
            return Err(AuthError::AlgorithmNotAllowed);
        }
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(k)) => Some(k.as_str()),
            Some(_) => return Err(AuthError::Malformed),
        };

        let signing_input = &token.as_bytes()[..h.len() + 1 + p.len()];
        if alg.is_hmac() {
            let secret = self.hmac_secret.as_deref().ok_or(AuthError::UnknownKey)?;
            let expected = hmac_sign(alg, secret, signing_input).ok_or(AuthError::BadSignature)?;
            if !bool::from(expected.ct_eq(&sig)) {
                return Err(AuthError::BadSignature);
            }
        } else {
            let store = self.jwks.as_ref().ok_or(AuthError::UnknownKey)?;
            let set = store.current();
            let Some(key) = set.select(kid, alg) else {
                // Possible rotation: nudge the refresher (rate-limited there).
                store.request_refresh();
                return Err(AuthError::UnknownKey);
            };
            if !verify_signature(alg, &key.key, signing_input, &sig) {
                return Err(AuthError::BadSignature);
            }
        }
        self.check_claims(payload, now_unix)
    }

    fn check_claims(&self, payload: Map<String, Value>, now: i64) -> Result<Claims, AuthError> {
        let exp = num(payload.get("exp")).ok_or_else(|| AuthError::MissingClaim("exp".into()))?;
        if now >= exp.saturating_add(self.clock_skew) {
            return Err(AuthError::Expired);
        }
        let nbf = match payload.get("nbf") {
            None => None,
            Some(v) => Some(num(Some(v)).ok_or(AuthError::Malformed)?),
        };
        if let Some(nbf) = nbf
            && now.saturating_add(self.clock_skew) < nbf
        {
            return Err(AuthError::NotYetValid);
        }
        let issuer = match payload.get("iss") {
            Some(Value::String(i)) => i.clone(),
            Some(_) => return Err(AuthError::Malformed),
            None => return Err(AuthError::WrongIssuer),
        };
        if !self.issuers.contains(&issuer) {
            return Err(AuthError::WrongIssuer);
        }
        let audience: Vec<String> = match payload.get("aud") {
            Some(Value::String(a)) => vec![a.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| v.as_str().map(str::to_owned).ok_or(AuthError::Malformed))
                .collect::<Result<_, _>>()?,
            Some(_) => return Err(AuthError::Malformed),
            None => Vec::new(),
        };
        if !audience.iter().any(|a| self.audiences.contains(a)) {
            return Err(AuthError::WrongAudience);
        }
        for c in &self.required_claims {
            if !payload.contains_key(c) {
                return Err(AuthError::MissingClaim(c.clone()));
            }
        }
        let subject = payload
            .get("sub")
            .and_then(Value::as_str)
            .map(str::to_owned);
        Ok(Claims {
            issuer,
            subject,
            audience,
            exp,
            nbf,
            raw: payload,
        })
    }
}

fn num(v: Option<&Value>) -> Option<i64> {
    let n = v?.as_number()?;
    if let Some(i) = n.as_i64() {
        return Some(i);
    }
    let f = n.as_f64()?;
    // NumericDate may be fractional; floor it. Reject non-finite / absurd values.
    if f.is_finite() && f.abs() < 1e15 {
        Some(f.floor() as i64)
    } else {
        None
    }
}

fn decode_json(seg: &str) -> Result<Map<String, Value>, AuthError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(seg)
        .map_err(|_| AuthError::Malformed)?;
    match serde_json::from_slice(&bytes) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(AuthError::Malformed),
    }
}

fn digest(alg: JwtAlgorithm) -> MessageDigest {
    use JwtAlgorithm::*;
    match alg {
        RS256 | PS256 | ES256 | HS256 => MessageDigest::sha256(),
        RS384 | PS384 | ES384 | HS384 => MessageDigest::sha384(),
        RS512 | PS512 | HS512 => MessageDigest::sha512(),
        EdDSA => MessageDigest::null(),
    }
}

fn hmac_sign(alg: JwtAlgorithm, secret: &[u8], input: &[u8]) -> Option<Vec<u8>> {
    let key = PKey::hmac(secret).ok()?;
    let mut s = Signer::new(digest(alg), &key).ok()?;
    s.update(input).ok()?;
    s.sign_to_vec().ok()
}

fn verify_signature(alg: JwtAlgorithm, key: &PKey<Public>, input: &[u8], sig: &[u8]) -> bool {
    verify_inner(alg, key, input, sig).unwrap_or(false)
}

fn verify_inner(
    alg: JwtAlgorithm,
    key: &PKey<Public>,
    input: &[u8],
    sig: &[u8],
) -> Result<bool, openssl::error::ErrorStack> {
    use JwtAlgorithm::*;
    match alg {
        RS256 | RS384 | RS512 => {
            let mut v = Verifier::new(digest(alg), key)?;
            v.set_rsa_padding(Padding::PKCS1)?;
            v.verify_oneshot(sig, input)
        }
        PS256 | PS384 | PS512 => {
            let md = digest(alg);
            let mut v = Verifier::new(md, key)?;
            v.set_rsa_padding(Padding::PKCS1_PSS)?;
            v.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            v.set_rsa_mgf1_md(md)?;
            v.verify_oneshot(sig, input)
        }
        ES256 | ES384 => {
            let half = if alg == ES256 { 32 } else { 48 };
            if sig.len() != half * 2 {
                return Ok(false);
            }
            let r = BigNum::from_slice(&sig[..half])?;
            let s = BigNum::from_slice(&sig[half..])?;
            let der = EcdsaSig::from_private_components(r, s)?.to_der()?;
            let mut v = Verifier::new(digest(alg), key)?;
            v.verify_oneshot(&der, input)
        }
        EdDSA => {
            let mut v = Verifier::new_without_digest(key)?;
            v.verify_oneshot(sig, input)
        }
        HS256 | HS384 | HS512 => Ok(false),
    }
}

#[cfg(test)]
mod tests;
