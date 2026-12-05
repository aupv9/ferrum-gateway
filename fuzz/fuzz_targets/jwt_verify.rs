//! F-015/FR-12: JWT verification on untrusted tokens, JWKS parsing and token extraction.
//! Records (0x1E separated): 0 = raw token, 1 = JWS header JSON, 2 = payload JSON, 3 = JWKS.
//! Record 1 and 2 are re-encoded and signed with the verifier's HMAC secret so that the claim
//! validation (exp, nbf, iss, aud, required claims) is reached, not just the signature check.
//! Properties: no panic; a verified token has an allowed issuer and a future exp.
#![no_main]
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ferrum_policy::{JwksStore, JwtVerifier};
use libfuzzer_sys::fuzz_target;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef-fuzz";
const NOW: i64 = 1_800_000_000;

fn hs_verifier() -> &'static JwtVerifier_ {
    static V: OnceLock<JwtVerifier_> = OnceLock::new();
    V.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("ferrum-fuzz-jwt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let path = dir.join("hmac.secret");
        std::fs::write(&path, SECRET).expect("secret");
        let cfg = serde_json::from_value(serde_json::json!({
            "issuers": ["iss"], "audiences": ["aud"],
            "algorithms": ["HS256", "HS384", "HS512", "RS256", "ES256", "PS256", "EdDSA"],
            "hmacSecretFile": path, "clockSkewSecs": 30, "requiredClaims": ["sub"]
        }))
        .expect("jwt cfg");
        let store = std::sync::Arc::new(JwksStore::from_bytes(br#"{"keys":[]}"#).expect("empty jwks"));
        JwtVerifier_(JwtVerifier::with_store(&cfg, store).expect("verifier"))
    })
}


struct JwtVerifier_(std::sync::Arc<JwtVerifier>);

fn sign(alg: &str, input: &[u8]) -> Vec<u8> {
    let md = match alg {
        "HS384" => MessageDigest::sha384(),
        "HS512" => MessageDigest::sha512(),
        _ => MessageDigest::sha256(),
    };
    let key = PKey::hmac(SECRET).expect("hmac key");
    let mut signer = Signer::new(md, &key).expect("signer");
    signer.update(input).expect("update");
    signer.sign_to_vec().expect("sign")
}

fuzz_target!(|data: &[u8]| {
    let records = ferrum_fuzz::split_records(data, 4);
    let verifier = &hs_verifier().0;
    let text = |i: usize| String::from_utf8_lossy(records.get(i).copied().unwrap_or_default()).into_owned();

    let _ = verifier.verify(&text(0), NOW);
    let _ = verifier.extract_token(Some(&text(0)));
    let _ = verifier.authenticate(Some(&text(0)), NOW);

    let header = records.get(1).copied().unwrap_or_default();
    let payload = records.get(2).copied().unwrap_or_default();
    let alg = serde_json::from_slice::<serde_json::Value>(header)
        .ok()
        .and_then(|h| h.get("alg").and_then(|a| a.as_str().map(str::to_owned)))
        .unwrap_or_default();
    let signing_input = format!("{}.{}", B64.encode(header), B64.encode(payload));
    let token = format!("{signing_input}.{}", B64.encode(sign(&alg, signing_input.as_bytes())));
    if let Ok(claims) = verifier.verify(&token, NOW) {
        assert_eq!(claims.issuer, "iss");
        assert!(claims.exp.saturating_add(30) > NOW, "an expired token was accepted");
        if let Some(nbf) = claims.nbf {
            assert!(nbf <= NOW + 30, "a not-yet-valid token was accepted");
        }
        assert!(claims.subject.is_some(), "required claim sub missing but token accepted");
    }

    if let Some(jwks) = records.get(3) {
        let _ = ferrum_policy::KeySet::parse(jwks, 16, 1 << 16);
        if let Ok(store) = JwksStore::from_bytes(jwks) {
            let _ = store.current().len();
            // A verifier whose public keys come from the fuzzed JWKS: key selection by kid and
            // algorithm, key import and signature verification of the (unsigned) tokens.
            let cfg = serde_json::from_value(serde_json::json!({
                "issuers": ["iss"], "audiences": ["aud"],
                "algorithms": ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"],
            }))
            .expect("jwks cfg");
            if let Ok(v) = JwtVerifier::with_store(&cfg, std::sync::Arc::new(store)) {
                let _ = v.verify(&text(0), NOW);
                let _ = v.verify(&token, NOW);
            }
        }
    }
});
