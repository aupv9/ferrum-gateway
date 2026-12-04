//! FR-12 tests. Keys are generated at test time; time is passed explicitly.

use std::sync::Arc;

use ferrum_model::{JwtAlgorithm, JwtAuth, JwtTokenSource};
use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::test_util::*;

const NOW: i64 = 1_800_000_000;

fn auth(algs: &[JwtAlgorithm]) -> JwtAuth {
    JwtAuth {
        issuers: vec!["https://idp.example".into()],
        audiences: vec!["api".into()],
        algorithms: algs.to_vec(),
        jwks: None,
        hmac_secret_file: None,
        clock_skew_secs: 60,
        required_claims: vec![],
        token_source: JwtTokenSource::default(),
        pre_auth_rate_limit: None,
    }
}

fn claims() -> Value {
    json!({"iss":"https://idp.example","aud":"api","sub":"u1","exp":NOW+300,"nbf":NOW-10})
}

fn asym(keys: &[Value], algs: &[JwtAlgorithm]) -> Arc<JwtVerifier> {
    let store = Arc::new(JwksStore::from_bytes(jwks_doc(keys).as_bytes()).unwrap());
    JwtVerifier::with_store(&auth(algs), store).unwrap()
}

fn hmac_verifier(secret: &[u8], algs: &[JwtAlgorithm]) -> (Arc<JwtVerifier>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("secret");
    std::fs::write(&p, secret).unwrap();
    let mut a = auth(algs);
    a.hmac_secret_file = Some(p);
    (JwtVerifier::from_config(&a).unwrap(), dir)
}

#[test]
fn valid_tokens_for_every_algorithm() {
    use JwtAlgorithm::*;
    let rsa = TestKey::rsa();
    let p256 = TestKey::ec256();
    let p384 = TestKey::ec384();
    let ed = TestKey::ed25519();
    let all = [
        RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA,
    ];
    let v = asym(
        &[
            rsa.jwk(Some("r")),
            p256.jwk(Some("p")),
            p384.jwk(Some("q")),
            ed.jwk(Some("e")),
        ],
        &all,
    );
    for (alg, key, kid) in [
        (RS256, &rsa, "r"),
        (RS384, &rsa, "r"),
        (RS512, &rsa, "r"),
        (PS256, &rsa, "r"),
        (PS384, &rsa, "r"),
        (PS512, &rsa, "r"),
        (ES256, &p256, "p"),
        (ES384, &p384, "q"),
        (EdDSA, &ed, "e"),
    ] {
        let t = token(key, alg, json!({"kid": kid}), &claims());
        let c = v.verify(&t, NOW).unwrap_or_else(|e| panic!("{alg:?}: {e}"));
        assert_eq!(c.subject.as_deref(), Some("u1"));
        assert_eq!(c.audience, vec!["api"]);
    }
}

#[test]
fn hmac_ok_and_wrong_secret() {
    let secret = b"0123456789abcdef0123456789abcdef";
    let (v, _d) = hmac_verifier(secret, &[JwtAlgorithm::HS256, JwtAlgorithm::HS512]);
    let t = hmac_token("HS256", json!({}), &claims(), secret);
    assert!(v.verify(&t, NOW).is_ok());
    let t = hmac_token("HS512", json!({}), &claims(), secret);
    assert!(v.verify(&t, NOW).is_ok());
    let t = hmac_token(
        "HS256",
        json!({}),
        &claims(),
        b"ffffffffffffffffffffffffffffffff",
    );
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::BadSignature);
}

#[test]
fn short_hmac_secret_rejected_at_build() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("s");
    std::fs::write(&p, b"short").unwrap();
    let mut a = auth(&[JwtAlgorithm::HS256]);
    a.hmac_secret_file = Some(p);
    assert!(matches!(
        JwtVerifier::from_config(&a),
        Err(BuildError::SecretTooShort)
    ));
}

#[test]
fn wrong_issuer_is_403() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    let mut c = claims();
    c["iss"] = "https://evil.example".into();
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
    let e = v.verify(&t, NOW).unwrap_err();
    assert_eq!(e, AuthError::WrongIssuer);
    assert_eq!(e.outcome(), PolicyOutcome::Forbidden);
}

#[test]
fn wrong_or_missing_audience() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    for aud in [json!("other"), json!(["a", "b"]), json!([])] {
        let mut c = claims();
        c["aud"] = aud;
        let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
        assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::WrongAudience);
    }
    let mut c = claims();
    c.as_object_mut().unwrap().remove("aud");
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::WrongAudience);
    let mut c = claims();
    c["aud"] = json!(["x", "api"]);
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
    assert!(v.verify(&t, NOW).is_ok());
}

#[test]
fn expiry_and_nbf_with_skew() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    let mk = |exp: i64, nbf: Option<i64>| {
        let mut c = claims();
        c["exp"] = exp.into();
        match nbf {
            Some(n) => c["nbf"] = n.into(),
            None => {
                c.as_object_mut().unwrap().remove("nbf");
            }
        }
        token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c)
    };
    // exp: still valid inside the skew window, expired right at exp+skew.
    assert!(v.verify(&mk(NOW - 59, None), NOW).is_ok());
    let e = v.verify(&mk(NOW - 60, None), NOW).unwrap_err();
    assert_eq!(e, AuthError::Expired);
    assert_eq!(e.outcome().status(), 401);
    // nbf: allowed within skew, rejected beyond.
    assert!(v.verify(&mk(NOW + 100, Some(NOW + 60)), NOW).is_ok());
    assert_eq!(
        v.verify(&mk(NOW + 100, Some(NOW + 61)), NOW).unwrap_err(),
        AuthError::NotYetValid
    );
    // exp is mandatory.
    let mut c = claims();
    c.as_object_mut().unwrap().remove("exp");
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
    assert!(matches!(
        v.verify(&t, NOW).unwrap_err(),
        AuthError::MissingClaim(_)
    ));
}

#[test]
fn required_claims_enforced() {
    let k = TestKey::ec256();
    let store = Arc::new(JwksStore::from_bytes(jwks_doc(&[k.jwk(Some("k"))]).as_bytes()).unwrap());
    let mut a = auth(&[JwtAlgorithm::ES256]);
    a.required_claims = vec!["scope".into()];
    let v = JwtVerifier::with_store(&a, store).unwrap();
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &claims());
    assert_eq!(
        v.verify(&t, NOW).unwrap_err(),
        AuthError::MissingClaim("scope".into())
    );
    let mut c = claims();
    c["scope"] = "read".into();
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &c);
    assert!(v.verify(&t, NOW).is_ok());
}

#[test]
fn bad_algorithm_not_allowed_by_route() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::RS256]);
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &claims());
    assert_eq!(
        v.verify(&t, NOW).unwrap_err(),
        AuthError::AlgorithmNotAllowed
    );
}

#[test]
fn alg_none_and_unknown_rejected() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    for alg in ["none", "None", "NONE", "", "HS999", "es256"] {
        let (h, p) = (
            B64URL(json!({"alg": alg, "kid":"k"}).to_string()),
            B64URL(claims().to_string()),
        );
        for sig in ["", "AAAA"] {
            let t = format!("{h}.{p}.{sig}");
            assert_eq!(
                v.verify(&t, NOW).unwrap_err(),
                AuthError::UnsupportedAlgorithm,
                "{alg:?}"
            );
        }
    }
    // Missing alg entirely.
    let t = format!(
        "{}.{}.AAAA",
        B64URL(json!({"kid":"k"}).to_string()),
        B64URL(claims().to_string())
    );
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::Malformed);
}

#[allow(non_snake_case)]
fn B64URL(s: String) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

#[test]
fn bad_signature_and_tampered_payload() {
    let k = TestKey::ec256();
    let other = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    let forged = token(&other, JwtAlgorithm::ES256, json!({"kid":"k"}), &claims());
    assert_eq!(v.verify(&forged, NOW).unwrap_err(), AuthError::BadSignature);
    // Tamper payload of a good token.
    let good = token(&k, JwtAlgorithm::ES256, json!({"kid":"k"}), &claims());
    let mut parts: Vec<&str> = good.split('.').collect();
    let evil = B64URL(json!({"iss":"https://idp.example","aud":"api","exp":NOW+99999}).to_string());
    parts[1] = &evil;
    assert_eq!(
        v.verify(&parts.join("."), NOW).unwrap_err(),
        AuthError::BadSignature
    );
    // Wrong signature length for ES256.
    let t = format!(
        "{}.{}.{}",
        parts[0],
        good.split('.').nth(1).unwrap(),
        "AAAA"
    );
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::BadSignature);
}

#[test]
fn unknown_kid_and_missing_kid() {
    let k = TestKey::ec256();
    let k2 = TestKey::ec256();
    let v = asym(
        &[k.jwk(Some("k")), k2.jwk(Some("k2"))],
        &[JwtAlgorithm::ES256],
    );
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid":"nope"}), &claims());
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::UnknownKey);
    // Ambiguous without kid.
    let t = token(&k, JwtAlgorithm::ES256, json!({}), &claims());
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::UnknownKey);
    // Non-string kid.
    let t = token(&k, JwtAlgorithm::ES256, json!({"kid": 1}), &claims());
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::Malformed);
    // A sole key may be used without kid.
    let v1 = asym(&[k.jwk(None)], &[JwtAlgorithm::ES256]);
    let t = token(&k, JwtAlgorithm::ES256, json!({}), &claims());
    assert!(v1.verify(&t, NOW).is_ok());
}

// Algorithm confusion: an RSA public key must not verify an HS256 token made with its bytes,
// and a route that allows only RS256 must not accept HS256.
#[test]
fn no_algorithm_confusion() {
    let rsa = TestKey::rsa();
    let v = asym(&[rsa.jwk(Some("r"))], &[JwtAlgorithm::RS256]);
    let n = rsa.pkey.rsa().unwrap().n().to_vec();
    let t = hmac_token("HS256", json!({"kid":"r"}), &claims(), &n);
    assert_eq!(
        v.verify(&t, NOW).unwrap_err(),
        AuthError::AlgorithmNotAllowed
    );
    // An EC key can't be used for an RS256 token and vice versa.
    let ec = TestKey::ec256();
    let v2 = asym(&[ec.jwk(Some("e"))], &[JwtAlgorithm::RS256]);
    let t = token(&rsa, JwtAlgorithm::RS256, json!({"kid":"e"}), &claims());
    assert_eq!(v2.verify(&t, NOW).unwrap_err(), AuthError::UnknownKey);
}

#[test]
fn token_header_extensions_ignored_or_rejected() {
    let k = TestKey::ec256();
    let v = asym(&[k.jwk(Some("k"))], &[JwtAlgorithm::ES256]);
    // jku/x5u/jwk are ignored (never fetched): still verified against the configured set only.
    let t = token(
        &k,
        JwtAlgorithm::ES256,
        json!({"kid":"k","jku":"https://evil.example/jwks","x5u":"https://evil.example/c","jwk":{"kty":"EC"}}),
        &claims(),
    );
    assert!(v.verify(&t, NOW).is_ok());
    let evil = TestKey::ec256();
    let t = token(
        &evil,
        JwtAlgorithm::ES256,
        json!({"kid":"k","jwk":evil.jwk(None)}),
        &claims(),
    );
    assert_eq!(v.verify(&t, NOW).unwrap_err(), AuthError::BadSignature);
    // crit is refused.
    let t = token(
        &k,
        JwtAlgorithm::ES256,
        json!({"kid":"k","crit":["x"],"x":1}),
        &claims(),
    );
    assert_eq!(
        v.verify(&t, NOW).unwrap_err(),
        AuthError::UnsupportedAlgorithm
    );
}

// Key rotation: new key appears after a reload, old key is retired.
#[test]
fn key_rotation_via_file_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("jwks.json");
    let old = TestKey::ec256();
    let new = TestKey::ec256();
    std::fs::write(&path, jwks_doc(&[old.jwk(Some("old"))])).unwrap();
    let mut a = auth(&[JwtAlgorithm::ES256]);
    a.jwks = Some(ferrum_model::JwksConfig {
        file: Some(path.clone()),
        url: None,
        refresh_interval_secs: 300,
        fetch_timeout_ms: 2000,
        max_keys: 8,
        max_bytes: 65536,
        max_key_age_secs: None,
    });
    let v = JwtVerifier::from_config(&a).unwrap();
    let t_old = token(&old, JwtAlgorithm::ES256, json!({"kid":"old"}), &claims());
    let t_new = token(&new, JwtAlgorithm::ES256, json!({"kid":"new"}), &claims());
    assert!(v.verify(&t_old, NOW).is_ok());
    assert_eq!(v.verify(&t_new, NOW).unwrap_err(), AuthError::UnknownKey);
    // Overlap period: both keys published.
    std::fs::write(
        &path,
        jwks_doc(&[old.jwk(Some("old")), new.jwk(Some("new"))]),
    )
    .unwrap();
    v.jwks_store().unwrap().reload_file().unwrap();
    assert!(v.verify(&t_old, NOW).is_ok());
    assert!(v.verify(&t_new, NOW).is_ok());
    // Old retired.
    std::fs::write(&path, jwks_doc(&[new.jwk(Some("new"))])).unwrap();
    v.jwks_store().unwrap().reload_file().unwrap();
    assert_eq!(v.verify(&t_old, NOW).unwrap_err(), AuthError::UnknownKey);
    assert!(v.verify(&t_new, NOW).is_ok());
}

#[test]
fn extract_token_rules() {
    let (v, _d) = hmac_verifier(&[b'a'; 32], &[JwtAlgorithm::HS256]);
    assert_eq!(v.extract_token(Some("Bearer abc")).unwrap(), "abc");
    assert_eq!(v.extract_token(Some("bearer   abc")).unwrap(), "abc");
    assert_eq!(v.extract_token(None).unwrap_err(), AuthError::MissingToken);
    assert_eq!(
        v.extract_token(Some("  ")).unwrap_err(),
        AuthError::MissingToken
    );
    assert_eq!(
        v.extract_token(Some("Basic abc")).unwrap_err(),
        AuthError::Malformed
    );
    assert_eq!(
        v.extract_token(Some("Bearerabc")).unwrap_err(),
        AuthError::Malformed
    );
    assert_eq!(
        v.extract_token(Some("Bearer ")).unwrap_err(),
        AuthError::Malformed
    );
    assert_eq!(v.header_name(), "authorization");
    // Non-ASCII at the prefix boundary must not panic.
    assert_eq!(
        v.extract_token(Some("Béarer x")).unwrap_err(),
        AuthError::Malformed
    );
}

#[test]
fn custom_token_source_without_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("s");
    std::fs::write(&p, [b'k'; 32]).unwrap();
    let mut a = auth(&[JwtAlgorithm::HS256]);
    a.hmac_secret_file = Some(p);
    a.token_source = JwtTokenSource {
        header: "X-Token".into(),
        prefix: String::new(),
    };
    let v = JwtVerifier::from_config(&a).unwrap();
    assert_eq!(v.header_name(), "x-token");
    let t = hmac_token("HS256", json!({}), &claims(), &[b'k'; 32]);
    assert!(v.authenticate(Some(&t), NOW).is_ok());
}

#[test]
fn outcomes_carry_www_authenticate() {
    match AuthError::MissingToken.outcome() {
        PolicyOutcome::Unauthorized { www_authenticate } => {
            assert_eq!(www_authenticate, "Bearer realm=\"ferrum\"");
        }
        o => panic!("{o:?}"),
    }
    match AuthError::BadSignature.outcome() {
        PolicyOutcome::Unauthorized { www_authenticate } => {
            assert!(www_authenticate.contains("error=\"invalid_token\""));
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(AuthError::WrongAudience.outcome().status(), 403);
}

#[test]
fn oversized_and_malformed_tokens() {
    let (v, _d) = hmac_verifier(&[b'a'; 32], &[JwtAlgorithm::HS256]);
    assert_eq!(
        v.verify(&"a".repeat(20_000), NOW).unwrap_err(),
        AuthError::Malformed
    );
    for t in [
        "",
        ".",
        "..",
        "a.b",
        "a.b.c.d",
        "!!.!!.!!",
        "e30.e30.",
        "bnVsbA.e30.AA",
    ] {
        assert!(v.verify(t, NOW).is_err(), "{t}");
    }
}

#[test]
fn build_requires_key_source() {
    let a = auth(&[JwtAlgorithm::ES256]);
    assert!(matches!(
        JwtVerifier::from_config(&a),
        Err(BuildError::NoKeySource)
    ));
    let a = auth(&[JwtAlgorithm::HS256]);
    assert!(matches!(
        JwtVerifier::from_config(&a),
        Err(BuildError::NoKeySource)
    ));
}

proptest! {
    // The verifier must never panic on arbitrary input.
    #[test]
    fn verify_never_panics(s in ".{0,300}") {
        let (v, _d) = hmac_verifier(&[b'a'; 32], &[JwtAlgorithm::HS256]);
        let _ = v.verify(&s, NOW);
        let _ = v.extract_token(Some(&s));
    }
}
