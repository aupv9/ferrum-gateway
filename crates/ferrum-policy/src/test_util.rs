//! Test helpers: keys are generated at test time, nothing is committed.

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ferrum_model::JwtAlgorithm;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use serde_json::{Value, json};

#[derive(Clone)]
pub struct TestKey {
    pub pkey: PKey<Private>,
    pub kind: &'static str,
}

fn shared_rsa() -> &'static PKey<Private> {
    static K: OnceLock<PKey<Private>> = OnceLock::new();
    K.get_or_init(|| PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap())
}

impl TestKey {
    pub fn rsa() -> Self {
        Self {
            pkey: shared_rsa().clone(),
            kind: "rsa",
        }
    }
    pub fn ec256() -> Self {
        let g = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        Self {
            pkey: PKey::from_ec_key(EcKey::generate(&g).unwrap()).unwrap(),
            kind: "p256",
        }
    }
    pub fn ec384() -> Self {
        let g = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
        Self {
            pkey: PKey::from_ec_key(EcKey::generate(&g).unwrap()).unwrap(),
            kind: "p384",
        }
    }
    pub fn ed25519() -> Self {
        Self {
            pkey: PKey::generate_ed25519().unwrap(),
            kind: "ed",
        }
    }

    pub fn jwk(&self, kid: Option<&str>) -> Value {
        let mut v = match self.kind {
            "rsa" => {
                let r = self.pkey.rsa().unwrap();
                json!({"kty":"RSA","n":B64.encode(r.n().to_vec()),"e":B64.encode(r.e().to_vec())})
            }
            "p256" | "p384" => {
                let (crv, len) = if self.kind == "p256" {
                    ("P-256", 32)
                } else {
                    ("P-384", 48)
                };
                let ec = self.pkey.ec_key().unwrap();
                let mut ctx = BigNumContext::new().unwrap();
                let (mut x, mut y) = (
                    openssl::bn::BigNum::new().unwrap(),
                    openssl::bn::BigNum::new().unwrap(),
                );
                ec.public_key()
                    .affine_coordinates(ec.group(), &mut x, &mut y, &mut ctx)
                    .unwrap();
                json!({"kty":"EC","crv":crv,
                    "x":B64.encode(x.to_vec_padded(len).unwrap()),
                    "y":B64.encode(y.to_vec_padded(len).unwrap())})
            }
            _ => {
                let raw = self.pkey.raw_public_key().unwrap();
                json!({"kty":"OKP","crv":"Ed25519","x":B64.encode(raw)})
            }
        };
        if let Some(k) = kid {
            v["kid"] = k.into();
        }
        v
    }

    pub fn sign(&self, alg: JwtAlgorithm, input: &[u8]) -> Vec<u8> {
        use JwtAlgorithm::*;
        let md = match alg {
            RS256 | PS256 | ES256 => MessageDigest::sha256(),
            RS384 | PS384 | ES384 => MessageDigest::sha384(),
            RS512 | PS512 => MessageDigest::sha512(),
            EdDSA => MessageDigest::null(),
            _ => panic!("hmac not signed with TestKey"),
        };
        if alg == EdDSA {
            let mut s = Signer::new_without_digest(&self.pkey).unwrap();
            return s.sign_oneshot_to_vec(input).unwrap();
        }
        let mut s = Signer::new(md, &self.pkey).unwrap();
        if matches!(alg, PS256 | PS384 | PS512) {
            s.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            s.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH).unwrap();
            s.set_rsa_mgf1_md(md).unwrap();
        }
        s.update(input).unwrap();
        let sig = s.sign_to_vec().unwrap();
        if matches!(alg, ES256 | ES384) {
            let len = if alg == ES256 { 32 } else { 48 };
            let e = EcdsaSig::from_der(&sig).unwrap();
            let mut out = e.r().to_vec_padded(len).unwrap();
            out.extend(e.s().to_vec_padded(len).unwrap());
            return out;
        }
        sig
    }
}

pub fn jwks_doc(keys: &[Value]) -> String {
    json!({ "keys": keys }).to_string()
}

pub fn hmac_token(alg_name: &str, header_extra: Value, claims: &Value, secret: &[u8]) -> String {
    let (h, p) = enc_parts(alg_name, header_extra, claims);
    let input = format!("{h}.{p}");
    let md = match alg_name {
        "HS384" => MessageDigest::sha384(),
        "HS512" => MessageDigest::sha512(),
        _ => MessageDigest::sha256(),
    };
    let key = PKey::hmac(secret).unwrap();
    let mut s = Signer::new(md, &key).unwrap();
    s.update(input.as_bytes()).unwrap();
    format!("{input}.{}", B64.encode(s.sign_to_vec().unwrap()))
}

fn enc_parts(alg_name: &str, header_extra: Value, claims: &Value) -> (String, String) {
    let mut header = json!({"alg": alg_name, "typ": "JWT"});
    if let Value::Object(m) = header_extra {
        for (k, v) in m {
            header[k] = v;
        }
    }
    (
        B64.encode(header.to_string()),
        B64.encode(claims.to_string()),
    )
}

pub fn token(key: &TestKey, alg: JwtAlgorithm, header_extra: Value, claims: &Value) -> String {
    let name = serde_json::to_value(alg).unwrap();
    let (h, p) = enc_parts(name.as_str().unwrap(), header_extra, claims);
    let input = format!("{h}.{p}");
    let sig = key.sign(alg, input.as_bytes());
    format!("{input}.{}", B64.encode(sig))
}

/// A throwaway CA plus leaf issuance, for TLS tests.
pub mod pki {
    use openssl::asn1::Asn1Time;
    use openssl::bn::BigNum;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{PKey, Private};
    use openssl::rsa::Rsa;
    use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use openssl::x509::{X509, X509NameBuilder};

    pub struct Ca {
        pub cert: X509,
        key: PKey<Private>,
    }

    fn name(cn: &str) -> openssl::x509::X509Name {
        let mut n = X509NameBuilder::new().unwrap();
        n.append_entry_by_text("CN", cn).unwrap();
        n.build()
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    impl Ca {
        pub fn new(cn: &str) -> Self {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
            b.set_serial_number(&serial).unwrap();
            let n = name(cn);
            b.set_subject_name(&n).unwrap();
            b.set_issuer_name(&n).unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&Asn1Time::from_unix(now() - 3600).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::from_unix(now() + 86_400).unwrap())
                .unwrap();
            b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.sign(&key, MessageDigest::sha256()).unwrap();
            Self {
                cert: b.build(),
                key,
            }
        }

        /// Leaf with `cn` and SAN entries `(kind, value)` where kind is `dns`, `ip`, `uri`
        /// or `email`; valid from `now + not_before` to `now + not_after` seconds.
        pub fn leaf(
            &self,
            cn: &str,
            sans: &[(&str, &str)],
            not_before: i64,
            not_after: i64,
        ) -> (X509, PKey<Private>) {
            let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            let serial = BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap();
            b.set_serial_number(&serial).unwrap();
            b.set_subject_name(&name(cn)).unwrap();
            b.set_issuer_name(self.cert.subject_name()).unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&Asn1Time::from_unix(now() + not_before).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::from_unix(now() + not_after).unwrap())
                .unwrap();
            if !sans.is_empty() {
                let mut san = SubjectAlternativeName::new();
                for (kind, value) in sans {
                    match *kind {
                        "dns" => san.dns(value),
                        "ip" => san.ip(value),
                        "uri" => san.uri(value),
                        _ => san.email(value),
                    };
                }
                let ext = san
                    .build(&b.x509v3_context(Some(&self.cert), None))
                    .unwrap();
                b.append_extension(ext).unwrap();
            }
            b.sign(&self.key, MessageDigest::sha256()).unwrap();
            (b.build(), key)
        }
    }
}
