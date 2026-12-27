//! Tenant asset files: what an upload may be, and how a certificate and its key are replaced
//! together although they arrive in two requests.
//!
//! An upload that does not match the other half of a served certificate waits next to the
//! assets (`.pending-<name>`, never listed as an asset) while the old pair stays in service. The
//! upload that completes the new pair puts both files in place in one revision.

use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};

use ferrum_config::sha256_hex;
use ferrum_model::TenantSlice;
use openssl::{
    pkey::{PKey, Private},
    x509::X509,
};
use serde::Serialize;

use crate::tenants::MAX_ASSET_BYTES;

/// Bounds of an HMAC secret, those of `hmacSecretFile`.
const SECRET_BYTES: std::ops::RangeInclusive<usize> = 32..=4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AssetKind {
    Certificate,
    PrivateKey,
    /// JSON Web Key Set (`auth.jwt.jwks.file`).
    Jwks,
    /// Shared secret (`auth.jwt.hmacSecretFile`).
    Secret,
}

fn certificates(bytes: &[u8]) -> Option<Vec<X509>> {
    X509::stack_from_pem(bytes).ok().filter(|c| !c.is_empty())
}

/// Never asks for a passphrase: an encrypted key is not usable.
fn private_key(bytes: &[u8]) -> Option<PKey<Private>> {
    PKey::private_key_from_pem_callback(bytes, |_| Ok(0)).ok()
}

pub(crate) fn classify(bytes: &[u8]) -> Result<AssetKind, &'static str> {
    if certificates(bytes).is_some() {
        return Ok(AssetKind::Certificate);
    }
    if private_key(bytes).is_some() {
        return Ok(AssetKind::PrivateKey);
    }
    // Damaged PEM or JSON must not pass as an arbitrary secret.
    if bytes.windows(10).any(|w| w == b"-----BEGIN") {
        return Err("expected a PEM certificate or an unencrypted PEM private key");
    }
    if let Ok(value @ (serde_json::Value::Object(_) | serde_json::Value::Array(_))) =
        serde_json::from_slice(bytes)
    {
        let keys = value.get("keys").and_then(|k| k.as_array());
        return match keys {
            Some(keys) if !keys.is_empty() => Ok(AssetKind::Jwks),
            _ => Err("expected a JSON Web Key Set with a non-empty \"keys\" array"),
        };
    }
    if bytes.len() <= *SECRET_BYTES.end() && SECRET_BYTES.contains(&bytes.trim_ascii().len()) {
        return Ok(AssetKind::Secret);
    }
    Err(
        "assets are PEM certificates, unencrypted PEM private keys, JSON Web Key Sets or HMAC \
         secrets of 32 to 4096 bytes",
    )
}

/// Digest for answers and the audit trail. `None` for a shared secret, and for anything that may
/// be one: the digest of a weak secret is enough to guess it offline.
pub(crate) fn public_digest(bytes: &[u8]) -> Option<String> {
    match classify(bytes) {
        Ok(AssetKind::Secret) | Err(_) => None,
        Ok(_) => Some(sha256_hex(bytes)),
    }
}

pub(crate) fn pending_name(name: &str) -> String {
    format!(".pending-{name}")
}

pub(crate) fn read(dir: &Path, name: &str) -> Option<Vec<u8>> {
    let path: PathBuf = dir.join(name);
    if !std::fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_ASSET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() <= MAX_ASSET_BYTES).then_some(bytes)
}

fn asset_name(path: &Path) -> String {
    let text = path.to_string_lossy();
    text.strip_prefix("./").unwrap_or(&text).to_owned()
}

/// A certificate of the slice, by the names of its two assets.
pub(crate) struct Pair {
    id: String,
    cert: String,
    key: String,
    served: bool,
}

/// The certificates of `slice`; `excluded` tells which of them are not served now.
pub(crate) fn pairs_of(slice: &TenantSlice, excluded: impl Fn(&str) -> bool) -> Vec<Pair> {
    slice
        .certificates
        .iter()
        .map(|c| Pair {
            id: c.id.clone(),
            cert: asset_name(&c.cert_file),
            key: asset_name(&c.key_file),
            served: !excluded(&c.id),
        })
        .collect()
}

/// What to do with an upload.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// Put these files in place together.
    Replace(BTreeMap<String, Vec<u8>>),
    /// Keep it until the other half arrives; the message says for which certificate.
    Wait(String),
    Refuse(String),
}

fn fits(cert: &[u8], key: &[u8]) -> bool {
    let (Some(chain), Some(key)) = (certificates(cert), private_key(key)) else {
        return false;
    };
    chain[0]
        .public_key()
        .is_ok_and(|public| public.public_eq(&key))
}

pub(crate) fn plan(dir: &Path, name: &str, bytes: &[u8], pairs: &[Pair]) -> Plan {
    for pair in pairs {
        if pair.cert == name && certificates(bytes).is_none() {
            return Plan::Refuse(format!("certificate {} needs a PEM certificate", pair.id));
        }
        if pair.key == name && private_key(bytes).is_none() {
            return Plan::Refuse(format!(
                "certificate {} needs an unencrypted PEM private key",
                pair.id
            ));
        }
    }
    let mut files = BTreeMap::from([(name.to_owned(), bytes.to_vec())]);
    // One key may serve several certificates, so a file taken from the waiting ones can bring
    // in another pair. Every round adds a file, which bounds the loop.
    loop {
        let mut added = false;
        for pair in pairs {
            let (has_cert, has_key) = (
                files.contains_key(&pair.cert),
                files.contains_key(&pair.key),
            );
            if !has_cert && !has_key {
                continue;
            }
            let current = |name: &str| files.get(name).cloned().or_else(|| read(dir, name));
            if let (Some(cert), Some(key)) = (current(&pair.cert), current(&pair.key))
                && fits(&cert, &key)
            {
                continue;
            }
            let other = if has_cert { &pair.key } else { &pair.cert };
            if !(has_cert && has_key)
                && let Some(waiting) = read(dir, &pending_name(other))
            {
                files.insert(other.clone(), waiting);
                added = true;
            } else if pair.served {
                return Plan::Wait(format!(
                    "certificate {} is still served with the previous files: {name} does not \
                     match {}; upload the other half to replace both",
                    pair.id,
                    if pair.cert == name {
                        &pair.key
                    } else {
                        &pair.cert
                    },
                ));
            }
        }
        if !added {
            return Plan::Replace(files);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{asn1::Asn1Time, ec, hash::MessageDigest, nid::Nid};

    fn credentials() -> (Vec<u8>, Vec<u8>) {
        let group = ec::EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(ec::EcKey::generate(&group).unwrap()).unwrap();
        (certificate(&key), key.private_key_to_pem_pkcs8().unwrap())
    }

    fn certificate(key: &PKey<Private>) -> Vec<u8> {
        let mut b = X509::builder().unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        b.sign(key, MessageDigest::sha256()).unwrap();
        b.build().to_pem().unwrap()
    }

    fn pair(id: &str, cert: &str, key: &str, served: bool) -> Pair {
        Pair {
            id: id.into(),
            cert: cert.into(),
            key: key.into(),
            served,
        }
    }

    fn names(plan: &Plan) -> Vec<&str> {
        match plan {
            Plan::Replace(files) => files.keys().map(String::as_str).collect(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn fr17_asset_kinds_are_told_apart() {
        let (cert, key) = credentials();
        assert_eq!(classify(&cert), Ok(AssetKind::Certificate));
        assert_eq!(classify(&key), Ok(AssetKind::PrivateKey));
        assert_eq!(
            classify(br#"{"keys":[{"kty":"RSA"}]}"#),
            Ok(AssetKind::Jwks)
        );
        assert_eq!(classify(&[b's'; 32]), Ok(AssetKind::Secret));
        assert_eq!(classify(&[b's'; 4096]), Ok(AssetKind::Secret));
        for bad in [
            &b"not a pem"[..],
            &[b's'; 31],
            &[b's'; 4097],
            &[b' '; 64],
            &cert[..cert.len() / 2],
            br#"{"keys": []}"#,
            br#"{"this is": "some other JSON document"}"#,
        ] {
            assert!(classify(bad).is_err(), "{}", String::from_utf8_lossy(bad));
            assert_eq!(public_digest(bad), None);
        }
        assert_eq!(public_digest(&[b's'; 32]), None);
        assert!(public_digest(&cert).is_some());
    }

    #[test]
    fn fr17_a_new_pair_replaces_the_served_one_only_when_complete() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes);
        let ((old_cert, old_key), (cert, key)) = (credentials(), credentials());
        write("a.pem", &old_cert).unwrap();
        write("a.key", &old_key).unwrap();
        let pairs = [pair("a", "a.pem", "a.key", true)];
        // Either order works.
        for (first, second) in [
            (("a.pem", &cert), ("a.key", &key)),
            (("a.key", &key), ("a.pem", &cert)),
        ] {
            let waiting = plan(dir.path(), first.0, first.1, &pairs);
            assert!(matches!(waiting, Plan::Wait(_)), "{waiting:?}");
            write(&pending_name(first.0), first.1).unwrap();
            let done = plan(dir.path(), second.0, second.1, &pairs);
            assert_eq!(names(&done), ["a.key", "a.pem"]);
            std::fs::remove_file(dir.path().join(pending_name(first.0))).unwrap();
        }
        // The same key with a renewed certificate needs no second upload.
        let renewed = certificate(&private_key(&old_key).unwrap());
        assert_eq!(
            names(&plan(dir.path(), "a.pem", &renewed, &pairs)),
            ["a.pem"]
        );
        // Nothing to protect when the pair is not served, nor when nothing refers to the file.
        let broken = [pair("a", "a.pem", "a.key", false)];
        assert_eq!(names(&plan(dir.path(), "a.pem", &cert, &broken)), ["a.pem"]);
        assert_eq!(names(&plan(dir.path(), "b.pem", &cert, &pairs)), ["b.pem"]);
        assert!(matches!(
            plan(dir.path(), "a.pem", &key, &pairs),
            Plan::Refuse(_)
        ));
    }

    #[test]
    fn fr17_a_key_shared_by_two_certificates_waits_for_both() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes);
        let ((old_a, old_key), (a, key)) = (credentials(), credentials());
        let old_b = certificate(&private_key(&old_key).unwrap());
        let b = certificate(&private_key(&key).unwrap());
        write("a.pem", &old_a).unwrap();
        write("b.pem", &old_b).unwrap();
        write("k.key", &old_key).unwrap();
        let pairs = [
            pair("a", "a.pem", "k.key", true),
            pair("b", "b.pem", "k.key", true),
        ];
        assert!(matches!(
            plan(dir.path(), "k.key", &key, &pairs),
            Plan::Wait(_)
        ));
        write(".pending-k.key", &key).unwrap();
        assert!(matches!(
            plan(dir.path(), "a.pem", &a, &pairs),
            Plan::Wait(_)
        ));
        write(".pending-a.pem", &a).unwrap();
        assert_eq!(
            names(&plan(dir.path(), "b.pem", &b, &pairs)),
            ["a.pem", "b.pem", "k.key"]
        );
    }
}
