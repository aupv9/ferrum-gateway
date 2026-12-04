//! Interface contract between the Ferrum controller and the Kubernetes data-plane provider
//! (v0.3 design section 4). No kube types; only serde, gzip, SHA-256 and the Ferrum model.
//!
//! Frozen: changes require an amendment of `docs/v0.3-kubernetes-design.md`.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use openssl::hash::{Hasher, MessageDigest};
use serde::{Deserialize, Serialize};

pub const CONTROLLER_NAME: &str = "ferrum.io/gateway-controller";
pub const DEFAULT_CLASS_NAME: &str = "ferrum";
pub const FORMAT: u32 = 1;

// Labels (on every provisioned object) and annotations.
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by"; // "ferrum-controller"
pub const LABEL_GATEWAY_HASH: &str = "ferrum.io/gateway-hash"; // 8 hex, see ResourceNames
pub const LABEL_GATEWAY_NAME: &str = "gateway.networking.k8s.io/gateway-name"; // only if name <= 63 chars
pub const ANN_GATEWAY_REF: &str = "ferrum.io/gateway"; // "ns/name" (full, untruncated)
pub const ANN_LISTENER_HASH: &str = "ferrum.io/listener-hash"; // pod template annotation
pub const ANN_REVISION: &str = "ferrum.io/revision"; // debug mirror of meta.json
pub const ANN_DIGEST: &str = "ferrum.io/config-digest"; // debug mirror

// Secret data keys.
pub const KEY_META: &str = "meta.json"; // SecretMeta, always present
pub const KEY_CONFIG: &str = "config.json.gz"; // gzip(JSON of ferrum_model::Config); asset paths are "assets/<id>"
pub const KEY_ASSET_PREFIX: &str = "asset."; // "asset.<id>" -> PEM bytes (cert chain or private key)

pub const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024; // after gunzip
pub const MAX_SECRET_BYTES: usize = 1_000_000; // encode_secret errors above this
/// Cap on `meta.json` (it is a handful of short fields).
const MAX_META_BYTES: usize = 4096;
/// Cap on the number of assets in one Secret.
pub const MAX_ASSETS: usize = 512;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecretMeta {
    pub format: u32,
    /// Monotonic per Gateway, >= 1, controller-owned.
    pub revision: u64,
    /// Hex sha256 over config JSON bytes + sorted "id:sha256(content)" lines (see [`digest`]).
    pub digest: String,
    /// Hex sha256 over sorted (name,bind,protocol) + maxInFlight + maxConnections.
    pub listener_hash: String,
    /// Gateway `metadata.generation` compiled (informational).
    pub generation: i64,
}

/// A TLS asset. `id` = first 32 hex chars of sha256(bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub bytes: Vec<u8>,
}

// Assets carry private keys: never print the bytes.
impl fmt::Debug for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Asset")
            .field("id", &self.id)
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl Asset {
    /// Builds an asset with its content-derived id.
    pub fn new(bytes: Vec<u8>) -> Self {
        let id = asset_id(&bytes);
        Self { id, bytes }
    }
}

/// First 32 hex chars of sha256(bytes).
pub fn asset_id(bytes: &[u8]) -> String {
    let mut h = sha256_hex(bytes);
    h.truncate(32);
    h
}

pub struct DecodedSecret {
    pub meta: SecretMeta,
    pub config_json: Vec<u8>,
    pub assets: Vec<Asset>,
}

impl fmt::Debug for DecodedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedSecret")
            .field("meta", &self.meta)
            .field("config_json_len", &self.config_json.len())
            .field("assets", &self.assets)
            .finish()
    }
}

#[derive(Debug)]
pub enum ContractError {
    MissingKey(&'static str),
    BadMeta(String),
    UnsupportedFormat(u32),
    BadRevision,
    TooLarge { what: &'static str, limit: usize },
    Gzip(String),
    Json(String),
    BadAsset(String),
    TooManyAssets,
    DigestMismatch,
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey(k) => write!(f, "missing secret key {k}"),
            Self::BadMeta(e) => write!(f, "invalid meta.json: {e}"),
            Self::UnsupportedFormat(v) => write!(f, "unsupported format {v} (expected {FORMAT})"),
            Self::BadRevision => f.write_str("revision must be >= 1"),
            Self::TooLarge { what, limit } => write!(f, "{what} exceeds {limit} bytes"),
            Self::Gzip(e) => write!(f, "gzip error: {e}"),
            Self::Json(e) => write!(f, "invalid config json: {e}"),
            Self::BadAsset(e) => write!(f, "invalid asset: {e}"),
            Self::TooManyAssets => write!(f, "more than {MAX_ASSETS} assets"),
            Self::DigestMismatch => f.write_str("digest does not match content"),
        }
    }
}

impl std::error::Error for ContractError {}

/// Lowercase hex sha256.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = match Hasher::new(MessageDigest::sha256()) {
        Ok(h) => h,
        // SHA-256 is always available in OpenSSL; an empty result is never accepted by callers
        // because it cannot equal a valid digest.
        Err(_) => return String::new(),
    };
    if h.update(data).is_err() {
        return String::new();
    }
    match h.finish() {
        Ok(d) => hex(&d),
        Err(_) => String::new(),
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

/// Hex sha256 over `config_json`, then for every asset sorted by id the line `"\n<id>:<sha256(bytes)>"`.
pub fn digest(config_json: &[u8], assets: &[Asset]) -> String {
    let mut lines: Vec<String> = assets
        .iter()
        .map(|a| format!("\n{}:{}", a.id, sha256_hex(&a.bytes)))
        .collect();
    lines.sort();
    let mut buf =
        Vec::with_capacity(config_json.len() + lines.iter().map(String::len).sum::<usize>());
    buf.extend_from_slice(config_json);
    for l in &lines {
        buf.extend_from_slice(l.as_bytes());
    }
    sha256_hex(&buf)
}

/// Hex sha256 over the sorted `(name,bind,protocol)` triples plus `maxInFlight` and `maxConnections`.
/// TLS material and routes do not take part: they can change without a restart.
pub fn listener_hash(config: &ferrum_model::Config) -> String {
    let mut items: Vec<String> = config
        .listeners
        .iter()
        .map(|l| {
            let proto = match l.protocol {
                ferrum_model::ListenerProtocol::Http => "http",
                ferrum_model::ListenerProtocol::Https => "https",
            };
            format!("{},{},{}", l.name, l.bind, proto)
        })
        .collect();
    items.sort();
    let mut s = items.join("\n");
    s.push_str(&format!(
        "\nmaxInFlight={}\nmaxConnections={}",
        config.limits.max_in_flight, config.limits.max_connections
    ));
    sha256_hex(s.as_bytes())
}

fn gzip(data: &[u8]) -> Result<Vec<u8>, ContractError> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::new(6));
    enc.write_all(data)
        .map_err(|e| ContractError::Gzip(e.to_string()))?;
    enc.finish().map_err(|e| ContractError::Gzip(e.to_string()))
}

fn gunzip_capped(data: &[u8], limit: usize) -> Result<Vec<u8>, ContractError> {
    let mut out = Vec::new();
    let mut dec = GzDecoder::new(data).take(limit as u64 + 1);
    dec.read_to_end(&mut out)
        .map_err(|e| ContractError::Gzip(e.to_string()))?;
    if out.len() > limit {
        return Err(ContractError::TooLarge {
            what: "config (decompressed)",
            limit,
        });
    }
    Ok(out)
}

/// Assembles Secret `data` (key -> raw bytes; the controller base64-encodes via `ByteString`).
/// `meta.digest` must equal [`digest`] of the serialized config and assets.
pub fn encode_secret(
    meta: &SecretMeta,
    config: &ferrum_model::Config,
    assets: &[Asset],
) -> Result<BTreeMap<String, Vec<u8>>, ContractError> {
    if meta.format != FORMAT {
        return Err(ContractError::UnsupportedFormat(meta.format));
    }
    if meta.revision == 0 {
        return Err(ContractError::BadRevision);
    }
    if assets.len() > MAX_ASSETS {
        return Err(ContractError::TooManyAssets);
    }
    let config_json = serde_json::to_vec(config).map_err(|e| ContractError::Json(e.to_string()))?;
    if config_json.len() > MAX_CONFIG_BYTES {
        return Err(ContractError::TooLarge {
            what: "config",
            limit: MAX_CONFIG_BYTES,
        });
    }
    if digest(&config_json, assets) != meta.digest {
        return Err(ContractError::DigestMismatch);
    }
    let mut data = BTreeMap::new();
    let mut total = 0usize;
    let meta_bytes = serde_json::to_vec(meta).map_err(|e| ContractError::BadMeta(e.to_string()))?;
    let gz = gzip(&config_json)?;
    total += KEY_META.len() + meta_bytes.len() + KEY_CONFIG.len() + gz.len();
    data.insert(KEY_META.to_string(), meta_bytes);
    data.insert(KEY_CONFIG.to_string(), gz);
    for a in assets {
        if !valid_asset_id(&a.id) || asset_id(&a.bytes) != a.id {
            return Err(ContractError::BadAsset(format!(
                "id {} does not match content",
                a.id
            )));
        }
        let key = format!("{KEY_ASSET_PREFIX}{}", a.id);
        total += key.len() + a.bytes.len();
        if data.insert(key, a.bytes.clone()).is_some() {
            return Err(ContractError::BadAsset(format!("duplicate id {}", a.id)));
        }
    }
    if total > MAX_SECRET_BYTES {
        return Err(ContractError::TooLarge {
            what: "secret",
            limit: MAX_SECRET_BYTES,
        });
    }
    Ok(data)
}

fn valid_asset_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates format, size caps and digest of Secret `data`.
pub fn decode_secret(data: &BTreeMap<String, Vec<u8>>) -> Result<DecodedSecret, ContractError> {
    let total: usize = data.iter().map(|(k, v)| k.len() + v.len()).sum();
    if total > MAX_SECRET_BYTES {
        return Err(ContractError::TooLarge {
            what: "secret",
            limit: MAX_SECRET_BYTES,
        });
    }
    let meta_bytes = data
        .get(KEY_META)
        .ok_or(ContractError::MissingKey(KEY_META))?;
    if meta_bytes.len() > MAX_META_BYTES {
        return Err(ContractError::TooLarge {
            what: "meta.json",
            limit: MAX_META_BYTES,
        });
    }
    let meta: SecretMeta =
        serde_json::from_slice(meta_bytes).map_err(|e| ContractError::BadMeta(e.to_string()))?;
    if meta.format != FORMAT {
        return Err(ContractError::UnsupportedFormat(meta.format));
    }
    if meta.revision == 0 {
        return Err(ContractError::BadRevision);
    }
    let gz = data
        .get(KEY_CONFIG)
        .ok_or(ContractError::MissingKey(KEY_CONFIG))?;
    let config_json = gunzip_capped(gz, MAX_CONFIG_BYTES)?;
    let mut assets = Vec::new();
    for (k, v) in data {
        if let Some(id) = k.strip_prefix(KEY_ASSET_PREFIX) {
            if assets.len() >= MAX_ASSETS {
                return Err(ContractError::TooManyAssets);
            }
            if !valid_asset_id(id) || asset_id(v) != id {
                return Err(ContractError::BadAsset(format!(
                    "id {id} does not match content"
                )));
            }
            assets.push(Asset {
                id: id.to_string(),
                bytes: v.clone(),
            });
        }
    }
    if digest(&config_json, &assets) != meta.digest {
        return Err(ContractError::DigestMismatch);
    }
    Ok(DecodedSecret {
        meta,
        config_json,
        assets,
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AckRecord {
    pub format: u32,
    pub pod_uid: String,
    /// Revision this report is about.
    pub desired_revision: u64,
    /// Revision currently serving; 0 = none yet.
    pub applied_revision: u64,
    pub result: AckResult,
    /// Digest of `desired_revision`.
    pub digest: String,
    /// Listener hash this process booted with.
    pub listener_hash: String,
    /// "invalid-config" | "asset-error" | "restart-required" | "internal"
    pub reason: Option<String>,
    /// <= 512 bytes, never contains secret material.
    pub message: String,
    /// RFC 3339.
    pub observed_at: String,
    pub ferrum_version: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AckResult {
    Applied,
    Rejected,
}

/// Deterministic, DNS-1123-safe names. hash = first 8 hex of sha256("<ns>/<name>").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceNames {
    pub base: String,
    pub deployment: String,
    pub service: String,
    pub config_secret: String,
    pub status_configmap: String,
    pub service_account: String,
    pub role: String,
    pub role_binding: String,
    pub pdb: String,
}

/// First 8 hex of sha256("<ns>/<name>"): the value of [`LABEL_GATEWAY_HASH`].
pub fn gateway_hash(ns: &str, name: &str) -> String {
    let mut h = sha256_hex(format!("{ns}/{name}").as_bytes());
    h.truncate(8);
    h
}

fn sanitize(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = true; // suppresses leading and repeated dashes
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

impl ResourceNames {
    pub fn for_gateway(ns: &str, name: &str) -> Self {
        let mut s = sanitize(name);
        s.truncate(40); // sanitize output is ASCII
        while s.ends_with('-') {
            s.pop();
        }
        let base = if s.is_empty() {
            format!("fg-{}", gateway_hash(ns, name))
        } else {
            format!("fg-{}-{}", s, gateway_hash(ns, name))
        };
        Self {
            config_secret: format!("{base}-config"),
            status_configmap: format!("{base}-status"),
            deployment: base.clone(),
            service: base.clone(),
            service_account: base.clone(),
            role: base.clone(),
            role_binding: base.clone(),
            pdb: base.clone(),
            base,
        }
    }
}

#[cfg(test)]
mod tests;
