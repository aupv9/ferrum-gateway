//! Pure(ish) apply pipeline: decode, materialise, validate, preflight, install. Runs on a
//! blocking thread. Never logs config content or key bytes.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use ferrum_config::TlsAssets;
use ferrum_k8s_contract::{AckRecord, AckResult, DecodedSecret, FORMAT, SecretMeta, decode_secret};
use ferrum_model::Config;
use k8s_openapi::api::core::v1::Secret;

use crate::serve::{PodIdentity, Target};

/// Largest config the Kubernetes source accepts: the contract cap the controller enforces, not the
/// 1 MiB standalone file cap.
const LOADER_MAX_CONFIG_BYTES: u64 = ferrum_k8s_contract::MAX_CONFIG_BYTES as u64;
pub(crate) const MAX_MESSAGE_BYTES: usize = 512;

pub const REASON_INVALID: &str = "invalid-config";
pub const REASON_ASSET: &str = "asset-error";
pub const REASON_RESTART: &str = "restart-required";
pub const REASON_INTERNAL: &str = "internal";

/// Why a Secret revision was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub reason: &'static str,
    pub message: String,
    /// Revision and digest when the Secret decoded far enough to know them.
    pub revision: Option<u64>,
    pub digest: Option<String>,
}

impl Failure {
    fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: truncate(message.into()),
            revision: None,
            digest: None,
        }
    }

    fn for_meta(mut self, meta: &SecretMeta) -> Self {
        self.revision = Some(meta.revision);
        self.digest = Some(meta.digest.clone());
        self
    }
}

/// Result of processing one Secret object.
#[derive(Debug)]
pub enum Verdict {
    /// Nothing to do: the revision is already applied or older (a heal if a NACK was showing).
    Skip,
    /// This exact rejected digest was already reported.
    SkipRejected,
    /// Same digest as the applied config under a newer revision (controller restored the
    /// Secret after a NACK): nothing to install, but the pod is now at this revision.
    SameDigest {
        revision: u64,
    },
    Applied {
        meta: SecretMeta,
        dir: PathBuf,
    },
    Rejected(Failure),
}

pub(crate) struct Loaded {
    pub meta: SecretMeta,
    pub config: Config,
    pub assets: TlsAssets,
    pub config_path: PathBuf,
    pub dir: PathBuf,
}

pub(crate) fn truncate(mut message: String) -> String {
    if message.len() > MAX_MESSAGE_BYTES {
        let mut end = MAX_MESSAGE_BYTES;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message
}

/// Secret `data` as raw bytes (`stringData` is write-only and never appears on reads).
pub(crate) fn secret_data(secret: &Secret) -> BTreeMap<String, Vec<u8>> {
    secret
        .data
        .as_ref()
        .map(|data| data.iter().map(|(k, v)| (k.clone(), v.0.clone())).collect())
        .unwrap_or_default()
}

fn private_dir(path: &Path) -> std::io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Writes `rev-<n>/ferrum.json` and `rev-<n>/assets/<id>` (dir 0700, files 0600).
pub(crate) fn materialize(root: &Path, decoded: &DecodedSecret) -> std::io::Result<PathBuf> {
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    private_dir(root)?;
    let dir = root.join(format!("rev-{}", decoded.meta.revision));
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    private_dir(&dir)?;
    let assets_dir = dir.join("assets");
    private_dir(&assets_dir)?;
    for asset in &decoded.assets {
        if asset.id.is_empty() || !asset.id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(std::io::Error::other("invalid asset id"));
        }
        write_private(&assets_dir.join(&asset.id), &asset.bytes)?;
    }
    write_private(&dir.join("ferrum.json"), &decoded.config_json)?;
    Ok(dir)
}

/// Removes every `rev-*` directory under `root` except those in `keep`.
pub(crate) fn prune(root: &Path, keep: &[PathBuf]) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_rev = entry.file_name().to_string_lossy().starts_with("rev-");
        if is_rev && !keep.contains(&path) {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn classify_plane_error(message: &str) -> &'static str {
    if message.contains("restart the process") {
        REASON_RESTART
    } else if message.to_ascii_lowercase().contains("file") {
        REASON_ASSET
    } else {
        REASON_INVALID
    }
}

/// Loads `dir/ferrum.json` exactly as the standalone path does (relative paths resolve against
/// the revision directory), then checks referenced assets.
pub(crate) fn load_dir(dir: &Path) -> Result<(Config, TlsAssets, PathBuf), Failure> {
    let path = dir.join("ferrum.json");
    let len = fs::metadata(&path)
        .map_err(|e| Failure::new(REASON_INTERNAL, format!("config file: {e}")))?
        .len();
    if len > LOADER_MAX_CONFIG_BYTES {
        return Err(Failure::new(
            REASON_INVALID,
            format!("config is {len} bytes; this build accepts at most {LOADER_MAX_CONFIG_BYTES}"),
        ));
    }
    let (config, assets) =
        ferrum_config::load_with_assets_limited(&path, LOADER_MAX_CONFIG_BYTES as usize).map_err(
            |e| {
                let reason = classify_plane_error(&e.to_string());
                Failure::new(reason, e.to_string())
            },
        )?;
    ferrum_config::validate_assets(&config)
        .map_err(|e| Failure::new(REASON_ASSET, e.to_string()))?;
    // FR-19: the data plane's capability check (client settings, bucket identities, bindings),
    // so a boot revision the proxy could not enforce is NACKed instead of crash-looping silently.
    ferrum_proxy::check_distributed(&config).map_err(|e| Failure::new(REASON_INVALID, e))?;
    if config.admin.is_some() {
        return Err(Failure::new(
            REASON_INVALID,
            "admin section is not allowed in Kubernetes mode",
        ));
    }
    Ok((config, assets, path))
}

/// Boot path: decode, materialise, load; the process then starts the proxy from the result.
pub(crate) fn boot_load(root: &Path, data: &BTreeMap<String, Vec<u8>>) -> Result<Loaded, Failure> {
    let decoded =
        decode_secret(data).map_err(|e| Failure::new(REASON_INVALID, format!("secret: {e}")))?;
    let meta = decoded.meta.clone();
    // Only this revision's directory survives a container restart inside the same pod.
    let dir = materialize(root, &decoded)
        .map_err(|e| Failure::new(REASON_INTERNAL, format!("materialize: {e}")).for_meta(&meta))?;
    prune(root, std::slice::from_ref(&dir));
    let (config, assets, config_path) = load_dir(&dir).map_err(|f| f.for_meta(&meta))?;
    let computed = ferrum_k8s_contract::listener_hash(&config);
    if computed != meta.listener_hash {
        return Err(Failure::new(
            REASON_INVALID,
            "listener hash in meta.json does not match config",
        )
        .for_meta(&meta));
    }
    Ok(Loaded {
        meta,
        config,
        assets,
        config_path,
        dir,
    })
}

/// What the running process currently serves and has already reported.
pub(crate) struct Snapshot<'a> {
    pub boot_listener_hash: &'a str,
    pub applied_revision: u64,
    pub applied_digest: &'a str,
    pub rejected_digest: Option<&'a str>,
}

/// Decode, materialise, validate, preflight and install one Secret revision.
pub(crate) fn process<T: Target + ?Sized>(
    target: &T,
    root: &Path,
    snapshot: &Snapshot<'_>,
    data: &BTreeMap<String, Vec<u8>>,
) -> Verdict {
    let decoded = match decode_secret(data) {
        Ok(decoded) => decoded,
        Err(error) => {
            return Verdict::Rejected(Failure::new(REASON_INVALID, format!("secret: {error}")));
        }
    };
    let meta = decoded.meta.clone();
    if meta.revision <= snapshot.applied_revision {
        return Verdict::Skip;
    }
    if meta.digest == snapshot.applied_digest {
        return Verdict::SameDigest {
            revision: meta.revision,
        };
    }
    if snapshot.rejected_digest == Some(meta.digest.as_str()) {
        return Verdict::SkipRejected;
    }
    if meta.listener_hash != snapshot.boot_listener_hash {
        return Verdict::Rejected(
            Failure::new(
                REASON_RESTART,
                "listener set changed; restart the process to apply it",
            )
            .for_meta(&meta),
        );
    }
    let dir = match materialize(root, &decoded) {
        Ok(dir) => dir,
        Err(error) => {
            target.record_rejected();
            return Verdict::Rejected(
                Failure::new(REASON_INTERNAL, format!("materialize: {error}")).for_meta(&meta),
            );
        }
    };
    let reject = |failure: Failure| {
        // A refused revision must not leave key material behind.
        let _ = fs::remove_dir_all(&dir);
        Verdict::Rejected(failure.for_meta(&meta))
    };
    let (config, assets, _path) = match load_dir(&dir) {
        Ok(loaded) => loaded,
        Err(failure) => {
            target.record_rejected();
            return reject(failure);
        }
    };
    if let Err(error) = target.preflight(&config, &assets) {
        target.record_rejected();
        return reject(Failure::new(classify_plane_error(&error), error));
    }
    if let Err(error) = target.install(meta.revision, &config, &assets) {
        return reject(Failure::new(classify_plane_error(&error), error));
    }
    Verdict::Applied { meta, dir }
}

/// ACK bookkeeping for one pod.
#[derive(Clone, Debug)]
pub(crate) struct AckState {
    pub pod_uid: String,
    pub boot_listener_hash: String,
    pub applied_revision: u64,
    pub applied_digest: String,
    pub desired_revision: u64,
    pub desired_digest: String,
    pub result: AckResult,
    pub reason: Option<&'static str>,
    pub message: String,
    /// Digest of the last rejected revision already reported (skip re-processing it).
    pub rejected_digest: Option<String>,
}

impl AckState {
    pub fn booted(pod_uid: &str, revision: u64, digest: &str, listener_hash: &str) -> Self {
        Self {
            pod_uid: pod_uid.to_owned(),
            boot_listener_hash: listener_hash.to_owned(),
            applied_revision: revision,
            applied_digest: digest.to_owned(),
            desired_revision: revision,
            desired_digest: digest.to_owned(),
            result: AckResult::Applied,
            reason: None,
            message: String::new(),
            rejected_digest: None,
        }
    }

    /// Folds a verdict in; returns true when the reported state changed.
    pub fn absorb(&mut self, verdict: &Verdict) -> bool {
        match verdict {
            Verdict::SkipRejected => false,
            Verdict::SameDigest { revision } => {
                self.applied_revision = *revision;
                self.desired_revision = *revision;
                self.desired_digest = self.applied_digest.clone();
                self.result = AckResult::Applied;
                self.reason = None;
                self.message.clear();
                self.rejected_digest = None;
                true
            }
            Verdict::Skip => {
                let changed = self.result != AckResult::Applied
                    || self.desired_revision != self.applied_revision;
                self.desired_revision = self.applied_revision;
                self.desired_digest = self.applied_digest.clone();
                self.result = AckResult::Applied;
                self.reason = None;
                self.message.clear();
                self.rejected_digest = None;
                changed
            }
            Verdict::Applied { meta, .. } => {
                self.applied_revision = meta.revision;
                self.applied_digest = meta.digest.clone();
                self.desired_revision = meta.revision;
                self.desired_digest = meta.digest.clone();
                self.result = AckResult::Applied;
                self.reason = None;
                self.message.clear();
                self.rejected_digest = None;
                true
            }
            Verdict::Rejected(failure) => {
                if let Some(revision) = failure.revision {
                    self.desired_revision = revision;
                }
                if let Some(digest) = &failure.digest {
                    self.desired_digest = digest.clone();
                    self.rejected_digest = Some(digest.clone());
                }
                self.result = AckResult::Rejected;
                self.reason = Some(failure.reason);
                self.message = failure.message.clone();
                true
            }
        }
    }

    pub fn record(&self) -> AckRecord {
        AckRecord {
            format: FORMAT,
            pod_uid: self.pod_uid.clone(),
            desired_revision: self.desired_revision,
            applied_revision: self.applied_revision,
            result: self.result,
            digest: self.desired_digest.clone(),
            listener_hash: self.boot_listener_hash.clone(),
            reason: self.reason.map(str::to_owned),
            message: truncate(self.message.clone()),
            observed_at: rfc3339_now(),
            ferrum_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Record for a boot that failed before any revision was served.
pub(crate) fn rejected_boot_record(pod: &PodIdentity, failure: &Failure) -> AckRecord {
    AckRecord {
        format: FORMAT,
        pod_uid: pod.uid.clone(),
        desired_revision: failure.revision.unwrap_or(0),
        applied_revision: 0,
        result: AckResult::Rejected,
        digest: failure.digest.clone().unwrap_or_default(),
        listener_hash: String::new(),
        reason: Some(failure.reason.to_owned()),
        message: truncate(failure.message.clone()),
        observed_at: rfc3339_now(),
        ferrum_version: env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// RFC 3339 UTC timestamp without a date-time dependency.
pub(crate) fn rfc3339_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

pub(crate) fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway self-signed CA certificate (public; no key exists anywhere). Never connected to.
    const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBmjCCAT+gAwIBAgIUW0WzqROyAgv7AywNw0pzJkof4aAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWZmVycnVtLXRlc3QtY2EuaW52YWxpZDAgFw0yNjEyMjAxNTUy
MjlaGA8yMTI2MTEyNjE1NTIyOVowITEfMB0GA1UEAwwWZmVycnVtLXRlc3QtY2Eu
aW52YWxpZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD7jfyEx26/eLZ8VuQir
OoU/ZN5pFk+/25ZFT/ZOft6WCRssgMjZ1D6NFyCU5ahQTxYCJqKfmceyHBJCacEn
eSCjUzBRMB0GA1UdDgQWBBTyCgWdsj3pp+z0poy8RFsC1XcIHTAfBgNVHSMEGDAW
gBTyCgWdsj3pp+z0poy8RFsC1XcIHTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0kAMEYCIQDpDlaKaxkHDMWqB057irOcgjXjOAIxSKdfooZgiwvHBgIhAPEK
Gm7t3wLL5X745xa78N019E4bE13QjZQtrTR142dG
-----END CERTIFICATE-----
";

    /// A translator-shaped revision with one route bound to a distributed limit; the backend
    /// files live where the per-Gateway Secret volume would be mounted (here a temp dir).
    fn distributed_revision(dir: &Path, mount: &Path) -> serde_json::Value {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(mount).expect("mount dir");
        fs::write(mount.join("ca.crt"), TEST_CA).expect("ca");
        fs::write(mount.join("username"), "ferrum-gw\n").expect("username");
        let password = mount.join("password");
        fs::write(&password, "test-password-0123456789-abcdefghij\n").expect("password");
        fs::set_permissions(&password, fs::Permissions::from_mode(0o440)).expect("mode");
        let route = "shop/orders/r0m0/p80/api.example.com";
        let config = serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "p80", "bind": "0.0.0.0:80", "protocol": "http"}],
            "routes": [{"id": route, "listener": "p80", "host": "api.example.com",
                        "pathPrefix": "/", "upstream": "u"}],
            "upstreams": [{"id": "u", "endpoints": [{"address": "127.0.0.1:9", "weight": 1}]}],
            "rateLimitBackend": {
                "realm": "prod-eu1", "gateway": "infra/public",
                "endpoint": "redis.cache.svc.cluster.local:6380",
                "caFile": mount.join("ca.crt"), "usernameFile": mount.join("username"),
                "passwordFile": password,
            },
            "distributedRateLimits": [{
                "id": "orders/httproute/shop/orders", "routes": [route],
                "requestsPerSecond": 1, "burst": 8, "generation": 1, "failureMode": "closed",
            }],
        });
        fs::write(
            dir.join("ferrum.json"),
            serde_json::to_vec(&config).expect("json"),
        )
        .expect("write");
        config
    }

    /// FR-19 (RL-05): the provider accepts a revision with distributed limits (the RL-01
    /// activation guard used to NACK it) and NACKs one whose backend files it cannot use.
    #[test]
    fn fr19_revisions_with_distributed_limits_pass_the_real_capability_checks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mount = dir.path().join("ratelimit-backend");
        distributed_revision(dir.path(), &mount);
        let (config, _, _) = load_dir(dir.path()).unwrap_or_else(|f| panic!("{}", f.message));
        assert_eq!(config.distributed_rate_limits.len(), 1);
        ferrum_proxy::check_distributed(&config).expect("capability");

        // A password readable by others, or a missing CA: an asset NACK naming the field only.
        use std::os::unix::fs::PermissionsExt;
        let password = mount.join("password");
        fs::set_permissions(&password, fs::Permissions::from_mode(0o444)).expect("mode");
        let failure = load_dir(dir.path()).expect_err("refused");
        assert_eq!(failure.reason, REASON_ASSET);
        assert!(failure.message.contains("rateLimitBackend.passwordFile"));
        assert!(
            !failure.message.contains("test-password"),
            "{}",
            failure.message
        );
        fs::set_permissions(&password, fs::Permissions::from_mode(0o440)).expect("mode");
        fs::remove_file(mount.join("ca.crt")).expect("rm");
        let failure = load_dir(dir.path()).expect_err("refused");
        assert_eq!(failure.reason, REASON_ASSET);
        assert!(failure.message.contains("rateLimitBackend.caFile"));
    }

    /// Records the names of the listeners it got certificates for.
    #[derive(Default)]
    struct Recorder(std::sync::Mutex<Vec<String>>);

    impl Target for Recorder {
        fn preflight(&self, _: &Config, assets: &TlsAssets) -> Result<(), String> {
            let names = assets.listener_names().map(str::to_owned);
            self.0.lock().expect("lock").extend(names);
            Ok(())
        }
        fn install(&self, _: u64, config: &Config, assets: &TlsAssets) -> Result<(), String> {
            self.preflight(config, assets)
        }
    }

    /// An expired certificate of one listener neither stops a pod from starting nor blocks a
    /// later revision, and what was validated is what is installed.
    #[test]
    fn fr16_revisions_with_an_expired_certificate_boot_and_apply() {
        use ferrum_k8s_contract::{Asset, FORMAT, digest, encode_secret, listener_hash};
        use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, rsa::Rsa, x509::X509};
        let key = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("key");
        let mut builder = X509::builder().expect("builder");
        let at = |seconds| Asn1Time::from_unix(seconds).expect("time");
        builder.set_pubkey(&key).expect("pubkey");
        builder.set_not_before(&at(1_600_000_000)).expect("from");
        builder.set_not_after(&at(1_700_000_000)).expect("until");
        builder.sign(&key, MessageDigest::sha256()).expect("sign");
        let assets = [
            Asset::new(builder.build().to_pem().expect("pem")),
            Asset::new(key.private_key_to_pem_pkcs8().expect("pem")),
        ];
        let revision = |revision: u64, path: &str| {
            let config: Config = serde_json::from_value(serde_json::json!({
                "apiVersion": "ferrum.io/v1alpha1",
                "listeners": [{"name": "p443", "bind": "0.0.0.0:443", "protocol": "https",
                    "tls": {"certificates": [{"default": true,
                        "certFile": format!("assets/{}", assets[0].id),
                        "keyFile": format!("assets/{}", assets[1].id)}]}}],
                "routes": [{"id": "r", "listener": "p443", "host": "a.example.com",
                    "pathPrefix": path, "upstream": "u"}],
                "upstreams": [{"id": "u", "endpoints": [{"address": "127.0.0.1:9", "weight": 1}]}],
            }))
            .expect("config");
            let meta = SecretMeta {
                format: FORMAT,
                revision,
                digest: digest(&serde_json::to_vec(&config).expect("json"), &assets),
                listener_hash: listener_hash(&config),
                generation: 1,
            };
            encode_secret(&meta, &config, &assets).expect("secret")
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("run");
        let booted =
            boot_load(&root, &revision(1, "/")).unwrap_or_else(|f| panic!("boot: {}", f.message));
        assert!(booted.assets.listener("p443").is_some());
        let target = Recorder::default();
        let snapshot = Snapshot {
            boot_listener_hash: &booted.meta.listener_hash,
            applied_revision: 1,
            applied_digest: &booted.meta.digest,
            rejected_digest: None,
        };
        match process(&target, &root, &snapshot, &revision(2, "/v2")) {
            Verdict::Applied { meta, .. } => assert_eq!(meta.revision, 2),
            Verdict::Rejected(f) => panic!("{}", f.message),
            _ => panic!("not applied"),
        }
        assert_eq!(*target.0.lock().expect("lock"), ["p443", "p443"]);
    }

    #[test]
    fn fr16_rfc3339_known_instants() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(rfc3339(4_102_444_800), "2100-01-01T00:00:00Z");
    }

    #[test]
    fn fr16_messages_are_bounded_on_char_boundaries() {
        let long = "é".repeat(600);
        let cut = truncate(long);
        assert!(cut.len() <= MAX_MESSAGE_BYTES);
        assert!(cut.is_char_boundary(cut.len()));
    }

    #[test]
    fn fr16_review_configs_above_the_standalone_cap_load_in_kubernetes_mode() {
        let routes: Vec<serde_json::Value> = (0..4000)
            .map(|i| {
                serde_json::json!({
                    "id": format!("r{i}"), "listener": "p80", "host": "example.com",
                    "path": format!("/{i}"), "upstream": "", "label": "x".repeat(200),
                    "redirect": {"statusCode": 301, "hostname": "example.org"}
                })
            })
            .collect();
        let config = serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "p80", "bind": "0.0.0.0:80", "protocol": "http"}],
            "routes": routes, "upstreams": []
        });
        let bytes = serde_json::to_vec(&config).expect("json");
        assert!(
            bytes.len() > ferrum_config::MAX_CONFIG_BYTES,
            "{}",
            bytes.len()
        );
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("ferrum.json"), &bytes).expect("write");
        let loaded = load_dir(dir.path());
        assert!(loaded.is_ok(), "{:?}", loaded.err().map(|f| f.message));
        // and the contract cap still holds
        let huge = vec![b' '; ferrum_k8s_contract::MAX_CONFIG_BYTES + 1];
        std::fs::write(dir.path().join("ferrum.json"), huge).expect("write");
        assert!(load_dir(dir.path()).is_err());
    }
}
