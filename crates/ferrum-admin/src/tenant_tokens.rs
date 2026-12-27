//! Hot-reloadable tenant bearer tokens (FR-17, closes the v0.4 "tokens fixed at start-up" gap).
//!
//! The table follows the platform configuration: a tenant added, changed or removed by a
//! platform write, or a token file rotated on disk, takes effect on the next request without
//! restarting the admin server. Rules:
//!
//! - Only SHA-256 digests are kept; digests are compared in constant time over every entry.
//! - Token files are read with the same bounds as `admin.authTokenFile` (regular file, at most
//!   4096 bytes, owner-only, at least 32 bytes) and never more than once per observed change
//!   (identity: device, inode, size, mtime, ctime, so a mode or owner change counts too). A
//!   refused file is read again on every sync, because what is wrong with it may be another file
//!   (equal tokens) or the directory it is in.
//! - A file that becomes unusable (missing, too short, group-readable, equal to another token)
//!   disables that tenant's token (fail closed) until it is fixed; the previous token does not
//!   linger.
//! - The table has one entry per tenant at most (bounded by `MAX_TENANTS`).
//! - Every change is reported as an event the caller audits; no secret is ever included.

use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use ferrum_config::sha256_hex;
use ferrum_tenancy::TenantId;
use subtle::ConstantTimeEq;

use crate::tenants::TenantService;

pub(crate) const MIN_TOKEN_BYTES: usize = 32;
pub(crate) const MAX_TOKEN_BYTES: u64 = 4096;

/// Bound on table syncs triggered by unrecognised tokens (each sync stats every file-backed
/// tenant under the table lock): a burst of `UNKNOWN_SYNC_BURST`, then one per
/// `UNKNOWN_SYNC_REFILL`. Changes of the platform configuration and rotations seen through a
/// known token are never limited. A legitimate new token is delayed at most one refill period
/// while an unauthenticated flood is running.
pub(crate) const UNKNOWN_SYNC_BURST: u32 = 16;
pub(crate) const UNKNOWN_SYNC_REFILL: Duration = Duration::from_millis(50);

/// Token bucket for [`UNKNOWN_SYNC_BURST`] / [`UNKNOWN_SYNC_REFILL`].
pub(crate) struct SyncGate {
    tokens: u32,
    refilled: Instant,
}

impl SyncGate {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: UNKNOWN_SYNC_BURST,
            refilled: now,
        }
    }

    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.refilled);
        let periods = (elapsed.as_millis() / UNKNOWN_SYNC_REFILL.as_millis().max(1)) as u32;
        if periods > 0 {
            self.tokens = self.tokens.saturating_add(periods).min(UNKNOWN_SYNC_BURST);
            self.refilled += UNKNOWN_SYNC_REFILL * periods;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// What identifies one generation of a token file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fingerprint {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_ns: i128,
    /// Changes with the mode and the owner, which the mtime does not.
    ctime_ns: i128,
}

impl Fingerprint {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (dev, ino, mtime_ns, ctime_ns) = {
            use std::os::unix::fs::MetadataExt;
            (
                meta.dev(),
                meta.ino(),
                i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
                i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec()),
            )
        };
        #[cfg(not(unix))]
        let (dev, ino, mtime_ns, ctime_ns) = (0, 0, 0, 0);
        Self {
            dev,
            ino,
            len: meta.len(),
            mtime_ns,
            ctime_ns,
        }
    }
}

/// Read one token file with the admin token rules; also returns the generation read.
pub(crate) fn read_token_file(path: &Path) -> Result<(Vec<u8>, Fingerprint), String> {
    let io = |e: std::io::Error| format!("token file: {}", e.kind());
    let file = std::fs::File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_BYTES {
        return Err("token file must be a regular file of at most 4096 bytes".into());
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&meta) & 0o077 != 0 {
        return Err("token file must not be accessible by group or others".into());
    }
    let fingerprint = Fingerprint::of(&meta);
    let mut bytes = Vec::new();
    file.take(MAX_TOKEN_BYTES)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes.pop();
    }
    Ok((bytes, fingerprint))
}

/// A table change the caller records in the audit trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenEvent {
    pub tenant: String,
    /// `tenant:token:loaded`, `:rotated`, `:removed` or `:rejected`.
    pub action: &'static str,
    /// `ok` or a short, secret-free reason.
    pub result: String,
}

struct Entry {
    tenant: TenantId,
    /// `None` for tokens handed in directly (embedders and tests); those live as long as the
    /// tenant does and are superseded by a `tokenFile`.
    path: Option<PathBuf>,
    fingerprint: Option<Fingerprint>,
    /// `None`: disabled (the file is unusable).
    digest: Option<String>,
    last_error: Option<String>,
}

pub(crate) struct TokenTable {
    revision: u64,
    platform_digest: String,
    entries: Vec<Entry>,
    unknown_gate: SyncGate,
}

impl TokenTable {
    /// `initial` are the (tenant, digest) pairs validated by the constructor.
    pub fn new(
        service: &TenantService,
        platform_digest: String,
        initial: Vec<(TenantId, String)>,
    ) -> Self {
        let files = service.token_files();
        let entries = initial
            .into_iter()
            .map(|(tenant, digest)| {
                let path = files
                    .iter()
                    .find(|(id, _)| id == tenant.as_str())
                    .map(|(_, p)| p.clone());
                Entry {
                    tenant,
                    path,
                    fingerprint: None,
                    digest: Some(digest),
                    last_error: None,
                }
            })
            .collect();
        Self {
            revision: service.platform_revision(),
            platform_digest,
            entries,
            unknown_gate: SyncGate::new(Instant::now()),
        }
    }

    /// The tenant owning `presented` (SHA-256 hex), after bringing the table up to date with
    /// the platform configuration and the files on disk. Constant-time over every entry.
    pub fn resolve(
        &mut self,
        service: &TenantService,
        presented: &str,
        events: &mut Vec<TokenEvent>,
    ) -> Option<TenantId> {
        let revision = service.platform_revision();
        if revision != self.revision {
            self.sync(service, events);
            self.revision = revision;
        }
        let mut hit = self.find(presented);
        match hit {
            Some(i) if !self.is_current(i) => {
                // The file this token came from changed (rotation): reread before trusting it.
                self.sync(service, events);
                hit = self.find(presented);
            }
            None => {
                // An unknown token may be a freshly written one; the rate of these syncs is
                // bounded so bad tokens cannot make every request stat every token file.
                if self.unknown_gate.allow(Instant::now()) {
                    self.sync(service, events);
                    hit = self.find(presented);
                }
            }
            Some(_) => {}
        }
        let tenant = hit.map(|i| self.entries[i].tenant.clone())?;
        service.tenant_exists(tenant.as_str()).then_some(tenant)
    }

    fn find(&self, presented: &str) -> Option<usize> {
        let mut hit = None;
        for (i, entry) in self.entries.iter().enumerate() {
            if let Some(digest) = &entry.digest {
                let equal = bool::from(presented.as_bytes().ct_eq(digest.as_bytes()));
                if equal && hit.is_none() {
                    hit = Some(i);
                }
            }
        }
        hit
    }

    /// One `stat` to confirm the entry still matches its file.
    fn is_current(&self, index: usize) -> bool {
        let entry = &self.entries[index];
        match &entry.path {
            None => true,
            Some(path) => std::fs::metadata(path)
                .map(|m| Some(Fingerprint::of(&m)) == entry.fingerprint)
                .unwrap_or(false),
        }
    }

    /// Reconcile with the platform configuration and the files.
    fn sync(&mut self, service: &TenantService, events: &mut Vec<TokenEvent>) {
        let mut wanted = service.token_files();
        // Removed tenants and tokens whose file reference is gone.
        let mut kept = Vec::with_capacity(self.entries.len());
        for entry in std::mem::take(&mut self.entries) {
            let id = entry.tenant.as_str();
            let file_wanted = wanted.iter().any(|(w, _)| w == id);
            let keep = if entry.path.is_some() {
                file_wanted
            } else {
                service.tenant_exists(id) && !file_wanted
            };
            if keep {
                kept.push(entry);
            } else if entry.digest.is_some() {
                let reason = if service.tenant_exists(id) {
                    "token file reference removed"
                } else {
                    "tenant removed"
                };
                events.push(TokenEvent {
                    tenant: id.to_owned(),
                    action: "tenant:token:removed",
                    result: reason.to_owned(),
                });
            }
        }
        self.entries = kept;
        // Refused files last: a token equal to another one is usable once that one is replaced.
        wanted.sort_by_key(|(id, _)| {
            self.entries
                .iter()
                .any(|e| e.tenant.as_str() == id && e.last_error.is_some())
        });
        for (id, path) in wanted {
            let Ok(tenant) = TenantId::parse(&id) else {
                continue;
            };
            let existing = self.entries.iter().position(|e| e.tenant == tenant);
            if let Some(i) = existing {
                let entry = &self.entries[i];
                let unchanged = entry.last_error.is_none()
                    && entry.path.as_deref() == Some(path.as_path())
                    && entry.fingerprint.is_some()
                    && entry.fingerprint
                        == std::fs::metadata(&path).ok().map(|m| Fingerprint::of(&m));
                if unchanged {
                    continue;
                }
            }
            self.load(tenant, path, existing, events);
        }
    }

    fn load(
        &mut self,
        tenant: TenantId,
        path: PathBuf,
        existing: Option<usize>,
        events: &mut Vec<TokenEvent>,
    ) {
        // Observed before the read: a rewrite landing after this point changes the stat, so a
        // file caught mid-rewrite (too short) is read again instead of staying disabled.
        let before = std::fs::metadata(&path).ok().map(|m| Fingerprint::of(&m));
        let outcome = read_token_file(&path).and_then(|(bytes, fingerprint)| {
            if bytes.len() < MIN_TOKEN_BYTES {
                return Err("token must be at least 32 bytes".to_owned());
            }
            let digest = sha256_hex(&bytes);
            let clash = digest == self.platform_digest
                || self
                    .entries
                    .iter()
                    .enumerate()
                    .any(|(i, e)| Some(i) != existing && e.digest.as_deref() == Some(&digest));
            if clash {
                return Err("token must differ from every other admin token".to_owned());
            }
            Ok((digest, fingerprint))
        });
        let (digest, fingerprint, error) = match outcome {
            Ok((digest, fingerprint)) => (Some(digest), Some(fingerprint), None),
            Err(reason) => (None, before, Some(reason)),
        };
        let previous = existing.and_then(|i| self.entries[i].digest.clone());
        let previous_error = existing.and_then(|i| self.entries[i].last_error.clone());
        let name = tenant.as_str().to_owned();
        match (&digest, &error) {
            (Some(new), _) if previous.as_ref() == Some(new) => {}
            (Some(_), _) => events.push(TokenEvent {
                tenant: name,
                action: if previous.is_some() {
                    "tenant:token:rotated"
                } else {
                    "tenant:token:loaded"
                },
                result: "ok".to_owned(),
            }),
            (None, Some(reason)) if previous_error.as_ref() != Some(reason) => {
                events.push(TokenEvent {
                    tenant: name,
                    action: "tenant:token:rejected",
                    result: reason.clone(),
                });
            }
            _ => {}
        }
        let entry = Entry {
            tenant,
            path: Some(path),
            fingerprint,
            digest,
            last_error: error,
        };
        match existing {
            Some(i) => self.entries[i] = entry,
            None => self.entries.push(entry),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr17_unknown_token_syncs_are_rate_bounded() {
        let t0 = Instant::now();
        let mut gate = SyncGate::new(t0);
        let allowed = (0..1000).filter(|_| gate.allow(t0)).count();
        assert_eq!(allowed, UNKNOWN_SYNC_BURST as usize);
        // One refill period buys exactly one more.
        let t1 = t0 + UNKNOWN_SYNC_REFILL;
        assert!(gate.allow(t1));
        assert!(!gate.allow(t1));
        // A long pause never banks more than the burst.
        let t2 = t1 + Duration::from_secs(60);
        let allowed = (0..1000).filter(|_| gate.allow(t2)).count();
        assert_eq!(allowed, UNKNOWN_SYNC_BURST as usize);
    }
}
