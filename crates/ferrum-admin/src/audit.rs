//! Bounded audit trail for admin actions. Records never contain secrets or
//! configuration bodies, only a SHA-256 digest.

use std::{
    collections::VecDeque,
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
};

use serde::Serialize;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub timestamp_ms: u64,
    pub request_id: String,
    pub actor: String,
    pub action: String,
    pub prior_revision: Option<u64>,
    pub new_revision: Option<u64>,
    /// SHA-256 (hex) of the canonical config involved, when there is one.
    pub digest: Option<String>,
    pub result: String,
    /// v0.4: owning tenant of the object the call concerned (tenancy mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// v0.4: `platform` or `tenant` scope of the caller (tenancy mode only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

/// Receives audit records. Implementations must not block the request path.
pub trait AuditSink: Send + Sync + 'static {
    fn record(&self, record: AuditRecord);
}

/// Writes one JSON line per record to stderr (used when no persistence directory exists).
pub struct StderrAuditSink;

impl AuditSink for StderrAuditSink {
    fn record(&self, record: AuditRecord) {
        if let Ok(line) = serde_json::to_string(&record) {
            eprintln!("audit {line}");
        }
    }
}

/// Keeps the newest `capacity` records in memory (used by tests and as a default).
pub struct MemoryAuditSink {
    capacity: usize,
    records: Mutex<VecDeque<AuditRecord>>,
}

impl MemoryAuditSink {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            records: Mutex::new(VecDeque::new()),
        }
    }

    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, record: AuditRecord) {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if records.len() >= self.capacity {
            records.pop_front();
        }
        records.push_back(record);
    }
}

/// JSON-lines file writer fed through a bounded queue and a dedicated thread.
///
/// When the queue is full the record is dropped and counted rather than
/// blocking requests. The file is rotated to `<name>.1` past `max_file_bytes`.
pub struct FileAuditSink {
    tx: SyncSender<String>,
    dropped: Arc<AtomicU64>,
}

impl FileAuditSink {
    pub const QUEUE: usize = 1024;

    pub fn open(path: impl Into<PathBuf>, max_file_bytes: u64) -> std::io::Result<Self> {
        let path: PathBuf = path.into();
        let mut file = open_append(&path)?;
        let (tx, rx) = sync_channel::<String>(Self::QUEUE);
        std::thread::Builder::new()
            .name("ferrum-admin-audit".into())
            .spawn(move || {
                let mut size = file.metadata().map(|m| m.len()).unwrap_or(0);
                while let Ok(line) = rx.recv() {
                    if size + line.len() as u64 > max_file_bytes {
                        let rotated = rotated_name(&path);
                        let _ = std::fs::rename(&path, rotated);
                        if let Ok(fresh) = open_append(&path) {
                            file = fresh;
                            size = 0;
                        }
                    }
                    if file
                        .write_all(line.as_bytes())
                        .and_then(|()| file.flush())
                        .is_ok()
                    {
                        size += line.len() as u64;
                    }
                }
            })?;
        Ok(Self {
            tx,
            dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Records discarded because the queue was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

impl AuditSink for FileAuditSink {
    fn record(&self, record: AuditRecord) {
        let Ok(mut line) = serde_json::to_string(&record) else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        line.push('\n');
        match self.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn rotated_name(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}
