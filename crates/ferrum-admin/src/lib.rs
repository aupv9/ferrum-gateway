//! Admin API (FR-14, TDD section 9): validate, apply, roll back and inspect the
//! running configuration over a loopback or unix-socket HTTP/1.1 listener.

mod audit;
mod redact;
mod server;
mod service;
mod throttle;

pub use audit::{AuditRecord, AuditSink, FileAuditSink, MemoryAuditSink, StderrAuditSink};
pub use redact::{REDACTED, redact_config};
pub use server::{AdminEndpoint, AdminError, AdminServer, AdminTls, MetricsFn, ReqBody};
pub use service::{
    Applied, ConfigApplier, ConfigManager, ConfigService, ConfigView, MAX_RETAINED_TLS_ASSETS,
    ManagerError, NoopApplier, Status,
};
