//! Admin API (FR-14, TDD section 9): validate, apply, roll back and inspect the
//! running configuration over a loopback or unix-socket HTTP/1.1 listener.

mod audit;
mod redact;
mod server;
mod service;

pub use audit::{AuditRecord, AuditSink, FileAuditSink, MemoryAuditSink, StderrAuditSink};
pub use redact::{REDACTED, redact_config};
pub use server::{AdminEndpoint, AdminError, AdminServer, MetricsFn, ReqBody};
pub use service::{
    Applied, ConfigApplier, ConfigManager, ConfigService, ConfigView, ManagerError, NoopApplier,
    Status,
};
