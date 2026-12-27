//! Admin API (FR-14, TDD section 9): validate, apply, roll back and inspect the
//! running configuration over a loopback or unix-socket HTTP/1.1 listener.

mod assets;
mod audit;
mod redact;
mod reload;
mod server;
mod service;
mod startup;
mod tenant_http;
mod tenant_store;
mod tenant_tokens;
mod tenants;
mod throttle;

pub use assets::AssetKind;
pub use audit::{AuditRecord, AuditSink, FileAuditSink, MemoryAuditSink, StderrAuditSink};
pub use redact::{REDACTED, redact_config, redact_slice};
pub use reload::FileReload;
pub use server::{
    AdminEndpoint, AdminError, AdminScope, AdminServer, AdminTls, MetricsFn, ReqBody, TenancyAuth,
};
pub use service::{
    Applied, ConfigApplier, ConfigManager, ConfigService, ConfigView, MAX_RETAINED_TLS_ASSETS,
    ManagerError, NoopApplier, Status,
};
pub use tenants::{
    AssetInfo, AssetWrite, MAX_ASSET_BYTES, MAX_ASSET_TOTAL_BYTES, MAX_ASSETS, MAX_VIOLATIONS,
    PlatformPreview, PlatformWrite, RuntimeUsage, TenantError, TenantHooks, TenantMetricsFn,
    TenantOptions, TenantPreview, TenantRecord, TenantService, TenantStatus, TenantWrite, UsageFn,
};
