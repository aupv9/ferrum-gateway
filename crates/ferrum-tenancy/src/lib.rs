//! Pure, dependency-light building blocks of Ferrum multi-tenancy (FR-17, F-029, F-030):
//! tenant identifiers, CIDR and SSRF destination policy, host-claim algebra, asset path
//! confinement and the report types shared by the composer, admin API and data plane.
//!
//! Nothing here performs I/O except `confine_path` (filesystem canonicalisation).

pub mod confine;
pub mod destination;
pub mod host;
pub mod id;
pub mod net;
pub mod report;

pub use confine::{ConfineError, confine_path};
pub use destination::{CompiledDestination, DenyReason, Verdict};
pub use host::{claims_overlap, covered_by_any, covers, normalize_host};
pub use id::{
    IdError, MAX_LOCAL_ID, MAX_TENANT_ID, PLATFORM_OWNER, RESERVED_TENANT_IDS, RefTarget, TenantId,
    classify_ref, is_local_id, qualify, split_qualified,
};
pub use net::{Cidr, NetError, builtin_denied};
pub use report::{
    Exclusion, ExclusionReason, MAX_MESSAGE_BYTES, MAX_REPORTED_EXCLUSIONS, ObjectKind,
    TenantComposition, TenantRuntimeUsage, TenantUsage,
};
