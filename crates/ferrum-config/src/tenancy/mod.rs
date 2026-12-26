//! v0.4 multi-tenancy composition and ownership checks (design sections 3, 4 and 12.3).
//!
//! * [`validate_tenancy`]: platform-level validity of the `tenancy` section.
//! * [`verify_composed`]: publish-time ownership re-check of tenant-tagged objects.
//! * [`compose`]: pure composition of a platform base and tenant slices into one ordinary
//!   [`Config`], lenient (violations become exclusions) or strict for one tenant.
//! * [`prune_distributed`]: the FR-19 references to tenant routes a composition left out.
//! * [`strip_tenant_objects`], [`split_tenant_objects`], [`reject_tenant_objects`],
//!   [`parse_slice`], [`slice_canonical_bytes`] and [`validate_upstream_fragment`].
//!
//! Nothing here panics on configuration input; every failure is a field-path error.

mod compose;
mod platform;
mod policy;
mod slice;
mod verify;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

use ferrum_model::{Config, TenantSlice, Upstream};
use ferrum_tenancy::{ExclusionReason, TenantComposition};

use crate::ConfigError;

pub use compose::{compose, prune_distributed};
pub use platform::validate_tenancy;
pub use policy::{jwks_url, rate_limit_keys, tenant_route_violation, url_host};
pub use slice::{
    parse_slice, reject_tenant_objects, slice_canonical_bytes, split_tenant_objects,
    strip_tenant_objects,
};
pub use verify::verify_composed;

pub(crate) use platform::validate_tenancy_assets;
pub(crate) use policy::RoutePolicy;
pub(crate) use slice::reject_tenant_fields;

#[derive(Clone, Copy, Debug)]
pub struct ComposeContext<'a> {
    /// `<persistenceDir>/tenants`; tenant asset dir = `Tenant.asset_dir` or `asset_root/<id>`.
    pub asset_root: &'a Path,
    /// Own listener binds and admin bind (for the destination policy).
    pub reserved: &'a [SocketAddr],
    /// `Some(t)`: a violation in tenant `t`'s slice is an error (PUT/validate).
    pub strict_tenant: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct Composed {
    pub config: Config,
    pub statuses: BTreeMap<String, TenantComposition>,
}

#[derive(Clone, Debug)]
pub struct SliceError {
    pub field: String,
    pub reason: ExclusionReason,
    pub message: String,
    pub violations: Vec<ferrum_tenancy::Exclusion>,
}

impl std::fmt::Display for SliceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

#[derive(Debug)]
pub enum ComposeError {
    Platform(ConfigError),
    Slice(SliceError),
}

impl std::fmt::Display for ComposeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Platform(error) => error.fmt(f),
            Self::Slice(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ComposeError {}

/// Every check `validate` applies to one upstream, without reading any file (fragments).
pub fn validate_upstream_fragment(u: &Upstream, field: &str) -> Result<(), ConfigError> {
    if u.id.is_empty() || u.id.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::new(
            format!("{field}.id"),
            "expected an identifier without whitespace",
        ));
    }
    crate::validate_upstream_item(u, field, None)
}

/// Slice map type used across the crate boundary.
pub type Slices = BTreeMap<String, TenantSlice>;
