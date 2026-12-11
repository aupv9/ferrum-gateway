//! JSON Schemas (draft-07) for the configuration documents (ADR-008).
//!
//! The committed files under `crates/ferrum-config/schema/` are always available as constants; `ferrum schema` prints
//! them. With the `schema` feature, [`generate`] rebuilds them from the model types plus the overlay in
//! `overlay.rs`; the golden test in `tests/schema.rs` keeps the two in step (`UPDATE_GOLDEN=1` rewrites the files).
//!
//! The schemas are advisory: they cover structure and per-field rules, while uniqueness, cross references, route
//! conflicts, file checks and tenant policy stay in [`crate::validate`] and `ferrum check`.

#[cfg(feature = "schema")]
mod content;
#[cfg(feature = "schema")]
mod generate;
#[cfg(feature = "schema")]
mod overlay;

#[cfg(feature = "schema")]
pub use generate::{generate, render};
#[cfg(feature = "schema")]
pub use overlay::overlay_definitions;

/// A configuration document with a published schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Document {
    /// The gateway configuration (`ferrum check`, `ferrum run`, `PUT /v1/config`).
    Config,
    /// A tenant's slice (`PUT /v1/tenants/{tenant}/config`).
    TenantSlice,
    /// The tenancy policy on its own (the Helm chart's `tenancy.yaml`; the `tenancy` section of a configuration).
    Tenancy,
}

impl Document {
    /// Every document, in the order `ferrum schema --help` lists them.
    pub const ALL: [Document; 3] = [Document::Config, Document::TenantSlice, Document::Tenancy];

    /// The name used on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Document::Config => "config",
            Document::TenantSlice => "tenant-slice",
            Document::Tenancy => "tenancy",
        }
    }

    /// The committed file name under `crates/ferrum-config/schema/`.
    pub fn file_name(self) -> &'static str {
        match self {
            Document::Config => "config.v1alpha1.json",
            Document::TenantSlice => "tenant-slice.v1alpha1.json",
            Document::Tenancy => "tenancy.v1alpha1.json",
        }
    }

    /// The committed schema text.
    pub fn text(self) -> &'static str {
        match self {
            Document::Config => CONFIG,
            Document::TenantSlice => TENANT_SLICE,
            Document::Tenancy => TENANCY,
        }
    }

    /// Looks a document up by its command-line name.
    pub fn from_name(name: &str) -> Option<Document> {
        Document::ALL
            .into_iter()
            .find(|document| document.name() == name)
    }
}

/// Schema of the gateway configuration.
pub const CONFIG: &str = include_str!("../../schema/config.v1alpha1.json");
/// Schema of a tenant slice.
pub const TENANT_SLICE: &str = include_str!("../../schema/tenant-slice.v1alpha1.json");
/// Schema of the tenancy policy.
pub const TENANCY: &str = include_str!("../../schema/tenancy.v1alpha1.json");
