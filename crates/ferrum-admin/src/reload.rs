//! SIGHUP as a client of the admin service: the same write path as `PUT /v1/config`, and the
//! same audit trail.

use std::sync::Arc;

use ferrum_config::config_digest;
use ferrum_model::Config;

use crate::{
    audit::{AuditRecord, AuditSink},
    server::{now_ms, result_of},
    service::{ConfigManager, ConfigService},
    tenant_http,
    tenants::TenantService,
};

/// Submits the configuration file as a new revision when the process receives SIGHUP.
pub struct FileReload {
    manager: Arc<ConfigService>,
    /// Set in multi-tenant mode, where a reload is a platform write: tenant objects in the file
    /// are refused and the slices stay as the tenants left them.
    tenants: Option<Arc<TenantService>>,
    audit: Arc<dyn AuditSink>,
}

impl FileReload {
    pub fn new(
        manager: Arc<ConfigService>,
        tenants: Option<Arc<TenantService>>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        Self {
            manager,
            tenants,
            audit,
        }
    }

    /// `loaded` is the parsed file, or why it was refused before it got here.
    pub fn submit(&self, loaded: Result<Config, String>) -> Result<u64, String> {
        let prior = self.manager.current().revision;
        let candidate = match loaded {
            Ok(candidate) => candidate,
            Err(reason) => {
                self.record(prior, None, None, "invalid");
                return Err(reason);
            }
        };
        let digest = config_digest(&candidate);
        let outcome = match &self.tenants {
            Some(tenants) => tenants
                .put_platform(None, candidate, &[])
                .map(|write| write.applied)
                .map_err(|e| (tenant_http::result_of(&e), e.to_string())),
            None => self
                .manager
                .apply(prior, candidate)
                .map_err(|e| (result_of(&e), e.to_string())),
        };
        match outcome {
            Ok(applied) => {
                self.record(
                    applied.previous_revision,
                    Some(applied.revision),
                    Some(applied.digest),
                    "ok",
                );
                Ok(applied.revision)
            }
            Err((result, reason)) => {
                self.record(prior, None, Some(digest), result);
                Err(reason)
            }
        }
    }

    fn record(&self, prior: u64, new: Option<u64>, digest: Option<String>, result: &str) {
        self.audit.record(AuditRecord {
            timestamp_ms: now_ms(),
            request_id: "-".to_owned(),
            actor: "system:sighup".to_owned(),
            action: "reload".to_owned(),
            prior_revision: Some(prior),
            new_revision: new,
            digest,
            result: result.to_owned(),
            tenant: None,
            scope: self.tenants.as_ref().map(|_| "platform".to_owned()),
        });
    }
}
