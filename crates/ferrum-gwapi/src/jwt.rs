//! JWT authentication on Kubernetes Gateways (FR-12 on the Gateway API path, ADR 0009). Pure: no I/O.
//!
//! The platform policy document (parsed by the controller) binds a JWT policy to HTTPRoutes and
//! GRPCRoutes by their original identity (kind, namespace, name). [`crate::translate_gateway`]
//! writes `auth.jwt` on **every** compiled route of a bound object, on every Gateway it is attached
//! to, redirect rules included. A bound route is therefore authenticated or not served: whatever
//! prevents it from being compiled (tenant policy, budgets, validation) refuses the route, it never
//! drops the policy.
//!
//! The policy travels in [`crate::Options`]; without one, or on a Gateway without a bound route,
//! the output is byte-identical to the translation without the feature.

use std::collections::{BTreeMap, BTreeSet};

use ferrum_config::TargetKind;
use ferrum_k8s_contract::Asset;
use ferrum_model::{JwtAuth, RouteAuth};

use crate::ObjectKey;
use crate::ratelimit::{TargetRef, is_label, is_object_name};

/// Upper bound of targets in one document.
pub const MAX_JWT_TARGETS: usize = 1_000;

/// The platform JWT policy document, as the controller parsed it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JwtPolicy {
    pub policies: Vec<JwtPolicyEntry>,
}

/// One `policies[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtPolicyEntry {
    /// DNS label, unique in the document (logs and errors only; not part of the config).
    pub name: String,
    pub targets: Vec<TargetRef>,
    /// What every compiled route of a target gets.
    pub auth: JwtAuth,
    /// The inline key set `auth.jwks.file` points at (`assets/<id>`): public keys, distributed
    /// with the config Secret. `None` when the keys come from a URL.
    pub jwks: Option<Asset>,
}

/// State of one target (label `state` of `ferrum_controller_jwt_targets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum JwtTargetState {
    /// The published config of the Gateway enforces the policy on the route.
    Active,
    /// The route is not served on the Gateway (see its `Accepted` condition).
    Refused,
    /// The Gateway's candidate config is not in force (refused before publication, or rejected by
    /// the pods): the last good revision keeps serving the route, possibly from before the policy.
    NotApplied,
    /// On no Gateway: no such route, or it is attached to none. A mistyped target ends up here,
    /// and the route it was meant for is served WITHOUT authentication.
    Unmatched,
}

impl JwtTargetState {
    pub const ALL: [JwtTargetState; 4] = [
        JwtTargetState::Active,
        JwtTargetState::Refused,
        JwtTargetState::NotApplied,
        JwtTargetState::Unmatched,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            JwtTargetState::Active => "active",
            JwtTargetState::Refused => "refused",
            JwtTargetState::NotApplied => "not_applied",
            JwtTargetState::Unmatched => "unmatched",
        }
    }
}

/// A target whose route has a parentRef to the translated Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtBinding {
    /// Position in [`JwtPolicy::targets`].
    pub target: usize,
    /// The route as named in [`crate::RouteStatusOut::route`].
    pub route: ObjectKey,
    /// Compiled routes carrying the policy were emitted.
    pub emitted: bool,
}

impl JwtPolicy {
    /// Every target in document order, with its policy.
    pub fn targets(&self) -> impl Iterator<Item = (&JwtPolicyEntry, &TargetRef)> {
        self.policies
            .iter()
            .flat_map(|p| p.targets.iter().map(move |t| (p, t)))
    }

    pub fn target_count(&self) -> usize {
        self.policies.iter().map(|p| p.targets.len()).sum()
    }

    /// The document rules that do not depend on the cluster. Errors name the field path only. An
    /// invalid document never becomes active: the controller refuses to start.
    pub fn validate(&self) -> Result<(), String> {
        let mut names = BTreeSet::new();
        let mut bound: BTreeMap<(u8, &str, &str), &str> = BTreeMap::new();
        for (i, p) in self.policies.iter().enumerate() {
            let base = format!("policies[{i}]");
            if !is_label(&p.name) {
                return Err(format!("{base}.name: expected a DNS label"));
            }
            if !names.insert(p.name.as_str()) {
                return Err(format!("{base}.name: duplicate policy name"));
            }
            if p.targets.is_empty() {
                return Err(format!("{base}.targetRefs: expected at least one target"));
            }
            for (j, t) in p.targets.iter().enumerate() {
                let field = format!("{base}.targetRefs[{j}]");
                if !is_label(&t.key.namespace) || !is_object_name(&t.key.name) {
                    return Err(format!("{field}: expected a namespace and an object name"));
                }
                if let Some(other) = bound.insert(t.rank(), p.name.as_str()) {
                    return Err(if other == p.name {
                        format!("{field}: duplicate target")
                    } else {
                        format!(
                            "{field}: the route is already bound by policy \"{other}\" (a route takes at most one JWT policy)"
                        )
                    });
                }
            }
            if p.auth.hmac_secret_file.is_some() || p.auth.algorithms.iter().any(|a| a.is_hmac()) {
                return Err(format!(
                    "{base}.algorithms: HS* algorithms are not supported on Kubernetes"
                ));
            }
            ferrum_config::validate_jwt_auth(&p.auth, &base)
                .map_err(|e| format!("{}: {}", e.field(), e.message()))?;
        }
        if self.target_count() > MAX_JWT_TARGETS {
            return Err(format!(
                "policies: expected at most {MAX_JWT_TARGETS} targets in total"
            ));
        }
        Ok(())
    }
}

/// What a bound route gets.
#[derive(Clone)]
pub(crate) struct JwtBind {
    pub(crate) target: usize,
    pub(crate) auth: RouteAuth,
    pub(crate) jwks: Option<Asset>,
}

/// Target lookup by original identity, built once per Gateway translation.
pub(crate) struct JwtBinder<'a> {
    by_route: BTreeMap<(u8, &'a str, &'a str), (usize, &'a JwtPolicyEntry)>,
}

impl<'a> JwtBinder<'a> {
    pub(crate) fn new(policy: &'a JwtPolicy) -> Self {
        Self {
            by_route: policy
                .targets()
                .enumerate()
                .map(|(index, (entry, target))| (target.rank(), (index, entry)))
                .collect(),
        }
    }

    pub(crate) fn bind(&self, kind: TargetKind, key: &ObjectKey) -> Option<JwtBind> {
        let probe = TargetRef {
            kind,
            key: key.clone(),
        };
        self.by_route
            .get(&probe.rank())
            .map(|(target, entry)| JwtBind {
                target: *target,
                auth: RouteAuth {
                    jwt: Some(entry.auth.clone()),
                },
                jwks: entry.jwks.clone(),
            })
    }
}
