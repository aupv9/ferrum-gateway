//! HTTP surface of multi-tenant mode: `/v1/tenants/...` and the tenancy-aware variants of the
//! platform endpoints (design section 4.2). Scope resolution lives in `server.rs`; this file
//! decides what each scope may do with each path.

use std::sync::Arc;

use bytes::Bytes;
use ferrum_config::{
    config_digest, sha256_hex,
    tenancy::{parse_slice, slice_canonical_bytes},
};
use ferrum_model::AdminRole;
use ferrum_tenancy::TenantId;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    assets::public_digest,
    redact::{redact_config, redact_slice},
    server::{
        AdminScope, Ctx, Inner, ReqBody, Resp, config_error, error, json_resp, method_not_allowed,
        parse_if_match, run_blocking, truncate, unredact,
    },
    tenants::{MAX_ASSET_BYTES, TenantError, TenantService, valid_asset_name},
};

/// `Some(rest)` when `path` is `/v1/tenants` or below (`rest` is empty or starts with `/`).
pub(crate) fn tenants_subpath(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/tenants")
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn platform_only_path(path: &str) -> bool {
    matches!(
        path,
        "/v1/config" | "/v1/config:validate" | "/v1/config:rollback" | "/v1/status" | "/metrics"
    )
}

fn not_found(ctx: &Ctx) -> Resp {
    error(
        ctx,
        StatusCode::NOT_FOUND,
        "not_found",
        "unknown path",
        None,
    )
}

fn error_with(
    ctx: &Ctx,
    status: StatusCode,
    code: &str,
    message: &str,
    field: Option<&str>,
    violations: &[ferrum_tenancy::Exclusion],
) -> Resp {
    let mut body = json!({
        "code": code,
        "message": truncate(message, 1024),
        "field": field,
        "requestId": ctx.request_id,
    });
    if !violations.is_empty()
        && let (Some(map), Ok(list)) = (body.as_object_mut(), serde_json::to_value(violations))
    {
        map.insert("violations".to_owned(), list);
    }
    json_resp(status, &body)
}

pub(crate) fn result_of(error: &TenantError) -> &'static str {
    match error {
        TenantError::Invalid { .. } => "invalid",
        TenantError::Conflict { .. } | TenantError::AssetInUse(_) => "conflict",
        TenantError::NotRetained(_) | TenantError::NotFound => "not_found",
        TenantError::Unavailable(_) => "unavailable",
        TenantError::Internal(_) => "error",
    }
}

fn tenant_error(ctx: &Ctx, e: &TenantError) -> Resp {
    match e {
        TenantError::Invalid {
            code,
            field,
            message,
            violations,
        } => error_with(
            ctx,
            StatusCode::UNPROCESSABLE_ENTITY,
            code,
            message,
            Some(field),
            violations,
        ),
        TenantError::Conflict { expected, actual } => error(
            ctx,
            StatusCode::PRECONDITION_FAILED,
            "revision_conflict",
            &format!("expected revision {expected}, active revision is {actual}"),
            None,
        ),
        TenantError::NotRetained(r) => error(
            ctx,
            StatusCode::NOT_FOUND,
            "revision_not_retained",
            &format!("revision {r} is not retained"),
            Some("targetRevision"),
        ),
        TenantError::NotFound => error(ctx, StatusCode::NOT_FOUND, "not_found", "not found", None),
        TenantError::AssetInUse(name) => error(
            ctx,
            StatusCode::CONFLICT,
            "asset_in_use",
            &format!("asset {name} is referenced by the live configuration"),
            Some("name"),
        ),
        TenantError::Unavailable(m) => error(
            ctx,
            StatusCode::SERVICE_UNAVAILABLE,
            "apply_unavailable",
            m,
            None,
        ),
        TenantError::Internal(_) => error(
            ctx,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal error",
            None,
        ),
    }
}

fn query_value<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    query?
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)
        .map(|(_, v)| v)
}

/// `?removeTenants=a,b`: at most `MAX_TENANTS` ids of valid grammar.
fn remove_tenants(ctx: &Ctx, query: Option<&str>) -> Result<Vec<String>, Resp> {
    let Some(value) = query_value(query, "removeTenants") else {
        return Ok(Vec::new());
    };
    let bad = || {
        error(
            ctx,
            StatusCode::BAD_REQUEST,
            "invalid_query",
            "removeTenants is a comma separated list of tenant ids",
            Some("removeTenants"),
        )
    };
    let ids: Vec<String> = value
        .split(',')
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .collect();
    if ids.len() > ferrum_model::MAX_TENANTS || ids.iter().any(|id| TenantId::parse(id).is_err()) {
        return Err(bad());
    }
    Ok(ids)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RollbackBody {
    target_revision: u64,
}

fn etag(response: &mut Resp, revision: u64) {
    if let Ok(value) = header::HeaderValue::from_str(&format!("\"{revision}\"")) {
        response.headers_mut().insert(header::ETAG, value);
    }
}

impl Inner {
    fn service(&self) -> Option<Arc<TenantService>> {
        self.tenancy.as_ref().map(|rt| Arc::clone(&rt.service))
    }

    /// A tenant scope may call `/v1/tenants/{own}/...`, `/healthz` and `/readyz` only.
    pub(crate) fn tenancy_gate(&self, ctx: &Ctx, method: &Method, path: &str) -> Option<Resp> {
        if ctx.scope_tenant().is_some() && platform_only_path(path) {
            self.audit(
                ctx,
                &format!("{method} {}", truncate(path, 128)),
                None,
                None,
                None,
                "denied_scope",
            );
            return Some(error(
                ctx,
                StatusCode::FORBIDDEN,
                "platform_only",
                "this endpoint is reserved for the platform operator",
                None,
            ));
        }
        None
    }

    fn deny_read_only(&self, ctx: &Ctx, tenant: &str, action: &str) -> Option<Resp> {
        if ctx.role == AdminRole::ReadOnly {
            self.audit_for(ctx, Some(tenant), action, None, None, None, "denied_role");
            return Some(error(
                ctx,
                StatusCode::FORBIDDEN,
                "read_only_identity",
                "this client identity may only read; a write role is required",
                None,
            ));
        }
        None
    }

    /// Tenant scopes are limited to `maxWritesPerMinute` admin writes (platform scope is not).
    fn rate_limited(&self, ctx: &Ctx, tenant: &str, action: &str) -> Option<Resp> {
        let service = self.service()?;
        ctx.scope_tenant()?;
        match service.check_write_rate(tenant) {
            Ok(()) => None,
            Err(wait) => {
                self.audit_for(ctx, Some(tenant), action, None, None, None, "quota");
                let mut r = error(
                    ctx,
                    StatusCode::TOO_MANY_REQUESTS,
                    "write_rate_exceeded",
                    "too many configuration writes for this tenant; retry later",
                    None,
                );
                let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                if let Ok(value) = header::HeaderValue::from_str(&secs.max(1).to_string()) {
                    r.headers_mut().insert(header::RETRY_AFTER, value);
                }
                Some(r)
            }
        }
    }

    pub(crate) async fn tenants_route<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        method: &Method,
        rest: &str,
    ) -> Resp
    where
        B: ReqBody,
    {
        let Some(service) = self.service() else {
            return not_found(ctx);
        };
        let trimmed = rest.strip_prefix('/').unwrap_or("");
        let segments: Vec<&str> = trimmed.split('/').collect();
        let path_text = format!("{method} /v1/tenants/{}", truncate(trimmed, 128));
        if trimmed.is_empty() {
            if ctx.scope_tenant().is_some() {
                self.audit(ctx, &path_text, None, None, None, "denied_scope");
                return error(
                    ctx,
                    StatusCode::FORBIDDEN,
                    "platform_only",
                    "this endpoint is reserved for the platform operator",
                    None,
                );
            }
            return match *method {
                Method::GET => json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(service.tenant_records()).unwrap_or(Value::Null),
                ),
                _ => method_not_allowed(ctx, "GET"),
            };
        }
        // The tenant segment must be a well-formed id before anything is looked up.
        let Ok(tid) = TenantId::parse(segments.first().copied().unwrap_or("")) else {
            return not_found(ctx);
        };
        let tenant = tid.as_str();
        if let Some(AdminScope::Tenant(own)) = &ctx.scope
            && *own != tid
        {
            // Another tenant and an unknown tenant answer identically (no enumeration).
            self.audit(ctx, &path_text, None, None, None, "denied_scope");
            return not_found(ctx);
        }
        if !service.tenant_exists(tenant) {
            return if ctx.scope_tenant().is_some() {
                not_found(ctx)
            } else {
                error(
                    ctx,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "tenant not found",
                    None,
                )
            };
        }
        let tail: &[&str] = segments.get(1..).unwrap_or(&[]);
        match (tail, method) {
            ([], &Method::GET) => match service.tenant_record(tenant) {
                Some(record) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(record).unwrap_or(Value::Null),
                ),
                None => not_found(ctx),
            },
            ([], _) => method_not_allowed(ctx, "GET"),
            (["config"], &Method::GET) => match service.tenant_slice(tenant) {
                Some((revision, slice)) => {
                    let mut r = json_resp(
                        StatusCode::OK,
                        &json!({
                            "tenant": tenant,
                            "revision": revision,
                            "config": redact_slice(&slice),
                        }),
                    );
                    etag(&mut r, revision);
                    r
                }
                None => not_found(ctx),
            },
            (["config"], &Method::PUT) => self.put_tenant_config(ctx, req, &service, tenant).await,
            (["config"], _) => method_not_allowed(ctx, "GET, PUT"),
            (["config:validate"], &Method::POST) => {
                self.validate_tenant_config(ctx, req, &service, tenant)
                    .await
            }
            (["config:validate"], _) => method_not_allowed(ctx, "POST"),
            (["config:rollback"], &Method::POST) => {
                self.rollback_tenant_config(ctx, req, &service, tenant)
                    .await
            }
            (["config:rollback"], _) => method_not_allowed(ctx, "POST"),
            (["status"], &Method::GET) => match service.tenant_status(tenant) {
                Some(status) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(status).unwrap_or(Value::Null),
                ),
                None => not_found(ctx),
            },
            (["status"], _) => method_not_allowed(ctx, "GET"),
            (["audit"], &Method::GET) => {
                let limit = match query_value(req.uri().query(), "limit") {
                    None => Ok(100),
                    Some(v) => v
                        .parse::<usize>()
                        .ok()
                        .filter(|n| (1..=256).contains(n))
                        .ok_or(()),
                };
                match (limit, &self.tenancy) {
                    (Ok(limit), Some(rt)) => json_resp(
                        StatusCode::OK,
                        &serde_json::to_value(rt.rings.last(tenant, limit)).unwrap_or(Value::Null),
                    ),
                    _ => error(
                        ctx,
                        StatusCode::BAD_REQUEST,
                        "invalid_query",
                        "limit must be a number from 1 to 256",
                        Some("limit"),
                    ),
                }
            }
            (["audit"], _) => method_not_allowed(ctx, "GET"),
            (["metrics"], &Method::GET) => match service.tenant_metrics(tenant) {
                Some(body) => {
                    let mut r = Response::new(Full::new(Bytes::from(body)));
                    r.headers_mut().insert(
                        header::CONTENT_TYPE,
                        header::HeaderValue::from_static("text/plain; version=0.0.4"),
                    );
                    r
                }
                None => error(
                    ctx,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "metrics_unavailable",
                    "no metrics exporter is attached",
                    None,
                ),
            },
            (["metrics"], _) => method_not_allowed(ctx, "GET"),
            (["assets"], &Method::GET) => match service.list_assets(tenant) {
                Ok(assets) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(assets).unwrap_or(Value::Null),
                ),
                Err(e) => tenant_error(ctx, &e),
            },
            (["assets"], _) => method_not_allowed(ctx, "GET"),
            (["assets", name], &Method::PUT) => {
                self.put_asset(ctx, req, &service, tenant, name).await
            }
            (["assets", name], &Method::DELETE) => {
                self.delete_asset(ctx, &service, tenant, name).await
            }
            // Contents are write-only: there is deliberately no GET of a single asset.
            (["assets", _], _) => method_not_allowed(ctx, "PUT, DELETE"),
            _ => not_found(ctx),
        }
    }

    fn finish_tenant_write(
        &self,
        ctx: &Ctx,
        action: &str,
        tenant: &str,
        expected: u64,
        digest: Option<String>,
        outcome: Result<crate::tenants::TenantWrite, TenantError>,
    ) -> Resp {
        match outcome {
            Ok(write) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    action,
                    Some(expected),
                    Some(write.tenant_revision),
                    digest,
                    "ok",
                );
                json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(&write).unwrap_or(Value::Null),
                )
            }
            Err(e) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    action,
                    Some(expected),
                    None,
                    digest,
                    result_of(&e),
                );
                tenant_error(ctx, &e)
            }
        }
    }

    /// Body of a slice write: read within `min(admin.maxBodyBytes, maxConfigBytes)` and parse.
    async fn read_slice<B>(
        &self,
        ctx: &Ctx,
        req: Request<B>,
        service: &Arc<TenantService>,
        tenant: &str,
    ) -> Result<ferrum_model::TenantSlice, Resp>
    where
        B: ReqBody,
    {
        let limit = service
            .max_config_bytes(tenant)
            .map_or(self.max_body, |cap| cap.min(self.max_body));
        let bytes = self.read_document(ctx, req, limit).await?;
        let bytes = bytes.to_vec();
        match run_blocking(move || parse_slice(&bytes)).await {
            Ok(Ok(slice)) => Ok(slice),
            Ok(Err(e)) => Err(config_error(ctx, &e)),
            Err(_) => Err(error(
                ctx,
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "internal error",
                None,
            )),
        }
    }

    async fn put_tenant_config<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        service: &Arc<TenantService>,
        tenant: &str,
    ) -> Resp
    where
        B: ReqBody,
    {
        if let Some(r) = self.deny_read_only(ctx, tenant, "tenant.apply") {
            return r;
        }
        if let Some(r) = self.rate_limited(ctx, tenant, "tenant.apply") {
            return r;
        }
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => {
                self.manager.record_rejected();
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.apply",
                    None,
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let slice = match self
            .read_slice(ctx, req, service, tenant)
            .await
            .and_then(|slice| match service.tenant_slice(tenant) {
                Some((revision, current)) if revision == expected => unredact(ctx, slice, &current),
                _ => Ok(slice), // refused as a conflict below
            }) {
            Ok(s) => s,
            Err(r) => {
                self.manager.record_rejected();
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.apply",
                    Some(expected),
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let digest = sha256_hex(&slice_canonical_bytes(&slice));
        let worker = Arc::clone(service);
        let name = tenant.to_owned();
        let outcome = run_blocking(move || worker.put_tenant(&name, expected, slice))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        self.finish_tenant_write(ctx, "tenant.apply", tenant, expected, Some(digest), outcome)
    }

    async fn validate_tenant_config<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        service: &Arc<TenantService>,
        tenant: &str,
    ) -> Resp
    where
        B: ReqBody,
    {
        if let Some(r) = self.deny_read_only(ctx, tenant, "tenant.validate") {
            return r;
        }
        // Review fix R2: a validate is a full compose + preflight, so it spends the write budget.
        if let Some(r) = self.rate_limited(ctx, tenant, "tenant.validate") {
            return r;
        }
        let slice = match self
            .read_slice(ctx, req, service, tenant)
            .await
            .and_then(|slice| match service.tenant_slice(tenant) {
                Some((_, current)) => unredact(ctx, slice, &current),
                None => Ok(slice),
            }) {
            Ok(s) => s,
            Err(r) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.validate",
                    None,
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let digest = sha256_hex(&slice_canonical_bytes(&slice));
        let worker = Arc::clone(service);
        let name = tenant.to_owned();
        let outcome = run_blocking(move || worker.validate_tenant(&name, slice))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        match outcome {
            Ok(preview) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.validate",
                    None,
                    None,
                    Some(digest),
                    "ok",
                );
                json_resp(
                    StatusCode::OK,
                    &serde_json::to_value(preview).unwrap_or(Value::Null),
                )
            }
            Err(e) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.validate",
                    None,
                    None,
                    Some(digest),
                    result_of(&e),
                );
                tenant_error(ctx, &e)
            }
        }
    }

    async fn rollback_tenant_config<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        service: &Arc<TenantService>,
        tenant: &str,
    ) -> Resp
    where
        B: ReqBody,
    {
        if let Some(r) = self.deny_read_only(ctx, tenant, "tenant.rollback") {
            return r;
        }
        if let Some(r) = self.rate_limited(ctx, tenant, "tenant.rollback") {
            return r;
        }
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => {
                self.manager.record_rejected();
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.rollback",
                    None,
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let bytes = match self.read_body(ctx, req).await {
            Ok(b) => b,
            Err(r) => {
                self.manager.record_rejected();
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.rollback",
                    Some(expected),
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let Ok(body) = serde_json::from_slice::<RollbackBody>(&bytes) else {
            self.manager.record_rejected();
            self.audit_for(
                ctx,
                Some(tenant),
                "tenant.rollback",
                Some(expected),
                None,
                None,
                "invalid",
            );
            return error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "expected JSON {\"targetRevision\": <number>}",
                Some("targetRevision"),
            );
        };
        let worker = Arc::clone(service);
        let name = tenant.to_owned();
        let outcome =
            run_blocking(move || worker.rollback_tenant(&name, expected, body.target_revision))
                .await
                .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        self.finish_tenant_write(ctx, "tenant.rollback", tenant, expected, None, outcome)
    }

    async fn put_asset<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        service: &Arc<TenantService>,
        tenant: &str,
        name: &str,
    ) -> Resp
    where
        B: ReqBody,
    {
        if let Some(r) = self.deny_read_only(ctx, tenant, "tenant.asset.put") {
            return r;
        }
        if let Some(r) = self.rate_limited(ctx, tenant, "tenant.asset.put") {
            return r;
        }
        if !valid_asset_name(name) {
            self.audit_for(
                ctx,
                Some(tenant),
                "tenant.asset.put",
                None,
                None,
                None,
                "invalid",
            );
            return error(
                ctx,
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_asset",
                "asset names are [a-z0-9._-], 1 to 64 characters, no leading dot",
                Some("name"),
            );
        }
        let bytes = match self.read_body_limited(ctx, req, MAX_ASSET_BYTES).await {
            Ok(b) => b,
            Err(r) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.asset.put",
                    None,
                    None,
                    None,
                    "invalid",
                );
                return r;
            }
        };
        let digest = public_digest(&bytes);
        let worker = Arc::clone(service);
        let (owner, file) = (tenant.to_owned(), name.to_owned());
        let outcome = run_blocking(move || worker.put_asset(&owner, &file, &bytes))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        match outcome {
            Ok(write) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.asset.put",
                    None,
                    write.composed_revision,
                    digest,
                    if write.waiting.is_some() {
                        "pending"
                    } else {
                        "ok"
                    },
                );
                let mut body = serde_json::to_value(&write.asset).unwrap_or(Value::Null);
                if let (Some(map), Some(rev)) = (body.as_object_mut(), write.composed_revision) {
                    map.insert("composedRevision".to_owned(), json!(rev));
                }
                let Some(reason) = write.waiting else {
                    return json_resp(StatusCode::OK, &body);
                };
                if let Some(map) = body.as_object_mut() {
                    map.insert("message".to_owned(), json!(reason));
                }
                json_resp(StatusCode::ACCEPTED, &body)
            }
            Err(e) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.asset.put",
                    None,
                    None,
                    digest,
                    result_of(&e),
                );
                tenant_error(ctx, &e)
            }
        }
    }

    async fn delete_asset(
        self: &Arc<Self>,
        ctx: &Ctx,
        service: &Arc<TenantService>,
        tenant: &str,
        name: &str,
    ) -> Resp {
        if let Some(r) = self.deny_read_only(ctx, tenant, "tenant.asset.delete") {
            return r;
        }
        if let Some(r) = self.rate_limited(ctx, tenant, "tenant.asset.delete") {
            return r;
        }
        let worker = Arc::clone(service);
        let (owner, file) = (tenant.to_owned(), name.to_owned());
        let outcome = run_blocking(move || worker.delete_asset(&owner, &file))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        match outcome {
            Ok(()) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.asset.delete",
                    None,
                    None,
                    None,
                    "ok",
                );
                json_resp(StatusCode::OK, &json!({"deleted": name}))
            }
            Err(e) => {
                self.audit_for(
                    ctx,
                    Some(tenant),
                    "tenant.asset.delete",
                    None,
                    None,
                    None,
                    result_of(&e),
                );
                tenant_error(ctx, &e)
            }
        }
    }

    // ----------------------------------------------- platform endpoints

    pub(crate) fn get_config_tenancy(&self, ctx: &Ctx, query: Option<&str>) -> Resp {
        let Some(service) = self.service() else {
            return not_found(ctx);
        };
        match query_value(query, "view") {
            None => {
                let (platform, base) = service.platform_view();
                let (composed, _) = service.composed_view();
                let mut r = json_resp(
                    StatusCode::OK,
                    &json!({
                        "revision": platform,
                        "composedRevision": composed,
                        "config": redact_config(&base),
                    }),
                );
                etag(&mut r, platform);
                r
            }
            Some("composed") => {
                let (platform, _) = service.platform_view();
                let (composed, config) = service.composed_view();
                json_resp(
                    StatusCode::OK,
                    &json!({
                        "revision": composed,
                        "platformRevision": platform,
                        "view": "composed",
                        "config": redact_config(&config),
                    }),
                )
            }
            Some(_) => error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_query",
                "view must be omitted or `composed`",
                Some("view"),
            ),
        }
    }

    fn platform_write_body(write: &crate::tenants::PlatformWrite) -> Value {
        json!({
            "revision": write.applied.revision,
            "previousRevision": write.applied.previous_revision,
            "digest": write.applied.digest,
            "platformRevision": write.platform_revision,
            "composedRevision": write.applied.revision,
            "excluded": write.excluded,
        })
    }

    fn finish_platform_write(
        &self,
        ctx: &Ctx,
        action: &str,
        expected: u64,
        digest: Option<String>,
        outcome: Result<crate::tenants::PlatformWrite, TenantError>,
    ) -> Resp {
        if let Some(rt) = &self.tenancy {
            rt.rings.retain(|id| rt.service.tenant_exists(id));
        }
        match outcome {
            Ok(write) => {
                self.audit(
                    ctx,
                    action,
                    Some(write.applied.previous_revision),
                    Some(write.applied.revision),
                    Some(write.applied.digest.clone()),
                    "ok",
                );
                json_resp(StatusCode::OK, &Self::platform_write_body(&write))
            }
            Err(e) => {
                self.audit(ctx, action, Some(expected), None, digest, result_of(&e));
                tenant_error(ctx, &e)
            }
        }
    }

    pub(crate) async fn put_config_tenancy<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        query: Option<&str>,
    ) -> Resp
    where
        B: ReqBody,
    {
        let Some(service) = self.service() else {
            return not_found(ctx);
        };
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "apply", None, None, None, "invalid");
                return r;
            }
        };
        let remove = match remove_tenants(ctx, query) {
            Ok(r) => r,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "apply", Some(expected), None, None, "invalid");
                return r;
            }
        };
        let config = match self.read_config_body(ctx, req).await.and_then(|c| {
            let (revision, base) = service.platform_view();
            if revision == expected {
                unredact(ctx, c, &base)
            } else {
                Ok(c) // refused as a conflict below
            }
        }) {
            Ok(c) => c,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "apply", Some(expected), None, None, "invalid");
                return r;
            }
        };
        let digest = config_digest(&config);
        let outcome = run_blocking(move || service.put_platform(Some(expected), config, &remove))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        self.finish_platform_write(ctx, "apply", expected, Some(digest), outcome)
    }

    pub(crate) async fn validate_config_tenancy<B>(
        self: &Arc<Self>,
        ctx: &Ctx,
        req: Request<B>,
        query: Option<&str>,
    ) -> Resp
    where
        B: ReqBody,
    {
        let Some(service) = self.service() else {
            return not_found(ctx);
        };
        let current = service.platform_revision();
        let remove = match remove_tenants(ctx, query) {
            Ok(r) => r,
            Err(r) => {
                self.audit(ctx, "validate", Some(current), None, None, "invalid");
                return r;
            }
        };
        let config = match self
            .read_config_body(ctx, req)
            .await
            .and_then(|c| unredact(ctx, c, &service.platform_view().1))
        {
            Ok(c) => c,
            Err(r) => {
                self.audit(ctx, "validate", Some(current), None, None, "invalid");
                return r;
            }
        };
        let outcome = run_blocking(move || service.validate_platform(config, &remove))
            .await
            .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        match outcome {
            Ok(preview) => {
                self.audit(
                    ctx,
                    "validate",
                    Some(current),
                    None,
                    Some(preview.digest.clone()),
                    "ok",
                );
                json_resp(
                    StatusCode::OK,
                    &json!({
                        "valid": true,
                        "digest": preview.digest,
                        "excluded": preview.excluded,
                    }),
                )
            }
            Err(e) => {
                self.audit(ctx, "validate", Some(current), None, None, result_of(&e));
                tenant_error(ctx, &e)
            }
        }
    }

    pub(crate) async fn rollback_tenancy<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        let Some(service) = self.service() else {
            return not_found(ctx);
        };
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "rollback", None, None, None, "invalid");
                return r;
            }
        };
        let bytes = match self.read_body(ctx, req).await {
            Ok(b) => b,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "rollback", Some(expected), None, None, "invalid");
                return r;
            }
        };
        let Ok(body) = serde_json::from_slice::<RollbackBody>(&bytes) else {
            self.manager.record_rejected();
            self.audit(ctx, "rollback", Some(expected), None, None, "invalid");
            return error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "expected JSON {\"targetRevision\": <number>}",
                Some("targetRevision"),
            );
        };
        let outcome =
            run_blocking(move || service.rollback_platform(expected, body.target_revision))
                .await
                .unwrap_or_else(|e| Err(TenantError::Internal(e.to_string())));
        self.finish_platform_write(ctx, "rollback", expected, None, outcome)
    }
}
