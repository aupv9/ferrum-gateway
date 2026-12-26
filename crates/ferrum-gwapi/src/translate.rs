//! Gateway translation (design section 7.1). Pure: no I/O, no clock, no randomness.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use ferrum_k8s_contract::Asset;
use ferrum_model::{
    Config, Endpoint, HeaderEntry, HeaderMatch, HeaderRules, HeaderTransforms, Limits, Listener,
    ListenerCertificate, ListenerProtocol, ListenerTls, MAX_CORS_ENTRIES, MAX_RETRY_ATTEMPTS,
    MAX_RETRY_BACKOFF_MS, MAX_RETRY_CODES, MAX_ROUTE_MIRRORS, MirrorFraction, PathModifier,
    QueryMatch, RedirectScheme, RetryPolicy, Route, RouteAuth, RouteBackend, RouteCors,
    RouteMirror, RouteRedirect, RouteRewrite, Upstream, UpstreamProtocol,
};
use gateway_api::apis::standard::gateways::{
    GatewayListeners, GatewayListenersAllowedRoutesNamespacesFrom,
    GatewayListenersAllowedRoutesNamespacesSelector, GatewayListenersTlsMode,
};
use gateway_api::apis::standard::httproutes::{
    HttpRouteParentRefs, HttpRouteRules, HttpRouteRulesBackendRefs,
    HttpRouteRulesBackendRefsFiltersType, HttpRouteRulesFilters, HttpRouteRulesFiltersCors,
    HttpRouteRulesFiltersRequestHeaderModifier, HttpRouteRulesFiltersRequestMirror,
    HttpRouteRulesFiltersRequestRedirectPathType, HttpRouteRulesFiltersRequestRedirectScheme,
    HttpRouteRulesFiltersType, HttpRouteRulesFiltersUrlRewritePathType, HttpRouteRulesMatches,
    HttpRouteRulesMatchesHeadersType, HttpRouteRulesMatchesMethod, HttpRouteRulesMatchesPathType,
    HttpRouteRulesMatchesQueryParamsType, HttpRouteRulesRetry,
};

use ferrum_config::{MAX_CERTIFICATE_HOSTS, name_covers};

use crate::delegated::{Delegation, Owner};
use crate::hostname::{effective_hosts, valid_host};
use crate::jwt::{JwtBinder, JwtBinding};
use crate::ratelimit::{Bind, Binder, RateLimitBindings, RateLimitInput};
use crate::{
    ClusterView, Condition, Dependencies, GatewayOutcome, GatewayStatusOut, HTTPRoute,
    ListenerStatusOut, ObjectKey, Options, ParentStatusOut, RouteStatusOut, SecretLookup,
    ServicePort,
};

const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";
const MAX_MATCHES_PER_ROUTE: usize = 16;
const MAX_BACKENDS: usize = 64;

pub(crate) fn cond(
    type_: &str,
    status: bool,
    reason: &str,
    message: impl Into<String>,
) -> Condition {
    Condition {
        type_: type_.to_owned(),
        status,
        reason: reason.to_owned(),
        message: message.into(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Proto {
    Http,
    Https,
    Unsupported,
}

struct ListenerInfo<'a> {
    spec: &'a GatewayListeners,
    proto: Proto,
    port: u16,
    hostname: Option<String>,
    supported_kinds: Vec<(String, String)>,
    accepted: Condition,
    conflicted: Condition,
    resolved: Condition,
    /// First valid certificate (cert asset id, key asset id).
    cert: Option<(String, String)>,
    /// DNS names of `cert`.
    cert_names: Vec<String>,
    cert_ok: bool,
    programmable: bool,
    attached: BTreeSet<ObjectKey>,
}

impl ListenerInfo<'_> {
    fn name(&self) -> &str {
        &self.spec.name
    }
    fn fully_valid(&self) -> bool {
        self.accepted.status && !self.conflicted.status && self.resolved.status
    }
}

struct Ctx<'a> {
    view: &'a dyn ClusterView,
    gw_ns: String,
    deps: Dependencies,
    assets: BTreeMap<String, Asset>,
    /// Delegated multi-tenancy (None = v0.3 behaviour, byte for byte).
    deleg: Option<Delegation>,
    gw_owner: Owner,
    route_owner: Owner,
    /// GRPCRoute support is advertised (`GRPCRoute` in the supported features): HTTP(S) listeners then
    /// admit GRPCRoutes by default.
    grpc_kind: bool,
    /// Keys of routes lowered from a GRPCRoute (see `crate::grpc`).
    grpc_routes: BTreeSet<ObjectKey>,
}

impl Ctx<'_> {
    /// Kind of the object the route was read from.
    fn origin_kind(&self, route: &ObjectKey) -> &'static str {
        if self.grpc_routes.contains(route) {
            crate::grpc::GRPC_ROUTE_KIND
        } else {
            "HTTPRoute"
        }
    }

    /// Tenant owner of a namespace; the platform when delegation is off.
    fn ns_owner(&mut self, ns: &str) -> Owner {
        let Some(deleg) = self.deleg.as_mut() else {
            return Owner::Platform;
        };
        self.deps.tenant_namespaces.insert(ns.to_owned());
        let labels = self.view.namespace_labels(ns);
        deleg.resolve_owner(ns, labels.as_ref())
    }

    /// Hosts the current route's owner may serve (identity without delegation).
    fn visible_hosts(&self, hosts: Vec<String>) -> Vec<String> {
        match &self.deleg {
            Some(d) => d.visible_hosts(&self.route_owner, hosts),
            None => hosts,
        }
    }
}

pub(crate) fn translate(
    view: &dyn ClusterView,
    gw_key: &ObjectKey,
    opts: &Options,
    rate_limits: Option<&RateLimitInput<'_>>,
) -> (GatewayOutcome, RateLimitBindings) {
    let mut out = empty_outcome(0);
    let Some(gw) = view.gateway(gw_key) else {
        return (out, RateLimitBindings::default());
    };
    out.gateway.generation = gw.metadata.generation.unwrap_or(0);
    let class_ours = view
        .gateway_class(&gw.spec.gateway_class_name)
        .is_some_and(|class| class.spec.controller_name == opts.controller_name);
    if !class_ours {
        return (out, RateLimitBindings::default());
    }
    out.owned = true;
    if let Some(infra) = &gw.spec.infrastructure {
        out.infrastructure = crate::Infrastructure {
            labels: sanitize_infra(infra.labels.as_ref()),
            annotations: sanitize_infra(infra.annotations.as_ref()),
        };
    }

    let mut ctx = Ctx {
        view,
        gw_ns: gw_key.namespace.clone(),
        deps: Dependencies::default(),
        assets: BTreeMap::new(),
        deleg: opts.tenancy.as_ref().map(|p| Delegation::new(p.clone())),
        gw_owner: Owner::Platform,
        route_owner: Owner::Platform,
        grpc_kind: opts.supported_features.iter().any(|f| f == "GRPCRoute"),
        grpc_routes: BTreeSet::new(),
    };
    if ctx.deleg.is_some() {
        ctx.gw_owner = ctx.ns_owner(&gw_key.namespace);
    }
    let mut listeners = analyze_listeners(&mut ctx, gw_key, &gw.spec.listeners);
    let mut certificates = plan_certificates(&mut listeners);

    // Routes, oldest first then by name (spec precedence), so that `order` is deterministic.
    let mut routes: Vec<_> = view
        .routes_for_gateway(gw_key)
        .into_iter()
        .map(|route| (route_key(&route), route))
        .collect();
    routes.sort_by(|(ka, a), (kb, b)| {
        a.metadata
            .creation_timestamp
            .cmp(&b.metadata.creation_timestamp)
            .then_with(|| ka.cmp(kb))
    });
    routes.dedup_by(|a, b| a.0 == b.0);
    ctx.grpc_routes = routes
        .iter()
        .filter(|(_, r)| crate::grpc::is_grpc(r))
        .map(|(k, _)| k.clone())
        .collect();

    // FR-19: targets are resolved by original object identity before anything is emitted.
    let mut binder = rate_limits.map(|input| Binder::new(input, gw_key));
    let jwt_binder = opts.jwt.as_deref().map(JwtBinder::new);
    let mut upstreams: BTreeMap<String, Upstream> = BTreeMap::new();
    let mut emitted: Vec<Route> = Vec::new();
    let mut route_status = Vec::new();

    // GatewayHTTPListenerIsolation: on a port shared by HTTP listeners with different hostnames,
    // each listener's routes only see the requests whose host that listener owns most specifically.
    let isolated_ports: BTreeSet<u16> = {
        let mut by_port: BTreeMap<u16, BTreeSet<Option<&str>>> = BTreeMap::new();
        for listener in listeners
            .iter()
            .filter(|l| l.programmable && l.proto == Proto::Http)
        {
            by_port
                .entry(listener.port)
                .or_default()
                .insert(listener.hostname.as_deref());
        }
        by_port
            .into_iter()
            .filter(|(_, hosts)| hosts.len() > 1)
            .map(|(port, _)| port)
            .collect()
    };

    for (position, (key, route)) in routes.iter().enumerate() {
        if ctx.deleg.is_some() {
            ctx.route_owner = ctx.ns_owner(&key.namespace);
        }
        let route_owner = ctx.route_owner.clone();
        let analysis = analyze_route(&mut ctx, key, route, &mut upstreams);
        // Policies bind the original object, not the lowered route.
        let (origin_kind, origin) = match crate::grpc::origin_key(route) {
            Some(origin) if ctx.grpc_routes.contains(key) => {
                (ferrum_config::TargetKind::GrpcRoute, origin)
            }
            _ => (ferrum_config::TargetKind::HttpRoute, key.clone()),
        };
        let bind = match &binder {
            Some(b) => b.bind(origin_kind, &origin, &route_owner),
            None => Bind::Free,
        };
        let jwt = jwt_binder
            .as_ref()
            .and_then(|b| b.bind(origin_kind, &origin));
        let auth = jwt.as_ref().map(|j| &j.auth);
        let refusal = match &bind {
            Bind::Refused(_, _, why) => Some(why.clone()),
            _ => None,
        };
        let mut refused = false;
        let mut parents = Vec::new();
        // (port, isolation scope) -> hosts the route serves there.
        let mut served: Served = BTreeMap::new();
        let mut accepted_any = false;
        let mut attached: Vec<usize> = Vec::new();
        let route_hosts = route_hostnames(route);
        for parent in route.spec.parent_refs.iter().flatten() {
            if !parent_is(parent, gw_key, &key.namespace) {
                continue;
            }
            let mut result = attach(&mut ctx, &listeners, parent, key, gw_key, &route_hosts);
            if result.accepted.status
                && let Some(why) = &analysis.unsupported
            {
                result.accepted = cond("Accepted", false, "UnsupportedValue", why.clone());
                result.admitted.clear();
            }
            // A bound route is enforced or not served on this Gateway, never served unlimited.
            if result.accepted.status
                && let Some(why) = &refusal
            {
                result.accepted = cond("Accepted", false, "UnsupportedValue", why.clone());
                result.admitted.clear();
                refused = true;
            }
            if result.accepted.status {
                accepted_any = true;
                for &index in &result.admitted {
                    let listener = &listeners[index];
                    let hosts = ctx
                        .visible_hosts(effective_hosts(listener.hostname.as_deref(), &route_hosts));
                    for host in hosts {
                        if listener.programmable {
                            let scope = isolated_ports.contains(&listener.port).then(|| {
                                listener.hostname.clone().unwrap_or_else(|| "*".to_owned())
                            });
                            served
                                .entry((listener.port, scope))
                                .or_default()
                                .insert(host);
                        }
                    }
                }
            }
            attached.extend(result.admitted.iter().copied());
            parents.push(ParentStatusOut {
                parent_ref: serde_json::to_value(parent).unwrap_or(serde_json::Value::Null),
                conditions: vec![result.accepted, analysis.resolved.clone()],
            });
        }
        if parents.is_empty() {
            continue;
        }
        if refused && let (Some(b), Bind::Refused(targets, state, why)) = (binder.as_mut(), &bind) {
            b.refused(targets, *state, &route_owner, why);
        }
        let first_emitted = emitted.len();
        if accepted_any && let Some(deleg) = ctx.deleg.as_mut() {
            // Budget pass, in precedence order: the oldest routes keep their place.
            let mut probe = Vec::new();
            emit_routes(&mut probe, position, key, &analysis, &served, auth);
            match deleg.charge(&route_owner, &probe, &upstreams) {
                None => {
                    if let Owner::Tenant(t) = &route_owner {
                        for r in &mut probe {
                            r.id = ferrum_tenancy::qualify(t, &r.id);
                            r.tenant = Some(t.clone());
                        }
                    }
                    emitted.extend(probe);
                }
                Some(why) => {
                    attached.clear();
                    for p in &mut parents {
                        if p.conditions.first().is_some_and(|c| c.status) {
                            p.conditions[0] =
                                cond("Accepted", false, "TenantQuotaExceeded", why.clone());
                        }
                    }
                }
            }
        } else if accepted_any {
            emit_routes(&mut emitted, position, key, &analysis, &served, auth);
        }
        if let (Some(b), Bind::Bound(Some(target))) = (binder.as_mut(), &bind) {
            b.emitted(*target, &emitted[first_emitted..]);
        }
        if let Some(j) = jwt {
            if let Some(asset) = j.jwks {
                ctx.assets.insert(asset.id.clone(), asset);
            }
            out.jwt_bindings.push(JwtBinding {
                target: j.target,
                route: key.clone(),
                emitted: emitted.len() > first_emitted,
            });
        }
        for index in attached {
            listeners[index].attached.insert(key.clone());
        }
        if let Some(deleg) = ctx.deleg.as_mut() {
            const DENIED: [&str; 4] = [
                "TenantNotPermitted",
                "HostNotOwned",
                "TenantQuotaExceeded",
                "RefNotPermitted",
            ];
            if parents
                .iter()
                .flat_map(|p| &p.conditions)
                .any(|c| !c.status && DENIED.contains(&c.reason.as_str()))
            {
                deleg.note_excluded(&route_owner);
            }
        }
        route_status.push(RouteStatusOut {
            route: key.clone(),
            generation: route.metadata.generation.unwrap_or(0),
            parents,
        });
    }

    // Config.
    let ports: BTreeMap<u16, Proto> = listeners
        .iter()
        .filter(|l| l.programmable)
        .map(|l| (l.port, l.proto))
        .collect();
    let mut config_listeners = Vec::new();
    let mut service_ports = Vec::new();
    for (port, proto) in ports {
        let tls = (proto == Proto::Https).then(|| ListenerTls {
            cert_file: None,
            key_file: None,
            certificates: certificates.remove(&port).unwrap_or_default(),
            strict_sni: false,
        });
        config_listeners.push(Listener {
            name: format!("p{port}"),
            bind: SocketAddr::new(opts.listen_ip, port),
            protocol: if proto == Proto::Https {
                ListenerProtocol::Https
            } else {
                ListenerProtocol::Http
            },
            tls,
            tenant: None,
            max_connections: None,
        });
        service_ports.push(ServicePort {
            name: format!("p{port}"),
            port,
            protocol: "TCP".to_owned(),
        });
    }
    emitted.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
    let used: BTreeSet<&str> = emitted
        .iter()
        .flat_map(route_upstream_ids)
        .filter(|id| !id.is_empty())
        .collect();
    let config_upstreams: Vec<Upstream> = upstreams
        .into_values()
        .filter(|upstream| used.contains(upstream.id.as_str()))
        .collect();
    let tenancy = ctx
        .deleg
        .as_ref()
        .and_then(|d| d.tenancy_subset(gw_key, &emitted, &config_upstreams));
    out.config = Config {
        api_version: ferrum_model::API_VERSION.to_owned(),
        listeners: config_listeners,
        routes: emitted,
        upstreams: config_upstreams,
        limits: Limits::default(),
        admin: None,
        telemetry: None,
        tenancy,
        rate_limit_backend: None,
        distributed_rate_limits: Vec::new(),
    };
    out.assets = referenced_assets(&out.config, &ctx.assets);
    out.listener_hash = ferrum_k8s_contract::listener_hash(&out.config);
    out.service_ports = service_ports;

    // Gateway status.
    let any_accepted = listeners
        .iter()
        .any(|l| l.accepted.status && !l.conflicted.status);
    let all_valid = listeners.iter().all(ListenerInfo::fully_valid);
    let accepted = if gw.spec.addresses.as_ref().is_some_and(|a| !a.is_empty()) {
        cond(
            "Accepted",
            false,
            "UnsupportedAddress",
            "spec.addresses is not supported",
        )
    } else if let Some(r) = gw
        .spec
        .infrastructure
        .as_ref()
        .and_then(|i| i.parameters_ref.as_ref())
    {
        // No parametersRef kind is implemented: every reference is unsupported or unresolvable.
        cond(
            "Accepted",
            false,
            "InvalidParameters",
            format!(
                "spec.infrastructure.parametersRef {}/{} {} is not supported",
                r.group, r.kind, r.name
            ),
        )
    } else if !any_accepted {
        cond(
            "Accepted",
            false,
            "ListenersNotValid",
            "no listener is valid",
        )
    } else if !all_valid {
        cond(
            "Accepted",
            true,
            "ListenersNotValid",
            "the Gateway is accepted but some listeners are not valid",
        )
    } else {
        cond("Accepted", true, "Accepted", "the Gateway is accepted")
    };
    out.gateway.conditions = vec![
        accepted,
        cond(
            "Programmed",
            false,
            "Pending",
            "waiting for the data plane to apply the configuration",
        ),
    ];
    out.gateway.listeners = listeners
        .iter()
        .map(|l| ListenerStatusOut {
            name: l.name().to_owned(),
            supported_kinds: l.supported_kinds.clone(),
            attached_routes: i32::try_from(l.attached.len()).unwrap_or(i32::MAX),
            conditions: vec![
                l.accepted.clone(),
                l.conflicted.clone(),
                l.resolved.clone(),
                if l.programmable {
                    cond(
                        "Programmed",
                        true,
                        "Programmed",
                        "the listener is programmed",
                    )
                } else {
                    cond("Programmed", false, "Invalid", "the listener is not valid")
                },
            ],
        })
        .collect();
    out.routes = route_status;
    out.deps = ctx.deps;
    if let Some(deleg) = ctx.deleg {
        out.tenant_excluded = deleg.excluded;
    }
    (out, binder.map(|b| b.bindings).unwrap_or_default())
}

fn sanitize_infra(map: Option<&BTreeMap<String, String>>) -> BTreeMap<String, String> {
    map.into_iter()
        .flatten()
        .filter(|(k, _)| !k.is_empty() && !crate::is_reserved_infrastructure_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn empty_outcome(generation: i64) -> GatewayOutcome {
    GatewayOutcome {
        owned: false,
        config: Config {
            api_version: ferrum_model::API_VERSION.to_owned(),
            listeners: Vec::new(),
            routes: Vec::new(),
            upstreams: Vec::new(),
            limits: Limits::default(),
            admin: None,
            telemetry: None,
            tenancy: None,
            rate_limit_backend: None,
            distributed_rate_limits: Vec::new(),
        },
        infrastructure: crate::Infrastructure::default(),
        assets: Vec::new(),
        listener_hash: String::new(),
        service_ports: Vec::new(),
        gateway: GatewayStatusOut {
            generation,
            conditions: Vec::new(),
            listeners: Vec::new(),
        },
        routes: Vec::new(),
        deps: Dependencies::default(),
        tenant_excluded: BTreeMap::new(),
        jwt_bindings: Vec::new(),
    }
}

fn referenced_assets(config: &Config, all: &BTreeMap<String, Asset>) -> Vec<Asset> {
    let mut ids = BTreeSet::new();
    for route in &config.routes {
        let file = route
            .auth
            .as_ref()
            .and_then(|a| a.jwt.as_ref())
            .and_then(|j| j.jwks.as_ref())
            .and_then(|j| j.file.as_ref());
        if let Some(id) = file
            .and_then(|f| f.to_str())
            .and_then(|p| p.strip_prefix("assets/"))
        {
            ids.insert(id.to_owned());
        }
    }
    for listener in &config.listeners {
        if let Some(tls) = &listener.tls {
            for cert in &tls.certificates {
                for path in [&cert.cert_file, &cert.key_file] {
                    if let Some(id) = path.to_str().and_then(|p| p.strip_prefix("assets/")) {
                        ids.insert(id.to_owned());
                    }
                }
            }
        }
    }
    ids.iter().filter_map(|id| all.get(id).cloned()).collect()
}

fn route_key(route: &HTTPRoute) -> ObjectKey {
    ObjectKey {
        namespace: route.metadata.namespace.clone().unwrap_or_default(),
        name: route.metadata.name.clone().unwrap_or_default(),
    }
}

fn route_hostnames(route: &HTTPRoute) -> Vec<String> {
    let mut hosts: Vec<String> = route
        .spec
        .hostnames
        .iter()
        .flatten()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    hosts.sort();
    hosts.dedup();
    hosts
}

// ---------------------------------------------------------------------------------------------
// Reference grants
// ---------------------------------------------------------------------------------------------

/// Is a reference from (`from_group`,`from_kind`,`from_ns`) to (`to_group`,`to_kind`,`to_name`) in `to_ns`
/// permitted by a ReferenceGrant living in `to_ns`?
#[allow(clippy::too_many_arguments)]
fn grant_allows(
    ctx: &mut Ctx<'_>,
    from: (&str, &str, &str),
    to_ns: &str,
    to_group: &str,
    to_kind: &str,
    to_name: &str,
) -> bool {
    ctx.deps.grant_namespaces.insert(to_ns.to_owned());
    ctx.view.reference_grants(to_ns).iter().any(|grant| {
        grant
            .spec
            .from
            .iter()
            .any(|f| f.group == from.0 && f.kind == from.1 && f.namespace == from.2)
            && grant.spec.to.iter().any(|t| {
                t.group == to_group
                    && t.kind == to_kind
                    && t.name
                        .as_deref()
                        .is_none_or(|n| n.is_empty() || n == to_name)
            })
    })
}

// ---------------------------------------------------------------------------------------------
// Listeners
// ---------------------------------------------------------------------------------------------

/// Ports the data plane uses itself: the loopback operations listener (`provision::OPS_ADDR`).
const RESERVED_PORTS: [u16; 1] = [9090];

fn analyze_listeners<'a>(
    ctx: &mut Ctx<'_>,
    gw: &ObjectKey,
    specs: &'a [GatewayListeners],
) -> Vec<ListenerInfo<'a>> {
    let mut infos: Vec<ListenerInfo<'a>> =
        specs.iter().map(|s| analyze_listener(ctx, gw, s)).collect();
    // Conflicts: the first accepted listener on a port wins.
    let mut ports: BTreeMap<u16, (Proto, BTreeSet<Option<String>>)> = BTreeMap::new();
    for info in &mut infos {
        if !info.accepted.status {
            continue;
        }
        let entry = ports
            .entry(info.port)
            .or_insert_with(|| (info.proto, BTreeSet::new()));
        if entry.0 != info.proto {
            info.conflicted = cond(
                "Conflicted",
                true,
                "ProtocolConflict",
                "another listener on this port uses a different protocol",
            );
        } else if !entry.1.insert(info.hostname.clone()) {
            info.conflicted = cond(
                "Conflicted",
                true,
                "HostnameConflict",
                "another listener on this port has the same protocol and hostname",
            );
        }
        if info.conflicted.status {
            info.programmable = false;
        }
    }
    infos
}

fn analyze_listener<'a>(
    ctx: &mut Ctx<'_>,
    gw: &ObjectKey,
    spec: &'a GatewayListeners,
) -> ListenerInfo<'a> {
    let proto = match spec.protocol.as_str() {
        "HTTP" => Proto::Http,
        "HTTPS" => Proto::Https,
        _ => Proto::Unsupported,
    };
    let hostname = spec.hostname.as_ref().map(|h| h.to_ascii_lowercase());
    let mut info = ListenerInfo {
        spec,
        proto,
        port: u16::try_from(spec.port).unwrap_or(0),
        hostname,
        supported_kinds: Vec::new(),
        accepted: cond("Accepted", true, "Accepted", "the listener is accepted"),
        conflicted: cond("Conflicted", false, "NoConflicts", "no conflicts"),
        resolved: cond(
            "ResolvedRefs",
            true,
            "ResolvedRefs",
            "all references are resolved",
        ),
        cert: None,
        cert_names: Vec::new(),
        cert_ok: true,
        programmable: false,
        attached: BTreeSet::new(),
    };
    if proto == Proto::Unsupported {
        info.accepted = cond(
            "Accepted",
            false,
            "UnsupportedProtocol",
            format!("protocol {} is not supported", spec.protocol),
        );
        return info;
    }
    if info.port == 0 || RESERVED_PORTS.contains(&info.port) {
        info.accepted = cond(
            "Accepted",
            false,
            "PortUnavailable",
            "the port is not usable",
        );
        return info;
    }
    if let Some(host) = &info.hostname
        && !valid_host(host)
    {
        info.accepted = cond(
            "Accepted",
            false,
            "Invalid",
            "the hostname is not supported",
        );
        return info;
    }
    if proto == Proto::Https
        && matches!(
            spec.tls.as_ref().and_then(|t| t.mode.as_ref()),
            Some(GatewayListenersTlsMode::Passthrough)
        )
    {
        info.accepted = cond(
            "Accepted",
            false,
            "UnsupportedProtocol",
            "TLS passthrough is not supported on HTTPS listeners",
        );
        return info;
    }

    // allowedRoutes.kinds
    let kinds = spec
        .allowed_routes
        .as_ref()
        .and_then(|a| a.kinds.as_ref())
        .filter(|k| !k.is_empty());
    let mut invalid_kinds = false;
    match kinds {
        None => {
            info.supported_kinds
                .push((GATEWAY_GROUP.to_owned(), "HTTPRoute".to_owned()));
            if ctx.grpc_kind {
                info.supported_kinds.push((
                    GATEWAY_GROUP.to_owned(),
                    crate::grpc::GRPC_ROUTE_KIND.to_owned(),
                ));
            }
        }
        Some(kinds) => {
            for kind in kinds {
                let group = kind.group.as_deref().unwrap_or(GATEWAY_GROUP);
                if group == GATEWAY_GROUP
                    && (kind.kind == "HTTPRoute"
                        || (ctx.grpc_kind && kind.kind == crate::grpc::GRPC_ROUTE_KIND))
                {
                    let entry = (GATEWAY_GROUP.to_owned(), kind.kind.clone());
                    if !info.supported_kinds.contains(&entry) {
                        info.supported_kinds.push(entry);
                    }
                } else {
                    invalid_kinds = true;
                }
            }
        }
    }

    // TLS certificate references.
    let mut cert_problem: Option<(&'static str, String)> = None;
    if proto == Proto::Https {
        let refs: &[_] = spec
            .tls
            .as_ref()
            .and_then(|t| t.certificate_refs.as_deref())
            .unwrap_or(&[]);
        if refs.is_empty() {
            cert_problem = Some((
                "InvalidCertificateRef",
                "an HTTPS listener needs at least one certificateRef".to_owned(),
            ));
        }
        for reference in refs {
            let group = reference.group.as_deref().unwrap_or("");
            let kind = reference.kind.as_deref().unwrap_or("Secret");
            if !group.is_empty() || kind != "Secret" {
                cert_problem.get_or_insert((
                    "InvalidCertificateRef",
                    "only core Secret certificateRefs are supported".to_owned(),
                ));
                continue;
            }
            let namespace = reference
                .namespace
                .clone()
                .unwrap_or_else(|| gw.namespace.clone());
            if namespace != gw.namespace && ctx.deleg.is_some() {
                // Secrets (TLS keys) never cross tenants, with or without a ReferenceGrant. The
                // platform's own namespaces may hold shared certificates.
                let secret_owner = ctx.ns_owner(&namespace);
                if secret_owner != ctx.gw_owner && secret_owner != Owner::Platform {
                    cert_problem = Some((
                        "RefNotPermitted",
                        format!(
                            "Secret {namespace}/{} cannot be referenced across tenants",
                            reference.name
                        ),
                    ));
                    continue;
                }
            }
            if namespace != gw.namespace
                && !grant_allows(
                    ctx,
                    (GATEWAY_GROUP, "Gateway", &gw.namespace),
                    &namespace,
                    "",
                    "Secret",
                    &reference.name,
                )
            {
                cert_problem = Some((
                    "RefNotPermitted",
                    format!(
                        "no ReferenceGrant permits Secret {namespace}/{}",
                        reference.name
                    ),
                ));
                continue;
            }
            let key = ObjectKey {
                namespace,
                name: reference.name.clone(),
            };
            ctx.deps.secrets.insert(key.clone());
            match ctx.view.tls_secret(&key) {
                SecretLookup::Found(secret) => {
                    match ferrum_config::check_server_pem(&secret.cert_pem, &secret.key_pem) {
                        Ok(names) if info.cert.is_none() => {
                            let cert = Asset::new(secret.cert_pem);
                            let key = Asset::new(secret.key_pem);
                            info.cert = Some((cert.id.clone(), key.id.clone()));
                            info.cert_names = names;
                            ctx.assets.insert(cert.id.clone(), cert);
                            ctx.assets.insert(key.id.clone(), key);
                        }
                        Ok(_) => {}
                        Err(why) => {
                            cert_problem.get_or_insert((
                                "InvalidCertificateRef",
                                format!(
                                    "Secret {}/{} cannot be served: {why}",
                                    key.namespace, key.name
                                ),
                            ));
                        }
                    }
                }
                SecretLookup::NotFound => {
                    cert_problem.get_or_insert((
                        "InvalidCertificateRef",
                        format!("Secret {}/{} was not found", key.namespace, key.name),
                    ));
                }
                SecretLookup::WrongType => {
                    cert_problem.get_or_insert((
                        "InvalidCertificateRef",
                        format!(
                            "Secret {}/{} is not of type kubernetes.io/tls",
                            key.namespace, key.name
                        ),
                    ));
                }
                SecretLookup::Malformed(why) => {
                    cert_problem.get_or_insert((
                        "InvalidCertificateRef",
                        format!("Secret {}/{} is malformed: {why}", key.namespace, key.name),
                    ));
                }
            }
        }
        info.cert_ok = info.cert.is_some();
    }

    info.resolved = if invalid_kinds {
        cond(
            "ResolvedRefs",
            false,
            "InvalidRouteKinds",
            "allowedRoutes.kinds contains unsupported kinds",
        )
    } else if let Some((reason, message)) = cert_problem {
        cond("ResolvedRefs", false, reason, message)
    } else {
        info.resolved
    };
    info.programmable = !info.supported_kinds.is_empty() && info.cert_ok;
    info
}

/// The `certificates` of every HTTPS port, one entry per distinct certificate.
///
/// Normally `hosts` stays empty: a certificate is selected by its own SAN names. Listener
/// hostnames are not written there, because they need not be covered by the names (conformance
/// certificates use `*`) and Ferrum refuses such a host. The certificate of the listener without a
/// hostname is the default, else the first one.
///
/// Ferrum also refuses a name served by two certificates, one with too many names, and one without
/// a name that is not the default. Any of these would invalidate the whole Gateway, so:
/// - a contested name goes to the certificate of the listener with that hostname, else to the
///   first in listener order, and every certificate then lists the hosts it serves;
/// - a certificate left without a name is dropped: whoever asks for its names gets a certificate
///   that covers them;
/// - a listener whose certificate has no DNS name and is not the default cannot work, and only
///   that listener is refused.
fn plan_certificates(infos: &mut [ListenerInfo<'_>]) -> BTreeMap<u16, Vec<ListenerCertificate>> {
    struct Plan {
        ids: (String, String),
        names: Vec<String>,
        listeners: Vec<usize>,
    }
    let mut ports: BTreeMap<u16, Vec<Plan>> = BTreeMap::new();
    for (index, info) in infos.iter().enumerate() {
        let Some(ids) = info.cert.as_ref().filter(|_| info.programmable) else {
            continue;
        };
        let plans = ports.entry(info.port).or_default();
        match plans.iter_mut().find(|p| &p.ids == ids) {
            Some(plan) => plan.listeners.push(index),
            None => plans.push(Plan {
                ids: ids.clone(),
                names: info.cert_names.clone(),
                listeners: vec![index],
            }),
        }
    }
    let mut out = BTreeMap::new();
    for (port, mut plans) in ports {
        let default = plans
            .iter()
            .position(|p| p.listeners.iter().any(|&l| infos[l].hostname.is_none()))
            .unwrap_or(0);
        let default_ids = plans[default].ids.clone();
        plans.retain(|plan| {
            let selectable = !plan.names.is_empty() || plan.ids == default_ids;
            if !selectable {
                for &listener in &plan.listeners {
                    let info = &mut infos[listener];
                    info.cert = None;
                    info.cert_ok = false;
                    info.programmable = false;
                    info.resolved = cond(
                        "ResolvedRefs",
                        false,
                        "InvalidCertificateRef",
                        "the certificate has no DNS name to select it by, and another certificate is the default of this port",
                    );
                }
            }
            selectable
        });

        let mut seen = BTreeSet::new();
        let explicit = plans.iter().any(|p| p.names.len() > MAX_CERTIFICATE_HOSTS)
            || !plans.iter().flat_map(|p| &p.names).all(|n| seen.insert(n));
        let mut hosts: Vec<Vec<String>> = vec![Vec::new(); plans.len()];
        let mut owner: BTreeMap<String, usize> = BTreeMap::new();
        if explicit {
            let mut claim = |name: &str, position: usize| {
                if hosts[position].len() < MAX_CERTIFICATE_HOSTS && !owner.contains_key(name) {
                    owner.insert(name.to_owned(), position);
                    hosts[position].push(name.to_owned());
                }
            };
            for (position, plan) in plans.iter().enumerate() {
                for hostname in plan
                    .listeners
                    .iter()
                    .filter_map(|&l| infos[l].hostname.as_ref())
                {
                    if plan.names.iter().any(|n| name_covers(n, hostname)) {
                        claim(hostname, position);
                    }
                }
            }
            for (position, plan) in plans.iter().enumerate() {
                for name in &plan.names {
                    claim(name, position);
                }
            }
        }
        // The default keeps its place without a name of its own only when it has none at all.
        let default = plans
            .iter()
            .position(|p| p.ids == default_ids)
            .map_or(0, |position| match plans[position].names.first() {
                Some(name) if explicit && hosts[position].is_empty() => {
                    owner.get(name).copied().unwrap_or(position)
                }
                _ => position,
            });
        let certificates = plans
            .iter()
            .zip(hosts)
            .enumerate()
            .filter(|(position, (_, hosts))| !explicit || !hosts.is_empty() || *position == default)
            .map(|(position, (plan, hosts))| ListenerCertificate {
                cert_file: PathBuf::from(format!("assets/{}", plan.ids.0)),
                key_file: PathBuf::from(format!("assets/{}", plan.ids.1)),
                hosts,
                default: position == default,
                tenant: None,
            })
            .collect();
        out.insert(port, certificates);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Route attachment
// ---------------------------------------------------------------------------------------------

fn parent_is(parent: &HttpRouteParentRefs, gw: &ObjectKey, route_ns: &str) -> bool {
    parent.group.as_deref().unwrap_or(GATEWAY_GROUP) == GATEWAY_GROUP
        && parent.kind.as_deref().unwrap_or("Gateway") == "Gateway"
        && parent.name == gw.name
        && parent.namespace.as_deref().unwrap_or(route_ns) == gw.namespace
}

struct Attachment {
    accepted: Condition,
    /// Indexes of listeners that admit the route.
    admitted: Vec<usize>,
}

fn attach(
    ctx: &mut Ctx<'_>,
    listeners: &[ListenerInfo<'_>],
    parent: &HttpRouteParentRefs,
    route: &ObjectKey,
    gw: &ObjectKey,
    route_hosts: &[String],
) -> Attachment {
    if let Some(deleg) = &ctx.deleg
        && !deleg.attach_permitted(&ctx.route_owner, gw, &ctx.gw_owner)
    {
        return Attachment {
            accepted: cond(
                "Accepted",
                false,
                "TenantNotPermitted",
                "the route's namespace is not permitted to attach to this Gateway",
            ),
            admitted: Vec::new(),
        };
    }
    let candidates: Vec<usize> = listeners
        .iter()
        .enumerate()
        .filter(|(_, l)| {
            parent.section_name.as_ref().is_none_or(|s| s == l.name())
                && parent.port.is_none_or(|p| p == l.spec.port)
        })
        .map(|(i, _)| i)
        .collect();
    if candidates.is_empty() {
        return Attachment {
            accepted: cond(
                "Accepted",
                false,
                "NoMatchingParent",
                "no listener matches the parentRef sectionName/port",
            ),
            admitted: Vec::new(),
        };
    }
    let mut allowed_any = false;
    let mut claim_blocked = false;
    let mut admitted = Vec::new();
    for index in candidates {
        let listener = &listeners[index];
        if !listener.accepted.status
            || listener.conflicted.status
            || !listener
                .supported_kinds
                .iter()
                .any(|(g, k)| g == GATEWAY_GROUP && k == ctx.origin_kind(route))
            || !namespace_allowed(ctx, listener.spec, route)
        {
            continue;
        }
        allowed_any = true;
        let hosts = effective_hosts(listener.hostname.as_deref(), route_hosts);
        let had = !hosts.is_empty();
        if !ctx.visible_hosts(hosts).is_empty() {
            admitted.push(index);
        } else if had {
            claim_blocked = true;
        }
    }
    let accepted = if !admitted.is_empty() {
        cond("Accepted", true, "Accepted", "the route is accepted")
    } else if claim_blocked {
        cond(
            "Accepted",
            false,
            "HostNotOwned",
            "no route hostname is covered by the host claims of the route's tenant",
        )
    } else if allowed_any {
        cond(
            "Accepted",
            false,
            "NoMatchingListenerHostname",
            "no listener hostname intersects the route hostnames",
        )
    } else {
        cond(
            "Accepted",
            false,
            "NotAllowedByListeners",
            "no listener allows this route (namespace, kind or protocol)",
        )
    };
    Attachment { accepted, admitted }
}

fn namespace_allowed(ctx: &mut Ctx<'_>, spec: &GatewayListeners, route: &ObjectKey) -> bool {
    let namespaces = spec
        .allowed_routes
        .as_ref()
        .and_then(|a| a.namespaces.as_ref());
    match namespaces.and_then(|n| n.from.as_ref()) {
        None | Some(GatewayListenersAllowedRoutesNamespacesFrom::Same) => {
            route.namespace == ctx.gw_ns
        }
        Some(GatewayListenersAllowedRoutesNamespacesFrom::All) => true,
        Some(GatewayListenersAllowedRoutesNamespacesFrom::Selector) => {
            ctx.deps.uses_namespace_selector = true;
            let Some(selector) = namespaces.and_then(|n| n.selector.as_ref()) else {
                return false;
            };
            let Some(labels) = ctx.view.namespace_labels(&route.namespace) else {
                return false;
            };
            selector_matches(selector, &labels)
        }
    }
}

fn selector_matches(
    selector: &GatewayListenersAllowedRoutesNamespacesSelector,
    labels: &BTreeMap<String, String>,
) -> bool {
    if let Some(wanted) = &selector.match_labels
        && wanted.iter().any(|(k, v)| labels.get(k) != Some(v))
    {
        return false;
    }
    selector.match_expressions.iter().flatten().all(|expr| {
        let values = expr.values.as_deref().unwrap_or(&[]);
        let current = labels.get(&expr.key);
        match expr.operator.as_str() {
            "In" => current.is_some_and(|v| values.contains(v)),
            "NotIn" => current.is_none_or(|v| !values.contains(v)),
            "Exists" => current.is_some(),
            "DoesNotExist" => current.is_none(),
            _ => false,
        }
    })
}

// ---------------------------------------------------------------------------------------------
// Route compilation
// ---------------------------------------------------------------------------------------------

struct RouteAnalysis {
    /// Set when the route holds a value Ferrum cannot honour at all (Accepted=False/UnsupportedValue).
    unsupported: Option<String>,
    resolved: Condition,
    rules: Vec<RuleOut>,
}

struct RuleOut {
    index: usize,
    /// `HTTPRouteNamedRouteRule`: the rule's `name`, used as the metrics/log label.
    name: Option<String>,
    matches: Vec<MatchOut>,
    action: Action,
    headers: Option<HeaderTransforms>,
    /// `timeouts.request`; `0s` (disabled) is kept as `0`, which removes the end-to-end deadline.
    timeout_ms: Option<u64>,
    /// `timeouts.backendRequest` (HTTPRouteBackendTimeout); `None` also for `0s` (disabled).
    backend_timeout_ms: Option<u64>,
    retry: Option<RetryPolicy>,
    mirrors: Vec<RouteMirror>,
    cors: Option<RouteCors>,
    websocket: bool,
}

struct MatchOut {
    index: usize,
    path: Option<String>,
    path_prefix: Option<String>,
    method: Option<String>,
    headers: Vec<HeaderMatch>,
    queries: Vec<QueryMatch>,
}

enum Action {
    Redirect(RouteRedirect),
    Backends {
        backends: Vec<RouteBackend>,
        rewrite: Option<RouteRewrite>,
    },
}

fn analyze_route(
    ctx: &mut Ctx<'_>,
    key: &ObjectKey,
    route: &HTTPRoute,
    upstreams: &mut BTreeMap<String, Upstream>,
) -> RouteAnalysis {
    let mut unsupported: Option<String> = None;
    let mut resolved: Option<(&'static str, String)> = None;
    let mut rules_out = Vec::new();
    let hostnames = route_hostnames(route);
    if let Some(bad) = hostnames.iter().find(|h| !valid_host(h)) {
        unsupported = Some(format!("hostname {bad} is not supported"));
    }
    let rules: &[HttpRouteRules] = route.spec.rules.as_deref().unwrap_or(&[]);
    for (rule_index, rule) in rules.iter().enumerate() {
        let (out, rule_unsupported) =
            analyze_rule(ctx, key, rule, rule_index, upstreams, &mut resolved);
        if unsupported.is_none() {
            unsupported = rule_unsupported;
        }
        rules_out.push(out);
    }
    let resolved = match resolved {
        None => cond(
            "ResolvedRefs",
            true,
            "ResolvedRefs",
            "all references are resolved",
        ),
        Some((reason, message)) => cond("ResolvedRefs", false, reason, message),
    };
    let mut analysis = RouteAnalysis {
        unsupported,
        resolved,
        rules: rules_out,
    };
    if analysis.unsupported.is_none() {
        analysis.unsupported = invalid_for_ferrum(key, &analysis, upstreams);
    }
    analysis
}

/// The CRD admits values Ferrum's config rules reject (non-ASCII header values, forbidden header
/// names, ...). Every route that would be emitted is checked with the real validator so that one
/// tenant's route is reported `UnsupportedValue` instead of making the whole Gateway config
/// invalid (which the data plane would NACK, freezing every other tenant).
fn invalid_for_ferrum(
    key: &ObjectKey,
    analysis: &RouteAnalysis,
    upstreams: &BTreeMap<String, Upstream>,
) -> Option<String> {
    let served: Served = BTreeMap::from([((1, None), BTreeSet::from(["example.com".to_owned()]))]);
    let mut probe = Vec::new();
    emit_routes(&mut probe, 0, key, analysis, &served, None);
    probe.iter().find_map(|route| {
        ferrum_config::validate_route_fragment(route, &|id| upstreams.contains_key(id))
            .err()
            .map(|e| e.to_string())
    })
}

fn analyze_rule(
    ctx: &mut Ctx<'_>,
    route: &ObjectKey,
    rule: &HttpRouteRules,
    rule_index: usize,
    upstreams: &mut BTreeMap<String, Upstream>,
    resolved: &mut Option<(&'static str, String)>,
) -> (RuleOut, Option<String>) {
    let mut unsupported: Option<String> = None;
    let mut force_500 = false;

    // Matches.
    let default_match = HttpRouteRulesMatches::default();
    let spec_matches: Vec<&HttpRouteRulesMatches> = match rule.matches.as_deref() {
        Some(m) if !m.is_empty() => m.iter().take(MAX_MATCHES_PER_ROUTE.max(64)).collect(),
        _ => vec![&default_match],
    };
    let mut matches = Vec::new();
    for (match_index, spec) in spec_matches.into_iter().enumerate() {
        match analyze_match(spec, match_index) {
            Ok(m) => matches.push(m),
            Err(why) => {
                unsupported.get_or_insert(why);
            }
        }
    }

    // Filters.
    let mut headers = HeaderTransforms::default();
    let mut redirect: Option<RouteRedirect> = None;
    let mut rewrite: Option<RouteRewrite> = None;
    let mut mirrors: Vec<RouteMirror> = Vec::new();
    let mut cors: Option<RouteCors> = None;
    for filter in rule.filters.iter().flatten() {
        match filter.r#type {
            HttpRouteRulesFiltersType::RequestHeaderModifier => {
                if let Some(modifier) = &filter.request_header_modifier
                    && headers.request.is_none()
                {
                    headers.request = Some(request_header_rules(modifier));
                }
            }
            HttpRouteRulesFiltersType::ResponseHeaderModifier => {
                if let Some(modifier) = &filter.response_header_modifier
                    && headers.response.is_none()
                {
                    headers.response = Some(HeaderRules {
                        set: modifier
                            .set
                            .iter()
                            .flatten()
                            .map(|h| HeaderEntry {
                                name: h.name.clone(),
                                value: h.value.clone(),
                            })
                            .collect(),
                        add: modifier
                            .add
                            .iter()
                            .flatten()
                            .map(|h| HeaderEntry {
                                name: h.name.clone(),
                                value: h.value.clone(),
                            })
                            .collect(),
                        remove: modifier.remove.clone().unwrap_or_default(),
                    });
                }
            }
            HttpRouteRulesFiltersType::RequestRedirect => match build_redirect(filter) {
                Ok(r) => redirect = Some(r),
                Err(why) => {
                    unsupported.get_or_insert(why);
                }
            },
            HttpRouteRulesFiltersType::UrlRewrite => match build_rewrite(filter) {
                Ok(r) => rewrite = Some(r),
                Err(why) => {
                    unsupported.get_or_insert(why);
                }
            },
            HttpRouteRulesFiltersType::ExtensionRef => {
                force_500 = true;
                resolved.get_or_insert((
                    "InvalidKind",
                    "ExtensionRef filters are not supported".to_owned(),
                ));
            }
            HttpRouteRulesFiltersType::RequestMirror => {
                let Some(mirror) = &filter.request_mirror else {
                    unsupported
                        .get_or_insert("RequestMirror filter has no requestMirror".to_owned());
                    continue;
                };
                if mirrors.len() >= MAX_ROUTE_MIRRORS {
                    unsupported.get_or_insert(format!(
                        "a rule has more than {MAX_ROUTE_MIRRORS} RequestMirror filters"
                    ));
                    continue;
                }
                match build_mirror(ctx, route, mirror, upstreams, resolved) {
                    Ok(Some(built)) => mirrors.push(built),
                    // Unresolvable target: reported through ResolvedRefs, the mirror is dropped.
                    Ok(None) => {}
                    Err(why) => {
                        unsupported.get_or_insert(why);
                    }
                }
            }
            HttpRouteRulesFiltersType::Cors => {
                if cors.is_some() {
                    unsupported.get_or_insert("a rule has more than one CORS filter".to_owned());
                } else {
                    match filter.cors.as_ref().map(build_cors) {
                        Some(Ok(built)) => cors = Some(built),
                        Some(Err(why)) => {
                            unsupported.get_or_insert(why);
                        }
                        None => {
                            unsupported.get_or_insert("CORS filter has no cors".to_owned());
                        }
                    }
                }
            }
        }
    }
    if redirect.is_some() && rewrite.is_some() {
        unsupported.get_or_insert("RequestRedirect cannot be combined with URLRewrite".to_owned());
    }
    // ReplacePrefixMatch needs a PathPrefix match.
    let needs_prefix =
        |path: &Option<PathModifier>| matches!(path, Some(PathModifier::ReplacePrefixMatch { .. }));
    let prefix_modifier = redirect.as_ref().is_some_and(|r| needs_prefix(&r.path))
        || rewrite.as_ref().is_some_and(|r| needs_prefix(&r.path));
    if prefix_modifier && matches.iter().any(|m| m.path_prefix.is_none()) {
        unsupported.get_or_insert("ReplacePrefixMatch requires PathPrefix matches".to_owned());
    }
    // `request: 0s` disables the timeout: kept as `0`, it removes the route's end-to-end deadline
    // (F-046). Dropping it, as before, left the gateway's 30 s default in place.
    let mut timeout_ms = rule
        .timeouts
        .as_ref()
        .and_then(|t| t.request.as_deref())
        .and_then(parse_duration_ms);
    // A GRPCRoute has no timeouts, and the 30 s default ended every longer call, streams
    // included (F-047). gRPC clients carry their own deadline (`grpc-timeout`): a platform
    // GRPCRoute gets no end-to-end deadline, each idle gap staying bounded. A tenant's keeps the
    // default, within its timeout budget.
    if timeout_ms.is_none()
        && ctx.grpc_routes.contains(route)
        && matches!(ctx.route_owner, Owner::Platform)
    {
        timeout_ms = Some(0);
    }
    // HTTPRouteBackendTimeout: `0s` disables; a value above the request timeout (the CRD forbids
    // it) is bounded by it.
    let backend_timeout_ms = rule
        .timeouts
        .as_ref()
        .and_then(|t| t.backend_request.as_deref())
        .and_then(parse_duration_ms)
        .filter(|ms| *ms > 0)
        .map(|ms| {
            timeout_ms
                .filter(|request| *request > 0)
                .map_or(ms, |request| ms.min(request))
        });
    if let Some(text) = rule
        .timeouts
        .as_ref()
        .and_then(|t| t.backend_request.as_deref())
        && parse_duration_ms(text).is_none()
    {
        unsupported.get_or_insert(format!(
            "timeouts.backendRequest {text:?} is not a duration"
        ));
    }
    let retry = match rule.retry.as_ref().map(build_retry) {
        Some(Ok(retry)) => Some(retry),
        Some(Err(why)) => {
            unsupported.get_or_insert(why);
            None
        }
        None => None,
    };

    // Backends.
    let mut websocket = false;
    let action = if let Some(redirect) = redirect {
        Action::Redirect(redirect)
    } else {
        let refs: &[HttpRouteRulesBackendRefs] = rule.backend_refs.as_deref().unwrap_or(&[]);
        let mut backends = Vec::new();
        for backend_ref in refs.iter().take(MAX_BACKENDS) {
            let (backend, ws) = resolve_backend(ctx, route, backend_ref, upstreams, resolved);
            websocket |= ws;
            backends.push(backend);
        }
        if refs.len() > MAX_BACKENDS {
            unsupported.get_or_insert(format!("a rule has more than {MAX_BACKENDS} backendRefs"));
        }
        if force_500 || backends.is_empty() || backends.iter().all(|b| b.weight == 0) {
            backends = vec![RouteBackend {
                upstream: None,
                weight: 1,
                headers: None,
            }];
            websocket = false;
        }
        Action::Backends { backends, rewrite }
    };

    let headers = (headers.request.is_some() || headers.response.is_some()).then_some(headers);
    (
        RuleOut {
            index: rule_index,
            name: rule.name.clone().filter(|n| !n.is_empty()),
            matches,
            action,
            headers,
            timeout_ms,
            backend_timeout_ms,
            retry,
            mirrors,
            cors,
            websocket,
        },
        unsupported,
    )
}

/// Every upstream id a route refers to: its backends and its mirror targets.
pub(crate) fn route_upstream_ids(route: &Route) -> impl Iterator<Item = &str> {
    std::iter::once(route.upstream.as_str())
        .chain(route.backends.iter().filter_map(|b| b.upstream.as_deref()))
        .chain(route.mirrors.iter().map(|m| m.upstream.as_str()))
}

/// Gateway API `RequestMirror` to `RouteMirror`. `Ok(None)`: the target does not resolve (the
/// reason is already in `resolved`) and the mirror is not configured.
fn build_mirror(
    ctx: &mut Ctx<'_>,
    route: &ObjectKey,
    spec: &HttpRouteRulesFiltersRequestMirror,
    upstreams: &mut BTreeMap<String, Upstream>,
    resolved: &mut Option<(&'static str, String)>,
) -> Result<Option<RouteMirror>, String> {
    if spec.percent.is_some() && spec.fraction.is_some() {
        return Err("RequestMirror sets both percent and fraction".to_owned());
    }
    let percent = match spec.percent {
        Some(p) => Some(
            u32::try_from(p)
                .ok()
                .filter(|p| *p <= 100)
                .ok_or_else(|| format!("RequestMirror percent {p} is outside 0..=100"))?,
        ),
        None => None,
    };
    let fraction = match &spec.fraction {
        Some(f) => {
            let numerator = u32::try_from(f.numerator).map_err(|_| {
                format!(
                    "RequestMirror fraction numerator {} is invalid",
                    f.numerator
                )
            })?;
            let denominator = match f.denominator {
                Some(d) => u32::try_from(d)
                    .ok()
                    .filter(|d| *d > 0)
                    .ok_or_else(|| format!("RequestMirror fraction denominator {d} is invalid"))?,
                None => 100,
            };
            Some(MirrorFraction {
                numerator,
                denominator,
            })
        }
        None => None,
    };
    let target = HttpRouteRulesBackendRefs {
        group: spec.backend_ref.group.clone(),
        kind: spec.backend_ref.kind.clone(),
        name: spec.backend_ref.name.clone(),
        namespace: spec.backend_ref.namespace.clone(),
        port: spec.backend_ref.port,
        weight: None,
        filters: None,
    };
    let (backend, _) = resolve_backend(ctx, route, &target, upstreams, resolved);
    Ok(backend.upstream.map(|upstream| RouteMirror {
        upstream,
        percent,
        fraction,
    }))
}

/// Gateway API `HTTPCORSFilter` to `RouteCors`. Value rules (origin syntax, method names, header
/// names, bounds) are the config validator's: a violation makes the route `UnsupportedValue`.
fn build_cors(spec: &HttpRouteRulesFiltersCors) -> Result<RouteCors, String> {
    let list = |values: &Option<Vec<String>>| values.clone().unwrap_or_default();
    let allow_origins = list(&spec.allow_origins);
    if allow_origins.len() > MAX_CORS_ENTRIES {
        return Err(format!(
            "CORS allowOrigins has more than {MAX_CORS_ENTRIES} entries"
        ));
    }
    let max_age = match spec.max_age {
        // The CRD defaults maxAge to 5 seconds and requires at least 1.
        Some(age) => Some(
            u32::try_from(age)
                .ok()
                .filter(|age| *age > 0)
                .ok_or_else(|| format!("CORS maxAge {age} must be positive"))?,
        ),
        None => None,
    };
    Ok(RouteCors {
        allow_origins,
        allow_methods: list(&spec.allow_methods),
        allow_headers: list(&spec.allow_headers),
        expose_headers: list(&spec.expose_headers),
        max_age,
        allow_credentials: spec.allow_credentials.unwrap_or(false),
    })
}

/// Gateway API `HTTPRouteRetry` to `RetryPolicy`.
///
/// `attempts` counts retries after the first attempt and is bounded by `MAX_RETRY_ATTEMPTS`
/// when `codes` is set; without `codes` (connection errors only) the FR-08 limit of one retry
/// stands. `0` disables retries. Gateway API has no retry budget, so the translation applies
/// a conservative one (finding 8): `budgetPercent` 20 (a request earns 20 percent of its
/// allowed retries; with 3 attempts at most 1.6 upstream requests per request in a sustained
/// outage instead of 4) plus a floor of 50 retries per second per upstream so low-traffic
/// routes can still retry.
/// Retry budget of a Gateway API retry rule (see `build_retry`).
pub const GATEWAY_RETRY_BUDGET_PERCENT: u32 = 20;
/// Retry floor per second per upstream of a Gateway API retry rule.
pub const GATEWAY_RETRY_FLOOR_PER_SECOND: u32 = 50;

fn build_retry(spec: &HttpRouteRulesRetry) -> Result<RetryPolicy, String> {
    let mut codes: Vec<u16> = Vec::new();
    for code in spec.codes.iter().flatten() {
        let code = u16::try_from(*code)
            .ok()
            .filter(|code| (400..=599).contains(code))
            .ok_or_else(|| format!("retry code {code} is outside 400..=599"))?;
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.len() > MAX_RETRY_CODES {
        return Err(format!("retry has more than {MAX_RETRY_CODES} codes"));
    }
    let limit = if codes.is_empty() {
        1
    } else {
        MAX_RETRY_ATTEMPTS
    };
    let attempts = match spec.attempts {
        Some(n) if n < 0 => return Err(format!("retry attempts {n} must not be negative")),
        Some(n) => u32::try_from(n).unwrap_or(u32::MAX).min(limit),
        None => 1,
    };
    let backoff_ms = match spec.backoff.as_deref() {
        Some(text) => match parse_duration_ms(text) {
            Some(0) => None,
            Some(ms) => Some(ms.min(MAX_RETRY_BACKOFF_MS)),
            None => return Err(format!("retry backoff {text:?} is not a duration")),
        },
        None => None,
    };
    Ok(RetryPolicy {
        max_extra_attempts: attempts,
        budget_percent: GATEWAY_RETRY_BUDGET_PERCENT,
        min_retries_per_second: GATEWAY_RETRY_FLOOR_PER_SECOND,
        codes: if attempts == 0 { Vec::new() } else { codes },
        backoff_ms: if attempts == 0 { None } else { backoff_ms },
    })
}

fn request_header_rules(modifier: &HttpRouteRulesFiltersRequestHeaderModifier) -> HeaderRules {
    HeaderRules {
        set: modifier
            .set
            .iter()
            .flatten()
            .map(|h| HeaderEntry {
                name: h.name.clone(),
                value: h.value.clone(),
            })
            .collect(),
        add: modifier
            .add
            .iter()
            .flatten()
            .map(|h| HeaderEntry {
                name: h.name.clone(),
                value: h.value.clone(),
            })
            .collect(),
        remove: modifier.remove.clone().unwrap_or_default(),
    }
}

fn analyze_match(spec: &HttpRouteRulesMatches, index: usize) -> Result<MatchOut, String> {
    let mut out = MatchOut {
        index,
        path: None,
        path_prefix: None,
        method: None,
        headers: Vec::new(),
        queries: Vec::new(),
    };
    let (kind, value) = match &spec.path {
        None => (HttpRouteRulesMatchesPathType::PathPrefix, "/".to_owned()),
        Some(path) => (
            path.r#type
                .clone()
                .unwrap_or(HttpRouteRulesMatchesPathType::PathPrefix),
            path.value.clone().unwrap_or_else(|| "/".to_owned()),
        ),
    };
    match kind {
        HttpRouteRulesMatchesPathType::Exact => out.path = Some(value),
        HttpRouteRulesMatchesPathType::PathPrefix => {
            let trimmed = value.trim_end_matches('/');
            out.path_prefix = Some(if trimmed.is_empty() {
                "/".to_owned()
            } else {
                trimmed.to_owned()
            });
        }
        HttpRouteRulesMatchesPathType::RegularExpression => {
            return Err("RegularExpression path matches are not supported".to_owned());
        }
    }
    if let Some(method) = &spec.method {
        out.method = Some(
            match method {
                HttpRouteRulesMatchesMethod::Get => "GET",
                HttpRouteRulesMatchesMethod::Head => "HEAD",
                HttpRouteRulesMatchesMethod::Post => "POST",
                HttpRouteRulesMatchesMethod::Put => "PUT",
                HttpRouteRulesMatchesMethod::Delete => "DELETE",
                HttpRouteRulesMatchesMethod::Connect => "CONNECT",
                HttpRouteRulesMatchesMethod::Options => "OPTIONS",
                HttpRouteRulesMatchesMethod::Trace => "TRACE",
                HttpRouteRulesMatchesMethod::Patch => "PATCH",
            }
            .to_owned(),
        );
    }
    let mut seen = BTreeSet::new();
    for header in spec.headers.iter().flatten() {
        if header
            .r#type
            .clone()
            .unwrap_or(HttpRouteRulesMatchesHeadersType::Exact)
            != HttpRouteRulesMatchesHeadersType::Exact
        {
            return Err("RegularExpression header matches are not supported".to_owned());
        }
        // The first of several equivalent names wins (spec).
        if seen.insert(header.name.to_ascii_lowercase()) {
            out.headers.push(HeaderMatch {
                name: header.name.to_ascii_lowercase(),
                value: header.value.clone(),
            });
        }
    }
    let mut seen = BTreeSet::new();
    for query in spec.query_params.iter().flatten() {
        if query
            .r#type
            .clone()
            .unwrap_or(HttpRouteRulesMatchesQueryParamsType::Exact)
            != HttpRouteRulesMatchesQueryParamsType::Exact
        {
            return Err("RegularExpression query matches are not supported".to_owned());
        }
        if seen.insert(query.name.clone()) {
            out.queries.push(QueryMatch {
                name: query.name.clone(),
                value: query.value.clone(),
            });
        }
    }
    if out.headers.len() > MAX_MATCHES_PER_ROUTE || out.queries.len() > MAX_MATCHES_PER_ROUTE {
        return Err(format!(
            "more than {MAX_MATCHES_PER_ROUTE} header or query matches"
        ));
    }
    Ok(out)
}

fn build_redirect(filter: &HttpRouteRulesFilters) -> Result<RouteRedirect, String> {
    let Some(spec) = &filter.request_redirect else {
        return Err("RequestRedirect filter without configuration".to_owned());
    };
    let status_code = match spec.status_code {
        None => 302,
        Some(code @ (301 | 302 | 303 | 307 | 308)) => code as u16,
        Some(code) => return Err(format!("redirect status code {code} is not supported")),
    };
    let port = match spec.port {
        None => None,
        Some(p) => Some(
            u16::try_from(p)
                .ok()
                .filter(|p| *p != 0)
                .ok_or("invalid redirect port")?,
        ),
    };
    let path = match &spec.path {
        None => None,
        Some(path) => Some(match path.r#type {
            HttpRouteRulesFiltersRequestRedirectPathType::ReplaceFullPath => {
                PathModifier::ReplaceFullPath {
                    value: path
                        .replace_full_path
                        .clone()
                        .ok_or("replaceFullPath is required")?,
                }
            }
            HttpRouteRulesFiltersRequestRedirectPathType::ReplacePrefixMatch => {
                PathModifier::ReplacePrefixMatch {
                    value: path
                        .replace_prefix_match
                        .clone()
                        .ok_or("replacePrefixMatch is required")?,
                }
            }
        }),
    };
    Ok(RouteRedirect {
        scheme: spec.scheme.as_ref().map(|s| match s {
            HttpRouteRulesFiltersRequestRedirectScheme::Http => RedirectScheme::Http,
            HttpRouteRulesFiltersRequestRedirectScheme::Https => RedirectScheme::Https,
        }),
        hostname: spec.hostname.as_ref().map(|h| h.to_ascii_lowercase()),
        port,
        path,
        status_code,
    })
}

fn build_rewrite(filter: &HttpRouteRulesFilters) -> Result<RouteRewrite, String> {
    let Some(spec) = &filter.url_rewrite else {
        return Err("URLRewrite filter without configuration".to_owned());
    };
    let path = match &spec.path {
        None => None,
        Some(path) => Some(match path.r#type {
            HttpRouteRulesFiltersUrlRewritePathType::ReplaceFullPath => {
                PathModifier::ReplaceFullPath {
                    value: path
                        .replace_full_path
                        .clone()
                        .ok_or("replaceFullPath is required")?,
                }
            }
            HttpRouteRulesFiltersUrlRewritePathType::ReplacePrefixMatch => {
                PathModifier::ReplacePrefixMatch {
                    value: path
                        .replace_prefix_match
                        .clone()
                        .ok_or("replacePrefixMatch is required")?,
                }
            }
        }),
    };
    let hostname = spec.hostname.as_ref().map(|h| h.to_ascii_lowercase());
    if hostname.is_none() && path.is_none() {
        return Err("URLRewrite needs a hostname or a path".to_owned());
    }
    Ok(RouteRewrite { hostname, path })
}

/// Gateway API duration: 1 to 4 `<digits><h|m|s|ms>` terms. `0s` disables the timeout.
pub(crate) fn parse_duration_ms(text: &str) -> Option<u64> {
    let mut rest = text;
    let mut total: u64 = 0;
    let mut terms = 0;
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 || digits > 5 {
            return None;
        }
        let value: u64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let (factor, used) = if rest.starts_with("ms") {
            (1, 2)
        } else if rest.starts_with('h') {
            (3_600_000, 1)
        } else if rest.starts_with('m') {
            (60_000, 1)
        } else if rest.starts_with('s') {
            (1_000, 1)
        } else {
            return None;
        };
        rest = &rest[used..];
        total = total.checked_add(value.checked_mul(factor)?)?;
        terms += 1;
        if terms > 4 {
            return None;
        }
    }
    (terms > 0).then_some(total)
}

fn resolve_backend(
    ctx: &mut Ctx<'_>,
    route: &ObjectKey,
    spec: &HttpRouteRulesBackendRefs,
    upstreams: &mut BTreeMap<String, Upstream>,
    resolved: &mut Option<(&'static str, String)>,
) -> (RouteBackend, bool) {
    let weight = u32::try_from(spec.weight.unwrap_or(1).clamp(0, 1_000_000)).unwrap_or(1);
    let invalid =
        |resolved: &mut Option<(&'static str, String)>, reason: &'static str, message: String| {
            resolved.get_or_insert((reason, message));
            (
                RouteBackend {
                    upstream: None,
                    weight,
                    headers: None,
                },
                false,
            )
        };
    let group = spec.group.as_deref().unwrap_or("");
    let kind = spec.kind.as_deref().unwrap_or("Service");
    if !group.is_empty() || kind != "Service" {
        return invalid(
            resolved,
            "InvalidKind",
            format!("backendRef kind {kind} is not supported"),
        );
    }
    let namespace = spec
        .namespace
        .clone()
        .unwrap_or_else(|| route.namespace.clone());
    let service_key = ObjectKey {
        namespace: namespace.clone(),
        name: spec.name.clone(),
    };
    ctx.deps.services.insert(service_key.clone());
    if namespace != route.namespace
        && !grant_allows(
            ctx,
            (GATEWAY_GROUP, ctx.origin_kind(route), &route.namespace),
            &namespace,
            "",
            "Service",
            &spec.name,
        )
    {
        return invalid(
            resolved,
            "RefNotPermitted",
            format!(
                "no ReferenceGrant permits Service {namespace}/{}",
                spec.name
            ),
        );
    }
    // Delegated mode: a cross-tenant Service needs a platform Grant in addition to the
    // ReferenceGrant above. The platform itself is not restricted.
    let svc_owner = if ctx.deleg.is_some() {
        ctx.ns_owner(&namespace)
    } else {
        Owner::Platform
    };
    if namespace != route.namespace
        && let (Some(deleg), Owner::Tenant(route_tenant)) = (&ctx.deleg, &ctx.route_owner)
        && svc_owner != ctx.route_owner
        && !deleg.grant_allows(&svc_owner, &spec.name, route_tenant)
    {
        return invalid(
            resolved,
            "RefNotPermitted",
            format!("no tenant grant permits Service {namespace}/{}", spec.name),
        );
    }
    let Some(service) = ctx.view.service(&service_key) else {
        return invalid(
            resolved,
            "BackendNotFound",
            format!("Service {namespace}/{} was not found", spec.name),
        );
    };
    let Some(port) = spec.port.filter(|p| (1..=65535).contains(p)) else {
        return invalid(
            resolved,
            "BackendNotFound",
            "backendRef port is required".to_owned(),
        );
    };
    let service_port = service
        .spec
        .as_ref()
        .and_then(|s| s.ports.as_ref())
        .and_then(|ports| ports.iter().find(|p| p.port == port));
    let Some(service_port) = service_port else {
        return invalid(
            resolved,
            "BackendNotFound",
            format!("Service {namespace}/{} has no port {port}", spec.name),
        );
    };
    // gRPC is HTTP/2: a GRPCRoute backend speaks h2c even without `appProtocol`. An HTTPRoute may
    // use the same port over HTTP/1.1, so the upstream of the forced protocol has its own id.
    let (mut protocol, mut variant) = if ctx.grpc_routes.contains(route) {
        (UpstreamProtocol::Http2, "-h2c")
    } else {
        (UpstreamProtocol::Http1, "")
    };
    let mut websocket = false;
    match service_port.app_protocol.as_deref() {
        None | Some("") | Some("http") => {}
        // Every route speaks HTTP/2 to this port: one upstream for all.
        Some("kubernetes.io/h2c") => (protocol, variant) = (UpstreamProtocol::Http2, ""),
        Some("kubernetes.io/ws") => websocket = true,
        Some(other) => {
            return invalid(
                resolved,
                "UnsupportedProtocol",
                format!("appProtocol {other} is not supported"),
            );
        }
    }
    let (id, tag) = if ctx.deleg.is_some() {
        // Delegated ids are tenant-local identifiers (`<ns>.<service>.<port>`: no `/`, a namespace
        // has no dot and the port is the last segment, so the form is unambiguous) so that platform
        // Grants and the tenancy rules can name them.
        Delegation::upstream_identity(
            &svc_owner,
            &format!("{namespace}.{}.{port}{variant}", spec.name),
        )
    } else {
        (format!("{namespace}/{}:{port}{variant}", spec.name), None)
    };
    if !upstreams.contains_key(&id) {
        let view = ctx.view;
        let endpoints = endpoints_for(
            view,
            &service_key,
            service_port.name.as_deref().unwrap_or(""),
            &mut |addr| match ctx.deleg.as_mut() {
                Some(deleg) => deleg.endpoint_allowed(&svc_owner, addr),
                None => true,
            },
        );
        upstreams.insert(
            id.clone(),
            Upstream {
                id: id.clone(),
                endpoints,
                dynamic: true,
                protocol,
                tenant: tag,
                ..Default::default()
            },
        );
        if let Some(deleg) = ctx.deleg.as_mut() {
            deleg.upstream_owner.insert(id.clone(), svc_owner.clone());
        }
    }
    let headers = spec
        .filters
        .iter()
        .flatten()
        .find(|f| f.r#type == HttpRouteRulesBackendRefsFiltersType::RequestHeaderModifier)
        .and_then(|f| f.request_header_modifier.as_ref())
        .map(|m| HeaderRules {
            set: m
                .set
                .iter()
                .flatten()
                .map(|h| HeaderEntry {
                    name: h.name.clone(),
                    value: h.value.clone(),
                })
                .collect(),
            add: m
                .add
                .iter()
                .flatten()
                .map(|h| HeaderEntry {
                    name: h.name.clone(),
                    value: h.value.clone(),
                })
                .collect(),
            remove: m.remove.clone().unwrap_or_default(),
        });
    // Other backendRef filters are not supported: the backend answers 500 instead of silently
    // dropping behaviour.
    if spec
        .filters
        .iter()
        .flatten()
        .any(|f| f.r#type != HttpRouteRulesBackendRefsFiltersType::RequestHeaderModifier)
    {
        return (
            RouteBackend {
                upstream: None,
                weight,
                headers: None,
            },
            false,
        );
    }
    (
        RouteBackend {
            upstream: Some(id),
            weight,
            headers,
        },
        websocket,
    )
}

fn endpoints_for(
    view: &dyn ClusterView,
    service: &ObjectKey,
    port_name: &str,
    allowed: &mut dyn FnMut(SocketAddr) -> bool,
) -> Vec<Endpoint> {
    let mut found = BTreeSet::new();
    for slice in view.endpoint_slices(service) {
        if slice.address_type != "IPv4" && slice.address_type != "IPv6" {
            continue;
        }
        let port = slice
            .ports
            .iter()
            .flatten()
            .find(|p| p.name.as_deref().unwrap_or("") == port_name)
            .and_then(|p| p.port)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0);
        let Some(port) = port else { continue };
        for endpoint in &slice.endpoints {
            let conditions = endpoint.conditions.as_ref();
            if conditions.and_then(|c| c.ready) == Some(false)
                || conditions.and_then(|c| c.terminating) == Some(true)
            {
                continue;
            }
            for address in &endpoint.addresses {
                if let Ok(ip) = address.parse::<IpAddr>() {
                    let addr = SocketAddr::new(ip, port);
                    if allowed(addr) {
                        found.insert(addr);
                    }
                }
            }
        }
    }
    found
        .into_iter()
        .map(|address| Endpoint { address, weight: 1 })
        .collect()
}

/// (port, isolation scope) -> hosts served there.
type Served = BTreeMap<(u16, Option<String>), BTreeSet<String>>;

fn emit_routes(
    out: &mut Vec<Route>,
    position: usize,
    key: &ObjectKey,
    analysis: &RouteAnalysis,
    served: &Served,
    auth: Option<&RouteAuth>,
) {
    for rule in &analysis.rules {
        for spec_match in &rule.matches {
            for ((port, scope), hosts) in served {
                for host in hosts {
                    let listener = format!("p{port}");
                    let suffix = scope.as_ref().map(|s| format!("@{s}")).unwrap_or_default();
                    let mut route = Route {
                        id: format!(
                            "{}/{}/r{}m{}/{listener}/{host}{suffix}",
                            key.namespace, key.name, rule.index, spec_match.index
                        ),
                        scope: scope.clone(),
                        listener,
                        host: host.clone(),
                        path: spec_match.path.clone(),
                        path_prefix: spec_match.path_prefix.clone(),
                        method: spec_match.method.clone(),
                        header_matches: spec_match.headers.clone(),
                        query_matches: spec_match.queries.clone(),
                        order: Some(
                            (position as u64) * 10_000
                                + (rule.index as u64) * 100
                                + spec_match.index as u64,
                        ),
                        label: Some(match &rule.name {
                            Some(name) => format!("{}/{}/{name}", key.namespace, key.name),
                            None => format!("{}/{}/r{}", key.namespace, key.name, rule.index),
                        }),
                        timeout_ms: rule.timeout_ms,
                        headers: rule.headers.clone(),
                        websocket: rule.websocket,
                        retry: rule.retry.clone(),
                        cors: rule.cors.clone(),
                        auth: auth.cloned(),
                        ..Default::default()
                    };
                    match &rule.action {
                        Action::Redirect(redirect) => route.redirect = Some(redirect.clone()),
                        Action::Backends { backends, rewrite } => {
                            route.rewrite = rewrite.clone();
                            route.mirrors = rule.mirrors.clone();
                            route.backend_timeout_ms = rule.backend_timeout_ms;
                            match backends.as_slice() {
                                [only]
                                    if only.upstream.is_some()
                                        && only.headers.is_none()
                                        && only.weight > 0 =>
                                {
                                    route.upstream = only.upstream.clone().unwrap_or_default();
                                }
                                _ => route.backends = backends.clone(),
                            }
                        }
                    }
                    out.push(route);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_duration_ms;

    #[test]
    fn fr16_gateway_api_durations() {
        assert_eq!(parse_duration_ms("10s"), Some(10_000));
        assert_eq!(parse_duration_ms("500ms"), Some(500));
        assert_eq!(parse_duration_ms("1h30m"), Some(5_400_000));
        assert_eq!(parse_duration_ms("1m30s250ms"), Some(90_250));
        assert_eq!(parse_duration_ms("0s"), Some(0));
        for bad in ["", "s", "10", "10x", "1.5s", "-1s", "100000s", "1s1s1s1s1s"] {
            assert_eq!(parse_duration_ms(bad), None, "{bad}");
        }
    }
}
