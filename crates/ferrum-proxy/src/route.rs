//! Per-route runtime for the v0.3 route features: weighted backends, redirect and rewrite.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use ferrum_model::{PathModifier, RedirectScheme, Route, RouteRedirect, RouteRewrite};

use crate::{
    SetupError, cors::Cors, distributed::DistributedBinding, mirror::MirrorRuntime, policy::Rules,
    tenant::TenantRuntime,
};

/// Upper bound for the precomputed schedule length; larger weight sums are scaled down.
const MAX_SCHEDULE: u64 = 4096;

pub(crate) struct Backend {
    /// `None` is an invalid backend reference: requests choosing it answer 500.
    pub upstream: Option<String>,
    pub headers: Rules,
}

pub(crate) struct RouteRuntime {
    pub label: Option<String>,
    pub backends: Vec<Backend>,
    /// One full smooth weighted round robin cycle of backend indexes.
    schedule: Vec<u16>,
    cursor: AtomicUsize,
    pub redirect: Option<RouteRedirect>,
    pub rewrite: Option<RouteRewrite>,
    /// Matched `pathPrefix` without its trailing slash; empty for the root prefix or none.
    pub prefix: String,
    /// Owner of the route, from `route.tenant` only (never from request data).
    pub tenant: Option<Arc<TenantRuntime>>,
    /// Tenant-local part of the route id (tenant view of the metrics only).
    pub local_id: Option<String>,
    /// `route.mirrors`: fire-and-forget copies of the request.
    pub mirrors: Vec<MirrorRuntime>,
    /// `route.cors`: preflight answers and response headers.
    pub cors: Option<Cors>,
    /// `route.backendTimeoutMs`: bound for each attempt to a backend.
    pub backend_timeout: Option<Duration>,
    /// FR-19: the distributed rate limit covering this route (route or tenant kind). Kept here,
    /// not in `RoutePolicy`, which is dropped when trivial: a route with only a distributed limit
    /// must still be checked (design section 3).
    pub distributed: Option<Arc<DistributedBinding>>,
}

impl RouteRuntime {
    pub(crate) fn compile_for(
        route: &Route,
        tenant: Option<Arc<TenantRuntime>>,
        distributed: Option<Arc<DistributedBinding>>,
    ) -> Result<Self, SetupError> {
        let mut backends = Vec::new();
        let mut weights = Vec::new();
        if !route.backends.is_empty() {
            for backend in &route.backends {
                let headers = match &backend.headers {
                    Some(rules) => Rules::compile(rules)?,
                    None => Rules::default(),
                };
                backends.push(Backend {
                    upstream: backend.upstream.clone(),
                    headers,
                });
                weights.push(backend.weight);
            }
        } else if !route.upstream.is_empty() {
            backends.push(Backend {
                upstream: Some(route.upstream.clone()),
                headers: Rules::default(),
            });
            weights.push(1);
        }
        let prefix = route
            .path_prefix
            .as_deref()
            .map(|prefix| prefix.trim_end_matches('/').to_owned())
            .unwrap_or_default();
        Ok(Self {
            label: route.label.clone(),
            backends,
            schedule: schedule(&weights),
            cursor: AtomicUsize::new(0),
            redirect: route.redirect.clone(),
            rewrite: route.rewrite.clone(),
            mirrors: route.mirrors.iter().map(MirrorRuntime::compile).collect(),
            cors: route.cors.as_ref().map(Cors::compile),
            backend_timeout: route.backend_timeout_ms.map(Duration::from_millis),
            prefix,
            local_id: tenant.as_ref().map(|_| {
                ferrum_tenancy::split_qualified(&route.id)
                    .map_or(route.id.as_str(), |(_, local)| local)
                    .to_owned()
            }),
            tenant,
            distributed,
        })
    }

    /// Lock-free selection of the next backend index; `None` when no backend can take traffic.
    pub(crate) fn pick(&self) -> Option<usize> {
        if self.schedule.len() <= 1 {
            return self.schedule.first().map(|index| usize::from(*index));
        }
        let turn = self.cursor.fetch_add(1, Ordering::Relaxed);
        self.schedule
            .get(turn % self.schedule.len())
            .map(|index| usize::from(*index))
    }
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 { a } else { gcd(b, a % b) }
}

/// Smooth weighted round robin cycle. Weight 0 never appears; weights are reduced by their gcd
/// and scaled so the cycle stays bounded (every nonzero weight keeps at least one slot).
fn schedule(weights: &[u32]) -> Vec<u16> {
    let divisor = weights.iter().map(|w| u64::from(*w)).fold(0, gcd).max(1);
    let mut reduced: Vec<u64> = weights.iter().map(|w| u64::from(*w) / divisor).collect();
    let mut total: u64 = reduced.iter().sum();
    if total > MAX_SCHEDULE {
        let original = total;
        for weight in &mut reduced {
            if *weight > 0 {
                *weight = ((*weight * MAX_SCHEDULE + original / 2) / original).max(1);
            }
        }
        total = reduced.iter().sum();
    }
    let mut current = vec![0i64; reduced.len()];
    let mut out = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    for _ in 0..total {
        let mut best: Option<usize> = None;
        for (index, weight) in reduced.iter().enumerate() {
            if *weight == 0 {
                continue;
            }
            current[index] += *weight as i64;
            if best.is_none_or(|b| current[index] > current[b]) {
                best = Some(index);
            }
        }
        let Some(best) = best else { break };
        current[best] -= total as i64;
        out.push(u16::try_from(best).unwrap_or(u16::MAX));
    }
    out
}

/// Apply a Gateway API path modifier. `prefix` is the matched prefix without trailing slash.
pub(crate) fn modified_path(modifier: Option<&PathModifier>, prefix: &str, path: &str) -> String {
    match modifier {
        None => path.to_owned(),
        Some(PathModifier::ReplaceFullPath { value }) => {
            if value.is_empty() {
                "/".to_owned()
            } else {
                value.clone()
            }
        }
        Some(PathModifier::ReplacePrefixMatch { value }) => {
            let Some(remaining) = path.strip_prefix(prefix) else {
                return path.to_owned();
            };
            let remaining = if prefix.is_empty() && remaining == "/" {
                ""
            } else {
                remaining
            };
            let replacement = value.trim_end_matches('/');
            let joined = format!("{replacement}{remaining}");
            if joined.is_empty() {
                "/".to_owned()
            } else {
                joined
            }
        }
    }
}

pub(crate) struct RequestFacts<'a> {
    pub https: bool,
    pub listener_port: u16,
    /// Normalized host without port (IPv6 literals keep their brackets).
    pub host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
}

/// Build the `Location` value for a redirect (design section 6.4).
pub(crate) fn location(redirect: &RouteRedirect, prefix: &str, facts: &RequestFacts) -> String {
    let scheme = match redirect.scheme {
        Some(RedirectScheme::Http) => "http",
        Some(RedirectScheme::Https) => "https",
        None if facts.https => "https",
        None => "http",
    };
    let well_known = |scheme: &str| if scheme == "https" { 443 } else { 80 };
    let port = redirect.port.unwrap_or_else(|| match redirect.scheme {
        Some(_) => well_known(scheme),
        None => facts.listener_port,
    });
    let host = redirect.hostname.as_deref().unwrap_or(facts.host);
    let path = modified_path(redirect.path.as_ref(), prefix, facts.path);
    let mut out = format!("{scheme}://{host}");
    if port != well_known(scheme) {
        out.push(':');
        out.push_str(&port.to_string());
    }
    out.push_str(&path);
    if let Some(query) = facts.query {
        out.push('?');
        out.push_str(query);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(weights: &[u32], draws: usize) -> Vec<usize> {
        let schedule = schedule(weights);
        let mut seen = vec![0; weights.len()];
        for turn in 0..draws {
            seen[usize::from(schedule[turn % schedule.len()])] += 1;
        }
        seen
    }

    // F-024
    #[test]
    fn f024_weighted_distribution_and_zero_weight() {
        assert_eq!(counts(&[3, 1, 0], 400), vec![300, 100, 0]);
        assert_eq!(counts(&[1, 1], 10), vec![5, 5]);
        assert_eq!(schedule(&[0, 0]), Vec::<u16>::new());
    }

    #[test]
    fn f024_schedule_is_smooth_and_bounded() {
        assert_eq!(schedule(&[5, 1, 1]), vec![0, 0, 1, 0, 2, 0, 0]);
        let big = schedule(&[1_000_000, 1, 500_000]);
        assert!(big.len() <= 4200);
        let seen = big.iter().fold([0usize; 3], |mut acc, i| {
            acc[usize::from(*i)] += 1;
            acc
        });
        assert!(seen[1] >= 1, "tiny nonzero weight keeps a slot");
        assert!(seen[0] > seen[2]);
    }

    #[test]
    fn f024_single_backend_is_constant() {
        assert_eq!(schedule(&[7]), vec![0]);
        assert_eq!(schedule(&[1_000_000]), vec![0]);
    }

    fn prefix_replace(value: &str, prefix: &str, path: &str) -> String {
        modified_path(
            Some(&PathModifier::ReplacePrefixMatch {
                value: value.into(),
            }),
            prefix,
            path,
        )
    }

    // F-025
    #[test]
    fn f025_replace_prefix_match_slash_semantics() {
        assert_eq!(prefix_replace("/xyz", "/foo", "/foo/bar"), "/xyz/bar");
        assert_eq!(prefix_replace("/xyz", "/foo", "/foo"), "/xyz");
        assert_eq!(prefix_replace("/xyz", "/foo", "/foo/"), "/xyz/");
        assert_eq!(prefix_replace("/", "/foo", "/foo/bar"), "/bar");
        assert_eq!(prefix_replace("/", "/foo", "/foo"), "/");
        assert_eq!(prefix_replace("/xyz/", "/foo", "/foo/bar"), "/xyz/bar");
        assert_eq!(prefix_replace("/xyz", "", "/abc"), "/xyz/abc");
        assert_eq!(prefix_replace("/xyz", "", "/"), "/xyz");
        assert_eq!(prefix_replace("/", "", "/a/b"), "/a/b");
        assert_eq!(
            modified_path(
                Some(&PathModifier::ReplaceFullPath {
                    value: "/new".into()
                }),
                "/foo",
                "/foo/bar"
            ),
            "/new"
        );
        assert_eq!(modified_path(None, "/foo", "/foo/bar"), "/foo/bar");
    }

    fn facts<'a>(https: bool, port: u16) -> RequestFacts<'a> {
        RequestFacts {
            https,
            listener_port: port,
            host: "example.com",
            path: "/a/b",
            query: Some("x=1&y=%20"),
        }
    }

    fn redirect() -> RouteRedirect {
        RouteRedirect {
            scheme: None,
            hostname: None,
            port: None,
            path: None,
            status_code: 302,
        }
    }

    // F-026
    #[test]
    fn f026_location_defaults_and_ports() {
        assert_eq!(
            location(&redirect(), "", &facts(false, 80)),
            "http://example.com/a/b?x=1&y=%20"
        );
        assert_eq!(
            location(&redirect(), "", &facts(false, 8080)),
            "http://example.com:8080/a/b?x=1&y=%20"
        );
        let mut r = redirect();
        r.scheme = Some(RedirectScheme::Https);
        assert_eq!(
            location(&r, "", &facts(false, 8080)),
            "https://example.com/a/b?x=1&y=%20"
        );
        r.port = Some(8443);
        r.hostname = Some("other.test".into());
        r.path = Some(PathModifier::ReplaceFullPath { value: "/z".into() });
        assert_eq!(
            location(&r, "", &facts(false, 80)),
            "https://other.test:8443/z?x=1&y=%20"
        );
        r.port = Some(443);
        assert_eq!(
            location(&r, "", &facts(true, 443)),
            "https://other.test/z?x=1&y=%20"
        );
        let mut r = redirect();
        r.port = Some(80);
        r.scheme = Some(RedirectScheme::Http);
        assert_eq!(
            location(&r, "", &facts(true, 443)),
            "http://example.com/a/b?x=1&y=%20"
        );
    }
    fn go_redirect(
        scheme: Option<RedirectScheme>,
        port: Option<u16>,
        listener_https: bool,
        listener_port: u16,
    ) -> String {
        let redirect = RouteRedirect {
            scheme,
            hostname: Some("example.org".into()),
            port,
            path: None,
            status_code: 302,
        };
        let facts = RequestFacts {
            https: listener_https,
            listener_port,
            host: "app.test",
            path: "/p",
            query: None,
        };
        location(&redirect, "/p", &facts)
    }

    // HTTPRoutePortRedirect / HTTPRouteSchemeRedirect / GatewayPort8080
    // (conformance httproute-redirect-port-and-scheme.go, all three Gateways)
    #[test]
    fn fr16_ext_redirect_port_and_scheme_matrix_matches_conformance() {
        use RedirectScheme::{Http, Https};
        type Case = (bool, u16, Option<RedirectScheme>, Option<u16>, &'static str);
        let cases: &[Case] = &[
            // http listener on 80
            (false, 80, None, None, "http://example.org/p"),
            (false, 80, None, Some(80), "http://example.org/p"),
            (false, 80, None, Some(8080), "http://example.org:8080/p"),
            (false, 80, Some(Https), None, "https://example.org/p"),
            (false, 80, Some(Https), Some(443), "https://example.org/p"),
            (
                false,
                80,
                Some(Https),
                Some(8443),
                "https://example.org:8443/p",
            ),
            // http listener on 8080 keeps its port unless told otherwise
            (false, 8080, None, None, "http://example.org:8080/p"),
            (false, 8080, None, Some(80), "http://example.org/p"),
            (false, 8080, Some(Https), None, "https://example.org/p"),
            // https listener on 443
            (true, 443, None, None, "https://example.org/p"),
            (true, 443, None, Some(443), "https://example.org/p"),
            (true, 443, None, Some(8443), "https://example.org:8443/p"),
            (true, 443, Some(Http), None, "http://example.org/p"),
            (true, 443, Some(Http), Some(80), "http://example.org/p"),
            (
                true,
                443,
                Some(Http),
                Some(8080),
                "http://example.org:8080/p",
            ),
        ];
        for (https, listener, scheme, port, want) in cases {
            assert_eq!(
                &go_redirect(*scheme, *port, *https, *listener),
                want,
                "https={https} listener={listener} scheme={scheme:?} port={port:?}"
            );
        }
    }

    // HTTPRoutePathRedirect (conformance httproute-redirect-path.go)
    #[test]
    fn fr16_ext_redirect_path_cases_match_conformance() {
        let redirect = |path: PathModifier, host: Option<&str>| RouteRedirect {
            scheme: None,
            hostname: host.map(str::to_owned),
            port: None,
            path: Some(path),
            status_code: 302,
        };
        let go = |redirect: &RouteRedirect, prefix: &str, request: &str| {
            location(
                redirect,
                prefix,
                &RequestFacts {
                    https: false,
                    listener_port: 80,
                    host: "app.test",
                    path: request,
                    query: None,
                },
            )
        };
        let prefix = redirect(
            PathModifier::ReplacePrefixMatch {
                value: "/replacement-prefix".into(),
            },
            None,
        );
        assert_eq!(
            go(&prefix, "/original-prefix", "/original-prefix/lemon"),
            "http://app.test/replacement-prefix/lemon"
        );
        assert_eq!(
            go(&prefix, "/path-and-host", "/path-and-host"),
            "http://app.test/replacement-prefix"
        );
        let full = redirect(
            PathModifier::ReplaceFullPath {
                value: "/full-path-replacement".into(),
            },
            Some("example.org"),
        );
        assert_eq!(
            go(&full, "/full", "/full/path/original"),
            "http://example.org/full-path-replacement"
        );
    }
}
