use super::*;

fn route(id: &str, listener: &str, host: &str, path: &str, exact: bool) -> Route {
    Route {
        id: id.into(),
        listener: listener.into(),
        host: host.into(),
        path: exact.then(|| path.into()),
        path_prefix: (!exact).then(|| path.into()),
        upstream: id.into(),
        timeout_ms: None,
        ..Route::default()
    }
}

fn matched<'a>(
    index: &'a RouteIndex,
    listener: &str,
    authority: &str,
    path: &str,
) -> Option<&'a str> {
    index
        .find(listener, authority, path)
        .unwrap()
        .map(|route| route.id.as_str())
}

#[test]
fn host_precedence_uses_matching_paths_and_dot_boundaries() {
    let index = RouteIndex::compile(&[
        route("any", "public", "*", "/", false),
        route("wide", "public", "*.example.test", "/", false),
        route("narrow", "public", "*.Service.Example.Test.", "/", false),
        route(
            "exact",
            "public",
            "api.service.example.test",
            "/data",
            false,
        ),
        route("internal", "internal", "*", "/", false),
    ])
    .unwrap();

    for (authority, path, expected) in [
        ("API.service.EXAMPLE.test.:443", "/data", "exact"),
        ("api.service.example.test", "/missing", "narrow"),
        ("deep.api.service.example.test", "/", "narrow"),
        ("service.example.test", "/", "wide"),
        ("xservice.example.test", "/", "wide"),
        ("example.test", "/", "any"),
        ("notexample.test", "/", "any"),
    ] {
        assert_eq!(matched(&index, "public", authority, path), Some(expected));
    }
    assert_eq!(
        matched(&index, "internal", "example.test", "/"),
        Some("internal")
    );
    assert_eq!(matched(&index, "missing", "example.test", "/"), None);
}

#[test]
fn path_precedence_on_canonical_paths() {
    let index = RouteIndex::compile(&[
        route("root", "public", "*", "/", false),
        route("api", "public", "*", "/api", false),
        route("api-slash", "public", "*", "/api/", false),
        route("next", "public", "*", "/api/v1", false),
        route("next-exact", "public", "*", "/api/v1", true),
        route("escaped", "public", "*", "/api/a%20b", true),
    ])
    .unwrap();

    for (path, expected) in [
        ("/api", "api"),
        ("/api/", "api-slash"),
        ("/api/v1?query=1&query=2", "next-exact"),
        ("/api/v1/resource", "next"),
        ("/api/v11", "api-slash"),
        ("/api/a%20b", "escaped"),
        ("/api/a/b", "api-slash"),
        ("/api%20v1", "root"),
        ("/apix", "root"),
        ("/API", "root"),
    ] {
        assert_eq!(
            matched(&index, "public", "example.test", path),
            Some(expected),
            "{path}"
        );
    }
}

/// Security regression: a route's policy must not be skipped by spelling its path differently
/// (`/%61dmin`, `/./admin`, `//admin`, `/admin;x`, `/admin%2Fx`); see `normalize_path`.
#[test]
fn non_canonical_paths_are_rejected_in_config_and_requests() {
    for path in [
        "/api//",
        "/api/a%2Fb",
        "/api/../",
        "/api;v=1",
        "/%61pi",
        "/caf%c3%a9",
    ] {
        for exact in [true, false] {
            let error = RouteIndex::compile(&[route("r", "public", "*", path, exact)]).unwrap_err();
            assert_eq!(
                error.field,
                if exact { "path" } else { "pathPrefix" },
                "{path}"
            );
        }
    }
    let index = RouteIndex::compile(&[
        route("root", "public", "*", "/", false),
        route("admin", "public", "*", "/admin", false),
    ])
    .unwrap();
    for path in [
        "/admin//x",
        "//admin",
        "/x/../admin",
        "/./admin",
        "/admin;x",
        "/%61dmin",
        "/admin%2fx",
    ] {
        assert_eq!(
            index.find("public", "example.test", path).unwrap_err(),
            MatchError::InvalidPath,
            "{path}"
        );
    }
    // Canonical escaped slashes match literally; whether to accept them is the caller's choice.
    assert_eq!(
        matched(&index, "public", "example.test", "/admin%2Fx"),
        Some("root")
    );

    for (raw, expected) in [
        ("/%61dmin/x", Some("admin")),
        ("/ADMIN", Some("root")),
        ("/x/../admin", None),
        ("/%2E%2E/admin", None),
        ("//admin", None),
        ("/admin;x/y", None),
        ("/admin%2Fx", None),
    ] {
        let found = normalize_path(raw, EscapedSlashes::Reject)
            .ok()
            .map(|path| matched(&index, "public", "example.test", &path));
        assert_eq!(found, expected.map(Some), "{raw}");
    }
    assert_eq!(
        normalize_path("/repo/group%2fproject", EscapedSlashes::Keep).as_deref(),
        Ok("/repo/group%2Fproject")
    );
}

#[test]
fn conflicts_are_reported_with_route_index_and_field() {
    for (first_host, duplicate_host) in [
        ("EXAMPLE.test.", "example.test"),
        ("*.Service.example.test", "*.service.EXAMPLE.test."),
        ("[2001:db8:0:0:0:0:0:1]", "[2001:db8::1]"),
        ("*", "*"),
    ] {
        for exact in [true, false] {
            let fields = [
                route("one", "public", first_host, "/", exact),
                route("two", "public", duplicate_host, "/", exact),
            ];
            let error = RouteIndex::compile(&fields).unwrap_err();
            assert_eq!(error.route_index, 1);
            assert_eq!(error.field, if exact { "path" } else { "pathPrefix" });
        }
    }
}

#[test]
fn authority_returns_canonical_names_and_ports() {
    assert_eq!(
        normalize_authority("Example.test.:443"),
        Ok((Cow::Owned("example.test".to_owned()), Some(443)))
    );
    assert_eq!(
        normalize_authority("[2001:DB8:0:0::1]:8080"),
        Ok((Cow::Owned("[2001:db8::1]".to_owned()), Some(8080)))
    );
    assert_eq!(
        normalize_authority("127.0.0.1"),
        Ok((Cow::Borrowed("127.0.0.1"), None))
    );
}

#[test]
fn malformed_match_inputs_fail_before_lookup() {
    let index = RouteIndex::compile(&[]).unwrap();
    for invalid in [
        "",
        "example.test:",
        "example.test:70000",
        "example.test:0",
        "example.test:+80",
        "*",
        "[2001:db8::1",
        "2001:db8::1",
        "[example.test]",
        "example..test",
    ] {
        assert_eq!(
            index.find("public", invalid, "/").unwrap_err(),
            MatchError::InvalidAuthority,
            "{invalid}"
        );
    }
    for invalid in [
        "",
        "relative/path",
        "/partial%2",
        "/path#fragment",
        "/a/../b",
        "//",
    ] {
        assert_eq!(
            index.find("public", "example.test", invalid).unwrap_err(),
            MatchError::InvalidPath
        );
    }
}

#[test]
fn precedence_is_invariant_under_every_order_of_a_route_set() {
    let mut routes = [
        route("any", "public", "*", "/", true),
        route("wide", "public", "*.example.test", "/", true),
        route("narrow", "public", "*.service.example.test", "/", true),
        route(
            "exact-prefix",
            "public",
            "api.service.example.test",
            "/",
            false,
        ),
        route(
            "exact-path",
            "public",
            "api.service.example.test",
            "/",
            true,
        ),
    ];

    fn verify_permutations(routes: &mut [Route], fixed: usize) {
        if fixed == routes.len() {
            let index = RouteIndex::compile(routes).unwrap();
            assert_eq!(
                matched(&index, "public", "api.service.example.test", "/"),
                Some("exact-path")
            );
            assert_eq!(
                matched(&index, "public", "web.service.example.test", "/"),
                Some("narrow")
            );
            assert_eq!(
                matched(&index, "public", "web.example.test", "/"),
                Some("wide")
            );
            assert_eq!(matched(&index, "public", "example.test", "/"), Some("any"));
            return;
        }
        for selection in fixed..routes.len() {
            routes.swap(fixed, selection);
            verify_permutations(routes, fixed + 1);
            routes.swap(fixed, selection);
        }
    }

    verify_permutations(&mut routes, 0);
}

mod v03 {
    use super::*;
    use ferrum_model::{HeaderMatch, QueryMatch};
    use http::{HeaderMap, HeaderValue, Method};
    use proptest::prelude::*;

    fn r(id: &str, host: &str, path: &str, exact: bool) -> Route {
        route(id, "l", host, path, exact)
    }

    fn with(
        mut route: Route,
        method: Option<&str>,
        headers: &[(&str, &str)],
        query: &[(&str, &str)],
    ) -> Route {
        route.method = method.map(str::to_owned);
        route.header_matches = headers
            .iter()
            .map(|(name, value)| HeaderMatch {
                name: (*name).into(),
                value: (*value).into(),
            })
            .collect();
        route.query_matches = query
            .iter()
            .map(|(name, value)| QueryMatch {
                name: (*name).into(),
                value: (*value).into(),
            })
            .collect();
        route
    }

    fn lookup<'a>(
        index: &'a RouteIndex,
        host: &str,
        path: &str,
        query: Option<&str>,
        method: &str,
        headers: &[(&str, &str)],
    ) -> Option<&'a str> {
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let view = RequestView {
            authority: host,
            path,
            query,
            method: &method,
            headers: &map,
        };
        index
            .find_request("l", &view)
            .unwrap()
            .map(|route| route.id.as_str())
    }

    #[test]
    fn fr16_exact_path_beats_prefix_and_longest_prefix_wins() {
        let index = RouteIndex::compile(&[
            r("short", "*", "/a", false),
            r("long", "*", "/a/b", false),
            r("exact", "*", "/a/b/c", true),
        ])
        .unwrap();
        assert_eq!(
            lookup(&index, "h", "/a/b/c", None, "GET", &[]),
            Some("exact")
        );
        assert_eq!(
            lookup(&index, "h", "/a/b/d", None, "GET", &[]),
            Some("long")
        );
        assert_eq!(lookup(&index, "h", "/a/x", None, "GET", &[]), Some("short"));
        assert_eq!(lookup(&index, "h", "/z", None, "GET", &[]), None);
    }

    #[test]
    fn fr16_method_then_headers_then_query_then_order() {
        let index = RouteIndex::compile(&[
            with(r("plain", "*", "/", false), None, &[], &[]),
            with(r("query", "*", "/", false), None, &[], &[("q", "1")]),
            with(r("hdr", "*", "/", false), None, &[("X-A", "1")], &[]),
            with(
                r("hdr2", "*", "/", false),
                None,
                &[("X-A", "1"), ("X-B", "2")],
                &[],
            ),
            with(r("method", "*", "/", false), Some("GET"), &[], &[]),
        ])
        .unwrap();
        let h = [("x-a", "1"), ("x-b", "2")];
        assert_eq!(
            lookup(&index, "h", "/", Some("q=1"), "GET", &h),
            Some("method")
        );
        assert_eq!(
            lookup(&index, "h", "/", Some("q=1"), "POST", &h),
            Some("hdr2")
        );
        assert_eq!(
            lookup(&index, "h", "/", Some("q=1"), "POST", &[("x-a", "1")]),
            Some("hdr")
        );
        assert_eq!(
            lookup(&index, "h", "/", Some("q=1"), "POST", &[]),
            Some("query")
        );
        assert_eq!(
            lookup(&index, "h", "/", Some("q=2"), "POST", &[]),
            Some("plain")
        );
    }

    #[test]
    fn fr16_order_breaks_ties_and_identical_routes_conflict() {
        let mut a = with(r("a", "*", "/", false), None, &[("x", "1")], &[]);
        let mut b = with(r("b", "*", "/", false), None, &[("x", "1")], &[]);
        a.order = Some(2);
        b.order = Some(1);
        let index = RouteIndex::compile(&[a.clone(), b.clone()]).unwrap();
        assert_eq!(
            lookup(&index, "h", "/", None, "GET", &[("x", "1")]),
            Some("b")
        );
        b.order = Some(2);
        assert!(RouteIndex::compile(&[a, b]).is_err());
        // Header name case and matcher order do not distinguish routes.
        let c = with(
            r("c", "*", "/", false),
            None,
            &[("X", "1"), ("Y", "2")],
            &[],
        );
        let d = with(
            r("d", "*", "/", false),
            None,
            &[("y", "2"), ("x", "1")],
            &[],
        );
        assert!(RouteIndex::compile(&[c, d]).is_err());
    }

    #[test]
    fn fr16_longest_prefix_failing_predicates_falls_back_to_shorter() {
        let index = RouteIndex::compile(&[
            with(r("long", "*", "/a/b", false), Some("POST"), &[], &[]),
            r("short", "*", "/a", false),
        ])
        .unwrap();
        assert_eq!(
            lookup(&index, "h", "/a/b/c", None, "POST", &[]),
            Some("long")
        );
        assert_eq!(
            lookup(&index, "h", "/a/b/c", None, "GET", &[]),
            Some("short")
        );
    }

    #[test]
    fn fr16_host_falls_through_when_predicates_fail() {
        let index = RouteIndex::compile(&[
            with(r("exact", "a.test", "/", false), Some("POST"), &[], &[]),
            r("any", "*", "/", false),
        ])
        .unwrap();
        assert_eq!(
            lookup(&index, "a.test", "/", None, "POST", &[]),
            Some("exact")
        );
        assert_eq!(lookup(&index, "a.test", "/", None, "GET", &[]), Some("any"));
    }

    #[test]
    fn fr16_header_join_and_query_decoding() {
        let index = RouteIndex::compile(&[
            with(r("h", "*", "/", false), None, &[("X-Multi", "a, b")], &[]),
            with(r("q", "*", "/q", false), None, &[], &[("k", "a b")]),
        ])
        .unwrap();
        assert_eq!(
            lookup(
                &index,
                "h",
                "/",
                None,
                "GET",
                &[("x-multi", "a"), ("x-multi", "b")]
            ),
            Some("h")
        );
        assert_eq!(
            lookup(&index, "h", "/", None, "GET", &[("x-multi", "a, b")]),
            Some("h")
        );
        assert_eq!(
            lookup(&index, "h", "/", None, "GET", &[("x-multi", "a")]),
            None
        );
        assert_eq!(
            lookup(&index, "h", "/q", Some("k=a%20b"), "GET", &[]),
            Some("q")
        );
        // The first occurrence wins.
        assert_eq!(
            lookup(&index, "h", "/q", Some("k=x&k=a%20b"), "GET", &[]),
            None
        );
        assert_eq!(
            lookup(&index, "h", "/q", Some("&k=a%20b&k=x"), "GET", &[]),
            Some("q")
        );
    }

    #[test]
    fn fr16_trailing_slash_prefix_candidates() {
        let index = RouteIndex::compile(&[
            r("slash", "*", "/a/", false),
            with(r("plain", "*", "/a", false), Some("GET"), &[], &[]),
        ])
        .unwrap();
        assert_eq!(lookup(&index, "h", "/a", None, "GET", &[]), Some("plain"));
        assert_eq!(lookup(&index, "h", "/a", None, "POST", &[]), None);
        assert_eq!(lookup(&index, "h", "/a/", None, "GET", &[]), Some("slash"));
        assert_eq!(lookup(&index, "h", "/a/x", None, "GET", &[]), Some("slash"));
    }

    // ---- property test against a brute-force reference ----

    #[derive(Clone, Debug)]
    struct Spec {
        host: &'static str,
        path: String,
        exact: bool,
        method: Option<&'static str>,
        headers: Vec<(&'static str, &'static str)>,
        query: Vec<(&'static str, &'static str)>,
        order: Option<u64>,
    }

    const HOSTS: [&str; 5] = ["a.test", "*", "*.a.test", "*.test", "b.a.test"];
    const REQ_HOSTS: [&str; 5] = ["a.test", "b.a.test", "x.b.a.test", "c.test", "z.org"];

    fn path_strategy(max: usize) -> impl Strategy<Value = String> {
        (
            prop::collection::vec(prop::sample::select(vec!["a", "b", "c"]), 0..=max),
            any::<bool>(),
        )
            .prop_map(|(segments, slash)| {
                let mut path = format!("/{}", segments.join("/"));
                if slash && !segments.is_empty() {
                    path.push('/');
                }
                path
            })
    }

    fn spec_strategy() -> impl Strategy<Value = Spec> {
        (
            prop::sample::select(HOSTS.to_vec()),
            path_strategy(3),
            any::<bool>(),
            prop::option::of(prop::sample::select(vec!["GET", "POST"])),
            prop::collection::vec(
                (
                    prop::sample::select(vec!["x-a", "x-b"]),
                    prop::sample::select(vec!["1", "2"]),
                ),
                0..=2,
            ),
            prop::collection::vec(
                (
                    prop::sample::select(vec!["p", "q"]),
                    prop::sample::select(vec!["1", "2"]),
                ),
                0..=2,
            ),
            prop::option::of(0u64..3),
        )
            .prop_map(
                |(host, path, exact, method, mut headers, mut query, order)| {
                    headers.sort_by_key(|(name, _)| *name);
                    headers.dedup_by_key(|(name, _)| *name);
                    query.sort_by_key(|(name, _)| *name);
                    query.dedup_by_key(|(name, _)| *name);
                    // Exact paths never carry a trailing slash restriction in config.
                    Spec {
                        host,
                        path,
                        exact,
                        method,
                        headers,
                        query,
                        order,
                    }
                },
            )
    }

    fn to_route(spec: &Spec, index: usize) -> Route {
        let mut route = with(
            r(&format!("r{index}"), spec.host, &spec.path, spec.exact),
            spec.method,
            &spec.headers,
            &spec.query,
        );
        route.order = spec.order;
        route
    }

    fn pct(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit()
            {
                out.push(u8::from_str_radix(&raw[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    #[derive(Debug)]
    struct Req {
        host: &'static str,
        path: String,
        query: Option<String>,
        method: &'static str,
        headers: Vec<(&'static str, &'static str)>,
    }

    fn predicates(spec: &Spec, req: &Req) -> bool {
        if let Some(method) = spec.method
            && method != req.method
        {
            return false;
        }
        for (name, value) in &spec.headers {
            let joined: Vec<&str> = req
                .headers
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, v)| *v)
                .collect();
            if joined.is_empty() || joined.join(", ") != *value {
                return false;
            }
        }
        for (name, value) in &spec.query {
            let found = req.query.as_deref().and_then(|query| {
                query
                    .split('&')
                    .filter(|pair| !pair.is_empty())
                    .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
                    .find(|(key, _)| pct(key) == *name)
                    .map(|(_, value)| pct(value))
            });
            if found.as_deref() != Some(*value) {
                return false;
            }
        }
        true
    }

    fn path_rank(spec: &Spec, path: &str) -> Option<(bool, usize)> {
        if spec.exact {
            return (spec.path == path).then_some((true, 0));
        }
        let matched = if spec.path == "/" {
            true
        } else if spec.path.ends_with('/') {
            path.starts_with(&spec.path)
        } else {
            path == spec.path || path.starts_with(&format!("{}/", spec.path))
        };
        matched.then_some((false, spec.path.len()))
    }

    fn host_matches(pattern: &str, host: &str) -> Option<usize> {
        if pattern == "*" {
            Some(0)
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            host.ends_with(&format!(".{suffix}"))
                .then_some(suffix.len())
        } else {
            (pattern == host).then_some(usize::MAX)
        }
    }

    fn reference(specs: &[Spec], req: &Req) -> Option<usize> {
        let mut classes: Vec<usize> = specs
            .iter()
            .filter_map(|s| host_matches(s.host, req.host))
            .collect();
        classes.sort_unstable_by(|a, b| b.cmp(a));
        classes.dedup();
        for class in classes {
            let best = specs
                .iter()
                .enumerate()
                .filter(|(_, s)| host_matches(s.host, req.host) == Some(class))
                .filter(|(_, s)| predicates(s, req))
                .filter_map(|(i, s)| path_rank(s, &req.path).map(|rank| (i, s, rank)))
                .min_by_key(|(i, s, (exact, len))| {
                    (
                        std::cmp::Reverse(*exact),
                        std::cmp::Reverse(*len),
                        s.method.is_none(),
                        std::cmp::Reverse(s.headers.len()),
                        std::cmp::Reverse(s.query.len()),
                        s.order.unwrap_or(u64::MAX),
                        *i,
                    )
                });
            if let Some((i, _, _)) = best {
                return Some(i);
            }
        }
        None
    }

    fn req_strategy() -> impl Strategy<Value = Req> {
        (
            prop::sample::select(REQ_HOSTS.to_vec()),
            path_strategy(4),
            prop::option::of(prop::collection::vec(
                (
                    prop::sample::select(vec!["p", "q", "r"]),
                    prop::sample::select(vec!["1", "2", "%31"]),
                ),
                0..=3,
            )),
            prop::sample::select(vec!["GET", "POST", "PUT"]),
            prop::collection::vec(
                (
                    prop::sample::select(vec!["x-a", "x-b"]),
                    prop::sample::select(vec!["1", "2"]),
                ),
                0..=3,
            ),
        )
            .prop_map(|(host, path, query, method, headers)| Req {
                host,
                path,
                query: query.map(|pairs| {
                    pairs
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&")
                }),
                method,
                headers,
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn fr16_find_request_matches_brute_force(
            specs in prop::collection::vec(spec_strategy(), 1..8),
            reqs in prop::collection::vec(req_strategy(), 1..12),
        ) {
            let routes: Vec<Route> = specs.iter().enumerate().map(|(i, s)| to_route(s, i)).collect();
            // Skip generated sets with indistinguishable routes: compile rejects them.
            let Ok(index) = RouteIndex::compile(&routes) else { return Ok(()); };
            for req in &reqs {
                let mut map = HeaderMap::new();
                for (name, value) in &req.headers {
                    map.append(http::HeaderName::from_static(name), HeaderValue::from_static(value));
                }
                let method = Method::from_bytes(req.method.as_bytes()).unwrap();
                let view = RequestView {
                    authority: req.host,
                    path: &req.path,
                    query: req.query.as_deref(),
                    method: &method,
                    headers: &map,
                };
                let got = index.find_request("l", &view).unwrap().map(|route| route.id.clone());
                let want = reference(&specs, req).map(|i| format!("r{i}"));
                prop_assert_eq!(got, want);
            }
        }
    }
}

fn scoped(id: &str, scope: &str, host: &str, path: &str) -> Route {
    Route {
        scope: Some(scope.into()),
        ..route(id, "l", host, path, false)
    }
}

// GatewayHTTPListenerIsolation (conformance gateway-http-listener-isolation.go): a request is
// owned by the most specific listener hostname and never falls through to a less specific one.
#[test]
fn fr16_ext_listener_isolation_most_specific_scope_owns_the_request() {
    let index = RouteIndex::compile(&[
        scoped("empty", "*", "*", "/empty-hostname"),
        scoped(
            "wild",
            "*.example.com",
            "*.example.com",
            "/wildcard-example-com",
        ),
        scoped(
            "wildfoo",
            "*.foo.example.com",
            "*.foo.example.com",
            "/wildcard-foo-example-com",
        ),
        scoped(
            "abc",
            "abc.foo.example.com",
            "abc.foo.example.com",
            "/abc-foo-example-com",
        ),
    ])
    .unwrap();
    for (host, path, want) in [
        ("bar.com", "/empty-hostname", Some("empty")),
        ("bar.com", "/wildcard-example-com", None),
        ("bar.com", "/abc-foo-example-com", None),
        ("bar.example.com", "/empty-hostname", None),
        ("bar.example.com", "/wildcard-example-com", Some("wild")),
        ("bar.example.com", "/wildcard-foo-example-com", None),
        ("bar.foo.example.com", "/empty-hostname", None),
        ("bar.foo.example.com", "/wildcard-example-com", None),
        (
            "bar.foo.example.com",
            "/wildcard-foo-example-com",
            Some("wildfoo"),
        ),
        ("abc.foo.example.com", "/wildcard-foo-example-com", None),
        ("abc.foo.example.com", "/abc-foo-example-com", Some("abc")),
        (
            "ABC.foo.example.com:80",
            "/abc-foo-example-com",
            Some("abc"),
        ),
    ] {
        assert_eq!(matched(&index, "l", host, path), want, "{host}{path}");
    }
}

#[test]
fn fr16_ext_listener_isolation_without_catch_all_scope_has_no_owner() {
    let index =
        RouteIndex::compile(&[scoped("wild", "*.example.com", "*.example.com", "/")]).unwrap();
    assert_eq!(matched(&index, "l", "other.org", "/"), None);
    assert_eq!(matched(&index, "l", "a.example.com", "/"), Some("wild"));
    // The apex does not match a wildcard scope.
    assert_eq!(matched(&index, "l", "example.com", "/"), None);
}

#[test]
fn fr16_ext_listener_isolation_requires_all_or_no_routes_scoped() {
    let plain = route("p", "l", "*", "/p", false);
    for routes in [
        vec![plain.clone(), scoped("s", "*", "*", "/s")],
        vec![scoped("s", "*", "*", "/s"), plain.clone()],
    ] {
        let error = RouteIndex::compile(&routes).unwrap_err();
        assert_eq!(error.field, "scope");
    }
    let bad = scoped("s", "not a host", "*", "/s");
    assert_eq!(RouteIndex::compile(&[bad]).unwrap_err().field, "scope");
    // Different listeners are independent.
    let other = route("p", "other", "*", "/p", false);
    RouteIndex::compile(&[other, scoped("s", "*", "*", "/s")]).unwrap();
}

mod canonical_paths {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Any accepted spelling normalizes to a canonical path that normalizes to itself.
        #[test]
        fn normalize_is_idempotent(raw in "/[a-zA-Z0-9%./;~_-]{0,24}") {
            for mode in [EscapedSlashes::Reject, EscapedSlashes::Keep] {
                if let Ok(path) = normalize_path(&raw, mode) {
                    prop_assert!(ferrum_model::validate_request_path(&path).is_ok());
                    prop_assert!(matches!(normalize_path(&path, mode), Ok(Cow::Borrowed(_))));
                }
            }
        }

        /// Escaping letters, digits and -._~ (in either hex case) never changes the route.
        #[test]
        fn escaped_spellings_route_like_the_plain_path(
            segments in prop::collection::vec("[a-c0-9._~-]{1,3}", 1..4),
            mask in any::<u64>(),
            lower in any::<bool>(),
        ) {
            let plain = format!("/{}", segments.join("/"));
            let mut escaped = String::new();
            for (at, byte) in plain.bytes().enumerate() {
                if byte != b'/' && (mask >> (at % 64)) & 1 == 1 {
                    let hex = format!("%{byte:02X}");
                    escaped.push_str(&if lower { hex.to_lowercase() } else { hex });
                } else {
                    escaped.push(char::from(byte));
                }
            }
            let plain_result = normalize_path(&plain, EscapedSlashes::Reject);
            let escaped_result = normalize_path(&escaped, EscapedSlashes::Reject);
            prop_assert_eq!(plain_result.as_deref().ok(), escaped_result.as_deref().ok());
            if let Ok(path) = escaped_result {
                let index = RouteIndex::compile(&[
                    route("root", "l", "*", "/", false),
                    route("deep", "l", "*", &plain, false),
                ]).unwrap();
                prop_assert_eq!(matched(&index, "l", "h.test", &path), Some("deep"));
            }
        }
    }
}
