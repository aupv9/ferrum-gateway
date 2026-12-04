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
fn path_precedence_preserves_segments_and_escapes() {
    let index = RouteIndex::compile(&[
        route("root", "public", "*", "/", false),
        route("api", "public", "*", "/api", false),
        route("api-slash", "public", "*", "/api/", false),
        route("repeated", "public", "*", "/api//", false),
        route("next", "public", "*", "/api/v1", false),
        route("next-exact", "public", "*", "/api/v1", true),
        route("escaped", "public", "*", "/api/a%2Fb", true),
        route("dot-segment", "public", "*", "/api/../", false),
    ])
    .unwrap();

    for (path, expected) in [
        ("/api", "api"),
        ("/api/", "api-slash"),
        ("/api//value", "repeated"),
        ("/api/v1?query=1&query=2", "next-exact"),
        ("/api/v1/resource", "next"),
        ("/api/v11", "api-slash"),
        ("/api/a%2Fb", "escaped"),
        ("/api/a%2fb", "api-slash"),
        ("/api/a/b", "api-slash"),
        ("/api/../resource", "dot-segment"),
        ("/api%2Fv1", "root"),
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
    for invalid in ["", "relative/path", "/partial%2", "/path#fragment"] {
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
