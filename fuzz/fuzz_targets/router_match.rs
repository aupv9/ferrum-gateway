//! F-015/FR-03: route compile and match. Input is decoded with `arbitrary` into routes and
//! requests built from small pools so that collisions (precedence, conflicts) are likely.
//! Properties: no panic; every compiled unscoped exact/prefix route is found again by `find`.
#![no_main]
use arbitrary::{Arbitrary, Unstructured};
use ferrum_model::{HeaderMatch, QueryMatch, Route};
use ferrum_router::{RequestView, RouteIndex};
use libfuzzer_sys::fuzz_target;

const HOSTS: &[&str] = &["a.example.com", "*.example.com", "*", "B.Example.COM.", "[::1]", "10.0.0.1", "*.a.example.com"];
const PATHS: &[&str] = &["/", "/api", "/api/", "/api/v1", "/a%2Fb", "/x/../y", "//", "/API", "/é", "/a/./b"];
const NAMES: &[&str] = &["x-a", "X-A", "authorization", "x-b", "a", "b"];
const VALUES: &[&str] = &["1", "a b", "", "%41", "a,b", "é"];
const METHODS: &[&str] = &["GET", "POST", "get", "PATCH", "G E T"];

#[derive(Arbitrary, Debug)]
struct RouteSpec {
    host: u8,
    raw_host: String,
    path: u8,
    raw_path: String,
    exact: bool,
    both: bool,
    listener: bool,
    scope: Option<u8>,
    method: Option<u8>,
    headers: Vec<(u8, u8)>,
    queries: Vec<(u8, u8)>,
    order: Option<u64>,
}

#[derive(Arbitrary, Debug)]
struct RequestSpec {
    host: u8,
    raw_host: String,
    path: u8,
    raw_path: String,
    query: Option<String>,
    method: u8,
    headers: Vec<(u8, String)>,
    listener: bool,
}

fn pick<'a>(pool: &'a [&'a str], i: u8, raw: &'a str) -> &'a str {
    ferrum_fuzz::pooled(pool, i, raw)
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(specs) = Vec::<RouteSpec>::arbitrary(&mut u) else { return };
    let Ok(requests) = Vec::<RequestSpec>::arbitrary(&mut u) else { return };
    let routes: Vec<Route> = specs
        .iter()
        .take(24)
        .enumerate()
        .map(|(i, s)| {
            let path = pick(PATHS, s.path, &s.raw_path).to_owned();
            Route {
                id: format!("r{i}"),
                listener: if s.listener { "l1" } else { "l0" }.into(),
                host: pick(HOSTS, s.host, &s.raw_host).to_owned(),
                path: s.exact.then(|| path.clone()),
                path_prefix: (!s.exact || s.both).then_some(path),
                upstream: "u".into(),
                method: s.method.map(|m| pick(METHODS, m, "X").to_owned()),
                header_matches: s.headers.iter().take(3).map(|(n, v)| HeaderMatch {
                    name: pick(NAMES, *n, "n").to_owned(),
                    value: pick(VALUES, *v, "v").to_owned(),
                }).collect(),
                query_matches: s.queries.iter().take(3).map(|(n, v)| QueryMatch {
                    name: pick(NAMES, *n, "n").to_owned(),
                    value: pick(VALUES, *v, "v").to_owned(),
                }).collect(),
                scope: s.scope.map(|i| pick(HOSTS, i, "*").to_owned()),
                order: s.order,
                ..Route::default()
            }
        })
        .collect();
    let Ok(index) = RouteIndex::compile(&routes) else { return };

    for route in &routes {
        if route.scope.is_some() {
            continue;
        }
        let host = route.host.replace('*', "wild");
        let path = route.path.as_deref().or(route.path_prefix.as_deref()).unwrap_or("/");
        // Skip hosts that are not valid request authorities themselves (IPv6 literal form etc.).
        let found = index.find(&route.listener, &host, path);
        if let Ok(Some(_)) = found {
            continue;
        }
        if let Err(error) = found {
            // The route compiled, so its own host and path must be acceptable request inputs.
            if ferrum_router::normalize_authority(&host).is_ok() {
                panic!("compiled route {} is not matchable by its own host/path: {error:?}", route.id);
            }
        } else if ferrum_router::normalize_authority(&host).is_ok() {
            panic!("compiled route {} not found by its own host {host:?} and path {path:?}", route.id);
        }
    }

    for r in requests.iter().take(16) {
        let authority = pick(HOSTS, r.host, &r.raw_host);
        let path = pick(PATHS, r.path, &r.raw_path);
        let method = http::Method::from_bytes(pick(METHODS, r.method, "GET").as_bytes())
            .unwrap_or(http::Method::GET);
        let mut headers = http::HeaderMap::new();
        for (n, v) in r.headers.iter().take(6) {
            if let (Ok(name), Ok(value)) = (
                http::HeaderName::from_bytes(pick(NAMES, *n, "n").as_bytes()),
                http::HeaderValue::from_str(v),
            ) {
                headers.append(name, value);
            }
        }
        let view = RequestView {
            authority,
            path,
            query: r.query.as_deref(),
            method: &method,
            headers: &headers,
        };
        let listener = if r.listener { "l1" } else { "l0" };
        let _ = index.find(listener, authority, path);
        let _ = index.find_request(listener, &view);
    }
});
