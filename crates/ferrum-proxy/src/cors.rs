//! `HTTPRouteCORS` (FR-16, Gateway API v1.7.0 `HTTPCORSFilter`): preflight answers and response
//! headers, computed from the route's compiled `RouteCors`. Pure functions over header maps so the
//! conformance cases can be unit tested without a server.

use http::{HeaderMap, HeaderValue, Method};

use ferrum_model::{DEFAULT_CORS_MAX_AGE_SECS, RouteCors};

#[derive(Debug)]
enum HostRule {
    /// `*` host: any host for the scheme.
    Any,
    Exact(String),
    /// `*.suffix`: one or more labels left of `.suffix` (stored as `.suffix`, lowercase).
    Wildcard(String),
}

#[derive(Debug)]
struct OriginRule {
    scheme: String,
    host: HostRule,
    port: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Cors {
    any_origin: bool,
    origins: Vec<OriginRule>,
    methods: Vec<String>,
    methods_any: bool,
    headers: Vec<String>,
    headers_any: bool,
    expose: Vec<String>,
    max_age: u32,
    credentials: bool,
}

/// Header names are ASCII-case-insensitive; values are carried as configured.
type Headers = Vec<(&'static str, HeaderValue)>;

fn split_origin(origin: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, rest) = origin.split_once("://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    // IPv6 literals keep their brackets; the port follows the closing bracket.
    let (host, port) = if rest.starts_with('[') {
        let end = rest.find(']')?;
        (&rest[..=end], rest[end + 1..].strip_prefix(':'))
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host, port))
}

impl OriginRule {
    fn parse(text: &str) -> Option<Self> {
        let (scheme, host, port) = split_origin(text)?;
        let host = if host == "*" {
            HostRule::Any
        } else if let Some(suffix) = host.strip_prefix("*.") {
            HostRule::Wildcard(format!(".{}", suffix.to_ascii_lowercase()))
        } else {
            HostRule::Exact(host.to_ascii_lowercase())
        };
        Some(Self {
            scheme: scheme.to_ascii_lowercase(),
            host,
            port: port.map(str::to_owned),
        })
    }

    fn matches(&self, scheme: &str, host: &str, port: Option<&str>) -> bool {
        if !self.scheme.eq_ignore_ascii_case(scheme) || self.port.as_deref() != port {
            return false;
        }
        let host = host.to_ascii_lowercase();
        match &self.host {
            HostRule::Any => true,
            HostRule::Exact(want) => *want == host,
            HostRule::Wildcard(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        }
    }
}

fn join(values: &[String]) -> String {
    values.join(", ")
}

fn value(text: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(text).ok()
}

impl Cors {
    pub(crate) fn compile(cors: &RouteCors) -> Self {
        let any_origin = cors.allow_origins.iter().any(|origin| origin == "*");
        Self {
            any_origin,
            origins: cors
                .allow_origins
                .iter()
                .filter_map(|origin| OriginRule::parse(origin))
                .collect(),
            methods_any: cors.allow_methods.iter().any(|m| m == "*"),
            methods: cors.allow_methods.clone(),
            headers_any: cors.allow_headers.iter().any(|h| h == "*"),
            headers: cors.allow_headers.clone(),
            expose: cors.expose_headers.clone(),
            max_age: cors.max_age.unwrap_or(DEFAULT_CORS_MAX_AGE_SECS),
            credentials: cors.allow_credentials,
        }
    }

    pub(crate) fn allows_origin(&self, origin: &str) -> bool {
        if self.any_origin {
            return true;
        }
        let Some((scheme, host, port)) = split_origin(origin) else {
            return false;
        };
        self.origins
            .iter()
            .any(|rule| rule.matches(scheme, host, port))
    }

    /// A CORS preflight: `OPTIONS` with `Origin` and `Access-Control-Request-Method`.
    pub(crate) fn is_preflight(method: &Method, headers: &HeaderMap) -> bool {
        method == Method::OPTIONS
            && headers.contains_key("origin")
            && headers.contains_key("access-control-request-method")
    }

    /// The route's CORS decision for a request's `Origin` header value (single value, UTF-8).
    pub(crate) fn origin(headers: &HeaderMap) -> Option<&str> {
        let mut values = headers.get_all("origin").iter();
        let first = values.next()?;
        if values.next().is_some() {
            return None;
        }
        first.to_str().ok().filter(|origin| !origin.is_empty())
    }

    /// Headers of the answer to a preflight whose origin is allowed. A disallowed origin gets an
    /// empty set (the caller still answers locally, without any CORS header).
    pub(crate) fn preflight_headers(&self, origin: &str, request: &HeaderMap) -> Headers {
        let mut out: Headers = Vec::new();
        if !self.allows_origin(origin) {
            return out;
        }
        let requested_method = request
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok());
        let requested_headers = request
            .get("access-control-request-headers")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if let Some(origin) = value(origin) {
            out.push(("access-control-allow-origin", origin));
        }
        // Fetch: `*` is a literal (not a wildcard) for credentialed requests, so the requested
        // method/headers are echoed instead.
        if self.methods_any {
            if self.credentials {
                if let Some(method) = requested_method.and_then(value) {
                    out.push(("access-control-allow-methods", method));
                }
            } else if let Some(star) = value("*") {
                out.push(("access-control-allow-methods", star));
            }
        } else if !self.methods.is_empty()
            && let Some(methods) = value(&join(&self.methods))
        {
            out.push(("access-control-allow-methods", methods));
        }
        if self.headers_any {
            match (requested_headers, self.credentials) {
                (Some(requested), _) => {
                    if let Some(requested) = value(requested) {
                        out.push(("access-control-allow-headers", requested));
                    }
                }
                (None, false) => {
                    if let Some(star) = value("*") {
                        out.push(("access-control-allow-headers", star));
                    }
                }
                (None, true) => {}
            }
        } else if !self.headers.is_empty()
            && let Some(headers) = value(&join(&self.headers))
        {
            out.push(("access-control-allow-headers", headers));
        }
        if !self.expose.is_empty()
            && let Some(expose) = value(&join(&self.expose))
        {
            out.push(("access-control-expose-headers", expose));
        }
        if let Some(age) = value(&self.max_age.to_string()) {
            out.push(("access-control-max-age", age));
        }
        if self.credentials {
            out.push((
                "access-control-allow-credentials",
                HeaderValue::from_static("true"),
            ));
        }
        out
    }

    /// Headers added to the response of an actual (non-preflight) cross-origin request.
    pub(crate) fn response_headers(&self, origin: &str) -> Headers {
        let mut out: Headers = Vec::new();
        if !self.allows_origin(origin) {
            return out;
        }
        if let Some(origin) = value(origin) {
            out.push(("access-control-allow-origin", origin));
        }
        if self.credentials {
            out.push((
                "access-control-allow-credentials",
                HeaderValue::from_static("true"),
            ));
        }
        if !self.expose.is_empty()
            && let Some(expose) = value(&join(&self.expose))
        {
            out.push(("access-control-expose-headers", expose));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cors(
        origins: &[&str],
        methods: &[&str],
        headers: &[&str],
        expose: &[&str],
        credentials: bool,
        max_age: Option<u32>,
    ) -> Cors {
        let own = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        Cors::compile(&RouteCors {
            allow_origins: own(origins),
            allow_methods: own(methods),
            allow_headers: own(headers),
            expose_headers: own(expose),
            max_age,
            allow_credentials: credentials,
        })
    }

    fn map(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, val) in pairs {
            headers.append(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(val).unwrap(),
            );
        }
        headers
    }

    fn get<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(n, _)| *n == name)
            .and_then(|(_, v)| v.to_str().ok())
    }

    fn preflight(c: &Cors, origin: &str, extra: &[(&str, &str)]) -> Headers {
        let mut pairs = vec![("origin", origin)];
        pairs.extend_from_slice(extra);
        c.preflight_headers(origin, &map(&pairs))
    }

    // HTTPRouteCORS (conformance httproute-cors.go): /cors-1
    #[test]
    fn fr16_ext_cors_preflight_exact_and_wildcard_origins() {
        let c = cors(
            &["https://www.foo.com", "https://*.bar.com"],
            &["GET", "OPTIONS"],
            &["x-header-1", "x-header-2"],
            &["x-header-3", "x-header-4"],
            true,
            Some(3600),
        );
        let req = [
            ("access-control-request-method", "GET"),
            ("access-control-request-headers", "x-header-1, x-header-2"),
        ];
        for origin in [
            "https://www.foo.com",
            "https://www.bar.com",
            "https://xpto.www.bar.com",
        ] {
            let h = preflight(&c, origin, &req);
            assert_eq!(get(&h, "access-control-allow-origin"), Some(origin));
            assert_eq!(
                get(&h, "access-control-allow-methods"),
                Some("GET, OPTIONS")
            );
            assert_eq!(
                get(&h, "access-control-allow-headers"),
                Some("x-header-1, x-header-2")
            );
            assert_eq!(
                get(&h, "access-control-expose-headers"),
                Some("x-header-3, x-header-4")
            );
            assert_eq!(get(&h, "access-control-max-age"), Some("3600"));
            assert_eq!(get(&h, "access-control-allow-credentials"), Some("true"));
        }
        // Non-matching origins get nothing.
        for origin in [
            "https://foobar.com",
            "http://www.foo.com",
            "https://bar.com",
            "https://www.foo.com:8443",
            "https://evilbar.com",
        ] {
            assert!(preflight(&c, origin, &req).is_empty(), "{origin}");
            assert!(c.response_headers(origin).is_empty(), "{origin}");
        }
    }

    #[test]
    fn fr16_ext_cors_simple_request_headers() {
        let c = cors(
            &["https://www.foo.com", "https://*.bar.com"],
            &["GET", "OPTIONS"],
            &[],
            &["x-header-3"],
            true,
            None,
        );
        let h = c.response_headers("https://www.bar.com");
        assert_eq!(
            get(&h, "access-control-allow-origin"),
            Some("https://www.bar.com")
        );
        assert_eq!(get(&h, "access-control-allow-credentials"), Some("true"));
        assert_eq!(get(&h, "access-control-expose-headers"), Some("x-header-3"));
        assert!(c.response_headers("https://foobar.com").is_empty());
    }

    // /cors-2: allowMethods "*" without credentials
    #[test]
    fn fr16_ext_cors_wildcard_methods() {
        let c = cors(&["https://www.foo.com"], &["*"], &[], &[], false, None);
        let h = preflight(
            &c,
            "https://www.foo.com",
            &[("access-control-request-method", "POST")],
        );
        assert_eq!(
            get(&h, "access-control-allow-origin"),
            Some("https://www.foo.com")
        );
        assert!(matches!(
            get(&h, "access-control-allow-methods"),
            Some("POST" | "*")
        ));
        assert_eq!(get(&h, "access-control-allow-credentials"), None);
        // Default max age applies when none is configured.
        assert_eq!(get(&h, "access-control-max-age"), Some("5"));
    }

    // /cors-wildcard-origin: origin `*`, PUT, credentials false; the origin may carry a port
    #[test]
    fn fr16_ext_cors_wildcard_origin_with_port() {
        let c = cors(&["*"], &["PUT"], &[], &[], false, None);
        for origin in ["https://foobar.com", "https://foobar.com:12345"] {
            let h = preflight(&c, origin, &[("access-control-request-method", "PUT")]);
            assert!(matches!(
                get(&h, "access-control-allow-origin"),
                Some(o) if o == origin || o == "*"
            ));
            assert_eq!(get(&h, "access-control-allow-methods"), Some("PUT"));
            assert_eq!(get(&h, "access-control-allow-credentials"), None);
            let simple = c.response_headers(origin);
            assert!(matches!(
                get(&simple, "access-control-allow-origin"),
                Some(o) if o == origin || o == "*"
            ));
            assert_eq!(get(&simple, "access-control-allow-credentials"), None);
        }
    }

    // /cors-wildcard-methods-headers (credentials true) and -unauth (credentials false)
    #[test]
    fn fr16_ext_cors_wildcards_with_and_without_credentials() {
        let creds = cors(&["*"], &["*"], &["*"], &[], true, None);
        let req = [
            ("access-control-request-method", "PUT"),
            ("access-control-request-headers", "x-header-1, x-header-2"),
        ];
        let h = preflight(&creds, "https://other.foo.com", &req);
        // Credentialed: never `*`; the origin, method and headers are echoed.
        assert_eq!(
            get(&h, "access-control-allow-origin"),
            Some("https://other.foo.com")
        );
        assert_eq!(get(&h, "access-control-allow-methods"), Some("PUT"));
        assert_eq!(
            get(&h, "access-control-allow-headers"),
            Some("x-header-1, x-header-2")
        );
        assert_eq!(get(&h, "access-control-allow-credentials"), Some("true"));
        // No Access-Control-Request-Headers: the header is omitted when credentialed.
        let h = preflight(
            &creds,
            "https://other.foo.com",
            &[("access-control-request-method", "PUT")],
        );
        assert_eq!(get(&h, "access-control-allow-headers"), None);
        let simple = creds.response_headers("https://other.foo.com");
        assert_eq!(
            get(&simple, "access-control-allow-credentials"),
            Some("true")
        );
        assert_eq!(
            get(&simple, "access-control-allow-origin"),
            Some("https://other.foo.com")
        );

        let open = cors(&["*"], &["*"], &["*"], &[], false, None);
        let h = preflight(&open, "https://other.foo.com", &req);
        assert!(matches!(
            get(&h, "access-control-allow-origin"),
            Some("https://other.foo.com" | "*")
        ));
        assert!(matches!(
            get(&h, "access-control-allow-methods"),
            Some("PUT" | "*")
        ));
        assert!(matches!(
            get(&h, "access-control-allow-headers"),
            Some("x-header-1, x-header-2" | "*")
        ));
        assert_eq!(get(&h, "access-control-allow-credentials"), None);
        let simple = open.response_headers("https://other.foo.com");
        assert_eq!(get(&simple, "access-control-allow-credentials"), None);
    }

    #[test]
    fn fr16_ext_cors_preflight_detection_and_origin_parsing() {
        let preflight_headers = map(&[
            ("origin", "https://a.test"),
            ("access-control-request-method", "GET"),
        ]);
        assert!(Cors::is_preflight(&Method::OPTIONS, &preflight_headers));
        assert!(!Cors::is_preflight(&Method::GET, &preflight_headers));
        assert!(!Cors::is_preflight(
            &Method::OPTIONS,
            &map(&[("origin", "https://a.test")])
        ));
        assert_eq!(Cors::origin(&preflight_headers), Some("https://a.test"));
        assert_eq!(
            Cors::origin(&map(&[("origin", "https://a"), ("origin", "https://b")])),
            None
        );
        // Malformed origins never match a non-wildcard rule.
        let c = cors(&["https://*.bar.com"], &[], &[], &[], false, None);
        for bad in [
            "null",
            "https://",
            "https://x.bar.com/path",
            "bar.com",
            "https://.bar.com",
        ] {
            assert!(!c.allows_origin(bad), "{bad}");
        }
        assert!(c.allows_origin("HTTPS://X.BAR.COM"));
    }
}
