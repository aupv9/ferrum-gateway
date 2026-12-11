//! Immutable host and path routing index.

use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{HashMap, HashSet},
    error::Error,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use http::HeaderName;

pub use ferrum_model::EscapedSlashes;
use ferrum_model::{
    Route, RouteHost, normalize_request_path, parse_route_host, validate_request_path,
    validate_route_path,
};

/// A configuration error at a specific route field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError {
    pub route_index: usize,
    pub field: &'static str,
    pub message: &'static str,
}

impl fmt::Display for RouteError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "routes[{}].{}: {}",
            self.route_index, self.field, self.message
        )
    }
}

impl Error for RouteError {}

/// A malformed authority or path that cannot be routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchError {
    InvalidAuthority,
    InvalidPath,
}

impl fmt::Display for MatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidAuthority => "invalid request authority",
            Self::InvalidPath => "invalid request path",
        })
    }
}

impl Error for MatchError {}

fn normalize_dns(host: &str) -> Cow<'_, str> {
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

fn normalize_exact_host(host: &str) -> Cow<'_, str> {
    if let Some(address) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .and_then(|value| value.parse::<Ipv6Addr>().ok())
    {
        return Cow::Owned(format!("[{address}]"));
    }
    normalize_dns(host)
}

/// Parse a request authority as a canonical host and an optional nonzero port.
///
/// DNS names are ASCII case-insensitive and may end in a single root dot.
/// IPv6 literals require brackets. The caller can use the returned port when
/// comparing independently provided authorities.
pub fn normalize_authority(authority: &str) -> Result<(Cow<'_, str>, Option<u16>), MatchError> {
    let host_end = if authority.starts_with('[') {
        authority.find(']').ok_or(MatchError::InvalidAuthority)? + 1
    } else {
        authority.find(':').unwrap_or(authority.len())
    };
    let (host, port_suffix) = authority.split_at(host_end);
    let Ok(RouteHost::Exact(host)) = parse_route_host(host) else {
        return Err(MatchError::InvalidAuthority);
    };
    let port = if port_suffix.is_empty() {
        None
    } else {
        let digits = port_suffix
            .strip_prefix(':')
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
            .ok_or(MatchError::InvalidAuthority)?;
        let port = digits
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(MatchError::InvalidAuthority)?;
        Some(port)
    };
    Ok((normalize_exact_host(host), port))
}

/// Bring a request path into the canonical form that [`RouteIndex::find_request`] matches.
///
/// Escapes of letters, digits and `-._~` are decoded and other escapes get uppercase hex digits.
/// `.` and `..` segments, `//`, `;` and (unless `escaped_slashes` is `Keep`) `%2F` and `%5C` are
/// rejected, so the router never matches other segments than a decoding backend would serve.
/// Callers forward the returned path upstream; it is borrowed when the input was canonical.
pub fn normalize_path(
    path: &str,
    escaped_slashes: EscapedSlashes,
) -> Result<Cow<'_, str>, MatchError> {
    normalize_request_path(path, escaped_slashes).map_err(|_| MatchError::InvalidPath)
}

/// A route plus its precompiled predicates and sort key.
#[derive(Debug)]
struct Candidate {
    route: Route,
    headers: Vec<(HeaderName, String)>,
    /// Sorted (name, value) pairs used for duplicate detection.
    query_key: Vec<(String, String)>,
    sort_key: (bool, Reverse<usize>, Reverse<usize>, u64, usize),
}

impl Candidate {
    fn new(route: &Route, index: usize) -> Result<Self, (&'static str, &'static str)> {
        let mut headers = Vec::with_capacity(route.header_matches.len());
        for matcher in &route.header_matches {
            let name = HeaderName::from_bytes(matcher.name.to_ascii_lowercase().as_bytes())
                .map_err(|_| ("headerMatches", "invalid header name"))?;
            headers.push((name, matcher.value.clone()));
        }
        headers.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let mut query_key: Vec<_> = route
            .query_matches
            .iter()
            .map(|matcher| (matcher.name.clone(), matcher.value.clone()))
            .collect();
        query_key.sort();
        let sort_key = (
            route.method.is_none(),
            Reverse(headers.len()),
            Reverse(query_key.len()),
            route.order.unwrap_or(u64::MAX),
            index,
        );
        Ok(Self {
            route: route.clone(),
            headers,
            query_key,
            sort_key,
        })
    }

    /// Two candidates in one path list that no request could tell apart.
    fn same_key(&self, other: &Self) -> bool {
        self.route.method == other.route.method
            && self.route.order == other.route.order
            && self.headers == other.headers
            && self.query_key == other.query_key
    }

    fn matches(&self, request: &RequestView<'_>) -> bool {
        if let Some(method) = &self.route.method
            && request.method.as_str() != method
        {
            return false;
        }
        for (name, expected) in &self.headers {
            if !joined_equals(request.headers.get_all(name), expected.as_bytes()) {
                return false;
            }
        }
        self.route.query_matches.iter().all(|matcher| {
            query_value(request.query, &matcher.name)
                .is_some_and(|value| decoded(value).eq(matcher.value.bytes()))
        })
    }
}

/// True when the header lines joined with ", " equal `expected`; no allocation.
fn joined_equals(values: http::header::GetAll<'_, http::HeaderValue>, expected: &[u8]) -> bool {
    let mut rest = expected;
    let mut first = true;
    for value in values {
        if !first {
            let Some(tail) = rest.strip_prefix(b", ") else {
                return false;
            };
            rest = tail;
        }
        first = false;
        let Some(tail) = rest.strip_prefix(value.as_bytes()) else {
            return false;
        };
        rest = tail;
    }
    !first && rest.is_empty()
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

/// Percent-decoding iterator; malformed escapes pass through literally.
fn decoded(raw: &str) -> impl Iterator<Item = u8> + '_ {
    let bytes = raw.as_bytes();
    let mut position = 0;
    std::iter::from_fn(move || {
        let byte = *bytes.get(position)?;
        if byte == b'%'
            && let (Some(high), Some(low)) = (
                bytes.get(position + 1).copied().and_then(hex),
                bytes.get(position + 2).copied().and_then(hex),
            )
        {
            position += 3;
            return Some(high << 4 | low);
        }
        position += 1;
        Some(byte)
    })
}

/// Raw value of the first query pair whose decoded name equals `name`.
fn query_value<'a>(query: Option<&'a str>, name: &str) -> Option<&'a str> {
    query?
        .split('&')
        .filter(|pair| !pair.is_empty())
        .find_map(|pair| {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            decoded(key).eq(name.bytes()).then_some(value)
        })
}

/// The request facets the router needs. `path` excludes the query.
#[derive(Debug, Clone, Copy)]
pub struct RequestView<'a> {
    pub authority: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub method: &'a http::Method,
    pub headers: &'a http::HeaderMap,
}

fn insert_candidate(list: &mut Vec<Candidate>, candidate: Candidate) -> bool {
    if list.iter().any(|existing| existing.same_key(&candidate)) {
        return true;
    }
    let at = list.partition_point(|existing| existing.sort_key < candidate.sort_key);
    list.insert(at, candidate);
    false
}

fn first_match<'a>(
    list: &'a [Candidate],
    accept: &impl Fn(&Candidate) -> bool,
) -> Option<&'a Route> {
    list.iter()
        .find(|candidate| accept(candidate))
        .map(|candidate| &candidate.route)
}

#[derive(Debug, Default)]
struct PathIndex {
    exact: HashMap<String, Vec<Candidate>>,
    prefixes: PrefixIndex,
}

impl PathIndex {
    fn find(&self, path: &str, accept: &impl Fn(&Candidate) -> bool) -> Option<&Route> {
        self.exact
            .get(path)
            .and_then(|list| first_match(list, accept))
            .or_else(|| self.prefixes.find(path, accept))
    }
}

#[derive(Debug, Default)]
struct PrefixNode {
    parent: usize,
    children: HashMap<String, usize>,
    routes: Vec<Candidate>,
    slash_routes: Vec<Candidate>,
}

/// The arena keeps insertion, matching and destruction independent of the call stack.
#[derive(Debug, Default)]
struct PrefixIndex {
    nodes: Vec<PrefixNode>,
}

impl PrefixIndex {
    fn insert(&mut self, prefix: &str, candidate: Candidate) -> bool {
        if self.nodes.is_empty() {
            self.nodes.push(PrefixNode::default());
        }
        let path = &prefix[1..];
        if path.is_empty() {
            return insert_candidate(&mut self.nodes[0].slash_routes, candidate);
        }
        let without_trailing_slash = path.strip_suffix('/');
        let mut node = 0;
        for segment in without_trailing_slash.unwrap_or(path).split('/') {
            node = match self.nodes[node].children.get(segment) {
                Some(&child) => child,
                None => {
                    let child = self.nodes.len();
                    self.nodes[node].children.insert(segment.to_owned(), child);
                    self.nodes.push(PrefixNode {
                        parent: node,
                        ..PrefixNode::default()
                    });
                    child
                }
            };
        }
        let list = if without_trailing_slash.is_some() {
            &mut self.nodes[node].slash_routes
        } else {
            &mut self.nodes[node].routes
        };
        insert_candidate(list, candidate)
    }

    /// Candidates from the longest matching prefix to the shortest.
    fn find(&self, path: &str, accept: &impl Fn(&Candidate) -> bool) -> Option<&Route> {
        let mut index = 0;
        let mut node = self.nodes.first()?;
        let mut more = false;
        let mut segments = path[1..].split('/').peekable();
        while let Some(segment) = segments.next() {
            let Some(&child) = node.children.get(segment) else {
                break;
            };
            index = child;
            node = &self.nodes[child];
            more = segments.peek().is_some();
        }
        // `index` is the deepest node reached. A trailing-slash prefix needs another
        // segment after its node; every ancestor is followed by one by construction.
        let mut slash_applies = more;
        loop {
            let node = &self.nodes[index];
            if (slash_applies || index == 0)
                && let Some(route) = first_match(&node.slash_routes, accept)
            {
                return Some(route);
            }
            if let Some(route) = first_match(&node.routes, accept) {
                return Some(route);
            }
            if index == 0 {
                return None;
            }
            index = node.parent;
            slash_applies = true;
        }
    }
}

#[derive(Debug, Default)]
struct HostIndex {
    exact: HashMap<String, PathIndex>,
    wildcards: HashMap<String, PathIndex>,
    catch_all: PathIndex,
}

impl HostIndex {
    fn has_routes(&self) -> bool {
        !(self.exact.is_empty()
            && self.wildcards.is_empty()
            && self.catch_all.exact.is_empty()
            && self.catch_all.prefixes.nodes.is_empty())
    }

    fn find(&self, host: &str, path: &str, accept: &impl Fn(&Candidate) -> bool) -> Option<&Route> {
        self.exact
            .get(host)
            .and_then(|paths| paths.find(path, accept))
            .or_else(|| {
                if self.wildcards.is_empty()
                    || host.starts_with('[')
                    || host.parse::<Ipv4Addr>().is_ok()
                {
                    return None;
                }
                host.match_indices('.').find_map(|(boundary, _)| {
                    self.wildcards
                        .get(&host[boundary + 1..])
                        .and_then(|paths| paths.find(path, accept))
                })
            })
            .or_else(|| self.catch_all.find(path, accept))
    }
}

#[cfg(test)]
mod tests;

/// The listener-isolation scopes of one listener (see `Route::scope`).
#[derive(Debug, Default)]
struct ScopeSet {
    exact: HashSet<String>,
    wildcards: HashSet<String>,
    any: bool,
}

impl ScopeSet {
    /// The most specific scope key matching `host`: exact, then the longest wildcard suffix,
    /// then `*`.
    fn resolve(&self, host: &str) -> Option<String> {
        if self.exact.contains(host) {
            return Some(host.to_owned());
        }
        if !(host.starts_with('[') || host.parse::<Ipv4Addr>().is_ok()) {
            for (boundary, _) in host.match_indices('.') {
                let suffix = &host[boundary + 1..];
                if self.wildcards.contains(suffix) {
                    return Some(format!("*.{suffix}"));
                }
            }
        }
        self.any.then(|| "*".to_owned())
    }
}

/// Everything one listener routes: either a single host index, or (listener isolation) one
/// host index per scope.
#[derive(Debug, Default)]
struct ListenerIndex {
    plain: HostIndex,
    scopes: ScopeSet,
    scoped: HashMap<String, HostIndex>,
    isolated: bool,
}

impl ListenerIndex {
    fn find(&self, host: &str, path: &str, accept: &impl Fn(&Candidate) -> bool) -> Option<&Route> {
        if !self.isolated {
            return self.plain.find(host, path, accept);
        }
        let scope = self.scopes.resolve(host)?;
        self.scoped.get(&scope)?.find(host, path, accept)
    }
}

/// Routes organized by listener, host class and path matcher.
#[derive(Debug)]
pub struct RouteIndex {
    listeners: HashMap<String, ListenerIndex>,
}

impl RouteIndex {
    pub fn compile(routes: &[Route]) -> Result<Self, RouteError> {
        let mut listeners = HashMap::<String, ListenerIndex>::new();
        for (route_index, route) in routes.iter().enumerate() {
            let error = |field, message| RouteError {
                route_index,
                field,
                message,
            };
            let host = parse_route_host(&route.host).map_err(|message| error("host", message))?;
            let (field, path) = match (route.path.as_ref(), route.path_prefix.as_ref()) {
                (Some(path), None) => ("path", path),
                (None, Some(path)) => ("pathPrefix", path),
                _ => return Err(error("path", "specify exactly one of path and pathPrefix")),
            };
            validate_route_path(path).map_err(|message| error(field, message))?;

            let listener = listeners.entry(route.listener.clone()).or_default();
            let hosts = match route.scope.as_deref() {
                None => {
                    if listener.isolated {
                        return Err(error(
                            "scope",
                            "scope must be set on all routes of a listener or on none",
                        ));
                    }
                    &mut listener.plain
                }
                Some(scope) => {
                    if !listener.isolated && listener.plain.has_routes() {
                        return Err(error(
                            "scope",
                            "scope must be set on all routes of a listener or on none",
                        ));
                    }
                    listener.isolated = true;
                    let key =
                        match parse_route_host(scope).map_err(|message| error("scope", message))? {
                            RouteHost::Exact(scope) => {
                                let scope = normalize_exact_host(scope).into_owned();
                                listener.scopes.exact.insert(scope.clone());
                                scope
                            }
                            RouteHost::Wildcard(suffix) => {
                                let suffix = normalize_dns(suffix).into_owned();
                                listener.scopes.wildcards.insert(suffix.clone());
                                format!("*.{suffix}")
                            }
                            RouteHost::Any => {
                                listener.scopes.any = true;
                                "*".to_owned()
                            }
                        };
                    listener.scoped.entry(key).or_default()
                }
            };
            let paths = match host {
                RouteHost::Exact(host) => hosts
                    .exact
                    .entry(normalize_exact_host(host).into_owned())
                    .or_default(),
                RouteHost::Wildcard(suffix) => hosts
                    .wildcards
                    .entry(normalize_dns(suffix).into_owned())
                    .or_default(),
                RouteHost::Any => &mut hosts.catch_all,
            };
            let candidate = Candidate::new(route, route_index)
                .map_err(|(field, message)| error(field, message))?;
            let conflict = if route.path.is_some() {
                insert_candidate(paths.exact.entry(path.clone()).or_default(), candidate)
            } else {
                paths.prefixes.insert(path, candidate)
            };
            if conflict {
                return Err(error(
                    field,
                    "conflicts with an earlier route on this listener",
                ));
            }
        }
        Ok(Self { listeners })
    }

    /// Find the first route whose path matches, ignoring method, headers and query.
    ///
    /// Among routes whose paths match, an exact host wins, followed by the
    /// longest wildcard suffix and the catch-all. Each host prefers an exact
    /// path, then the longest prefix that ends on a segment boundary.
    ///
    /// The query is ignored. The path must be canonical (see [`normalize_path`]); any other
    /// path is [`MatchError::InvalidPath`]. Paths are case-sensitive and keep their trailing
    /// slash. A trailing slash on a prefix is required in the matching path and starts another
    /// segment.
    pub fn find(
        &self,
        listener: &str,
        authority: &str,
        path: &str,
    ) -> Result<Option<&Route>, MatchError> {
        let (host, _) = normalize_authority(authority)?;
        if path.contains('#') {
            return Err(MatchError::InvalidPath);
        }
        let path = path.split_once('?').map_or(path, |(path, _)| path);
        validate_request_path(path).map_err(|_| MatchError::InvalidPath)?;
        Ok(self
            .listeners
            .get(listener)
            .and_then(|hosts| hosts.find(&host, path, &|_: &Candidate| true)))
    }

    /// Find the route for a full request, per Gateway API precedence.
    ///
    /// A listener whose routes carry a `scope` (listener isolation) first resolves the request host
    /// to the most specific scope and only searches that scope's routes: no fall-through to
    /// a less specific scope. Within a scope, hosts resolve as in [`RouteIndex::find`], falling through to the next host
    /// class when no candidate matches. Within a host: exact path candidates,
    /// then prefixes from longest to shortest; the first candidate whose method,
    /// header and query predicates all hold wins. Candidates in a list are sorted
    /// by method presence, header count, query count and `order`, then config index.
    /// Header values compare exactly with repeated lines joined by ", "; query
    /// values compare after percent-decoding, using the first occurrence of a name. The path
    /// must be canonical, as for [`RouteIndex::find`].
    pub fn find_request(
        &self,
        listener: &str,
        request: &RequestView<'_>,
    ) -> Result<Option<&Route>, MatchError> {
        let (host, _) = normalize_authority(request.authority)?;
        if request.path.contains(['#', '?']) {
            return Err(MatchError::InvalidPath);
        }
        validate_request_path(request.path).map_err(|_| MatchError::InvalidPath)?;
        Ok(self.listeners.get(listener).and_then(|hosts| {
            hosts.find(&host, request.path, &|candidate: &Candidate| {
                candidate.matches(request)
            })
        }))
    }
}
