//! Immutable host and path routing index.

use std::{
    borrow::Cow,
    collections::HashMap,
    error::Error,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use ferrum_model::{Route, RouteHost, parse_route_host, validate_route_path};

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

#[derive(Debug, Default)]
struct PathIndex {
    exact: HashMap<String, Route>,
    prefixes: PrefixIndex,
}

impl PathIndex {
    fn find(&self, path: &str) -> Option<&Route> {
        self.exact.get(path).or_else(|| self.prefixes.find(path))
    }
}

#[derive(Debug, Default)]
struct PrefixNode {
    children: HashMap<String, usize>,
    route: Option<Route>,
    slash_route: Option<Route>,
}

/// The arena keeps insertion, matching and destruction independent of the call stack.
#[derive(Debug, Default)]
struct PrefixIndex {
    nodes: Vec<PrefixNode>,
}

impl PrefixIndex {
    fn insert(&mut self, prefix: &str, route: Route) -> bool {
        if self.nodes.is_empty() {
            self.nodes.push(PrefixNode::default());
        }
        let path = &prefix[1..];
        if path.is_empty() {
            return self.nodes[0].slash_route.replace(route).is_some();
        }
        let without_trailing_slash = path.strip_suffix('/');
        let mut node = 0;
        for segment in without_trailing_slash.unwrap_or(path).split('/') {
            node = match self.nodes[node].children.get(segment) {
                Some(&child) => child,
                None => {
                    let child = self.nodes.len();
                    self.nodes[node].children.insert(segment.to_owned(), child);
                    self.nodes.push(PrefixNode::default());
                    child
                }
            };
        }
        let entry = if without_trailing_slash.is_some() {
            &mut self.nodes[node].slash_route
        } else {
            &mut self.nodes[node].route
        };
        entry.replace(route).is_some()
    }

    fn find(&self, path: &str) -> Option<&Route> {
        let mut node = self.nodes.first()?;
        let mut best = node.slash_route.as_ref();
        let mut segments = path[1..].split('/').peekable();
        while let Some(segment) = segments.next() {
            let Some(&child) = node.children.get(segment) else {
                break;
            };
            node = &self.nodes[child];
            best = node.route.as_ref().or(best);
            if segments.peek().is_some() {
                best = node.slash_route.as_ref().or(best);
            }
        }
        best
    }
}

#[derive(Debug, Default)]
struct HostIndex {
    exact: HashMap<String, PathIndex>,
    wildcards: HashMap<String, PathIndex>,
    catch_all: PathIndex,
}

impl HostIndex {
    fn find(&self, host: &str, path: &str) -> Option<&Route> {
        self.exact
            .get(host)
            .and_then(|paths| paths.find(path))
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
                        .and_then(|paths| paths.find(path))
                })
            })
            .or_else(|| self.catch_all.find(path))
    }
}

#[cfg(test)]
mod tests;

/// Routes organized by listener, host class and path matcher.
#[derive(Debug)]
pub struct RouteIndex {
    listeners: HashMap<String, HostIndex>,
}

impl RouteIndex {
    pub fn compile(routes: &[Route]) -> Result<Self, RouteError> {
        let mut listeners = HashMap::<String, HostIndex>::new();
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

            let hosts = listeners.entry(route.listener.clone()).or_default();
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
            let conflict = if route.path.is_some() {
                paths.exact.insert(path.clone(), route.clone()).is_some()
            } else {
                paths.prefixes.insert(path, route.clone())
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

    /// Find the highest precedence route on a listener.
    ///
    /// Among routes whose paths match, an exact host wins, followed by the
    /// longest wildcard suffix and the catch-all. Each host prefers an exact
    /// path, then the longest prefix that ends on a segment boundary.
    ///
    /// The query is ignored. Paths retain their case, percent escapes, dot
    /// segments and repeated or trailing slashes. A trailing slash on a prefix
    /// is required in the matching path and starts another segment.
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
        validate_route_path(path).map_err(|_| MatchError::InvalidPath)?;
        Ok(self
            .listeners
            .get(listener)
            .and_then(|hosts| hosts.find(&host, path)))
    }
}
