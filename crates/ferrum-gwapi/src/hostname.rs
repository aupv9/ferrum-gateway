//! Hostname rules shared by listeners and routes (design section 7.1 step 4).
//!
//! Hosts are lowercase DNS names, `*.suffix` (matches any number of labels in Gateway API and in the
//! Ferrum router) or `*` (no restriction).

/// True for a DNS name Ferrum accepts as a route host: exact name, or `*.` plus a name with a dot.
/// The CRD pattern also admits a wildcard over an IPv4 address, which the router refuses.
pub fn valid_host(host: &str) -> bool {
    if ferrum_model::parse_route_host(host).is_err() {
        return false;
    }
    match host.strip_prefix("*.") {
        Some(rest) => rest.contains('.') && valid_dns(rest),
        None => valid_dns(host),
    }
}

fn valid_dns(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Intersection of two hosts (each exact or `*.suffix`); `None` when disjoint.
pub fn intersect(a: &str, b: &str) -> Option<String> {
    match (a.strip_prefix("*."), b.strip_prefix("*.")) {
        (None, None) => (a == b).then(|| a.to_owned()),
        (Some(suffix), None) => covers(suffix, b).then(|| b.to_owned()),
        (None, Some(suffix)) => covers(suffix, a).then(|| a.to_owned()),
        (Some(x), Some(y)) => {
            if x == y || x.ends_with(&format!(".{y}")) {
                Some(a.to_owned())
            } else if y.ends_with(&format!(".{x}")) {
                Some(b.to_owned())
            } else {
                None
            }
        }
    }
}

/// `*.suffix` covers `host` when `host` has at least one label before `.suffix`.
fn covers(suffix: &str, host: &str) -> bool {
    host.len() > suffix.len() + 1
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

/// Effective hosts of a route on a listener: `listener` is the listener hostname (`None` = any),
/// `route` the route hostnames (empty = any). Sorted and unique.
pub fn effective_hosts(listener: Option<&str>, route: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = if route.is_empty() {
        vec![listener.unwrap_or("*").to_owned()]
    } else {
        route
            .iter()
            .filter_map(|r| match listener {
                None => Some(r.clone()),
                Some(l) => intersect(l, r),
            })
            .collect()
    };
    hosts.sort();
    hosts.dedup();
    hosts
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn fr16_hostname_intersection_table() {
        let cases = [
            ("a.example.com", "a.example.com", Some("a.example.com")),
            ("a.example.com", "b.example.com", None),
            ("*.example.com", "a.example.com", Some("a.example.com")),
            ("*.example.com", "a.b.example.com", Some("a.b.example.com")),
            ("*.example.com", "example.com", None),
            ("*.example.com", "notexample.com", None),
            ("*.example.com", "*.example.com", Some("*.example.com")),
            ("*.example.com", "*.b.example.com", Some("*.b.example.com")),
            ("*.a.example.com", "*.example.com", Some("*.a.example.com")),
            ("*.foo.com", "*.bar.com", None),
        ];
        for (a, b, want) in cases {
            assert_eq!(intersect(a, b).as_deref(), want, "{a} x {b}");
            assert_eq!(intersect(b, a).as_deref(), want, "{b} x {a}");
        }
    }

    #[test]
    fn fr16_effective_hosts_defaults() {
        assert_eq!(effective_hosts(None, &[]), vec!["*"]);
        assert_eq!(effective_hosts(Some("*.x.io"), &[]), vec!["*.x.io"]);
        assert_eq!(
            effective_hosts(None, &["b.io".into(), "a.io".into()]),
            vec!["a.io", "b.io"]
        );
        assert!(effective_hosts(Some("a.io"), &["b.io".into()]).is_empty());
    }

    #[test]
    fn fr16_valid_host_rules() {
        assert!(valid_host("a.example.com"));
        assert!(valid_host("*.example.com"));
        assert!(!valid_host("*.com"));
        assert!(!valid_host("*"));
        assert!(!valid_host("Example.com"));
        assert!(!valid_host("a..b"));
    }

    fn host() -> impl Strategy<Value = String> {
        (any::<bool>(), proptest::collection::vec("[a-c]", 1..4)).prop_map(|(wild, labels)| {
            let base = labels.join(".");
            if wild { format!("*.{base}") } else { base }
        })
    }

    proptest! {
        #[test]
        fn fr16_intersection_laws(a in host(), b in host()) {
            prop_assert_eq!(intersect(&a, &b), intersect(&b, &a));
            prop_assert_eq!(intersect(&a, &a), Some(a.clone()));
            if let Some(i) = intersect(&a, &b) {
                prop_assert_eq!(intersect(&i, &a), Some(i.clone()));
                prop_assert_eq!(intersect(&i, &b), Some(i.clone()));
            }
        }
    }
}
