//! Host-claim algebra with the router's grammar: exact name, `*.suffix` (any depth), `*`.

use ferrum_model::parse_route_host;

/// Lowercase, drop one trailing dot, validate as a route host pattern.
pub fn normalize_host(s: &str) -> Option<String> {
    if s.is_empty() || !s.is_ascii() || s == "*." {
        return None;
    }
    let lowered = s.to_ascii_lowercase();
    let trimmed = lowered.strip_suffix('.').unwrap_or(&lowered);
    if trimmed.is_empty() || trimmed.ends_with('.') {
        return None;
    }
    parse_route_host(trimmed).ok()?;
    Some(trimmed.to_owned())
}

/// `true` when `host` ends with `.suffix`.
fn under(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

/// Does `claim` cover every name matched by `host`? Both are patterns (exact, `*.s`, `*`).
/// Invalid inputs cover and are covered by nothing.
pub fn covers(claim: &str, host: &str) -> bool {
    let (Some(claim), Some(host)) = (normalize_host(claim), normalize_host(host)) else {
        return false;
    };
    if claim == "*" {
        return true;
    }
    if host == "*" {
        return false;
    }
    match (claim.strip_prefix("*."), host.strip_prefix("*.")) {
        (None, None) => claim == host,
        (None, Some(_)) => false,
        (Some(s), None) => under(&host, s),
        (Some(s), Some(t)) => t == s || under(t, s),
    }
}

/// Two claims overlap when one covers the other.
pub fn claims_overlap(a: &str, b: &str) -> bool {
    covers(a, b) || covers(b, a)
}

pub fn covered_by_any(claims: &[String], host: &str) -> bool {
    claims.iter().any(|claim| covers(claim, host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn fr17_host_normalize() {
        assert_eq!(
            normalize_host("Acme.Example.COM."),
            Some("acme.example.com".into())
        );
        assert_eq!(
            normalize_host("*.Example.com"),
            Some("*.example.com".into())
        );
        assert_eq!(normalize_host("*"), Some("*".into()));
        for bad in [
            "",
            ".",
            "a..b",
            "a.b..",
            "*.",
            "*.*.a",
            "a b",
            "é.com",
            "-a.com",
            "*.1.2.3.4",
            "a*.com",
        ] {
            assert_eq!(normalize_host(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn fr17_host_claims_overlap_rules() {
        assert!(covers("*", "a.example.com") && covers("*", "*.x") && covers("*", "*"));
        assert!(covers("a.example.com", "a.example.com"));
        assert!(covers("A.example.com.", "a.EXAMPLE.com"));
        assert!(!covers("a.example.com", "b.example.com"));
        assert!(!covers("a.example.com", "*.example.com"));
        assert!(!covers("a.example.com", "*"));
        assert!(covers("*.example.com", "a.example.com"));
        assert!(covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.example.com", "badexample.com"));
        assert!(!covers("*.example.com", "x.badexample.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(covers("*.example.com", "*.a.example.com"));
        assert!(!covers("*.a.example.com", "*.example.com"));
        assert!(!covers("*.example.com", "*"));
        assert!(!covers("*.a.com", "*.b.com"));
        assert!(claims_overlap("*.example.com", "a.example.com"));
        assert!(claims_overlap("a.example.com", "*.example.com"));
        assert!(claims_overlap("*", "x"));
        assert!(!claims_overlap("a.example.com", "b.example.com"));
        assert!(!claims_overlap("*.a.com", "*.b.com"));
        assert!(!claims_overlap("*.example.com", "example.com"));
        assert!(!covers("bad host", "bad host"));
        let claims = vec![
            "acme.example.com".to_owned(),
            "*.acme.example.com".to_owned(),
        ];
        assert!(covered_by_any(&claims, "x.acme.example.com"));
        assert!(!covered_by_any(&claims, "globex.example.com"));
        assert!(!covered_by_any(&[], "a.com"));
    }

    fn pattern() -> impl Strategy<Value = String> {
        let label = "[a-c]{1,2}";
        let name = prop::collection::vec(label, 1..=3).prop_map(|v| v.join("."));
        prop_oneof![
            Just("*".to_owned()),
            name.clone(),
            name.prop_map(|n| format!("*.{n}")),
        ]
    }

    proptest! {
        #[test]
        fn fr17_covers_reflexive(a in pattern()) {
            prop_assert!(covers(&a, &a));
        }

        #[test]
        fn fr17_covers_implies_overlap_and_overlap_symmetric(a in pattern(), b in pattern()) {
            if covers(&a, &b) {
                prop_assert!(claims_overlap(&a, &b));
            }
            prop_assert_eq!(claims_overlap(&a, &b), claims_overlap(&b, &a));
        }

        #[test]
        fn fr17_covers_transitive(a in pattern(), b in pattern(), c in pattern()) {
            if covers(&a, &b) && covers(&b, &c) {
                prop_assert!(covers(&a, &c));
            }
        }

        #[test]
        fn fr17_normalize_never_panics(s in "\\PC{0,40}") {
            let _ = normalize_host(&s);
            let _ = covers(&s, "a.com");
        }
    }
}
