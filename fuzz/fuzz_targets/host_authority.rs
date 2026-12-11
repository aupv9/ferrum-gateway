//! F-015: pure parsers of untrusted text: request authority, route host and path syntax, host
//! patterns, tenant ids and references, CIDRs and the SSRF destination check.
//! Properties: no panic; authority and path normalisation are idempotent; `covers` is consistent
//! with claim overlap.
#![no_main]
use ferrum_tenancy::{Cidr, TenantId, claims_overlap, classify_ref, covers, normalize_host, split_qualified};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let parts: Vec<&str> = text.split('\n').collect();
    let a = parts[0];
    let b = parts.get(1).copied().unwrap_or("");

    if let Ok((host, port)) = ferrum_router::normalize_authority(a) {
        assert!(!host.is_empty());
        assert!(port.is_none_or(|p| p > 0));
        // The canonical host must itself be a valid host and normalise to itself.
        let (again, _) = ferrum_router::normalize_authority(&host).expect("canonical host re-parses");
        assert_eq!(again, host, "authority normalisation is not idempotent");
    }
    let _ = ferrum_model::parse_route_host(a);
    let _ = ferrum_model::dns_name(a);
    let _ = ferrum_model::validate_route_path(a);
    for mode in [ferrum_model::EscapedSlashes::Reject, ferrum_model::EscapedSlashes::Keep] {
        if let Ok(path) = ferrum_router::normalize_path(a, mode) {
            // The canonical path is what the router accepts and what is forwarded upstream.
            assert!(ferrum_model::validate_request_path(&path).is_ok(), "non-canonical {path:?}");
            let again = ferrum_router::normalize_path(&path, mode).expect("canonical path re-parses");
            assert!(matches!(again, std::borrow::Cow::Borrowed(_)), "path normalisation is not idempotent");
        }
    }
    let _ = ferrum_config::normalize_host_pattern(a);

    if let Some(n) = normalize_host(a) {
        assert_eq!(normalize_host(&n).as_deref(), Some(n.as_str()), "normalize_host not idempotent");
        if let Some(m) = normalize_host(b) {
            if covers(&n, &m) {
                assert!(claims_overlap(&n, &m), "{n} covers {m} but the claims do not overlap");
            }
            assert_eq!(claims_overlap(&n, &m), claims_overlap(&m, &n), "claims_overlap is asymmetric");
        }
    }

    let _ = TenantId::parse(a);
    let _ = classify_ref(a);
    let _ = split_qualified(a);
    if let Ok(cidr) = Cidr::parse(a) {
        let net = cidr.network();
        assert!(cidr.contains(net), "a CIDR must contain its own network address");
        if let Ok(other) = Cidr::parse(b) {
            assert_eq!(cidr.overlaps(&other), other.overlaps(&cidr), "overlaps is asymmetric");
        }
    }
    if let Ok(ip) = a.parse::<std::net::IpAddr>() {
        let _ = ferrum_tenancy::builtin_denied(ip);
    }
});
