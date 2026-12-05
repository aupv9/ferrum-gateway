//! SSRF destination policy: which addresses a tenant's upstreams and fetches may reach.

use std::net::{IpAddr, SocketAddr};

use ferrum_model::{DestinationPolicy, MAX_TENANT_LIST_ENTRIES, PlatformPolicy};

use crate::net::{Cidr, NetError, builtin_denied};

const DEFAULT_PORTS: &[(u16, u16)] = &[(80, 80), (443, 443), (1024, 65535)];
/// Widest opt-out allowed (design section 6).
const MIN_OPT_OUT_PREFIX_V4: u8 = 16;
const MIN_OPT_OUT_PREFIX_V6: u8 = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DenyReason {
    BuiltinRange,
    PlatformRange,
    NotAllowedNetwork,
    PortNotAllowed,
    NoAllowedNetworks,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied(DenyReason),
}

/// A tenant's destination policy compiled for fast checks.
#[derive(Clone, Debug)]
pub struct CompiledDestination {
    allow: Vec<Cidr>,
    ports: Vec<(u16, u16)>,
    opt_out: Vec<Cidr>,
    platform_deny: Vec<Cidr>,
    reserved: Vec<SocketAddr>,
    jwks_hosts: Vec<String>,
}

fn parse_list(items: &[String]) -> Result<Vec<Cidr>, NetError> {
    if items.len() > MAX_TENANT_LIST_ENTRIES {
        return Err(NetError::TooMany);
    }
    items.iter().map(|s| Cidr::parse(s)).collect()
}

/// The IPv4 address wrapped in an IPv4-mapped IPv6 address, if any.
fn mapped_v4(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4),
        IpAddr::V4(_) => None,
    }
}

fn host_key(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

impl CompiledDestination {
    /// `reserved` are the process's own listener, admin and operations addresses: always
    /// denied. An unspecified address (`0.0.0.0:p`, `[::]:p`) reserves port `p` on every address.
    pub fn compile(
        policy: &DestinationPolicy,
        platform: &PlatformPolicy,
        reserved: &[SocketAddr],
    ) -> Result<Self, NetError> {
        let allow = parse_list(&policy.allow_networks)?;
        let opt_out = parse_list(&policy.allow_denied_networks)?;
        for cidr in &opt_out {
            let min = if cidr.is_v4() {
                MIN_OPT_OUT_PREFIX_V4
            } else {
                MIN_OPT_OUT_PREFIX_V6
            };
            if cidr.prefix_len() < min {
                return Err(NetError::OptOutTooWide);
            }
        }
        let platform_deny = parse_list(&platform.deny_networks)?;
        if policy.allow_ports.len() > MAX_TENANT_LIST_ENTRIES
            || policy.jwks_hosts.len() > MAX_TENANT_LIST_ENTRIES
            || reserved.len() > 4 * MAX_TENANT_LIST_ENTRIES
        {
            return Err(NetError::TooMany);
        }
        let mut ports = Vec::with_capacity(policy.allow_ports.len().max(DEFAULT_PORTS.len()));
        for range in &policy.allow_ports {
            if range.from == 0 || range.to == 0 || range.from > range.to {
                return Err(NetError::BadPortRange);
            }
            ports.push((range.from, range.to));
        }
        if ports.is_empty() {
            ports.extend_from_slice(DEFAULT_PORTS);
        }
        Ok(Self {
            allow,
            ports,
            opt_out,
            platform_deny,
            reserved: reserved.to_vec(),
            jwks_hosts: policy.jwks_hosts.iter().map(|h| host_key(h)).collect(),
        })
    }

    fn network_verdict(&self, ip: IpAddr) -> Verdict {
        let opted_out = self.opt_out.iter().any(|c| c.contains(ip));
        if !opted_out && builtin_denied(ip).is_some() {
            return Verdict::Denied(DenyReason::BuiltinRange);
        }
        let inner = mapped_v4(ip);
        if self
            .platform_deny
            .iter()
            .any(|c| c.contains(ip) || inner.is_some_and(|i| c.contains(i)))
        {
            return Verdict::Denied(DenyReason::PlatformRange);
        }
        if self.allow.is_empty() {
            return Verdict::Denied(DenyReason::NoAllowedNetworks);
        }
        if !self.allow.iter().any(|c| c.contains(ip)) {
            return Verdict::Denied(DenyReason::NotAllowedNetwork);
        }
        Verdict::Allowed
    }

    fn is_reserved(&self, addr: SocketAddr) -> bool {
        let inner = mapped_v4(addr.ip());
        self.reserved.iter().any(|r| {
            r.port() == addr.port()
                && (r.ip().is_unspecified() || r.ip() == addr.ip() || inner == Some(r.ip()))
        })
    }

    /// Full verdict for a connect target.
    pub fn check(&self, addr: SocketAddr) -> Verdict {
        if self.is_reserved(addr) {
            return Verdict::Denied(DenyReason::PlatformRange);
        }
        match self.network_verdict(addr.ip()) {
            Verdict::Allowed => {}
            denied => return denied,
        }
        let port = addr.port();
        if self
            .ports
            .iter()
            .any(|(from, to)| (*from..=*to).contains(&port))
        {
            Verdict::Allowed
        } else {
            Verdict::Denied(DenyReason::PortNotAllowed)
        }
    }

    /// Networks only (used for resolved JWKS addresses, whose port is the URL's).
    pub fn check_ip(&self, ip: IpAddr) -> Verdict {
        self.network_verdict(ip)
    }

    /// Exact, case-insensitive match; one trailing dot is ignored on both sides.
    pub fn jwks_host_allowed(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        let key = host_key(host);
        !key.is_empty() && self.jwks_hosts.contains(&key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::PortRange;
    use proptest::prelude::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect("test socket address")
    }

    fn policy(nets: &[&str]) -> DestinationPolicy {
        DestinationPolicy {
            allow_networks: nets.iter().map(|s| (*s).to_owned()).collect(),
            ..DestinationPolicy::default()
        }
    }

    fn compile(p: &DestinationPolicy) -> CompiledDestination {
        CompiledDestination::compile(p, &PlatformPolicy::default(), &[]).expect("compile")
    }

    #[test]
    fn fr17_destination_verdict_order_and_defaults() {
        let d = compile(&policy(&["10.20.0.0/16", "127.0.0.0/8", "169.254.0.0/16"]));
        assert_eq!(d.check(sa("10.20.1.1:8080")), Verdict::Allowed);
        assert_eq!(d.check(sa("10.20.1.1:443")), Verdict::Allowed);
        assert_eq!(d.check(sa("10.20.1.1:80")), Verdict::Allowed);
        // default ports: 22 and 81..=1023 are not allowed
        assert_eq!(
            d.check(sa("10.20.1.1:22")),
            Verdict::Denied(DenyReason::PortNotAllowed)
        );
        assert_eq!(
            d.check(sa("10.20.1.1:1023")),
            Verdict::Denied(DenyReason::PortNotAllowed)
        );
        assert_eq!(d.check(sa("10.20.1.1:1024")), Verdict::Allowed);
        // outside allow list
        assert_eq!(
            d.check(sa("10.21.0.1:8080")),
            Verdict::Denied(DenyReason::NotAllowedNetwork)
        );
        // builtin deny wins even when the CIDR is explicitly allowed (no opt-out)
        assert_eq!(
            d.check(sa("127.0.0.1:8080")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
        assert_eq!(
            d.check(sa("169.254.169.254:80")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
        assert_eq!(
            d.check(sa("[::ffff:169.254.169.254]:80")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
    }

    #[test]
    fn fr17_destination_empty_allow_denies_everything() {
        let d = compile(&DestinationPolicy::default());
        assert_eq!(
            d.check(sa("10.0.0.1:8080")),
            Verdict::Denied(DenyReason::NoAllowedNetworks)
        );
        assert_eq!(
            d.check_ip("8.8.8.8".parse().expect("ip")),
            Verdict::Denied(DenyReason::NoAllowedNetworks)
        );
        // builtin ranges are still reported as such first
        assert_eq!(
            d.check(sa("127.0.0.1:8080")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
    }

    #[test]
    fn fr17_destination_opt_out_width_validated() {
        let mut p = policy(&["10.0.0.0/8"]);
        p.allow_denied_networks = vec!["127.0.0.0/8".into()];
        assert_eq!(
            CompiledDestination::compile(&p, &PlatformPolicy::default(), &[]).err(),
            Some(NetError::OptOutTooWide)
        );
        p.allow_denied_networks = vec!["fd00::/32".into()];
        assert_eq!(
            CompiledDestination::compile(&p, &PlatformPolicy::default(), &[]).err(),
            Some(NetError::OptOutTooWide)
        );
        p.allow_denied_networks = vec!["127.0.0.0/16".into(), "fd00::/48".into()];
        assert!(CompiledDestination::compile(&p, &PlatformPolicy::default(), &[]).is_ok());
    }

    #[test]
    fn fr17_destination_opt_out_narrow_range_allows_it() {
        let mut p = policy(&["127.0.0.0/24", "10.0.0.0/8"]);
        p.allow_denied_networks = vec!["127.0.0.0/24".into()];
        let d = compile(&p);
        assert_eq!(d.check(sa("127.0.0.5:8080")), Verdict::Allowed);
        // still denied outside the opt-out
        assert_eq!(
            d.check(sa("127.0.1.5:8080")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
        assert_eq!(
            d.check(sa("169.254.169.254:80")),
            Verdict::Denied(DenyReason::BuiltinRange)
        );
    }

    #[test]
    fn fr17_destination_platform_ranges_and_reserved_have_no_opt_out() {
        let platform = PlatformPolicy {
            deny_networks: vec!["10.96.0.0/12".into()],
            ..PlatformPolicy::default()
        };
        let mut p = policy(&["10.0.0.0/8"]);
        p.allow_denied_networks = vec!["10.96.0.0/16".into()];
        let reserved = [sa("10.0.0.5:9901"), sa("0.0.0.0:8443")];
        let d = CompiledDestination::compile(&p, &platform, &reserved).expect("compile");
        assert_eq!(
            d.check(sa("10.96.0.1:8080")),
            Verdict::Denied(DenyReason::PlatformRange)
        );
        assert_eq!(
            d.check(sa("10.0.0.5:9901")),
            Verdict::Denied(DenyReason::PlatformRange)
        );
        assert_eq!(
            d.check(sa("10.7.7.7:8443")),
            Verdict::Denied(DenyReason::PlatformRange)
        );
        assert_eq!(d.check(sa("10.0.0.5:9902")), Verdict::Allowed);
        assert_eq!(d.check(sa("10.7.7.7:8444")), Verdict::Allowed);
    }

    #[test]
    fn fr17_destination_custom_ports_and_bad_ranges() {
        let mut p = policy(&["10.0.0.0/8"]);
        p.allow_ports = vec![PortRange {
            from: 8000,
            to: 9000,
        }];
        let d = compile(&p);
        assert_eq!(d.check(sa("10.0.0.1:8500")), Verdict::Allowed);
        assert_eq!(
            d.check(sa("10.0.0.1:443")),
            Verdict::Denied(DenyReason::PortNotAllowed)
        );
        for bad in [(0, 5), (5, 0), (9, 8)] {
            p.allow_ports = vec![PortRange {
                from: bad.0,
                to: bad.1,
            }];
            assert_eq!(
                CompiledDestination::compile(&p, &PlatformPolicy::default(), &[]).err(),
                Some(NetError::BadPortRange)
            );
        }
        p.allow_ports.clear();
        p.allow_networks = vec!["nonsense".into()];
        assert!(CompiledDestination::compile(&p, &PlatformPolicy::default(), &[]).is_err());
    }

    #[test]
    fn fr17_destination_jwks_host_exact_case_insensitive() {
        let mut p = policy(&["10.0.0.0/8"]);
        p.jwks_hosts = vec!["Keys.Example.com.".into()];
        let d = compile(&p);
        assert!(d.jwks_host_allowed("keys.example.com"));
        assert!(d.jwks_host_allowed("KEYS.example.COM."));
        assert!(!d.jwks_host_allowed("evil.keys.example.com"));
        assert!(!d.jwks_host_allowed("example.com"));
        assert!(!d.jwks_host_allowed(""));
        assert!(!d.jwks_host_allowed("."));
        assert!(!compile(&policy(&["10.0.0.0/8"])).jwks_host_allowed("keys.example.com"));
    }

    proptest! {
        #[test]
        fn fr17_builtin_denied_never_allowed_without_opt_out(a in any::<u32>(), port in any::<u16>()) {
            let d = compile(&policy(&["0.0.0.0/0", "::/0"]));
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(a));
            if builtin_denied(ip).is_some() {
                prop_assert_ne!(d.check(SocketAddr::new(ip, port)), Verdict::Allowed);
                let mapped = IpAddr::V6(std::net::Ipv4Addr::from(a).to_ipv6_mapped());
                prop_assert_ne!(d.check(SocketAddr::new(mapped, port)), Verdict::Allowed);
            }
        }
    }
}
