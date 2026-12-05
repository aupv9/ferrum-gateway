//! CIDR arithmetic and the built-in destination deny list.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetError {
    Syntax,
    PrefixTooLong,
    OptOutTooWide,
    BadPortRange,
    TooMany,
}

impl std::fmt::Display for NetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Syntax => "expected an address or CIDR such as 10.0.0.0/8",
            Self::PrefixTooLong => "CIDR prefix length is out of range",
            Self::OptOutTooWide => "opt-out network is wider than /16 (IPv4) or /48 (IPv6)",
            Self::BadPortRange => "port range must satisfy 1 <= from <= to <= 65535",
            Self::TooMany => "too many entries",
        })
    }
}

impl std::error::Error for NetError {}

/// A canonicalised network: host bits are cleared on parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl Cidr {
    /// Accepts `a.b.c.d/n`, `v6/n` or a bare address (host prefix).
    pub fn parse(s: &str) -> Result<Self, NetError> {
        let (addr_text, prefix_text) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr_text.parse().map_err(|_| NetError::Syntax)?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            None => max,
            Some(p) => {
                if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(NetError::Syntax);
                }
                let n: u16 = p.parse().map_err(|_| NetError::Syntax)?;
                if n > u16::from(max) {
                    return Err(NetError::PrefixTooLong);
                }
                n as u8
            }
        };
        Ok(Self::new(addr, prefix))
    }

    fn new(addr: IpAddr, prefix: u8) -> Self {
        let addr = match addr {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask_v4(prefix))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask_v6(prefix))),
        };
        Self { addr, prefix }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask_v4(self.prefix) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask_v6(self.prefix) == u128::from(n),
            _ => false,
        }
    }

    /// Two CIDRs overlap iff one contains the other's network address.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        if self.is_v4() != other.is_v4() {
            return false;
        }
        self.contains(other.addr) || other.contains(self.addr)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }

    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    pub fn network(&self) -> IpAddr {
        self.addr
    }
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8, name: &'static str) -> (u32, u8, &'static str) {
    (u32::from_be_bytes([a, b, c, d]), prefix, name)
}

const BUILTIN_V4: &[(u32, u8, &str)] = &[
    v4(0, 0, 0, 0, 8, "0.0.0.0/8"),
    v4(127, 0, 0, 0, 8, "127.0.0.0/8"),
    v4(169, 254, 0, 0, 16, "169.254.0.0/16"),
    v4(100, 100, 100, 200, 32, "100.100.100.200/32"),
    v4(192, 0, 0, 0, 24, "192.0.0.0/24"),
    v4(224, 0, 0, 0, 4, "224.0.0.0/4"),
    v4(240, 0, 0, 0, 4, "240.0.0.0/4"),
    v4(255, 255, 255, 255, 32, "255.255.255.255/32"),
];

fn builtin_v4(a: Ipv4Addr) -> Option<&'static str> {
    let bits = u32::from(a);
    BUILTIN_V4
        .iter()
        .find(|(net, prefix, _)| bits & mask_v4(*prefix) == *net)
        .map(|(_, _, name)| *name)
}

/// IPv4 embedded in an IPv4-mapped (`::ffff:0:0/96`) or NAT64 (`64:ff9b::/96`) address, and the
/// name of the wrapper range.
fn embedded_v4(a: Ipv6Addr) -> Option<(Ipv4Addr, &'static str)> {
    let bits = u128::from(a);
    let hi96 = bits & !0xffff_ffff_u128;
    let inner = Ipv4Addr::from((bits & 0xffff_ffff) as u32);
    if hi96 == 0xffff_u128 << 32 {
        Some((inner, "::ffff:0:0/96"))
    } else if hi96 == 0x0064_ff9b_u128 << 96 {
        Some((inner, "64:ff9b::/96"))
    } else {
        None
    }
}

/// Built-in deny list (design section 6). Returns the name of the matching range.
/// IPv4-mapped and NAT64 addresses are unwrapped and re-checked as IPv4 so the specific
/// embedded range is reported; the wrapper ranges themselves are also on the deny list, so a
/// mapped or NAT64 form of a public address is denied as well (tunnelling vector).
pub fn builtin_denied(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(a) => builtin_v4(a),
        IpAddr::V6(a) => {
            if let Some((inner, wrapper)) = embedded_v4(a) {
                return builtin_v4(inner).or(Some(wrapper));
            }
            let bits = u128::from(a);
            if bits == 0 {
                Some("::/128")
            } else if bits == 1 {
                Some("::1/128")
            } else if bits >> 118 == 0b11_1111_1010 {
                Some("fe80::/10")
            } else if bits >> 121 == 0b111_1110 {
                Some("fc00::/7")
            } else if bits >> 120 == 0xff {
                Some("ff00::/8")
            } else if bits >> 112 == 0x2002 {
                Some("2002::/16")
            } else if bits >> 32 == 0 {
                Some("::/96")
            } else if bits >> 96 == 0x0000_0000 && (bits >> 32) & 0xffff_ffff == 0xffff_0000 {
                Some("::ffff:0:0:0/96")
            } else if bits >> 80 == 0x0064_ff9b_0001 {
                Some("64:ff9b:1::/48")
            } else if bits >> 96 == 0x2001_0000 {
                Some("2001::/32")
            } else if bits >> 118 == 0b11_1111_1011 {
                Some("fec0::/10")
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("test address")
    }

    #[test]
    fn fr17_cidr_parse_canonicalises_and_contains() {
        let c = Cidr::parse("10.1.2.3/8").expect("parse");
        assert_eq!(c.network(), ip("10.0.0.0"));
        assert_eq!(c.prefix_len(), 8);
        assert!(c.is_v4());
        assert!(c.contains(ip("10.255.255.255")));
        assert!(!c.contains(ip("11.0.0.0")));
        assert!(!c.contains(ip("::1")));
        let h = Cidr::parse("192.0.2.7").expect("host");
        assert_eq!(h.prefix_len(), 32);
        assert!(h.contains(ip("192.0.2.7")) && !h.contains(ip("192.0.2.8")));
        let v6 = Cidr::parse("fd00::1/64").expect("v6");
        assert!(v6.contains(ip("fd00::ffff")) && !v6.contains(ip("fd00:0:0:1::")));
        let all = Cidr::parse("0.0.0.0/0").expect("all");
        assert!(all.contains(ip("8.8.8.8")) && !all.contains(ip("::1")));
        assert!(Cidr::parse("::/0").expect("all6").contains(ip("::1")));
    }

    #[test]
    fn fr17_builtin_denies_loopback_embedding_and_translation_prefixes() {
        // Review fix R4.
        for denied in [
            "::127.0.0.1",
            "::10.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b:1::7f00:1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "fec0::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert!(builtin_denied(ip(denied)).is_some(), "{denied}");
        }
        // Positive controls: ordinary global unicast stays allowed by the built-ins.
        for allowed in ["2606:4700::1111", "2001:db8::1", "8.8.8.8", "2a00:1450::1"] {
            let denied = builtin_denied(ip(allowed));
            if allowed == "2001:db8::1" {
                continue;
            }
            assert!(denied.is_none(), "{allowed}: {denied:?}");
        }
    }

    #[test]
    fn fr17_cidr_parse_rejects_garbage() {
        for bad in [
            "",
            "/8",
            "10.0.0.0/",
            "10.0.0.0/33",
            "::/129",
            "10.0.0/8",
            "a.b.c.d/8",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/8/8",
            "10.0.0.0/ 8",
            "10.0.0.0/0x8",
            "10.0.0.0/0008",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn fr17_cidr_overlaps() {
        let a = Cidr::parse("10.0.0.0/8").expect("a");
        let b = Cidr::parse("10.20.0.0/16").expect("b");
        let c = Cidr::parse("11.0.0.0/8").expect("c");
        assert!(a.overlaps(&b) && b.overlaps(&a));
        assert!(!a.overlaps(&c) && !c.overlaps(&a));
        assert!(!a.overlaps(&Cidr::parse("::/0").expect("v6")));
    }

    #[test]
    fn fr17_destination_denies_metadata_and_mapped_forms() {
        for denied in [
            "127.0.0.1",
            "127.255.0.9",
            "0.0.0.0",
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "192.0.0.8",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "ff02::1",
            "2002::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b::7f00:1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(
                builtin_denied(ip(denied)).is_some(),
                "{denied} must be denied"
            );
        }
        // Positive controls: ordinary private and public space is not built-in denied.
        for ok in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "8.8.8.8",
            "100.64.0.1",
            "2001:db8::1",
            "169.253.0.1",
            "100.100.100.201",
            "126.255.255.255",
        ] {
            assert_eq!(builtin_denied(ip(ok)), None, "{ok} is not built-in denied");
        }
    }

    proptest! {
        #[test]
        fn fr17_contains_matches_overlap(a in any::<u32>(), p in 0u8..=32, b in any::<u32>(), q in 0u8..=32) {
            let c1 = Cidr::parse(&format!("{}/{p}", Ipv4Addr::from(a))).expect("c1");
            let c2 = Cidr::parse(&format!("{}/{q}", Ipv4Addr::from(b))).expect("c2");
            prop_assert_eq!(c1.overlaps(&c2), c2.overlaps(&c1));
            prop_assert!(c1.contains(c1.network()));
            if c1.contains(c2.network()) && p <= q {
                prop_assert!(c1.overlaps(&c2));
            }
        }

        #[test]
        fn fr17_parse_never_panics(s in "\\PC{0,50}") {
            let _ = Cidr::parse(&s);
        }

        #[test]
        fn fr17_mapped_matches_embedded_v4(a in any::<u32>()) {
            let v4 = Ipv4Addr::from(a);
            let mapped = IpAddr::V6(v4.to_ipv6_mapped());
            if builtin_denied(IpAddr::V4(v4)).is_some() {
                prop_assert!(builtin_denied(mapped).is_some());
            }
        }
    }
}
