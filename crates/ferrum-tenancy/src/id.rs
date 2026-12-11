//! Tenant and object identifiers.

pub const RESERVED_TENANT_IDS: &[&str] = &["platform", "system", "ferrum", "default"];
/// Owner name that denotes platform-owned objects in cross-tenant references.
pub const PLATFORM_OWNER: &str = "platform";

/// Longest tenant id.
pub const MAX_TENANT_ID: usize = 32;
/// Longest slice-local object id.
pub const MAX_LOCAL_ID: usize = 128;

/// A syntactically valid, non-reserved tenant identifier.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdError {
    Empty,
    TooLong,
    BadChar,
    BadEdge,
    Reserved,
}

impl std::fmt::Display for IdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "tenant id is empty",
            Self::TooLong => "tenant id is longer than 32 characters",
            Self::BadChar => "tenant id may contain only a-z, 0-9 and '-'",
            Self::BadEdge => "tenant id must start and end with a-z or 0-9",
            Self::Reserved => "tenant id is reserved",
        })
    }
}

impl std::error::Error for IdError {}

impl TenantId {
    pub fn parse(s: &str) -> Result<Self, IdError> {
        if s.is_empty() {
            return Err(IdError::Empty);
        }
        if s.len() > MAX_TENANT_ID {
            return Err(IdError::TooLong);
        }
        let bytes = s.as_bytes();
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(IdError::BadChar);
        }
        let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !edge(bytes[0]) || !edge(bytes[bytes.len() - 1]) {
            return Err(IdError::BadEdge);
        }
        if RESERVED_TENANT_IDS.contains(&s) || s.starts_with("xn--") {
            return Err(IdError::Reserved);
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TenantId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Slice-local object id: 1..=128 chars of `[A-Za-z0-9._-]`, alphanumeric first, no `/`.
pub fn is_local_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_LOCAL_ID
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `<tenant>/<local>`.
pub fn qualify(tenant: &str, local: &str) -> String {
    let mut out = String::with_capacity(tenant.len() + 1 + local.len());
    out.push_str(tenant);
    out.push('/');
    out.push_str(local);
    out
}

/// Split at the FIRST `/`. Both halves must be non-empty.
pub fn split_qualified(s: &str) -> Option<(&str, &str)> {
    let (a, b) = s.split_once('/')?;
    (!a.is_empty() && !b.is_empty()).then_some((a, b))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefTarget<'a> {
    Local(&'a str),
    Foreign { owner: &'a str, id: &'a str },
}

/// Classify a reference found inside a tenant slice. `None` = malformed.
pub fn classify_ref(s: &str) -> Option<RefTarget<'_>> {
    if s.contains('/') {
        let (owner, id) = split_qualified(s)?;
        if !is_local_id(id) {
            return None;
        }
        if owner != PLATFORM_OWNER && TenantId::parse(owner).is_err() {
            return None;
        }
        Some(RefTarget::Foreign { owner, id })
    } else if is_local_id(s) {
        Some(RefTarget::Local(s))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn fr17_tenant_id_grammar() {
        assert!(TenantId::parse("acme").is_ok());
        assert!(TenantId::parse("a").is_ok());
        assert!(TenantId::parse("a-b-9").is_ok());
        assert!(TenantId::parse(&"a".repeat(32)).is_ok());
        assert_eq!(TenantId::parse(""), Err(IdError::Empty));
        assert_eq!(TenantId::parse(&"a".repeat(33)), Err(IdError::TooLong));
        assert_eq!(TenantId::parse("Acme"), Err(IdError::BadChar));
        assert_eq!(TenantId::parse("a_b"), Err(IdError::BadChar));
        assert_eq!(TenantId::parse("a/b"), Err(IdError::BadChar));
        assert_eq!(TenantId::parse("a b"), Err(IdError::BadChar));
        assert_eq!(TenantId::parse("é"), Err(IdError::BadChar));
        assert_eq!(TenantId::parse("-a"), Err(IdError::BadEdge));
        assert_eq!(TenantId::parse("a-"), Err(IdError::BadEdge));
        for r in RESERVED_TENANT_IDS {
            assert_eq!(TenantId::parse(r), Err(IdError::Reserved));
        }
        assert_eq!(TenantId::parse("xn--abc"), Err(IdError::Reserved));
        assert_eq!(
            TenantId::parse("acme").map(|t| t.as_str().to_owned()),
            Ok("acme".into())
        );
    }

    #[test]
    fn fr17_local_id_grammar() {
        assert!(is_local_id("orders"));
        assert!(is_local_id("a.b_c-d"));
        assert!(is_local_id("A1"));
        assert!(!is_local_id(""));
        assert!(!is_local_id(".a"));
        assert!(!is_local_id("-a"));
        assert!(!is_local_id("a/b"));
        assert!(!is_local_id("a b"));
        assert!(!is_local_id(&"a".repeat(129)));
        assert!(is_local_id(&"a".repeat(128)));
    }

    #[test]
    fn fr17_qualify_and_split_at_first_slash() {
        assert_eq!(qualify("acme", "orders"), "acme/orders");
        assert_eq!(split_qualified("acme/orders"), Some(("acme", "orders")));
        assert_eq!(split_qualified("acme/a/b"), Some(("acme", "a/b")));
        assert_eq!(split_qualified("orders"), None);
        assert_eq!(split_qualified("/x"), None);
        assert_eq!(split_qualified("x/"), None);
    }

    #[test]
    fn fr17_classify_ref() {
        assert_eq!(classify_ref("u"), Some(RefTarget::Local("u")));
        assert_eq!(
            classify_ref("beta/u"),
            Some(RefTarget::Foreign {
                owner: "beta",
                id: "u"
            })
        );
        assert_eq!(
            classify_ref("platform/auth"),
            Some(RefTarget::Foreign {
                owner: "platform",
                id: "auth"
            })
        );
        assert_eq!(classify_ref(""), None);
        assert_eq!(classify_ref("a/b/c"), None);
        assert_eq!(classify_ref("Bad/u"), None);
        assert_eq!(classify_ref("system/u"), None);
        assert_eq!(classify_ref("beta/"), None);
        assert_eq!(classify_ref("/u"), None);
        assert_eq!(classify_ref("a b"), None);
    }

    proptest! {
        #[test]
        fn fr17_parse_never_panics_and_accepts_only_grammar(s in "\\PC{0,40}") {
            if let Ok(t) = TenantId::parse(&s) {
                prop_assert!(t.as_str().len() <= 32 && !t.as_str().is_empty());
                prop_assert!(!t.as_str().contains('/'));
                prop_assert!(is_local_id(t.as_str()));
            }
            let _ = classify_ref(&s);
            let _ = split_qualified(&s);
        }

        #[test]
        fn fr17_qualify_round_trips(t in "[a-z0-9]{1,8}", l in "[A-Za-z0-9][A-Za-z0-9._-]{0,20}") {
            let q = qualify(&t, &l);
            prop_assert_eq!(split_qualified(&q), Some((t.as_str(), l.as_str())));
        }
    }
}
