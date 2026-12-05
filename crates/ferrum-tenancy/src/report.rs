//! Report types shared by the composer, admin API and data plane. All serialize camelCase.

use serde::Serialize;

pub const MAX_REPORTED_EXCLUSIONS: usize = 100;
pub const MAX_MESSAGE_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ObjectKind {
    Slice,
    Route,
    Upstream,
    Certificate,
}

impl ObjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slice => "slice",
            Self::Route => "route",
            Self::Upstream => "upstream",
            Self::Certificate => "certificate",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ExclusionReason {
    InvalidSlice,
    UnknownListener,
    ListenerNotPermitted,
    HostNotOwned,
    RefNotFound,
    RefNotPermitted,
    DestinationDenied,
    PathNotConfined,
    QuotaExceeded,
    FeatureNotPermitted,
    AssetUnavailable,
}

/// An object left out of the composed configuration, with the reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Exclusion {
    pub tenant: String,
    pub kind: ObjectKind,
    pub id: String,
    pub reason: ExclusionReason,
    pub field: Option<String>,
    pub message: String,
}

/// Longest prefix of `s` that is at most `max` bytes and ends on a char boundary.
fn truncate_on_boundary(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Exclusion {
    /// Builds an exclusion; `message` is truncated to `MAX_MESSAGE_BYTES` on a char boundary.
    pub fn new(
        tenant: impl Into<String>,
        kind: ObjectKind,
        id: impl Into<String>,
        reason: ExclusionReason,
        field: Option<String>,
        message: &str,
    ) -> Self {
        Self {
            tenant: tenant.into(),
            kind,
            id: id.into(),
            reason,
            field,
            message: truncate_on_boundary(message, MAX_MESSAGE_BYTES).to_owned(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantUsage {
    pub routes: usize,
    pub upstreams: usize,
    pub endpoints: usize,
    pub certificates: usize,
    pub config_bytes: usize,
    pub rate_limit_keys: usize,
    pub jwks_urls: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantRuntimeUsage {
    pub tenant: String,
    pub in_flight: usize,
    pub websockets: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantComposition {
    pub usage: TenantUsage,
    pub excluded: Vec<Exclusion>,
    pub truncated: bool,
}

impl TenantComposition {
    /// Record an exclusion, keeping at most `MAX_REPORTED_EXCLUSIONS` and flagging overflow.
    pub fn push_exclusion(&mut self, exclusion: Exclusion) {
        if self.excluded.len() < MAX_REPORTED_EXCLUSIONS {
            self.excluded.push(exclusion);
        } else {
            self.truncated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr17_exclusion_message_truncated_on_char_boundary() {
        let long = "é".repeat(200); // 400 bytes
        let e = Exclusion::new(
            "a",
            ObjectKind::Route,
            "r",
            ExclusionReason::HostNotOwned,
            None,
            &long,
        );
        assert!(e.message.len() <= MAX_MESSAGE_BYTES);
        assert!(e.message.chars().all(|c| c == 'é'));
        assert_eq!(e.message.len(), 256);
        let odd = format!("a{}", "é".repeat(200));
        let e = Exclusion::new(
            "a",
            ObjectKind::Route,
            "r",
            ExclusionReason::HostNotOwned,
            None,
            &odd,
        );
        assert_eq!(e.message.len(), 255);
        let short = Exclusion::new(
            "a",
            ObjectKind::Slice,
            "s",
            ExclusionReason::InvalidSlice,
            None,
            "ok",
        );
        assert_eq!(short.message, "ok");
    }

    #[test]
    fn f029_composition_bounds_reported_exclusions() {
        let mut c = TenantComposition::default();
        for i in 0..(MAX_REPORTED_EXCLUSIONS + 5) {
            c.push_exclusion(Exclusion::new(
                "a",
                ObjectKind::Route,
                format!("r{i}"),
                ExclusionReason::QuotaExceeded,
                None,
                "x",
            ));
        }
        assert_eq!(c.excluded.len(), MAX_REPORTED_EXCLUSIONS);
        assert!(c.truncated);
    }

    #[test]
    fn f029_report_serializes_camel_case() {
        let e = Exclusion::new(
            "acme",
            ObjectKind::Upstream,
            "u",
            ExclusionReason::DestinationDenied,
            Some("upstreams[0].endpoints[0]".into()),
            "denied",
        );
        let v = serde_json::to_value(&e).expect("json");
        assert_eq!(v["kind"], "upstream");
        assert_eq!(v["reason"], "destinationDenied");
        assert_eq!(v["field"], "upstreams[0].endpoints[0]");
        let u = serde_json::to_value(TenantUsage {
            rate_limit_keys: 3,
            jwks_urls: 1,
            ..TenantUsage::default()
        })
        .expect("json");
        assert_eq!(u["rateLimitKeys"], 3);
        assert_eq!(u["configBytes"], 0);
        let r = serde_json::to_value(TenantRuntimeUsage {
            tenant: "a".into(),
            in_flight: 2,
            websockets: 1,
        })
        .expect("json");
        assert_eq!(r["inFlight"], 2);
        let c = serde_json::to_value(TenantComposition::default()).expect("json");
        assert_eq!(c["truncated"], false);
    }
}
