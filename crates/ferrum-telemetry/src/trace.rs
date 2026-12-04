//! W3C trace context helpers, sampling, and the proxied-request span model.
//!
//! Spans are built only from typed, validated fields. Request headers, URLs and
//! query strings never reach span attributes, so credentials cannot leak.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::safe_id;

/// A parsed or generated W3C `traceparent` value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub sampled: bool,
}

/// Strictly parse a `traceparent` header value (W3C Trace Context level 1).
///
/// Returns `None` for anything malformed: wrong length or separators, upper
/// case or non-hex digits, version `ff`, or all-zero trace/span IDs. Callers
/// should pass `None` instead of the value when a request carries more than
/// one `traceparent` header.
pub fn parse_traceparent(value: &str) -> Option<TraceContext> {
    let bytes = value.as_bytes();
    if bytes.len() < 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }
    let version = hex_byte(&bytes[0..2])?;
    if version == 0xff {
        return None;
    }
    // Version 00 is exactly 55 bytes; later versions may append "-<fields>".
    if bytes.len() > 55 && (version == 0 || bytes[55] != b'-') {
        return None;
    }
    let mut trace_id = [0u8; 16];
    for (index, out) in trace_id.iter_mut().enumerate() {
        *out = hex_byte(&bytes[3 + index * 2..5 + index * 2])?;
    }
    let mut span_id = [0u8; 8];
    for (index, out) in span_id.iter_mut().enumerate() {
        *out = hex_byte(&bytes[36 + index * 2..38 + index * 2])?;
    }
    let flags = hex_byte(&bytes[53..55])?;
    if trace_id == [0; 16] || span_id == [0; 8] {
        return None;
    }
    Some(TraceContext {
        trace_id,
        span_id,
        sampled: flags & 1 == 1,
    })
}

/// Format a version-00 `traceparent` value.
pub fn format_traceparent(context: &TraceContext) -> String {
    format!(
        "00-{}-{}-{:02x}",
        hex(&context.trace_id),
        hex(&context.span_id),
        u8::from(context.sampled)
    )
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn hex_byte(pair: &[u8]) -> Option<u8> {
    Some(hex_nibble(*pair.first()?)? << 4 | hex_nibble(*pair.get(1)?)?)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0xf)]));
    }
    out
}

/// Deterministic trace-ID ratio sampler: the same trace ID always gets the
/// same decision for a given ratio, so cooperating services agree.
#[derive(Clone, Copy, Debug)]
pub struct Sampler {
    threshold: u64,
    always: bool,
    honor_parent: bool,
}

impl Sampler {
    /// `ratio` is clamped to 0..=1 (NaN becomes 0). When `honor_parent` is
    /// true a valid incoming `traceparent` decides; by default client-supplied
    /// flags cannot force sampling at the edge.
    pub fn new(ratio: f64, honor_parent: bool) -> Self {
        let ratio = if ratio.is_nan() {
            0.0
        } else {
            ratio.clamp(0.0, 1.0)
        };
        Self {
            // 2^64 as f64; the cast saturates, ratio >= 1 is handled by `always`.
            threshold: (ratio * 18_446_744_073_709_551_616.0) as u64,
            always: ratio >= 1.0,
            honor_parent,
        }
    }

    pub fn should_sample(&self, trace_id: &[u8; 16], parent: Option<&TraceContext>) -> bool {
        if self.honor_parent
            && let Some(parent) = parent
        {
            return parent.sampled;
        }
        if self.always {
            return true;
        }
        let mut low = [0u8; 8];
        low.copy_from_slice(&trace_id[8..]);
        u64::from_be_bytes(low) < self.threshold
    }
}

/// Bounded attribute value.
#[derive(Clone, Debug, PartialEq)]
pub enum AttrValue {
    Str(String),
    Int(i64),
}

/// Finished span ready for export.
#[derive(Clone, Debug)]
pub struct SpanData {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub name: String,
    /// OTLP span kind: 2 = server, 3 = client.
    pub kind: u8,
    pub start_unix_nanos: u64,
    pub end_unix_nanos: u64,
    pub attributes: Vec<(&'static str, AttrValue)>,
    pub error: bool,
}

/// What the proxy knows when a request completes.
#[derive(Clone, Debug, Default)]
pub struct RequestSpanInfo<'a> {
    pub route: Option<&'a str>,
    pub revision: u64,
    pub upstream: Option<&'a str>,
    pub method: &'a str,
    pub status: Option<u16>,
    pub total: Duration,
    pub upstream_connect: Option<Duration>,
    /// Offset from request start at which the upstream call began.
    pub upstream_started_after: Option<Duration>,
    pub upstream_duration: Option<Duration>,
    pub error_class: Option<&'a str>,
}

/// One request's trace state. Cheap; hold it for the request lifetime.
#[derive(Clone, Debug)]
pub struct RequestTrace {
    trace_id: [u8; 16],
    parent_span_id: Option<[u8; 8]>,
    server_span_id: [u8; 8],
    upstream_span_id: [u8; 8],
    sampled: bool,
    started: SystemTime,
}

impl RequestTrace {
    pub(crate) fn new(
        ids: &[u8; 32],
        parent: Option<TraceContext>,
        sampled: bool,
        started: SystemTime,
    ) -> Self {
        let mut span = [0u8; 8];
        span.copy_from_slice(&ids[16..24]);
        let mut upstream = [0u8; 8];
        upstream.copy_from_slice(&ids[24..32]);
        let trace_id = parent.map_or_else(
            || {
                let mut id = [0u8; 16];
                id.copy_from_slice(&ids[..16]);
                id
            },
            |p| p.trace_id,
        );
        Self {
            trace_id,
            parent_span_id: parent.map(|p| p.span_id),
            server_span_id: span,
            upstream_span_id: upstream,
            sampled,
            started,
        }
    }

    pub fn is_sampled(&self) -> bool {
        self.sampled
    }

    pub fn trace_id_hex(&self) -> String {
        hex(&self.trace_id)
    }

    /// `traceparent` value to inject into the upstream request. Its span ID
    /// is the upstream client span, a child of the gateway's server span.
    pub fn traceparent(&self) -> String {
        format_traceparent(&TraceContext {
            trace_id: self.trace_id,
            span_id: self.upstream_span_id,
            sampled: self.sampled,
        })
    }

    /// Build the spans for a finished request. Empty when not sampled.
    pub fn into_spans(self, info: &RequestSpanInfo<'_>) -> Vec<SpanData> {
        if !self.sampled {
            return Vec::new();
        }
        let start = nanos(self.started);
        let end = start.saturating_add(duration_nanos(info.total));
        let route = match info.route {
            None => "<unmatched>",
            Some(route) => safe_id(Some(route)).unwrap_or("<invalid>"),
        };
        let status = info.status.filter(|code| (100..600).contains(code));
        let status_class = match status {
            Some(code) => ["", "1xx", "2xx", "3xx", "4xx", "5xx"][usize::from(code / 100)],
            None => "none",
        };
        let mut attributes = vec![
            ("ferrum.route", AttrValue::Str(route.to_owned())),
            (
                "ferrum.config_revision",
                AttrValue::Int(i64::try_from(info.revision).unwrap_or(i64::MAX)),
            ),
            (
                "http.request.method",
                AttrValue::Str(method(info.method).to_owned()),
            ),
            (
                "ferrum.status_class",
                AttrValue::Str(status_class.to_owned()),
            ),
            ("ferrum.duration_us", micros(info.total)),
        ];
        if let Some(code) = status {
            attributes.push(("http.response.status_code", AttrValue::Int(code.into())));
        }
        if let Some(upstream) = safe_id(info.upstream) {
            attributes.push(("ferrum.upstream", AttrValue::Str(upstream.to_owned())));
        }
        if let Some(connect) = info.upstream_connect {
            attributes.push(("ferrum.upstream.connect_us", micros(connect)));
        }
        if let Some(duration) = info.upstream_duration {
            attributes.push(("ferrum.upstream.duration_us", micros(duration)));
        }
        if let Some(class) = safe_id(info.error_class) {
            attributes.push(("ferrum.error_class", AttrValue::Str(class.to_owned())));
        }
        let error = match status {
            Some(code) => code >= 500,
            None => info.error_class.is_some(),
        };
        let mut spans = vec![SpanData {
            trace_id: self.trace_id,
            span_id: self.server_span_id,
            parent_span_id: self.parent_span_id,
            name: route.to_owned(),
            kind: 2,
            start_unix_nanos: start,
            end_unix_nanos: end,
            attributes,
            error,
        }];
        if let (Some(offset), Some(duration)) =
            (info.upstream_started_after, info.upstream_duration)
        {
            let up_start = start.saturating_add(duration_nanos(offset)).min(end);
            let up_end = up_start.saturating_add(duration_nanos(duration)).min(end);
            let mut attributes = Vec::new();
            if let Some(upstream) = safe_id(info.upstream) {
                attributes.push(("ferrum.upstream", AttrValue::Str(upstream.to_owned())));
            }
            spans.push(SpanData {
                trace_id: self.trace_id,
                span_id: self.upstream_span_id,
                parent_span_id: Some(self.server_span_id),
                name: "upstream".to_owned(),
                kind: 3,
                start_unix_nanos: up_start,
                end_unix_nanos: up_end,
                attributes,
                error: status.is_some_and(|code| code >= 500),
            });
        }
        spans
    }
}

fn method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "CONNECT" => "CONNECT",
        _ => "_OTHER",
    }
}

fn micros(duration: Duration) -> AttrValue {
    AttrValue::Int(i64::try_from(duration.as_micros()).unwrap_or(i64::MAX))
}

fn duration_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn nanos(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, duration_nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";

    #[test]
    fn traceparent_valid_round_trips() {
        let context = parse_traceparent(VALID).unwrap();
        assert!(context.sampled);
        assert_eq!(format_traceparent(&context), VALID);
        let unsampled = parse_traceparent(&VALID.replace("-01", "-00")).unwrap();
        assert!(!unsampled.sampled);
        // Future version with extra fields is accepted.
        assert!(parse_traceparent(&format!("01{}-extra", &VALID[2..])).is_some());
    }

    #[test]
    fn traceparent_invalid_values_are_rejected() {
        let zero_trace = format!("00-{}-b7ad6b7169203331-01", "0".repeat(32));
        let zero_span = format!("00-0af7651916cd43dd8448eb211c80319c-{}-01", "0".repeat(16));
        let cases = [
            "",
            "garbage",
            &VALID[..54],
            &format!("{VALID}0"),
            &format!("{VALID}-x"),
            &VALID.replace("00-", "ff-"),
            &VALID.to_uppercase(),
            &VALID.replace('-', "_"),
            &VALID.replace("0af7", "0xf7"),
            &format!("01{}x", &VALID[2..]),
            zero_trace.as_str(),
            zero_span.as_str(),
        ];
        for case in cases {
            assert!(parse_traceparent(case).is_none(), "accepted {case:?}");
        }
        assert!(parse_traceparent("00-é-b7ad6b7169203331-01").is_none());
    }

    #[test]
    fn sampling_is_deterministic_and_ratio_bounded() {
        let never = Sampler::new(0.0, false);
        let always = Sampler::new(1.0, false);
        let nan = Sampler::new(f64::NAN, false);
        let half = Sampler::new(0.5, false);
        let mut hits = 0;
        for index in 0u64..1000 {
            let mut id = [0u8; 16];
            id[8..].copy_from_slice(&index.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_be_bytes());
            assert!(!never.should_sample(&id, None));
            assert!(!nan.should_sample(&id, None));
            assert!(always.should_sample(&id, None));
            let first = half.should_sample(&id, None);
            assert_eq!(first, half.should_sample(&id, None));
            hits += usize::from(first);
        }
        assert!((350..650).contains(&hits), "hits {hits}");
    }

    #[test]
    fn parent_flag_only_counts_when_trusted() {
        let parent = parse_traceparent(VALID).unwrap();
        let id = [0xff; 16];
        assert!(!Sampler::new(0.0, false).should_sample(&id, Some(&parent)));
        assert!(Sampler::new(0.0, true).should_sample(&id, Some(&parent)));
        let off = TraceContext {
            sampled: false,
            ..parent
        };
        assert!(!Sampler::new(1.0, true).should_sample(&id, Some(&off)));
    }

    #[test]
    fn spans_carry_only_safe_attributes() {
        let trace = RequestTrace::new(&[7; 32], None, true, SystemTime::now());
        let spans = trace.clone().into_spans(&RequestSpanInfo {
            route: Some("orders?token=secret"),
            revision: 4,
            upstream: Some("Bearer abc"),
            method: "X-Secret-Method",
            status: Some(502),
            total: Duration::from_millis(10),
            upstream_started_after: Some(Duration::from_millis(1)),
            upstream_duration: Some(Duration::from_millis(8)),
            error_class: Some("upstream_connect"),
            ..RequestSpanInfo::default()
        });
        assert_eq!(spans.len(), 2);
        assert!(spans[0].error);
        assert_eq!(spans[1].parent_span_id, Some(spans[0].span_id));
        let dump = format!("{spans:?}");
        for needle in ["secret", "Bearer", "abc", "authorization", "X-Secret"] {
            assert!(!dump.contains(needle), "leaked {needle}");
        }
        assert!(dump.contains("_OTHER") && dump.contains("<invalid>"));
        assert!(trace.traceparent().starts_with("00-"));
    }

    #[test]
    fn unsampled_requests_produce_no_spans_but_still_propagate() {
        let trace = RequestTrace::new(&[9; 32], None, false, SystemTime::now());
        assert!(trace.traceparent().ends_with("-00"));
        assert!(trace.into_spans(&RequestSpanInfo::default()).is_empty());
    }

    #[test]
    fn child_of_incoming_context_keeps_trace_id() {
        let parent = parse_traceparent(VALID).unwrap();
        let trace = RequestTrace::new(&[3; 32], Some(parent), true, SystemTime::now());
        let spans = trace.into_spans(&RequestSpanInfo::default());
        assert_eq!(spans[0].trace_id, parent.trace_id);
        assert_eq!(spans[0].parent_span_id, Some(parent.span_id));
    }
}
