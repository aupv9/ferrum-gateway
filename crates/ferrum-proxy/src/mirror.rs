//! `RequestMirror` (FR-16, Gateway API HTTPRouteRequestMirror / MultipleMirrors / PercentageMirror).
//!
//! Mirrored requests are fire-and-forget: they run on detached tasks, their responses are
//! discarded and nothing about them (errors, slowness, refusals) reaches the primary request.
//! Resource bounds: at most `MAX_INFLIGHT` mirrored requests run at once per process, each is
//! cut off after `MIRROR_TIMEOUT`, request bodies are copied only up to `MAX_MIRROR_BODY` bytes
//! (a larger body is not mirrored at all) and at most `MAX_DRAIN` response bytes are read.
//! A copy of a tenant route also needs the tenant's mirror admission (`TenantRuntime::admit_mirror`:
//! mirror slot, a quarter of the tenant `rate`, and `maxInFlight` headroom); every admission
//! step is a non-blocking try, so a refused copy is only counted (`mirror_dropped_total`).

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use ferrum_model::{RouteMirror, UpstreamProtocol};
use ferrum_telemetry::{Metrics, MirrorOutcome};
use pingora::{
    Error, Result, connectors::http::Connector, http::RequestHeader, upstreams::peer::HttpPeer,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

use crate::{UpstreamPool, tenant::TenantRuntime};

/// Largest request body that is copied to a mirror.
pub(crate) const MAX_MIRROR_BODY: usize = 64 * 1024;
/// Concurrent mirrored requests across the process.
pub(crate) const MAX_INFLIGHT: usize = 64;
/// Concurrent mirrored requests charged to one tenant (the tenant owning the primary route), so
/// one tenant's slow mirror backend cannot exhaust the shared pool for the others.
pub(crate) const MAX_TENANT_MIRRORS: usize = 8;
/// A tenant's mirror copies are limited to this fraction (1/n) of its `rate`, on a bucket of
/// their own that never touches the primaries' bucket.
pub(crate) const MIRROR_RATE_DIVISOR: u32 = 4;
/// Hard bound on one mirrored request, connect to last drained byte.
const MIRROR_TIMEOUT: Duration = Duration::from_secs(10);
/// Response bytes read (and discarded) so the connection can be reused.
const MAX_DRAIN: usize = 64 * 1024;

/// Hop-by-hop and framing headers never forwarded to a mirror.
const STRIPPED: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "expect",
    "content-length",
];

/// Compiled `route.mirrors[i]`: which upstream and which fraction of requests.
pub(crate) struct MirrorRuntime {
    pub upstream: String,
    numerator: u128,
    denominator: u128,
    counter: AtomicU64,
}

impl MirrorRuntime {
    pub(crate) fn compile(mirror: &RouteMirror) -> Self {
        let (numerator, denominator) = match (mirror.percent, mirror.fraction) {
            (Some(percent), _) => (u128::from(percent), 100),
            (None, Some(fraction)) => (
                u128::from(fraction.numerator),
                u128::from(fraction.denominator.max(1)),
            ),
            (None, None) => (1, 1),
        };
        Self {
            upstream: mirror.upstream.clone(),
            numerator,
            denominator,
            counter: AtomicU64::new(0),
        }
    }

    /// Deterministic, evenly spread sampling: over any window of `denominator` requests exactly
    /// `numerator` are mirrored, with no randomness and no lock.
    pub(crate) fn sample(&self) -> bool {
        let n = u128::from(self.counter.fetch_add(1, Ordering::Relaxed));
        (n + 1) * self.numerator / self.denominator > n * self.numerator / self.denominator
    }
}

pub(crate) struct MirrorTarget {
    pub pool: Arc<UpstreamPool>,
    /// Owner of the target upstream: its destination policy applies to the mirror too.
    pub owner: Option<Arc<TenantRuntime>>,
    /// Tenant whose mirror budget pays for this copy (the primary route's tenant).
    pub charge: Option<Arc<TenantRuntime>>,
}

/// A request whose copy is waiting for its (bounded) body.
pub(crate) struct Pending {
    targets: Vec<MirrorTarget>,
    header: Option<RequestHeader>,
    body: BytesMut,
    body_done: bool,
    overflow: bool,
}

impl Pending {
    pub(crate) fn new(targets: Vec<MirrorTarget>, body_expected: bool) -> Self {
        Self {
            targets,
            header: None,
            body: BytesMut::new(),
            body_done: !body_expected,
            overflow: false,
        }
    }

    /// Record the request header as the primary sends it (after rewrites and modifiers).
    pub(crate) fn set_header(&mut self, header: &RequestHeader) {
        if self.header.is_some() {
            return;
        }
        let too_large = header
            .headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
            .is_some_and(|len| len > MAX_MIRROR_BODY);
        if too_large {
            self.overflow = true;
        }
        self.header = Some(header.clone());
    }

    /// Copy one body chunk while it stays within the bound.
    pub(crate) fn push_body(&mut self, chunk: &Bytes, end: bool) {
        if !self.overflow {
            if self.body.len() + chunk.len() > MAX_MIRROR_BODY {
                self.overflow = true;
                self.body = BytesMut::new();
            } else {
                self.body.extend_from_slice(chunk);
            }
        }
        if end {
            self.body_done = true;
        }
    }

    /// Ready once the header is known and the body (if any) is complete or was given up on.
    pub(crate) fn ready(&self) -> bool {
        self.header.is_some() && (self.body_done || self.overflow)
    }

    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> bool {
        self.overflow
    }
}

/// Process-wide mirror dispatcher (one connection pool, one in-flight bound).
pub(crate) struct MirrorHub {
    connector: Connector,
    permits: Arc<Semaphore>,
    sent: AtomicU64,
    dropped: AtomicU64,
    metrics: Metrics,
}

impl MirrorHub {
    pub(crate) fn new(metrics: Metrics) -> Arc<Self> {
        Self::with_metrics(MAX_INFLIGHT, metrics)
    }

    #[cfg(test)]
    pub(crate) fn with_limit(limit: usize) -> Arc<Self> {
        Self::with_metrics(limit, Metrics::new(0))
    }

    pub(crate) fn with_metrics(limit: usize, metrics: Metrics) -> Arc<Self> {
        Arc::new(Self {
            metrics,
            connector: Connector::new(None),
            permits: Arc::new(Semaphore::new(limit)),
            sent: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        })
    }

    /// Mirrored requests started and requests not mirrored (queue full, body too large, ...).
    #[cfg(test)]
    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.dropped.load(Ordering::Relaxed),
        )
    }

    /// Send the copies. Never blocks and never fails the caller: when the in-flight bound is
    /// reached the copy is dropped.
    pub(crate) fn dispatch(self: &Arc<Self>, pending: Pending) {
        let Pending {
            targets,
            header,
            body,
            overflow,
            ..
        } = pending;
        let Some(header) = header else {
            return;
        };
        if overflow {
            for target in &targets {
                self.drop_copy(target, MirrorOutcome::DropBodyTooLarge);
            }
            return;
        }
        let body = body.freeze();
        for target in targets {
            let Ok(permit) = self.permits.clone().try_acquire_owned() else {
                self.drop_copy(&target, MirrorOutcome::DropProcessFull);
                continue;
            };
            let admission = match &target.charge {
                Some(tenant) => match tenant.admit_mirror() {
                    Ok(admission) => Some(admission),
                    Err(reason) => {
                        self.drop_copy(&target, reason);
                        continue;
                    }
                },
                None => None,
            };
            let protocol = target.pool.settings.protocol;
            let Ok(request) = mirror_header(&header, body.len(), protocol) else {
                self.drop_copy(&target, MirrorOutcome::DropOther);
                continue;
            };
            self.sent.fetch_add(1, Ordering::Relaxed);
            self.record(&target, MirrorOutcome::Dispatched);
            let hub = self.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let tenant = target.charge.clone();
                let outcome =
                    match timeout(MIRROR_TIMEOUT, hub.send(target, request, body, permit)).await {
                        Err(_) => Some(MirrorOutcome::FailTimeout),
                        Ok(Err(reason)) => Some(reason),
                        Ok(Ok(status)) if status >= 500 => Some(MirrorOutcome::FailStatus5xx),
                        Ok(Ok(status)) if status >= 400 => Some(MirrorOutcome::FailStatus4xx),
                        Ok(Ok(_)) => None,
                    };
                if let Some(outcome) = outcome {
                    hub.metrics
                        .record_mirror(tenant.as_ref().map(|t| t.id.as_str()), outcome);
                }
                drop(admission);
            });
        }
    }

    fn record(&self, target: &MirrorTarget, outcome: MirrorOutcome) {
        self.metrics.record_mirror(
            target.charge.as_ref().map(|tenant| tenant.id.as_str()),
            outcome,
        );
    }

    fn drop_copy(&self, target: &MirrorTarget, reason: MirrorOutcome) {
        self.dropped.fetch_add(1, Ordering::Relaxed);
        self.record(target, reason);
    }

    async fn send(
        &self,
        target: MirrorTarget,
        request: RequestHeader,
        body: Bytes,
        _permit: OwnedSemaphorePermit,
    ) -> std::result::Result<u16, MirrorOutcome> {
        // A single endpoint of the target, health-aware; the circuit breaker of the upstream is
        // deliberately bypassed (a mirror must not consume a half-open probe of live traffic).
        let address: SocketAddr = target
            .pool
            .endpoints
            .select()
            .ok_or(MirrorOutcome::FailOther)?;
        if let Some(owner) = &target.owner
            && !owner.allows(address)
        {
            return Err(MirrorOutcome::FailOther);
        }
        let peer: HttpPeer = target.pool.peer(address, MIRROR_TIMEOUT, false);
        let (mut session, _) = self
            .connector
            .get_http_session(&peer)
            .await
            .map_err(|_| MirrorOutcome::FailConnect)?;
        let io = |_: Box<Error>| MirrorOutcome::FailIo;
        session
            .write_request_header(Box::new(request))
            .await
            .map_err(io)?;
        if !body.is_empty() {
            session.write_request_body(body, true).await.map_err(io)?;
        }
        session.finish_request_body().await.map_err(io)?;
        session.read_response_header().await.map_err(io)?;
        let status = session
            .response_header()
            .map_or(0, |header| header.status.as_u16());
        let mut drained = 0usize;
        while !session.response_done() {
            match session.read_response_body().await.map_err(io)? {
                Some(chunk) => {
                    drained += chunk.len();
                    if drained > MAX_DRAIN {
                        // Not worth reading further: closing the session is the cheap answer.
                        return Ok(status);
                    }
                }
                None => break,
            }
        }
        self.connector
            .release_http_session(session, &peer, Some(Duration::from_secs(5)))
            .await;
        Ok(status)
    }
}

/// The request a mirror receives: the primary's method, target and headers (after route
/// modifiers), without hop-by-hop headers and with framing recomputed for the copied body.
fn mirror_header(
    source: &RequestHeader,
    body_len: usize,
    protocol: UpstreamProtocol,
) -> Result<RequestHeader> {
    let mut request = source.clone();
    // The copy carries the version of the primary's connection, not of the mirror's.
    request.set_version(match protocol {
        UpstreamProtocol::Http1 => http::Version::HTTP_11,
        UpstreamProtocol::Http2 => http::Version::HTTP_2,
    });
    for name in STRIPPED {
        request.remove_header(name);
    }
    if body_len > 0 {
        request.insert_header("content-length", body_len.to_string())?;
    }
    if !request.headers.contains_key("host")
        && let Some(authority) = request.uri.authority().map(|a| a.as_str().to_owned())
    {
        request.insert_header("host", authority)?;
    }
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::MirrorFraction;

    fn runtime(percent: Option<u32>, fraction: Option<(u32, u32)>) -> MirrorRuntime {
        MirrorRuntime::compile(&RouteMirror {
            upstream: "u".into(),
            percent,
            fraction: fraction.map(|(numerator, denominator)| MirrorFraction {
                numerator,
                denominator,
            }),
        })
    }

    fn hits(runtime: &MirrorRuntime, draws: usize) -> usize {
        (0..draws).filter(|_| runtime.sample()).count()
    }

    // HTTPRouteRequestMirror / MultipleMirrors: no percent means every request.
    #[test]
    fn fr16_ext_mirror_without_fraction_copies_every_request() {
        assert_eq!(hits(&runtime(None, None), 500), 500);
    }

    // HTTPRouteRequestPercentageMirror (percent: 20, fraction 25/50, percent 35, 0 and 100)
    #[test]
    fn fr16_ext_percentage_mirror_distribution_is_exact() {
        assert_eq!(hits(&runtime(Some(20), None), 500), 100);
        assert_eq!(hits(&runtime(None, Some((25, 50))), 500), 250);
        assert_eq!(hits(&runtime(Some(35), None), 500), 175);
        assert_eq!(hits(&runtime(Some(0), None), 500), 0);
        assert_eq!(hits(&runtime(Some(100), None), 500), 500);
        assert_eq!(hits(&runtime(None, Some((1, 1_000_000))), 1_000_000), 1);
        // Spread evenly: never more than ceil(5) requests between two hits at 20 percent.
        let r = runtime(Some(20), None);
        let mut gap = 0;
        for _ in 0..100 {
            if r.sample() {
                assert!(gap <= 4);
                gap = 0;
            } else {
                gap += 1;
            }
        }
    }

    #[test]
    fn fr16_ext_mirror_body_is_bounded() {
        let mut pending = Pending::new(Vec::new(), true);
        let header = RequestHeader::build("POST", b"/p?x=1", None).unwrap();
        pending.set_header(&header);
        assert!(!pending.ready());
        pending.push_body(&Bytes::from(vec![1u8; 1024]), false);
        assert!(!pending.ready());
        pending.push_body(&Bytes::from_static(b"x"), true);
        assert!(pending.ready() && !pending.overflowed());

        let mut big = Pending::new(Vec::new(), true);
        big.set_header(&header);
        big.push_body(&Bytes::from(vec![0u8; MAX_MIRROR_BODY]), false);
        big.push_body(&Bytes::from_static(b"x"), false);
        assert!(big.overflowed() && big.ready());
        assert!(big.body.is_empty(), "overflowed bodies are released");

        // A declared length over the bound gives up before any byte is copied.
        let mut declared = Pending::new(Vec::new(), true);
        let mut long = RequestHeader::build("POST", b"/", None).unwrap();
        long.insert_header("content-length", (MAX_MIRROR_BODY + 1).to_string())
            .unwrap();
        declared.set_header(&long);
        assert!(declared.overflowed());
    }

    #[test]
    fn fr16_ext_mirror_header_drops_hop_by_hop_and_keeps_target() {
        let mut source = RequestHeader::build("POST", b"/percent-mirror?id=1", None).unwrap();
        source.insert_header("host", "example.com").unwrap();
        source.insert_header("connection", "keep-alive").unwrap();
        source
            .insert_header("transfer-encoding", "chunked")
            .unwrap();
        source.insert_header("content-length", "999").unwrap();
        source.insert_header("x-keep", "1").unwrap();
        let out = mirror_header(&source, 5, UpstreamProtocol::Http1).unwrap();
        assert_eq!(out.method.as_str(), "POST");
        assert_eq!(
            out.uri.path_and_query().unwrap().as_str(),
            "/percent-mirror?id=1"
        );
        assert_eq!(out.headers.get("host").unwrap(), "example.com");
        assert_eq!(out.headers.get("x-keep").unwrap(), "1");
        assert_eq!(out.headers.get("content-length").unwrap(), "5");
        assert!(out.headers.get("connection").is_none());
        assert!(out.headers.get("transfer-encoding").is_none());
        let empty = mirror_header(&source, 0, UpstreamProtocol::Http1).unwrap();
        assert!(empty.headers.get("content-length").is_none());
        // An HTTP/1 mirror of an HTTP/2 primary gets an HTTP/1.1 request line, and vice versa.
        source.set_version(http::Version::HTTP_2);
        let out = mirror_header(&source, 0, UpstreamProtocol::Http1).unwrap();
        assert_eq!(out.version, http::Version::HTTP_11);
        let out = mirror_header(&out, 0, UpstreamProtocol::Http2).unwrap();
        assert_eq!(out.version, http::Version::HTTP_2);
    }
}
