//! Listener TLS: per-certificate contexts, SNI selection and atomic hot swap (FR-04).
//!
//! Every HTTPS listener owns one [`TlsHandle`], an `ArcSwap` over an immutable [`TlsIndex`]
//! that is compiled entirely from the validated [`ListenerCertificates`] (never from files).
//! The listener's acceptor carries a servername callback that reads the handle on each
//! handshake (one lock-free load, no allocation for already-lowercase names) and switches the
//! connection to the selected certificate's context. Replacing the handle's content changes
//! what new handshakes present; established connections keep their negotiated session.

use std::{borrow::Cow, collections::HashMap, sync::Arc};

use arc_swap::ArcSwap;
use ferrum_config::{ListenerCertificates, ServerCertificate, TlsAssets, sha256_hex};
use ferrum_model::{Config, ListenerProtocol};
use pingora::tls::ssl::{
    AlpnError, ClientHelloResponse, NameType, SniError, SslAcceptor, SslAlert, SslContext,
    SslMethod, select_next_proto,
};

use crate::SetupError;

/// Outcome of matching a client's SNI name against a listener's certificates.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    Cert(usize),
    /// Strict SNI and no certificate serves the name: abort the handshake.
    Reject,
}

/// Name lookup structure; contains only indexes so it is testable without OpenSSL.
pub(crate) struct HostIndex {
    exact: HashMap<String, usize>,
    /// Keyed by the suffix after `*.`.
    wildcard: HashMap<String, usize>,
    default: usize,
    strict: bool,
}

impl HostIndex {
    pub(crate) fn new(certificates: &ListenerCertificates) -> Self {
        let hosts: Vec<Vec<String>> = certificates
            .certificates
            .iter()
            .map(|certificate| certificate.hosts.clone())
            .collect();
        Self::from_hosts(&hosts, certificates.default, certificates.strict_sni)
    }

    pub(crate) fn from_hosts(hosts: &[Vec<String>], default: usize, strict: bool) -> Self {
        let mut exact = HashMap::new();
        let mut wildcard = HashMap::new();
        for (index, hosts) in hosts.iter().enumerate() {
            for host in hosts {
                match host.strip_prefix("*.") {
                    Some(suffix) => wildcard.insert(suffix.to_owned(), index),
                    None => exact.insert(host.clone(), index),
                };
            }
        }
        Self {
            exact,
            wildcard,
            default,
            strict,
        }
    }

    /// Exact name beats single-label wildcard; matching is case-insensitive and ignores one
    /// trailing dot. A missing name selects the default certificate, also in strict mode.
    pub(crate) fn pick(&self, name: Option<&str>) -> Pick {
        let Some(name) = name else {
            return Pick::Cert(self.default);
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        let name: Cow<'_, str> = if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        let found = self.exact.get(name.as_ref()).copied().or_else(|| {
            let (label, suffix) = name.split_once('.')?;
            if label.is_empty() || label.contains('*') {
                return None;
            }
            self.wildcard.get(suffix).copied()
        });
        match found {
            Some(index) => Pick::Cert(index),
            None if self.strict && !name.is_empty() => Pick::Reject,
            None => Pick::Cert(self.default),
        }
    }
}

/// Immutable compiled TLS state of one listener.
pub(crate) struct TlsIndex {
    hosts: HostIndex,
    contexts: Vec<SslContext>,
    /// Digest of everything served (certificates, names, default, strict), to detect changes.
    fingerprint: String,
    earliest_not_after: Option<i64>,
}

/// OpenSSL allows at most 32 bytes of session-id context.
const SESSION_CONTEXT_BYTES: usize = 32;
/// Context of the listener's startup acceptor; replaced per connection, see below.
const BASE_SESSION_CONTEXT: &[u8] = b"ferrum-base";

impl TlsIndex {
    pub(crate) fn compile(certificates: &ListenerCertificates) -> Result<Self, SetupError> {
        let mut digest = Vec::new();
        for certificate in &certificates.certificates {
            for cert in &certificate.chain {
                digest.extend_from_slice(&cert.to_der()?);
            }
            digest.push(0);
            for host in &certificate.hosts {
                digest.extend_from_slice(host.as_bytes());
                digest.push(0);
            }
            digest.push(1);
        }
        digest.extend_from_slice(&[
            certificates.default as u8,
            u8::from(certificates.strict_sni),
        ]);
        let fingerprint = sha256_hex(&digest);
        let mut session_context = [0u8; SESSION_CONTEXT_BYTES];
        session_context.copy_from_slice(&fingerprint.as_bytes()[..SESSION_CONTEXT_BYTES]);
        let contexts = certificates
            .certificates
            .iter()
            .map(|certificate| {
                let mut builder = policy_builder(certificate)?;
                builder.set_session_id_context(&session_context)?;
                Ok(builder.build().into_context())
            })
            .collect::<Result<Vec<_>, SetupError>>()?;
        Ok(Self {
            hosts: HostIndex::new(certificates),
            contexts,
            fingerprint,
            earliest_not_after: certificates.earliest_not_after(),
        })
    }
}

/// Same TLS policy for every certificate: Mozilla intermediate v5 with h2/http1.1 ALPN.
fn policy_builder(
    certificate: &ServerCertificate,
) -> Result<pingora::tls::ssl::SslAcceptorBuilder, SetupError> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    let mut chain = certificate.chain.iter();
    let leaf = chain.next().ok_or("validated chain contains a leaf")?;
    builder.set_certificate(leaf)?;
    for intermediate in chain {
        builder.add_extra_chain_cert(intermediate.clone())?;
    }
    builder.set_private_key(&certificate.key)?;
    builder.check_private_key()?;
    builder.set_alpn_select_callback(|_, protocols| {
        select_next_proto(b"\x02h2\x08http/1.1", protocols).ok_or(AlpnError::NOACK)
    });
    Ok(builder)
}

/// Shared, swappable TLS state of one listener.
pub(crate) type TlsHandle = Arc<ArcSwap<TlsIndex>>;

/// All HTTPS listeners' handles, keyed by listener name.
#[derive(Clone, Default)]
pub(crate) struct TlsState {
    handles: Arc<HashMap<String, TlsHandle>>,
}

/// Fully compiled candidate TLS state, ready to be swapped in (or dropped on failure).
pub(crate) struct TlsCandidate {
    indexes: Vec<(String, TlsIndex)>,
}

impl TlsCandidate {
    /// Compile every HTTPS listener of `config` from the validated `assets`.
    pub(crate) fn compile(config: &Config, assets: &TlsAssets) -> Result<Self, SetupError> {
        let mut indexes = Vec::new();
        for listener in &config.listeners {
            if listener.protocol != ListenerProtocol::Https {
                continue;
            }
            let certificates = assets
                .listener(&listener.name)
                .ok_or_else(|| format!("listener {} has no validated TLS assets", listener.name))?;
            let index = TlsIndex::compile(certificates)
                .map_err(|error| format!("listener {} TLS: {error}", listener.name))?;
            indexes.push((listener.name.clone(), index));
        }
        Ok(Self { indexes })
    }

    /// Initial state: build handles from the candidate.
    pub(crate) fn into_state(self) -> TlsState {
        TlsState {
            handles: Arc::new(
                self.indexes
                    .into_iter()
                    .map(|(name, index)| (name, Arc::new(ArcSwap::from_pointee(index))))
                    .collect(),
            ),
        }
    }
}

impl TlsState {
    pub(crate) fn handle(&self, listener: &str) -> Option<TlsHandle> {
        self.handles.get(listener).cloned()
    }

    /// Publish the candidate to the live handles. Infallible: all fallible work happened in
    /// [`TlsCandidate::compile`]. Returns the number of listeners whose served set changed.
    pub(crate) fn swap(
        &self,
        candidate: TlsCandidate,
        metrics: &ferrum_telemetry::Metrics,
    ) -> usize {
        let mut changed = 0;
        for (name, index) in candidate.indexes {
            let Some(handle) = self.handles.get(&name) else {
                continue;
            };
            let differs = handle.load().fingerprint != index.fingerprint;
            self.record(&name, &index, metrics);
            if differs {
                handle.store(Arc::new(index));
                metrics.record_tls_reload();
                changed += 1;
            }
        }
        changed
    }

    pub(crate) fn record_expiry(&self, metrics: &ferrum_telemetry::Metrics) {
        for (name, handle) in self.handles.iter() {
            if let Some(not_after) = handle.load().earliest_not_after {
                metrics.set_certificate_expiry(name, not_after);
            }
        }
    }

    fn record(&self, name: &str, index: &TlsIndex, metrics: &ferrum_telemetry::Metrics) {
        if let Some(not_after) = index.earliest_not_after {
            metrics.set_certificate_expiry(name, not_after);
        }
    }
}

/// Build the listener's acceptor. The default certificate seeds the base context; the
/// servername callback re-selects from the live index on every handshake, so later swaps
/// (including a rotated default) take effect for new connections.
pub(crate) fn listener_acceptor(
    handle: TlsHandle,
    certificates: &ListenerCertificates,
) -> Result<SslAcceptor, SetupError> {
    let default = certificates
        .certificates
        .get(certificates.default)
        .ok_or("validated listener has a default certificate")?;
    let mut builder = policy_builder(default)?;
    builder.set_session_id_context(BASE_SESSION_CONTEXT)?;
    // FR-04 review: TLS session tickets (and the session cache) belong to the acceptor's base
    // context, whose keys cannot be rotated without rebuilding the listener. Resumption is
    // refused by session-id-context mismatch instead: every connection is first moved, at
    // ClientHello time (before OpenSSL looks at a ticket or session id), onto the context of
    // the CURRENT certificate generation, whose session-id context is derived from what is
    // served. A session issued before a certificate change carries the old context, fails the
    // check, and the client performs a full handshake with the new certificate. Sessions
    // issued afterwards resume normally.
    let hello_handle = handle.clone();
    builder.set_client_hello_callback(move |ssl, _alert| {
        let index = hello_handle.load();
        if let Some(context) = index.contexts.get(index.hosts.default) {
            ssl.set_ssl_context(context)?;
        }
        Ok(ClientHelloResponse::SUCCESS)
    });
    builder.set_servername_callback(move |ssl, alert| {
        let index = handle.load();
        let pick = index.hosts.pick(ssl.servername(NameType::HOST_NAME));
        match pick {
            Pick::Reject => {
                *alert = SslAlert::UNRECOGNIZED_NAME;
                Err(SniError::ALERT_FATAL)
            }
            Pick::Cert(position) => {
                let Some(context) = index.contexts.get(position) else {
                    return Err(SniError::ALERT_FATAL);
                };
                ssl.set_ssl_context(context)
                    .map_err(|_| SniError::ALERT_FATAL)
            }
        }
    });
    Ok(builder.build())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index(hosts: &[&[&str]], default: usize, strict: bool) -> HostIndex {
        // Only host lists matter for matching; chain and key are never read.
        let certificates = hosts
            .iter()
            .map(|hosts| hosts.iter().map(|host| (*host).to_owned()).collect())
            .collect::<Vec<Vec<String>>>();
        HostIndex::from_hosts(&certificates, default, strict)
    }

    #[test]
    fn exact_beats_wildcard_and_is_case_insensitive() {
        let index = index(&[&["*.example.com"], &["a.example.com"], &[]], 2, false);
        assert_eq!(index.pick(Some("a.example.com")), Pick::Cert(1));
        assert_eq!(index.pick(Some("A.Example.COM")), Pick::Cert(1));
        assert_eq!(index.pick(Some("a.example.com.")), Pick::Cert(1));
        assert_eq!(index.pick(Some("b.example.com")), Pick::Cert(0));
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        let index = index(&[&["*.example.com"], &[]], 1, false);
        assert_eq!(index.pick(Some("x.example.com")), Pick::Cert(0));
        assert_eq!(index.pick(Some("example.com")), Pick::Cert(1));
        assert_eq!(index.pick(Some("x.y.example.com")), Pick::Cert(1));
        assert_eq!(index.pick(Some(".example.com")), Pick::Cert(1));
        assert_eq!(index.pick(Some("*.example.com")), Pick::Cert(1));
    }

    #[test]
    fn unmatched_and_missing_names_use_the_default() {
        let index = index(&[&["a.test"], &["b.test"]], 1, false);
        assert_eq!(index.pick(None), Pick::Cert(1));
        assert_eq!(index.pick(Some("unknown.test")), Pick::Cert(1));
        assert_eq!(index.pick(Some("")), Pick::Cert(1));
        assert_eq!(index.pick(Some("a.test")), Pick::Cert(0));
    }

    #[test]
    fn strict_mode_rejects_only_unmatched_names() {
        let index = index(&[&["a.test"], &["*.b.test"]], 0, true);
        assert_eq!(index.pick(Some("a.test")), Pick::Cert(0));
        assert_eq!(index.pick(Some("x.b.test")), Pick::Cert(1));
        assert_eq!(index.pick(Some("unknown.test")), Pick::Reject);
        assert_eq!(index.pick(Some("b.test")), Pick::Reject);
        assert_eq!(
            index.pick(None),
            Pick::Cert(0),
            "no SNI still gets the default"
        );
    }
}
