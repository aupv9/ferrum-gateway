//! Connections to the admin API: HTTP on loopback, HTTPS (optionally with a client certificate), or a Unix socket.
//!
//! One connection per request, HTTP/1.1 (the admin server's only protocol), bounded in time and size. TLS always
//! verifies the server: the system roots plus an optional CA file, and the host name (or `--tls-server-name`).

use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::ClientError;

/// Largest response the client reads (the admin server caps requests at 16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 << 20;
/// Time allowed to open the connection (and finish the TLS handshake).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default time allowed for a whole request.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the admin API listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Http { host: String, port: u16 },
    Https { host: String, port: u16 },
    Unix { path: PathBuf },
}

impl Target {
    /// Parses `http://host:port`, `https://host:port` or `unix:///absolute/path`. A path, query or user info in an
    /// HTTP URL is refused: the client builds every request path itself.
    pub fn parse(url: &str) -> Result<Target, ClientError> {
        let usage = |why: &str| ClientError::Usage(format!("--server {url:?}: {why}"));
        if let Some(path) = url.strip_prefix("unix://") {
            if !path.starts_with('/') {
                return Err(usage(
                    "a Unix socket needs an absolute path, as in unix:///run/ferrum/admin.sock",
                ));
            }
            return Ok(Target::Unix {
                path: PathBuf::from(path),
            });
        }
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(usage("expected http://, https:// or unix://"));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#']) {
            return Err(usage("give the server only, without a path"));
        }
        if authority.contains('@') {
            return Err(usage(
                "credentials do not belong in the URL; use --token-file",
            ));
        }
        let (host, port) = split_host_port(authority).ok_or_else(|| usage("expected host:port"))?;
        let port = match port {
            Some(port) => port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| usage("bad port"))?,
            None if https => 443,
            None => 80,
        };
        if host.is_empty() {
            return Err(usage("missing host"));
        }
        let host = host.to_owned();
        Ok(if https {
            Target::Https { host, port }
        } else {
            Target::Http { host, port }
        })
    }

    /// The `Host` header value.
    pub fn authority(&self) -> String {
        match self {
            Target::Http { host, port } | Target::Https { host, port } => {
                if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
            Target::Unix { .. } => "localhost".to_owned(),
        }
    }

    /// Whether the connection never leaves the host: a Unix socket, or HTTP to a loopback address.
    pub fn is_local(&self) -> bool {
        match self {
            Target::Unix { .. } => true,
            Target::Http { host, .. } | Target::Https { host, .. } => {
                host.eq_ignore_ascii_case("localhost")
                    || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
            }
        }
    }

    /// Whether requests are encrypted.
    pub fn is_tls(&self) -> bool {
        matches!(self, Target::Https { .. })
    }
}

/// `host:port`, `[v6]:port`, `host` or `[v6]`; the host is returned without brackets.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) if !port.contains(':') => Some((host, Some(port))),
        Some(_) => None,
        None => Some((authority, None)),
    }
}

/// TLS options; only valid with an `https://` server.
#[derive(Clone, Debug, Default)]
pub struct TlsSettings {
    /// Extra trusted CA certificates (PEM), added to the system roots.
    pub ca_file: Option<PathBuf>,
    /// Client certificate chain (PEM) for mutual TLS.
    pub cert_file: Option<PathBuf>,
    /// Client private key (PEM) for mutual TLS.
    pub key_file: Option<PathBuf>,
    /// Name to verify in the server certificate instead of the URL's host.
    pub server_name: Option<String>,
}

impl TlsSettings {
    fn is_empty(&self) -> bool {
        self.ca_file.is_none()
            && self.cert_file.is_none()
            && self.key_file.is_none()
            && self.server_name.is_none()
    }
}

/// An answer: status, headers and the whole body.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Response {
    /// A header as text.
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }
}

/// Sends requests to one admin endpoint.
pub struct Transport {
    target: Target,
    connector: Option<SslConnector>,
    server_name: String,
    timeout: Duration,
}

impl Transport {
    /// Prepares a transport. TLS material is loaded now, so a bad file fails before any request.
    pub fn new(
        target: Target,
        tls: &TlsSettings,
        timeout: Duration,
    ) -> Result<Transport, ClientError> {
        let (connector, server_name) = match &target {
            Target::Https { host, .. } => {
                let connector = connector(tls)?;
                (
                    Some(connector),
                    tls.server_name.clone().unwrap_or_else(|| host.clone()),
                )
            }
            _ if !tls.is_empty() => {
                return Err(ClientError::Usage(
                    "--cacert, --cert, --key and --tls-server-name need an https:// server".into(),
                ));
            }
            _ => (None, String::new()),
        };
        if tls.cert_file.is_some() != tls.key_file.is_some() {
            return Err(ClientError::Usage("--cert and --key go together".into()));
        }
        Ok(Transport {
            target,
            connector,
            server_name,
            timeout,
        })
    }

    pub fn target(&self) -> &Target {
        &self.target
    }

    /// Sends one request and reads the whole answer (at most [`MAX_RESPONSE_BYTES`]).
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Bytes,
    ) -> Result<Response, ClientError> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", self.target.authority())
            .header(
                "user-agent",
                concat!("ferrum-admin/", env!("CARGO_PKG_VERSION")),
            )
            .header("accept", "application/json");
        for (name, value) in headers {
            request = request.header(*name, value.as_str());
        }
        let request = request
            .body(Full::new(body))
            .map_err(|e| ClientError::Usage(format!("cannot build the request: {e}")))?;
        let attempt = async {
            let result = match &self.target {
                Target::Http { host, port } => {
                    exchange(self.tcp(host, *port).await?, request).await
                }
                Target::Https { host, port } => {
                    let tcp = self.tcp(host, *port).await?;
                    exchange(self.tls(tcp).await?, request).await
                }
                Target::Unix { path } => {
                    let stream = tokio::time::timeout(
                        CONNECT_TIMEOUT,
                        tokio::net::UnixStream::connect(path),
                    )
                    .await
                    .map_err(|_| self.unreachable("timed out connecting"))?
                    .map_err(|e| self.unreachable(&e.to_string()))?;
                    exchange(stream, request).await
                }
            };
            result.map_err(|e| match e {
                Exchange::Io(message) => self.unreachable(&message),
                Exchange::TooLarge => ClientError::Invalid(format!(
                    "the answer of {} is larger than {MAX_RESPONSE_BYTES} bytes",
                    self.describe()
                )),
            })
        };
        tokio::time::timeout(self.timeout, attempt)
            .await
            .map_err(|_| {
                self.unreachable(&format!("no answer within {} s", self.timeout.as_secs()))
            })?
    }

    async fn tcp(&self, host: &str, port: u16) -> Result<tokio::net::TcpStream, ClientError> {
        tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect((host, port)),
        )
        .await
        .map_err(|_| self.unreachable("timed out connecting"))?
        .map_err(|e| self.unreachable(&e.to_string()))
    }

    async fn tls(
        &self,
        tcp: tokio::net::TcpStream,
    ) -> Result<tokio_openssl::SslStream<tokio::net::TcpStream>, ClientError> {
        let connector = self.connector.as_ref().expect("https has a connector");
        let ssl = connector
            .configure()
            .and_then(|config| config.into_ssl(&self.server_name))
            .map_err(|e| ClientError::Invalid(format!("TLS setup: {e}")))?;
        let mut stream = tokio_openssl::SslStream::new(ssl, tcp)
            .map_err(|e| ClientError::Invalid(format!("TLS setup: {e}")))?;
        tokio::time::timeout(CONNECT_TIMEOUT, Pin::new(&mut stream).connect())
            .await
            .map_err(|_| self.unreachable("timed out in the TLS handshake"))?
            .map_err(|e| {
                let verify = stream.ssl().verify_result();
                let detail = if verify == openssl::x509::X509VerifyResult::OK {
                    e.to_string()
                } else {
                    format!("server certificate not trusted: {}", verify.error_string())
                };
                self.unreachable(&format!("TLS handshake failed: {detail}"))
            })?;
        Ok(stream)
    }

    fn describe(&self) -> String {
        match &self.target {
            Target::Http { .. } => format!("http://{}", self.target.authority()),
            Target::Https { .. } => format!("https://{}", self.target.authority()),
            Target::Unix { path } => format!("unix://{}", path.display()),
        }
    }

    fn unreachable(&self, why: &str) -> ClientError {
        ClientError::Connect(format!(
            "cannot reach the admin API at {}: {why}",
            self.describe()
        ))
    }
}

fn connector(tls: &TlsSettings) -> Result<SslConnector, ClientError> {
    let invalid =
        |what: &str, e: openssl::error::ErrorStack| ClientError::Invalid(format!("{what}: {e}"));
    let mut builder =
        SslConnector::builder(SslMethod::tls_client()).map_err(|e| invalid("TLS setup", e))?;
    builder.set_verify(SslVerifyMode::PEER);
    if let Some(ca) = &tls.ca_file {
        builder
            .set_ca_file(ca)
            .map_err(|e| invalid(&format!("--cacert {}", ca.display()), e))?;
    }
    if let (Some(cert), Some(key)) = (&tls.cert_file, &tls.key_file) {
        builder
            .set_certificate_chain_file(cert)
            .map_err(|e| invalid(&format!("--cert {}", cert.display()), e))?;
        builder
            .set_private_key_file(key, SslFiletype::PEM)
            .map_err(|e| invalid(&format!("--key {}", key.display()), e))?;
        builder
            .check_private_key()
            .map_err(|e| invalid("--key does not match --cert", e))?;
    }
    Ok(builder.build())
}

enum Exchange {
    Io(String),
    TooLarge,
}

async fn exchange<S>(io: S, request: Request<Full<Bytes>>) -> Result<Response, Exchange>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| Exchange::Io(format!("HTTP handshake: {e}")))?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let result = async {
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| Exchange::Io(format!("request failed: {e}")))?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = Limited::new(response.into_body(), MAX_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|_| Exchange::TooLarge)?
            .to_bytes();
        Ok(Response {
            status,
            headers,
            body,
        })
    }
    .await;
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_server_urls() {
        assert_eq!(
            Target::parse("http://127.0.0.1:9901").unwrap(),
            Target::Http {
                host: "127.0.0.1".into(),
                port: 9901
            }
        );
        assert_eq!(
            Target::parse("https://admin.example.com:8443/").unwrap(),
            Target::Https {
                host: "admin.example.com".into(),
                port: 8443
            }
        );
        assert_eq!(
            Target::parse("https://[::1]:9901").unwrap(),
            Target::Https {
                host: "::1".into(),
                port: 9901
            }
        );
        assert_eq!(
            Target::parse("https://admin.example.com")
                .unwrap()
                .authority(),
            "admin.example.com:443"
        );
        assert_eq!(
            Target::parse("unix:///run/ferrum/admin.sock").unwrap(),
            Target::Unix {
                path: "/run/ferrum/admin.sock".into()
            }
        );
    }

    #[test]
    fn refuses_urls_the_client_cannot_use_safely() {
        for url in [
            "127.0.0.1:9901",
            "ftp://host:1",
            "http://host:9901/v1/config",
            "http://user:pw@host:9901",
            "http://host:0",
            "http://host:99999",
            "unix://relative.sock",
            "http://:9901",
        ] {
            let error = Target::parse(url).unwrap_err();
            assert!(matches!(error, ClientError::Usage(_)), "{url}: {error}");
        }
    }

    #[test]
    fn loopback_detection() {
        assert!(Target::parse("http://127.0.0.1:1").unwrap().is_local());
        assert!(Target::parse("http://[::1]:1").unwrap().is_local());
        assert!(Target::parse("http://localhost:1").unwrap().is_local());
        assert!(Target::parse("unix:///s").unwrap().is_local());
        assert!(!Target::parse("http://10.0.0.1:1").unwrap().is_local());
        assert!(
            !Target::parse("http://admin.example.com:1")
                .unwrap()
                .is_local()
        );
    }

    #[test]
    fn tls_options_need_https() {
        let tls = TlsSettings {
            ca_file: Some("/ca.pem".into()),
            ..TlsSettings::default()
        };
        let error = Transport::new(
            Target::parse("http://127.0.0.1:1").unwrap(),
            &tls,
            DEFAULT_TIMEOUT,
        )
        .err()
        .expect("refused");
        assert!(matches!(error, ClientError::Usage(_)));
    }
}
