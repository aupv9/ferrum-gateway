//! One TLS connection to the Redis primary and how it is opened (design sections 4.1 and 10).
//! **Owner: RL-03.**
//!
//! Trust is exactly the configured CA certificates (the system store is replaced), the peer
//! certificate is verified with its host name against `serverName`, and TLS 1.2 is the minimum.
//! After the handshake the connection sends `AUTH <username> <password>` once; no `HELLO`,
//! `CLIENT`, `PING` or `SELECT`. Afterwards one command at a time: [`Conn::command`] writes one
//! command and reads exactly one reply of at most [`MAX_REPLY_BYTES`].

use std::fmt;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::X509;
use openssl::x509::store::X509StoreBuilder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;

use super::resp::{self, MAX_REPLY_BYTES, Value};
use super::{ConnectResult, StartError};

/// Why opening a connection failed (the `result` label of `distributed_rate_limit_connects_total`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConnectFailure {
    /// Name resolution, TCP connect, or the whole attempt exceeded `connectTimeoutMs`.
    Connect,
    /// TLS handshake or certificate/host name verification.
    Tls,
    /// `AUTH` refused (or any reply other than `+OK`).
    Auth,
}

impl ConnectFailure {
    pub(crate) fn result(self) -> ConnectResult {
        match self {
            Self::Connect => ConnectResult::Connect,
            Self::Tls => ConnectResult::Tls,
            Self::Auth => ConnectResult::Auth,
        }
    }
}

/// Failure of one exchange on an established connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Wire {
    /// EOF, reset or another I/O error.
    Io,
    /// Oversized, malformed or trailing reply bytes.
    Reply,
}

/// Opens authenticated connections. Holds the credentials; its `Debug` does not show them.
pub(crate) struct Connector {
    tls: SslConnector,
    endpoint: String,
    server_name: String,
    username: Vec<u8>,
    password: Vec<u8>,
    connect_timeout: Duration,
}

impl fmt::Debug for Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connector")
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl Connector {
    pub(crate) fn new(
        ca: &[X509],
        endpoint: &str,
        server_name: &str,
        username: &str,
        password: &[u8],
        connect_timeout: Duration,
    ) -> Result<Self, StartError> {
        if ca.is_empty() {
            return Err(StartError::Tls);
        }
        if username.is_empty() || !username.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(StartError::Credentials);
        }
        if password.is_empty() || password.iter().any(u8::is_ascii_control) {
            return Err(StartError::Credentials);
        }
        let tls = (|| {
            let mut builder = SslConnector::builder(SslMethod::tls_client())?;
            // Replaces the default verify paths: the configured CAs are the only anchors.
            let mut store = X509StoreBuilder::new()?;
            for cert in ca {
                store.add_cert(cert.clone())?;
            }
            builder.set_cert_store(store.build());
            builder.set_verify(SslVerifyMode::PEER);
            builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            Ok::<_, openssl::error::ErrorStack>(builder.build())
        })()
        .map_err(|_| StartError::Tls)?;
        Ok(Self {
            tls,
            endpoint: endpoint.to_owned(),
            server_name: server_name.to_owned(),
            username: username.as_bytes().to_vec(),
            password: password.to_vec(),
            connect_timeout,
        })
    }

    /// Resolve, connect, handshake and `AUTH`, all within `connectTimeoutMs`.
    pub(crate) async fn connect(&self) -> Result<Conn, ConnectFailure> {
        tokio::time::timeout(self.connect_timeout, self.open())
            .await
            .unwrap_or(Err(ConnectFailure::Connect))
    }

    async fn open(&self) -> Result<Conn, ConnectFailure> {
        let addrs = tokio::net::lookup_host(self.endpoint.as_str())
            .await
            .map_err(|_| ConnectFailure::Connect)?;
        let mut tcp = None;
        for addr in addrs {
            if let Ok(stream) = TcpStream::connect(addr).await {
                tcp = Some(stream);
                break;
            }
        }
        let tcp = tcp.ok_or(ConnectFailure::Connect)?;
        let _ = tcp.set_nodelay(true);
        let ssl = self
            .tls
            .configure()
            .and_then(|c| c.into_ssl(&self.server_name))
            .map_err(|_| ConnectFailure::Tls)?;
        let mut stream = SslStream::new(ssl, tcp).map_err(|_| ConnectFailure::Tls)?;
        Pin::new(&mut stream)
            .connect()
            .await
            .map_err(|_| ConnectFailure::Tls)?;
        let mut conn = Conn {
            io: stream,
            buf: Vec::with_capacity(MAX_REPLY_BYTES + 1),
        };
        match conn
            .command(&[b"AUTH", &self.username, &self.password])
            .await
        {
            Ok(Value::Simple(ok)) if ok == b"OK" => Ok(conn),
            Ok(_) | Err(Wire::Reply) => Err(ConnectFailure::Auth),
            Err(Wire::Io) => Err(ConnectFailure::Connect),
        }
    }
}

/// An authenticated connection with no command in flight.
pub(crate) struct Conn {
    io: SslStream<TcpStream>,
    buf: Vec<u8>,
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Conn")
    }
}

impl Conn {
    /// Whether an idle connection was closed by the server or holds unexpected bytes; checked
    /// before a command is sent, so a dead socket is replaced without an ambiguous send.
    pub(crate) fn is_stale(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let mut byte = [0u8; 1];
        let mut read = ReadBuf::new(&mut byte);
        !matches!(
            Pin::new(&mut self.io).poll_read(&mut cx, &mut read),
            Poll::Pending
        )
    }

    /// Write one command and read exactly one reply. Any error leaves the connection unusable;
    /// the caller destroys it.
    pub(crate) async fn command(&mut self, args: &[&[u8]]) -> Result<Value, Wire> {
        let bytes = resp::encode(args);
        self.io.write_all(&bytes).await.map_err(|_| Wire::Io)?;
        self.io.flush().await.map_err(|_| Wire::Io)?;
        self.read_reply().await
    }

    async fn read_reply(&mut self) -> Result<Value, Wire> {
        self.buf.clear();
        let mut chunk = [0u8; MAX_REPLY_BYTES + 1];
        loop {
            match resp::parse(&self.buf) {
                Err(_) => return Err(Wire::Reply),
                Ok(Some((value, used))) => {
                    // A second reply (or any extra byte) would be stale on reuse.
                    if used != self.buf.len() || used > MAX_REPLY_BYTES {
                        return Err(Wire::Reply);
                    }
                    self.buf.clear();
                    return Ok(value);
                }
                Ok(None) if self.buf.len() > MAX_REPLY_BYTES => return Err(Wire::Reply),
                Ok(None) => {}
            }
            let room = MAX_REPLY_BYTES + 1 - self.buf.len();
            let n = self
                .io
                .read(&mut chunk[..room])
                .await
                .map_err(|_| Wire::Io)?;
            if n == 0 {
                return Err(Wire::Io);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}
