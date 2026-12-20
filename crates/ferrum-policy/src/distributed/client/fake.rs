//! Test-only: a scripted RESP2 server behind real TLS, and throwaway PKI generated at test time.
//!
//! The server runs on its own thread and runtime, accepts TLS with a server certificate for
//! [`SERVER_NAME`] signed by [`Pki::ca`], answers `AUTH` for [`USER`]/[`PASSWORD`] and hands every
//! other command to a replaceable handler that returns an [`Action`]. It counts connections,
//! handshakes in progress, commands by name and closes, so tests can prove what was sent.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{Ssl, SslAcceptor, SslMethod, SslVersion};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
};
use openssl::x509::{X509, X509NameBuilder};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_openssl::SslStream;

use crate::distributed::bucket::SCRIPT_SHA1;

pub(super) const SERVER_NAME: &str = "redis.fake.test";
pub(super) const USER: &str = "ferrum-gw";
pub(super) const PASSWORD: &str = "fake-password-0123456789abcdef0123456789";

pub(super) struct Pki {
    pub(super) ca: X509,
    pub(super) other_ca: X509,
    cert: X509,
    key: PKey<Private>,
}

fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn cert(
    cn: &str,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    san: Option<&str>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(issuer.map_or(&name, |(ca, _)| ca.subject_name()))
        .unwrap();
    b.set_pubkey(key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    if issuer.is_none() {
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    } else {
        b.append_extension(BasicConstraints::new().build().unwrap())
            .unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.append_extension(ExtendedKeyUsage::new().server_auth().build().unwrap())
            .unwrap();
    }
    if let Some(san) = san {
        let ext = SubjectAlternativeName::new()
            .dns(san)
            .build(&b.x509v3_context(issuer.map(|(ca, _)| &**ca), None))
            .unwrap();
        b.append_extension(ext).unwrap();
    }
    let signer = issuer.map_or(key, |(_, k)| k);
    b.sign(signer, MessageDigest::sha256()).unwrap();
    b.build()
}

/// One CA with a server certificate for [`SERVER_NAME`], plus an unrelated CA.
pub(super) fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let ca_key = ec_key();
        let ca = cert("rl03 fake CA", &ca_key, None, None);
        let key = ec_key();
        let cert = cert(SERVER_NAME, &key, Some((&ca, &ca_key)), Some(SERVER_NAME));
        let other_ca = cert_self_signed("rl03 unrelated CA");
        Pki {
            ca,
            other_ca,
            cert,
            key,
        }
    })
}

fn cert_self_signed(cn: &str) -> X509 {
    cert(cn, &ec_key(), None, None)
}

/// What the server does with one command.
#[derive(Clone, Debug)]
pub(super) enum Action {
    /// Write these bytes.
    Reply(Vec<u8>),
    /// Wait, then write these bytes.
    After(Duration, Vec<u8>),
    /// Close the connection without replying.
    Close,
    /// Never reply; close when the client does.
    Hang,
}

/// One received command.
#[derive(Clone, Debug)]
pub(super) struct Command {
    pub(super) conn: u64,
    pub(super) args: Vec<Vec<u8>>,
}

impl Command {
    pub(super) fn name(&self) -> String {
        String::from_utf8_lossy(&self.args[0]).to_ascii_uppercase()
    }

    /// `KEYS[1]` of an `EVALSHA`.
    pub(super) fn key(&self) -> &[u8] {
        self.args.get(3).map_or(&[][..], Vec::as_slice)
    }
}

pub(super) type Handler = Arc<dyn Fn(&Command) -> Action + Send + Sync>;

/// Counters of the fake server.
#[derive(Debug, Default)]
pub(super) struct FakeStats {
    pub(super) accepted: AtomicUsize,
    pub(super) handshaking: AtomicUsize,
    pub(super) peak_handshaking: AtomicUsize,
    pub(super) handshake_failed: AtomicUsize,
    pub(super) open: AtomicUsize,
    pub(super) closed: AtomicUsize,
    pub(super) auth_ok: AtomicUsize,
    pub(super) auth_failed: AtomicUsize,
    pub(super) evalsha: AtomicUsize,
    pub(super) script_load: AtomicUsize,
    pub(super) in_progress: AtomicUsize,
    pub(super) peak_in_progress: AtomicUsize,
}

impl FakeStats {
    pub(super) fn get(counter: &AtomicUsize) -> usize {
        counter.load(Ordering::SeqCst)
    }
}

fn raise_peak(peak: &AtomicUsize, now: usize) {
    peak.fetch_max(now, Ordering::SeqCst);
}

/// Server options.
#[derive(Clone, Debug, Default)]
pub(super) struct Options {
    /// Sleep this long after accepting TCP, before the TLS handshake.
    pub(super) handshake_delay: Duration,
    /// Highest TLS version offered.
    pub(super) max_tls: Option<SslVersion>,
}

pub(super) struct FakeServer {
    pub(super) addr: SocketAddr,
    pub(super) stats: Arc<FakeStats>,
    handler: Arc<Mutex<Handler>>,
    commands: Arc<Mutex<Vec<(u64, String)>>>,
    kill: Arc<AtomicU64>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// `*6` of integers, the script reply shape.
pub(super) fn reply(values: [i64; 6]) -> Vec<u8> {
    let mut out = b"*6\r\n".to_vec();
    for v in values {
        out.extend_from_slice(format!(":{v}\r\n").as_bytes());
    }
    out
}

/// An allowed decision (`ok`, 7 tokens left, generation 1).
pub(super) fn allowed() -> Vec<u8> {
    reply([0, 1, 7_000_000, 0, 1_797_669_313_934_364, 1])
}

/// A denial with `retry_after_us`.
pub(super) fn denied(retry_after_us: i64) -> Vec<u8> {
    reply([0, 0, 0, retry_after_us, 1_797_669_313_934_364, 1])
}

/// Allows every check.
pub(super) fn allow_all() -> Handler {
    Arc::new(|_| Action::Reply(allowed()))
}

impl FakeServer {
    pub(super) fn start(handler: Handler) -> Self {
        Self::with_options(handler, Options::default())
    }

    pub(super) fn with_options(handler: Handler, options: Options) -> Self {
        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let (stop, stop_rx) = oneshot::channel();
        let stats = Arc::new(FakeStats::default());
        let handler = Arc::new(Mutex::new(handler));
        let commands = Arc::new(Mutex::new(Vec::new()));
        let kill = Arc::new(AtomicU64::new(0));
        let thread = {
            let (stats, handler, commands, kill) = (
                Arc::clone(&stats),
                Arc::clone(&handler),
                Arc::clone(&commands),
                Arc::clone(&kill),
            );
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    addr_tx.send(listener.local_addr().unwrap()).unwrap();
                    let pki = pki();
                    let mut acceptor =
                        SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
                    acceptor.set_private_key(&pki.key).unwrap();
                    acceptor.set_certificate(&pki.cert).unwrap();
                    if let Some(max) = options.max_tls {
                        acceptor.set_min_proto_version(None).unwrap();
                        acceptor.set_max_proto_version(Some(max)).unwrap();
                        acceptor.set_security_level(0);
                        acceptor.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
                    }
                    let acceptor = Arc::new(acceptor.build());
                    let accept = async {
                        let mut next = 0u64;
                        loop {
                            let Ok((tcp, _)) = listener.accept().await else {
                                continue;
                            };
                            next += 1;
                            stats.accepted.fetch_add(1, Ordering::SeqCst);
                            tokio::spawn(serve(
                                next,
                                tcp,
                                Arc::clone(&acceptor),
                                options.clone(),
                                Arc::clone(&stats),
                                Arc::clone(&handler),
                                Arc::clone(&commands),
                                Arc::clone(&kill),
                            ));
                        }
                    };
                    tokio::select! {
                        () = accept => {}
                        _ = stop_rx => {}
                    }
                });
            })
        };
        Self {
            addr: addr_rx.recv().unwrap(),
            stats,
            handler,
            commands,
            kill,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub(super) fn set_handler(&self, handler: Handler) {
        *self.handler.lock().unwrap() = handler;
    }

    /// `(connection, command name)` in arrival order (`AUTH` excluded).
    pub(super) fn commands(&self) -> Vec<(u64, String)> {
        self.commands.lock().unwrap().clone()
    }

    pub(super) fn count(&self, name: &str) -> usize {
        self.commands().iter().filter(|(_, n)| n == name).count()
    }

    /// Close every open connection from the server side (an idle-timeout or restart).
    pub(super) fn disconnect_all(&self) {
        self.kill.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    id: u64,
    tcp: tokio::net::TcpStream,
    acceptor: Arc<SslAcceptor>,
    options: Options,
    stats: Arc<FakeStats>,
    handler: Arc<Mutex<Handler>>,
    commands: Arc<Mutex<Vec<(u64, String)>>>,
    kill: Arc<AtomicU64>,
) {
    let generation = kill.load(Ordering::SeqCst);
    let now = stats.handshaking.fetch_add(1, Ordering::SeqCst) + 1;
    raise_peak(&stats.peak_handshaking, now);
    if !options.handshake_delay.is_zero() {
        tokio::time::sleep(options.handshake_delay).await;
    }
    let ssl = Ssl::new(acceptor.context()).unwrap();
    let mut stream = SslStream::new(ssl, tcp).unwrap();
    let handshake = Pin::new(&mut stream).accept().await;
    stats.handshaking.fetch_sub(1, Ordering::SeqCst);
    if handshake.is_err() {
        stats.handshake_failed.fetch_add(1, Ordering::SeqCst);
        return;
    }
    stats.open.fetch_add(1, Ordering::SeqCst);
    let mut io = BufReader::new(stream);
    let killed = AtomicBool::new(false);
    loop {
        let read = tokio::select! {
            r = read_command(&mut io) => r,
            () = wait_kill(&kill, generation) => { killed.store(true, Ordering::SeqCst); None }
        };
        let Some(args) = read else { break };
        let command = Command { conn: id, args };
        let name = command.name();
        if name == "AUTH" {
            let ok = command.args.len() == 3
                && command.args[1] == USER.as_bytes()
                && command.args[2] == PASSWORD.as_bytes();
            let (counter, out) = if ok {
                (&stats.auth_ok, &b"+OK\r\n"[..])
            } else {
                (
                    &stats.auth_failed,
                    &b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"[..],
                )
            };
            counter.fetch_add(1, Ordering::SeqCst);
            if io.get_mut().write_all(out).await.is_err() {
                break;
            }
            continue;
        }
        commands.lock().unwrap().push((id, name.clone()));
        match name.as_str() {
            "EVALSHA" => stats.evalsha.fetch_add(1, Ordering::SeqCst),
            "SCRIPT" => stats.script_load.fetch_add(1, Ordering::SeqCst),
            _ => 0,
        };
        let action = if name == "SCRIPT" {
            Action::Reply(format!("$40\r\n{SCRIPT_SHA1}\r\n").into_bytes())
        } else {
            let handler = Arc::clone(&*handler.lock().unwrap());
            handler(&command)
        };
        let now = stats.in_progress.fetch_add(1, Ordering::SeqCst) + 1;
        raise_peak(&stats.peak_in_progress, now);
        let keep = match action {
            Action::Reply(bytes) => io.get_mut().write_all(&bytes).await.is_ok(),
            Action::After(delay, bytes) => {
                tokio::select! {
                    () = tokio::time::sleep(delay) => io.get_mut().write_all(&bytes).await.is_ok(),
                    () = wait_eof(&mut io) => false,
                }
            }
            Action::Close => false,
            Action::Hang => {
                wait_eof(&mut io).await;
                false
            }
        };
        stats.in_progress.fetch_sub(1, Ordering::SeqCst);
        if !keep {
            break;
        }
    }
    let _ = io.get_mut().shutdown().await;
    stats.open.fetch_sub(1, Ordering::SeqCst);
    stats.closed.fetch_add(1, Ordering::SeqCst);
}

async fn wait_kill(kill: &AtomicU64, generation: u64) {
    while kill.load(Ordering::SeqCst) == generation {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Resolves when the client closes (or sends anything: the client never pipelines).
async fn wait_eof<S: tokio::io::AsyncRead + Unpin>(io: &mut S) {
    let mut byte = [0u8; 1];
    let _ = io.read(&mut byte).await;
}

async fn read_line<S: tokio::io::AsyncBufRead + Unpin>(io: &mut S) -> Option<Vec<u8>> {
    let mut line = Vec::new();
    let n = io.read_until(b'\n', &mut line).await.ok()?;
    if n == 0 || !line.ends_with(b"\r\n") {
        return None;
    }
    line.truncate(line.len() - 2);
    Some(line)
}

async fn read_command<S: tokio::io::AsyncBufRead + Unpin>(io: &mut S) -> Option<Vec<Vec<u8>>> {
    let header = read_line(io).await?;
    let count: usize = std::str::from_utf8(header.strip_prefix(b"*")?)
        .ok()?
        .parse()
        .ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let len_line = read_line(io).await?;
        let len: usize = std::str::from_utf8(len_line.strip_prefix(b"$")?)
            .ok()?
            .parse()
            .ok()?;
        let mut arg = vec![0u8; len + 2];
        io.read_exact(&mut arg).await.ok()?;
        arg.truncate(len);
        args.push(arg);
    }
    Some(args)
}
