use std::{future::pending, net::SocketAddr, os::fd::AsRawFd, sync::Arc, time::Duration};

use async_trait::async_trait;
use pingora::{
    apps::ServerApp,
    protocols::{GetSocketDigest, SocketDigest, Stream, l4::stream::Stream as TcpStream, tls},
    server::{ListenFds, ShutdownWatch},
    services::{ServiceReadyNotifier, ServiceWithDependents, listening::Service},
    tls::ssl::SslAcceptor,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::{sleep, timeout},
};

use crate::{
    SetupError,
    budget::{ConnState, Counters, Options, Readiness, Registry, monitor},
    killable::{KillSwitch, Killable},
    tenant_listener::ListenerAdmission,
};

pub(crate) struct BoundListener<A> {
    name: String,
    local: SocketAddr,
    listener: Option<std::net::TcpListener>,
    application: Arc<A>,
    tls: Option<Arc<SslAcceptor>>,
    admission: ListenerAdmission,
    drain: Option<watch::Receiver<bool>>,
    guards: Option<Guards>,
}

/// Per-listener connection budget plumbing for listeners that serve proxied requests.
#[derive(Clone)]
pub(crate) struct Guards {
    pub registry: Arc<Registry>,
    pub counters: Arc<Counters>,
    pub options: Options,
    pub readiness: Arc<Readiness>,
    pub handshakes: Arc<Semaphore>,
}

impl<A> BoundListener<A> {
    pub(crate) fn bind(
        name: String,
        local: SocketAddr,
        application: A,
        tls: Option<SslAcceptor>,
        admission: ListenerAdmission,
        drain: Option<watch::Receiver<bool>>,
        guards: Option<Guards>,
    ) -> Result<Self, SetupError> {
        let listener =
            bind_socket(local).map_err(|error| format!("listener {name} at {local}: {error}"))?;
        Ok(Self {
            name,
            local,
            listener: Some(listener),
            application: Arc::new(application),
            tls: tls.map(Arc::new),
            admission,
            drain,
            guards,
        })
    }
}

fn bind_socket(local: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let socket = Socket::new(
        Domain::for_address(local),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    if local.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&local.into())?;
    socket.listen(1024)?;
    Ok(socket.into())
}

/// First and longest pause after a failed `accept()`.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_millis(250);

async fn wait_for_drain(drain: &mut Option<watch::Receiver<bool>>) {
    if let Some(drain) = drain {
        let _ = drain.wait_for(|stopping| *stopping).await;
    } else {
        pending().await
    }
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> ServiceWithDependents for BoundListener<A> {
    async fn start_service(
        &mut self,
        _fds: Option<ListenFds>,
        mut shutdown: ShutdownWatch,
        _listeners_per_fd: usize,
        ready: ServiceReadyNotifier,
    ) {
        let listener = self.listener.take().expect("listener is started once");
        let listener = match TcpListener::from_std(listener) {
            Ok(listener) => listener,
            Err(error) => {
                // A required listener that cannot accept must fail startup, never report ready.
                eprintln!("listener {} at {}: {error}", self.name, self.local);
                std::process::exit(1);
            }
        };
        ready.notify_ready();
        if let Some(guards) = &self.guards {
            guards.readiness.listener_started();
        }
        let mut backoff = ACCEPT_BACKOFF_MIN;
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopping| *stopping) => break,
                () = wait_for_drain(&mut self.drain) => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((tcp, peer)) = accepted else {
                // EMFILE/ENFILE/ENOBUFS and friends: the pending connection stays in the kernel
                // backlog, so back off (doubling, capped) instead of spinning, and keep serving
                // the connections already accepted (F-034).
                if let Some(guards) = &self.guards {
                    Counters::bump(&guards.counters.accept_errors);
                }
                sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
                continue;
            };
            backoff = ACCEPT_BACKOFF_MIN;
            // Admission before any per-connection work (TLS handshake, header parsing).
            let Ok(permit) = self.admission.try_admit() else {
                if let Some(guards) = &self.guards {
                    Counters::bump(&guards.counters.connections_rejected);
                }
                continue;
            };
            let tls = self.tls.clone();
            let application = self.application.clone();
            let shutdown = shutdown.clone();
            let guards = self.guards.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tcp.set_nodelay(true);
                let switch = Arc::new(KillSwitch::default());
                let state = Arc::new(ConnState::new(switch.clone()));
                let mut monitor_task = None;
                if let Some(guards) = &guards {
                    guards.registry.insert(peer, state.clone());
                    monitor_task = Some(tokio::spawn(monitor(
                        state.clone(),
                        guards.options,
                        guards.counters.clone(),
                    )));
                }
                let mut l4 = TcpStream::from(tcp);
                // The accept loop is ours, so record the peer the way Pingora's own listener
                // does; without it `Session::client_addr()` is None and per-connection
                // accounting and per-client policy never see the connection (F-031).
                let digest = SocketDigest::from_raw_fd(l4.as_raw_fd());
                let _ = digest.peer_addr.set(Some(peer.into()));
                l4.set_socket_digest(digest);
                // Budgeted listeners interrupt stalled I/O through the wrapper's kill switch.
                let stream = Killable::new(l4, switch);
                let handshake_timeout = guards.as_ref().map_or(Duration::from_secs(5), |guards| {
                    guards.options.handshake_timeout
                });
                let stream: Option<Stream> = if let Some(tls) = tls {
                    let handshake = async {
                        // The slot wait counts against the same budget as the handshake.
                        let _slot = match guards.as_ref() {
                            Some(guards) => guards.handshakes.clone().acquire_owned().await.ok(),
                            None => None,
                        };
                        tls::server::handshake(&tls, stream).await
                    };
                    match timeout(handshake_timeout, handshake).await {
                        Ok(Ok(secured)) => Some(Box::new(secured)),
                        _ => {
                            if let Some(guards) = &guards {
                                Counters::bump(&guards.counters.handshake_failures);
                            }
                            None
                        }
                    }
                } else {
                    Some(Box::new(stream))
                };
                if let Some(stream) = stream {
                    Service::<A>::handle_event(stream, application, shutdown).await;
                }
                if let Some(task) = monitor_task {
                    task.abort();
                }
                if let Some(guards) = &guards {
                    guards.registry.remove(&peer);
                }
            });
        }
        drop(listener);
        self.application.cleanup().await;
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(vec![self.local.to_string()])
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdStream,
        sync::Mutex,
    };

    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{SslConnector, SslMethod, SslVerifyMode},
        x509::{X509, X509NameBuilder},
    };
    use tokio::sync::oneshot;

    use super::*;

    /// Records the peer address that Pingora's socket digest reports for each connection.
    struct Probe {
        seen: Mutex<Option<oneshot::Sender<Option<SocketAddr>>>>,
    }

    #[async_trait]
    impl ServerApp for Probe {
        async fn process_new(
            self: &Arc<Self>,
            mut session: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            let peer = session
                .get_socket_digest()
                .and_then(|digest| digest.peer_addr().cloned())
                .and_then(|addr| addr.as_inet().copied());
            if let Some(sender) = self.seen.lock().ok().and_then(|mut slot| slot.take()) {
                let _ = sender.send(peer);
            }
            let mut byte = [0_u8; 1];
            let _ = tokio::io::AsyncReadExt::read(&mut session, &mut byte).await;
            None
        }
    }

    fn self_signed() -> SslAcceptor {
        let key = PKey::from_rsa(Rsa::generate(2048).expect("rsa")).expect("pkey");
        let mut name = X509NameBuilder::new().expect("name");
        name.append_entry_by_text("CN", "localhost").expect("cn");
        let name = name.build();
        let mut builder = X509::builder().expect("x509");
        builder.set_version(2).expect("version");
        let serial = BigNum::from_u32(1)
            .and_then(|n| n.to_asn1_integer())
            .expect("serial");
        builder.set_serial_number(&serial).expect("serial");
        builder.set_subject_name(&name).expect("subject");
        builder.set_issuer_name(&name).expect("issuer");
        builder.set_pubkey(&key).expect("pubkey");
        builder
            .set_not_before(&Asn1Time::days_from_now(0).expect("t"))
            .expect("nb");
        builder
            .set_not_after(&Asn1Time::days_from_now(1).expect("t"))
            .expect("na");
        builder.sign(&key, MessageDigest::sha256()).expect("sign");
        let cert = builder.build();
        let mut acceptor =
            SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).expect("acceptor");
        acceptor.set_private_key(&key).expect("key");
        acceptor.set_certificate(&cert).expect("cert");
        acceptor.build()
    }

    async fn peer_seen_by_application(
        tls: Option<SslAcceptor>,
    ) -> (Option<SocketAddr>, SocketAddr) {
        let (sender, receiver) = oneshot::channel();
        let app = Probe {
            seen: Mutex::new(Some(sender)),
        };
        let admission = ListenerAdmission::global_only(Arc::new(Semaphore::new(8)));
        let local: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let mut bound = BoundListener::bind("f031".into(), local, app, tls, admission, None, None)
            .expect("bind");
        let tls_on = bound.tls.is_some();
        let addr = bound
            .listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .expect("local addr");
        let (stop, shutdown) = watch::channel(false);
        let (ready_tx, _ready_rx) = watch::channel(false);
        let service = tokio::spawn(async move {
            bound
                .start_service(None, shutdown, 1, ServiceReadyNotifier::new(ready_tx))
                .await;
        });
        let client = tokio::task::spawn_blocking(move || {
            let tcp = StdStream::connect(addr).expect("connect");
            let local = tcp.local_addr().expect("client addr");
            if tls_on {
                let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
                connector.set_verify(SslVerifyMode::NONE);
                let mut secured = connector
                    .build()
                    .connect("localhost", tcp)
                    .expect("handshake");
                secured.write_all(b"x").expect("write");
                let _ = secured.read(&mut [0_u8; 1]);
            } else {
                let mut tcp = tcp;
                tcp.write_all(b"x").expect("write");
                let _ = tcp.read(&mut [0_u8; 1]);
            }
            local
        });
        let peer = tokio::time::timeout(Duration::from_secs(5), receiver)
            .await
            .expect("application saw the connection")
            .expect("probe reported");
        let client_local = client.await.expect("client");
        let _ = stop.send(true);
        service.abort();
        (peer, client_local)
    }

    #[tokio::test]
    async fn f031_plain_accept_records_peer_in_socket_digest() {
        let (peer, client) = peer_seen_by_application(None).await;
        assert_eq!(peer, Some(client), "plain listener lost the client address");
    }

    #[tokio::test]
    async fn f031_tls_accept_records_peer_in_socket_digest() {
        let (peer, client) = peer_seen_by_application(Some(self_signed())).await;
        assert_eq!(peer, Some(client), "TLS listener lost the client address");
    }

    // ---- F-040: one descriptor per client connection, kill still interrupts I/O ----

    #[derive(Clone, Copy)]
    enum Block {
        Read,
        Peek,
        Write,
    }

    /// Blocks in a read (the client never sends) or a write (the client never reads) until the
    /// connection is killed, then reports the I/O error it saw.
    struct Blocker {
        mode: Block,
        outcome: Mutex<Option<oneshot::Sender<std::io::Result<()>>>>,
    }

    #[async_trait]
    impl ServerApp for Blocker {
        async fn process_new(
            self: &Arc<Self>,
            mut session: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            let result = match self.mode {
                Block::Read => {
                    let mut byte = [0_u8; 1];
                    tokio::io::AsyncReadExt::read(&mut session, &mut byte)
                        .await
                        .map(|_| ())
                }
                Block::Peek => {
                    // The cleartext HTTP/2 preface probe Pingora runs before the first read.
                    let mut preface = [0_u8; 24];
                    pingora::protocols::Peek::try_peek(&mut *session, &mut preface)
                        .await
                        .map(|_| ())
                }
                Block::Write => {
                    let chunk = vec![7_u8; 64 * 1024];
                    loop {
                        if let Err(error) =
                            tokio::io::AsyncWriteExt::write_all(&mut session, &chunk).await
                        {
                            break Err(error);
                        }
                    }
                }
            };
            if let Some(sender) = self.outcome.lock().ok().and_then(|mut slot| slot.take()) {
                let _ = sender.send(result);
            }
            None
        }
    }

    struct Served {
        addr: SocketAddr,
        registry: Arc<Registry>,
        counters: Arc<Counters>,
        outcome: oneshot::Receiver<std::io::Result<()>>,
        stop: watch::Sender<bool>,
    }

    fn serve_blocker(mode: Block, tls: Option<SslAcceptor>, options: Options) -> Served {
        let (sender, outcome) = oneshot::channel();
        let app = Blocker {
            mode,
            outcome: Mutex::new(Some(sender)),
        };
        let registry = Arc::new(Registry::default());
        let counters = Arc::new(Counters::default());
        let guards = Guards {
            registry: registry.clone(),
            counters: counters.clone(),
            options,
            readiness: Arc::new(Readiness::new(1)),
            handshakes: Arc::new(Semaphore::new(8)),
        };
        let admission = ListenerAdmission::global_only(Arc::new(Semaphore::new(512)));
        let local: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let mut bound = BoundListener::bind(
            "f040".into(),
            local,
            app,
            tls,
            admission,
            None,
            Some(guards),
        )
        .expect("bind");
        let addr = bound
            .listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .expect("local addr");
        let (stop, shutdown) = watch::channel(false);
        let (ready_tx, _ready_rx) = watch::channel(false);
        tokio::spawn(async move {
            bound
                .start_service(None, shutdown, 1, ServiceReadyNotifier::new(ready_tx))
                .await;
        });
        Served {
            addr,
            registry,
            counters,
            outcome,
            stop,
        }
    }

    /// Connect a client that completes the TLS handshake when asked and then goes silent.
    fn silent_client(addr: SocketAddr, tls: bool) -> StdStream {
        let tcp = StdStream::connect(addr).expect("connect");
        if !tls {
            return tcp;
        }
        let mut connector = SslConnector::builder(SslMethod::tls()).expect("connector");
        connector.set_verify(SslVerifyMode::NONE);
        let secured = connector
            .build()
            .connect("localhost", tcp)
            .expect("handshake");
        secured.get_ref().try_clone().expect("clone for the test")
    }

    async fn kill_interrupts(mode: Block, tls: bool) {
        let served = serve_blocker(
            mode,
            tls.then(self_signed),
            Options {
                // Out of reach: only the explicit kill below can end the connection.
                header_timeout: Duration::from_secs(60),
                keepalive_timeout: Duration::from_secs(60),
                ..Options::default()
            },
        );
        let addr = served.addr;
        let client = tokio::task::spawn_blocking(move || silent_client(addr, tls))
            .await
            .expect("client");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut outcome = served.outcome;
        assert!(
            outcome.try_recv().is_err(),
            "the I/O must still be blocked before the kill"
        );
        let state = {
            let mut found = None;
            for _ in 0..50 {
                found = served
                    .registry
                    .get(&client.local_addr().expect("client addr"));
                if found.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            found.expect("connection registered")
        };
        state.kill();
        let result = tokio::time::timeout(Duration::from_secs(2), outcome)
            .await
            .expect("kill completes the blocked I/O promptly")
            .expect("reported");
        assert!(result.is_err(), "the interrupted I/O must fail");
        let _ = served.stop.send(true);
        drop(client);
    }

    #[tokio::test]
    async fn f040_kill_interrupts_blocked_read_plain() {
        kill_interrupts(Block::Read, false).await;
    }

    #[tokio::test]
    async fn f040_kill_interrupts_blocked_h2c_preface_peek_plain() {
        kill_interrupts(Block::Peek, false).await;
    }

    #[tokio::test]
    async fn f040_kill_interrupts_blocked_read_tls() {
        kill_interrupts(Block::Read, true).await;
    }

    #[tokio::test]
    async fn f040_kill_interrupts_blocked_write_plain() {
        kill_interrupts(Block::Write, false).await;
    }

    #[tokio::test]
    async fn f040_kill_interrupts_blocked_write_tls() {
        kill_interrupts(Block::Write, true).await;
    }

    async fn header_timeout_closes_silent_peer(tls: bool) {
        let served = serve_blocker(
            Block::Read,
            tls.then(self_signed),
            Options {
                header_timeout: Duration::from_millis(150),
                ..Options::default()
            },
        );
        let addr = served.addr;
        let started = std::time::Instant::now();
        let eof = tokio::task::spawn_blocking(move || {
            let mut client = silent_client(addr, tls);
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .expect("timeout");
            // TLS 1.3 session tickets arrive first; drain until the close.
            let mut buffer = [0_u8; 512];
            loop {
                match client.read(&mut buffer) {
                    Ok(n) if n > 0 => {}
                    other => break other,
                }
            }
        })
        .await
        .expect("client");
        // The peer sees the close (EOF, a TLS alert or a reset), not its own read timeout.
        assert!(
            eof.is_ok()
                || matches!(&eof, Err(e) if e.kind() != std::io::ErrorKind::WouldBlock
                && e.kind() != std::io::ErrorKind::TimedOut),
            "{eof:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(
            served
                .counters
                .header_timeouts
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        let _ = served.stop.send(true);
    }

    #[tokio::test]
    async fn f040_header_timeout_still_closes_silent_connection_plain() {
        header_timeout_closes_silent_peer(false).await;
    }

    #[tokio::test]
    async fn f040_header_timeout_still_closes_silent_connection_tls() {
        header_timeout_closes_silent_peer(true).await;
    }

    fn open_descriptors() -> usize {
        std::fs::read_dir("/dev/fd").map_or(0, |dir| dir.count())
    }

    #[tokio::test]
    async fn f040_one_descriptor_per_client_connection() {
        const N: usize = 200;
        let served = serve_blocker(
            Block::Read,
            None,
            Options {
                header_timeout: Duration::from_secs(60),
                ..Options::default()
            },
        );
        let addr = served.addr;
        let before = open_descriptors();
        // Client sockets live in this same process, so each connection costs one client
        // descriptor and (one with F-040, two before) server descriptors.
        let clients = tokio::task::spawn_blocking(move || {
            (0..N)
                .map(|_| StdStream::connect(addr).expect("connect"))
                .collect::<Vec<_>>()
        })
        .await
        .expect("clients");
        for _ in 0..100 {
            if served.registry.len() >= N {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(served.registry.len() >= N, "all connections admitted");
        let used = open_descriptors().saturating_sub(before);
        let per_connection = used as f64 / N as f64;
        // 2.0 = client + server socket. The old killer clone made it 3.0.
        assert!(
            per_connection < 2.5,
            "{per_connection:.2} descriptors per connection (client + server side)"
        );
        drop(clients);
        let _ = served.stop.send(true);
    }
}
