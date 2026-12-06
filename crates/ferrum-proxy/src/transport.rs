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
                // Keep a std clone so deadlines can close the socket under a stalled peer.
                let killer = tcp
                    .into_std()
                    .and_then(|std| std.try_clone().map(|killer| (std, killer)));
                let Ok((std, killer)) = killer else {
                    // dup() ran out of descriptors: the socket closes here, counted like an
                    // accept failure instead of vanishing (F-034).
                    if let Some(guards) = &guards {
                        Counters::bump(&guards.counters.accept_errors);
                    }
                    return;
                };
                let Ok(tcp) = tokio::net::TcpStream::from_std(std) else {
                    return;
                };
                let state = Arc::new(ConnState::new(killer));
                let mut monitor_task = None;
                if let Some(guards) = &guards {
                    guards.registry.insert(peer, state.clone());
                    monitor_task = Some(tokio::spawn(monitor(
                        state.clone(),
                        guards.options,
                        guards.counters.clone(),
                    )));
                }
                let mut stream = TcpStream::from(tcp);
                // The accept loop is ours, so record the peer the way Pingora's own listener
                // does; without it `Session::client_addr()` is None and per-connection
                // accounting and per-client policy never see the connection (F-031).
                let digest = SocketDigest::from_raw_fd(stream.as_raw_fd());
                let _ = digest.peer_addr.set(Some(peer.into()));
                stream.set_socket_digest(digest);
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
}
