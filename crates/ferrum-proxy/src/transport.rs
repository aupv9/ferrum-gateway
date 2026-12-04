use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use ferrum_config::TlsAssets;
use ferrum_model::ListenerTls;
use pingora::{
    apps::ServerApp,
    protocols::{Stream, l4::stream::Stream as TcpStream, tls},
    server::{ListenFds, ShutdownWatch},
    services::{ServiceReadyNotifier, ServiceWithDependents, listening::Service},
    tls::ssl::{AlpnError, SslAcceptor, SslMethod, select_next_proto},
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
};

/// Build the listener TLS acceptor from the chain and key that config validation parsed
/// from its single bounded read; the files are not opened again.
pub(crate) fn tls_acceptor(
    assets: &TlsAssets,
    listener: &str,
    _settings: &ListenerTls,
) -> Result<SslAcceptor, SetupError> {
    let (chain, key) = assets
        .listener(listener)
        .ok_or_else(|| format!("listener {listener} has no validated TLS assets"))?;
    let key = key.clone();
    let chain = chain.clone();
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    let mut chain = chain.into_iter();
    let leaf = chain.next().expect("validated chain contains a leaf");
    builder.set_certificate(&leaf)?;
    for intermediate in chain {
        builder.add_extra_chain_cert(intermediate)?;
    }
    builder.set_private_key(&key)?;
    builder.check_private_key()?;
    builder.set_alpn_select_callback(|_, protocols| {
        select_next_proto(b"\x02h2\x08http/1.1", protocols).ok_or(AlpnError::NOACK)
    });
    Ok(builder.build())
}

pub(crate) struct BoundListener<A> {
    name: String,
    local: SocketAddr,
    listener: Option<std::net::TcpListener>,
    application: Arc<A>,
    tls: Option<Arc<SslAcceptor>>,
    connections: Arc<Semaphore>,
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
        connections: Arc<Semaphore>,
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
            connections,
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
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopping| *stopping) => break,
                () = wait_for_drain(&mut self.drain) => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((tcp, peer)) = accepted else {
                sleep(Duration::from_millis(50)).await;
                continue;
            };
            // Admission before any per-connection work (TLS handshake, header parsing).
            let Ok(permit) = self.connections.clone().try_acquire_owned() else {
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
                let stream = TcpStream::from(tcp);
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
