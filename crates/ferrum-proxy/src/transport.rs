use std::{future::pending, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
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

use crate::SetupError;

pub(crate) fn tls_acceptor(settings: &ListenerTls, field: &str) -> Result<SslAcceptor, SetupError> {
    let (chain, key) = ferrum_config::read_listener_credentials(settings, field)?;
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
}

impl<A> BoundListener<A> {
    pub(crate) fn bind(
        name: String,
        local: SocketAddr,
        application: A,
        tls: Option<SslAcceptor>,
        connections: Arc<Semaphore>,
        drain: Option<watch::Receiver<bool>>,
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
        let listener = TcpListener::from_std(listener).expect("socket is nonblocking");
        ready.notify_ready();
        loop {
            let accepted = tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopping| *stopping) => break,
                () = wait_for_drain(&mut self.drain) => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((tcp, _)) = accepted else {
                sleep(Duration::from_millis(50)).await;
                continue;
            };
            let Ok(permit) = self.connections.clone().try_acquire_owned() else {
                continue;
            };
            let tls = self.tls.clone();
            let application = self.application.clone();
            let shutdown = shutdown.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tcp.set_nodelay(true);
                let stream = TcpStream::from(tcp);
                let stream: Stream = if let Some(tls) = tls {
                    let Ok(Ok(secured)) =
                        timeout(Duration::from_secs(5), tls::server::handshake(&tls, stream)).await
                    else {
                        return;
                    };
                    Box::new(secured)
                } else {
                    Box::new(stream)
                };
                Service::<A>::handle_event(stream, application, shutdown).await;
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
