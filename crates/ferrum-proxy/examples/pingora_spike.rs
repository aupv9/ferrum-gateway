//! F-002 loopback-only reverse proxy for protocol qualification.

use std::{env, error::Error, net::SocketAddr, time::Duration};

use async_trait::async_trait;
use pingora::{
    Result,
    listeners::tls::TlsSettings,
    proxy::{ProxyHttp, Session, http_proxy_service},
    server::{Server, configuration::ServerConf},
    upstreams::peer::HttpPeer,
};

struct EchoProxy {
    upstream: SocketAddr,
    tls_name: Option<String>,
}

#[async_trait]
impl ProxyHttp for EchoProxy {
    type CTX = ();

    fn new_ctx(&self) -> Self::CTX {}

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let mut peer = HttpPeer::new(
            self.upstream,
            self.tls_name.is_some(),
            self.tls_name.clone().unwrap_or_default(),
        );
        peer.options.set_http_version(1, 1);
        peer.options.connection_timeout = Some(Duration::from_secs(2));
        peer.options.read_timeout = Some(Duration::from_secs(5));
        Ok(Box::new(peer))
    }
}

fn loopback_address(value: &str) -> Result<SocketAddr, Box<dyn Error>> {
    let address: SocketAddr = value.parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(
            format!("expected a loopback socket with a nonzero port, got {address}").into(),
        );
    }
    Ok(address)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [http, https, upstream, cert, key, tls_args @ ..] = args.as_slice() else {
        return Err("usage: pingora_spike HTTP_LISTEN HTTPS_LISTEN UPSTREAM CERT KEY [UPSTREAM_CA UPSTREAM_TLS_NAME]".into());
    };
    let (ca_file, tls_name) = match tls_args {
        [] => (None, None),
        [ca, name] if !name.is_empty() => (Some(ca.clone()), Some(name.clone())),
        _ => return Err("upstream TLS requires both a CA file and a TLS hostname".into()),
    };

    let http = loopback_address(http)?;
    let https = loopback_address(https)?;
    let upstream = loopback_address(upstream)?;
    if http == https || http == upstream || https == upstream {
        return Err("listener and upstream addresses must be distinct".into());
    }

    let mut tls = TlsSettings::intermediate(cert, key)?;
    tls.enable_h2();
    let config = ServerConf {
        ca_file,
        ..ServerConf::default()
    };
    let mut server = Server::new_with_opt_and_conf(None, config);
    server.bootstrap();

    let mut proxy = http_proxy_service(&server.configuration, EchoProxy { upstream, tls_name });
    proxy.add_tcp(&http.to_string());
    proxy.add_tls_with_settings(&https.to_string(), None, tls);
    server.add_service(proxy);
    server.run_forever();
}
