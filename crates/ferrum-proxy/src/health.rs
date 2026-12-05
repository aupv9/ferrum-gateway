use std::{
    cmp::Reverse,
    collections::{BinaryHeap, hash_map::RandomState},
    future::pending,
    hash::BuildHasher,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};

use async_trait::async_trait;
use ferrum_upstream::WeightedPool;
use pingora::{
    Error, InternalError, Result, connectors::http::Connector, http::RequestHeader,
    server::ShutdownWatch, services::background::BackgroundService, upstreams::peer::HttpPeer,
};
use tokio::{
    sync::watch,
    task::JoinSet,
    time::{Instant, sleep_until, timeout},
};

const MAX_PARALLEL_PROBES: usize = 32;

pub(crate) struct ProbeTarget {
    pool: Arc<WeightedPool>,
    address: SocketAddr,
    peer: HttpPeer,
    path: Arc<str>,
    host: String,
    interval: Duration,
    timeout: Duration,
}

impl ProbeTarget {
    pub(crate) fn new(
        pool: Arc<WeightedPool>,
        address: SocketAddr,
        peer: HttpPeer,
        path: Arc<str>,
        interval: Duration,
        timeout: Duration,
    ) -> Self {
        let host = if peer.is_tls() {
            if address.port() == 443 {
                peer.sni.clone()
            } else {
                format!("{}:{}", peer.sni, address.port())
            }
        } else {
            address.to_string()
        };
        Self {
            pool,
            address,
            peer,
            path,
            host,
            interval,
            timeout,
        }
    }

    #[cfg(test)]
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    async fn probe(&self, connector: &Connector) {
        let passed = timeout(self.timeout, self.request(connector))
            .await
            .is_ok_and(|result| result.unwrap_or(false));
        self.pool.record_active_probe(self.address, passed);
    }

    async fn request(&self, connector: &Connector) -> Result<bool> {
        let mut request = RequestHeader::build("GET", self.path.as_bytes(), Some(2))?;
        request.insert_header("Host", &self.host)?;
        // `Connection` is illegal on h2; the probe connection is not reused either way.
        if !matches!(self.peer.options.alpn, pingora::protocols::ALPN::H2) {
            request.insert_header("Connection", "close")?;
        }
        let (mut session, _) = connector.get_http_session(&self.peer).await?;
        session.write_request_header(Box::new(request)).await?;
        session.finish_request_body().await?;
        loop {
            session.read_response_header().await?;
            let response = session
                .response_header()
                .ok_or_else(|| Error::explain(InternalError, "health check response missing"))?;
            let status = response.status;
            if !status.is_informational() || status.as_u16() == 101 {
                return Ok(status.is_success());
            }
        }
    }
}

pub(crate) struct HealthService {
    targets: watch::Receiver<Arc<[ProbeTarget]>>,
}

impl HealthService {
    pub(crate) fn new(targets: watch::Receiver<Arc<[ProbeTarget]>>) -> Self {
        Self { targets }
    }
}

#[async_trait]
impl BackgroundService for HealthService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut updates = self.targets.clone();
        let connector = Arc::new(Connector::new(None));
        let mut running = JoinSet::new();
        while !*shutdown.borrow() {
            let targets = updates.borrow_and_update().clone();
            let reload = tokio::select! {
                biased;
                _ = shutdown.changed() => false,
                changed = updates.changed() => changed.is_ok(),
                () = schedule_probes(targets, connector.clone(), &mut running) => false,
            };
            running.shutdown().await;
            if !reload {
                return;
            }
        }
    }
}

async fn schedule_probes(
    targets: Arc<[ProbeTarget]>,
    connector: Arc<Connector>,
    running: &mut JoinSet<(usize, Instant)>,
) {
    let jitter_seed = RandomState::new();
    let now = Instant::now();
    let mut schedule: BinaryHeap<Reverse<(Instant, usize)>> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            let spread = (target.interval / 10).min(Duration::from_millis(100));
            Reverse((now + jitter(spread, jitter_seed.hash_one(index)), index))
        })
        .collect();
    let mut sequence = 0u64;
    loop {
        let now = Instant::now();
        while running.len() < MAX_PARALLEL_PROBES
            && let Some(&Reverse((due, index))) = schedule.peek()
            && due <= now
        {
            schedule.pop();
            let targets = targets.clone();
            let connector = connector.clone();
            running.spawn(async move {
                let start = Instant::now();
                targets[index].probe(&connector).await;
                (index, start)
            });
        }

        let next_due = if running.len() < MAX_PARALLEL_PROBES {
            schedule.peek().map(|&Reverse((due, _))| due)
        } else {
            None
        };
        tokio::select! {
            result = running.join_next(), if !running.is_empty() => {
                if let Some(Ok((index, start))) = result {
                    sequence = sequence.wrapping_add(1);
                    let interval = targets[index].interval;
                    let extra = jitter(interval / 10, jitter_seed.hash_one((index, sequence)));
                    if let Some(next) = start.checked_add(interval.saturating_add(extra)) {
                        schedule.push(Reverse((next, index)));
                    }
                }
            }
            () = wait_until(next_due) => {}
        }
    }
}

fn jitter(window: Duration, entropy: u64) -> Duration {
    Duration::from_nanos((u128::from(entropy) % (window.as_nanos() + 1)) as u64)
}

async fn wait_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => sleep_until(deadline).await,
        None => pending().await,
    }
}
