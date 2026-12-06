//! A client stream whose I/O the connection budget can interrupt without a second descriptor.
//!
//! Earlier the accept loop kept a `dup()`ed socket per connection so a deadline could
//! `shutdown(2)` it under a stalled peer. That cost two descriptors per client connection and
//! capped a process at half the connections its descriptor limit allows (F-040). The wrapper
//! below sits between Pingora's L4 stream and the TLS layer instead: it shares a kill flag and
//! two wakers with [`ConnState`](crate::budget::ConnState). Once the flag is set every pending
//! read or write is woken and fails, every later one fails at once, and the session that owns
//! the stream ends and drops (closes) the single socket. Every Pingora `IO` trait is delegated
//! so the socket digest (F-031 peer address), timing digest, TLS information and `Peek` of the
//! wrapped stream stay visible.

use std::{
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use async_trait::async_trait;
use pingora::protocols::{
    ALPN, GetProxyDigest, GetSocketDigest, GetTimingDigest, IO, Peek, Shutdown, SocketDigest, Ssl,
    TimingDigest, UniqueID, UniqueIDType,
    raw_connect::ProxyDigest,
    tls::{SslDigest, TlsRef},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Kill flag plus the tasks to wake when it is set. Shared by the stream and its `ConnState`.
#[derive(Default)]
pub(crate) struct KillSwitch {
    killed: AtomicBool,
    read: Mutex<Option<Waker>>,
    write: Mutex<Option<Waker>>,
}

impl KillSwitch {
    pub(crate) fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    /// Mark the connection dead and wake the tasks parked on its reads and writes.
    pub(crate) fn kill(&self) {
        self.killed.store(true, Ordering::Release);
        for slot in [&self.read, &self.write] {
            let waker = slot.lock().ok().and_then(|mut slot| slot.take());
            if let Some(waker) = waker {
                waker.wake();
            }
        }
    }

    /// Remember `cx`'s task; returns true when the connection was killed in the meantime.
    fn park(&self, slot: &Mutex<Option<Waker>>, cx: &Context<'_>) -> bool {
        if let Ok(mut slot) = slot.lock() {
            match slot.as_ref() {
                Some(existing) if existing.will_wake(cx.waker()) => {}
                _ => *slot = Some(cx.waker().clone()),
            }
        }
        // Re-check after publishing the waker: a kill that raced the registration is seen here.
        self.is_killed()
    }
}

fn killed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "connection killed by budget",
    )
}

/// `S` with reads and writes that fail once its [`KillSwitch`] is set.
#[derive(Debug)]
pub(crate) struct Killable<S> {
    inner: S,
    switch: Arc<KillSwitch>,
}

impl<S> Killable<S> {
    pub(crate) fn new(inner: S, switch: Arc<KillSwitch>) -> Self {
        Self { inner, switch }
    }
}

impl std::fmt::Debug for KillSwitch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KillSwitch")
            .field("killed", &self.is_killed())
            .finish()
    }
}

impl<S: IO> AsyncRead for Killable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.switch.is_killed() {
            return Poll::Ready(Err(killed_error()));
        }
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if self.switch.park(&self.switch.read, cx) {
                    return Poll::Ready(Err(killed_error()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }
}

impl<S: IO> AsyncWrite for Killable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.switch.is_killed() {
            return Poll::Ready(Err(killed_error()));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Pending => {
                if self.switch.park(&self.switch.write, cx) {
                    return Poll::Ready(Err(killed_error()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.switch.is_killed() {
            return Poll::Ready(Err(killed_error()));
        }
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending => {
                if self.switch.park(&self.switch.write, cx) {
                    return Poll::Ready(Err(killed_error()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.switch.is_killed() {
            return Poll::Ready(Err(killed_error()));
        }
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => {
                if self.switch.park(&self.switch.write, cx) {
                    return Poll::Ready(Err(killed_error()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.switch.is_killed() {
            return Poll::Ready(Err(killed_error()));
        }
        match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending => {
                if self.switch.park(&self.switch.write, cx) {
                    return Poll::Ready(Err(killed_error()));
                }
                Poll::Pending
            }
            ready => ready,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

#[async_trait]
impl<S: IO> Shutdown for Killable<S> {
    async fn shutdown(&mut self) {
        Shutdown::shutdown(&mut self.inner).await;
    }
}

impl<S: IO> UniqueID for Killable<S> {
    fn id(&self) -> UniqueIDType {
        self.inner.id()
    }
}

impl<S: IO> Ssl for Killable<S> {
    fn get_ssl(&self) -> Option<&TlsRef> {
        self.inner.get_ssl()
    }

    fn get_ssl_digest(&self) -> Option<Arc<SslDigest>> {
        self.inner.get_ssl_digest()
    }

    fn selected_alpn_proto(&self) -> Option<ALPN> {
        self.inner.selected_alpn_proto()
    }
}

impl<S: IO> GetTimingDigest for Killable<S> {
    fn get_timing_digest(&self) -> Vec<Option<TimingDigest>> {
        self.inner.get_timing_digest()
    }

    fn get_read_pending_time(&self) -> Duration {
        self.inner.get_read_pending_time()
    }

    fn get_write_pending_time(&self) -> Duration {
        self.inner.get_write_pending_time()
    }
}

impl<S: IO> GetProxyDigest for Killable<S> {
    fn get_proxy_digest(&self) -> Option<Arc<ProxyDigest>> {
        self.inner.get_proxy_digest()
    }

    fn set_proxy_digest(&mut self, digest: ProxyDigest) {
        self.inner.set_proxy_digest(digest);
    }
}

impl<S: IO> GetSocketDigest for Killable<S> {
    fn get_socket_digest(&self) -> Option<Arc<SocketDigest>> {
        self.inner.get_socket_digest()
    }

    fn set_socket_digest(&mut self, digest: SocketDigest) {
        self.inner.set_socket_digest(digest);
    }
}

#[async_trait]
impl<S: IO> Peek for Killable<S> {
    async fn try_peek(&mut self, buf: &mut [u8]) -> io::Result<bool> {
        // Pingora peeks the HTTP/2 preface of a cleartext connection straight on the wrapped
        // stream, bypassing `poll_read`: without this race a silent connection would sit in
        // the peek past its header budget.
        let switch = self.switch.clone();
        let killed = std::future::poll_fn(move |cx| {
            if switch.is_killed() || switch.park(&switch.read, cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        tokio::select! {
            peeked = self.inner.try_peek(buf) => peeked,
            () = killed => Err(killed_error()),
        }
    }
}
