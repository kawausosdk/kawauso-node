//! Hardened Axum TCP listener enforcing connection concurrency cap and HTTP header-read timeout.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, Sleep};

/// Maximum simultaneous TCP connections accepted by `relay-node`.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// Maximum duration allowed for a peer to finish sending HTTP request headers (Slowloris defense).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Rolling idle read timeout enforced after headers complete (keep-alive `DoS` defense).
pub const IDLE_READ_TIMEOUT: Duration = Duration::from_secs(20);
/// Hard cap on total TCP connection lifetime regardless of keep-alive activity.
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(120);

/// TCP stream wrapper enforcing header, rolling-idle, and max-lifetime deadlines.
#[derive(Debug)]
pub struct HeaderTimeoutStream {
    inner: TcpStream,
    deadline: Pin<Box<Sleep>>,
    max_lifetime: Pin<Box<Sleep>>,
    idle_timeout: Duration,
    headers_done: bool,
    window: [u8; 4],
    seen: usize,
    _permit: OwnedSemaphorePermit,
}

impl HeaderTimeoutStream {
    fn new(inner: TcpStream, permit: OwnedSemaphorePermit, header_timeout: Duration) -> Self {
        let now = Instant::now();
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep_until(now + header_timeout)),
            max_lifetime: Box::pin(tokio::time::sleep_until(now + MAX_CONNECTION_LIFETIME)),
            idle_timeout: IDLE_READ_TIMEOUT,
            headers_done: false,
            window: [0; 4],
            seen: 0,
            _permit: permit,
        }
    }

    fn scan_headers(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.window.rotate_left(1);
            self.window[3] = b;
            self.seen = self.seen.saturating_add(1);
            if self.seen >= 4 && &self.window == b"\r\n\r\n" {
                self.headers_done = true;
                break;
            }
        }
    }
}

impl AsyncRead for HeaderTimeoutStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.max_lifetime.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection max lifetime exceeded",
            )));
        }
        if self.deadline.as_mut().poll(cx).is_ready() {
            let msg = if self.headers_done {
                "idle keep-alive timeout exceeded"
            } else {
                "HTTP header read timeout exceeded"
            };
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, msg)));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            if !self.headers_done {
                self.scan_headers(&buf.filled()[before..]);
            }
            if self.headers_done {
                let next = Instant::now() + self.idle_timeout;
                self.deadline.as_mut().reset(next);
            }
        }
        res
    }
}

impl AsyncWrite for HeaderTimeoutStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Hardened `axum::serve::Listener` with bounded concurrent sockets and read/lifetime timeouts.
#[derive(Debug)]
pub struct HardenedListener {
    inner: TcpListener,
    sem: Arc<Semaphore>,
    header_timeout: Duration,
}

impl HardenedListener {
    pub fn new(inner: TcpListener) -> Self {
        Self {
            inner,
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            header_timeout: HEADER_READ_TIMEOUT,
        }
    }
}

impl axum::serve::Listener for HardenedListener {
    type Io = HeaderTimeoutStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok(permit) = Arc::clone(&self.sem).acquire_owned().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            if let Ok((stream, addr)) = self.inner.accept().await {
                return (HeaderTimeoutStream::new(stream, permit, self.header_timeout), addr);
            }
            drop(permit);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> { self.inner.local_addr() }
}
