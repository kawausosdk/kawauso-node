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

/// TCP stream wrapper that enforces an HTTP header-read deadline and releases its connection permit on drop.
#[derive(Debug)]
pub struct HeaderTimeoutStream {
    inner: TcpStream,
    deadline: Pin<Box<Sleep>>,
    headers_done: bool,
    window: [u8; 4],
    seen: usize,
    _permit: OwnedSemaphorePermit,
}

impl HeaderTimeoutStream {
    fn new(inner: TcpStream, permit: OwnedSemaphorePermit, timeout: Duration) -> Self {
        Self {
            inner,
            deadline: Box::pin(tokio::time::sleep_until(Instant::now() + timeout)),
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
        if !self.headers_done && self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP header read timeout exceeded",
            )));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if !self.headers_done && matches!(res, Poll::Ready(Ok(()))) {
            let filled = buf.filled();
            if filled.len() > before {
                let newly_read = filled[before..].to_vec();
                self.scan_headers(&newly_read);
            }
        }
        res
    }
}

impl AsyncWrite for HeaderTimeoutStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Hardened `axum::serve::Listener` with bounded concurrent sockets and header-read timeout.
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
                return (
                    HeaderTimeoutStream::new(stream, permit, self.header_timeout),
                    addr,
                );
            }
            drop(permit);
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}
