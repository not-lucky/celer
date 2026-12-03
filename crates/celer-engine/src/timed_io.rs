use quanta::Clock;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Shared per-connection phase timing tracker updated by `TimedIo<S>` via `quanta::Clock`.
#[derive(Debug, Default)]
pub struct IoPhaseTracker {
    pub first_write_raw: AtomicU64,
    pub last_write_raw: AtomicU64,
    pub first_read_raw: AtomicU64,
    pub last_read_raw: AtomicU64,
    pub bytes_written: AtomicU64,
    pub bytes_read: AtomicU64,
}

impl IoPhaseTracker {
    pub fn reset(&self) {
        self.first_write_raw.store(0, Ordering::Relaxed);
        self.last_write_raw.store(0, Ordering::Relaxed);
        self.first_read_raw.store(0, Ordering::Relaxed);
        self.last_read_raw.store(0, Ordering::Relaxed);
        self.bytes_written.store(0, Ordering::Relaxed);
        self.bytes_read.store(0, Ordering::Relaxed);
    }

    pub fn extract_phases(&self, clock: &Clock) -> (u64, u64, u64, u64, u64) {
        let fw = self.first_write_raw.load(Ordering::Relaxed);
        let lw = self.last_write_raw.load(Ordering::Relaxed);
        let fr = self.first_read_raw.load(Ordering::Relaxed);
        let lr = self.last_read_raw.load(Ordering::Relaxed);

        let req_write_ns = if fw > 0 && lw >= fw {
            clock.delta_as_nanos(fw, lw)
        } else {
            0
        };
        let ttfb_ns = if lw > 0 && fr >= lw {
            clock.delta_as_nanos(lw, fr)
        } else {
            0
        };
        let body_read_ns = if fr > 0 && lr >= fr {
            clock.delta_as_nanos(fr, lr)
        } else {
            0
        };

        (
            req_write_ns,
            ttfb_ns,
            body_read_ns,
            self.bytes_written.load(Ordering::Relaxed),
            self.bytes_read.load(Ordering::Relaxed),
        )
    }
}

/// Async I/O wrapper capturing nanosecond `req_write`, `ttfb`, and `body_read` boundaries.
///
/// Implements `tokio::io::AsyncRead` + `AsyncWrite` so it can be wrapped directly in
/// `hyper_util::rt::TokioIo` for Hyper 1.x HTTP/1.1 and HTTP/2 connections.
pub struct TimedIo<S> {
    inner: S,
    clock: Clock,
    tracker: Arc<IoPhaseTracker>,
    enabled: bool,
}

impl<S> TimedIo<S> {
    pub fn new(inner: S, clock: Clock, tracker: Arc<IoPhaseTracker>, enabled: bool) -> Self {
        Self {
            inner,
            clock,
            tracker,
            enabled,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TimedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len().saturating_sub(before);
                if n > 0 {
                    self.tracker
                        .bytes_read
                        .fetch_add(n as u64, Ordering::Relaxed);
                    if self.enabled {
                        let now = self.clock.raw();
                        if self.tracker.first_read_raw.load(Ordering::Relaxed) == 0 {
                            let _ = self.tracker.first_read_raw.compare_exchange(
                                0,
                                now,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            );
                        }
                        self.tracker.last_read_raw.store(now, Ordering::Relaxed);
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TimedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.tracker
                        .bytes_written
                        .fetch_add(n as u64, Ordering::Relaxed);
                    if self.enabled {
                        let now = self.clock.raw();
                        if self.tracker.first_write_raw.load(Ordering::Relaxed) == 0 {
                            let _ = self.tracker.first_write_raw.compare_exchange(
                                0,
                                now,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            );
                        }
                        self.tracker.last_write_raw.store(now, Ordering::Relaxed);
                    }
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
