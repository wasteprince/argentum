//! A client connection's socket: TCP, or a Unix one (`listen unix:`, src/unix.rs).

use std::future::Future;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::{TcpStream, UnixStream};

/// A socket whose first bytes can be looked at and left there: the PROXY header and the client's
/// hello.
pub trait Peek: AsyncRead + Unpin + Sync {
    fn peek(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// The start of the stream, once it holds more than the `had` bytes already seen (fewer than
    /// `buf` holds); 0 at its end. A part of a hello (or of a PROXY header) waits for the next
    /// segment as a read does, woken by the socket: neither polled every few ms (CPU for a client
    /// that sends half and waits) nor slept on (delay for one whose post-quantum hello spans
    /// segments).
    fn peek_more(&self, buf: &mut [u8], had: usize) -> impl Future<Output = io::Result<usize>> + Send;
}

/// How many bytes wait on the socket, left there (MSG_PEEK into a buffer never read).
fn peeked(fd: std::os::fd::RawFd, scratch: &mut [u8]) -> io::Result<usize> {
    let n = unsafe { libc::recv(fd, scratch.as_mut_ptr().cast(), scratch.len(), libc::MSG_PEEK) };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

/// peek_more for a tokio socket: TCP or Unix.
macro_rules! peek_more_impl {
    ($s:expr, $buf:expr, $had:expr) => {{
        let (s, buf, had) = ($s, $buf, $had);
        if had == 0 {
            return Peek::peek(s, buf).await;
        }
        let mut scratch = vec![0u8; buf.len()];
        loop {
            let ready = s.ready(Interest::READABLE).await?;
            // Nothing new: the readiness is cleared, and the next segment sets it again. A
            // segment that came after it was looked at keeps it (tokio clears only what it saw).
            let more = s.try_io(Interest::READABLE, || match peeked(s.as_raw_fd(), &mut scratch)? {
                n if n > had => Ok(()),
                _ => Err(io::ErrorKind::WouldBlock.into()),
            });
            match more {
                Ok(()) => return Peek::peek(s, buf).await,
                // The peer has closed with the hello cut short: no more is coming.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && ready.is_read_closed() => return Err(io::ErrorKind::UnexpectedEof.into()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
    }};
}

impl Peek for TcpStream {
    fn peek(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        TcpStream::peek(self, buf)
    }
    async fn peek_more(&self, buf: &mut [u8], had: usize) -> io::Result<usize> {
        peek_more_impl!(self, buf, had)
    }
}

impl Peek for UnixStream {
    fn peek(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        self.async_io(Interest::READABLE, move || {
            let n = unsafe { libc::recv(self.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), libc::MSG_PEEK) };
            usize::try_from(n).map_err(|_| io::Error::last_os_error())
        })
    }
    async fn peek_more(&self, buf: &mut [u8], had: usize) -> io::Result<usize> {
        peek_more_impl!(self, buf, had)
    }
}

pub enum Sock {
    Tcp(TcpStream),
    Unix(UnixStream),
}

impl Sock {
    /// The TCP socket, for TCP's own settings; a Unix one has none of them.
    pub fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Sock::Tcp(s) => Some(s),
            Sock::Unix(_) => None,
        }
    }
}

impl Peek for Sock {
    async fn peek(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Sock::Tcp(s) => s.peek(buf).await,
            Sock::Unix(s) => Peek::peek(s, buf).await,
        }
    }
    async fn peek_more(&self, buf: &mut [u8], had: usize) -> io::Result<usize> {
        match self {
            Sock::Tcp(s) => s.peek_more(buf, had).await,
            Sock::Unix(s) => s.peek_more(buf, had).await,
        }
    }
}

impl AsyncRead for Sock {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Sock::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Sock::Unix(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Sock {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Sock::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Sock::Unix(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_write_vectored(self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[io::IoSlice<'_>]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Sock::Tcp(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Sock::Unix(s) => Pin::new(s).poll_write_vectored(cx, bufs),
        }
    }
    fn is_write_vectored(&self) -> bool {
        match self {
            Sock::Tcp(s) => s.is_write_vectored(),
            Sock::Unix(s) => s.is_write_vectored(),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Sock::Tcp(s) => Pin::new(s).poll_flush(cx),
            Sock::Unix(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Sock::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Sock::Unix(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
