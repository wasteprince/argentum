use http_body::Body as _;
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Empty, Full};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;

pub fn empty() -> Body {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed()
}

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into()).map_err(|e| match e {}).boxed()
}

/// A body that holds something (a server's place in its group) until it ends or is dropped.
pub fn hold<T: Send + Sync + Unpin + 'static>(b: Body, keep: T) -> Body {
    Held { inner: b, _keep: keep }.boxed()
}

struct Held<T> {
    inner: Body,
    _keep: T,
}

impl<T: Send + Sync + Unpin + 'static> http_body::Body for Held<T> {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        // Held is Unpin (Body is boxed and pinned within).
        let this = self.get_mut();
        std::pin::Pin::new(&mut this.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// A body whose data frames that are there already go on as one, up to `max` bytes: a tunnel's
/// small frames (Xray writes 8 KB at a time) cost a frame, a wakeup and a write each on the
/// other side. Nothing is waited for: what is not there yet goes when it comes, in order. A
/// body of a known length is left as it is.
pub fn coalesce(b: Body, max: usize) -> Body {
    // A body of a known length (a packet-up's POST) comes whole at once: nothing to win.
    if b.size_hint().exact().is_some() {
        return b;
    }
    Coalesce { inner: b, max, next: None, done: false }.boxed()
}

struct Coalesce {
    inner: Body,
    max: usize,
    /// A frame (trailers) or an error that came after the data now going.
    next: Option<Result<http_body::Frame<Bytes>, BoxError>>,
    done: bool,
}

impl http_body::Body for Coalesce {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        use std::task::Poll;
        let this = self.get_mut();
        if let Some(f) = this.next.take() {
            return Poll::Ready(Some(f));
        }
        if this.done {
            return Poll::Ready(None);
        }
        let first = match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => match f.into_data() {
                Ok(d) => d,
                Err(f) => return Poll::Ready(Some(Ok(f))),
            },
            other => return other,
        };
        if first.len() >= this.max {
            return Poll::Ready(Some(Ok(http_body::Frame::data(first))));
        }
        let mut joined: Option<bytes::BytesMut> = None;
        loop {
            let len = joined.as_ref().map_or(first.len(), |j| j.len());
            if len >= this.max {
                break;
            }
            match std::pin::Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(f))) => match f.into_data() {
                    Ok(d) => {
                        let j = joined.get_or_insert_with(|| {
                            let mut j = bytes::BytesMut::with_capacity(this.max.max(first.len() + d.len()));
                            j.extend_from_slice(&first);
                            j
                        });
                        j.extend_from_slice(&d);
                    }
                    Err(f) => {
                        this.next = Some(Ok(f));
                        break;
                    }
                },
                Poll::Ready(Some(Err(e))) => {
                    this.next = Some(Err(e));
                    break;
                }
                Poll::Ready(None) => {
                    this.done = true;
                    break;
                }
                Poll::Pending => break,
            }
        }
        Poll::Ready(Some(Ok(http_body::Frame::data(joined.map_or(first, bytes::BytesMut::freeze)))))
    }

    fn is_end_stream(&self) -> bool {
        self.next.is_none() && (self.done || self.inner.is_end_stream())
    }
}

/// How much of a tunnel's bytes that are there already go on as one frame.
pub const COALESCE: usize = 64 << 10;

/// How long a tunnel one side of which has ended may go without a byte before it is closed.
pub const LINGER: std::time::Duration = std::time::Duration::from_secs(30);

/// A tunnel's two ways, copied until both end (tokio's copy_bidirectional, without its two
/// buffers a tunnel): a read goes into the worker's own buffer and is written on at once, and
/// only what the other side does not take now is kept, in a buffer of the tunnel's own until it
/// is written. A quiet tunnel (most of a node's WebSockets) holds no buffer at all; one whose
/// reader is slow holds at most `max` a way, and is not read meanwhile. Errors end both ways, and
/// so does `linger` without a byte either way once one side has ended: a peer that never closes
/// its own side would hold the tunnel, and its place in the limits, for good. While bytes still
/// wait for a slow reader it is ten times that: the last of them leave from TLS's own buffer,
/// which does not show here.
pub async fn pipe<A, B>(a: &mut A, b: &mut B, max: usize, linger: std::time::Duration) -> std::io::Result<()>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let (mut ab, mut ba) = (Way::default(), Way::default());
    // Made when a side ends: a tunnel open both ways has no timer. With it, whether bytes waited
    // when it was set.
    let mut timer: Option<(std::pin::Pin<Box<tokio::time::Sleep>>, bool)> = None;
    use std::future::Future;
    std::future::poll_fn(|cx| {
        let x = ab.poll(cx, &mut *a, &mut *b, max)?;
        let y = ba.poll(cx, &mut *b, &mut *a, max)?;
        if x.is_ready() && y.is_ready() {
            return std::task::Poll::Ready(Ok(()));
        }
        let moved = std::mem::take(&mut ab.moved) | std::mem::take(&mut ba.moved);
        if !ab.eof && !ba.eof {
            return std::task::Poll::Pending;
        }
        let waits = ab.waits() || ba.waits();
        let limit = if waits { linger * 10 } else { linger };
        let (t, waited) = timer.get_or_insert_with(|| (Box::pin(tokio::time::sleep(limit)), waits));
        if moved || *waited != waits {
            t.as_mut().reset(tokio::time::Instant::now() + limit);
            *waited = waits;
        }
        t.as_mut().poll(cx).map(|()| Err(std::io::ErrorKind::TimedOut.into()))
    })
    .await
}

/// One way of a tunnel.
#[derive(Default)]
struct Way {
    /// Read but not written yet, and how much of it is written.
    left: Option<(Vec<u8>, usize)>,
    /// Written since the last flush.
    unflushed: bool,
    /// Bytes were read or written since pipe last looked.
    moved: bool,
    /// The reader ended; the writer is shut once all is written.
    eof: bool,
    done: bool,
}

thread_local! {
    /// The worker's read buffer, shared by its tunnels: a read never waits inside it.
    static SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl Way {
    /// Something read, or the end, has not gone out on the other side yet.
    fn waits(&self) -> bool {
        self.left.is_some() || self.unflushed || (self.eof && !self.done)
    }

    fn poll<R, W>(&mut self, cx: &mut std::task::Context<'_>, r: &mut R, w: &mut W, max: usize) -> std::task::Poll<std::io::Result<()>>
    where
        R: tokio::io::AsyncRead + Unpin + ?Sized,
        W: tokio::io::AsyncWrite + Unpin + ?Sized,
    {
        use std::pin::Pin;
        use std::task::Poll;
        loop {
            if self.done {
                return Poll::Ready(Ok(()));
            }
            if let Some((buf, at)) = &mut self.left {
                while *at < buf.len() {
                    match Pin::new(&mut *w).poll_write(cx, &buf[*at..]) {
                        Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                        Poll::Ready(Ok(n)) => {
                            *at += n;
                            self.moved = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                self.left = None;
                self.unflushed = true;
            }
            if self.eof {
                if self.unflushed {
                    std::task::ready!(Pin::new(&mut *w).poll_flush(cx))?;
                    self.unflushed = false;
                }
                std::task::ready!(Pin::new(&mut *w).poll_shutdown(cx))?;
                self.done = true;
                continue;
            }
            let step = SCRATCH.with_borrow_mut(|s| {
                if s.len() < max {
                    s.resize(max, 0);
                }
                let mut rb = tokio::io::ReadBuf::new(&mut s[..max]);
                match Pin::new(&mut *r).poll_read(cx, &mut rb) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let got = rb.filled().len();
                        if got == 0 {
                            self.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        self.moved = true;
                        // Written on now; what the writer does not take waits in a buffer of its own.
                        let mut at = 0;
                        while at < got {
                            match Pin::new(&mut *w).poll_write(cx, &s[at..got]) {
                                Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                                Poll::Ready(Ok(n)) => at += n,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                                Poll::Pending => break,
                            }
                        }
                        self.unflushed = true;
                        if at < got {
                            self.left = Some((s[at..got].to_vec(), 0));
                        }
                        Poll::Ready(Ok(()))
                    }
                }
            });
            match step {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Nothing more to read now: what was written goes out before we wait.
                    if self.unflushed {
                        std::task::ready!(Pin::new(&mut *w).poll_flush(cx))?;
                        self.unflushed = false;
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderMap;
    use std::collections::VecDeque;
    use std::task::{Context, Poll};

    /// A body that gives what it is told, in order: None in the script is a Pending.
    struct Script(VecDeque<Option<http_body::Frame<Bytes>>>);

    impl http_body::Body for Script {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
            match self.0.pop_front() {
                Some(Some(f)) => Poll::Ready(Some(Ok(f))),
                Some(None) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                None => Poll::Ready(None),
            }
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    #[test]
    fn frames_there_go_as_one_and_nothing_waits() {
        let d = |s: &'static str| Some(http_body::Frame::data(Bytes::from_static(s.as_bytes())));
        let mut t = HeaderMap::new();
        t.insert("grpc-status", "0".parse().unwrap());
        let script = vec![d("aaaa"), d("bb"), d("cc"), d("dddddddd"), None, d("e"), Some(http_body::Frame::trailers(t))];
        let mut b = coalesce(Script(script.into()).boxed(), 6);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut got = Vec::new();
        loop {
            match std::pin::Pin::new(&mut b).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(f))) => got.push(match f.into_data() {
                    Ok(d) => String::from_utf8(d.to_vec()).unwrap(),
                    Err(f) => format!("trailers {}", f.into_trailers().unwrap()["grpc-status"].to_str().unwrap()),
                }),
                Poll::Ready(None) => break,
                Poll::Ready(Some(Err(e))) => panic!("{e}"),
                Poll::Pending => got.push("pending".into()),
            }
        }
        // What is there, until 6 bytes or more; a Pending is not waited out; trailers after.
        assert_eq!(got, ["aaaabb", "ccdddddddd", "pending", "e", "trailers 0"]);
        assert!(b.is_end_stream());
    }

    /// A writer that takes at most `n` bytes a call and says Pending every other call.
    struct Slow<W> {
        w: W,
        n: usize,
        flip: bool,
    }

    impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Slow<W> {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<std::io::Result<usize>> {
            self.flip = !self.flip;
            if self.flip {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let n = self.n.min(b.len());
            std::pin::Pin::new(&mut self.w).poll_write(cx, &b[..n])
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.w).poll_flush(cx)
        }
        fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.w).poll_shutdown(cx)
        }
    }

    impl<W: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Slow<W> {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>, b: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.w).poll_read(cx, b)
        }
    }

    #[tokio::test]
    async fn a_tunnel_both_ways_in_order_to_the_end() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // client <-> (a | pipe | b) <-> server; the server's side takes 1000 bytes at a time.
        let (client, mut a) = tokio::io::duplex(4096);
        let (b, server) = tokio::io::duplex(4096);
        let mut b = Slow { w: b, n: 1000, flip: false };
        let p = tokio::spawn(async move { pipe(&mut a, &mut b, 16 << 10, LINGER).await });
        let up: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let down: Vec<u8> = (0..200_000u32).map(|i| (i * 13 % 241) as u8).collect();
        let (u, d) = (up.clone(), down.clone());
        let c = tokio::spawn(async move {
            let (mut r, mut w) = tokio::io::split(client);
            let send = async move {
                w.write_all(&u).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let recv = async move {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            };
            let (_, got) = tokio::join!(send, recv);
            got
        });
        let (mut sr, mut sw) = tokio::io::split(server);
        let s = tokio::spawn(async move {
            let send = async move {
                sw.write_all(&d).await.unwrap();
                sw.shutdown().await.unwrap();
            };
            let recv = async move {
                let mut got = Vec::new();
                sr.read_to_end(&mut got).await.unwrap();
                got
            };
            let (_, got) = tokio::join!(send, recv);
            got
        });
        assert_eq!(s.await.unwrap(), up);
        assert_eq!(c.await.unwrap(), down);
        p.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_slow_reader_holds_a_bounded_tunnel() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        // The server never reads: the pipe keeps at most its own `max`, the client is held back.
        let (mut client, mut a) = tokio::io::duplex(8 << 10);
        let (mut b, _server) = tokio::io::duplex(8 << 10);
        tokio::spawn(async move { pipe(&mut a, &mut b, 16 << 10, LINGER).await });
        let sent = std::sync::Arc::new(AtomicUsize::new(0));
        let n = sent.clone();
        let _ = tokio::time::timeout(std::time::Duration::from_millis(300), async move {
            loop {
                client.write_all(&[7u8; 1024]).await.unwrap();
                n.fetch_add(1024, Ordering::Relaxed);
            }
        })
        .await;
        // Two pipes of 8 KB and the tunnel's 16 KB, no more.
        let sent = sent.load(Ordering::Relaxed);
        assert!(sent <= (8 + 16 + 8 + 1) << 10, "{sent} bytes went in");
    }

    /// One side ends and the other never closes its own: what was sent arrives, then the tunnel
    /// goes after `linger` without a byte, whichever side it is. With both open it stays.
    #[tokio::test]
    async fn a_side_left_open_is_let_go() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let linger = std::time::Duration::from_millis(300);
        let step = std::time::Duration::from_millis(100);
        for server_ends in [true, false] {
            let (client, mut a) = tokio::io::duplex(8 << 10);
            let (mut b, server) = tokio::io::duplex(8 << 10);
            let p = tokio::spawn(async move { pipe(&mut a, &mut b, 16 << 10, linger).await });
            let (mut ends, mut stays) = if server_ends { (server, client) } else { (client, server) };
            // Quiet, both open: no time limit.
            tokio::time::sleep(linger * 2).await;
            assert!(!p.is_finished());
            ends.write_all(b"last words").await.unwrap();
            ends.shutdown().await.unwrap();
            let mut got = Vec::new();
            stays.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"last words");
            // The way still open goes on as long as bytes do, past the limit.
            for _ in 0..8 {
                tokio::time::sleep(step).await;
                stays.write_all(b"x").await.unwrap();
                assert_eq!(ends.read_u8().await.unwrap(), b'x');
            }
            let t = std::time::Instant::now();
            let end = tokio::time::timeout(linger * 10, p).await.expect("the tunnel stayed").unwrap();
            assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            assert!(t.elapsed() >= linger / 2, "{:?}", t.elapsed());
        }
    }

    /// A writer whose flush takes its time without a word, as TLS's does to a slow client.
    struct LateFlush {
        w: tokio::io::DuplexStream,
        ready: std::pin::Pin<Box<tokio::time::Sleep>>,
    }

    impl tokio::io::AsyncWrite for LateFlush {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.w).poll_write(cx, b)
        }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            use std::future::Future;
            self.ready.as_mut().poll(cx).map(Ok)
        }
        fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            std::task::ready!(self.as_mut().poll_flush(cx))?;
            std::pin::Pin::new(&mut self.w).poll_shutdown(cx)
        }
    }

    impl tokio::io::AsyncRead for LateFlush {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut Context<'_>, b: &mut tokio::io::ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.w).poll_read(cx, b)
        }
    }

    /// The last bytes to a slow client have longer than the limit of a tunnel with nothing to
    /// send, and not for ever; the limit starts anew once they are out.
    #[tokio::test]
    async fn the_last_bytes_have_time_to_go() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let linger = std::time::Duration::from_millis(200);
        for (flush, whole) in [(linger * 4, true), (linger * 50, false)] {
            let (mut client, a) = tokio::io::duplex(8 << 10);
            let (mut b, mut server) = tokio::io::duplex(8 << 10);
            let mut a = LateFlush { w: a, ready: Box::pin(tokio::time::sleep(flush)) };
            let t = std::time::Instant::now();
            let p = tokio::spawn(async move { pipe(&mut a, &mut b, 16 << 10, linger).await });
            server.write_all(b"last words").await.unwrap();
            drop(server);
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"last words");
            let end = tokio::time::timeout(linger * 20, p).await.expect("the tunnel stayed").unwrap();
            assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
            let least = if whole { flush + linger } else { linger * 10 };
            assert!(t.elapsed() >= least, "{:?}", t.elapsed());
        }
    }
}

/// The error a request body ends with when it goes past its limit (client_max_body_size): the
/// caller answers 413 for it, whatever the body's framing (chunked, HTTP/2, HTTP/3).
#[derive(Debug)]
pub struct TooLarge;

impl std::fmt::Display for TooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("client intended to send too large body")
    }
}

impl std::error::Error for TooLarge {}

/// Whether an error is, or was caused by, a body past its limit.
pub fn too_large(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(x) = cur {
        if x.is::<TooLarge>() {
            return true;
        }
        cur = x.source();
    }
    false
}

/// A body that ends with TooLarge once more than `max` bytes have come (0: no limit); `hit` is
/// set then, for a caller that only sees the error as the server's.
pub fn limit(b: Body, max: u64, hit: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Body {
    if max == 0 {
        return b;
    }
    Limit { inner: b, left: max, hit }.boxed()
}

struct Limit {
    inner: Body,
    left: u64,
    hit: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for Limit {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let got = std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_frame(cx));
        if let Some(Ok(f)) = &got {
            if let Some(d) = f.data_ref() {
                let n = d.len() as u64;
                if n > this.left {
                    this.left = 0;
                    this.hit.store(true, std::sync::atomic::Ordering::Relaxed);
                    return std::task::Poll::Ready(Some(Err(Box::new(TooLarge))));
                }
                this.left -= n;
            }
        }
        std::task::Poll::Ready(got)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod limit_tests {
    use super::*;

    #[tokio::test]
    async fn a_body_past_its_limit_ends_too_large() {
        let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Two frames of 6: the second goes past 10.
        let two = futures_lite_iter(vec![Bytes::from_static(b"123456"), Bytes::from_static(b"123456")]).boxed();
        let mut l = limit(two, 10, hit.clone());
        assert!(l.frame().await.unwrap().is_ok());
        let e = l.frame().await.unwrap().unwrap_err();
        assert!(too_large(e.as_ref()) && hit.load(std::sync::atomic::Ordering::Relaxed));
        let fine = limit(full("1234567890"), 10, hit.clone()).collect().await.unwrap().to_bytes();
        assert_eq!(&fine[..], b"1234567890");
    }

    struct Frames(std::collections::VecDeque<Bytes>);
    impl http_body::Body for Frames {
        type Data = Bytes;
        type Error = BoxError;
        fn poll_frame(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|b| Ok(http_body::Frame::data(b))))
        }
    }
    fn futures_lite_iter(v: Vec<Bytes>) -> Frames {
        Frames(v.into())
    }
}
