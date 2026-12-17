//! What a client connection has going on, for its idle time and its stop: its requests open now
//! (an HTTP/2 or HTTP/3 stream, an HTTP/1.1 request till its answer and body are done), since
//! when it had none, and on HTTP/1.1 when the next request's first byte came.
//!
//! A connection with nothing open for idle_timeout (none ever opened included) is told to go
//! (GOAWAY) and closed, as nginx's keepalive_timeout and Caddy's idle do; HTTP/1.1's headers have
//! header_read_timeout from their first byte, and a connection's first bytes (HTTP/2's preface
//! too) header_read_timeout from its start, as with Caddy.
//! A connection with a request open is never cut, however quiet: tunnels and downloads.

use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Milliseconds since the process began, never 0.
fn now() -> u64 {
    START.elapsed().as_millis() as u64 + 1
}

const UNKNOWN: u8 = 0;
const H1: u8 = 1;
const H2: u8 = 2;

pub struct Busy {
    open: AtomicUsize,
    /// When it last had nothing open.
    since: AtomicU64,
    /// HTTP/1.1: when the bytes of a request that has not begun came first; any: the
    /// connection's start till its first bytes (0: none).
    head: AtomicU64,
    /// HTTP/1.1, HTTP/2 (and HTTP/3), or not known yet (a plain port's, h2c or not).
    kind: AtomicU8,
    /// Nothing open, or a request's first byte.
    changed: Notify,
    /// Whether a request was ever open (idle_timeout 0 waits header_read_timeout for the first).
    asked: std::sync::atomic::AtomicBool,
    /// HTTP/3: the connection, and its streams that came to no request.
    quic: Option<(quinn::Connection, parking_lot::Mutex<Headless>)>,
    drain: Notify,
}

/// HTTP/3's request streams without a request (ended or reset before their headers, headers
/// that did not parse or did not come in header_read_timeout). h3 keeps 84-140 bytes of each till
/// the connection ends, so they are bounded; but an honest client cancels a request now and then
/// (its headers sent, the stream reset at once), on a connection that may carry tunnels for
/// hours, so no honest one may lose its open requests by them:
/// - more than HEADLESS_BURST in HEADLESS_WINDOW, or HEADLESS_DRAIN in the connection's life: it
///   is told to go (GOAWAY) and closed once its open requests are done; the client asks on a new
///   one, its tunnels live on;
/// - HEADLESS_MAX in its life (a client that goes on after the GOAWAY): closed at once with
///   H3_EXCESSIVE_LOAD. At most HEADLESS_MAX × 140 B, about 1.4 MB, a connection.
#[derive(Default)]
pub struct Headless {
    window: u64,
    in_window: usize,
    all: usize,
}

const HEADLESS_WINDOW: u64 = 10_000;
const HEADLESS_BURST: usize = 300;
const HEADLESS_DRAIN: usize = 5_000;
const HEADLESS_MAX: usize = 10_000;

/// A request open on its connection, till it is dropped.
pub struct Held(Arc<Busy>);

impl Busy {
    /// A connection that speaks HTTP/2 (by ALPN), HTTP/1.1, or either (`None`, told by its first
    /// bytes).
    pub fn new(h2: Option<bool>) -> Arc<Busy> {
        let kind = match h2 {
            Some(true) => H2,
            Some(false) => H1,
            None => UNKNOWN,
        };
        let t = now();
        Arc::new(Busy::make(kind, t, None))
    }

    fn make(kind: u8, t: u64, quic: Option<quinn::Connection>) -> Busy {
        Busy {
            open: AtomicUsize::new(0),
            since: AtomicU64::new(t),
            head: AtomicU64::new(if quic.is_some() { 0 } else { t }),
            kind: AtomicU8::new(kind),
            changed: Notify::new(),
            asked: std::sync::atomic::AtomicBool::new(false),
            quic: quic.map(|c| (c, parking_lot::Mutex::new(Headless::default()))),
            drain: Notify::new(),
        }
    }

    /// An HTTP/3 connection's: its handshake is its first bytes.
    pub fn quic(conn: quinn::Connection) -> Arc<Busy> {
        Arc::new(Busy::make(H2, now(), Some(conn)))
    }

    /// An HTTP/3 request stream that came to no request (Headless).
    pub fn headless(&self) {
        let Some((conn, h)) = &self.quic else { return };
        let t = now();
        let mut h = h.lock();
        if t >= h.window + HEADLESS_WINDOW {
            h.window = t;
            h.in_window = 0;
        }
        h.in_window += 1;
        h.all += 1;
        if h.all >= HEADLESS_MAX {
            conn.close(quinn::VarInt::from_u32(0x0107), b"");
        } else if h.in_window > HEADLESS_BURST || h.all >= HEADLESS_DRAIN {
            self.drain.notify_one();
        }
    }

    /// Ends when the connection should be told to go for its streams without a request.
    pub async fn draining(&self) {
        self.drain.notified().await;
    }

    pub fn hold(self: &Arc<Self>) -> Held {
        self.open.fetch_add(1, Ordering::SeqCst);
        if !self.asked.load(Ordering::Relaxed) {
            self.asked.store(true, Ordering::Relaxed);
        }
        self.head.store(0, Ordering::Relaxed);
        Held(self.clone())
    }

    /// Bytes from the client.
    pub fn read(&self, got: &[u8]) {
        if got.is_empty() {
            return;
        }
        match self.kind.load(Ordering::Relaxed) {
            // Its preface came: what it does next is its streams'.
            H2 => {
                if self.head.load(Ordering::Relaxed) != 0 {
                    self.head.store(0, Ordering::Relaxed);
                }
                return;
            }
            UNKNOWN => {
                // HTTP/2 without TLS begins with its preface: "PRI * HTTP/2.0".
                if got.len() < 4 && b"PRI ".starts_with(got) {
                    return;
                }
                if got.starts_with(b"PRI ") {
                    self.kind.store(H2, Ordering::Relaxed);
                    self.head.store(0, Ordering::Relaxed);
                    return;
                }
                self.kind.store(H1, Ordering::Relaxed);
            }
            _ => {}
        }
        if self.open.load(Ordering::SeqCst) == 0 && self.head.load(Ordering::Relaxed) == 0 {
            self.head.store(now(), Ordering::Relaxed);
            self.changed.notify_waiters();
        }
    }

    /// Ends when nothing is open.
    pub async fn quiet(&self) {
        loop {
            let n = self.changed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.open.load(Ordering::SeqCst) == 0 {
                return;
            }
            n.await;
        }
    }

    /// Ends when the connection has had nothing open for `idle`, or a request's headers have not
    /// come whole in `header` from their first byte.
    pub async fn idle(&self, idle: Duration, header: Duration) {
        loop {
            let n = self.changed.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.open.load(Ordering::SeqCst) > 0 {
                n.await;
                continue;
            }
            let head = self.head.load(Ordering::Relaxed);
            // idle_timeout 0 (nginx's keep-alive off): closed once nothing is open, but a fresh
            // connection has header_read_timeout to ask.
            let idle = if self.asked.load(Ordering::Relaxed) { idle } else { idle.max(header) };
            let end = if head != 0 { head + header.as_millis() as u64 } else { self.since.load(Ordering::Relaxed) + idle.as_millis() as u64 };
            let t = now();
            if t >= end {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(end - t)) => {}
                _ = n => {}
            }
        }
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.0.open.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.since.store(now(), Ordering::Relaxed);
            self.0.changed.notify_waiters();
        }
    }
}

/// A request's or an answer's body that keeps its request open on the connection while it lives.
pub struct Holding<B> {
    body: B,
    _held: Held,
}

impl<B> Holding<B> {
    pub fn new(body: B, held: Held) -> Holding<B> {
        Holding { body, _held: held }
    }
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for Holding<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<hyper::body::Frame<B::Data>, B::Error>>> {
        std::pin::Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
