//! Connections to the upstreams (Xray's inbounds, the fake site), kept and reused:
//!
//! - HTTP/2 (h2c, or h2 over TLS): a few connections each carrying up to `H2_STREAMS` streams at
//!   once; a new one is opened only when all are full. Xray's xhttp and gRPC open a stream per
//!   client, so thousands of clients share a handful of connections.
//! - HTTP/1.1: idle keep-alive connections, reused newest first.
//! - An upgrade (WebSocket) gets a connection of its own, which becomes a raw tunnel.
//!
//! An upstream that takes the PROXY protocol gets a connection per client: its header names one.
//!
//! Each worker keeps connections of its own: a request, its upstream connection and their
//! wakeups stay on one thread.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::body::{Body, BoxError};
use crate::config::{Upstream, UpstreamKind};

// Pool sizes, windows and timeouts: settings.conf's upstream_* settings. Fewer streams a
// connection spread the load over Xray's cores (it reads each connection on one goroutine).

/// A request that got no answer: the error, and the request itself when it was never sent (no
/// connection), so it can go to another server whole, body and all.
pub struct SendError {
    pub err: BoxError,
    pub req: Option<Box<Request<Body>>>,
}

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Dials an upstream: TCP, the PROXY header if it takes one, TLS if it is https.
pub async fn dial(up: &Upstream, client: SocketAddr, local: SocketAddr, alpn: &[u8]) -> Result<Box<dyn Io>, BoxError> {
    let mut tcp: Box<dyn Io> = match up.addr.strip_prefix("unix:") {
        Some(path) => Box::new(tokio::time::timeout(crate::tuning::get().upstream_connect_timeout, connect_unix(path)).await.map_err(|_| format!("{}: dial timed out", up.addr))?.map_err(|e| format!("{}: {e}", up.addr))?),
        None => {
            let t = tokio::time::timeout(crate::tuning::get().upstream_connect_timeout, TcpStream::connect(&up.addr)).await.map_err(|_| format!("{}: dial timed out", up.addr))?.map_err(|e| format!("{}: {e}", up.addr))?;
            t.set_nodelay(true).ok();
            Box::new(t)
        }
    };
    if up.proxy_protocol > 0 {
        tcp.write_all(&crate::proxyproto::header(up.proxy_protocol, client, local)).await?;
    }
    match up.kind {
        UpstreamKind::H1 | UpstreamKind::H2c => Ok(Box::new(tcp)),
        UpstreamKind::H1Tls | UpstreamKind::H2Tls => {
            let cfg = client_tls(alpn, up.insecure);
            let name = rustls_pki_types::ServerName::try_from(up.sni.clone().unwrap_or_default()).map_err(|e| format!("{}: {e}", up.addr))?;
            let tls = tokio::time::timeout(crate::tuning::get().upstream_connect_timeout, tokio_rustls::TlsConnector::from(cfg).connect(name, tcp))
                .await
                .map_err(|_| format!("{}: TLS timed out", up.addr))?
                .map_err(|e| format!("{}: TLS: {e}", up.addr))?;
            Ok(Box::new(tls))
        }
    }
}

/// A Unix socket by path, or abstract (Linux): `@name`, or `@@name` padded with zeros to the
/// address's full length as Xray (and HAProxy) make it.
pub async fn connect_unix(path: &str) -> std::io::Result<tokio::net::UnixStream> {
    if let Some(name) = path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let bytes = match name.strip_prefix('@') {
                Some(n) => {
                    let mut b = n.as_bytes().to_vec();
                    b.resize(107, 0);
                    b
                }
                None => name.as_bytes().to_vec(),
            };
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?;
            let s = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            s.set_nonblocking(true)?;
            return tokio::net::UnixStream::from_std(s);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "abstract sockets are Linux's"));
        }
    }
    tokio::net::UnixStream::connect(path).await
}

type TlsCache = Mutex<HashMap<(Vec<u8>, bool), Arc<rustls::ClientConfig>>>;

fn client_tls(alpn: &[u8], insecure: bool) -> Arc<rustls::ClientConfig> {
    static CACHE: OnceLock<TlsCache> = OnceLock::new();
    let m = CACHE.get_or_init(Default::default);
    m.lock().entry((alpn.to_vec(), insecure)).or_insert_with(|| crate::tls::client_config(alpn, insecure)).clone()
}

// ---------------------------------------------------------------------------------------------

/// A response body that holds its stream's place on an HTTP/2 connection until it ends.
pub struct Guarded {
    inner: Incoming,
    _slot: Option<Slot>,
}

struct Slot(Arc<AtomicUsize>, Arc<AtomicU64>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.1.store(crate::balance::now_ms(), Ordering::Relaxed);
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runs an upstream connection until it ends, or until it has been idle (`idle_since`: when it
/// last was, as now_ms(); 0: in use) for upstream_idle_timeout: then it is closed, and its file
/// and memory go. A pool left by a wave of clients does not hold its connections for ever.
/// (The connection comes boxed: a generic future here meets rustc's higher-ranked Send error
/// with hyper's connections.)
async fn run_conn(conn: ConnFuture, idle_since: impl Fn() -> u64) -> Option<hyper::Result<()>> {
    run_conn_for(conn, idle_since, crate::tuning::get().upstream_idle_timeout.as_millis().max(1) as u64).await
}

type ConnFuture = Pin<Box<dyn std::future::Future<Output = hyper::Result<()>> + Send>>;

async fn run_conn_for(mut conn: ConnFuture, idle_since: impl Fn() -> u64, limit: u64) -> Option<hyper::Result<()>> {
    loop {
        let since = idle_since();
        let now = crate::balance::now_ms();
        if since != 0 && now.saturating_sub(since) >= limit {
            return None;
        }
        let wait = if since == 0 { limit } else { limit - now.saturating_sub(since) };
        tokio::select! {
            r = &mut conn => return Some(r),
            _ = tokio::time::sleep(Duration::from_millis(wait)) => {}
        }
    }
}

impl HttpBody for Guarded {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

fn boxed(resp: Response<Incoming>, slot: Option<Slot>) -> Response<Body> {
    resp.map(|b| {
        // What Xray sent in 8 KB frames goes to the client in fewer, bigger ones.
        crate::body::coalesce(Guarded { inner: b, _slot: slot }.map_err(|e| Box::new(e) as BoxError).boxed(), crate::body::COALESCE)
    })
}

#[derive(Clone)]
struct H2Conn {
    send: http2::SendRequest<Body>,
    active: Arc<AtomicUsize>,
    /// When its last stream ended.
    used: Arc<AtomicU64>,
}

#[derive(Default)]
struct H2Pool {
    conns: Mutex<Vec<H2Conn>>,
    dialing: tokio::sync::Mutex<()>,
}

impl H2Pool {
    fn pick(&self) -> Option<H2Conn> {
        let max = crate::tuning::get().upstream_h2_streams;
        let mut g = self.conns.lock();
        g.retain(|c| !c.send.is_closed());
        g.iter().filter(|c| c.send.is_ready() && c.active.load(Ordering::Relaxed) < max).min_by_key(|c| c.active.load(Ordering::Relaxed)).cloned()
    }
}

#[derive(Default)]
struct H1Pool {
    idle: Mutex<Vec<H1Conn>>,
}

/// An HTTP/1.1 connection and since when it is idle (0: in use).
struct H1Conn(http1::SendRequest<Body>, Arc<AtomicU64>);

impl H1Pool {
    fn take(&self) -> Option<H1Conn> {
        let mut g = self.idle.lock();
        while let Some(c) = g.pop() {
            if !c.0.is_closed() && c.0.is_ready() {
                c.1.store(0, Ordering::Relaxed);
                return Some(c);
            }
        }
        None
    }

    fn put(&self, c: H1Conn) {
        let mut g = self.idle.lock();
        g.retain(|c| !c.0.is_closed());
        if g.len() >= crate::tuning::get().upstream_h1_idle {
            g.remove(0);
        }
        c.1.store(crate::balance::now_ms(), Ordering::Relaxed);
        g.push(c);
    }
}

struct Pool {
    /// What its connections go to: the upstream as dialed, and the client for one that takes
    /// the PROXY protocol (its header names the client).
    kind: UpstreamKind,
    addr: String,
    sni: Option<String>,
    insecure: bool,
    proxy_protocol: u8,
    client: Option<SocketAddr>,
    h2: H2Pool,
    h1: H1Pool,
}

impl Pool {
    fn is_for(&self, up: &Upstream, client: Option<SocketAddr>) -> bool {
        self.kind == up.kind && self.addr == up.addr && self.sni == up.sni && self.insecure == up.insecure && self.proxy_protocol == up.proxy_protocol && self.client == client
    }
}

type Pools = HashMap<u64, Vec<Arc<Pool>>>;

thread_local! {
    /// Each worker's own connections: a request and its upstream connection are on the same
    /// thread (a worker is a runtime of one thread), and no lock is shared between workers.
    static POOLS: std::cell::RefCell<Pools> = Default::default();
}

fn pool_of(up: &Upstream, client: SocketAddr) -> Arc<Pool> {
    let client = (up.proxy_protocol > 0).then_some(client);
    let h = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (&up.kind, &up.addr, &up.sni, up.insecure, up.proxy_protocol, client).hash(&mut h);
        h.finish()
    };
    POOLS.with_borrow_mut(|m| {
        if let Some(p) = m.get(&h).and_then(|v| v.iter().find(|p| p.is_for(up, client))) {
            return p.clone();
        }
        if m.len() > 10_000 {
            // Per-client pools of PROXY-protocol upstreams: forget them now and then.
            m.retain(|_, v| {
                v.retain(|p| Arc::strong_count(p) > 1);
                !v.is_empty()
            });
        }
        let p = Arc::new(Pool { kind: up.kind.clone(), addr: up.addr.clone(), sni: up.sni.clone(), insecure: up.insecure, proxy_protocol: up.proxy_protocol, client, h2: H2Pool::default(), h1: H1Pool::default() });
        m.entry(h).or_default().push(p.clone());
        p
    })
}

async fn h2_conn(up: &Upstream, pool: &H2Pool, client: SocketAddr, local: SocketAddr) -> Result<H2Conn, BoxError> {
    if let Some(c) = pool.pick() {
        return Ok(c);
    }
    // One dial at a time: a burst of new clients waits for it rather than opening a hundred.
    let _g = pool.dialing.lock().await;
    if let Some(c) = pool.pick() {
        return Ok(c);
    }
    let io = dial(up, client, local, b"h2").await?;
    let tn = crate::tuning::get();
    let (send, conn) = http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        // Go's transport (Caddy's): a 1 GB window for the connection, 4 MB for each stream. Many
        // clients share this connection; one that stops reading fills its own stream's window and
        // nobody else's. (A small or adaptive connection window let one stall them all.)
        .initial_connection_window_size(tn.upstream_h2_connection_window)
        .initial_stream_window_size(tn.upstream_h2_stream_window)
        // Frames of 16 KB from the upstream (HTTP/2's default, as nginx and Go read): Xray sends
        // its streams' frames in turn, and a short answer waits behind one frame of each bulk
        // stream on the connection. With 1 MB frames that was a small request's 10-15 ms beside
        // two downloads; it costs ~0.1 s of CPU a GB more.
        .max_frame_size(16 << 10)
        .keep_alive_interval(tn.upstream_h2_keepalive)
        .keep_alive_timeout(Duration::from_secs(20))
        .handshake::<_, Body>(TokioIo::new(io))
        .await
        .map_err(|e| format!("{}: HTTP/2: {e}", up.addr))?;
    let addr = up.addr.clone();
    let c = H2Conn { send, active: Arc::new(AtomicUsize::new(0)), used: Arc::new(AtomicU64::new(crate::balance::now_ms())) };
    let (active, used) = (c.active.clone(), c.used.clone());
    tokio::spawn(async move {
        let idle = || if active.load(Ordering::Relaxed) == 0 { used.load(Ordering::Relaxed) } else { 0 };
        if let Some(Err(e)) = run_conn(Box::pin(conn), idle).await {
            crate::log::error("upstream h2", &format!("{addr}: {e}"));
        }
    });
    pool.conns.lock().push(c.clone());
    Ok(c)
}

/// Sends a request to an upstream over HTTP/2 (h2c or TLS); its URI is absolute.
pub async fn send_h2(up: &Upstream, mut req: Request<Body>, client: SocketAddr, local: SocketAddr) -> Result<Response<Body>, SendError> {
    let pool = pool_of(up, client);
    for attempt in 0..2 {
        let c = match h2_conn(up, &pool.h2, client, local).await {
            Ok(c) => c,
            Err(err) => return Err(SendError { err, req: Some(Box::new(req)) }),
        };
        c.active.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(c.active.clone(), c.used.clone());
        let mut send = c.send.clone();
        match send.try_send_request(req).await {
            Ok(resp) => return Ok(boxed(resp, Some(slot))),
            Err(mut e) => match e.take_message() {
                // Not sent (the connection closed under it): once more on another.
                Some(r) if attempt == 0 => req = r,
                r => return Err(SendError { err: format!("{}: {}", up.addr, e.into_error()).into(), req: r.map(Box::new) }),
            },
        }
    }
    Err(SendError { err: format!("{}: no connection", up.addr).into(), req: None })
}

/// Sends a request to an upstream over HTTP/1.1, reusing an idle connection.
pub async fn send_h1(up: &Upstream, mut req: Request<Body>, client: SocketAddr, local: SocketAddr) -> Result<Response<Body>, SendError> {
    let pool = pool_of(up, client);
    for attempt in 0..2 {
        let H1Conn(mut send, idle) = match pool.h1.take() {
            Some(c) => c,
            None => match new_h1(up, client, local, false).await {
                Ok(s) => s,
                Err(err) => return Err(SendError { err, req: Some(Box::new(req)) }),
            },
        };
        match send.try_send_request(req).await {
            Ok(resp) => {
                // The connection goes back once this response is read through.
                let p = pool.clone();
                tokio::spawn(async move {
                    if send.ready().await.is_ok() {
                        p.h1.put(H1Conn(send, idle));
                    }
                });
                return Ok(boxed(resp, None));
            }
            Err(mut e) => match e.take_message() {
                Some(r) if attempt == 0 => req = r,
                r => return Err(SendError { err: format!("{}: {}", up.addr, e.into_error()).into(), req: r.map(Box::new) }),
            },
        }
    }
    Err(SendError { err: format!("{}: no connection", up.addr).into(), req: None })
}

async fn new_h1(up: &Upstream, client: SocketAddr, local: SocketAddr, upgrades: bool) -> Result<H1Conn, BoxError> {
    let io = dial(up, client, local, b"http/1.1").await?;
    // An upgrade's answer goes back as the upstream wrote it (Caddy copies it): its headers' case kept.
    let (send, conn) = http1::Builder::new().preserve_header_case(upgrades).handshake::<_, Body>(TokioIo::new(io)).await.map_err(|e| format!("{}: {e}", up.addr))?;
    let idle = Arc::new(AtomicU64::new(0));
    if upgrades {
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
    } else {
        let since = idle.clone();
        tokio::spawn(async move {
            let _ = run_conn(Box::pin(conn), || since.load(Ordering::Relaxed)).await;
        });
    }
    Ok(H1Conn(send, idle))
}

/// Sends an upgrade request (WebSocket) on a connection of its own; the response's upgrade is
/// the tunnel's upstream side.
pub async fn send_upgrade(up: &Upstream, req: Request<Body>, client: SocketAddr, local: SocketAddr) -> Result<Response<Incoming>, BoxError> {
    let H1Conn(mut send, _) = new_h1(up, client, local, true).await?;
    Ok(send.send_request(req).await.map_err(|e| format!("{}: {e}", up.addr))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pool_a_worker() {
        let up = Upstream { kind: UpstreamKind::H2c, addr: "127.0.0.1:1".into(), ..Default::default() };
        let (a, b): (SocketAddr, SocketAddr) = ("1.2.3.4:5".parse().unwrap(), "5.6.7.8:9".parse().unwrap());
        let p = pool_of(&up, a);
        // The same upstream on this thread: the same pool, whoever the client.
        assert!(Arc::ptr_eq(&p, &pool_of(&up, b)));
        // Another kind, another name: another pool.
        let tls = Upstream { kind: UpstreamKind::H2Tls, sni: Some("x".into()), ..up.clone() };
        assert!(!Arc::ptr_eq(&p, &pool_of(&tls, a)));
        // The PROXY protocol: a pool a client.
        let pp = Upstream { proxy_protocol: 2, ..up.clone() };
        assert!(!Arc::ptr_eq(&pool_of(&pp, a), &pool_of(&pp, b)));
        assert!(Arc::ptr_eq(&pool_of(&pp, a), &pool_of(&pp, a)));
        // Another worker has its own.
        let other = std::thread::spawn(move || Arc::as_ptr(&pool_of(&up, a)) as usize).join().unwrap();
        assert_ne!(other, Arc::as_ptr(&p) as usize);
    }

    #[tokio::test]
    async fn an_idle_connection_ends() {
        use crate::balance::now_ms;
        let since = Arc::new(AtomicU64::new(0));
        let s = since.clone();
        let t = tokio::time::Instant::now();
        let run = tokio::spawn(async move { run_conn_for(Box::pin(std::future::pending()), move || s.load(Ordering::Relaxed), 200).await });
        // In use: it stays.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!run.is_finished());
        // Idle from now: it ends a limit later, not before.
        since.store(now_ms(), Ordering::Relaxed);
        let idle_at = tokio::time::Instant::now();
        assert!(run.await.unwrap().is_none());
        assert!(idle_at.elapsed() >= Duration::from_millis(190) && t.elapsed() < Duration::from_secs(2), "{:?}", idle_at.elapsed());
    }
}
