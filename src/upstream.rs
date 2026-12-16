//! Connections to the upstreams (Xray's inbounds, the fake site), kept and reused:
//!
//! - HTTP/2 (h2c, or h2 over TLS): a few connections each carrying up to `H2_STREAMS` streams at
//!   once; a new one is opened only when all are full. Xray's xhttp and gRPC open a stream per
//!   client, so thousands of clients share a handful of connections.
//! - HTTP/1.1: idle keep-alive connections, reused newest first.
//! - An upgrade (WebSocket) gets a connection of its own, which becomes a raw tunnel.
//!
//! An upstream that takes the PROXY protocol gets a connection per client: its header names one.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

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

struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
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
    resp.map(|b| Guarded { inner: b, _slot: slot }.map_err(|e| Box::new(e) as BoxError).boxed())
}

#[derive(Clone)]
struct H2Conn {
    send: http2::SendRequest<Body>,
    active: Arc<AtomicUsize>,
}

#[derive(Default)]
struct H2Pool {
    conns: Mutex<Vec<H2Conn>>,
    dialing: tokio::sync::Mutex<()>,
}

impl H2Pool {
    fn pick(&self) -> Option<H2Conn> {
        let mut g = self.conns.lock();
        g.retain(|c| !c.send.is_closed());
        g.iter().filter(|c| c.send.is_ready() && c.active.load(Ordering::Relaxed) < crate::tuning::get().upstream_h2_streams).min_by_key(|c| c.active.load(Ordering::Relaxed)).cloned()
    }
}

#[derive(Default)]
struct H1Pool {
    idle: Mutex<Vec<(http1::SendRequest<Body>, Instant)>>,
}

impl H1Pool {
    fn take(&self) -> Option<http1::SendRequest<Body>> {
        let mut g = self.idle.lock();
        while let Some((s, at)) = g.pop() {
            if at.elapsed() < crate::tuning::get().upstream_idle_timeout && !s.is_closed() && s.is_ready() {
                return Some(s);
            }
        }
        None
    }

    fn put(&self, s: http1::SendRequest<Body>) {
        let mut g = self.idle.lock();
        if g.len() >= crate::tuning::get().upstream_h1_idle {
            g.remove(0);
        }
        g.push((s, Instant::now()));
    }
}

#[derive(Default)]
struct Pool {
    h2: H2Pool,
    h1: H1Pool,
}

fn pool_of(up: &Upstream, client: SocketAddr) -> Arc<Pool> {
    static POOLS: OnceLock<Mutex<HashMap<String, Arc<Pool>>>> = OnceLock::new();
    let mut key = format!("{:?}|{}|{:?}|{}|{}", up.kind, up.addr, up.sni, up.insecure, up.proxy_protocol);
    if up.proxy_protocol > 0 {
        key.push_str(&format!("|{client}"));
    }
    let m = POOLS.get_or_init(Default::default);
    let mut g = m.lock();
    if g.len() > 10_000 {
        // Per-client pools of PROXY-protocol upstreams: forget them now and then.
        g.retain(|_, p| Arc::strong_count(p) > 1);
    }
    g.entry(key).or_default().clone()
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
        .max_frame_size(1 << 20)
        .keep_alive_interval(tn.upstream_h2_keepalive)
        .keep_alive_timeout(Duration::from_secs(20))
        .handshake::<_, Body>(TokioIo::new(io))
        .await
        .map_err(|e| format!("{}: HTTP/2: {e}", up.addr))?;
    let addr = up.addr.clone();
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            crate::log::error("upstream h2", &format!("{addr}: {e}"));
        }
    });
    let c = H2Conn { send, active: Arc::new(AtomicUsize::new(0)) };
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
        let slot = Slot(c.active.clone());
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
        let mut send = match pool.h1.take() {
            Some(s) => s,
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
                        p.h1.put(send);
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

async fn new_h1(up: &Upstream, client: SocketAddr, local: SocketAddr, upgrades: bool) -> Result<http1::SendRequest<Body>, BoxError> {
    let io = dial(up, client, local, b"http/1.1").await?;
    // An upgrade's answer goes back as the upstream wrote it (Caddy copies it): its headers' case kept.
    let (send, conn) = http1::Builder::new().preserve_header_case(upgrades).handshake::<_, Body>(TokioIo::new(io)).await.map_err(|e| format!("{}: {e}", up.addr))?;
    if upgrades {
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
    } else {
        tokio::spawn(async move {
            let _ = conn.await;
        });
    }
    Ok(send)
}

/// Sends an upgrade request (WebSocket) on a connection of its own; the response's upgrade is
/// the tunnel's upstream side.
pub async fn send_upgrade(up: &Upstream, req: Request<Body>, client: SocketAddr, local: SocketAddr) -> Result<Response<Incoming>, BoxError> {
    let mut send = new_h1(up, client, local, true).await?;
    Ok(send.send_request(req).await.map_err(|e| format!("{}: {e}", up.addr))?)
}
