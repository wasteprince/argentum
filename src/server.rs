//! The listeners. Each worker is a thread with a runtime of its own and its own sockets on the
//! ports (SO_REUSEPORT): the kernel spreads the connections over the workers, and a connection
//! lives on one thread from accept to close, as in HAProxy, with no locks between the workers on
//! the way of a request.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream, UnixStream};

use crate::proxy::{Compiled, Conn};
use crate::sock::Sock;

/// Client connections open now (settings.conf's max_connections).
pub static OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Counted for the status API.
pub static ACCEPTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static HANDSHAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static HANDSHAKES_FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static SESSION_REUSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// HTTP/3's connections: open now, and so far (stub_status counts them with the rest).
pub static H3_OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
pub static H3_ACCEPTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// The stop (SIGTERM with stop_grace): true once it began. The listeners close, the connections
/// are told to finish (HTTP/2's and HTTP/3's GOAWAY, HTTP/1.1's close after the answer).
static STOP: std::sync::LazyLock<tokio::sync::watch::Sender<bool>> = std::sync::LazyLock::new(|| tokio::sync::watch::channel(false).0);

pub fn stop() {
    STOP.send_replace(true);
}

/// Ends when the stop begins.
pub async fn stopping() {
    let mut rx = STOP.subscribe();
    let _ = rx.wait_for(|v| *v).await;
}

/// A client connection's socket that holds its place in OPEN as long as it lives: through an
/// upgrade too (a WebSocket's tunnel), which outlives the HTTP connection that made it. What it
/// reads tells its Busy when an HTTP/1.1 request begins.
struct Counted<T> {
    io: T,
    _slot: OpenSlot,
    busy: Arc<crate::busy::Busy>,
}

impl<T: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Counted<T> {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.io).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = r {
            self.busy.read(&buf.filled()[before..]);
        }
        r
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Counted<T> {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_write_vectored(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

pub struct OpenSlot;

impl Drop for OpenSlot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A place for one more connection, unless max_connections is reached.
pub fn take_slot() -> Option<OpenSlot> {
    let max = crate::tuning::get().max_connections;
    ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let n = OPEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let slot = OpenSlot;
    let ok = max == 0 || n < max;
    if !ok {
        DROPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    ok.then_some(slot)
}

pub struct Shared {
    pub resolver: Arc<crate::tls::Resolver>,
    pub routes: Arc<ArcSwap<Compiled>>,
    pub tls: ArcSwap<crate::tls::Configs>,
}

/// A worker's socket on the port, all addresses (both families); `local`: 127.0.0.1 only.
pub fn listener(port: u16, local: bool) -> std::io::Result<std::net::TcpListener> {
    let bind = |domain: Domain, addr: SocketAddr| -> std::io::Result<Socket> {
        let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        if domain == Domain::IPV6 {
            s.set_only_v6(false)?;
        }
        s.set_reuse_address(true)?;
        s.set_reuse_port(true)?;
        s.set_nodelay(crate::tuning::get().tcp_nodelay)?;
        s.bind(&addr.into())?;
        // The kernel caps it at net.core.somaxconn: no cap of our own.
        s.listen(crate::tuning::get().listen_backlog)?;
        s.set_nonblocking(true)?;
        Ok(s)
    };
    if local {
        return Ok(bind(Domain::IPV4, SocketAddr::from(([127, 0, 0, 1], port)))?.into());
    }
    let s = match bind(Domain::IPV6, SocketAddr::from(([0u16; 8], port))) {
        Ok(s) => s,
        Err(_) => bind(Domain::IPV4, SocketAddr::from(([0, 0, 0, 0], port)))?,
    };
    Ok(s.into())
}

fn builder(h1: bool, h2: bool, t: &crate::tuning::Tuning) -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    // HTTP/1.1 as Go writes it: header names in canonical case.
    // The headers' time and the idle time are busy::Busy's (hyper's header_read_timeout runs from
    // the end of the last answer: an idle keep-alive connection would have it, not idle_timeout).
    b.http1().timer(TokioTimer::new()).title_case_headers(true).preserve_header_case(true).header_read_timeout(None).max_buf_size(t.max_header_size.max(8192)).keep_alive(true);
    // HTTP/2: settings.conf's h2_* (defaults: 250 streams as Go, 4 MB a stream and 16 MB a
    // connection so an upload is not held to a window per round trip, 1 MB frames).
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(t.h2_max_streams)
        .initial_stream_window_size(t.h2_stream_window)
        .initial_connection_window_size(t.h2_connection_window)
        .max_frame_size(t.h2_max_frame)
        .max_header_list_size(t.max_header_size.min(u32::MAX as usize) as u32)
        .max_send_buf_size(t.h2_send_buffer)
        .keep_alive_interval(t.h2_keepalive)
        .keep_alive_timeout(Duration::from_secs(20));
    match (h1, h2) {
        (true, false) => b.http1_only(),
        (false, true) => b.http2_only(),
        _ => b,
    }
}

/// Runs a worker: accepts on its own sockets until the stop, and takes the connections of the Unix
/// sockets dealt to it, then serves what it has till the process ends.
pub async fn worker(shared: Arc<Shared>, https: Vec<std::net::TcpListener>, http: Vec<std::net::TcpListener>, unix: crate::unix::Line) {
    for http in http {
        let shared = shared.clone();
        let http = TcpListener::from_std(http).expect("listener");
        tokio::spawn(async move {
            let routes = shared.routes.clone();
            loop {
                let accepted = tokio::select! {
                    a = http.accept() => a,
                    // The stop: the socket closes, the connections it took go on.
                    _ = stopping() => return,
                };
                let Ok((s, peer)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                s.set_nodelay(true).ok();
                let Some(slot) = take_slot() else { continue };
                let routes = routes.clone();
                let local = s.local_addr().unwrap_or(peer);
                tokio::spawn(async move {
                    let mut s = s;
                    let cfg = routes.load_full();
                    // `listen 8080 http proxy-protocol`: the balancer's header first, as on TLS ports.
                    let (peer, by, local_peer) = match front_client(&cfg.cfg, &mut s, peer, local).await {
                        Ok(Some(c)) => c,
                        Ok(None) => return,
                        Err(e) => {
                            crate::log::error("connection", &e);
                            return;
                        }
                    };
                    let trusted = crate::config::trusts(&cfg.cfg.front.trusted, by);
                    drop(cfg);
                    let conn = Arc::new(crate::proxy::Conn { peer, local, trusted, local_peer, sni: None, client_cert: None });
                    // HTTP/1.1, and HTTP/2 without TLS (h2c) for those who ask for it.
                    // The same limits as on TLS ports (header size, h2c streams and windows).
                    let b = builder(true, true, &crate::tuning::get());
                    let busy = crate::busy::Busy::new(None);
                    let held = busy.clone();
                    let once = crate::tuning::get().idle_timeout.is_zero();
                    let svc = service_fn(move |req| {
                        let (routes, conn) = (routes.clone(), conn.clone());
                        holding(&held, once, req, move |req| crate::proxy::plain(routes, conn, req))
                    });
                    let c = b.serve_connection_with_upgrades(TokioIo::new(Counted { io: s, _slot: slot, busy: busy.clone() }), svc);
                    graceful(c, &busy, &crate::tuning::get(), |c| c.graceful_shutdown()).await;
                });
            }
        });
    }
    for l in https {
        let shared = shared.clone();
        tokio::spawn(accept_tls(shared, TcpListener::from_std(l).expect("listener")));
    }
    tokio::spawn(take_unix(shared, unix));
    // The runtime lives till the process ends: the connections are its tasks.
    std::future::pending::<()>().await;
}

/// The time a client told to go (GOAWAY) has to go by itself, before its connection is closed
/// once nothing is open on it.
const GOAWAY_GRACE: Duration = Duration::from_secs(5);

/// A connection served till it ends. Idle (busy::Busy) or at the stop it is told to go (HTTP/2's
/// GOAWAY, HTTP/1.1's close after the answer), and closed once nothing is open on it after
/// GOAWAY_GRACE, whether the client reacts or not.
async fn graceful<C: std::future::Future>(c: C, busy: &crate::busy::Busy, tn: &crate::tuning::Tuning, finish: impl FnOnce(std::pin::Pin<&mut C>)) {
    let mut c = std::pin::pin!(c);
    tokio::select! {
        _ = c.as_mut() => return,
        _ = stopping() => {}
        _ = busy.idle(tn.idle_timeout, tn.header_read_timeout) => {}
    }
    finish(c.as_mut());
    tokio::select! {
        _ = c.as_mut() => {}
        _ = async {
            tokio::time::sleep(GOAWAY_GRACE).await;
            busy.quiet().await;
        } => {}
    }
}

/// A request that keeps itself open on its connection from its headers till its body and its
/// answer's body are done with. `once`: idle_timeout 0, keep-alive off: HTTP/1.1's answer says
/// `Connection: close`, as nginx's (not on an upgrade).
fn holding<B, S, F>(busy: &Arc<crate::busy::Busy>, once: bool, req: http::Request<B>, serve: S) -> impl std::future::Future<Output = Result<http::Response<crate::busy::Holding<crate::body::Body>>, crate::body::BoxError>> + use<B, S, F>
where
    S: FnOnce(http::Request<crate::busy::Holding<B>>) -> F,
    F: std::future::Future<Output = Result<http::Response<crate::body::Body>, crate::body::BoxError>>,
{
    let held = busy.hold();
    let close = once && req.version() == http::Version::HTTP_11;
    let f = serve(req.map(|b| crate::busy::Holding::new(b, busy.hold())));
    async move {
        let mut r = f.await?;
        if close && r.status() != http::StatusCode::SWITCHING_PROTOCOLS {
            r.headers_mut().insert(http::header::CONNECTION, http::HeaderValue::from_static("close"));
        }
        Ok(r.map(|b| crate::busy::Holding::new(b, held)))
    }
}

async fn accept_tls(shared: Arc<Shared>, https: TcpListener) {
    loop {
        let accepted = tokio::select! {
            a = https.accept() => a,
            _ = stopping() => return,
        };
        let (s, peer) = match accepted {
            Ok(x) => x,
            Err(e) => {
                // Out of file descriptors and the like: wait a little rather than spin.
                crate::log::error("accept", &e.to_string());
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Some(slot) = take_slot() else {
            crate::log::error("max_connections", &format!("{peer}: closed, max_connections reached"));
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            // Gone already; its port says whether the PROXY header is a must, so not without it.
            let Ok(local) = s.local_addr() else { return };
            if let Err(e) = serve(shared, Sock::Tcp(s), Came::Port { peer, local }, slot).await {
                crate::log::error("connection", &e);
            }
        });
        // One new connection a turn of the worker, as nginx's accept without multi_accept: a
        // handshake is ~0.15 ms of CPU, and a burst of a hundred accepted at once kept the
        // worker's open tunnels waiting for all of them.
        tokio::task::yield_now().await;
    }
}

/// The Unix sockets' connections dealt to this worker (src/unix.rs), one a turn as on the ports.
async fn take_unix(shared: Arc<Shared>, mut line: crate::unix::Line) {
    while let Some(crate::unix::Given { stream, listen, slot }) = line.recv().await {
        let s = match UnixStream::from_std(stream) {
            Ok(s) => s,
            Err(e) => {
                crate::log::error("accept", &format!("unix:{}: {e}", listen.path));
                continue;
            }
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            if let Err(e) = serve(shared, Sock::Unix(s), Came::Unix(listen), slot).await {
                crate::log::error("connection", &e);
            }
        });
        tokio::task::yield_now().await;
    }
}

/// Where a connection came: to a port, or to a Unix socket.
enum Came {
    Port { peer: SocketAddr, local: SocketAddr },
    Unix(Arc<crate::config::UnixListen>),
}

/// The client of a connection to a Unix socket that names nobody: 0.0.0.0, no one's address and in
/// no list of the trusted.
const NOBODY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// Little unsent data in the kernel: the next stream's bytes are not stuck behind a bulk one's,
/// so a VPN's interactive traffic (and a page) does not lag behind a download on the same
/// connection. The socket still wakes us early enough to keep the line full.
pub fn low_latency(s: &TcpStream, t: &crate::tuning::Tuning) {
    if let Some(k) = t.tcp_keepalive {
        let _ = socket2::SockRef::from(s).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(k).with_interval(k));
    }
    notsent_lowat(s, t.tcp_notsent_lowat);
}

/// What an HTTP/1.1 connection may leave unsent in the kernel, at the least: it carries one
/// request or one tunnel at a time, so its bytes hold up no other stream's, and tcp_notsent_lowat's
/// 16 KB (node mode, for HTTP/2's streams) kept a lossy line from filling: a WebSocket's download
/// at 80 ms and 0.5% loss got 550-590 Mbit/s with it and 610-630 with 128 KB (a common sysctl),
/// the line itself 700. gRPC over HTTP/2 got no faster with 128 KB: HTTP/2 keeps
/// tcp_notsent_lowat.
pub const H1_NOTSENT_LOWAT: usize = 128 << 10;

/// The connection's protocol is known: HTTP/1.1's may leave more unsent (H1_NOTSENT_LOWAT).
fn notsent_lowat_for(s: &TcpStream, t: &crate::tuning::Tuning, h2: bool) {
    if let Some(v) = lowat_for(t.tcp_notsent_lowat, h2) {
        notsent_lowat(s, v);
    }
}

/// A new TCP_NOTSENT_LOWAT for a connection that has `lowat`, if it gets one.
fn lowat_for(lowat: usize, h2: bool) -> Option<usize> {
    (!h2 && lowat > 0 && lowat < H1_NOTSENT_LOWAT).then_some(H1_NOTSENT_LOWAT)
}

fn notsent_lowat(s: &TcpStream, bytes: usize) {
    #[cfg(target_os = "linux")]
    if bytes > 0 {
        use std::os::fd::AsRawFd;
        let v: libc::c_int = bytes.min(i32::MAX as usize) as libc::c_int;
        unsafe {
            libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, (&v as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (s, bytes);
}

/// The client of a connection: its peer, or whom the PROXY header of the balancer in front names
/// where the port takes one; the address `trust` is matched against (config::trust_peer); and
/// whether the connection is this machine's own (config::is_local). None: closed without a word
/// (no header where the port must have one, a broken one, none in time, or the peer gone).
async fn front_client<S: crate::sock::Peek>(cfg: &crate::config::Config, s: &mut S, peer: SocketAddr, local: SocketAddr) -> Result<Option<(SocketAddr, std::net::IpAddr, bool)>, String> {
    let peer_ip = crate::config::canon(peer.ip());
    let client = SocketAddr::new(peer_ip, peer.port());
    let alone = Ok(Some((client, peer_ip, crate::config::is_local(peer_ip, None))));
    // Port 0 in the config: the Unix sockets' own TLS port.
    let own = crate::sockets::OWN_PORT.load(std::sync::atomic::Ordering::Relaxed);
    let Some(required) = cfg.proxy_protocol_at(local.port(), own) else { return alone };
    let front = &cfg.front;
    let allow = front.proxy_protocol.as_deref().unwrap_or_default();
    // A header from a network the config does not take it from is read (where the port must have
    // one) but not believed.
    let believed = allow.is_empty() || allow.iter().any(|n| n.contains(peer_ip));
    if !believed && !required {
        return alone;
    }
    match crate::proxyproto::read_header(s, header_wait(front)).await {
        Ok(crate::proxyproto::Header::Client(a)) if believed => {
            let named = crate::config::canon(a.ip());
            Ok(Some((SocketAddr::new(named, a.port()), crate::config::trust_peer(allow, peer_ip, Some(named)), crate::config::is_local(peer_ip, Some(named)))))
        }
        Ok(crate::proxyproto::Header::Client(_)) | Ok(crate::proxyproto::Header::Local) => alone,
        // A prober that speaks first, as a client without a balancer would.
        Ok(crate::proxyproto::Header::Missing) if required => Ok(None),
        Ok(crate::proxyproto::Header::Missing) => alone,
        // Closed before a byte (a health check, a port probe), or nothing in time.
        Err(e) if required || matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::TimedOut) => Ok(None),
        Err(e) => Err(format!("{peer}: PROXY: {e}")),
    }
}

/// How long a PROXY header may take.
fn header_wait(front: &crate::config::Front) -> Duration {
    if front.proxy_timeout_ms > 0 { Duration::from_millis(front.proxy_timeout_ms) } else { crate::tuning::get().proxy_protocol_timeout }
}

/// The client of a connection to a Unix socket: whom its PROXY header names, whatever networks
/// `proxy-protocol from` has (the socket's peer has no address; who may connect is the file's
/// mode). A header that names nobody (LOCAL, UNKNOWN), or none where it may be missing: NOBODY.
/// None: closed without a word, as on a port.
async fn unix_client(cfg: &crate::config::Config, s: &mut Sock, l: &crate::config::UnixListen) -> Result<Option<SocketAddr>, String> {
    use crate::proxyproto::Header;
    match crate::proxyproto::read_header(s, header_wait(&cfg.front)).await {
        Ok(Header::Client(a)) => Ok(Some(SocketAddr::new(crate::config::canon(a.ip()), a.port()))),
        Ok(Header::Local) => Ok(Some(NOBODY)),
        Ok(Header::Missing) => Ok((!l.proxy_required).then_some(NOBODY)),
        Err(e) if l.proxy_required || matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::TimedOut) => Ok(None),
        Err(e) => Err(format!("unix:{}: PROXY: {e}", l.path)),
    }
}

async fn serve(shared: Arc<Shared>, mut s: Sock, came: Came, slot: OpenSlot) -> Result<(), String> {
    if let Some(s) = s.tcp() {
        s.set_nodelay(crate::tuning::get().tcp_nodelay).ok();
        low_latency(s, &crate::tuning::get());
    }
    let compiled = shared.routes.load_full();
    let trusts = |ip| crate::config::trusts(&compiled.cfg.front.trusted, ip);
    let (client, local, trusted, local_peer) = match &came {
        Came::Port { peer, local } => {
            let Some((client, by, local_peer)) = front_client(&compiled.cfg, &mut s, *peer, *local).await? else { return Ok(()) };
            (client, *local, trusts(by), local_peer)
        }
        Came::Unix(l) => {
            let Some(client) = unix_client(&compiled.cfg, &mut s, l).await? else { return Ok(()) };
            // No address and no port of its own; the client's family, for a header to an upstream.
            let local = SocketAddr::new(if client.is_ipv4() { NOBODY.ip() } else { std::net::Ipv6Addr::UNSPECIFIED.into() }, 0);
            // Who may connect is the file's mode, so its header is believed; one that names nobody
            // (or none) is this machine's own connection, never a trusted address.
            let named = !client.ip().is_unspecified();
            (client, local, named && trusts(client.ip()), !named)
        }
    };
    let (h1, h2) = (compiled.cfg.h1, compiled.cfg.h2);
    drop(compiled);
    // A name no site has, or none: Caddy's alert, no handshake.
    let tn = crate::tuning::get();
    let mut peek_name = None;
    let mut groups = None;
    if let crate::sni::Hello::Name(name, g) = crate::sni::peek(&s, tn.sni_peek_timeout).await.map_err(|e| e.to_string()).unwrap_or(crate::sni::Hello::Unknown) {
        peek_name = name.clone();
        groups = Some(g);
        let certs = shared.resolver.certs.load();
        if name.as_deref().and_then(|n| certs.0.get(n)).or_else(|| certs.0.first_site()).is_none() {
            crate::sni::refuse(s).await;
            return Ok(());
        }
    }
    // A site that asks for client certificates has its own TLS config.
    let mtls = crate::tls::MTLS.load();
    let site_tls = if mtls.is_empty() { None } else { mtls.get(peek_name.as_deref()) };
    drop(mtls);
    let configs = site_tls.as_ref().map(|s| s.config.clone()).unwrap_or_else(|| shared.tls.load_full());
    let acceptor = tokio_rustls::TlsAcceptor::from(configs.get(groups.as_ref()));
    let tls = match tokio::time::timeout(tn.tls_handshake_timeout, turn::gated(acceptor.accept(s))).await {
        Ok(Ok(t)) => {
            HANDSHAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if t.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                SESSION_REUSES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            t
        }
        // Scanners and clients that give up: not worth a line.
        Ok(Err(_)) | Err(_) => {
            HANDSHAKES_FAILED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
    };
    let sni = tls.get_ref().1.server_name().map(str::to_string);
    // The site's mode: its own HTTP/2 and TCP values (the first mode's were set before the name
    // was known).
    let tn = crate::tuning::for_host(sni.as_deref());
    if !Arc::ptr_eq(&tn, &crate::tuning::get()) {
        if let Some(s) = tls.get_ref().0.tcp() {
            s.set_nodelay(tn.tcp_nodelay).ok();
            low_latency(s, &tn);
        }
    }
    let client_cert = site_tls.as_ref().map(|s| Arc::new(crate::tls::client_cert(s, tls.get_ref().1.peer_certificates())));
    let conn = Arc::new(Conn { peer: client, local, trusted, local_peer, sni, client_cert });
    let routes = shared.routes.clone();
    let alpn_h2 = match tls.get_ref().1.alpn_protocol() {
        Some(b"h2") => Some(true),
        Some(b"http/1.1") => Some(false),
        _ => None,
    };
    // No ALPN: HTTP/1.1, unless the client sends HTTP/2's preface (rare enough to leave as it is).
    if let Some(s) = tls.get_ref().0.tcp() {
        notsent_lowat_for(s, &tn, alpn_h2 == Some(true));
    }
    let busy = crate::busy::Busy::new(alpn_h2);
    let held = busy.clone();
    let once = tn.idle_timeout.is_zero();
    let svc = service_fn(move |req| {
        let (routes, conn) = (routes.clone(), conn.clone());
        holding(&held, once, req, move |req| crate::proxy::handle(routes, conn, req))
    });
    let b = builder(h1, h2, &tn);
    // Errors here are a client gone mid-way: nothing to say.
    let c = b.serve_connection_with_upgrades(TokioIo::new(Counted { io: tls, _slot: slot, busy: busy.clone() }), svc);
    graceful(c, &busy, &tn, |c| c.graceful_shutdown()).await;
    Ok(())
}

/// A worker's turn: what its runtime runs between two looks at the sockets. A TLS handshake is
/// 70-230 us of CPU in one or two polls, and new connections come in bunches (a phone network's
/// reconnects, a storm of them): a turn that does fifty of them keeps every tunnel's bytes that
/// came meanwhile waiting 10 ms and more. So the handshakes of a turn get a budget of CPU, and
/// those that find it spent wait in the worker's lines, first come first served: one of new
/// handshakes, one of started ones (polled before: the client's answer came). Each one done
/// wakes the next while the budget lasts, and the worker's pump, a task that waits a turn at a
/// time while anyone waits, starts each turn with a fresh budget and wakes the first. While new
/// ones wait, started ones get half the budget: a client that drips its handshake a byte at a
/// time cannot keep new ones out (with 1000 such, new handshakes waited 1.5 s when started ones
/// went first), and a real client's second half does not wait behind every new one (a storm's
/// tunnels took 382 ms to open at p99 when it did). Tunnels that keep a worker busy do not keep
/// new connections out either: each turn does a budget's worth.
pub mod turn {
    use std::cell::Cell;
    use std::collections::{HashMap, VecDeque};
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    /// Handshake CPU a turn.
    pub const BUDGET: Duration = Duration::from_micros(500);
    /// A turn longer than this is taken as over: what was spent before does not count.
    const WINDOW: Duration = Duration::from_millis(2);

    thread_local! {
        /// The CPU spent this turn by new and by started handshakes, and when the turn began.
        static TURN: Cell<(Duration, Duration, Option<Instant>)> = const { Cell::new((Duration::ZERO, Duration::ZERO, None)) };
        /// The worker's lines of handshakes waiting for budget.
        static LINE: Arc<Mutex<Line>> = Arc::new(Mutex::new(Line::default()));
    }

    /// This turn's spending, (new, started); a turn past its window starts over.
    fn spent() -> (Duration, Duration) {
        let now = Instant::now();
        TURN.with(|t| {
            let (n, s, since) = t.get();
            match since {
                Some(at) if now.saturating_duration_since(at) < WINDOW => (n, s),
                _ => {
                    t.set((Duration::ZERO, Duration::ZERO, Some(now)));
                    (Duration::ZERO, Duration::ZERO)
                }
            }
        })
    }

    fn spend(started: bool, d: Duration) {
        TURN.with(|t| {
            let (n, s, since) = t.get();
            t.set(if started { (n, s + d, since) } else { (n + d, s, since) });
        });
    }

    #[derive(Default)]
    struct Line {
        next_id: u64,
        /// In order of coming, new ones and started ones; may still hold some that are gone,
        /// skipped at the front.
        new: VecDeque<u64>,
        started: VecDeque<u64>,
        waiting: HashMap<u64, Waker>,
        /// The one woken to go next.
        granted: Option<u64>,
        pump: bool,
    }

    impl Line {
        fn front(&mut self, started: bool) -> Option<u64> {
            let (q, waiting) = if started { (&mut self.started, &self.waiting) } else { (&mut self.new, &self.waiting) };
            while let Some(&id) = q.front() {
                if waiting.contains_key(&id) {
                    return Some(id);
                }
                q.pop_front();
            }
            if q.capacity() > 1024 {
                // After a storm: give its memory back.
                q.shrink_to_fit();
            }
            None
        }

        fn is_empty(&mut self) -> bool {
            let empty = self.front(false).is_none() && self.front(true).is_none();
            if empty && self.waiting.capacity() > 1024 {
                self.waiting.shrink_to_fit();
            }
            empty
        }

        /// May one of this kind go now? Within the budget, and a started one within half of it
        /// while new ones wait.
        fn may(&mut self, started: bool) -> bool {
            let (n, s) = spent();
            n + s < BUDGET && (!started || s < BUDGET / 2 || self.front(false).is_none())
        }

        /// Who goes next: a started one while it may, else a new one.
        fn next(&mut self) -> Option<u64> {
            if self.granted.is_some() {
                return None;
            }
            let id = if self.front(true).is_some() && self.may(true) {
                self.front(true)
            } else if self.may(false) {
                self.front(false)
            } else {
                None
            }?;
            self.granted = Some(id);
            Some(id)
        }

        fn wake_next(&mut self) -> Option<Waker> {
            self.next().map(|id| self.waiting[&id].clone())
        }
    }

    fn lock(l: &Mutex<Line>) -> MutexGuard<'_, Line> {
        l.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The worker's pump: while anyone waits, a fresh budget each turn and the first woken.
    async fn pump(line: Arc<Mutex<Line>>) {
        struct Gone(Arc<Mutex<Line>>);
        impl Drop for Gone {
            fn drop(&mut self) {
                lock(&self.0).pump = false;
            }
        }
        let _gone = Gone(line.clone());
        loop {
            tokio::task::yield_now().await;
            TURN.with(|t| t.set((Duration::ZERO, Duration::ZERO, Some(Instant::now()))));
            let w = {
                let mut l = lock(&line);
                if l.is_empty() {
                    return;
                }
                l.wake_next()
            };
            if let Some(w) = w {
                w.wake();
            }
        }
    }

    /// A handshake polled within its worker's budget.
    pub struct Gated<F> {
        f: Pin<Box<F>>,
        /// Polled before: the client's answer came.
        started: bool,
        /// Its place in a line.
        place: Option<(Arc<Mutex<Line>>, u64)>,
    }

    pub fn gated<F: Future>(f: F) -> Gated<F> {
        Gated { f: Box::pin(f), started: false, place: None }
    }

    impl<F: Future> Future for Gated<F> {
        type Output = F::Output;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
            let this = &mut *self;
            let started = this.started;
            let line = match &this.place {
                Some((line, _)) => line.clone(),
                None => LINE.with(Arc::clone),
            };
            {
                let mut l = lock(&line);
                match this.place.as_ref().map(|p| p.1) {
                    Some(id) => {
                        if l.granted != Some(id) {
                            l.waiting.insert(id, cx.waker().clone());
                            return Poll::Pending;
                        }
                        l.granted = None;
                        if !l.may(started) {
                            // Others spent the turn meanwhile: the pump wakes the first next turn.
                            l.waiting.insert(id, cx.waker().clone());
                            return Poll::Pending;
                        }
                        l.waiting.remove(&id);
                        this.place = None;
                    }
                    None => {
                        if l.front(started).is_some() || !l.may(started) {
                            let id = l.next_id;
                            l.next_id += 1;
                            if started {
                                l.started.push_back(id);
                            } else {
                                l.new.push_back(id);
                            }
                            l.waiting.insert(id, cx.waker().clone());
                            this.place = Some((line.clone(), id));
                            let start_pump = !std::mem::replace(&mut l.pump, true);
                            let w = l.wake_next();
                            drop(l);
                            if start_pump {
                                tokio::spawn(pump(line));
                            }
                            if let Some(w) = w {
                                w.wake();
                            }
                            return Poll::Pending;
                        }
                    }
                }
            }
            let now = Instant::now();
            let r = this.f.as_mut().poll(cx);
            spend(started, now.elapsed());
            this.started = true;
            let w = lock(&line).wake_next();
            if let Some(w) = w {
                w.wake();
            }
            r
        }
    }

    impl<F> Drop for Gated<F> {
        /// One gone from a line (its client gone, its time up, the worker stopping) passes on
        /// its turn if it had been woken to go next.
        fn drop(&mut self) {
            if let Some((line, id)) = self.place.take() {
                let w = {
                    let mut l = lock(&line);
                    l.waiting.remove(&id);
                    if l.granted == Some(id) {
                        l.granted = None;
                        l.wake_next()
                    } else {
                        None
                    }
                };
                if let Some(w) = w {
                    w.wake();
                }
            }
        }
    }

    /// How many wait in this worker's lines.
    #[cfg(test)]
    pub fn waiting() -> usize {
        LINE.with(|l| lock(l).waiting.len())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn http1_leaves_more_unsent_than_http2() {
        use super::{lowat_for, H1_NOTSENT_LOWAT};
        // Node mode's 16 KB: HTTP/2 keeps it, HTTP/1.1 gets 128 KB.
        assert_eq!(lowat_for(16 << 10, true), None);
        assert_eq!(lowat_for(16 << 10, false), Some(H1_NOTSENT_LOWAT));
        // Off (the kernel's) and more than 128 KB are left as they are.
        assert_eq!(lowat_for(0, false), None);
        assert_eq!(lowat_for(256 << 10, false), None);
    }

    /// A poll that takes `d` of CPU, then is done (and counted).
    async fn busy(d: std::time::Duration, done: std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        let t = std::time::Instant::now();
        while t.elapsed() < d {
            std::hint::spin_loop();
        }
        done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The most handshakes done between two turns of a tunnel's task beside fifty that come at
    /// once, 300 us of CPU each, gated or not; all fifty get done.
    fn handshakes_between(gate: bool) -> usize {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let done = Arc::new(AtomicUsize::new(0));
        let between = rt.block_on(async {
            let seen = done.clone();
            let tunnel = tokio::spawn(async move {
                // The most handshakes done between two of the tunnel's turns.
                let mut most = 0;
                let mut last = seen.load(Ordering::Relaxed);
                while last < 50 {
                    tokio::task::yield_now().await;
                    let now = seen.load(Ordering::Relaxed);
                    most = most.max(now - last);
                    last = now;
                }
                most
            });
            tokio::task::yield_now().await;
            let hs: Vec<_> = (0..50)
                .map(|_| {
                    let f = busy(Duration::from_micros(300), done.clone());
                    if gate {
                        tokio::spawn(async move { super::turn::gated(f).await })
                    } else {
                        tokio::spawn(f)
                    }
                })
                .collect();
            for h in hs {
                h.await.unwrap();
            }
            tunnel.await.unwrap()
        });
        assert_eq!(done.load(Ordering::Relaxed), 50);
        between
    }

    /// A tunnel's task beside a bunch of handshakes runs after a turn's budget of them (two),
    /// not after all of them.
    #[test]
    fn a_bunch_of_handshakes_waits_its_turn() {
        // Ungated: all fifty (15 ms of CPU) between two of the tunnel's turns.
        assert!(handshakes_between(false) >= 40);
        let gated = handshakes_between(true);
        assert!(gated <= 4, "{gated}");
    }

    /// `n` handshakes of 150 us each at once beside a tunnel's task: how long till all are
    /// done, and the tunnel's longest wait.
    fn backlog(n: usize, gate: bool) -> (std::time::Duration, std::time::Duration) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let done = Arc::new(AtomicUsize::new(0));
        rt.block_on(async {
            let seen = done.clone();
            let tunnel = tokio::spawn(async move {
                let mut worst = Duration::ZERO;
                let mut last = Instant::now();
                while seen.load(Ordering::Relaxed) < n {
                    tokio::task::yield_now().await;
                    worst = worst.max(last.elapsed());
                    last = Instant::now();
                }
                worst
            });
            tokio::task::yield_now().await;
            let t = Instant::now();
            let hs: Vec<_> = (0..n)
                .map(|_| {
                    let f = busy(Duration::from_micros(150), done.clone());
                    if gate {
                        tokio::spawn(async move { super::turn::gated(f).await })
                    } else {
                        tokio::spawn(f)
                    }
                })
                .collect();
            for h in hs {
                h.await.unwrap();
            }
            (t.elapsed(), tunnel.await.unwrap())
        })
    }

    /// A line of thousands costs a turn a budget's worth of them, not a look at each: all are
    /// done in about the time they take ungated, and a tunnel waits a turn, not the line.
    #[test]
    fn a_long_line_is_not_walked_each_turn() {
        let (all, worst) = backlog(4000, false);
        let (gated_all, gated_worst) = backlog(4000, true);
        eprintln!("4000 handshakes of 150 us: ungated {all:?} (tunnel waited {worst:?}), gated {gated_all:?} (tunnel waited {gated_worst:?})");
        assert!(gated_all < all * 3 / 2 + std::time::Duration::from_millis(100), "{gated_all:?} vs {all:?}");
        assert!(gated_worst * 10 < worst, "{gated_worst:?} vs {worst:?}");
        assert_eq!(super::turn::waiting(), 0);
    }

    /// Handshakes that leave the line, by their timeout or their client going, at any place in
    /// it (the first waiting for the next turn, one just woken), pass the turn on: the others are
    /// all done, on a worker with nothing else to do, and the line is left empty.
    #[test]
    fn leaving_the_line_passes_the_turn_on() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let done = Arc::new(AtomicUsize::new(0));
        let (finished, timed_out, aborted) = rt.block_on(async {
            let mut hs = Vec::new();
            for i in 0..600u64 {
                let f = super::turn::gated(busy(Duration::from_micros(100), done.clone()));
                hs.push(tokio::spawn(async move {
                    if i % 3 == 0 {
                        // A timeout of 1-30 ms: some time out deep in the line, some near its head.
                        tokio::time::timeout(Duration::from_millis(1 + i % 30), f).await.is_ok()
                    } else {
                        f.await;
                        true
                    }
                }));
            }
            // Some clients gone while waiting.
            for (i, h) in hs.iter().enumerate() {
                if i % 7 == 1 {
                    h.abort();
                }
                if i % 50 == 0 {
                    tokio::task::yield_now().await;
                }
            }
            let all = tokio::time::timeout(Duration::from_secs(10), async {
                let (mut ok, mut late, mut gone) = (0, 0, 0);
                for h in hs {
                    match h.await {
                        Ok(true) => ok += 1,
                        Ok(false) => late += 1,
                        Err(_) => gone += 1,
                    }
                }
                (ok, late, gone)
            });
            all.await.expect("the line stalled")
        });
        eprintln!("{finished} done, {timed_out} timed out, {aborted} gone");
        assert!(timed_out > 0 && aborted > 0);
        assert_eq!(finished + timed_out + aborted, 600);
        assert_eq!(done.load(Ordering::Relaxed), finished);
        assert_eq!(super::turn::waiting(), 0);
    }

    /// A worker stopped with a line (a stop, a reload) leaves nothing of it behind.
    #[test]
    fn a_stop_with_a_line_leaves_nothing() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;
        use std::time::Duration;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let done = Arc::new(AtomicUsize::new(0));
        rt.block_on(async {
            for _ in 0..1000 {
                tokio::spawn(super::turn::gated(busy(Duration::from_micros(100), done.clone())));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(super::turn::waiting() > 0);
        });
        drop(rt);
        assert_eq!(super::turn::waiting(), 0);
    }

    /// A handshake is two turns of CPU with the client's answer between: the second does not
    /// wait behind a line of new ones. Two thousand at once, 100 us, the answer 1 ms later,
    /// 50 us: the longest from the first poll to done.
    #[test]
    fn a_started_handshake_goes_first() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (longest, all) = rt.block_on(async {
            let t = Instant::now();
            let hs: Vec<_> = (0..2000)
                .map(|_| {
                    let first = Arc::new(std::sync::Mutex::new(None::<Instant>));
                    let seen = first.clone();
                    let h = tokio::spawn(super::turn::gated(async move {
                        *seen.lock().unwrap() = Some(Instant::now());
                        let spin = |d: Duration| {
                            let t = Instant::now();
                            while t.elapsed() < d {
                                std::hint::spin_loop();
                            }
                        };
                        spin(Duration::from_micros(100));
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        spin(Duration::from_micros(50));
                        Instant::now()
                    }));
                    (first, h)
                })
                .collect();
            let mut longest = Duration::ZERO;
            for (first, h) in hs {
                let done = h.await.unwrap();
                longest = longest.max(done - first.lock().unwrap().unwrap());
            }
            (longest, t.elapsed())
        });
        eprintln!("2000 handshakes of two halves: all in {all:?}, the longest from its start {longest:?}");
        assert!(longest * 4 < all, "{longest:?} of {all:?}");
        assert_eq!(super::turn::waiting(), 0);
    }


    fn rv_spin(d: std::time::Duration) {
        let t = std::time::Instant::now();
        while t.elapsed() < d {
            std::hint::spin_loop();
        }
    }

    /// Started handshakes that an attacker keeps waking (a byte at a time after its ClientHello:
    /// each poll 3 us, every `every`), `n` of them for 1.5 s, beside 200 new handshakes of 150 us
    /// that come at 0.3 s: how long the new ones take, gated or not.
    fn rv_drip(n: usize, every_ms: u64, gate: bool) -> (std::time::Duration, std::time::Duration, usize) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let t0 = Instant::now();
            let end = t0 + Duration::from_millis(1800);
            let polls = Arc::new(AtomicUsize::new(0));
            let mut att = Vec::new();
            for _ in 0..n {
                let polls = polls.clone();
                let f = async move {
                    rv_spin(Duration::from_micros(150));
                    while Instant::now() < end {
                        tokio::time::sleep(Duration::from_millis(every_ms)).await;
                        polls.fetch_add(1, Ordering::Relaxed);
                        rv_spin(Duration::from_micros(3));
                    }
                };
                att.push(if gate { tokio::spawn(async move { super::turn::gated(f).await }) } else { tokio::spawn(f) });
            }
            tokio::time::sleep_until((t0 + Duration::from_millis(300)).into()).await;
            let mut legit = Vec::new();
            for _ in 0..200 {
                let f = async move {
                    let s = Instant::now();
                    rv_spin(Duration::from_micros(150));
                    s
                };
                let at = Instant::now();
                let h = if gate { tokio::spawn(async move { super::turn::gated(f).await }) } else { tokio::spawn(f) };
                legit.push((at, h));
            }
            let mut lat = Vec::new();
            for (at, h) in legit {
                let _ = h.await.unwrap();
                lat.push(at.elapsed());
            }
            lat.sort();
            for a in att {
                a.await.unwrap();
            }
            (lat[lat.len() / 2], lat[lat.len() - 1], polls.load(Ordering::Relaxed))
        })
    }

    /// Clients that drip their handshakes do not keep new ones out. 1000 of them
    /// woken every 5 ms: new ones waited 1.53 s at p50 when started ones went first (23 ms
    /// ungated).
    #[test]
    fn a_drip_does_not_keep_new_handshakes_out() {
        let (quiet, _, _) = rv_drip(0, 5, true);
        eprintln!("200 new ones gated, no drips: p50 {quiet:?}");
        let (p50u, maxu, _) = rv_drip(1000, 5, false);
        let (p50g, maxg, _) = rv_drip(1000, 5, true);
        eprintln!("1000 drips every 5 ms: 200 new ones ungated p50 {p50u:?} max {maxu:?}; gated p50 {p50g:?} max {maxg:?}");
        assert!(p50g < std::time::Duration::from_millis(300), "{p50g:?} (ungated {p50u:?})");
    }

    /// Random lives in the line: two halves with a wait between, timeouts, aborts at random
    /// moments (the first waiting for its turn included), panics inside a handshake. Every one
    /// left must finish, and the line be empty, on a worker with nothing else to do.
    #[test]
    fn the_line_survives_random_lives() {
        use std::time::{Duration, Instant};
        for seed in 1..21u64 {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            let r = rt.block_on(async move {
                let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
                let mut next = move || {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    rng
                };
                let mut hs = Vec::new();
                for i in 0..400u64 {
                    let a = 20 + next() % 300;
                    let b = next() % 150;
                    let wait = next() % 3;
                    let panic = next() % 23 == 0;
                    let tmo = if next() % 4 == 0 { Some(1 + next() % 25) } else { None };
                    let f = super::turn::gated(async move {
                        rv_spin(Duration::from_micros(a));
                        if wait > 0 {
                            tokio::time::sleep(Duration::from_millis(wait)).await;
                        }
                        if panic {
                            panic!("handshake {i} panics");
                        }
                        rv_spin(Duration::from_micros(b));
                    });
                    hs.push(tokio::spawn(async move {
                        match tmo {
                            Some(ms) => {
                                let _ = tokio::time::timeout(Duration::from_millis(ms), f).await;
                            }
                            None => f.await,
                        }
                    }));
                    if next() % 40 == 0 {
                        tokio::task::yield_now().await;
                    }
                }
                // Aborts at random moments while the line moves.
                let t = Instant::now();
                while t.elapsed() < Duration::from_millis(40) {
                    let k = (next() % 400) as usize;
                    if next() % 3 == 0 {
                        hs[k].abort();
                    }
                    if next() % 2 == 0 {
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(Duration::from_micros(300)).await;
                    }
                }
                tokio::time::timeout(Duration::from_secs(10), async {
                    let (mut ok, mut gone) = (0, 0);
                    for h in hs {
                        match h.await {
                            Ok(()) => ok += 1,
                            Err(_) => gone += 1,
                        }
                    }
                    (ok, gone)
                })
                .await
            });
            let w = super::turn::waiting();
            drop(rt);
            let (ok, gone) = r.unwrap_or_else(|_| panic!("seed {seed}: the line stalled"));
            assert_eq!(w, 0, "seed {seed}: {w} left in the line");
            if seed % 10 == 1 {
                eprintln!("RV line fuzz seed {seed}: {ok} done or timed out, {gone} aborted or panicked");
            }
        }
    }
}
