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
use tokio::net::{TcpListener, TcpStream};

use crate::proxy::{Compiled, Conn};

/// Client connections open now (settings.conf's max_connections).
pub static OPEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Counted for the status API.
pub static ACCEPTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static DROPPED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static HANDSHAKES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static HANDSHAKES_FAILED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static SESSION_REUSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct OpenSlot;

impl Drop for OpenSlot {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// A place for one more connection, unless max_connections is reached.
fn take_slot() -> Option<OpenSlot> {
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
    pub tls: ArcSwap<rustls::ServerConfig>,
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
    b.http1().timer(TokioTimer::new()).title_case_headers(true).preserve_header_case(true).header_read_timeout(t.header_read_timeout).max_buf_size(t.max_header_size.max(8192)).keep_alive(true);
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

/// Runs a worker: accepts on its own sockets until the process ends.
pub async fn worker(shared: Arc<Shared>, https: Vec<std::net::TcpListener>, http: Vec<std::net::TcpListener>) {
    for http in http {
        let shared = shared.clone();
        let http = TcpListener::from_std(http).expect("listener");
        tokio::spawn(async move {
            let routes = shared.routes.clone();
            loop {
                let Ok((s, peer)) = http.accept().await else {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                s.set_nodelay(true).ok();
                let Some(slot) = take_slot() else { continue };
                let routes = routes.clone();
                let local = s.local_addr().unwrap_or(peer);
                tokio::spawn(async move {
                    let _slot = slot;
                    let conn = Arc::new(crate::proxy::Conn { peer, local, trusted: false, sni: None, client_cert: None });
                    // HTTP/1.1, and HTTP/2 without TLS (h2c) for those who ask for it.
                    let mut b = auto::Builder::new(TokioExecutor::new());
                    b.http1().timer(TokioTimer::new()).title_case_headers(true).header_read_timeout(crate::tuning::get().header_read_timeout);
                    let _ = b.serve_connection_with_upgrades(TokioIo::new(s), service_fn(move |req| crate::proxy::plain(routes.clone(), conn.clone(), req))).await;
                });
            }
        });
    }
    if https.is_empty() {
        // No TLS port (HAProxy's mode tcp alone): the redirect port only, if any.
        std::future::pending::<()>().await;
        return;
    }
    let mut https = https.into_iter();
    let first = https.next().expect("a TLS port");
    for more in https {
        let shared = shared.clone();
        tokio::spawn(accept_tls(shared, TcpListener::from_std(more).expect("listener")));
    }
    accept_tls(shared, TcpListener::from_std(first).expect("listener")).await;
}

async fn accept_tls(shared: Arc<Shared>, https: TcpListener) {
    loop {
        let (s, peer) = match https.accept().await {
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
            let _slot = slot;
            if let Err(e) = serve(shared, s, peer).await {
                crate::log::error("connection", &e);
            }
        });
    }
}

/// Little unsent data in the kernel: the next stream's bytes are not stuck behind a bulk one's,
/// so a VPN's interactive traffic (and a page) does not lag behind a download on the same
/// connection. The socket still wakes us early enough to keep the line full.
pub fn low_latency(s: &TcpStream, t: &crate::tuning::Tuning) {
    if let Some(k) = t.tcp_keepalive {
        let _ = socket2::SockRef::from(s).set_tcp_keepalive(&socket2::TcpKeepalive::new().with_time(k).with_interval(k));
    }
    #[cfg(target_os = "linux")]
    if t.tcp_notsent_lowat > 0 {
        use std::os::fd::AsRawFd;
        let v: libc::c_int = t.tcp_notsent_lowat.min(i32::MAX as usize) as libc::c_int;
        unsafe {
            libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, (&v as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = s;
}

async fn serve(shared: Arc<Shared>, mut s: TcpStream, peer: SocketAddr) -> Result<(), String> {
    s.set_nodelay(crate::tuning::get().tcp_nodelay).ok();
    low_latency(&s, &crate::tuning::get());
    let local = s.local_addr().map_err(|e| e.to_string())?;
    let compiled = shared.routes.load_full();
    let front = &compiled.cfg.front;
    let peer_ip = crate::config::canon(peer.ip());
    let mut client = SocketAddr::new(peer_ip, peer.port());
    // A balancer in front: its PROXY header names the client.
    // Port 0: the Unix sockets' own TLS port.
    let own = crate::sockets::OWN_PORT.load(std::sync::atomic::Ordering::Relaxed);
    let pp_here = compiled.cfg.pp_ports.is_empty() || compiled.cfg.pp_ports.iter().any(|p| *p == local.port() || (*p == 0 && local.port() == own));
    if let Some(allow) = front.proxy_protocol.as_ref().filter(|_| pp_here) {
        if allow.is_empty() || allow.iter().any(|n| n.contains(peer_ip)) {
            let wait = if front.proxy_timeout_ms > 0 { Duration::from_millis(front.proxy_timeout_ms) } else { crate::tuning::get().proxy_protocol_timeout };
            match crate::proxyproto::read_header(&mut s, wait).await {
                Ok(Some(a)) => client = SocketAddr::new(crate::config::canon(a.ip()), a.port()),
                Ok(None) => {}
                // Closed before a byte (a health check, a port probe): nothing to say.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(format!("{peer}: PROXY: {e}")),
            }
        }
    }
    let trusted = front.trusted.iter().any(|n| n.contains(client.ip()) || n.contains(peer_ip));
    let (h1, h2) = (compiled.cfg.h1, compiled.cfg.h2);
    drop(compiled);
    // A name no site has, or none: Caddy's alert, no handshake.
    let tn = crate::tuning::get();
    let mut peek_name = None;
    if let crate::sni::Hello::Name(name) = crate::sni::peek(&s, tn.sni_peek_timeout).await.map_err(|e| e.to_string()).unwrap_or(crate::sni::Hello::Unknown) {
        peek_name = name.clone();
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
    let acceptor = tokio_rustls::TlsAcceptor::from(site_tls.as_ref().map(|s| s.config.clone()).unwrap_or_else(|| shared.tls.load_full()));
    let tls = match tokio::time::timeout(tn.tls_handshake_timeout, acceptor.accept(s)).await {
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
        tls.get_ref().0.set_nodelay(tn.tcp_nodelay).ok();
        low_latency(tls.get_ref().0, &tn);
    }
    let client_cert = site_tls.as_ref().map(|s| Arc::new(crate::tls::client_cert(s, tls.get_ref().1.peer_certificates())));
    let conn = Arc::new(Conn { peer: client, local, trusted, sni, client_cert });
    let routes = shared.routes.clone();
    let svc = service_fn(move |req| crate::proxy::handle(routes.clone(), conn.clone(), req));
    let b = builder(h1, h2, &tn);
    // Errors here are a client gone mid-way: nothing to say.
    let _ = b.serve_connection_with_upgrades(TokioIo::new(tls), svc).await;
    Ok(())
}
