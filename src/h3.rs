//! HTTP/3 over QUIC (nginx's `listen ... quic` with `http3 on`): a UDP port with the TLS
//! port's certificates; its requests go the same way as HTTP/1.1's and HTTP/2's.
//!
//! On a VPN node UDP 443 is Hysteria's: HTTP/3 is only on when the config asks for it.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use http::{Request, Response};
use http_body::Frame;
use http_body_util::BodyExt;
use quinn::crypto::ServerConfig as _;
use tokio::sync::mpsc;

use crate::body::BoxError;

/// The request's body, read from the QUIC stream by a task of its own.
pub struct H3Body {
    rx: mpsc::Receiver<Result<Frame<Bytes>, BoxError>>,
    done: bool,
}

impl hyper::body::Body for H3Body {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.done {
            return Poll::Ready(None);
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(None) => {
                self.done = true;
                Poll::Ready(None)
            }
            other => other,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.done
    }
}

/// The TLS config for QUIC: the same certificates, ALPN h3, TLS 1.3 alone; the key exchange
/// group chosen from the client's hello as on TCP (tls_groups).
fn quic_config(resolver: Arc<crate::tls::Resolver>) -> Result<quinn::ServerConfig, String> {
    let configs = crate::tls::Configs::new(|provider, _| {
        let mut c = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).expect("TLS 1.3").with_no_client_auth().with_cert_resolver(resolver.clone());
        c.alpn_protocols = vec![b"h3".to_vec()];
        c.max_early_data_size = 0;
        c
    });
    let grouped = Grouped(configs.map(|c| quinn::crypto::rustls::QuicServerConfig::try_from(c.clone()).map(Arc::new).map_err(|e| e.to_string()))?);
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(grouped));
    let mut t = quinn::TransportConfig::default();
    let tn = crate::tuning::get();
    // Idle as nginx's QUIC (3 min), pings as HTTP/2's keepalive.
    t.max_idle_timeout(quinn::IdleTimeout::try_from(std::time::Duration::from_secs(180)).ok());
    t.keep_alive_interval(tn.h2_keepalive);
    // Windows as wide as HTTP/2's: a fast line stays full over a long way.
    let win = (tn.h2_stream_window as u64).clamp(1 << 20, 64 << 20);
    t.stream_receive_window(quinn::VarInt::from_u64(win).unwrap_or(quinn::VarInt::MAX));
    t.receive_window(quinn::VarInt::from_u64(win.saturating_mul(4)).unwrap_or(quinn::VarInt::MAX));
    t.send_window(win.saturating_mul(4));
    t.max_concurrent_bidi_streams(quinn::VarInt::from_u32(tn.h2_max_streams.clamp(1, 100_000)));
    // BBR, as Linux's TCP has it: quinn's Cubic carried 4 Mbit/s over a line that loses 0.5% (src/h3cc.rs).
    t.congestion_controller_factory(Arc::new(crate::h3cc::Factory { initial_window: crate::h3cc::INITIAL_WINDOW }));
    sc.transport_config(Arc::new(t));
    Ok(sc)
}

/// QUIC's TLS with the group and the order of cipher suites chosen from the hello, as on TCP
/// (quic-go's are crypto/tls's): the session starts on every group's config, and once the
/// ClientHello (in CRYPTO frames) is whole, the config it gets takes over before it has read a
/// byte.
struct Grouped(crate::tls::Configs<Arc<quinn::crypto::rustls::QuicServerConfig>>);

impl quinn::crypto::ServerConfig for Grouped {
    fn initial_keys(&self, version: u32, dst_cid: &quinn::ConnectionId) -> Result<quinn::crypto::Keys, quinn::crypto::UnsupportedVersion> {
        self.0.all.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &quinn::ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.0.all.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(self: Arc<Self>, version: u32, params: &quinn_proto::transport_parameters::TransportParameters) -> Box<dyn quinn::crypto::Session> {
        let inner = self.0.all.clone().start_session(version, params);
        Box::new(Choosing { cfg: self, version, params: *params, inner, hello: Some(Vec::new()) })
    }
}

struct Choosing {
    cfg: Arc<Grouped>,
    version: u32,
    params: quinn_proto::transport_parameters::TransportParameters,
    inner: Box<dyn quinn::crypto::Session>,
    /// The ClientHello's bytes so far; none once the session of its group has them.
    hello: Option<Vec<u8>>,
}

impl quinn::crypto::Session for Choosing {
    fn initial_keys(&self, dst_cid: &quinn::ConnectionId, side: quinn::Side) -> quinn::crypto::Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn std::any::Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn quinn::crypto::HeaderKey>, Box<dyn quinn::crypto::PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, quinn_proto::TransportError> {
        let Some(hello) = self.hello.as_mut() else { return self.inner.read_handshake(buf) };
        hello.extend_from_slice(buf);
        // A handshake message: its type (1, ClientHello), its length in three bytes.
        let whole = hello.len() >= 4 && hello.len() >= 4 + ((hello[1] as usize) << 16 | (hello[2] as usize) << 8 | hello[3] as usize);
        if !whole && hello.len() < 1 << 16 {
            return Ok(false);
        }
        let hello = self.hello.take().unwrap_or_default();
        if let crate::sni::Hello::Name(_, h) = crate::sni::parse(&hello) {
            self.inner = self.cfg.0.get(Some(&h)).start_session(self.version, &self.params);
        }
        self.inner.read_handshake(&hello)
    }

    fn transport_parameters(&self) -> Result<Option<quinn_proto::transport_parameters::TransportParameters>, quinn_proto::TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<quinn::crypto::Keys> {
        self.inner.write_handshake(buf)
    }

    fn next_1rtt_keys(&mut self) -> Option<quinn::crypto::KeyPair<Box<dyn quinn::crypto::PacketKey>>> {
        self.inner.next_1rtt_keys()
    }

    fn is_valid_retry(&self, orig_dst_cid: &quinn::ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(&self, output: &mut [u8], label: &[u8], context: &[u8]) -> Result<(), quinn::crypto::ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

/// A UDP socket for the port, as the TCP ones: both address families, others may share it.
fn udp(port: u16, local: bool) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let bind = |domain: Domain, addr: SocketAddr| -> std::io::Result<Socket> {
        let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        if domain == Domain::IPV6 {
            s.set_only_v6(false)?;
        }
        s.set_reuse_address(true)?;
        s.bind(&addr.into())?;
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

/// Starts HTTP/3 on a UDP port (on the runtime this is called on).
pub fn start(port: u16, local: bool, resolver: Arc<crate::tls::Resolver>, routes: Arc<arc_swap::ArcSwap<crate::proxy::Compiled>>) -> Result<(), String> {
    let sc = quic_config(resolver)?;
    let sock = udp(port, local).map_err(|e| format!("UDP port {port}: {e}"))?;
    let ep = quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(sc), sock, Arc::new(quinn::TokioRuntime)).map_err(|e| format!("UDP port {port}: {e}"))?;
    // The stop: no new connections; those open get GOAWAY and go on.
    let quiet = ep.clone();
    tokio::spawn(async move {
        crate::server::stopping().await;
        quiet.set_server_config(None);
    });
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            let routes = routes.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                crate::server::H3_ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                crate::server::H3_OPEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                connection(conn, port, routes).await;
                crate::server::H3_OPEN.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
            });
        }
    });
    Ok(())
}

async fn connection(conn: quinn::Connection, port: u16, routes: Arc<arc_swap::ArcSwap<crate::proxy::Compiled>>) {
    crate::server::HANDSHAKES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let peer = SocketAddr::new(crate::config::canon(conn.remote_address().ip()), conn.remote_address().port());
    let sni = conn.handshake_data().and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok()).and_then(|h| h.server_name.clone());
    let local = SocketAddr::new(conn.local_ip().unwrap_or(std::net::Ipv4Addr::UNSPECIFIED.into()), port);
    let compiled = routes.load_full();
    let trusted = crate::config::trusts(&compiled.cfg.front.trusted, peer.ip());
    drop(compiled);
    // HTTP/3 asks for no client certificate: a site that wants one is not served here.
    if crate::tls::MTLS.load().get(sni.as_deref()).is_some() {
        conn.close(quinn::VarInt::from_u32(0x0101), b"client certificate needed: use HTTP/1.1 or HTTP/2");
        return;
    }
    let c = Arc::new(crate::proxy::Conn { peer, local, trusted, local_peer: crate::config::canon(peer.ip()).is_loopback(), sni, client_cert: None });
    let watch = crate::h3io::Watch::default();
    let closed = conn.clone();
    let Ok(mut h3c) = h3::server::Connection::<_, Bytes>::new(crate::h3io::Connection::new(conn, watch.clone())).await else { return };
    let busy = crate::busy::Busy::quic(closed.clone());
    let tn = crate::tuning::for_host(c.sni.as_deref());
    let mut going = false;
    loop {
        let next = tokio::select! {
            next = h3c.accept() => next,
            // The stop, no request for idle_timeout (QUIC's own idle time is kept up by the
            // client's pings), or too many streams without a request: GOAWAY.
            _ = async { tokio::select! { _ = crate::server::stopping() => {}, _ = busy.idle(tn.idle_timeout, tn.header_read_timeout) => {}, _ = busy.draining() => {} } }, if !going => {
                going = true;
                let _ = h3c.shutdown(0).await;
                continue;
            }
            // Told to go: closed once its requests are done, not when the client gets to it.
            _ = busy.quiet(), if going => break,
        };
        match next {
            Ok(Some(resolver)) => {
                let (c, routes, watch, busy) = (c.clone(), routes.clone(), watch.clone(), busy.clone());
                let wait = tn.header_read_timeout;
                // A stream whose headers are still coming keeps the connection (from the idle
                // timer and a GOAWAY's close) for header_read_timeout at most: its request is
                // answered, and one that has no headers by then keeps nothing up.
                let held = busy.hold();
                tokio::spawn(async move {
                    let _held = held;
                    let Ok(Ok((req, stream))) = tokio::time::timeout(wait, resolver.resolve_request()).await else {
                        busy.headless();
                        return;
                    };
                    // The client stops the stream, or the connection ends: the request is dropped
                    // where it is (waiting for the upstream's answer or its next bytes), and with
                    // it the upstream's stream, as Caddy cancels the request's context.
                    match watch.take(stream.send_id()) {
                        Some(stopped) => {
                            tokio::select! {
                                _ = request(req, stream, c, routes) => {}
                                _ = stopped => {}
                            }
                        }
                        None => request(req, stream, c, routes).await,
                    }
                });
            }
            // The connection is done with requests: it lives while its requests do.
            Ok(None) | Err(_) => break,
        }
    }
    busy.quiet().await;
    drop(h3c);
    closed.close(quinn::VarInt::from_u32(0x0100), b"");
}

async fn request<S>(req: Request<()>, stream: h3::server::RequestStream<S, Bytes>, c: Arc<crate::proxy::Conn>, routes: Arc<arc_swap::ArcSwap<crate::proxy::Compiled>>)
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
    S::SendStream: Send + 'static,
    S::RecvStream: Send + 'static,
{
    let (mut send, mut recv) = stream.split();
    // A request that says it has no body: none, as HTTP/2's would end its stream.
    let len0 = req.headers().get(http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()) == Some("0");
    let bodiless = len0 || (matches!(*req.method(), http::Method::GET | http::Method::HEAD | http::Method::OPTIONS | http::Method::DELETE) && !req.headers().contains_key(http::header::CONTENT_LENGTH));
    let (tx, rx) = mpsc::channel(16);
    if !bodiless {
        tokio::spawn(async move {
            loop {
                // The request gone (answered, or dropped): the client's body is not waited for.
                let got = tokio::select! {
                    got = recv.recv_data() => got,
                    _ = tx.closed() => return,
                };
                match got {
                    Ok(Some(mut b)) => {
                        let d = b.copy_to_bytes(b.remaining());
                        if tx.send(Ok(Frame::data(d))).await.is_err() {
                            return;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(Box::new(e) as BoxError)).await;
                        return;
                    }
                }
            }
            if let Ok(Some(t)) = recv.recv_trailers().await {
                let _ = tx.send(Ok(Frame::trailers(t))).await;
            }
        });
    } else {
        drop(tx);
    }
    let (parts, ()) = req.into_parts();
    let req = Request::from_parts(parts, H3Body { rx, done: bodiless });
    let resp = match crate::proxy::handle(routes, c, req).await {
        Ok(r) => r,
        // 444 and the like: the stream is dropped, as the connection would be.
        Err(_) => {
            send.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
            return;
        }
    };
    let (mut parts, mut body) = resp.into_parts();
    // Hop-by-hop headers have no place in HTTP/3.
    for h in ["connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade"] {
        parts.headers.remove(h);
    }
    if send.send_response(Response::from_parts(parts, ())).await.is_err() {
        return;
    }
    while let Some(f) = body.frame().await {
        let Ok(f) = f else {
            send.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            return;
        };
        match f.into_data() {
            Ok(d) => {
                if !d.is_empty() && send.send_data(d).await.is_err() {
                    return;
                }
            }
            Err(f) => {
                if let Ok(t) = f.into_trailers() {
                    let _ = send.send_trailers(t).await;
                    return;
                }
            }
        }
    }
    let _ = send.finish().await;
}
