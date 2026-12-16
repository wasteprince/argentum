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

/// The TLS config for QUIC: the same certificates, ALPN h3, TLS 1.3 alone.
fn quic_config(resolver: Arc<crate::tls::Resolver>) -> Result<quinn::ServerConfig, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut c = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).map_err(|e| e.to_string())?.with_no_client_auth().with_cert_resolver(resolver);
    c.alpn_protocols = vec![b"h3".to_vec()];
    c.max_early_data_size = 0;
    let q = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(c)).map_err(|e| e.to_string())?;
    let mut sc = quinn::ServerConfig::with_crypto(Arc::new(q));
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
    sc.transport_config(Arc::new(t));
    Ok(sc)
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
    tokio::spawn(async move {
        while let Some(inc) = ep.accept().await {
            let routes = routes.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                connection(conn, port, routes).await;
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
    let trusted = compiled.cfg.front.trusted.iter().any(|n| n.contains(peer.ip()));
    drop(compiled);
    // HTTP/3 asks for no client certificate: a site that wants one is not served here.
    if crate::tls::MTLS.load().get(sni.as_deref()).is_some() {
        conn.close(quinn::VarInt::from_u32(0x0101), b"client certificate needed: use HTTP/1.1 or HTTP/2");
        return;
    }
    let c = Arc::new(crate::proxy::Conn { peer, local, trusted, sni, client_cert: None });
    let Ok(mut h3c) = h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn)).await else { return };
    loop {
        match h3c.accept().await {
            Ok(Some(resolver)) => {
                let (c, routes) = (c.clone(), routes.clone());
                tokio::spawn(async move {
                    let Ok((req, stream)) = resolver.resolve_request().await else { return };
                    request(req, stream, c, routes).await;
                });
            }
            Ok(None) | Err(_) => return,
        }
    }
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
                match recv.recv_data().await {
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
