//! The binary itself, end to end: argentum.conf as VPN nodes and websites have it, upstreams
//! like Xray's and the fake site, clients over TLS with h2, HTTP/1.1 and HTTP/3.

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdListener};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A body fed from a channel: a stream that answers as it goes.
struct Chan(mpsc::Receiver<Frame<Bytes>>);

impl Body for Chan {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.poll_recv(cx).map(|f| f.map(Ok))
    }
}

/// A port no other test of this run got: the proxy binds with SO_REUSEPORT, so two proxies
/// handed the same free port would share it and take each other's connections.
fn free_port() -> u16 {
    static GIVEN: std::sync::Mutex<Vec<u16>> = std::sync::Mutex::new(Vec::new());
    loop {
        // Below the kernel's own range (49152 and up): a port the system hands out for a bind
        // to port 0 (a proxy's internal port, a client's) never lands on one of ours.
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64 ^ (std::process::id() as u64) << 16;
        let p = 20000 + ((seed.wrapping_mul(6364136223846793005) >> 33) % 20000) as u16;
        if StdListener::bind(("127.0.0.1", p)).is_err() || StdListener::bind(("::", p)).is_err() {
            continue;
        }
        let mut g = GIVEN.lock().unwrap();
        if !g.contains(&p) {
            g.push(p);
            return p;
        }
    }
}

fn seen(req: &Request<Incoming>) -> (String, String) {
    let xff = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let host = req.uri().authority().map(|a| a.to_string()).or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()).map(str::to_string)).unwrap_or_default();
    (xff, host)
}

/// The fake site (HTTP/1.1): a page, and a WebSocket-like upgrade that echoes.
async fn fake_site() -> u16 {
    // A port of the run's own list: one a proxy was handed would take its connections.
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let (xff, host) = seen(&req);
                    if req.uri().path() == "/assets/v3/connect" && req.headers().contains_key("upgrade") {
                        let up = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            let mut io = TokioIo::new(up.await.unwrap());
                            let mut buf = [0u8; 1024];
                            loop {
                                let n = io.read(&mut buf).await.unwrap_or(0);
                                if n == 0 {
                                    break;
                                }
                                io.write_all(&buf[..n]).await.unwrap();
                            }
                        });
                        let mut r = Response::new(Empty::<Bytes>::new().map_err(|e| match e {}).boxed());
                        *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                        r.headers_mut().insert("upgrade", "websocket".parse().unwrap());
                        r.headers_mut().insert("connection", "Upgrade".parse().unwrap());
                        r.headers_mut().insert("x-seen-xff", xff.parse().unwrap());
                        return Ok::<_, Infallible>(r);
                    }
                    let page = format!("<html>{}</html>", "argentum fake site ".repeat(200));
                    let mut r = Response::new(Full::new(Bytes::from(page)).map_err(|e| match e {}).boxed());
                    r.headers_mut().insert("content-type", "text/html".parse().unwrap());
                    r.headers_mut().insert("etag", "\"abc\"".parse().unwrap());
                    r.headers_mut().insert("server", "nginx".parse().unwrap());
                    r.headers_mut().insert("accept-ranges", "bytes".parse().unwrap());
                    r.headers_mut().insert("x-seen-xff", xff.parse().unwrap());
                    r.headers_mut().insert("x-seen-host", host.parse().unwrap());
                    r.headers_mut().insert("x-seen-path", req.uri().path().parse().unwrap());
                    if let Some(v) = req.headers().get("x-real-ip") {
                        r.headers_mut().insert("x-seen-real-ip", v.clone());
                    }
                    Ok(r)
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).with_upgrades().await;
            });
        }
    });
    port
}

/// Xray's gRPC/xhttp inbound (h2c): echoes the request's body as it comes, then gRPC's trailers.
async fn h2c_echo(conns: Arc<AtomicUsize>) -> u16 {
    // A port of the run's own list: one a proxy was handed would take its connections.
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            conns.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let (xff, host) = seen(&req);
                    let (tx, rx) = mpsc::channel(16);
                    // x-download: N answers N bytes, as fast as the reader takes them (Xray's downlink).
                    let download: u64 = req.headers().get("x-download").and_then(|v| v.to_str().ok()?.parse().ok()).unwrap_or(0);
                    let mut body = req.into_body();
                    if download > 0 {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let chunk = Bytes::from(vec![0u8; 16384]);
                            let mut left = download;
                            while left > 0 {
                                let n = left.min(chunk.len() as u64);
                                left -= n;
                                if tx.send(Frame::data(chunk.slice(..n as usize))).await.is_err() {
                                    return;
                                }
                            }
                        });
                    }
                    tokio::spawn(async move {
                        if download > 0 {
                            return;
                        }
                        while let Some(Ok(f)) = body.frame().await {
                            if let Ok(d) = f.into_data() {
                                if tx.send(Frame::data(d)).await.is_err() {
                                    return;
                                }
                            }
                        }
                        let mut t = http::HeaderMap::new();
                        t.insert("grpc-status", "0".parse().unwrap());
                        let _ = tx.send(Frame::trailers(t)).await;
                    });
                    let mut r = Response::new(Chan(rx));
                    r.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
                    r.headers_mut().insert("x-seen-xff", xff.parse().unwrap());
                    r.headers_mut().insert("x-seen-host", host.parse().unwrap());
                    Ok::<_, Infallible>(r)
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).max_concurrent_streams(250).serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    port
}

struct Proxy {
    child: Child,
    https: u16,
    http: u16,
    dir: std::path::PathBuf,
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn certs(dir: &std::path::Path) -> (String, String) {
    let ck = rcgen::generate_simple_self_signed(vec!["a.test".into(), "*.w.test".into()]).unwrap();
    let (c, k) = (dir.join("fullchain.pem"), dir.join("privkey.pem"));
    std::fs::write(&c, ck.cert.pem()).unwrap();
    std::fs::write(&k, ck.key_pair.serialize_pem()).unwrap();
    (c.to_string_lossy().into(), k.to_string_lossy().into())
}

/// A VPN node: the decoy site for the wildcard, Xray's gRPC, xhttp and WebSocket on
/// their paths, the rest to the decoy. `front` goes on top: settings for all sites.
fn node_conf(cert: &str, key: &str, site: u16, h2c: u16, front: &str) -> String {
    format!(
        r#"# a node
look caddy
{front}
tls {cert} {key}

site *.w.test {{
    compress zstd gzip
    proxy 127.0.0.1:{site}
}}

site a.test {{
    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}
    route = /api/v1/sync /api/v1/sync/* {{ proxy h2c://localhost:{h2c} }}
    route = /assets/v3/connect {{
        match header Connection *Upgrade*
        match header Upgrade websocket
        proxy 127.0.0.1:{site}
    }}
    route = /only {{ proxy 127.0.0.1:{site} }}
    route = /nothing {{ respond 200 }}
    compress zstd gzip
    proxy 127.0.0.1:{site}
}}
"#
    )
}

async fn start(front: &str) -> (Proxy, Arc<AtomicUsize>) {
    let site = fake_site().await;
    let conns = Arc::new(AtomicUsize::new(0));
    let h2c = h2c_echo(conns.clone()).await;
    let dir = std::env::temp_dir().join(format!("argentum-test-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, node_conf(&cert, &key, site, h2c, front)).unwrap();
    let (https, http) = (free_port(), free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_argentum"))
        .args(["run", "--config", cf.to_str().unwrap(), "--https-port", &https.to_string(), "--http-port", &http.to_string(), "--workers", "2"])
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    (Proxy { child, https, http, dir }, conns)
}

#[derive(Debug)]
struct NoVerify;

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _: &rustls_pki_types::CertificateDer<'_>, _: &[rustls_pki_types::CertificateDer<'_>], _: &rustls_pki_types::ServerName<'_>, _: &[u8], _: rustls_pki_types::UnixTime) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &rustls_pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &rustls_pki_types::CertificateDer<'_>, _: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

/// A TLS connection; a proxy just started under a loaded machine (all the tests at once, a
/// debug build) may not answer yet: a few more tries.
async fn tls(port: u16, name: &str, alpn: &str, prefix: &[u8]) -> Result<tokio_rustls::client::TlsStream<TcpStream>, std::io::Error> {
    let mut last = None;
    for _ in 0..30 {
        match tls_once(port, name, alpn, prefix).await {
            Ok(t) => return Ok(t),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset) => {
                last = Some(e);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap())
}

async fn tls_once(port: u16, name: &str, alpn: &str, prefix: &[u8]) -> Result<tokio_rustls::client::TlsStream<TcpStream>, std::io::Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let mut s = TcpStream::connect(("127.0.0.1", port)).await?;
    if !prefix.is_empty() {
        s.write_all(prefix).await?;
    }
    tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from(name.to_string()).unwrap(), s).await
}

type ClientBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

async fn h2_client(port: u16, name: &str) -> hyper::client::conn::http2::SendRequest<ClientBody> {
    let io = tls(port, name, "h2", b"").await.unwrap();
    assert_eq!(io.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    send
}

async fn h1_client(port: u16, name: &str, prefix: &[u8]) -> hyper::client::conn::http1::SendRequest<ClientBody> {
    let io = tls(port, name, "http/1.1", prefix).await.unwrap();
    let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    send
}

fn empty() -> ClientBody {
    Empty::<Bytes>::new().map_err(|e| match e {}).boxed()
}

fn get(uri: &str) -> Request<ClientBody> {
    Request::get(uri).body(empty()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn end_to_end() {
    let (p, conns) = start("").await;

    // The fake site over h2, compressed, with Caddy's marks (look caddy).
    let mut c = h2_client(p.https, "x.w.test").await;
    let mut req = get("https://x.w.test/");
    req.headers_mut().insert("accept-encoding", "gzip, zstd".parse().unwrap());
    let r = c.send_request(req).await.unwrap();
    assert_eq!(r.status(), 200);
    let h = r.headers().clone();
    assert_eq!(h["content-encoding"], "zstd");
    assert_eq!(h["etag"], "\"abc-zstd\"");
    assert_eq!(h["via"], "1.1 Caddy");
    assert_eq!(h["server"], "nginx");
    assert_eq!(h["vary"], "Accept-Encoding");
    assert!(!h.contains_key("accept-ranges"));
    assert_eq!(h["x-seen-xff"], "127.0.0.1", "the shaper needs the client's address");
    assert_eq!(h["x-seen-host"], "x.w.test");
    let body = r.into_body().collect().await.unwrap().to_bytes();
    let page = zstd::bulk::decompress(&body, 1 << 20).unwrap();
    assert!(page.starts_with(b"<html>argentum fake site"));
    assert_eq!(h["content-length"], body.len().to_string());

    // gRPC over h2: a stream that answers as it goes, and its trailers.
    let mut c = h2_client(p.https, "a.test").await;
    let (tx, rx) = mpsc::channel(4);
    let mut req = Request::post("https://a.test/api/video/Tun").body(Chan(rx).map_err(|e| match e {}).boxed()).unwrap();
    req.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
    req.headers_mut().insert("te", "trailers".parse().unwrap());
    let send = c.send_request(req);
    tx.send(Frame::data(Bytes::from_static(b"ping-1"))).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(5), send).await.expect("headers before the request ends").unwrap();
    assert_eq!(r.headers()["via"], "2.0 Caddy");
    assert_eq!(r.headers()["x-seen-host"], "a.test", "the original :authority");
    let mut body = r.into_body();
    let f = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.expect("no buffering").unwrap().unwrap();
    assert_eq!(f.into_data().unwrap(), "ping-1");
    tx.send(Frame::data(Bytes::from_static(b"ping-2"))).await.unwrap();
    let f = body.frame().await.unwrap().unwrap();
    assert_eq!(f.into_data().unwrap(), "ping-2");
    drop(tx);
    let t = body.frame().await.unwrap().unwrap();
    assert_eq!(t.into_trailers().unwrap()["grpc-status"], "0");

    // xhttp over HTTP/1.1 to the h2c inbound.
    let mut c1 = h1_client(p.https, "a.test", b"").await;
    let r = c1.send_request(Request::post("/api/v1/sync/abc").header("host", "a.test").body(Full::new(Bytes::from_static(b"up")).map_err(|e| match e {}).boxed()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "up");

    // WebSocket: upgraded, then a raw tunnel both ways.
    let mut c1 = h1_client(p.https, "a.test", b"").await;
    let req = Request::get("/assets/v3/connect").header("host", "a.test").header("connection", "Upgrade").header("upgrade", "websocket").body(empty()).unwrap();
    let r = c1.send_request(req).await.unwrap();
    assert_eq!(r.status(), 101);
    assert_eq!(r.headers()["x-seen-xff"], "127.0.0.1");
    assert_eq!(r.headers()["server"], "Caddy");
    assert!(!r.headers().contains_key("via"));
    let mut io = TokioIo::new(hyper::upgrade::on(r).await.unwrap());
    io.write_all(b"hello tunnel").await.unwrap();
    let mut buf = [0u8; 12];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello tunnel");

    // Routes: a handle that responds nothing, and a site path with no route at all.
    let mut c = h2_client(p.https, "a.test").await;
    let r = c.send_request(get("https://a.test/nothing")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["server"], "Caddy");
    let r = c.send_request(get("https://a.test/only")).await.unwrap();
    assert_eq!(r.headers()["x-seen-host"], "a.test");
    let r = c.send_request(get("https://a.test/whatever")).await.unwrap();
    assert_eq!(r.headers()["server"], "nginx", "the site's own proxy takes the rest");

    // A name no site has: Caddy's alert (internal_error), no handshake.
    let e = tls(p.https, "other.test", "h2", b"").await.unwrap_err().to_string();
    assert!(e.contains("InternalError"), "{e}");

    // Port 80: to https.
    let mut s = std::net::TcpStream::connect(("127.0.0.1", p.http)).unwrap();
    s.write_all(b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 308"), "{out}");
    assert!(out.contains("Location: https://a.test/x?y=1"), "{out}");
    assert!(out.contains("Server: Caddy"), "{out}");

    // Many clients at once over h2c: spread over a few upstream connections, not one each.
    let before = conns.load(Ordering::SeqCst);
    let mut held = Vec::new();
    let mut c = h2_client(p.https, "a.test").await;
    for i in 0..230 {
        let (tx, rx) = mpsc::channel(1);
        let req = Request::post("https://a.test/api/video/Tun").body(Chan(rx).map_err(|e| match e {}).boxed()).unwrap();
        let r = c.send_request(req);
        held.push((tx, r, i));
    }
    let mut open = Vec::new();
    for (tx, r, _) in held {
        tx.send(Frame::data(Bytes::from_static(b"x"))).await.unwrap();
        open.push((tx, r.await.unwrap()));
    }
    let used = conns.load(Ordering::SeqCst) - before;
    assert!((2..=6).contains(&used), "230 streams over {used} upstream connections");
    drop(open);
    // No http3 in the config: UDP on the TLS port stays free for Hysteria.
    assert!(std::net::UdpSocket::bind(("127.0.0.1", p.https)).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn behind_a_balancer() {
    let front = "proxy-protocol from 127.0.0.1/32\ntrust 127.0.0.1/32\nclient-ip-header CF-Connecting-IP\n";
    let (p, _) = start(front).await;
    let client: SocketAddr = "203.0.113.5:51234".parse().unwrap();
    let server: SocketAddr = "198.51.100.1:443".parse().unwrap();
    // The PROXY header names the client: Xray gets it in X-Forwarded-For.
    for v in [1u8, 2] {
        let hdr = proxy_header(v, client, server);
        let mut c = h1_client(p.https, "a.test", &hdr).await;
        let r = c.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap();
        assert_eq!(r.headers()["x-seen-xff"], "203.0.113.5", "PROXY v{v}");
    }
    // A trusted proxy's header names the client.
    let mut c = h1_client(p.https, "a.test", b"").await;
    let r = c.send_request(Request::get("/").header("host", "a.test").header("cf-connecting-ip", "198.51.100.77").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.headers()["x-seen-xff"], "198.51.100.77");
    // No PROXY header from an allowed address: the connection's own.
    let mut c = h1_client(p.https, "a.test", b"").await;
    let r = c.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.headers()["x-seen-xff"], "127.0.0.1");
}

fn proxy_header(v: u8, c: SocketAddr, s: SocketAddr) -> Vec<u8> {
    if v == 1 {
        return format!("PROXY TCP4 {} {} {} {}\r\n", c.ip(), s.ip(), c.port(), s.port()).into_bytes();
    }
    let mut out = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    out.extend_from_slice(&[0x21, 0x11, 0, 12]);
    let (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) = (c.ip(), s.ip()) else { panic!() };
    out.extend_from_slice(&a.octets());
    out.extend_from_slice(&b.octets());
    out.extend_from_slice(&c.port().to_be_bytes());
    out.extend_from_slice(&s.port().to_be_bytes());
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn reload_and_cli() {
    let (p, _) = start("").await;
    let cf = p.dir.join("argentum.conf");
    let bin = env!("CARGO_BIN_EXE_argentum");
    // validate, and a bad config refused with its line.
    let out = Command::new(bin).args(["validate", "--config", cf.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let out = Command::new(bin).args(["adapt", "--config", cf.to_str().unwrap()]).output().unwrap();
    let j = String::from_utf8_lossy(&out.stdout);
    assert!(j.contains("\"host\":[\"*.w.test\"]") && j.contains("\"a.test\""), "{j}");
    let good = std::fs::read_to_string(&cf).unwrap();
    std::fs::write(&cf, good.replace("compress zstd gzip", "file_server")).unwrap();
    let out = Command::new(bin).args(["validate", "--config", cf.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("argentum.conf:7: file_server: "), "{e}");
    // A reload of a good config takes effect: /only now goes to the site's own proxy.
    std::fs::write(&cf, good.replace("route = /only ", "route = /only-not ")).unwrap();
    unsafe_hup(p.child.id());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut c = h2_client(p.https, "a.test").await;
    let r = c.send_request(get("https://a.test/nothing")).await.unwrap();
    assert_eq!(r.headers()["server"], "Caddy");
    let r = c.send_request(get("https://a.test/only")).await.unwrap();
    assert_eq!(r.headers()["server"], "nginx", "the site's own proxy takes it now");
    assert!(!r.headers().contains_key("x-nope"));
}

fn unsafe_hup(pid: u32) {
    Command::new("kill").args(["-HUP", &pid.to_string()]).status().unwrap();
}


/// A client that stops reading (a phone in a tunnel) must not stall the others that share its
/// upstream connection to Xray: Go's (Caddy's) 1 GB connection window, not a few KB.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_reader_does_not_stall_the_others() {
    let (p, _) = start("").await;
    let c = h2_client(p.https, "a.test").await;
    let dl = |n: u64| {
        let mut r = Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").header("x-download", n.to_string()).body(empty()).unwrap();
        r.headers_mut().insert("te", "trailers".parse().unwrap());
        r
    };
    // The stuck one: its answer is never read.
    let stuck = c.clone().send_request(dl(256 << 20)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Others on the same upstream connection go on at full speed.
    for _ in 0..3 {
        let r = c.clone().send_request(dl(32 << 20)).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(10), r.into_body().collect()).await.expect("stalled behind a slow reader").unwrap().to_bytes().len();
        assert_eq!(got, 32 << 20);
    }
    drop(stuck);
}


/// Ports from the config (`listen`), nginx's look, `respond`, `request-header`, `header`, a path
/// swapped by `proxy`, the redirect on the HTTP port, gRPC, HTTP/3's UDP port; and the sockets
/// of unix-sockets.
#[tokio::test(flavor = "multi_thread")]
async fn ports_from_the_config_and_sockets() {
    let site = fake_site().await;
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let dir = std::env::temp_dir().join(format!("argentum-ports-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let (https, http) = (free_port(), free_port());
    let sock = dir.join("site.sock");
    let conf = format!(
        r#"
look nginx
listen {http} http
listen {https} quic
http-redirect 301

site a.test {{
    tls {cert} {key}
    header X-Test "yes $remote_addr" always
    route = /hello {{ respond 200 "hi $host" }}
    route /api/video/ {{ grpc grpc://127.0.0.1:{h2c} }}
    route /app/ {{
        proxy http://127.0.0.1:{site}/
        request-header Host $proxy_host
        request-header X-Real-IP $remote_addr
    }}
    route / {{
        proxy http://127.0.0.1:{site}
        request-header Host $host
    }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let sf = dir.join("unix-sockets");
    std::fs::write(&sf, format!("listen {},0666 to 127.0.0.1:{site}\n", sock.display())).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--sockets", sf.to_str().unwrap(), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https, http, dir };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() && sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // The ports came from the config.
    let mut c = h2_client(p.https, "a.test").await;

    let r = c.send_request(get("https://a.test/hello")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["server"], "nginx");
    assert_eq!(r.headers()["x-test"], "yes 127.0.0.1");
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "hi a.test");

    let r = c.send_request(get("https://a.test/page")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["server"], "nginx");
    assert!(!r.headers().contains_key("via"));
    assert_eq!(r.headers()["x-seen-host"], "a.test");
    assert_eq!(r.headers()["x-seen-path"], "/page");

    // proxy with a path: /app/ swapped for /, Host the upstream's own ($proxy_host), X-Real-IP set.
    let r = c.send_request(get("https://a.test/app/deep/x")).await.unwrap();
    assert_eq!(r.headers()["x-seen-path"], "/deep/x");
    assert_eq!(r.headers()["x-seen-host"], format!("127.0.0.1:{site}"));
    assert_eq!(r.headers()["x-seen-real-ip"], "127.0.0.1");

    // gRPC, streamed back.
    let mut req = Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(Full::new(Bytes::from_static(b"ping")).map_err(|e| match e {}).boxed()).unwrap();
    req.headers_mut().insert("te", "trailers".parse().unwrap());
    let r = c.send_request(req).await.unwrap();
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "ping");

    // The HTTP port: `http-redirect 301`, nginx's page for it (look nginx).
    let mut h = std::net::TcpStream::connect(("127.0.0.1", p.http)).unwrap();
    use std::io::{Read, Write};
    h.write_all(b"GET /x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n").unwrap();
    let mut out = String::new();
    h.read_to_string(&mut out).unwrap();
    assert!(out.starts_with("HTTP/1.1 301"), "{out}");
    assert!(out.contains("Location: https://a.test/x?y=1"), "{out}");
    assert!(out.contains("<center>nginx</center>"), "{out}");

    // A socket of unix-sockets: made with its mode, bytes passed to the site.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o666);
    let mut u = std::os::unix::net::UnixStream::connect(&sock).unwrap();
    u.write_all(b"GET / HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    u.read_to_string(&mut out).unwrap();
    assert!(out.contains("argentum fake site"), "{}", &out[..out.len().min(200)]);

    // `listen ... quic`: HTTP/3 has the UDP port.
    assert!(std::net::UdpSocket::bind(("127.0.0.1", p.https)).is_err());
}


/// Xray's REALITY on 443 falls back to a Unix socket the site listens on (`listen unix:...
/// proxy-protocol`): Argentum writes the socket into unix-sockets itself, makes it, and
/// takes TLS through it with the client Xray names in the PROXY header.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_on_a_unix_socket_behind_xray() {
    let site = fake_site().await;
    let dir = std::env::temp_dir().join(format!("argentum-unix-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let sock = dir.join("site.sock");
    let conf = format!(
        "listen unix:{} proxy-protocol\nsite a.test {{\n tls {cert} {key}\n proxy 127.0.0.1:{site}\n request-header Host $host\n request-header X-Forwarded-For $proxy_add_x_forwarded_for\n}}\n",
        sock.display()
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let sf = dir.join("argentum").join("unix-sockets");
    std::fs::create_dir_all(sf.parent().unwrap()).unwrap();
    std::fs::write(&sf, "# my own\n").unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--sockets", sf.to_str().unwrap(), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https: 0, http: 0, dir };
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let text = std::fs::read_to_string(&sf).unwrap();
    assert!(text.starts_with("# my own\n"), "{text}");
    assert!(text.contains(&format!("listen {},0666 to self", sock.display())), "{text}");

    // As Xray's fallback with xver 1: the PROXY line, then the client's TLS as it came.
    let mut u = tokio::net::UnixStream::connect(&sock).await.unwrap();
    u.write_all(b"PROXY TCP4 198.51.100.7 10.0.0.1 51000 443\r\n").await.unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h2".to_vec()];
    let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), u).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http2::handshake::<_, _, ClientBody>(TokioExecutor::new(), TokioIo::new(t)).await.unwrap();
    tokio::spawn(conn);
    let r = send.send_request(get("https://a.test/")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-seen-xff"], "198.51.100.7");
    assert_eq!(r.headers()["x-seen-host"], "a.test");
    drop(p);
}

/// `stream` with `sni`: a TCP port that picks where a connection goes by the name in its TLS hello
/// (nothing decrypted) and passes the client on with a PROXY header, to a site on a Unix socket
/// that takes TLS, routes by path and host, and sets headers.
#[tokio::test(flavor = "multi_thread")]
async fn sni_streams_to_a_site_on_a_socket() {
    let site = fake_site().await;
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let dir = std::env::temp_dir().join(format!("argentum-sni-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let pem = dir.join("site.pem");
    std::fs::write(&pem, std::fs::read_to_string(&cert).unwrap() + &std::fs::read_to_string(&key).unwrap()).unwrap();
    let front = free_port();
    let web = dir.join("web.sock");
    let conf = format!(
        r#"
look haproxy
stream 127.0.0.1:{front} {{
    sni a.test .w.test to unix:{web} send-proxy v2
}}
listen unix:{web} proxy-protocol

site a.test *.w.test {{
    tls {pem}
    request-header X-Real-IP $remote_addr
    route /api/ {{ grpc h2c://127.0.0.1:{h2c} }}
    proxy 127.0.0.1:{site}
}}
"#,
        web = web.display(),
        pem = pem.display()
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let sf = dir.join("unix-sockets");
    // The site's own TLS port, named: a port the system picks could be one another test has
    // just picked too.
    let own = free_port();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--sockets", sf.to_str().unwrap(), "--workers", "2", "--https-port", &own.to_string()]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https: own, http: 0, dir };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", front)).is_ok() && web.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // By the name in the hello, to the site behind the socket; the client's address carried
    // there in the PROXY header.
    let mut c = h2_client(front, "a.test").await;
    let r = c.send_request(get("https://a.test/page")).await.unwrap();
    assert_eq!(r.status(), 200);
    // look haproxy passes the answer as it is: no Via, no Server of its own.
    assert!(!r.headers().contains_key("via"));
    assert_eq!(r.headers()["x-seen-path"], "/page");
    assert_eq!(r.headers()["x-seen-real-ip"], "127.0.0.1");

    let mut req = Request::post("https://a.test/api/Tun").header("content-type", "application/grpc").body(Full::new(Bytes::from_static(b"ping")).map_err(|e| match e {}).boxed()).unwrap();
    req.headers_mut().insert("te", "trailers".parse().unwrap());
    let r = c.send_request(req).await.unwrap();
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "ping");

    // A name under .w.test.
    let mut c = h2_client(front, "x.w.test").await;
    assert_eq!(c.send_request(get("https://x.w.test/")).await.unwrap().status(), 200);

    // A name no rule takes, and no default: closed before any TLS.
    assert!(tls(front, "other.test", "h2", b"").await.is_err());
}

/// The settings file (`format argentum`, `argentum_config`) and a config made of several files
/// with `include`: sites from a folder on one TLS port, and a `stream` passing a name on to it.
#[tokio::test(flavor = "multi_thread")]
async fn include_and_the_settings_file() {
    let site = fake_site().await;
    let dir = std::env::temp_dir().join(format!("argentum-include-{}", free_port()));
    std::fs::create_dir_all(dir.join("sites")).unwrap();
    let (cert, key) = certs(&dir);
    let (https, http, front) = (free_port(), free_port(), free_port());
    let main = dir.join("argentum.conf");
    std::fs::write(&main, format!("tls {cert} {key}\nlisten {https}\ninclude sites/*.conf\nstream 127.0.0.1:{front} {{\n  sni n.w.test to self\n}}\n")).unwrap();
    std::fs::write(dir.join("sites/a.conf"), format!("site a.test {{\n    proxy 127.0.0.1:{site}\n}}\n")).unwrap();
    let n = dir.join("sites/n.conf");
    std::fs::write(&n, "site n.w.test {\n    respond 200 \"argentum $host\"\n}\n").unwrap();
    let conf = dir.join("settings.conf");
    std::fs::write(&conf, format!("format argentum\nargentum_config {}\nsockets {}\nhttp_port {http}\nworkers 2\n", main.display(), dir.join("unix-sockets").display())).unwrap();
    let bin = env!("CARGO_BIN_EXE_argentum");
    // All the files read and checked together.
    let v = Command::new(bin).args(["validate", "--settings", conf.to_str().unwrap()]).output().unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    assert!(String::from_utf8_lossy(&v.stdout).contains("2 sites, 1 passed-on sockets"), "{}", String::from_utf8_lossy(&v.stdout));
    // The old formats are gone.
    let old = dir.join("old.conf");
    std::fs::write(&old, "format caddy\n").unwrap();
    let v = Command::new(bin).args(["validate", "--settings", old.to_str().unwrap()]).output().unwrap();
    assert!(!v.status.success());

    let child = Command::new(bin).args(["run", "--settings", conf.to_str().unwrap()]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https, http, dir: dir.clone() };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() && std::net::TcpStream::connect(("127.0.0.1", front)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let mut c = h2_client(https, "a.test").await;
    let r = c.send_request(get("https://a.test/x")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-seen-path"], "/x");
    let mut c = h2_client(https, "n.w.test").await;
    let r = c.send_request(get("https://n.w.test/")).await.unwrap();
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "argentum n.w.test");
    // The stream: by the name, through to the site on the TLS port.
    let mut c = h2_client(front, "n.w.test").await;
    let r = c.send_request(get("https://n.w.test/")).await.unwrap();
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "argentum n.w.test");

    // One host in two files: refused.
    std::fs::write(&n, std::fs::read_to_string(&n).unwrap().replace("n.w.test", "a.test")).unwrap();
    let v = Command::new(bin).args(["validate", "--settings", conf.to_str().unwrap()]).output().unwrap();
    assert!(!v.status.success());
    let e = String::from_utf8_lossy(&v.stderr);
    assert!(e.contains("a.test"), "{e}");
}

/// A backend that names itself; its /health answers 200, or 500 when it is set to be sick.
async fn named_backend(id: &'static str, sick: Arc<std::sync::atomic::AtomicBool>) -> u16 {
    // A port of the run's own list: one a proxy was handed would take its connections.
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { continue };
            let sick = sick.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let sick = sick.clone();
                    async move {
                        let bad = req.uri().path() == "/health" && sick.load(Ordering::Relaxed);
                        let mut r = Response::new(Full::new(Bytes::from(if bad { "sick" } else { "alive" })));
                        *r.status_mut() = if bad { StatusCode::INTERNAL_SERVER_ERROR } else { StatusCode::OK };
                        r.headers_mut().insert("x-backend", id.parse().unwrap());
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    port
}

/// A plain HTTP/1.1 request to the API.
async fn api(port: u16, method: &str, path: &str, body: &str) -> (u16, String) {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let req = Request::builder().method(method).uri(path).header("host", "api").header("content-type", "application/json").body(Full::new(Bytes::from(body.to_string()))).unwrap();
    let r = send.send_request(req).await.unwrap();
    let st = r.status().as_u16();
    (st, String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned())
}

/// Groups at work: weights, a dead server taken out after it fails (the request goes on to the
/// next one), active health checks with a body to match, sticky cookies, rate-limit, and the API
/// that shows it all and changes servers live.
#[tokio::test(flavor = "multi_thread")]
async fn groups_checks_and_the_api() {
    let healthy = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sick_b = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let a = named_backend("a", healthy.clone()).await;
    let b = named_backend("b", sick_b.clone()).await;
    let c = named_backend("c", healthy.clone()).await;
    let dead = free_port();
    let dir = std::env::temp_dir().join(format!("argentum-plus-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let (https, api_port) = (free_port(), free_port());
    let ag = dir.join("argentum.conf");
    std::fs::write(
        &ag,
        format!(
            r#"
listen {https}
tls {cert} {key}

group app {{
    server 127.0.0.1:{a} weight 2
    server 127.0.0.1:{b}
    server 127.0.0.1:{dead} max-fails 1 fail-timeout 30s
    check /health every 1s fails 1 passes 1 status 200 body alive
}}
group retry {{
    server 127.0.0.1:{dead}
    server 127.0.0.1:{c}
}}
group sticky {{
    server 127.0.0.1:{a}
    server 127.0.0.1:{c}
    sticky srv expires 1h path /
}}

site a.test {{
    route /app/ {{ proxy app }}
    route /sticky/ {{ proxy sticky }}
    route /retry/ {{ proxy retry }}
    route /limited/ {{
        rate-limit 1/s burst 2 nodelay zone perip status 429
        proxy 127.0.0.1:{a}
    }}
}}
"#
        ),
    )
    .unwrap();
    let conf = dir.join("settings.conf");
    std::fs::write(&conf, format!("mode site\nformat argentum\nargentum_config {}\nsockets {}\nworkers 2\napi_listen 127.0.0.1:{api_port}\napi_write on\n", ag.display(), dir.join("socks").display())).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--settings", conf.to_str().unwrap()]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https, http: 0, dir: dir.clone() };
    // A binary just built is slow to start the first time (macOS checks it): up to 15s.
    for _ in 0..500 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() && std::net::TcpStream::connect(("127.0.0.1", api_port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // The first health round has run.
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut cl = h2_client(https, "a.test").await;
    let who = |r: &Response<Incoming>| r.headers().get("x-backend").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();

    // Every answer comes from a live server: the dead one fails its health check (and would be
    // passed over by the next try anyway). a has weight 2: twice b's share.
    let mut seen = std::collections::HashMap::new();
    for _ in 0..30 {
        let r = cl.send_request(get("https://a.test/app/x")).await.unwrap();
        assert_eq!(r.status(), 200);
        *seen.entry(who(&r)).or_insert(0) += 1;
    }
    assert_eq!(seen.get("a").copied().unwrap_or(0), 20, "{seen:?}");
    assert_eq!(seen.get("b").copied().unwrap_or(0), 10, "{seen:?}");

    // b turns sick: its health check fails, it is taken out, a gets all.
    sick_b.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for _ in 0..6 {
        let r = cl.send_request(get("https://a.test/app/x")).await.unwrap();
        assert_eq!(who(&r), "a");
    }
    let (st, ups) = api(api_port, "GET", "/api/9/http/upstreams/app", "").await;
    assert_eq!(st, 200, "{ups}");
    let v: serde_json::Value = serde_json::from_str(&ups).unwrap();
    let state = |addr: String| v["peers"].as_array().unwrap().iter().find(|p| p["server"] == addr.as_str()).unwrap()["state"].as_str().unwrap().to_string();
    assert_eq!(state(format!("127.0.0.1:{a}")), "up");
    assert_eq!(state(format!("127.0.0.1:{b}")), "unhealthy");
    assert_eq!(state(format!("127.0.0.1:{dead}")), "unhealthy");
    sick_b.store(false, Ordering::Relaxed);

    // No health check here: the dead server's connection fails, the request goes on to the next
    // server (the client never sees it), and after max-fails it is out for fail-timeout.
    for _ in 0..6 {
        let r = cl.send_request(get("https://a.test/retry/")).await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(who(&r), "c");
    }
    let (_, ups) = api(api_port, "GET", "/api/9/http/upstreams/retry", "").await;
    let v: serde_json::Value = serde_json::from_str(&ups).unwrap();
    let dead_peer = v["peers"].as_array().unwrap().iter().find(|p| p["server"] == format!("127.0.0.1:{dead}").as_str()).unwrap().clone();
    assert_eq!(dead_peer["state"], "unavail", "{dead_peer}");
    assert_eq!(dead_peer["fails"], 1, "{dead_peer}");
    assert_eq!(dead_peer["unavail"], 1, "{dead_peer}");

    // Sticky: the cookie set on the first answer brings the client back to the same server.
    let r = cl.send_request(get("https://a.test/sticky/")).await.unwrap();
    let first = who(&r);
    let cookie = r.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    assert!(cookie.starts_with("srv="), "{cookie}");
    for _ in 0..6 {
        let mut q = get("https://a.test/sticky/");
        q.headers_mut().insert("cookie", cookie.parse().unwrap());
        let r = cl.send_request(q).await.unwrap();
        assert_eq!(who(&r), first);
        assert!(!r.headers().contains_key("set-cookie"));
    }

    // rate-limit: 1 r/s with a burst of 2 at once, the rest refused with 429.
    let mut codes = Vec::new();
    for _ in 0..5 {
        codes.push(cl.send_request(get("https://a.test/limited/")).await.unwrap().status().as_u16());
    }
    assert_eq!(codes, [200, 200, 200, 429, 429]);
    let (_, lr) = api(api_port, "GET", "/api/9/http/limit_reqs/perip", "").await;
    let lr: serde_json::Value = serde_json::from_str(&lr).unwrap();
    assert_eq!((lr["passed"].as_u64(), lr["rejected"].as_u64()), (Some(3), Some(2)));

    // The API changes servers live: a down, c added; requests go to the rest.
    let (_, servers) = api(api_port, "GET", "/api/9/http/upstreams/app/servers", "").await;
    let servers: serde_json::Value = serde_json::from_str(&servers).unwrap();
    let a_id = servers.as_array().unwrap().iter().find(|s| s["server"] == format!("127.0.0.1:{a}").as_str()).unwrap()["id"].as_u64().unwrap();
    let (st, _) = api(api_port, "PATCH", &format!("/api/9/http/upstreams/app/servers/{a_id}"), r#"{"down": true}"#).await;
    assert_eq!(st, 200);
    let (st, added) = api(api_port, "POST", "/api/9/http/upstreams/app/servers", &format!(r#"{{"server": "127.0.0.1:{c}", "weight": 3}}"#)).await;
    assert_eq!(st, 201, "{added}");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    for _ in 0..8 {
        let r = cl.send_request(get("https://a.test/app/x")).await.unwrap();
        assert_ne!(who(&r), "a");
        assert_eq!(r.status(), 200);
    }
    // Writes need api_write; bad input is refused with NGINX Plus's error shape.
    let (st, e) = api(api_port, "PATCH", &format!("/api/9/http/upstreams/app/servers/{a_id}"), r#"{"bogus": 1}"#).await;
    assert_eq!(st, 400, "{e}");
    assert!(e.contains("UpstreamConfFormatError"));

    // Prometheus.
    let (st, m) = api(api_port, "GET", "/metrics", "").await;
    assert_eq!(st, 200);
    assert!(m.contains(&format!("nginxplus_upstream_server_requests{{upstream=\"app\",server=\"127.0.0.1:{a}\"}}")), "{m}");
    assert!(m.contains("nginxplus_limit_requests{zone=\"perip\",result=\"rejected\"} 2"), "{m}");
    let (_, n) = api(api_port, "GET", "/api/9/connections", "").await;
    assert!(serde_json::from_str::<serde_json::Value>(&n).unwrap()["accepted"].as_u64().unwrap() >= 1);
}

async fn plain_get(port: u16, host: &str, path: &str) -> Response<Incoming> {
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    send.send_request(Request::get(path).header("host", host).body(empty()).unwrap()).await.unwrap()
}

async fn text(r: Response<Incoming>) -> String {
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).to_string()
}

/// A web server: files, try, error-page, internal, alias and browse, rewrite, map and geo,
/// basic-auth, deny, named routes, mime, if, a plain HTTP site of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_web_server() {
    let site = fake_site().await;
    let dir = std::env::temp_dir().join(format!("argentum-www-{}", free_port()));
    let www = dir.join("www");
    for d in ["dir", "data", "acme/.well-known/acme-challenge", "private"] {
        std::fs::create_dir_all(www.join(d)).unwrap();
    }
    for (f, t) in [("index.html", "home"), ("404.html", "nope"), ("a.txt", "abcdef"), ("dir/index.html", "dir"), ("data/x.bin", "xx"), ("acme/.well-known/acme-challenge/tok", "tok"), ("private/s.txt", "secret"), ("file.tst", "t")] {
        std::fs::write(www.join(f), t).unwrap();
    }
    std::fs::write(dir.join("htpasswd"), "u:$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/\n").unwrap();
    let (cert, key) = certs(&dir);
    let (https, http) = (free_port(), free_port());
    let w = www.display();
    let pw = dir.join("htpasswd");
    let pw = pw.display();
    let conf = format!(
        r#"
map $http_x_kind $kind {{
    default plain
    ~^g(?<rest>.+)$ g-$rest
}}
geo $inside {{ default no; 127.0.0.0/8 yes }}
mime {{ text/html html; text/plain txt; application/x-test tst }}
listen {http} http
listen {https}

site a.test {{
    tls off
    listen {http} http
    route /.well-known/acme-challenge/ {{ files {w}/acme }}
    redirect 301 https://$host$request_uri
}}

site a.test {{
    tls {cert} {key}
    root {w}
    index index.html
    error-page 404 /404.html
    header X-Kind $kind always
    route = /404.html {{ internal; files }}
    route / {{ files; try $uri $uri/ =404 }}
    route /files/ {{ alias {w}/data/; browse }}
    route ~ ^/old/(.+)$ {{ rewrite ^/old/(.+)$ /new/$1 permanent }}
    route /geo {{ respond 200 "inside=$inside" }}
    route /private/ {{ basic-auth R {pw}; files }}
    route /deny/ {{ deny all; files }}
    route /up/ {{
        rewrite ^/up/(.*)$ /$1 break
        proxy 127.0.0.1:{site}
    }}
    route @back {{ proxy 127.0.0.1:{site} }}
    route /fallback/ {{ files; try $uri @back }}
    route /if {{
        if $arg_x = 1 {{ return 418 }}
        respond 200 no
    }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https, http, dir };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() && std::net::TcpStream::connect(("127.0.0.1", http)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let mut c = h2_client(p.https, "a.test").await;
    let mut ask = |path: &str, hdr: Option<(&'static str, String)>| {
        let mut r = Request::get(format!("https://a.test{path}"));
        if let Some((k, v)) = hdr {
            r = r.header(k, v);
        }
        c.send_request(r.body(empty()).unwrap())
    };

    let r = ask("/", None).await.unwrap();
    assert_eq!((r.status(), r.headers()["content-type"].to_str().unwrap(), r.headers()["x-kind"].to_str().unwrap()), (StatusCode::OK, "text/html", "plain"));
    assert_eq!(text(r).await, "home");
    let r = ask("/a.txt", Some(("x-kind", "gabc".into()))).await.unwrap();
    assert_eq!(r.headers()["x-kind"], "g-abc");
    let etag = r.headers()["etag"].to_str().unwrap().to_string();
    assert_eq!(text(r).await, "abcdef");
    assert_eq!(ask("/a.txt", Some(("if-none-match", etag))).await.unwrap().status(), 304);
    let r = ask("/a.txt", Some(("range", "bytes=1-2".into()))).await.unwrap();
    assert_eq!((r.status(), r.headers()["content-range"].to_str().unwrap()), (StatusCode::PARTIAL_CONTENT, "bytes 1-2/6"));
    assert_eq!(text(r).await, "bc");
    // A missing file: error-page to an internal route, the 404 kept.
    let r = ask("/missing", None).await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(text(r).await, "nope");
    assert_eq!(ask("/404.html", None).await.unwrap().status(), 404);
    // A directory: its slash, then its index.
    let r = ask("/dir", None).await.unwrap();
    assert_eq!((r.status(), r.headers()["location"].to_str().unwrap()), (StatusCode::MOVED_PERMANENTLY, "/dir/"));
    assert_eq!(text(ask("/dir/", None).await.unwrap()).await, "dir");
    // alias and browse.
    assert!(text(ask("/files/", None).await.unwrap()).await.contains("x.bin"));
    assert_eq!(text(ask("/files/x.bin", None).await.unwrap()).await, "xx");
    // rewrite ... permanent with a capture.
    let r = ask("/old/foo?q=1", None).await.unwrap();
    assert_eq!((r.status(), r.headers()["location"].to_str().unwrap()), (StatusCode::MOVED_PERMANENTLY, "/new/foo?q=1"));
    assert_eq!(text(ask("/geo", None).await.unwrap()).await, "inside=yes");
    // basic-auth.
    let r = ask("/private/s.txt", None).await.unwrap();
    assert_eq!((r.status(), r.headers()["www-authenticate"].to_str().unwrap()), (StatusCode::UNAUTHORIZED, "Basic realm=\"R\""));
    let r = ask("/private/s.txt", Some(("authorization", "Basic dTpzZWNyZXQ=".into()))).await.unwrap();
    assert_eq!(text(r).await, "secret");
    assert_eq!(ask("/deny/x", None).await.unwrap().status(), 403);
    // rewrite ... break, then the upstream gets the new URI.
    assert_eq!(ask("/up/page", None).await.unwrap().headers()["x-seen-path"], "/page");
    // try to a named route.
    assert_eq!(ask("/fallback/zzz", None).await.unwrap().headers()["x-seen-path"], "/fallback/zzz");
    assert_eq!(ask("/file.tst", None).await.unwrap().headers()["content-type"], "application/x-test");
    assert_eq!(ask("/if?x=1", None).await.unwrap().status(), 418);
    assert_eq!(text(ask("/if?x=2", None).await.unwrap()).await, "no");

    // The plain HTTP site: its own route, else the redirect.
    let r = plain_get(p.http, "a.test", "/.well-known/acme-challenge/tok").await;
    assert_eq!(r.status(), 200);
    assert_eq!(text(r).await, "tok");
    let r = plain_get(p.http, "a.test", "/x?y=1").await;
    assert_eq!((r.status(), r.headers()["location"].to_str().unwrap()), (StatusCode::MOVED_PERMANENTLY, "https://a.test/x?y=1"));
}

/// An h2c server on a Unix socket (Xray's inbound there): answers what it got.
async fn unix_h2c_seen(path: std::path::PathBuf) {
    let _ = std::fs::remove_file(&path);
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let h = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("none").to_string();
                    let mut r = Response::new(Full::new(Bytes::from_static(b"ok")));
                    r.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
                    r.headers_mut().insert("x-seen-path", req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("").parse().unwrap());
                    for (n, as_) in [("x-forwarded-for", "x-seen-xff"), ("data-0", "x-seen-data0"), ("x-cache", "x-seen-xcache"), ("x-api-key", "x-seen-key")] {
                        r.headers_mut().insert(as_, h(n).parse().unwrap());
                    }
                    Ok::<_, Infallible>(r)
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
}

/// An HTTP/1.1 server on a Unix socket that takes WebSocket upgrades and echoes.
async fn unix_ws(path: std::path::PathBuf) {
    let _ = std::fs::remove_file(&path);
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|mut req: Request<Incoming>| async move {
                    let xff = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).unwrap_or("none").to_string();
                    let up = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(u) = up.await {
                            let mut io = TokioIo::new(u);
                            let mut buf = [0u8; 256];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    let mut r = Response::new(Empty::<Bytes>::new());
                    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
                    r.headers_mut().insert("upgrade", "websocket".parse().unwrap());
                    r.headers_mut().insert("connection", "Upgrade".parse().unwrap());
                    r.headers_mut().insert("x-seen-xff", xff.parse().unwrap());
                    Ok::<_, Infallible>(r)
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).with_upgrades().await;
            });
        }
    });
}

/// An edge node: maps on the port and the client's headers, a geo list from a file, a site-wide
/// `return 444`, rewrites for Xray, gRPC to Unix sockets, a WebSocket to one, three TLS ports
/// (one with PROXY protocol) and HTTP/3, a plain port with files, and an h2c site of its own
/// that takes the client from X-Forwarded-For.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_node() {
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let dir = std::env::temp_dir().join(format!("argentum-edge-{}", free_port()));
    let www = dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), "decoy").unwrap();
    let (grpc_sock, ws_sock) = (dir.join("upstream_v2.socket"), dir.join("upgrade.socket"));
    unix_h2c_seen(grpc_sock.clone()).await;
    unix_ws(ws_sock.clone()).await;
    std::fs::write(dir.join("mn.conf"), "198.51.100.0/24 1;\n").unwrap();
    let (cert, key) = certs(&dir);
    let (https, https2, pp, http, plain2, hap) = (free_port(), free_port(), free_port(), free_port(), free_port(), free_port());
    let (w, g, gs, ws) = (www.display(), dir.join("mn.conf"), grpc_sock.display(), ws_sock.display());
    let g = g.display();
    let conf = format!(
        r#"
default-type application/octet-stream
map $http_x_api_key $v3_padding {{ '' pad; default $http_x_api_key }}
map $http_x_session_token_0 $v3_data_0 {{ '' $http_data_0; default $http_x_session_token_0 }}
group upstream_v2 {{
    server unix:{gs}
    keepalive 16
}}
map $server_port $xff_for {{ default $remote_addr; {https} $proxy_add_x_forwarded_for }}
map $http_x_forwarded_for $rn_xff_first {{ '~^(?<ip>[^,\s]+)' $ip; default $remote_addr }}
map $server_port $rn_client_ip {{ default $remote_addr; {https} $rn_xff_first }}
geo $rn_client_ip $rn_in_mn {{
    default 0
    include {g}
}}
map $server_port $rn_mode_mn {{ default block }}
map "$rn_in_mn:$rn_mode_mn" $rn_drop_mn {{ 1:block 1; default 0 }}

listen {http} http
listen 127.0.0.1:{https} quic
listen 127.0.0.1:{https2}
listen 127.0.0.1:{pp} proxy-protocol

site _ {{
    tls off
    listen 127.0.0.1:{plain2} http
    files {w}
    index index.html
}}

site _ {{
    tls off
    listen 127.0.0.1:{hap} http
    client-ip-from X-Forwarded-For
    grpc h2c://127.0.0.1:{h2c}
}}

site a.test {{
    tls {cert} {key}
    header Alt-Svc 'h3=":443"; ma=86400' always
    if $rn_drop_mn {{ return 444 }}
    route / {{
        rate-limit 100/s burst 20 nodelay zone decoy_req
        conn-limit 10 zone decoy_conn
        root {w}
        index index.html
        files
    }}
    route /api/v3/ {{
        rewrite '^/api/v3/video_stream[.]mp4/([0-9a-fA-F-]{{36}})/([0-9]+)$' /api/v3/?auth=$1&offset=$2 break
        rewrite '^/api/v3/video_stream[.]mp4/([0-9a-fA-F-]{{36}})$' /api/v3/?auth=$1 break
        rewrite '^/api/v3/video_stream[.]mp4(?:/(.*))?$' /api/v3/$1 break
        grpc upstream_v2
        request-header X-Api-Key $v3_padding
        request-header X-Cache ""
        request-header data-0 $v3_data_0
        request-header X-Forwarded-For $xff_for
        max-body 0
        header Cache-Control no-store always
    }}
    route /ws/ {{
        proxy unix:{ws}
        request-header Host $host
        request-header Upgrade websocket
        request-header Connection upgrade
        request-header X-Forwarded-For $xff_for
    }}
    route /grpc/Tun {{
        request-header X-Real-IP $remote_addr
        request-header X-Forwarded-For $xff_for
        grpc h2c://127.0.0.1:{hap}
    }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--sockets", dir.join("socks").to_str().unwrap(), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https, http, dir };
    for _ in 0..200 {
        if [https, https2, pp, http, plain2, hap].iter().all(|port| std::net::TcpStream::connect(("127.0.0.1", *port)).is_ok()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    let mut c = h2_client(p.https, "a.test").await;
    let r = c.send_request(get("https://a.test/")).await.unwrap();
    assert_eq!((r.status(), r.headers()["alt-svc"].to_str().unwrap()), (StatusCode::OK, "h3=\":443\"; ma=86400"));
    assert_eq!(text(r).await, "decoy");

    // /api/v3/: the rewrite's captures as arguments, the maps' headers, the empty one away,
    // X-Forwarded-For added to on this port.
    let r = c.send_request(Request::get("https://a.test/api/v3/video_stream.mp4/0123abcd-0123-abcd-0123-0123456789ab/77").header("x-forwarded-for", "203.0.113.5").header("data-0", "d0").header("x-cache", "hit").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "no-store");
    assert_eq!(r.headers()["x-seen-path"], "/api/v3/?auth=0123abcd-0123-abcd-0123-0123456789ab&offset=77");
    assert_eq!(r.headers()["x-seen-xff"], "203.0.113.5, 127.0.0.1");
    assert_eq!(r.headers()["x-seen-data0"], "d0");
    assert_eq!(r.headers()["x-seen-xcache"], "none");
    assert_eq!(r.headers()["x-seen-key"], "pad");
    let r = c.send_request(get("https://a.test/api/v3/video_stream.mp4/a/b?q=1")).await.unwrap();
    assert_eq!(r.headers()["x-seen-path"], "/api/v3/a/b?q=1");

    // gRPC through the h2c site to Xray.
    let r = c.send_request(Request::post("https://a.test/grpc/Tun").header("content-type", "application/grpc").header("x-forwarded-for", "203.0.113.6").body(Full::new(Bytes::from_static(b"ping")).map_err(|e| match e {}).boxed()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.headers()["x-seen-xff"].to_str().unwrap().starts_with("203.0.113.6"), "{:?}", r.headers()["x-seen-xff"]);
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "ping");

    // A client the geo list blocks (by its X-Forwarded-For on this port): 444, the connection closed.
    let r = c.send_request(Request::get("https://a.test/").header("x-forwarded-for", "198.51.100.9").body(empty()).unwrap()).await;
    assert!(r.is_err(), "{r:?}");

    // The WebSocket to the Unix socket, over HTTP/1.1.
    let mut h1 = h1_client(https2, "a.test", b"").await;
    let mut req = get("https://a.test/ws/x");
    req.headers_mut().insert("upgrade", "websocket".parse().unwrap());
    req.headers_mut().insert("connection", "upgrade".parse().unwrap());
    let r = h1.send_request(req).await.unwrap();
    assert_eq!(r.status(), 101);
    assert_eq!(r.headers()["x-seen-xff"], "127.0.0.1");
    let mut io = TokioIo::new(hyper::upgrade::on(r).await.unwrap());
    io.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    io.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");

    // The PROXY port: the balancer's client is the client.
    let hdr = proxy_header(1, "192.0.2.200:5555".parse().unwrap(), format!("127.0.0.1:{pp}").parse().unwrap());
    let mut c3 = {
        let io = tls(pp, "a.test", "h2", &hdr).await.unwrap();
        let (send, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
        tokio::spawn(conn);
        send
    };
    let r = c3.send_request(get("https://a.test/api/v3/x")).await.unwrap();
    // $xff_for on this port: $remote_addr, the address the PROXY header named.
    assert_eq!(r.headers()["x-seen-xff"], "192.0.2.200");

    // HTTP/3 on the quic port: the same sites, the same maps.
    let (st, _, body) = h3_get(https, "a.test", "/", &[]).await;
    assert_eq!((st, &body[..]), (200, &b"decoy"[..]));
    let (st, h, _) = h3_get(https, "a.test", "/api/v3/video_stream.mp4/0123abcd-0123-abcd-0123-0123456789ab", &[("x-forwarded-for", "203.0.113.8")]).await;
    assert_eq!(st, 200);
    assert_eq!(h["x-seen-path"], "/api/v3/?auth=0123abcd-0123-abcd-0123-0123456789ab");
    assert_eq!(h["x-seen-xff"], "203.0.113.8, 127.0.0.1");
    assert_eq!(h["cache-control"], "no-store");

    // The plain port with its files, and the redirect port.
    let r = plain_get(plain2, "x", "/").await;
    assert_eq!(text(r).await, "decoy");
    let r = plain_get(p.http, "a.test", "/z").await;
    assert_eq!(r.headers()["location"], "https://a.test/z");
}

/// An HTTP/3 GET: status, headers, body.
async fn h3_get(port: u16, name: &str, path: &str, hdrs: &[(&str, &str)]) -> (u16, http::HeaderMap, Bytes) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h3".to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(c)).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(qc)));
    let conn = ep.connect(format!("127.0.0.1:{port}").parse().unwrap(), name).unwrap().await.unwrap();
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut req = Request::get(format!("https://{name}{path}"));
    for (k, v) in hdrs {
        req = req.header(*k, *v);
    }
    let mut stream = send.send_request(req.body(()).unwrap()).await.unwrap();
    stream.finish().await.unwrap();
    let r = stream.recv_response().await.unwrap();
    let mut body = Vec::new();
    while let Some(mut d) = stream.recv_data().await.unwrap() {
        use bytes::Buf;
        let b = d.copy_to_bytes(d.remaining());
        body.extend_from_slice(&b);
    }
    (r.status().as_u16(), r.headers().clone(), Bytes::from(body))
}

/// `stream`: TCP by the TLS hello's name to groups, with PROXY protocol; a plain TCP port to an
/// upstream; UDP both ways.
#[tokio::test(flavor = "multi_thread")]
async fn streams() {
    // Two TCP backends that say who they are, then echo; one reads a PROXY header first.
    async fn named(id: &'static str, pp: bool) -> u16 {
        let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut said = String::from(id);
                    if pp {
                        let mut line = Vec::new();
                        let mut b = [0u8; 1];
                        while s.read_exact(&mut b).await.is_ok() {
                            line.push(b[0]);
                            if line.ends_with(b"\r\n") {
                                break;
                            }
                        }
                        said = format!("{id} {}", String::from_utf8_lossy(&line).trim());
                    }
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let _ = s.write_all(format!("{said}|{}", n).as_bytes()).await;
                });
            }
        });
        port
    }
    let (a, b, plain) = (named("A", true).await, named("B", false).await, named("P", false).await);
    let udp_echo = std::net::UdpSocket::bind(("127.0.0.1", free_port())).unwrap();
    let up_udp = udp_echo.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = udp_echo.recv_from(&mut buf) {
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&out, from);
        }
    });
    let dir = std::env::temp_dir().join(format!("argentum-stream-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (sni_port, tcp_port, udp_port) = (free_port(), free_port(), free_port());
    let conf = format!(
        r#"
group back_a {{ server 127.0.0.1:{a} }}
group back_b {{
    server 127.0.0.1:{b}
    balance hash $remote_addr consistent
}}
stream 127.0.0.1:{sni_port} {{
    sni a.test to back_a send-proxy v1
    sni .w.test to back_b
    default back_b
}}
stream 127.0.0.1:{tcp_port} to 127.0.0.1:{plain}
stream 127.0.0.1:{udp_port} udp to 127.0.0.1:{up_udp}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--sockets", dir.join("socks").to_str().unwrap(), "--workers", "1"]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https: 0, http: 0, dir };
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", sni_port)).is_ok() && std::net::TcpStream::connect(("127.0.0.1", tcp_port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // A TLS hello: its name picks the backend; back_a reads the PROXY line the proxy sent.
    async fn hello_to(port: u16, name: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
        c.alpn_protocols = vec![b"h2".to_vec()];
        let mut conn = rustls::ClientConnection::new(Arc::new(c), rustls_pki_types::ServerName::try_from(name.to_string()).unwrap()).unwrap();
        let mut hello = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        s.write_all(&hello).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }
    let got = hello_to(sni_port, "a.test").await;
    assert!(got.starts_with("A PROXY TCP4 127.0.0.1 127.0.0.1 "), "{got}");
    assert!(hello_to(sni_port, "x.w.test").await.starts_with("B|"));
    assert!(hello_to(sni_port, "other.test").await.starts_with("B|"));
    let mut s = TcpStream::connect(("127.0.0.1", tcp_port)).await.unwrap();
    s.write_all(b"hello").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "P|5");
    // UDP: a datagram there, its answer back.
    let u = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut got = None;
    for _ in 0..20 {
        u.send_to(b"ping", ("127.0.0.1", udp_port)).await.unwrap();
        let mut buf = [0u8; 64];
        if let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(200), u.recv_from(&mut buf)).await {
            got = Some(buf[..n].to_vec());
            break;
        }
    }
    assert_eq!(got.as_deref(), Some(&b"echo:ping"[..]));
}

/// auth-request (and auth-set), mirror and replace.
#[tokio::test(flavor = "multi_thread")]
async fn auth_request_mirror_replace() {
    let site = fake_site().await;
    // The auth server: a good token passes with the user's name; the mirror's hits counted.
    let mirrored = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let auth = l.local_addr().unwrap().port();
    let m2 = mirrored.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let m2 = m2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let m2 = m2.clone();
                    async move {
                        let mut r = Response::new(Empty::<Bytes>::new().map_err(|e| match e {}).boxed());
                        if req.uri().path().starts_with("/copy") {
                            m2.fetch_add(1, Ordering::SeqCst);
                            return Ok::<_, Infallible>(r);
                        }
                        let orig = req.headers().get("x-original-uri").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                        match req.headers().get("x-token").and_then(|v| v.to_str().ok()) {
                            Some("good") if req.uri().path() == "/check" => {
                                r.headers_mut().insert("x-user", format!("bob@{orig}").parse().unwrap());
                            }
                            Some("weird") => *r.status_mut() = StatusCode::IM_A_TEAPOT,
                            _ => {
                                *r.status_mut() = StatusCode::UNAUTHORIZED;
                                r.headers_mut().insert("www-authenticate", "Bearer".parse().unwrap());
                            }
                        }
                        Ok(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("argentum-authreq-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let https = free_port();
    let conf = format!(
        r#"
listen {https}
site a.test {{
    tls {cert} {key}
    route = /_auth {{
        internal
        proxy http://127.0.0.1:{auth}/check
        request-header Content-Length ""
        request-header X-Original-URI $request_uri
    }}
    route = /_copy {{
        internal
        proxy http://127.0.0.1:{auth}/copy
    }}
    route /app/ {{
        auth-request /_auth
        auth-set $user $upstream_http_x_user
        request-header X-Real-IP $user
        mirror /_copy
        replace 'argentum fake site' FILTERED all
        proxy 127.0.0.1:{site}
    }}
    route /once/ {{
        replace 'ARGENTUM FAKE' one
        proxy 127.0.0.1:{site}
    }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "1"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https, http: 0, dir };
    let mut c = h2_client(p.https, "a.test").await;
    let mut ask = |path: &str, token: Option<&str>| {
        let mut r = Request::get(format!("https://a.test{path}")).header("accept-encoding", "gzip");
        if let Some(t) = token {
            r = r.header("x-token", t);
        }
        c.send_request(r.body(empty()).unwrap())
    };
    let r = ask("/app/x?q=1", None).await.unwrap();
    assert_eq!((r.status(), r.headers()["www-authenticate"].to_str().unwrap()), (StatusCode::UNAUTHORIZED, "Bearer"));
    assert_eq!(ask("/app/x", Some("weird")).await.unwrap().status(), 500);
    let r = ask("/app/x?q=1", Some("good")).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-seen-real-ip"], "bob@/app/x?q=1");
    assert!(r.headers().get("content-encoding").is_none());
    let body = text(r).await;
    assert!(body.contains("FILTERED") && !body.contains("argentum fake site"), "{}", &body[..80]);
    // Once, and without regard to case.
    let body = text(ask("/once/", None).await.unwrap()).await;
    assert_eq!(body.matches("one").count(), 1);
    assert_eq!(body.matches("argentum fake site").count(), 199);
    // The mirror: one copy for each request that passed auth.
    for _ in 0..50 {
        if mirrored.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(mirrored.load(Ordering::SeqCst), 1);
}

/// A FastCGI responder (PHP-FPM's place): answers with what it was given.
async fn fcgi_server(path: std::path::PathBuf) {
    let l = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut params, mut stdin) = (Vec::new(), Vec::new());
                loop {
                    let mut h = [0u8; 8];
                    if s.read_exact(&mut h).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes([h[4], h[5]]) as usize;
                    let mut c = vec![0u8; len + h[6] as usize];
                    s.read_exact(&mut c).await.unwrap();
                    c.truncate(len);
                    match h[1] {
                        4 => params.extend_from_slice(&c),
                        5 if c.is_empty() => break,
                        5 => stdin.extend_from_slice(&c),
                        _ => {}
                    }
                }
                let mut vars = std::collections::HashMap::new();
                let mut i = 0;
                let rd = |b: &[u8], i: &mut usize| -> usize {
                    if b[*i] < 128 {
                        *i += 1;
                        b[*i - 1] as usize
                    } else {
                        let n = (u32::from_be_bytes([b[*i], b[*i + 1], b[*i + 2], b[*i + 3]]) & 0x7fff_ffff) as usize;
                        *i += 4;
                        n
                    }
                };
                while i < params.len() {
                    let (kl, vl) = (rd(&params, &mut i), rd(&params, &mut i));
                    let k = String::from_utf8_lossy(&params[i..i + kl]).to_string();
                    let v = String::from_utf8_lossy(&params[i + kl..i + kl + vl]).to_string();
                    i += kl + vl;
                    vars.insert(k, v);
                }
                let g = |k: &str| vars.get(k).cloned().unwrap_or_default();
                let out = format!(
                    "Status: 201 Created\r\nContent-Type: text/plain\r\nX-Script: {}\r\n\r\nbody={};pi={};q={};h={};m={};cl={}",
                    g("SCRIPT_FILENAME"), String::from_utf8_lossy(&stdin), g("PATH_INFO"), g("QUERY_STRING"), g("HTTP_X_A"), g("REQUEST_METHOD"), g("CONTENT_LENGTH")
                );
                let mut rec = Vec::new();
                for (kind, c) in [(6u8, out.as_bytes()), (6, &b""[..]), (3, &[0u8; 8][..])] {
                    rec.extend_from_slice(&[1, kind, 0, 1, (c.len() >> 8) as u8, c.len() as u8, 0, 0]);
                    rec.extend_from_slice(c);
                }
                let _ = s.write_all(&rec).await;
            });
        }
    });
}

/// An SCGI or uwsgi server: answers with the variables it was given and the body.
async fn scgi_or_uwsgi(uwsgi: bool) -> u16 {
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut vars = std::collections::HashMap::new();
                if uwsgi {
                    let mut h = [0u8; 4];
                    s.read_exact(&mut h).await.unwrap();
                    let mut b = vec![0u8; u16::from_le_bytes([h[1], h[2]]) as usize];
                    s.read_exact(&mut b).await.unwrap();
                    let mut i = 0;
                    while i < b.len() {
                        let kl = u16::from_le_bytes([b[i], b[i + 1]]) as usize;
                        let k = String::from_utf8_lossy(&b[i + 2..i + 2 + kl]).to_string();
                        i += 2 + kl;
                        let vl = u16::from_le_bytes([b[i], b[i + 1]]) as usize;
                        let v = String::from_utf8_lossy(&b[i + 2..i + 2 + vl]).to_string();
                        i += 2 + vl;
                        vars.insert(k, v);
                    }
                } else {
                    let mut n = String::new();
                    let mut c = [0u8; 1];
                    loop {
                        s.read_exact(&mut c).await.unwrap();
                        if c[0] == b':' {
                            break;
                        }
                        n.push(c[0] as char);
                    }
                    let mut b = vec![0u8; n.parse::<usize>().unwrap() + 1];
                    s.read_exact(&mut b).await.unwrap();
                    let parts: Vec<&[u8]> = b[..b.len() - 1].split(|x| *x == 0).collect();
                    for kv in parts.chunks(2) {
                        if kv.len() == 2 {
                            vars.insert(String::from_utf8_lossy(kv[0]).to_string(), String::from_utf8_lossy(kv[1]).to_string());
                        }
                    }
                }
                let cl: usize = vars.get("CONTENT_LENGTH").and_then(|v| v.parse().ok()).unwrap_or(0);
                let mut body = vec![0u8; cl];
                s.read_exact(&mut body).await.unwrap();
                let text = format!("{}|{}|{}|{}", vars.get("REQUEST_URI").cloned().unwrap_or_default(), vars.get("SCGI").cloned().unwrap_or_default(), vars.get("HTTP_X_A").cloned().unwrap_or_default(), String::from_utf8_lossy(&body));
                let head = if uwsgi { "HTTP/1.1 202 Accepted\r\nContent-Type: text/plain\r\n\r\n" } else { "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n" };
                let _ = s.write_all(format!("{head}{text}").as_bytes()).await;
            });
        }
    });
    port
}

/// php (FastCGI), scgi and uwsgi.
#[tokio::test(flavor = "multi_thread")]
async fn fastcgi_scgi_uwsgi() {
    let dir = std::env::temp_dir().join(format!("argentum-cgi-{}", free_port()));
    let www = dir.join("www");
    std::fs::create_dir_all(www.join("sub")).unwrap();
    std::fs::write(www.join("index.php"), "<?php").unwrap();
    std::fs::write(www.join("sub/info.php"), "<?php").unwrap();
    std::fs::write(www.join("plain.txt"), "plain").unwrap();
    let fpm = dir.join("fpm.sock");
    fcgi_server(fpm.clone()).await;
    let (scgi, uwsgi) = (scgi_or_uwsgi(false).await, scgi_or_uwsgi(true).await);
    let (cert, key) = certs(&dir);
    let https = free_port();
    let (w, f) = (www.display(), fpm.display());
    let conf = format!(
        r#"
listen {https}
group php {{ server unix:{f} }}
site a.test {{
    tls {cert} {key}
    root {w}
    index index.php
    route / {{
        files
        try $uri $uri/ /index.php?$args
    }}
    route ~ \.php(/|$) {{ php php }}
    route /scgi/ {{ scgi 127.0.0.1:{scgi} }}
    route /uwsgi/ {{ uwsgi 127.0.0.1:{uwsgi} }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "1"]).stderr(Stdio::inherit()).spawn().unwrap();
    let p = Proxy { child, https, http: 0, dir: dir.clone() };
    let mut c = h2_client(p.https, "a.test").await;
    let mut ask = |m: &str, path: &str, body: &'static str| {
        let r = Request::builder().method(m).uri(format!("https://a.test{path}")).header("x-a", "hdr").body(Full::new(Bytes::from(body)).map_err(|e| match e {}).boxed()).unwrap();
        c.send_request(r)
    };
    let r = ask("POST", "/sub/info.php/extra/path?x=1", "payload").await.unwrap();
    assert_eq!(r.status(), 201);
    assert_eq!(r.headers()["x-script"].to_str().unwrap(), format!("{w}/sub/info.php"));
    assert_eq!(text(r).await, "body=payload;pi=/extra/path;q=x=1;h=hdr;m=POST;cl=7");
    // Front controller: a missing page goes to index.php with its args.
    let r = ask("GET", "/some/route?y=2", "").await.unwrap();
    assert_eq!(r.headers()["x-script"].to_str().unwrap(), format!("{w}/index.php"));
    assert_eq!(text(r).await, "body=;pi=;q=y=2;h=hdr;m=GET;cl=0");
    // A directory's index.php.
    assert_eq!(ask("GET", "/", "").await.unwrap().headers()["x-script"].to_str().unwrap(), format!("{w}/index.php"));
    assert_eq!(text(ask("GET", "/plain.txt", "").await.unwrap()).await, "plain");
    // A missing script: 404, not a trip to PHP.
    assert_eq!(ask("GET", "/nope.php", "").await.unwrap().status(), 404);
    let r = ask("POST", "/scgi/a?b", "s-body").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(text(r).await, "/scgi/a?b|1|hdr|s-body");
    let r = ask("PUT", "/uwsgi/z", "u-body").await.unwrap();
    assert_eq!(r.status(), 202);
    assert_eq!(text(r).await, "/uwsgi/z||hdr|u-body");
}

/// cache: kept, served again, bypassed, not kept with a cookie, stale on failure, still there
/// after a restart.
#[tokio::test(flavor = "multi_thread")]
async fn cache() {
    let hits = Arc::new(AtomicUsize::new(0));
    let sick = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let up = l.local_addr().unwrap().port();
    let (h2, s2) = (hits.clone(), sick.clone());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (h2, s2) = (h2.clone(), s2.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let n = h2.fetch_add(1, Ordering::SeqCst) + 1;
                    let bad = s2.load(Ordering::SeqCst);
                    async move {
                        let mut r = Response::new(Full::new(Bytes::from(format!("n={n} {}", req.uri().path()))));
                        if bad {
                            *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if req.uri().path() == "/cookie" {
                            r.headers_mut().insert("set-cookie", "a=1".parse().unwrap());
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    let dir = std::env::temp_dir().join(format!("argentum-cache-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let https = free_port();
    let cache = dir.join("cache");
    let conf = format!(
        r#"
cache-zone main {} max-size 100m inactive 1h
listen {https}
site a.test {{
    tls {cert} {key}
    header X-Cache $upstream_cache_status always
    route / {{
        cache main {{
            valid 200 10m
            bypass $arg_nocache
            stale error timeout http_500 updating
        }}
        proxy 127.0.0.1:{up}
    }}
    route /short/ {{
        cache main {{
            valid 200 1s
            stale http_500
        }}
        proxy 127.0.0.1:{up}
    }}
    route /none/ {{ proxy 127.0.0.1:{up} }}
}}
"#,
        cache.display()
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let run = || Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "1"]).stderr(Stdio::inherit()).spawn().unwrap();
    let mut p = Proxy { child: run(), https, http: 0, dir: dir.clone() };
    async fn get(c: &mut hyper::client::conn::http2::SendRequest<ClientBody>, path: &str) -> (String, String) {
        let r = c.send_request(Request::get(format!("https://a.test{path}")).body(empty()).unwrap()).await.unwrap();
        let x = r.headers().get("x-cache").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        (x, text(r).await)
    }
    let mut c = h2_client(p.https, "a.test").await;
    assert_eq!(get(&mut c, "/a").await, ("MISS".into(), "n=1 /a".into()));
    // Kept once read through: the next one is the cache's.
    let mut got = (String::new(), String::new());
    for _ in 0..50 {
        got = get(&mut c, "/a").await;
        if got.0 == "HIT" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(got.1, "n=1 /a");
    assert_eq!(got.0, "HIT");
    let before = hits.load(Ordering::SeqCst);
    assert_eq!(get(&mut c, "/a?nocache=1").await.0, "BYPASS");
    assert_eq!(hits.load(Ordering::SeqCst), before + 1);
    // A cookie: not kept.
    assert_eq!(get(&mut c, "/cookie").await.0, "MISS");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(get(&mut c, "/cookie").await.0, "MISS");
    // No cache there: no header.
    assert_eq!(get(&mut c, "/none/x").await.0, "");
    // Stale: past its second, the server failing.
    assert_eq!(get(&mut c, "/short/s").await.0, "MISS");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    sick.store(true, Ordering::SeqCst);
    let (x, body) = get(&mut c, "/short/s").await;
    assert_eq!(x, "STALE");
    assert!(body.ends_with("/short/s"), "{body}");
    sick.store(false, Ordering::SeqCst);
    // A restart: the cache is still on disk.
    let _ = p.child.kill();
    let _ = p.child.wait();
    p.child = run();
    let mut c = h2_client(p.https, "a.test").await;
    assert_eq!(get(&mut c, "/a").await, ("HIT".into(), "n=1 /a".into()));
}

/// client-ca: required (400 without a good certificate) and optional (the request goes on,
/// $ssl_client_verify says how it went); HTTP/3 not served for such a site.
#[tokio::test(flavor = "multi_thread")]
async fn client_certificates() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
    let site = fake_site().await;
    let dir = std::env::temp_dir().join(format!("argentum-mtls-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let mut ca_p = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_p.distinguished_name.push(DnType::CommonName, "Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_p.self_signed(&ca_key).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.pem()).unwrap();
    let client = |cn: &str, signed: bool| {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.distinguished_name.push(DnType::OrganizationName, "Org");
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let k = KeyPair::generate().unwrap();
        let c = if signed { p.signed_by(&k, &ca, &ca_key).unwrap() } else { p.self_signed(&k).unwrap() };
        (c.der().clone(), rustls_pki_types::PrivateKeyDer::try_from(k.serialize_der()).unwrap())
    };
    let good = client("alice", true);
    let rogue = client("mallory", false);
    let https = free_port();
    let ca_path = dir.join("ca.pem");
    let conf = format!(
        r#"
look nginx
listen {https} quic
tls {cert} {key}
site a.test {{
    client-ca {ca} required
    request-header X-Real-IP "$ssl_client_verify|$ssl_client_s_dn|$ssl_client_i_dn"
    proxy 127.0.0.1:{site}
}}
site x.w.test {{
    client-ca {ca} optional
    request-header X-Real-IP $ssl_client_verify
    proxy 127.0.0.1:{site}
}}
"#,
        ca = ca_path.display()
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "1"]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https, http: 0, dir };
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    // A request with (or without) a client certificate: the status and what the server saw.
    async fn ask(port: u16, name: &str, id: Option<&(rustls_pki_types::CertificateDer<'static>, rustls_pki_types::PrivateKeyDer<'static>)>) -> (u16, String) {
        let b = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify));
        let mut c = match id {
            Some((cert, key)) => b.with_client_auth_cert(vec![cert.clone()], key.clone_key()).unwrap(),
            None => b.with_no_client_auth(),
        };
        c.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from(name.to_string()).unwrap(), tcp).await.unwrap();
        let (mut s, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
        tokio::spawn(conn);
        let r = s.send_request(Request::get(format!("https://{name}/x")).body(empty()).unwrap()).await.unwrap();
        let seen = r.headers().get("x-seen-real-ip").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        (r.status().as_u16(), seen)
    }
    assert_eq!(ask(https, "a.test", Some(&good)).await, (200, "SUCCESS|O=Org,CN=alice|CN=Test CA".into()));
    assert_eq!(ask(https, "a.test", None).await.0, 400);
    assert_eq!(ask(https, "a.test", Some(&rogue)).await.0, 400);
    assert_eq!(ask(https, "x.w.test", None).await, (200, "NONE".into()));
    assert_eq!(ask(https, "x.w.test", Some(&good)).await, (200, "SUCCESS".into()));
    let (code, seen) = ask(https, "x.w.test", Some(&rogue)).await;
    assert_eq!(code, 200);
    assert!(seen.starts_with("FAILED:"), "{seen}");
    // HTTP/3 has no client certificate: the site is not served there.
    let h3 = tokio::time::timeout(Duration::from_secs(5), tokio::spawn(h3_get(https, "a.test", "/x", &[]))).await;
    assert!(!matches!(h3, Ok(Ok(_))), "HTTP/3 served a site that needs a client certificate");
}
