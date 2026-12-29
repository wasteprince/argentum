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
        // Below the kernel's own range (32768 and up on Linux): a port the system hands out for a bind
        // to port 0 (a proxy's internal port, a client's) never lands on one of ours.
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64 ^ (std::process::id() as u64) << 16;
        let p = 20000 + ((seed.wrapping_mul(6364136223846793005) >> 33) % 12000) as u16;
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

/// The TCP sockets a process has, in any state.
fn tcp_sockets(pid: u32) -> usize {
    let mut tcp = std::collections::HashSet::new();
    for f in ["tcp", "tcp6"] {
        for l in std::fs::read_to_string(format!("/proc/{pid}/net/{f}")).unwrap_or_default().lines().skip(1) {
            tcp.insert(format!("socket:[{}]", l.split_whitespace().nth(9).unwrap_or("")));
        }
    }
    std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap().filter_map(|e| std::fs::read_link(e.unwrap().path()).ok()).filter(|l| tcp.contains(l.to_string_lossy().as_ref())).count()
}

type UnixTls = tokio_rustls::client::TlsStream<tokio::net::UnixStream>;

/// A TLS connection over a Unix socket, these bytes first.
async fn unix_tls(path: &std::path::Path, alpn: &str, prefix: &[u8]) -> std::io::Result<UnixTls> {
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![alpn.as_bytes().to_vec()];
    let mut s = tokio::net::UnixStream::connect(path).await?;
    s.write_all(prefix).await?;
    tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), s).await
}

async fn unix_h1(path: &std::path::Path, prefix: &[u8]) -> std::io::Result<hyper::client::conn::http1::SendRequest<ClientBody>> {
    let io = unix_tls(path, "http/1.1", prefix).await?;
    let (send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn.with_upgrades());
    Ok(send)
}

/// A GET over TLS over a Unix socket: the status and the body.
async fn unix_text(path: &std::path::Path, prefix: &[u8], uri: &str, headers: &[(&str, &str)]) -> std::io::Result<(u16, String)> {
    let mut c = unix_h1(path, prefix).await?;
    let mut r = Request::get(uri).header("host", "a.test");
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = c.send_request(r.body(empty()).unwrap()).await.map_err(std::io::Error::other)?;
    let status = r.status().as_u16();
    Ok((status, String::from_utf8_lossy(&r.into_body().collect().await.map_err(std::io::Error::other)?.to_bytes()).into_owned()))
}

/// What a Unix socket gives for these bytes within the time: all there was if it closed, None if
/// it is still open.
async fn unix_raw(path: &std::path::Path, send: &[u8], within: Duration) -> Option<Vec<u8>> {
    let mut s = tokio::net::UnixStream::connect(path).await.unwrap();
    // It may be closed before it has taken them.
    let _ = s.write_all(send).await;
    let mut out = Vec::new();
    match tokio::time::timeout(within, s.read_to_end(&mut out)).await {
        // Closed with what was sent unread is a reset.
        Ok(_) => Some(out),
        Err(_) => None,
    }
}

async fn unix_tunnel(path: &std::path::Path, prefix: &[u8]) -> TokioIo<hyper::upgrade::Upgraded> {
    let mut c = unix_h1(path, prefix).await.unwrap();
    let req = Request::get("/assets/v3/connect").header("host", "a.test").header("connection", "Upgrade").header("upgrade", "websocket").body(empty()).unwrap();
    let r = c.send_request(req).await.unwrap();
    assert_eq!(r.status(), 101);
    TokioIo::new(hyper::upgrade::on(r).await.unwrap())
}

/// Waits till somebody listens on the socket.
fn listens(path: &std::path::Path) -> bool {
    (0..200).any(|_| {
        let ok = std::os::unix::net::UnixStream::connect(path).is_ok();
        if !ok {
            std::thread::sleep(Duration::from_millis(30));
        }
        ok
    })
}

/// `argentum run` on the files of a proxy started before.
fn run_again(dir: &std::path::Path) -> Child {
    let f = |n: &str| dir.join(n).display().to_string();
    Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", &f("argentum.conf"), "--settings", &f("settings.conf"), "--sockets", &f("socks"), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap()
}

fn inode(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).map(|m| m.ino()).unwrap_or(0)
}

/// A client's PROXY header, the last byte of its address given.
fn from_client(v: u8, n: u8) -> Vec<u8> {
    proxy_header(v, SocketAddr::from(([203, 0, 113, n], 51234)), "198.51.100.1:443".parse().unwrap())
}

/// A site on a Unix socket behind Xray's REALITY (`listen unix:... proxy-protocol`): it takes TLS
/// there itself, with the client Xray names in the PROXY header, and the process has no TCP
/// socket at all: neither a port of its own nor connections to one. What 0.2.4 wrote of the
/// socket into unix-sockets is taken out.
#[tokio::test(flavor = "multi_thread")]
async fn a_site_on_a_unix_socket_behind_xray() {
    let dir = std::env::temp_dir().join(format!("argentum-unix-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let sock = dir.join("site.sock");
    std::fs::write(dir.join("argentum.conf"), format!("listen unix:{} proxy-protocol\nsite a.test {{\n tls {cert} {key}\n respond 200 \"$remote_addr $proxy_add_x_forwarded_for\"\n}}\n", sock.display())).unwrap();
    std::fs::write(dir.join("settings.conf"), "").unwrap();
    let old = format!("# my own\n\n# BEGIN Argentum: the Unix sockets the main config listens on (kept by Argentum)\nlisten {},0666 to self\n# END Argentum\n", sock.display());
    std::fs::write(dir.join("socks"), old).unwrap();
    let p = Proxy { child: run_again(&dir), https: 0, http: 0, dir };
    assert!(listens(&sock));
    assert_eq!(std::fs::read_to_string(p.dir.join("socks")).unwrap(), "# my own\n");
    // Three hundred at once, more than the workers take in one turn, each with a client of its own.
    let mut held = Vec::new();
    for i in 0..300u16 {
        let sock = sock.clone();
        held.push(tokio::spawn(async move {
            let client = format!("198.51.{}.{}", 100 + i / 250, 1 + i % 250);
            // As Xray's fallback with xver 1: the PROXY line, then the client's TLS as it came.
            let io = unix_tls(&sock, "h2", format!("PROXY TCP4 {client} 10.0.0.1 51000 443\r\n").as_bytes()).await.unwrap();
            let (mut send, conn) = hyper::client::conn::http2::handshake::<_, _, ClientBody>(TokioExecutor::new(), TokioIo::new(io)).await.unwrap();
            tokio::spawn(conn);
            let r = send.send_request(get("https://a.test/")).await.unwrap();
            assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), format!("{client} {client}"));
            send
        }));
    }
    let mut open = Vec::new();
    for h in held {
        open.push(h.await.unwrap());
    }
    assert!(held_files(p.child.id()) > 300, "all open");
    assert_eq!(tcp_sockets(p.child.id()), 0);
}

fn held_files(pid: u32) -> usize {
    held(pid).0
}

/// The client on a Unix socket is whom the PROXY header names, for lists, limits, counts and
/// headers to upstreams alike. No header: nothing, where it is a must. A header that names nobody
/// is nobody's: 0.0.0.0, trusted by no list.
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_socket_s_client_is_the_header_s() {
    let site = fake_site().await;
    let conf = format!(
        r#"http off
listen unix:DIR/must.sock proxy-protocol
listen unix:DIR/may.sock,0600 proxy-protocol optional
listen unix:DIR/plain.sock mode 0640
proxy-protocol from 10.0.0.0/8 timeout 1s
trust 0.0.0.0/0 127.0.0.0/8
client-ip-header X-Client
tls CERT KEY
geo $remote_addr $listed {{ default no; 203.0.113.0/24 yes; 2001:db8::/32 six; 127.0.0.0/8 own }}
site a.test {{
    count "ip $remote_addr"
    if $listed = own {{ return 444 }}
    route = /ip {{ respond 200 "ip=$remote_addr port=$server_port addr=$server_addr list=$listed" }}
    route = /rate {{ rate-limit 1/m burst 1 nodelay zone r status 503; respond 200 ok }}
    route = /assets/v3/connect {{ conn-limit 1 zone c status 503; proxy 127.0.0.1:{site} }}
    route / {{ proxy 127.0.0.1:{site} }}
}}
"#
    );
    let p = run_conf(&conf, "status_listen unix:DIR/status.sock\n", None);
    let (must, may, plain) = (p.dir.join("must.sock"), p.dir.join("may.sock"), p.dir.join("plain.sock"));
    assert!(listens(&must) && listens(&may) && listens(&plain));
    use std::os::unix::fs::PermissionsExt;
    for (s, mode) in [(&must, 0o666), (&may, 0o600), (&plain, 0o640)] {
        assert_eq!(std::fs::metadata(s).unwrap().permissions().mode() & 0o777, mode);
    }
    // Without the header: nothing back, and closed at once; a header that never ends, in time.
    for first in [client_hello("a.test"), b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(), b"PROXY TCP4 nonsense\r\n".to_vec(), b"PROXYnot".to_vec()] {
        assert_eq!(unix_raw(&must, &first, Duration::from_millis(700)).await.as_deref(), Some(&b""[..]), "{:?}", String::from_utf8_lossy(&first[..8]));
    }
    for first in [&b""[..], b"PROXY TC", &from_client(2, 1)[..14]] {
        let t = std::time::Instant::now();
        assert_eq!(unix_raw(&must, first, Duration::from_secs(4)).await.as_deref(), Some(&b""[..]), "{first:?}");
        assert!(t.elapsed() > Duration::from_millis(800), "{first:?}: {:?}", t.elapsed());
    }
    // The client it names, by v1 and v2, IPv4 and IPv6, on each of the sockets, whatever
    // `proxy-protocol from` says of networks.
    let body = |s: &std::path::Path, h: Vec<u8>| {
        let s = s.to_path_buf();
        async move { unix_text(&s, &h, "/ip", &[]).await.unwrap().1 }
    };
    for s in [&must, &may, &plain] {
        for v in [1, 2] {
            assert_eq!(body(s, from_client(v, 5)).await, "ip=203.0.113.5 port= addr=unix: list=yes", "v{v}");
        }
    }
    assert_eq!(body(&must, b"PROXY TCP6 2001:db8::7 2001:db8::1 4000 443\r\n".to_vec()).await, "ip=2001:db8::7 port= addr=unix: list=six");
    // A header that names nobody, or none where it may be missing: no one's address, not this
    // machine's, and what the client says of itself is not believed though all are trusted.
    let v2 = |cmd: u8, fam: u8, body: &[u8]| [&b"\r\n\r\n\0\r\nQUIT\n"[..], &[cmd, fam, 0, body.len() as u8], body].concat();
    let nobody = "ip=0.0.0.0 port= addr=unix: list=no";
    for h in [v2(0x20, 0, &[]), v2(0x20, 0x11, &[127, 0, 0, 1, 127, 0, 0, 1, 1, 1, 1, 1]), v2(0x21, 0, &[]), v2(0x21, 0x31, &[0; 216]), b"PROXY UNKNOWN\r\n".to_vec()] {
        let got = unix_text(&must, &h, "/ip", &[("x-client", "203.0.113.5")]).await.unwrap().1;
        assert_eq!(got, nobody, "{h:?}");
    }
    for s in [&may, &plain] {
        assert_eq!(unix_text(s, b"", "/ip", &[("x-client", "203.0.113.5")]).await.unwrap().1, nobody);
    }
    // Named, it may be one of the trusted, who name another; and a list may drop it.
    assert!(unix_text(&must, &from_client(1, 5), "/ip", &[("x-client", "192.0.2.9")]).await.unwrap().1.starts_with("ip=192.0.2.9 "));
    assert!(unix_text(&must, b"PROXY TCP4 127.0.0.1 127.0.0.1 1 1\r\n", "/ip", &[]).await.is_err());
    // The upstream gets it.
    let mut c = unix_h1(&must, &from_client(2, 6)).await.unwrap();
    let r = c.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.headers()["x-seen-xff"], "203.0.113.6");
    // Limits are each client's own.
    let mut got = Vec::new();
    for n in [7, 7, 7, 8] {
        got.push(unix_text(&must, &from_client(1, n), "/rate", &[]).await.unwrap().0);
    }
    assert_eq!(got, [200, 200, 503, 200]);
    let tunnel = unix_tunnel(&must, &from_client(1, 9)).await;
    let up = [("connection", "Upgrade"), ("upgrade", "websocket")];
    assert_eq!(unix_text(&must, &from_client(1, 9), "/assets/v3/connect", &up).await.unwrap().0, 503);
    unix_tunnel(&must, &from_client(1, 10)).await;
    drop(tunnel);
    let waf: serde_json::Value = serde_json::from_str(&unix_get(&p.dir.join("status.sock"), "/waf").await).unwrap();
    assert_eq!((&waf["waf"]["ip 203.0.113.7"], &waf["waf"]["ip 203.0.113.9"], &waf["waf"]["ip 127.0.0.1"]), (&3.into(), &2.into(), &1.into()), "{waf}");
}

/// A Unix socket's file: one left by a kill is replaced; one somebody listens on is not taken, and
/// a file that is no socket stays, both an error at the start; a stop removes its own file, at
/// once, and not the one a new process has made meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_socket_s_file_lives_with_its_process() {
    let site = fake_site().await;
    let conf = format!("listen unix:DIR/site.sock proxy-protocol\ntls CERT KEY\nsite a.test {{\n route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n respond 200 hi\n}}\n");
    let mut p = run_conf(&conf, "stop_grace 20s\n", None);
    let sock = p.dir.join("site.sock");
    let answers = || async { unix_text(&sock, &from_client(1, 1), "/", &[]).await.is_ok_and(|r| r.1 == "hi") };
    assert!(listens(&sock) && answers().await);
    // Another process with the same config: it ends with an error, the first one serves on.
    let first = inode(&sock);
    let mut other = run_again(&p.dir);
    let status = tokio::task::spawn_blocking(move || other.wait().unwrap()).await.unwrap();
    assert_eq!(status.code(), Some(1));
    assert!(inode(&sock) == first && answers().await);
    // Killed: its file stays, and the next one takes the place.
    p.child.kill().unwrap();
    p.child.wait().unwrap();
    assert!(sock.exists() && !answers().await);
    p.child = run_again(&p.dir);
    assert!(listens(&sock) && answers().await);
    // Stopped with a tunnel open: the file goes at once, the tunnel lives on, a new process takes
    // the path, and the old one's end leaves it alone.
    let mut tunnel = unix_tunnel(&sock, &from_client(1, 1)).await;
    signal(p.child.id(), "-TERM");
    for _ in 0..50 {
        if !sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!sock.exists());
    let mut old = std::mem::replace(&mut p.child, run_again(&p.dir));
    assert!(listens(&sock) && answers().await);
    let new = inode(&sock);
    assert!(old.try_wait().unwrap().is_none() && echoes(&mut tunnel, b"still here").await);
    drop(tunnel);
    let status = tokio::task::spawn_blocking(move || old.wait().unwrap()).await.unwrap();
    assert!(status.success());
    assert!(inode(&sock) == new && answers().await);
    // Its own file replaced by another's, the old way: left to them.
    std::fs::remove_file(&sock).unwrap();
    let theirs = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    signal(p.child.id(), "-TERM");
    assert!(ended(&mut p, Duration::from_secs(5)).is_some());
    assert!(sock.exists());
    drop(theirs);
    // A file that is no socket.
    std::fs::remove_file(&sock).unwrap();
    std::fs::write(&sock, "mine").unwrap();
    let mut other = run_again(&p.dir);
    let status = tokio::task::spawn_blocking(move || other.wait().unwrap()).await.unwrap();
    assert_eq!((status.code(), std::fs::read(&sock).unwrap()), (Some(1), b"mine".to_vec()));
}

/// Reloads: the socket goes on listening, not one connection refused, and its tunnels go on; its
/// mode and PROXY mark change in place; one taken out of the config closes with its file, its
/// tunnels left alone, and one put in opens; a config that cannot be is refused whole.
#[tokio::test(flavor = "multi_thread")]
async fn reloads_and_unix_sockets() {
    let site = fake_site().await;
    let tls = free_port();
    let conf = |listens: &str| format!("http off\nlisten {tls}\n{listens}\ntls CERT KEY\nsite a.test {{\n route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n respond 200 $remote_addr\n}}\n");
    let must = "listen unix:DIR/a.sock proxy-protocol";
    let p = run_conf(&conf(must), "", Some(tls));
    let (a, b) = (p.dir.join("a.sock"), p.dir.join("b.sock"));
    let pid = p.child.id();
    let dir = p.dir.clone();
    let reload = |listens: &str| {
        let d = dir.display().to_string();
        std::fs::write(dir.join("argentum.conf"), conf(listens).replace("CERT", &format!("{d}/fullchain.pem")).replace("KEY", &format!("{d}/privkey.pem")).replace("DIR", &d)).unwrap();
        signal(pid, "-HUP");
        std::thread::sleep(Duration::from_millis(150));
    };
    assert!(listens(&a));
    let first = inode(&a);
    let mut tunnel = unix_tunnel(&a, &from_client(2, 1)).await;
    // Clients that come all the while, 20 reloads long.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (stopped, path) = (stop.clone(), a.clone());
    let clients = tokio::spawn(async move {
        let mut n = 0;
        while !stopped.load(Ordering::SeqCst) {
            assert_eq!(unix_text(&path, &from_client(1, 2), "/", &[]).await.unwrap(), (200, "203.0.113.2".to_string()));
            n += 1;
        }
        n
    });
    let mut before = held(pid);
    for i in 0..20 {
        reload(must);
        if i == 3 {
            before = held(pid);
        }
    }
    stop.store(true, Ordering::SeqCst);
    let n = clients.await.unwrap();
    assert!(n > 50, "{n}");
    assert_eq!(inode(&a), first);
    assert!(echoes(&mut tunnel, b"after reloads").await);
    let after = held(pid);
    assert!(after.0 <= before.0 + 3 && after.1 == before.1, "{before:?} -> {after:?}");
    // In place: the mode, the header no longer a must, and a must again.
    use std::os::unix::fs::PermissionsExt;
    reload("listen unix:DIR/a.sock,0600");
    assert_eq!((inode(&a), std::fs::metadata(&a).unwrap().permissions().mode() & 0o777), (first, 0o600));
    assert_eq!(unix_text(&a, b"", "/", &[]).await.unwrap().1, "0.0.0.0");
    reload(must);
    assert!(unix_text(&a, b"", "/", &[]).await.is_err());
    // Its file taken away by somebody: a reload makes it anew.
    std::fs::remove_file(&a).unwrap();
    reload(must);
    assert_eq!(unix_text(&a, &from_client(1, 3), "/", &[]).await.unwrap().1, "203.0.113.3");
    // Another one in, the first one out, its tunnel alive.
    reload("listen unix:DIR/b.sock proxy-protocol");
    assert!(!a.exists());
    assert_eq!(unix_text(&b, &from_client(1, 4), "/", &[]).await.unwrap().1, "203.0.113.4");
    assert!(echoes(&mut tunnel, b"its socket is gone").await);
    // From a site's to a `stream` and back, on one path.
    reload(&format!("stream unix:DIR/b.sock to 127.0.0.1:{tls}"));
    assert_eq!(unix_text(&b, b"", "/", &[]).await.unwrap().1, "127.0.0.1");
    reload("listen unix:DIR/b.sock proxy-protocol");
    assert_eq!(unix_text(&b, &from_client(1, 5), "/", &[]).await.unwrap().1, "203.0.113.5");
    // Two on one path: the old config stays, its socket too.
    reload(&format!("listen unix:DIR/b.sock proxy-protocol\nstream unix:DIR/b.sock to 127.0.0.1:{tls}"));
    assert_eq!(unix_text(&b, &from_client(1, 6), "/", &[]).await.unwrap().1, "203.0.113.6");
    // One somebody else listens on: not taken; the rest of the config serves.
    let theirs = std::os::unix::net::UnixListener::bind(&a).unwrap();
    reload("listen unix:DIR/a.sock proxy-protocol\nlisten unix:DIR/b.sock proxy-protocol");
    assert_eq!(unix_text(&b, &from_client(1, 7), "/", &[]).await.unwrap().1, "203.0.113.7");
    theirs.set_nonblocking(true).unwrap();
    assert!(theirs.accept().is_ok(), "asked whether anyone is there");
    drop(theirs);
    // Moved to where it cannot be made: it goes on where it was, till a reload that can.
    let of = |n: &str| dir.join(n);
    std::fs::write(of("file"), "mine").unwrap();
    let kept = inode(&b);
    for (bad, more) in [("file", ""), ("file/x.sock", ""), ("file", "stream unix:DIR/s.sock to 127.0.0.1:1")] {
        reload(&format!("listen unix:DIR/{bad} proxy-protocol\n{more}"));
        assert_eq!((inode(&b), std::fs::read(of("file")).unwrap()), (kept, b"mine".to_vec()), "{bad}");
        assert_eq!(unix_text(&b, &from_client(1, 8), "/", &[]).await.unwrap().1, "203.0.113.8", "{bad}");
    }
    reload("listen unix:DIR/c.sock proxy-protocol");
    assert!(!b.exists());
    assert_eq!(unix_text(&of("c.sock"), &from_client(1, 9), "/", &[]).await.unwrap().1, "203.0.113.9");
    // The same file through a link to its directory: another name of its own socket.
    std::os::unix::fs::symlink(&dir, of("link")).unwrap();
    reload("listen unix:DIR/link/c.sock proxy-protocol");
    assert_eq!(unix_text(&of("c.sock"), &from_client(1, 9), "/", &[]).await.unwrap().1, "203.0.113.9");
    // One changes its kind while another cannot be made.
    reload(&format!("stream unix:DIR/c.sock to 127.0.0.1:{tls}\nlisten unix:DIR/file"));
    assert_eq!(unix_text(&of("c.sock"), b"", "/", &[]).await.unwrap().1, "127.0.0.1");
    reload("listen unix:DIR/b.sock proxy-protocol");
    assert!(b.exists() && !of("c.sock").exists());
    // None at all.
    reload("");
    assert!(!b.exists());
    assert_eq!(tls_text(tls, "a.test", b"", "/").await, "127.0.0.1");
    assert!(echoes(&mut tunnel, b"to the end").await);
}

/// A socket moved to a directory the process may not write to goes on where it was. The process
/// is not root's here, whom no directory stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_socket_not_moved_to_a_directory_it_may_not_write_to() {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};
    let dir = std::env::temp_dir().join(format!("argentum-ro-{}", free_port()));
    std::fs::create_dir_all(dir.join("closed")).unwrap();
    let (cert, key) = certs(&dir);
    let conf = |sock: &str| std::fs::write(dir.join("argentum.conf"), format!("listen unix:{}/{sock} proxy-protocol\ntls {cert} {key}\nsite a.test {{ respond 200 $remote_addr }}\n", dir.display())).unwrap();
    conf("a.sock");
    std::fs::write(dir.join("settings.conf"), "").unwrap();
    let mode = |p: &std::path::Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    mode(&dir, 0o777);
    mode(&dir.join("closed"), 0o555);
    let f = |n: &str| dir.join(n).display().to_string();
    let mut c = Command::new(env!("CARGO_BIN_EXE_argentum"));
    c.args(["run", "--config", &f("argentum.conf"), "--settings", &f("settings.conf"), "--sockets", &f("socks"), "--workers", "2"]).stderr(Stdio::inherit());
    if std::fs::read_to_string("/proc/self/status").unwrap().contains("\nUid:\t0\t") {
        c.uid(65534).gid(65534);
    }
    let p = Proxy { child: c.spawn().unwrap(), https: 0, http: 0, dir: dir.clone() };
    let a = dir.join("a.sock");
    assert!(listens(&a));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let kept = inode(&a);
    conf("closed/a.sock");
    signal(p.child.id(), "-HUP");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!dir.join("closed/a.sock").exists() && inode(&a) == kept);
    assert_eq!(unix_text(&a, &from_client(1, 1), "/", &[]).await.unwrap().1, "203.0.113.1");
    // Opened, and asked again: moved.
    mode(&dir.join("closed"), 0o777);
    signal(p.child.id(), "-HUP");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!a.exists());
    assert_eq!(unix_text(&dir.join("closed/a.sock"), &from_client(1, 2), "/", &[]).await.unwrap().1, "203.0.113.2");
}

/// A second process on a busy Unix socket ends before it opens a port: the first one's clients on
/// the ports the two would share lose nothing. One whose port is taken leaves no socket behind.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_that_fails_touches_nothing() {
    let (tls, busy) = (free_port(), free_port());
    let conf = |more: &str, sock: &str| format!("http off\nlisten {tls}\n{more}\nlisten unix:DIR/{sock} proxy-protocol\ntls CERT KEY\nsite a.test {{ respond 200 hi }}\n");
    let p = run_conf(&conf("", "site.sock"), "", Some(tls));
    assert!(listens(&p.dir.join("site.sock")));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let clients: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            tokio::spawn(async move {
                let (mut n, mut lost) = (0, 0);
                while !stop.load(Ordering::SeqCst) {
                    let mut hi = false;
                    if let Ok(mut s) = tls_once(tls, "a.test", "http/1.1", b"").await {
                        let mut out = Vec::new();
                        let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").await;
                        let _ = s.read_to_end(&mut out).await;
                        hi = out.ends_with(b"hi");
                    }
                    n += 1;
                    lost += usize::from(!hi);
                }
                (n, lost)
            })
        })
        .collect();
    let dir = p.dir.clone();
    tokio::task::spawn_blocking(move || {
        for _ in 0..25 {
            assert_eq!(run_again(&dir).wait().unwrap().code(), Some(1));
        }
    })
    .await
    .unwrap();
    stop.store(true, Ordering::SeqCst);
    let (mut n, mut lost) = (0, 0);
    for c in clients {
        let (a, b) = c.await.unwrap();
        (n, lost) = (n + a, lost + b);
    }
    assert!(n > 100 && lost == 0, "{lost} of {n} lost");
    drop(p);
    // A port somebody has alone.
    let _taken = StdListener::bind(("::", busy)).unwrap();
    let mut p = run_conf(&conf(&format!("listen {busy}"), "other.sock"), "", None);
    assert_eq!(p.child.wait().unwrap().code(), Some(1));
    assert!(!p.dir.join("other.sock").exists());
}

/// The timeouts, the counters and the stop hold for a Unix socket's connections as for a port's.
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_socket_s_connections_are_timed_counted_and_stopped() {
    let site = fake_site().await;
    let conf = format!("listen unix:DIR/site.sock proxy-protocol\ntls CERT KEY\nsite a.test {{\n route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n respond 200 hi\n}}\n");
    let mut p = run_conf(&conf, "status_listen unix:DIR/status.sock\nidle_timeout 2s\nheader_read_timeout 1s\ntls_handshake_timeout 1s\nsni_peek_timeout 1s\nmax_connections 5\nstop_grace 20s\n", None);
    let (sock, status) = (p.dir.join("site.sock"), p.dir.join("status.sock"));
    assert!(listens(&sock));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let counts = |status: std::path::PathBuf| async move {
        let t = unix_get(&status, "/").await;
        t.split_whitespace().filter_map(|w| w.parse::<u64>().ok()).collect::<Vec<_>>()
    };
    let start = counts(status.clone()).await;
    assert_eq!(start[0], 0, "{start:?}");
    let within = Duration::from_secs(10);
    let mut tunnel = unix_tunnel(&sock, &from_client(1, 1)).await;
    // Idle with no request ever; a handshake that stops after the hello, and in the middle of it.
    let quiet = tokio::spawn(closes_in(unix_tls(&sock, "h2", &from_client(1, 2)).await.unwrap(), within));
    let part = |n: usize| {
        let (sock, bytes) = (sock.clone(), [from_client(2, 3), client_hello("a.test")[..n].to_vec()].concat());
        async move {
            let mut s = tokio::net::UnixStream::connect(&sock).await.unwrap();
            s.write_all(&bytes).await.unwrap();
            closes_in(s, Duration::from_secs(10)).await
        }
    };
    let (hello, half) = (tokio::spawn(part(client_hello("a.test").len())), tokio::spawn(part(60)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let now = counts(status.clone()).await;
    assert_eq!((now[0], now[1] - start[1], now[2] - start[2], now[3] - start[3]), (4, 4, 4, 1), "{start:?} -> {now:?}");
    // max_connections: the sixth is closed at once.
    let fifth = unix_h1(&sock, &from_client(1, 4)).await.unwrap();
    assert_eq!(unix_raw(&sock, &from_client(1, 5), Duration::from_millis(500)).await.as_deref(), Some(&b""[..]));
    drop(fifth);
    let took = |d: Option<Duration>| d.expect("closed").as_secs_f32();
    let (quiet, hello, half) = (took(quiet.await.unwrap()), took(hello.await.unwrap()), took(half.await.unwrap()));
    assert!((0.8..9.0).contains(&quiet) && (0.8..2.5).contains(&hello) && (0.8..3.5).contains(&half), "{quiet} {hello} {half}");
    // The tunnel, quiet for longer than idle_timeout, is there, the one connection left.
    assert!(echoes(&mut tunnel, b"quiet").await);
    assert_eq!(counts(status.clone()).await[0], 1);
    // A stop waits for it, and for nothing else.
    let mut idle = unix_h1(&sock, &from_client(1, 6)).await.unwrap();
    assert_eq!(idle.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap().status(), 200);
    signal(p.child.id(), "-TERM");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!sock.exists() && p.child.try_wait().unwrap().is_none());
    assert!(echoes(&mut tunnel, b"during the stop").await);
    assert!(idle.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.is_err());
    drop(tunnel);
    assert!(ended(&mut p, Duration::from_secs(5)).expect("ends once the tunnel does") < Duration::from_secs(3));
}

/// `validate` names what a Unix socket cannot be beside.
#[test]
fn a_unix_socket_s_mistakes_are_named() {
    let dir = std::env::temp_dir().join(format!("argentum-uv-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let f = |n: &str| dir.join(n).display().to_string();
    let site = format!("tls {cert} {key}\nsite a.test {{ respond 200 }}\n");
    let on = "listen unix:/run/argentum/site.sock proxy-protocol\n";
    let run = |conf: &str, settings: &str, socks: &str| {
        for (n, t) in [("argentum.conf", conf), ("settings.conf", settings), ("socks", socks)] {
            std::fs::write(dir.join(n), t).unwrap();
        }
        let o = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["validate", "--config", &f("argentum.conf"), "--settings", &f("settings.conf"), "--sockets", &f("socks")]).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    assert!(run(&format!("{on}{site}"), "", "").0);
    for (conf, settings, socks, says) in [
        (format!("{on}{site}"), "", "listen /run/argentum/site.sock to 127.0.0.1:1\n", "the file of sockets"),
        (format!("{on}{site}"), "status_listen unix:/run/argentum/site.sock\n", "", "status_listen"),
        (format!("{on}{site}stream unix:/run/argentum/site.sock to 127.0.0.1:1\n"), "", "", "`stream`"),
        (format!("{on}site _ {{\n tls off\n listen 127.0.0.1:8080 http\n respond 200\n}}\n"), "", "", "no site with TLS"),
        (format!("listen unix:/run/argentum/site.sock quic\n{site}"), "", "", "argentum.conf:1: "),
    ] {
        let (ok, err) = run(&conf, settings, socks);
        assert!(!ok && err.contains(says), "{says}: {err}");
    }
    std::fs::remove_dir_all(&dir).ok();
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
    route /unlimited/ {{
        max-body 0
        scgi 127.0.0.1:{scgi}
    }}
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
    // A body past 16 MB: 413 with no max-body (it is held in memory), passed with `max-body 0`.
    let big = Bytes::from(vec![b'x'; (16 << 20) + 1]);
    for (path, status) in [("/scgi/big", 413), ("/unlimited/big", 200)] {
        let r = Request::post(format!("https://a.test{path}")).body(Full::new(big.clone()).map_err(|e| match e {}).boxed()).unwrap();
        let r = c.send_request(r).await.unwrap();
        assert_eq!(r.status(), status, "{path}");
        if status == 200 {
            assert_eq!(text(r).await.len(), "/unlimited/big|1||".len() + big.len());
        }
    }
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
                        let ae = req.headers().get("accept-encoding").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
                        let mut r = Response::new(Full::new(Bytes::from(format!("n={n} {}", req.uri().path()))));
                        if bad {
                            *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        if req.uri().path() == "/cookie" {
                            r.headers_mut().insert("set-cookie", "a=1".parse().unwrap());
                        }
                        // A gzip backend's answer, by Accept-Encoding (named, not encoded).
                        if req.uri().path() == "/enc" {
                            *r.body_mut() = Full::new(Bytes::from(format!("n={n} ae={ae}")));
                            r.headers_mut().insert("vary", "Accept-Encoding".parse().unwrap());
                            if ae.contains("gzip") {
                                r.headers_mut().insert("content-encoding", "gzip".parse().unwrap());
                            }
                        }
                        if req.uri().path() == "/lang" {
                            r.headers_mut().insert("vary", "Accept-Language".parse().unwrap());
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
    // Vary: Accept-Encoding: kept by the request's encodings, each its own answer.
    async fn get_ae(c: &mut hyper::client::conn::http2::SendRequest<ClientBody>, path: &str, ae: &str) -> (String, String) {
        let mut req = Request::get(format!("https://a.test{path}")).body(empty()).unwrap();
        if !ae.is_empty() {
            req.headers_mut().insert("accept-encoding", ae.parse().unwrap());
        }
        let r = c.send_request(req).await.unwrap();
        let x = r.headers().get("x-cache").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        (x, text(r).await)
    }
    let gz = get_ae(&mut c, "/enc", "gzip").await;
    assert_eq!(gz.0, "MISS");
    let plain = get_ae(&mut c, "/enc", "").await;
    assert_eq!(plain.0, "MISS", "another encoding, another answer: {plain:?}");
    for (ae, first) in [("gzip", &gz.1), ("", &plain.1)] {
        let mut got = (String::new(), String::new());
        for _ in 0..50 {
            got = get_ae(&mut c, "/enc", ae).await;
            if got.0 == "HIT" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!((got.0.as_str(), &got.1), ("HIT", first), "Accept-Encoding: {ae:?}");
    }
    // Vary by anything else: not kept.
    assert_eq!(get(&mut c, "/lang").await.0, "MISS");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(get(&mut c, "/lang").await.0, "MISS");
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

/// rate-limit and conn-limit hold for everything a route answers (files, respond, redirect, a
/// proxy), after the site's own `return 444` (a client the WAF drops costs no place in a limit),
/// and a place of conn-limit is held until the answer's body ends.
#[tokio::test(flavor = "multi_thread")]
async fn limits_on_everything_a_route_answers() {
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let dir = std::env::temp_dir().join(format!("argentum-limits-{}", free_port()));
    let www = dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("index.html"), "decoy").unwrap();
    let (cert, key) = certs(&dir);
    let https = free_port();
    let w = www.display();
    let conf = format!(
        r#"
listen 127.0.0.1:{https}
site a.test {{
    tls {cert} {key}
    if $http_x_drop {{ return 444 }}
    route /f/ {{
        rate-limit 1/s burst 2 nodelay zone f status 503
        alias {w}/
        files
    }}
    route /r {{
        rate-limit 1/s burst 2 nodelay zone r
        respond 200 ok
    }}
    route /go {{
        rate-limit 1/s burst 2 nodelay zone go
        redirect https://b.test/
    }}
    route /w {{
        rate-limit 1/s nodelay zone w
        respond 200 ok
    }}
    route /e/ {{
        conn-limit 1 zone e status 503
        proxy h2c://127.0.0.1:{h2c}
    }}
    route /fc/ {{
        conn-limit 1 zone fc status 503
        alias {w}/
        files
    }}
}}
"#
    );
    let cf = dir.join("argentum.conf");
    std::fs::write(&cf, conf).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum")).args(["run", "--config", cf.to_str().unwrap(), "--workers", "2"]).stderr(Stdio::inherit()).spawn().unwrap();
    let _p = Proxy { child, https, http: 0, dir };
    for _ in 0..200 {
        if std::net::TcpStream::connect(("127.0.0.1", https)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    let mut c = h2_client(https, "a.test").await;
    // 1 r/s, a burst of 2 at once: three pass, the fourth is refused, whatever answers.
    for (path, refused) in [("/f/index.html", 503), ("/r", 429), ("/go", 429)] {
        let mut got = Vec::new();
        for _ in 0..4 {
            got.push(c.send_request(get(&format!("https://a.test{path}"))).await.unwrap().status().as_u16());
        }
        let ok = if path == "/go" { 302 } else { 200 };
        assert_eq!(got, [ok, ok, ok, refused], "{path}");
    }
    // The WAF first: the dropped requests take nothing of the limit (1 r/s, no burst).
    for _ in 0..3 {
        let mut d = h1_client(https, "a.test", b"").await;
        assert!(d.send_request(Request::get("https://a.test/w").header("x-drop", "1").body(empty()).unwrap()).await.is_err());
    }
    assert_eq!(c.send_request(get("https://a.test/w")).await.unwrap().status(), 200);
    assert_eq!(c.send_request(get("https://a.test/w")).await.unwrap().status(), 429);

    // conn-limit 1: a stream in flight holds the place until its body ends, not its headers.
    let (tx, rx) = mpsc::channel(4);
    let req = Request::post("https://a.test/e/x").header("content-type", "application/grpc").body(Chan(rx).map_err(|e| match e {}).boxed()).unwrap();
    let first = c.send_request(req).await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(c.send_request(get("https://a.test/e/y")).await.unwrap().status(), 503);
    assert_eq!(c.send_request(get("https://a.test/fc/index.html")).await.unwrap().status(), 200);
    tx.send(Frame::data(Bytes::from_static(b"bye"))).await.unwrap();
    drop(tx);
    assert_eq!(first.into_body().collect().await.unwrap().to_bytes(), "bye");
    let mut ok = false;
    for _ in 0..50 {
        if c.send_request(get("https://a.test/e/z")).await.unwrap().status() == 200 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ok, "the place was not given back");
}

// ---------------------------------------------------------------------------------------------
// The edge: listeners, the PROXY protocol, TLS groups, HTTP/3, reloads, the stop.

/// Starts the binary on a config of its own (and settings.conf, if any); waits for the TCP port
/// given, or a little if none.
fn run_conf(conf: &str, settings: &str, wait_tcp: Option<u16>) -> Proxy {
    let dir = std::env::temp_dir().join(format!("argentum-e-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = certs(&dir);
    let conf = conf.replace("CERT", &cert).replace("KEY", &key).replace("DIR", &dir.display().to_string());
    std::fs::write(dir.join("argentum.conf"), conf).unwrap();
    std::fs::write(dir.join("settings.conf"), settings.replace("DIR", &dir.display().to_string())).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_argentum"))
        .args(["run", "--config", dir.join("argentum.conf").to_str().unwrap(), "--settings", dir.join("settings.conf").to_str().unwrap(), "--sockets", dir.join("socks").to_str().unwrap(), "--workers", "2"])
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    match wait_tcp {
        Some(p) => {
            for _ in 0..200 {
                if std::net::TcpStream::connect(("127.0.0.1", p)).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        }
        None => std::thread::sleep(Duration::from_millis(500)),
    }
    Proxy { child, https: 0, http: 0, dir }
}

/// An HTTP/3 connection: its requests' sender (the driver runs on its own).
async fn h3_conn(port: u16, name: &str) -> h3::client::SendRequest<h3_quinn::OpenStreams, Bytes> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h3".to_vec()];
    let qc = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(c)).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut cc = quinn::ClientConfig::new(Arc::new(qc));
    // A client's windows as quic-go's grow to: 6 MB a stream, 15 MB the connection.
    let mut t = quinn::TransportConfig::default();
    t.stream_receive_window(quinn::VarInt::from_u32(6 << 20));
    t.receive_window(quinn::VarInt::from_u32(15 << 20));
    cc.transport_config(Arc::new(t));
    ep.set_default_client_config(cc);
    let conn = ep.connect(format!("127.0.0.1:{port}").parse().unwrap(), name).unwrap().await.unwrap();
    let (mut driver, send) = h3::client::new(h3_quinn::Connection::new(conn)).await.unwrap();
    tokio::spawn(async move {
        let _ep = ep;
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    send
}

/// Uploads over HTTP/3 to the echo, side by side: how many came back whole in time.
async fn h3_uploads(send: &h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, n: usize, size: usize, within: Duration) -> usize {
    let mut tasks = Vec::new();
    for _ in 0..n {
        let mut send = send.clone();
        tasks.push(tokio::spawn(async move {
            let req = Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(()).unwrap();
            let stream = send.send_request(req).await.unwrap();
            let (mut tx, mut rx) = stream.split();
            let up = tokio::spawn(async move {
                let chunk = Bytes::from(vec![7u8; 64 << 10]);
                let mut left = size;
                while left > 0 {
                    let k = left.min(chunk.len());
                    if tx.send_data(chunk.slice(..k)).await.is_err() {
                        return;
                    }
                    left -= k;
                }
                let _ = tx.finish().await;
            });
            let got = tokio::time::timeout(within, async {
                rx.recv_response().await.ok()?;
                let mut got = 0usize;
                while let Some(d) = rx.recv_data().await.ok()? {
                    use bytes::Buf;
                    got += d.remaining();
                }
                Some(got)
            })
            .await;
            up.abort();
            matches!(got, Ok(Some(g)) if g == size)
        }));
    }
    let mut ok = 0;
    for t in tasks {
        ok += t.await.unwrap() as usize;
    }
    ok
}

/// Uploads after downloads the client gave up on, on the same connection (xhttp over HTTP/3 when
/// a tunnel closes): the aborted streams must give back what they held, and the uploads go on.
#[tokio::test(flavor = "multi_thread")]
async fn h3_uploads_after_aborted_downloads() {
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let (tcp, udp) = (free_port(), free_port());
    let p = run_conf(&format!("listen {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n}}\n"), "", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let send = h3_conn(udp, "a.test").await;
    assert_eq!(h3_uploads(&send, 8, 8 << 20, Duration::from_secs(20)).await, 8, "fresh");
    // Downloads read as they come, then given up as quic-go gives up: the stream dropped,
    // STOP_SENDING.
    for round in 0..3 {
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let mut s = send.clone();
            tasks.push(tokio::spawn(async move {
                let req = Request::get("https://a.test/api/video/Tun").header("x-download", (1u64 << 34).to_string()).body(()).unwrap();
                let mut stream = s.send_request(req).await.unwrap();
                stream.finish().await.unwrap();
                stream.recv_response().await.unwrap();
                let until = tokio::time::Instant::now() + Duration::from_millis(1500);
                while tokio::time::Instant::now() < until {
                    if stream.recv_data().await.unwrap().is_none() {
                        break;
                    }
                }
                // Dropped: STOP_SENDING. (h3-quinn's stop_sending panics while h3 has a read of
                // it in flight, which h3 leaves when a whole frame was buffered.)
                drop(stream);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let ok = h3_uploads(&send, 8, 8 << 20, Duration::from_secs(20)).await;
        assert_eq!(ok, 8, "round {round}: uploads after aborted downloads");
    }
    drop(p);
}

/// Xray's xhttp download as it is when the tunnel is idle: the answer's headers, then nothing.
/// Counts the streams that ended (the proxy reset them).
async fn h2c_quiet(ended: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let ended = ended.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |_req: Request<Incoming>| {
                    let ended = ended.clone();
                    async move {
                        let (tx, rx) = mpsc::channel::<Frame<Bytes>>(1);
                        tokio::spawn(async move {
                            tx.closed().await;
                            ended.fetch_add(1, Ordering::SeqCst);
                        });
                        Ok::<_, Infallible>(Response::new(Chan(rx)))
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    port
}

/// A download the client stops while its upstream is quiet, or whose connection the client
/// closes: the upstream's stream is reset at once, not held till the QUIC connection ends.
#[tokio::test(flavor = "multi_thread")]
async fn h3_stopped_requests_end_upstream() {
    let ended = Arc::new(AtomicUsize::new(0));
    let up = h2c_quiet(ended.clone()).await;
    let (tcp, udp) = (free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    proxy h2c://127.0.0.1:{up}\n}}\n"), "", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let send = h3_conn(udp, "a.test").await;
    let mut held = Vec::new();
    for _ in 0..8 {
        let mut s = send.clone();
        let mut stream = s.send_request(Request::get("https://a.test/down").body(()).unwrap()).await.unwrap();
        stream.finish().await.unwrap();
        assert_eq!(stream.recv_response().await.unwrap().status(), 200);
        held.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(ended.load(Ordering::SeqCst), 0);
    for s in held.iter_mut() {
        s.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
    }
    let mut n = 0;
    for _ in 0..40 {
        n = ended.load(Ordering::SeqCst);
        if n == 8 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(n, 8, "the upstream streams of stopped requests");
    // A connection that ends: its requests' upstream streams end with it.
    let send2 = h3_conn(udp, "a.test").await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut s = send2.clone();
        let mut stream = s.send_request(Request::get("https://a.test/down").body(()).unwrap()).await.unwrap();
        stream.finish().await.unwrap();
        stream.recv_response().await.unwrap();
        held.push(stream);
    }
    drop(held);
    drop(send2);
    drop(send);
    for _ in 0..100 {
        n = ended.load(Ordering::SeqCst);
        if n == 12 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(n, 12, "the upstream streams of a closed connection");
    drop(p);
}

/// What a raw connection gets for these bytes: everything until the server closes, or what came
/// in a second.
async fn raw(port: u16, send: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = s.write_all(send).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(1), s.read_to_end(&mut out)).await;
    out
}

/// A ClientHello as rustls writes it, for the name.
fn client_hello(name: &str) -> Vec<u8> {
    let c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(c), rustls_pki_types::ServerName::try_from(name.to_string()).unwrap()).unwrap();
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).unwrap();
    hello
}

/// A GET over TLS (HTTP/1.1) after these bytes: the body.
async fn tls_text(port: u16, name: &str, prefix: &[u8], path: &str) -> String {
    let mut c = h1_client(port, name, prefix).await;
    let r = c.send_request(Request::get(path).header("host", name).body(empty()).unwrap()).await.unwrap();
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned()
}

/// `listen ... proxy-protocol`: a connection without the header gets nothing, not even an alert,
/// on TLS ports and plain ones; LOCAL and UNKNOWN are headers that name nobody (the peer's
/// address stands); `optional` is upstream's way. On a plain port the site's own answers.
#[tokio::test(flavor = "multi_thread")]
async fn proxy_protocol_is_a_must_where_a_port_says_so() {
    let (tls, pp, ppo, plain) = (free_port(), free_port(), free_port(), free_port());
    let p = run_conf(
        &format!(
            "http off\nlisten {tls}\nlisten 127.0.0.1:{pp} proxy-protocol\nlisten 127.0.0.1:{ppo} proxy-protocol optional\nlisten 127.0.0.1:{plain} http proxy-protocol\ntls CERT KEY\nsite a.test {{\n    http {plain}\n    route = /ip {{ respond 200 \"ip=$remote_addr\" }}\n}}\n"
        ),
        "",
        Some(tls),
    );
    let client: SocketAddr = "203.0.113.5:51234".parse().unwrap();
    let server: SocketAddr = "198.51.100.1:443".parse().unwrap();
    // Without the header: nothing back, whatever the client says first.
    assert_eq!(raw(pp, &client_hello("a.test")).await, b"", "TLS without PROXY");
    assert_eq!(raw(pp, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").await, b"");
    assert_eq!(raw(plain, b"GET /ip HTTP/1.1\r\nHost: a.test\r\n\r\n").await, b"", "plain without PROXY");
    // With it: the client it names.
    for v in [1u8, 2] {
        assert_eq!(tls_text(pp, "a.test", &proxy_header(v, client, server), "/ip").await, "ip=203.0.113.5", "v{v}");
    }
    let mut req = proxy_header(1, client, server);
    req.extend_from_slice(b"GET /ip HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    let got = String::from_utf8_lossy(&raw(plain, &req).await).into_owned();
    assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("ip=203.0.113.5"), "the site's own answer on the plain port: {got}");
    // LOCAL (v2) and UNKNOWN (v1): the peer's own address.
    let mut local = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    local.extend_from_slice(&[0x20, 0x00, 0, 0]);
    assert_eq!(tls_text(pp, "a.test", &local, "/ip").await, "ip=127.0.0.1");
    assert_eq!(tls_text(pp, "a.test", b"PROXY UNKNOWN\r\n", "/ip").await, "ip=127.0.0.1");
    // optional: with the header or without.
    assert_eq!(tls_text(ppo, "a.test", b"", "/ip").await, "ip=127.0.0.1");
    assert_eq!(tls_text(ppo, "a.test", &proxy_header(2, client, server), "/ip").await, "ip=203.0.113.5");
    // A port without the mark takes none: the header would be the start of the handshake.
    assert_eq!(tls_text(tls, "a.test", b"", "/ip").await, "ip=127.0.0.1");
    drop(p);
}

/// `listen 8443 quic-only`: HTTP/3 on UDP, no TCP socket on the port; `quic` has both. A config
/// whose sites are on quic-only ports alone opens no TCP port but a loopback one of its own.
#[tokio::test(flavor = "multi_thread")]
async fn quic_only_opens_udp_alone() {
    let (tls, both, only) = (free_port(), free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tls}\nlisten {both} quic\nlisten {only} quic-only\ntls CERT KEY\nsite a.test {{\n    respond 200 \"h3 here\"\n}}\n"), "", Some(tls));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(std::net::TcpStream::connect(("127.0.0.1", both)).is_ok(), "quic: TCP too");
    assert!(std::net::TcpStream::connect(("127.0.0.1", only)).is_err(), "quic-only: no TCP");
    assert!(std::net::TcpListener::bind(("0.0.0.0", only)).is_ok(), "quic-only: the TCP port is free");
    assert_eq!(h3_get(only, "a.test", "/", &[]).await.2, "h3 here");
    assert_eq!(h3_get(both, "a.test", "/", &[]).await.2, "h3 here");
    drop(p);
    let only = free_port();
    let p = run_conf(&format!("http off\nlisten {only} quic-only\ntls CERT KEY\nsite a.test {{\n    respond 200 \"h3 alone\"\n}}\n"), "", None);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(std::net::TcpStream::connect(("127.0.0.1", only)).is_err());
    assert_eq!(h3_get(only, "a.test", "/", &[]).await.2, "h3 alone");
    drop(p);
}

/// A certificate of its own for a name, in the directory: its DER.
fn cert_for(dir: &std::path::Path, name: &str) -> Vec<u8> {
    let ck = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    std::fs::write(dir.join(format!("{name}.crt")), ck.cert.pem()).unwrap();
    std::fs::write(dir.join(format!("{name}.key")), ck.key_pair.serialize_pem()).unwrap();
    ck.cert.der().to_vec()
}

/// The certificate a TLS handshake with this name (or none) gets.
async fn served_cert(port: u16, name: Option<&str>) -> Option<Vec<u8>> {
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.enable_sni = name.is_some();
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let sn = rustls_pki_types::ServerName::try_from(name.unwrap_or("nameless.test").to_string()).unwrap();
    let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(sn, s).await.ok()?;
    t.get_ref().1.peer_certificates().map(|c| c[0].to_vec())
}

/// Sites with a certificate each on one port; a name no site has, or none, gets the first
/// site's (tls_unknown_name first_site); a site on a loopback plain port alone (hysteria2's
/// masquerade) is there and nowhere else.
#[tokio::test(flavor = "multi_thread")]
async fn sites_certificates_and_a_plain_loopback_site() {
    let dir = std::env::temp_dir().join(format!("argentum-certs-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (cert_for(&dir, "a.test"), cert_for(&dir, "b.test"));
    let (tls, masq) = (free_port(), free_port());
    let d = dir.display();
    let p = run_conf(
        &format!(
            "http off\nlisten {tls}\nsite a.test {{\n    tls {d}/a.test.crt {d}/a.test.key\n    respond 200 \"site a\"\n}}\nsite b.test {{\n    tls {d}/b.test.crt {d}/b.test.key\n    respond 200 \"site b\"\n}}\nsite _ {{\n    listen 127.0.0.1:{masq} http\n    respond 200 \"masquerade\"\n}}\n"
        ),
        "tls_unknown_name first_site\n",
        Some(tls),
    );
    assert_eq!(served_cert(tls, Some("a.test")).await.as_deref(), Some(&a[..]));
    assert_eq!(served_cert(tls, Some("b.test")).await.as_deref(), Some(&b[..]));
    assert_eq!(served_cert(tls, Some("other.test")).await.as_deref(), Some(&a[..]), "an unknown name: the first site's");
    assert_eq!(served_cert(tls, None).await.as_deref(), Some(&a[..]), "no name: the first site's");
    assert_eq!(tls_text(tls, "b.test", b"", "/").await, "site b");
    // The masquerade on its loopback port, plain HTTP; not a TLS site.
    let got = String::from_utf8_lossy(&raw(masq, b"GET / HTTP/1.1\r\nHost: anything\r\nConnection: close\r\n\r\n").await).into_owned();
    assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("masquerade"), "{got}");
    assert_ne!(tls_text(tls, "other.test", b"", "/").await, "masquerade");
    // Loopback alone: not on the machine's other addresses.
    let other = std::net::UdpSocket::bind("0.0.0.0:0").ok().and_then(|u| u.connect("192.0.2.1:9").ok().and_then(|_| u.local_addr().ok())).map(|a| a.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
    if let Some(ip) = other {
        assert!(std::net::TcpStream::connect((ip, masq)).is_err(), "{ip}:{masq}");
    }
    drop(p);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key exchange group the client can do, that counts the keys it made: a HelloRetryRequest for
/// it makes one.
#[derive(Debug)]
struct Spy(&'static dyn rustls::crypto::SupportedKxGroup, Arc<AtomicUsize>);

impl rustls::crypto::SupportedKxGroup for Spy {
    fn start(&self) -> Result<Box<dyn rustls::crypto::ActiveKeyExchange>, rustls::Error> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.start()
    }
    fn name(&self) -> rustls::NamedGroup {
        self.0.name()
    }
}

/// A client's provider of these groups, in its order (a key share of the first alone, as
/// `openssl s_client -groups X25519:P-256:P-384`), each counted.
fn spied(groups: &[&'static dyn rustls::crypto::SupportedKxGroup]) -> (Arc<rustls::crypto::CryptoProvider>, Vec<Arc<AtomicUsize>>) {
    let n: Vec<Arc<AtomicUsize>> = groups.iter().map(|_| Arc::new(AtomicUsize::new(0))).collect();
    let kx = groups.iter().zip(&n).map(|(g, c)| &*Box::leak(Box::new(Spy(*g, c.clone()))) as &'static dyn rustls::crypto::SupportedKxGroup).collect();
    (Arc::new(rustls::crypto::CryptoProvider { kx_groups: kx, ..rustls::crypto::aws_lc_rs::default_provider() }), n)
}

/// tls_groups: a group the client sent a share of is taken (no HelloRetryRequest for P-384, which
/// rustls itself ranks first); among those, the server's order; on TCP and over HTTP/3.
#[tokio::test(flavor = "multi_thread")]
async fn tls_groups_take_a_share_first() {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    let (tls, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tls}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"groups\"\n}}\n");
    let p = run_conf(&conf, "", Some(tls));
    let tcp = |provider: Arc<rustls::crypto::CryptoProvider>| async move {
        let c = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
        let s = TcpStream::connect(("127.0.0.1", tls)).await.unwrap();
        let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), s).await.unwrap();
        let c = t.get_ref().1;
        (c.negotiated_key_exchange_group().map(|g| g.name()), c.handshake_kind())
    };
    // X25519:P-256:P-384, a share of X25519: X25519 at once.
    let (prov, n) = spied(&[X25519, SECP256R1, SECP384R1]);
    assert_eq!(tcp(prov.clone()).await, (Some(rustls::NamedGroup::X25519), Some(rustls::HandshakeKind::Full)));
    assert_eq!(n.iter().map(|c| c.load(Ordering::SeqCst)).collect::<Vec<_>>(), vec![1, 0, 0], "no key for P-256 or P-384");
    // P-384 first with a share: P-384 (the client's share counts before the server's order).
    let (prov384, _) = spied(&[SECP384R1, X25519]);
    assert_eq!(tcp(prov384).await.0, Some(rustls::NamedGroup::secp384r1));
    // The hybrid, as browsers send it: taken.
    let (pq, _) = spied(&[X25519MLKEM768, X25519]);
    assert_eq!(tcp(pq.clone()).await, (Some(rustls::NamedGroup::X25519MLKEM768), Some(rustls::HandshakeKind::Full)));
    // HTTP/3: the same choice (no key for P-384 made after the hello).
    let (qprov, qn) = spied(&[X25519, SECP256R1, SECP384R1]);
    let mut c = rustls::ClientConfig::builder_with_provider(qprov).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(c)).unwrap())));
    let conn = ep.connect(format!("127.0.0.1:{udp}").parse().unwrap(), "a.test").unwrap().await.unwrap();
    assert_eq!(qn.iter().map(|c| c.load(Ordering::SeqCst)).collect::<Vec<_>>(), vec![1, 0, 0], "HTTP/3: X25519 at once");
    drop(conn);
    drop(p);
    // The server's order among shares: x25519 before the hybrid.
    let tls2 = free_port();
    let p = run_conf(&format!("http off\nlisten {tls2}\ntls CERT KEY\nsite a.test {{\n    respond 200\n}}\n"), "tls_groups x25519 x25519mlkem768 secp256r1\n", Some(tls2));
    let c = rustls::ClientConfig::builder_with_provider(pq).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), TcpStream::connect(("127.0.0.1", tls2)).await.unwrap()).await.unwrap();
    assert_eq!(t.get_ref().1.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519));
    assert_eq!(t.get_ref().1.handshake_kind(), Some(rustls::HandshakeKind::Full));
    // A group the settings leave out is not used: P-384 alone gets no handshake.
    let (only384, _) = spied(&[SECP384R1]);
    let c = rustls::ClientConfig::builder_with_provider(only384).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    assert!(tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), TcpStream::connect(("127.0.0.1", tls2)).await.unwrap()).await.is_err());
    drop(p);
}

/// GET over a Unix socket: the body.
async fn unix_get(path: &std::path::Path, uri: &str) -> String {
    let s = tokio::net::UnixStream::connect(path).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(s)).await.unwrap();
    tokio::spawn(conn);
    let r = send.send_request(Request::get(uri).header("host", "nginx").body(empty()).unwrap()).await.unwrap();
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned()
}

/// A WebSocket through the proxy to the fake site: its tunnel.
async fn ws_tunnel(port: u16) -> TokioIo<hyper::upgrade::Upgraded> {
    let mut c = h1_client(port, "a.test", b"").await;
    let req = Request::get("/assets/v3/connect").header("host", "a.test").header("connection", "Upgrade").header("upgrade", "websocket").body(empty()).unwrap();
    let r = c.send_request(req).await.unwrap();
    assert_eq!(r.status(), 101);
    TokioIo::new(hyper::upgrade::on(r).await.unwrap())
}

async fn echoes<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(io: &mut T, what: &[u8]) -> bool {
    if io.write_all(what).await.is_err() {
        return false;
    }
    let mut buf = vec![0u8; what.len()];
    matches!(tokio::time::timeout(Duration::from_secs(3), io.read_exact(&mut buf)).await, Ok(Ok(_))) && buf == what
}

/// status_listen: nginx's stub_status on a Unix socket anyone may open, one left from before taken
/// away; the connections it counts live as long as they do (a WebSocket's tunnel too).
#[tokio::test(flavor = "multi_thread")]
async fn stub_status_on_a_socket() {
    let site = fake_site().await;
    let tls = free_port();
    let dir = std::env::temp_dir().join(format!("argentum-stub-{}", free_port()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("nginx.sock");
    std::fs::write(&sock, "left from before").unwrap();
    let p = run_conf(
        &format!("http off\nlisten {tls}\ntls CERT KEY\nsite a.test {{\n    route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n    respond 200 \"hi\"\n}}\n"),
        &format!("status_listen unix:{}\n", sock.display()),
        Some(tls),
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o666);
    let re = regex::Regex::new(r"^Active connections: (\d+) \nserver accepts handled requests\n (\d+) (\d+) (\d+) \nReading: 0 Writing: (\d+) Waiting: (\d+) \n$").unwrap();
    let nums = |t: &str| -> Vec<u64> { re.captures(t).unwrap_or_else(|| panic!("{t:?}")).iter().skip(1).map(|m| m.unwrap().as_str().parse().unwrap()).collect() };
    let first = nums(&unix_get(&sock, "/").await);
    assert_eq!(first[0], 0, "{first:?}");
    assert_eq!(tls_text(tls, "a.test", b"", "/").await, "hi");
    let mut tunnel = ws_tunnel(tls).await;
    assert!(echoes(&mut tunnel, b"ping").await);
    let now = nums(&unix_get(&sock, "/any/path").await);
    assert_eq!(now[0], 1, "the tunnel is a connection: {now:?}");
    assert!(now[1] >= 2 && now[2] == now[1] && now[3] >= 2, "{now:?}");
    assert_eq!((now[4], now[5]), (1, 0), "an open tunnel is being written, not waiting: {now:?}");
    drop(tunnel);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let last = nums(&unix_get(&sock, "/").await);
    assert_eq!((last[0], last[4], last[5]), (0, 0, 0), "{last:?}");
    drop(p);
}

/// `count`: a request counts once under a variable's value, the ones a `return 444` drops too, on
/// every protocol, and by each `count` it comes to; an empty value counts nothing; a full table
/// (`max`) lets the one idle longest go, `idle` those not counted for so long; a reload keeps the
/// counts, and `/waf` of status_listen has them as JSON, every other path stub_status's text.
#[tokio::test(flavor = "multi_thread")]
async fn requests_counted_by_a_value() {
    let site = fake_site().await;
    let (tls, udp) = (free_port(), free_port());
    // As a set of rules is written: each its state, the first that matched decides and is counted.
    let conf = |more: &str| {
        format!(
            r#"http off
listen {tls}
listen {udp} quic
tls CERT KEY
map $http_x_who $st_0 {{ friend "pass friends;"; default "" }}
map $http_x_who $st_1 {{ foe "drop foes;"; friend "drop foes;"; default "" }}
map "$st_0$st_1" $hit {{ '~^(?<first>[^;]+);' $first; default "" }}
map $hit $drop {{ '~^drop ' 1; default 0 }}
site a.test {{
    count $hit
    count $http_x_net max 2
    count $http_x_brief idle 3s
    count $http_x_many max 65536 idle 1h
    if $drop {{ return 444 }}
    route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}
    route /old/ {{
        count "route $http_x_n"
        rewrite ^/old/(.*)$ /new/$1 last
    }}
    route /new/ {{
        count "route $http_x_n"
        count $hit
        respond 200 "new"
    }}
    {more}
    respond 200 "hi"
}}
"#
        )
    };
    let p = run_conf(&conf(""), "status_listen unix:DIR/status.sock\n", Some(tls));
    let sock = p.dir.join("status.sock");
    let counts = || async { serde_json::from_str::<serde_json::Value>(&unix_get(&sock, "/waf").await).unwrap() };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(counts().await, serde_json::json!({"waf": {}}), "nothing yet");

    // Nobody's rule: answered and not counted. The first rule that matched: let in, dropped.
    assert_eq!(tls_text(tls, "a.test", b"", "/").await, "hi");
    let ask = |who: &'static str| Request::get("https://a.test/").header("host", "a.test").header("x-who", who).body(empty()).unwrap();
    let mut h2 = h2_client(tls, "a.test").await;
    assert_eq!(h2.send_request(ask("friend")).await.unwrap().status(), 200);
    assert!(h2.send_request(ask("foe")).await.is_err(), "dropped over HTTP/2");
    assert!(h1_client(tls, "a.test", b"").await.send_request(ask("foe")).await.is_err(), "dropped over HTTP/1.1");
    let mut h3 = h3_conn(udp, "a.test").await;
    let mut s = h3.send_request(Request::get("https://a.test/").header("x-who", "foe").body(()).unwrap()).await.unwrap();
    let _ = s.finish().await;
    assert!(s.recv_response().await.is_err(), "dropped over HTTP/3");
    assert_eq!(h3_get(udp, "a.test", "/", &[("x-who", "friend")]).await.0, 200);
    let want = serde_json::json!({"waf": {"drop foes": 3, "pass friends": 2}});
    assert_eq!(counts().await, want);

    // A tunnel is one request.
    let mut tunnel = ws_tunnel(tls).await;
    assert!(echoes(&mut tunnel, b"ping").await);
    assert_eq!(counts().await, want, "no rule matched it");

    // Once a request each, through rewrites too.
    let mut h1 = h1_client(tls, "a.test", b"").await;
    let r = h1.send_request(Request::get("/old/x").header("host", "a.test").header("x-n", "1").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.into_body().collect().await.unwrap().to_bytes(), "new");
    let r = h1.send_request(Request::get("/old/x").header("host", "a.test").header("x-n", "1").header("x-who", "friend").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 200);
    let want = serde_json::json!({"waf": {"drop foes": 3, "pass friends": 3, "route 1": 2}});
    assert_eq!(counts().await, want);

    // A second count of the same request, dropped or not; its table full, the value idle longest
    // makes room, and the other tables stay as they are.
    for (who, net) in [("foe", "net 1"), ("", "net 2"), ("friend", "net 1"), ("", "net 3")] {
        let mut h1 = h1_client(tls, "a.test", b"").await;
        let r = h1.send_request(Request::get("/").header("host", "a.test").header("x-who", who).header("x-net", net).body(empty()).unwrap()).await;
        assert_eq!(r.is_err(), who == "foe");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let want = serde_json::json!({"waf": {"drop foes": 4, "pass friends": 4, "route 1": 2, "net 1": 2, "net 3": 1}});
    assert_eq!(counts().await, want);

    // One not counted for its idle time leaves, and begins from zero.
    let mut h1 = h1_client(tls, "a.test", b"").await;
    let brief = || Request::get("/").header("host", "a.test").header("x-brief", "brief").body(empty()).unwrap();
    for n in 1..3 {
        h1.ready().await.unwrap();
        h1.send_request(brief()).await.unwrap().into_body().collect().await.unwrap();
        assert_eq!(counts().await["waf"]["brief"], n);
    }
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(counts().await, want);
    h1.ready().await.unwrap();
    h1.send_request(brief()).await.unwrap().into_body().collect().await.unwrap();
    assert_eq!(counts().await["waf"]["brief"], 1);
    tokio::time::sleep(Duration::from_millis(3100)).await;

    // Thousands of values: all there, while requests go on.
    let ask_all = async {
        for i in 0..6000 {
            let req = Request::get("/").header("host", "a.test").header("x-many", format!("pass many 10.{}.{}.0/24", i % 3000 / 250, i % 250)).body(empty()).unwrap();
            h1.ready().await.unwrap();
            h1.send_request(req).await.unwrap().into_body().collect().await.unwrap();
        }
    };
    let read_on = async {
        loop {
            counts().await;
        }
    };
    tokio::select! {
        _ = ask_all => {}
        _ = read_on => {}
    }
    let mut got = counts().await;
    let all = got["waf"].as_object_mut().unwrap();
    let before = all.len();
    all.retain(|k, n| !k.starts_with("pass many ") || *n != 2);
    assert_eq!(before - all.len(), 3000);
    assert_eq!(got, want);

    // Every other path: stub_status, as before.
    for path in ["/", "/waf/", "/stub_status"] {
        assert!(unix_get(&sock, path).await.starts_with("Active connections: "), "{path}");
    }

    // A reload: the new config serves, the counts go on from where they were.
    let text = conf("route = /after { respond 200 \"after\" }");
    std::fs::write(p.dir.join("argentum.conf"), text.replace("CERT", &p.dir.join("fullchain.pem").display().to_string()).replace("KEY", &p.dir.join("privkey.pem").display().to_string())).unwrap();
    signal(p.child.id(), "-HUP");
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if tls_text(tls, "a.test", b"", "/after").await == "after" {
            break;
        }
    }
    assert_eq!(tls_text(tls, "a.test", b"", "/after").await, "after");
    let kept = counts().await;
    assert_eq!(kept["waf"].as_object().unwrap().len(), 3000 + want["waf"].as_object().unwrap().len(), "every table is kept over a reload");
    assert!(want["waf"].as_object().unwrap().iter().all(|(k, n)| kept["waf"][k] == *n), "with its counts");
    assert_eq!(h2_client(tls, "a.test").await.send_request(ask("friend")).await.unwrap().status(), 200);
    assert_eq!(counts().await["waf"]["pass friends"], 5);
    drop(p);
}

fn signal(pid: u32, sig: &str) {
    Command::new("kill").args([sig, &pid.to_string()]).status().unwrap();
}

/// Waits for the process to end: how long it took, or None if it still runs after `within`.
fn ended(p: &mut Proxy, within: Duration) -> Option<Duration> {
    let t = std::time::Instant::now();
    while t.elapsed() < within {
        if p.child.try_wait().unwrap().is_some() {
            return Some(t.elapsed());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    None
}

/// stop_grace: on SIGTERM the ports close at once, the tunnels open go on till they end or the
/// grace does; without it (0, the default) the process ends at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_lets_tunnels_end() {
    let site = fake_site().await;
    let conf = |tls: u16| format!("http off\nlisten {tls}\ntls CERT KEY\nsite a.test {{\n    route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n    respond 200 \"hi\"\n}}\n");
    // The default: at once, the tunnel with it.
    let tls = free_port();
    let mut p = run_conf(&conf(tls), "", Some(tls));
    let mut tunnel = ws_tunnel(tls).await;
    assert!(echoes(&mut tunnel, b"one").await);
    signal(p.child.id(), "-TERM");
    assert!(ended(&mut p, Duration::from_secs(2)).is_some(), "stop_grace 0: at once");
    drop(p);
    // With a grace: the port closes, the tunnel goes on, the process ends when it does.
    let tls = free_port();
    let mut p = run_conf(&conf(tls), "stop_grace 20s\n", Some(tls));
    let mut tunnel = ws_tunnel(tls).await;
    let mut idle = h1_client(tls, "a.test", b"").await;
    assert_eq!(idle.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap().status(), 200);
    signal(p.child.id(), "-TERM");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(std::net::TcpStream::connect(("127.0.0.1", tls)).is_err(), "no new connections");
    assert!(p.child.try_wait().unwrap().is_none(), "still running for the tunnel");
    assert!(echoes(&mut tunnel, b"two").await, "the tunnel goes on");
    // The idle keep-alive connection was told to close.
    assert!(idle.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.is_err());
    drop(tunnel);
    let took = ended(&mut p, Duration::from_secs(5)).expect("ends once the tunnel does");
    assert!(took < Duration::from_secs(3), "{took:?}");
    drop(p);
    // The grace runs out: ended though the tunnel is open.
    let tls = free_port();
    let mut p = run_conf(&conf(tls), "stop_grace 1s\n", Some(tls));
    let mut tunnel = ws_tunnel(tls).await;
    assert!(echoes(&mut tunnel, b"three").await);
    signal(p.child.id(), "-TERM");
    let took = ended(&mut p, Duration::from_secs(4)).expect("ends at the grace's end");
    assert!(took >= Duration::from_millis(900), "{took:?}");
    drop(p);
}

/// What the process holds: open files, threads, memory (kB).
fn held(pid: u32) -> (usize, usize, u64) {
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd")).map(|d| d.count()).unwrap_or(0);
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let field = |k: &str| status.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    (fds, field("Threads:") as usize, field("VmRSS:"))
}

/// A health check's backend: counts the checks.
async fn counted_backend(hits: Arc<AtomicUsize>) -> u16 {
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let hits = hits.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    if req.uri().path() == "/hc" {
                        hits.fetch_add(1, Ordering::SeqCst);
                    }
                    async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok")))) }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    port
}

/// A reload leaves a WebSocket's tunnel, an h2 stream and an h3 stream alone; fifty of them leave
/// no sockets, threads, tasks (health checks of old configs) or memory behind; a config with a
/// mistake leaves the old one serving.
#[tokio::test(flavor = "multi_thread")]
async fn reloads_leave_streams_alone_and_nothing_behind() {
    let site = fake_site().await;
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let hits = Arc::new(AtomicUsize::new(0));
    let back = counted_backend(hits.clone()).await;
    let (tls, udp) = (free_port(), free_port());
    let conf = |n: usize| {
        format!(
            "http off\nlisten {tls}\nlisten {udp} quic\ntls CERT KEY\ngroup checked {{\n    server 127.0.0.1:{back}\n    server 127.0.0.1:{site}\n    check /hc every 200ms\n}}\nsite a.test {{\n    route = /assets/v3/connect {{ proxy 127.0.0.1:{site} }}\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n    route /checked/ {{ proxy checked }}\n    route = /gen {{ respond 200 \"gen {n}\" }}\n}}\n"
        )
    };
    let mut p = run_conf(&conf(0), "", Some(tls));
    let cf = p.dir.join("argentum.conf");
    let pid = p.child.id();
    let rewrite = |n: usize| std::fs::write(&cf, conf(n).replace("CERT", &p.dir.join("fullchain.pem").display().to_string()).replace("KEY", &p.dir.join("privkey.pem").display().to_string())).unwrap();
    rewrite(0);
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The streams: a tunnel, a gRPC stream over h2, one over h3.
    let mut tunnel = ws_tunnel(tls).await;
    let mut c = h2_client(tls, "a.test").await;
    let (gtx, grx) = mpsc::channel(4);
    let mut req = Request::post("https://a.test/api/video/Tun").body(Chan(grx).map_err(|e| match e {}).boxed()).unwrap();
    req.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
    let send = c.send_request(req);
    gtx.send(Frame::data(Bytes::from_static(b"g1"))).await.unwrap();
    let mut gbody = send.await.unwrap().into_body();
    assert_eq!(gbody.frame().await.unwrap().unwrap().into_data().unwrap(), "g1");
    let h3 = h3_conn(udp, "a.test").await;
    let mut hs = h3.clone().send_request(Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(()).unwrap()).await.unwrap();
    hs.send_data(Bytes::from_static(b"q1")).await.unwrap();
    hs.recv_response().await.unwrap();
    let mut first = Vec::new();
    while first.len() < 2 {
        use bytes::Buf;
        let mut d = hs.recv_data().await.unwrap().unwrap();
        first.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(first, b"q1");
    // Fifty reloads, each a config of its own; what the process holds is taken after the first
    // few (the first reload has two configs at once, and the allocator keeps what it got).
    let mut before = held(pid);
    for n in 1..=55 {
        rewrite(n.min(50));
        signal(pid, "-HUP");
        tokio::time::sleep(Duration::from_millis(60)).await;
        if n == 5 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            before = held(pid);
        }
    }
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(tls_text(tls, "a.test", b"", "/gen").await, "gen 50", "the last config serves");
    // The streams opened before go on.
    assert!(echoes(&mut tunnel, b"after reloads").await, "the tunnel");
    gtx.send(Frame::data(Bytes::from_static(b"g2"))).await.unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), gbody.frame()).await.unwrap().unwrap().unwrap().into_data().unwrap(), "g2", "the h2 stream");
    hs.send_data(Bytes::from_static(b"q2")).await.unwrap();
    let mut second = Vec::new();
    while second.len() < 2 {
        use bytes::Buf;
        let mut d = tokio::time::timeout(Duration::from_secs(3), hs.recv_data()).await.unwrap().unwrap().unwrap();
        second.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(second, b"q2", "the h3 stream");
    // Nothing left behind: the checks of one config alone (5 a second), sockets and threads as
    // before, memory within a few MB over fifty reloads.
    let h0 = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_secs(2)).await;
    let rate = hits.load(Ordering::SeqCst) - h0;
    assert!(rate <= 14, "health checks in 2s after 50 reloads: {rate} (old configs' still run)");
    let after = held(pid);
    assert!(after.0 <= before.0 + 2, "open files {before:?} -> {after:?}");
    assert_eq!(after.1, before.1, "threads {before:?} -> {after:?}");
    assert!(after.2 < before.2 + 4 * 1024, "memory {before:?} -> {after:?}");
    // A config with a mistake: refused, the old one goes on.
    std::fs::write(&cf, "site a.test {\n    nonsense here\n}\n").unwrap();
    signal(pid, "-HUP");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(tls_text(tls, "a.test", b"", "/gen").await, "gen 50", "the old config stays");
    assert!(echoes(&mut tunnel, b"still").await);
    assert!(p.child.try_wait().unwrap().is_none());
    drop(gtx);
    let _ = &mut p;
}

/// A QUIC packet protection that counts the keys it made: the suite a QUIC handshake took.
struct SpyQuic(&'static dyn rustls::quic::Algorithm, Arc<AtomicUsize>);

impl rustls::quic::Algorithm for SpyQuic {
    fn packet_key(&self, key: rustls::crypto::cipher::AeadKey, iv: rustls::crypto::cipher::Iv) -> Box<dyn rustls::quic::PacketKey> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.packet_key(key, iv)
    }
    fn header_protection_key(&self, key: rustls::crypto::cipher::AeadKey) -> Box<dyn rustls::quic::HeaderProtectionKey> {
        self.0.header_protection_key(key)
    }
    fn aead_key_len(&self) -> usize {
        self.0.aead_key_len()
    }
}

/// A client's provider with these TLS 1.3 suites in this order, each counting its QUIC keys.
fn suites(order: &[rustls::SupportedCipherSuite]) -> (Arc<rustls::crypto::CryptoProvider>, Vec<Arc<AtomicUsize>>) {
    let mut n = Vec::new();
    let mut cs = Vec::new();
    for s in order {
        let rustls::SupportedCipherSuite::Tls13(t) = *s else { panic!("TLS 1.3 suites") };
        let c = Arc::new(AtomicUsize::new(0));
        let quic: &'static dyn rustls::quic::Algorithm = Box::leak(Box::new(SpyQuic(t.quic.expect("QUIC"), c.clone())));
        let common = rustls::CipherSuiteCommon { suite: t.common.suite, hash_provider: t.common.hash_provider, confidentiality_limit: t.common.confidentiality_limit };
        cs.push(rustls::SupportedCipherSuite::Tls13(Box::leak(Box::new(rustls::Tls13CipherSuite { common, hkdf_provider: t.hkdf_provider, aead_alg: t.aead_alg, quic: Some(quic) }))));
        n.push(c);
    }
    (Arc::new(rustls::crypto::CryptoProvider { cipher_suites: cs, ..rustls::crypto::aws_lc_rs::default_provider() }), n)
}

/// The TLS 1.3 cipher suite a handshake on this port takes, the client's in this order.
async fn suite_tcp(port: u16, order: &[rustls::SupportedCipherSuite]) -> rustls::CipherSuite {
    let c = rustls::ClientConfig::builder_with_provider(suites(order).0).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from("a.test").unwrap(), TcpStream::connect(("127.0.0.1", port)).await.unwrap()).await.unwrap();
    t.get_ref().1.negotiated_cipher_suite().unwrap().suite()
}

/// The same over QUIC: the suites whose keys the handshake made (beyond AES-128-GCM's, QUIC's
/// initial keys).
async fn suite_quic(port: u16, order: &[rustls::SupportedCipherSuite]) -> Vec<rustls::CipherSuite> {
    let (provider, n) = suites(order);
    let mut c = rustls::ClientConfig::builder_with_provider(provider).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(c)).unwrap())));
    let conn = ep.connect(format!("127.0.0.1:{port}").parse().unwrap(), "a.test").unwrap().await.unwrap();
    drop(conn);
    order.iter().zip(&n).filter(|(s, c)| c.load(Ordering::SeqCst) > 0 && s.suite() != rustls::CipherSuite::TLS13_AES_128_GCM_SHA256).map(|(s, _)| s.suite()).collect()
}

/// The TLS 1.3 cipher suite as Go (Caddy) takes it, on TCP and HTTP/3 (quic-go's is crypto/tls's):
/// AES-128-GCM where the client puts AES-GCM first (OpenSSL's AES-256-GCM first included),
/// ChaCha20 where it does not; with `look nginx`, the client's order, as OpenSSL's.
#[tokio::test(flavor = "multi_thread")]
async fn cipher_suites_as_go_takes_them() {
    use rustls::crypto::aws_lc_rs::cipher_suite::{TLS13_AES_128_GCM_SHA256 as A128, TLS13_AES_256_GCM_SHA384 as A256, TLS13_CHACHA20_POLY1305_SHA256 as CHACHA};
    use rustls::CipherSuite as C;
    let (tls, udp) = (free_port(), free_port());
    let conf = |tls: u16, udp: u16| format!("http off\nlisten {tls}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n");
    let p = run_conf(&conf(tls, udp), "", Some(tls));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let openssl = [A256, CHACHA, A128];
    assert_eq!(suite_tcp(tls, &openssl).await, C::TLS13_AES_128_GCM_SHA256, "OpenSSL's order");
    assert_eq!(suite_tcp(tls, &[CHACHA, A256, A128]).await, C::TLS13_CHACHA20_POLY1305_SHA256);
    assert_eq!(suite_tcp(tls, &[A256, CHACHA]).await, C::TLS13_AES_256_GCM_SHA384, "the client's AES-GCM alone");
    assert_eq!(suite_quic(udp, &openssl).await, Vec::<C>::new(), "HTTP/3: AES-128-GCM");
    assert_eq!(suite_quic(udp, &[CHACHA, A256, A128]).await, vec![C::TLS13_CHACHA20_POLY1305_SHA256], "HTTP/3: ChaCha20");
    drop(p);
    let (tls, udp) = (free_port(), free_port());
    let p = run_conf(&conf(tls, udp), "look nginx\n", Some(tls));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(suite_tcp(tls, &openssl).await, C::TLS13_AES_256_GCM_SHA384, "nginx: the client's order");
    assert_eq!(suite_quic(udp, &openssl).await, vec![C::TLS13_AES_256_GCM_SHA384], "nginx over HTTP/3");
    drop(p);
}

/// A QUIC connection of HTTP/3's, with nothing of HTTP/3 on it yet; pings this often, if any.
async fn quic_conn(port: u16, ping: Option<Duration>) -> (quinn::Endpoint, quinn::Connection) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_protocol_versions(&[&rustls::version::TLS13]).unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"h3".to_vec()];
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut cc = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(c)).unwrap()));
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(ping);
    cc.transport_config(Arc::new(t));
    ep.set_default_client_config(cc);
    let conn = ep.connect(format!("127.0.0.1:{port}").parse().unwrap(), "a.test").unwrap().await.unwrap();
    (ep, conn)
}

/// Request streams that end before their headers: a client that opens them on and on is told to
/// go (each costs a little in h3 till the connection ends), and with nothing open the connection
/// closes; a few do not harm it.
#[tokio::test(flavor = "multi_thread")]
async fn h3_streams_without_headers_close_the_connection() {
    let (tcp, udp) = (free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n"), "", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let empty = |c: quinn::Connection, n: usize| async move {
        for _ in 0..n {
            let Ok(Ok((mut s, r))) = tokio::time::timeout(Duration::from_secs(5), c.open_bi()).await else { return };
            let _ = s.finish();
            drop(r);
        }
    };
    let (_ep, c) = quic_conn(udp, None).await;
    empty(c.clone(), 50).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(c.close_reason().is_none(), "a few: {:?}", c.close_reason());
    let (_ep2, c2) = quic_conn(udp, None).await;
    empty(c2.clone(), 1500).await;
    tokio::time::timeout(Duration::from_secs(5), c2.closed()).await.expect("closed");
    drop(p);
}

/// Request streams whose headers have not come (one byte of a HEADERS frame, half of one) are no
/// open requests: the connection, kept up by QUIC's pings, is closed after idle_timeout, and a
/// stop does not wait for them; their headers have header_read_timeout.
#[tokio::test(flavor = "multi_thread")]
async fn h3_streams_without_headers_keep_nothing_up() {
    let (tcp, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n");
    let p = run_conf(&conf, "idle_timeout 2s\nheader_read_timeout 1s\n", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ping = Some(Duration::from_millis(400));
    let (_e1, a) = quic_conn(udp, ping).await;
    let (mut sa, _ra) = a.open_bi().await.unwrap();
    sa.write_all(&[0x01]).await.unwrap();
    let (_e2, b) = quic_conn(udp, ping).await;
    let mut held = Vec::new();
    for _ in 0..200 {
        let (mut s, r) = b.open_bi().await.unwrap();
        s.write_all(&[0x01, 0x40]).await.unwrap();
        held.push((s, r));
    }
    for (what, c) in [("one byte", &a), ("200 half HEADERS", &b)] {
        tokio::time::timeout(Duration::from_secs(6), c.closed()).await.unwrap_or_else(|_| panic!("{what}: the connection stays"));
    }
    drop(p);
    // The stop.
    let (tcp, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n");
    let mut p = run_conf(&conf, "stop_grace 6s\nheader_read_timeout 1s\n", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_e3, c) = quic_conn(udp, ping).await;
    let (mut s, _r) = c.open_bi().await.unwrap();
    s.write_all(&[0x01, 0x40]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    signal(p.child.id(), "-TERM");
    let took = ended(&mut p, Duration::from_secs(8)).expect("ended");
    // Its headers' time at most, not the grace.
    assert!(took < Duration::from_millis(2500), "a stream without headers held the stop {took:?}");
    drop(p);
}

/// Requests a client cancels at once (their headers sent, the stream reset), on and on, on a
/// connection that carries a tunnel: the tunnel lives on (the connection may be told to go).
#[tokio::test(flavor = "multi_thread")]
async fn h3_cancelled_requests_leave_tunnels_alone() {
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let (tcp, udp) = (free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n    respond 200 \"ok\"\n}}\n"), "", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let send = h3_conn(udp, "a.test").await;
    let mut hs = send.clone().send_request(Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(()).unwrap()).await.unwrap();
    hs.send_data(Bytes::from_static(b"q1")).await.unwrap();
    hs.recv_response().await.unwrap();
    assert_eq!(h3_read2(&mut hs).await, b"q1");
    let mut cancelled = 0;
    for _ in 0..2500 {
        let Ok(mut s) = send.clone().send_request(Request::get("https://a.test/").body(()).unwrap()).await else { break };
        s.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        s.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
        cancelled += 1;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    hs.send_data(Bytes::from_static(b"q2")).await.unwrap();
    assert_eq!(h3_read2(&mut hs).await, b"q2", "the tunnel after {cancelled} cancelled requests");
    drop(p);
}

/// stop_grace over HTTP/3: a connection told to go (GOAWAY) is closed once no request is open on
/// it, so idle ones (a pooled connection, one that never asked) do not hold the stop for the whole
/// grace; one with a stream open is waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_closes_idle_h3_connections() {
    use bytes::Buf;
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let (tcp, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n    respond 200 \"ok\"\n}}\n");
    // Idle ones alone: the stop is quick.
    let mut p = run_conf(&conf, "stop_grace 6s\n", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let send = h3_conn(udp, "a.test").await;
    let mut s = send.clone().send_request(Request::get("https://a.test/").body(()).unwrap()).await.unwrap();
    s.finish().await.unwrap();
    assert_eq!(s.recv_response().await.unwrap().status(), 200);
    while s.recv_data().await.unwrap().is_some() {}
    drop(s);
    let (_ep, _raw) = quic_conn(udp, None).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    signal(p.child.id(), "-TERM");
    let took = ended(&mut p, Duration::from_secs(8)).expect("ended");
    assert!(took < Duration::from_secs(2), "idle HTTP/3 connections held the stop {took:?}");
    drop(p);
    // A stream open: waited for, and it goes on.
    let (tcp, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n    respond 200 \"ok\"\n}}\n");
    let mut p = run_conf(&conf, "stop_grace 6s\n", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let h3 = h3_conn(udp, "a.test").await;
    let mut hs = h3.clone().send_request(Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(()).unwrap()).await.unwrap();
    hs.send_data(Bytes::from_static(b"q1")).await.unwrap();
    hs.recv_response().await.unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        let mut d = hs.recv_data().await.unwrap().unwrap();
        got.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    signal(p.child.id(), "-TERM");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(p.child.try_wait().unwrap().is_none(), "the stream open holds the stop");
    hs.send_data(Bytes::from_static(b"q2")).await.unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        let mut d = tokio::time::timeout(Duration::from_secs(3), hs.recv_data()).await.unwrap().unwrap().unwrap();
        got.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    assert_eq!(got, b"q2", "and goes on");
    hs.finish().await.unwrap();
    drop(hs);
    let took = ended(&mut p, Duration::from_secs(6)).expect("ended once the stream did");
    assert!(took < Duration::from_secs(3), "{took:?}");
    drop(p);
}

/// Two bytes of an HTTP/3 answer.
async fn h3_read2(hs: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>) -> Vec<u8> {
    use bytes::Buf;
    let mut got = Vec::new();
    while got.len() < 2 {
        let mut d = tokio::time::timeout(Duration::from_secs(3), hs.recv_data()).await.unwrap().unwrap().unwrap();
        got.extend_from_slice(&d.copy_to_bytes(d.remaining()));
    }
    got
}

/// How long till the server closes this connection (it reads and drops what comes): None if it
/// is still open after `within`.
async fn closes_in<T: tokio::io::AsyncRead + Unpin>(mut io: T, within: Duration) -> Option<Duration> {
    let t = std::time::Instant::now();
    let mut buf = vec![0u8; 16384];
    loop {
        match tokio::time::timeout(within.saturating_sub(t.elapsed()), io.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return Some(t.elapsed()),
            Ok(Ok(_)) => {}
            Err(_) => return None,
        }
    }
}

/// idle_timeout: a connection with no request open is told to go and closed, also one that never
/// opened any and one whose client does not react; HTTP/1.1's keep-alive has idle_timeout, its
/// headers header_read_timeout from their first byte; a stream open is never cut, however quiet;
/// over HTTP/3 too.
#[tokio::test(flavor = "multi_thread")]
async fn idle_connections_are_closed() {
    let h2c = h2c_echo(Arc::new(AtomicUsize::new(0))).await;
    let (tls, udp) = (free_port(), free_port());
    let conf = format!("http off\nlisten {tls}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    route /api/video/ {{ grpc h2c://127.0.0.1:{h2c} }}\n    respond 200 \"ok\"\n}}\n");
    let p = run_conf(&conf, "idle_timeout 2s\nheader_read_timeout 1s\n", Some(tls));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let silent = tokio::spawn(closes_in(tls_once(tls, "a.test", "h2", b"").await.unwrap(), Duration::from_secs(10)));
    let mut mute = tls_once(tls, "a.test", "h2", b"").await.unwrap();
    mute.write_all(preface).await.unwrap();
    let mute = tokio::spawn(closes_in(mute, Duration::from_secs(10)));
    // HTTP/1.1 that sends nothing: header_read_timeout from the connection's start.
    let nothing = tokio::spawn(closes_in(tls_once(tls, "a.test", "http/1.1", b"").await.unwrap(), Duration::from_secs(10)));
    // HTTP/1.1 kept alive past header_read_timeout after a request, then a request's first
    // bytes and no more.
    let mut slow = tls_once(tls, "a.test", "http/1.1", b"").await.unwrap();
    slow.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n").await.unwrap();
    let mut got = Vec::new();
    while !got.ends_with(b"ok") {
        let mut b = [0u8; 4096];
        let n = slow.read(&mut b).await.unwrap();
        assert!(n > 0, "{}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&b[..n]);
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    slow.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let slow = closes_in(slow, Duration::from_secs(10)).await.expect("headers that do not come whole in header_read_timeout");
    // Nothing at all, not even HTTP/2's preface: header_read_timeout, as with Caddy.
    let silent = silent.await.unwrap().expect("an HTTP/2 connection that sends nothing is closed");
    assert!(silent >= Duration::from_millis(800) && silent < Duration::from_millis(1800), "{silent:?}");
    let mute = mute.await.unwrap().expect("one that does not react to the GOAWAY is closed too");
    assert!(mute >= Duration::from_millis(1800), "{mute:?}");
    assert!(slow >= Duration::from_millis(800), "{slow:?}");
    let nothing = nothing.await.unwrap().expect("HTTP/1.1 that sends nothing is closed");
    assert!(nothing < Duration::from_millis(1800), "HTTP/1.1 that sends nothing: {nothing:?}");
    // A client that reacts: gone at once after idle_timeout.
    let mut c = h2_client(tls, "a.test").await;
    assert_eq!(c.send_request(Request::get("https://a.test/").body(empty()).unwrap()).await.unwrap().status(), 200);
    let t = std::time::Instant::now();
    while !c.is_closed() && t.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(c.is_closed() && t.elapsed() < Duration::from_millis(3500), "{:?}", t.elapsed());
    // HTTP/1.1's keep-alive: idle_timeout, not header_read_timeout.
    let mut h1 = h1_client(tls, "a.test", b"").await;
    assert_eq!(h1.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap().status(), 200);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(h1.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.expect("kept past header_read_timeout").status(), 200);
    tokio::time::sleep(Duration::from_millis(3000)).await;
    assert!(h1.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.is_err(), "closed after idle_timeout");
    // A stream open and quiet for twice idle_timeout: it goes on, on HTTP/2 and HTTP/3.
    let mut c = h2_client(tls, "a.test").await;
    let (gtx, grx) = mpsc::channel(4);
    let mut req = Request::post("https://a.test/api/video/Tun").body(Chan(grx).map_err(|e| match e {}).boxed()).unwrap();
    req.headers_mut().insert("content-type", "application/grpc".parse().unwrap());
    let send = c.send_request(req);
    gtx.send(Frame::data(Bytes::from_static(b"g1"))).await.unwrap();
    let mut gbody = send.await.unwrap().into_body();
    assert_eq!(gbody.frame().await.unwrap().unwrap().into_data().unwrap(), "g1");
    let h3 = h3_conn(udp, "a.test").await;
    let mut hs = h3.clone().send_request(Request::post("https://a.test/api/video/Tun").header("content-type", "application/grpc").body(()).unwrap()).await.unwrap();
    hs.send_data(Bytes::from_static(b"q1")).await.unwrap();
    hs.recv_response().await.unwrap();
    assert_eq!(h3_read2(&mut hs).await, b"q1");
    // An HTTP/3 connection whose request is done: GOAWAY and closed.
    let (_ep, idle3) = quic_conn(udp, None).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    gtx.send(Frame::data(Bytes::from_static(b"g2"))).await.unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(3), gbody.frame()).await.unwrap().unwrap().unwrap().into_data().unwrap(), "g2", "the h2 stream");
    hs.send_data(Bytes::from_static(b"q2")).await.unwrap();
    assert_eq!(h3_read2(&mut hs).await, b"q2", "the h3 stream");
    assert!(idle3.close_reason().is_some(), "an idle HTTP/3 connection is closed");
    drop(p);
}

/// idle_timeout 0, nginx's keep-alive off: a connection is closed once no request is open on it,
/// but a fresh one has header_read_timeout to send its first.
#[tokio::test(flavor = "multi_thread")]
async fn idle_timeout_0_is_keep_alive_off() {
    let tls = free_port();
    let p = run_conf(&format!("http off\nlisten {tls}\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n"), "idle_timeout 0\nheader_read_timeout 2s\n", Some(tls));
    let mut c = h2_client(tls, "a.test").await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(c.send_request(Request::get("https://a.test/").body(empty()).unwrap()).await.expect("a fresh connection may ask").status(), 200);
    let t = std::time::Instant::now();
    while !c.is_closed() && t.elapsed() < Duration::from_secs(3) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(c.is_closed() && t.elapsed() < Duration::from_secs(1), "closed after its request: {:?}", t.elapsed());
    let mut h1 = h1_client(tls, "a.test", b"").await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let r = h1.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.unwrap();
    assert_eq!(r.status(), 200);
    // As nginx: the answer says so, and the client does not reuse the connection.
    assert_eq!(r.headers().get("connection").map(|v| v.as_bytes()), Some(&b"close"[..]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h1.send_request(Request::get("/").header("host", "a.test").body(empty()).unwrap()).await.is_err(), "no keep-alive");
    drop(p);
}

/// The HEADERS frame of a GET (QPACK, the static table and literals).
fn h3_get_headers(path: &str) -> Vec<u8> {
    let mut b = vec![0x00, 0x00, 0xd1, 0xd7, 0x51, path.len() as u8];
    b.extend_from_slice(path.as_bytes());
    b.extend_from_slice(&[0x50, 6]);
    b.extend_from_slice(b"a.test");
    let mut f = vec![0x01, b.len() as u8];
    f.extend_from_slice(&b);
    f
}

/// A request whose headers are still coming when the idle timer runs out (its first byte before,
/// the rest after, within header_read_timeout): answered, the connection kept for it.
#[tokio::test(flavor = "multi_thread")]
async fn h3_headers_coming_at_the_idle_end_are_answered() {
    let (tcp, udp) = (free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tcp}\nlisten {udp} quic\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n"), "idle_timeout 2s\nheader_read_timeout 3s\n", Some(tcp));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_e, c) = quic_conn(udp, Some(Duration::from_millis(400))).await;
    let h = h3_get_headers("/");
    let (mut s, mut r) = c.open_bi().await.unwrap();
    s.write_all(&h).await.unwrap();
    s.finish().unwrap();
    assert!(!r.read_to_end(4096).await.unwrap().is_empty(), "the first answer");
    tokio::time::sleep(Duration::from_millis(1700)).await;
    let (mut s, mut r) = c.open_bi().await.unwrap();
    s.write_all(&h[..1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    s.write_all(&h[1..]).await.unwrap();
    s.finish().unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), r.read_to_end(4096)).await.expect("in time").expect("answered");
    assert!(!got.is_empty());
    drop(p);
}

/// A request written as it is over TLS with this SNI: the status line and the body.
async fn tls_raw(port: u16, sni: &str, req: &[u8]) -> (String, String) {
    let mut t = tls(port, sni, "http/1.1", b"").await.unwrap();
    // A server may answer before the whole request is in (413 for a body too large) and close:
    // what it answered is read all the same.
    let _ = t.write_all(req).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), t.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    (head.lines().next().unwrap_or("").to_string(), body.to_string())
}

/// A backend that reads the whole body and says how long it was.
async fn body_counter() -> u16 {
    let l = TcpListener::bind(("127.0.0.1", free_port())).await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let n = req.into_body().collect().await.map(|b| b.to_bytes().len()).unwrap_or(0);
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(format!("body={n}")))))
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    port
}

/// The attacks of the security audit, each closed: a site that asks for client certificates
/// named on another site's handshake (421); rules on paths stepped around with %XX, `//`, `.`
/// and `..`; a chunked body past max-body; two Host headers; too many bad passwords (429).
#[tokio::test(flavor = "multi_thread")]
async fn the_audits_attacks_stay_closed() {
    let site = fake_site().await;
    let counter = body_counter().await;
    let (https, plain) = (free_port(), free_port());
    let dir = std::env::temp_dir().join(format!("argentum-audit-{}", free_port()));
    let www = dir.join("www");
    std::fs::create_dir_all(www.join(".git")).unwrap();
    std::fs::write(www.join(".git/config"), "SECRET-GIT").unwrap();
    std::fs::write(www.join(".env"), "SECRET-ENV").unwrap();
    std::fs::write(www.join("index.html"), "home").unwrap();
    {
        use std::os::unix::ffi::OsStrExt;
        let name = |b: &[u8]| www.join(std::ffi::OsStr::from_bytes(b));
        std::fs::write(name(b"x\xff"), "raw-ff").unwrap();
        std::fs::write(www.join("y\u{FFFD}"), "utf8-fffd").unwrap();
        std::fs::create_dir_all(name(b"d\xfe")).unwrap();
        std::fs::write(name(b"d\xfe").join("index.html"), "dir-fe").unwrap();
        std::fs::create_dir_all(www.join("caf\u{e9}")).unwrap();
        std::fs::create_dir_all(www.join("tf").join(std::ffi::OsStr::from_bytes(b"e\xff"))).unwrap();
    }
    let ca = dir.join("ca.pem");
    {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        std::fs::write(&ca, p.self_signed(&KeyPair::generate().unwrap()).unwrap().pem()).unwrap();
    }
    let hash = "$2y$04$OMxbjF3Q4XmA7pM7Zx0NUOPkOW5h1Yn7Pp9yS9c0fM6wCw0x0aZyu";
    let p = run_conf(
        &format!(
            r#"
listen {https}
listen {plain} http
tls CERT KEY
site plain.test {{
    http {plain}
    respond 200 "plain"
}}
site open.test {{
    root {w}
    route ~ /\. {{ deny all }}
    route /al/ {{ alias {w}/ }}
    route /tf/ {{ files; try $uri $uri/ =404 }}
}}
site mtls.test {{
    client-ca {ca} required
    respond 200 "SECRET-MTLS"
}}
site deny.test {{
    route /private* {{ deny all }}
    route /swap/ {{ proxy 127.0.0.1:{site}/v2/ }}
    proxy 127.0.0.1:{site}
}}
site body.test {{
    max-body 1k
    proxy 127.0.0.1:{counter}
}}
site auth.test {{
    basic-auth "r" {{
        u {hash}
    }}
    respond 200 "in"
}}
"#,
            w = www.display(),
            ca = ca.display()
        ),
        "",
        Some(https),
    );
    let get = |sni: &'static str, host: &'static str, path: &'static str| async move { tls_raw(https, sni, format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).await };
    // mTLS: the handshake of a site that asks nothing, the Host (or the absolute URI) of one that does.
    assert!(get("open.test", "mtls.test", "/").await.0.contains(" 421 "));
    assert!(get("open.test", "open.test", "https://mtls.test/").await.0.contains(" 421 "));
    assert!(get("mtls.test", "mtls.test", "/").await.0.contains(" 400 "));
    // Hidden files: the rule holds for every spelling of the path.
    for path in ["/.git/config", "/%2egit/config", "/%2Eenv", "/x/../.env", "//.env"] {
        let (status, body) = get("open.test", "open.test", path).await;
        assert!(status.contains(" 403 ") && !body.contains("SECRET"), "{path}: {status} {body}");
    }
    // Encoded twice: a name with a percent sign in it, not the hidden directory.
    assert!(get("open.test", "open.test", "/%252egit/config").await.0.contains(" 404 "));
    // A denied prefix before a backend.
    for path in ["/private/x", "/%70rivate/x", "//private/x", "/./private/x", "/pub/../private/x"] {
        assert!(get("deny.test", "deny.test", path).await.0.contains(" 403 "), "{path}");
    }
    // Above the root, a NUL, or an escape that is not two hex digits: 400.
    for path in ["/../etc/passwd", "/a%00b", "/%2e%2e/x", "/a%2", "/a%+2", "/a%zz"] {
        assert!(get("deny.test", "deny.test", path).await.0.contains(" 400 "), "{path}");
    }
    // Bytes that are not UTF-8: a path like any other, as nginx and Caddy have it. Not a file;
    // to the backend as it came, or with a location's prefix swapped, the bytes escaped again.
    assert!(get("open.test", "open.test", "/%ff").await.0.contains(" 404 "));
    // A file is opened by its own bytes, as nginx does: `/x%ff` and `/x%fe` are two names, and
    // neither is the file whose name has U+FFFD in it.
    let file = |path: &'static str| async move {
        let (status, body) = get("open.test", "open.test", path).await;
        (status.split(' ').nth(1).unwrap_or("").to_string(), body)
    };
    assert_eq!(file("/x%ff").await, ("200".into(), "raw-ff".into()));
    assert_eq!(file("/x%fe").await.0, "404");
    assert_eq!(file("/y%EF%BF%BD").await, ("200".into(), "utf8-fffd".into()));
    assert_eq!(file("/y%ff").await.0, "404");
    assert_eq!(file("/d%fe/").await, ("200".into(), "dir-fe".into()));
    assert_eq!(file("/d%ff/").await.0, "404");
    // A directory without its slash: a 301 whose Location is its path escaped, the request's own
    // bytes, the arguments kept; a name that is not ASCII has one too.
    let moved = |path: &'static str| async move {
        let mut t = tls(https, "open.test", "http/1.1", b"").await.unwrap();
        t.write_all(format!("GET {path} HTTP/1.1\r\nHost: open.test\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), t.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        let status = text.split(' ').nth(1).unwrap_or("").to_string();
        let to = text.lines().find(|l| l.to_ascii_lowercase().starts_with("location: ")).map(|l| l[10..].to_string()).unwrap_or_default();
        (status, to)
    };
    for (path, to) in [("/d%fe", "/d%FE/"), ("/d%fe?x=1&y", "/d%FE/?x=1&y"), ("/caf%C3%A9", "/caf%C3%A9/"), ("/al/d%fe", "/al/d%FE/"), ("/tf/e%ff", "/tf/e%FF/"), ("/tf", "/tf/")] {
        assert_eq!(moved(path).await, ("301".to_string(), to.to_string()), "{path}");
    }
    let seen = |path: &'static str| async move {
        let mut t = tls(https, "deny.test", "http/1.1", b"").await.unwrap();
        t.write_all(format!("GET {path} HTTP/1.1\r\nHost: deny.test\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), t.read_to_end(&mut out)).await;
        let text = String::from_utf8_lossy(&out).into_owned();
        let status = text.split(' ').nth(1).unwrap_or("").to_string();
        let path = text.lines().find(|l| l.to_ascii_lowercase().starts_with("x-seen-path: ")).map(|l| l[13..].to_string()).unwrap_or_default();
        (status, path)
    };
    assert_eq!(seen("/api/%ff").await, ("200".into(), "/api/%ff".into()));
    assert_eq!(seen("/swap/%ff/x").await, ("200".into(), "/v2/%FF/x".into()));
    // What the backend gets is the path as matched.
    let (status, _) = get("deny.test", "deny.test", "/pub/./a//b").await;
    assert!(status.contains(" 200 "), "{status}");
    // max-body holds for a chunked body too.
    let big = "x".repeat(200_000);
    let chunked = format!("POST / HTTP/1.1\r\nHost: body.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{big}\r\n0\r\n\r\n", big.len());
    assert!(tls_raw(https, "body.test", chunked.as_bytes()).await.0.contains(" 413 "));
    let (status, body) = tls_raw(https, "body.test", b"POST / HTTP/1.1\r\nHost: body.test\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello").await;
    assert!(status.contains(" 200 ") && body == "body=5", "{status} {body}");
    // Two Host headers.
    assert!(tls_raw(https, "open.test", b"GET / HTTP/1.1\r\nHost: open.test\r\nHost: mtls.test\r\nConnection: close\r\n\r\n").await.0.contains(" 400 "));
    // And on a plain HTTP port, a site's or the redirect's.
    for second in ["plain.test", "open.test"] {
        let got = raw(plain, format!("GET / HTTP/1.1\r\nHost: plain.test\r\nHost: {second}\r\nConnection: close\r\n\r\n").as_bytes()).await;
        assert!(got.starts_with(b"HTTP/1.1 400"), "{second}: {}", String::from_utf8_lossy(&got));
    }
    assert!(raw(plain, b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n").await.ends_with(b"plain"));
    // Bad passwords: after ten in a minute, 429 without a hash checked.
    let bad = "GET / HTTP/1.1\r\nHost: auth.test\r\nAuthorization: Basic dTp3cm9uZw==\r\nConnection: close\r\n\r\n";
    let mut last = String::new();
    for _ in 0..12 {
        last = tls_raw(https, "auth.test", bad.as_bytes()).await.0;
    }
    assert!(last.contains(" 429 "), "{last}");
    drop(p);
}

/// What a TLS port answers to a GET after these bytes, with these headers: the status and the
/// body.
async fn tls_get_with(port: u16, name: &str, prefix: &[u8], headers: &[(&str, &str)]) -> (u16, String) {
    let mut c = h1_client(port, name, prefix).await;
    let mut req = Request::get("/").header("host", name);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let r = c.send_request(req.body(empty()).unwrap()).await.unwrap();
    let status = r.status().as_u16();
    (status, text(r).await)
}

/// This machine's address that is not loopback, if it has one (no packet is sent).
fn outside_addr() -> Option<std::net::IpAddr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    Some(s.local_addr().ok()?.ip()).filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
}

/// `trust` and `client-ip-from` go by the peer a PROXY header's sender vouches for: a local hop
/// (or a network of `proxy-protocol`) names the client, and that client is who is trusted, or
/// not, and who is local, or not. A header from anyone on a port without networks names the
/// client, but no trust comes with it.
#[tokio::test(flavor = "multi_thread")]
async fn trust_goes_by_the_peer_a_proxy_header_vouches_for() {
    let (tls, pp, plain, open) = (free_port(), free_port(), free_port(), free_port());
    let p = run_conf(
        &format!(
            r#"
http off
listen {tls}
listen 127.0.0.1:{pp} proxy-protocol
listen 127.0.0.1:{plain} http proxy-protocol
listen {open} http proxy-protocol
tls CERT KEY
trust 192.0.2.0/24
client-ip-header X-Forwarded-For
site cip.test {{
    http {plain} {open}
    client-ip-from X-Real-IP
    deny 203.0.113.0/24
    respond 200 "ip=$remote_addr"
}}
site who.test {{
    http {plain} {open}
    respond 200 "ip=$remote_addr"
}}
"#
        ),
        "",
        Some(tls),
    );
    let server: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let pp_from = |c: &str| proxy_header(1, format!("{c}:40000").parse().unwrap(), server);
    let plain_get = |port: u16, pp: Vec<u8>, host: &'static str, hdr: &'static str| async move {
        let mut req = pp;
        req.extend_from_slice(format!("GET / HTTP/1.1\r\nHost: {host}\r\n{hdr}\r\nConnection: close\r\n\r\n").as_bytes());
        let got = String::from_utf8_lossy(&raw(port, &req).await).into_owned();
        let status = got.split(' ').nth(1).unwrap_or("").to_string();
        (status, got.rsplit("\r\n\r\n").next().unwrap_or("").to_string())
    };
    // A client a local hop names is not local: its own X-Real-IP is not believed, its address
    // is denied.
    let (status, _) = tls_get_with(pp, "cip.test", &pp_from("203.0.113.5"), &[("x-real-ip", "198.51.100.8")]).await;
    assert_eq!(status, 403, "TLS port behind a local hop");
    assert_eq!(plain_get(plain, pp_from("203.0.113.5"), "cip.test", "X-Real-IP: 198.51.100.8").await.0, "403", "plain port behind a local hop");
    // The local hop itself, no header: believed.
    assert_eq!(tls_get_with(tls, "cip.test", b"", &[("x-real-ip", "198.51.100.8")]).await, (200, "ip=198.51.100.8".into()));
    // A CDN of `trust` that a local balancer names: its X-Forwarded-For names the client.
    assert_eq!(tls_get_with(pp, "who.test", &pp_from("192.0.2.10"), &[("x-forwarded-for", "198.51.100.7")]).await, (200, "ip=198.51.100.7".into()));
    assert_eq!(plain_get(plain, pp_from("192.0.2.10"), "who.test", "X-Forwarded-For: 198.51.100.7").await.1, "ip=198.51.100.7");
    // A client outside `trust`: its own X-Forwarded-For is not believed.
    assert_eq!(tls_get_with(pp, "who.test", &pp_from("203.0.113.5"), &[("x-forwarded-for", "198.51.100.7")]).await, (200, "ip=203.0.113.5".into()));
    // The audit's attack: from an outside address to a port that takes the header from anyone,
    // a header naming an address of `trust`. The client is who it names; the trust is not.
    match outside_addr() {
        Some(me) => {
            let s = tokio::net::TcpSocket::new_v4().unwrap();
            s.bind(SocketAddr::new(me, 0)).unwrap();
            let mut c = s.connect(SocketAddr::new(me, open)).await.unwrap();
            let mut req = pp_from("192.0.2.10");
            req.extend_from_slice(b"GET / HTTP/1.1\r\nHost: who.test\r\nX-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n");
            c.write_all(&req).await.unwrap();
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
            let got = String::from_utf8_lossy(&out).into_owned();
            assert!(got.starts_with("HTTP/1.1 200") && got.ends_with("ip=192.0.2.10"), "{got}");
        }
        None => eprintln!("no address but loopback: the open port's case is not tried"),
    }
    drop(p);
}

/// A GET over TLS (HTTP/1.1) on a connection already made, after these bytes, with these
/// headers: the status and the body.
async fn get_over<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(mut io: T, name: &str, prefix: &[u8], headers: &[(&str, &str)]) -> (u16, String) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(NoVerify)).with_no_client_auth();
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    io.write_all(prefix).await.unwrap();
    let t = tokio_rustls::TlsConnector::from(Arc::new(c)).connect(rustls_pki_types::ServerName::try_from(name.to_string()).unwrap(), io).await.unwrap();
    let (mut send, conn) = hyper::client::conn::http1::handshake(TokioIo::new(t)).await.unwrap();
    tokio::spawn(conn);
    let mut req = Request::get("/").header("host", name);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let r = send.send_request(req.body(empty()).unwrap()).await.unwrap();
    let status = r.status().as_u16();
    (status, text(r).await)
}

/// A TCP connection from this address to its own port (a socket just made may not listen yet).
async fn connect_from(src: std::net::IpAddr, port: u16) -> TcpStream {
    for _ in 0..50 {
        let s = if src.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }.unwrap();
        s.bind(SocketAddr::new(src, 0)).unwrap();
        match s.connect(SocketAddr::new(src, port)).await {
            Ok(c) => return c,
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    panic!("{src}:{port} does not answer")
}

/// A client a PROXY header names is never this machine's own, whatever address it is given;
/// and a stream relay with accept-proxy passes on only an address it checked (from
/// `proxy-protocol from` or this machine), else the connection's own: Argentum's TLS port
/// trusts the relay, as it trusts every local hop.
#[tokio::test(flavor = "multi_thread")]
async fn a_header_names_no_local_client_and_a_relay_launders_nothing() {
    let (tls, relay) = (free_port(), free_port());
    let p = run_conf(
        &format!(
            r#"
http off
listen {tls} proxy-protocol optional
tls CERT KEY
trust 192.0.2.0/24
client-ip-header X-Forwarded-For
stream {relay} accept-proxy to self send-proxy v2
site cip.test {{
    client-ip-from X-Real-IP
    deny 203.0.113.0/24
    respond 200 "ip=$remote_addr"
}}
site who.test {{
    respond 200 "ip=$remote_addr"
}}
"#
        ),
        "",
        Some(tls),
    );
    let server: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let pp = |c: &str| proxy_header(1, format!("{c}:40000").parse().unwrap(), server);
    let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let real = [("x-real-ip", "198.51.100.8")];
    let xff = [("x-forwarded-for", "198.51.100.7")];
    // This machine, no header: its X-Real-IP is believed.
    assert_eq!(get_over(connect_from(lo, tls).await, "cip.test", b"", &real).await, (200, "ip=198.51.100.8".into()));
    // A header naming 127.0.0.1 (a local hop's, a balancer's): not local, X-Real-IP not believed.
    assert_eq!(get_over(connect_from(lo, tls).await, "cip.test", &pp("127.0.0.1"), &real).await, (200, "ip=127.0.0.1".into()));
    // Through the relay from this machine: the client it names goes on, trusted where `trust`
    // says (a CDN), denied where `deny` says.
    assert_eq!(get_over(connect_from(lo, relay).await, "who.test", &pp("192.0.2.10"), &xff).await, (200, "ip=198.51.100.7".into()));
    assert_eq!(get_over(connect_from(lo, relay).await, "cip.test", &pp("203.0.113.5"), &real).await.0, 403);
    // Through the relay from outside, where no `proxy-protocol from` takes it: what the header
    // claims stays behind; the relay names the connection's own address.
    match outside_addr() {
        Some(me) => {
            let ip = format!("ip={me}");
            assert_eq!(get_over(connect_from(me, relay).await, "who.test", &pp("192.0.2.10"), &xff).await, (200, ip.clone()), "trust bought through the relay");
            assert_eq!(get_over(connect_from(me, relay).await, "cip.test", &pp("127.0.0.1"), &real).await, (200, ip), "local bought through the relay");
        }
        None => eprintln!("no address but loopback: the relay's outside case is not tried"),
    }
    drop(p);
}

/// A Unix socket's client has no address: a stream into the TLS port sends LOCAL (v2) or
/// UNKNOWN (v1), which names nobody, and the connection is this machine's own, as behind
/// nginx's `listen unix:`; not a client at 0.0.0.0.
#[tokio::test(flavor = "multi_thread")]
async fn a_unix_socket_relay_names_nobody() {
    let tls = free_port();
    let p = run_conf(
        &format!(
            r#"
http off
listen {tls} proxy-protocol optional
tls CERT KEY
stream unix:DIR/v2.sock to self send-proxy v2
stream unix:DIR/v1.sock to self send-proxy v1
site cip.test {{
    client-ip-from X-Real-IP
    respond 200 "ip=$remote_addr"
}}
"#
        ),
        "",
        Some(tls),
    );
    for v in ["v1", "v2"] {
        let path = p.dir.join(format!("{v}.sock"));
        let mut io = None;
        for _ in 0..50 {
            match tokio::net::UnixStream::connect(&path).await {
                Ok(c) => {
                    io = Some(c);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        let got = get_over(io.expect("the socket"), "cip.test", b"", &[("x-real-ip", "198.51.100.8")]).await;
        assert_eq!(got, (200, "ip=198.51.100.8".into()), "{v}");
    }
    drop(p);
}

/// A ClientHello (or a PROXY header) that comes in two segments with a gap between them is
/// answered as soon as its last part is in, not when a sleep in between ends: a post-quantum
/// hello spans segments, and a lost one comes later.
#[tokio::test(flavor = "multi_thread")]
async fn a_hello_in_parts_is_answered_when_its_last_part_comes() {
    let (tls, pp) = (free_port(), free_port());
    let p = run_conf(&format!("http off\nlisten {tls}\nlisten 127.0.0.1:{pp} proxy-protocol\ntls CERT KEY\nsite a.test {{\n    respond 200 \"ok\"\n}}\n"), "", Some(tls));
    let hello = client_hello("a.test");
    let pph = proxy_header(1, "203.0.113.5:40000".parse().unwrap(), "198.51.100.1:443".parse().unwrap());
    // From the last part sent to the server's first byte, the median of a few.
    async fn answered(port: u16, first: &[u8], last: &[u8], gap: Duration) -> Duration {
        let mut took = Vec::new();
        for _ in 0..5 {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            s.set_nodelay(true).unwrap();
            s.write_all(first).await.unwrap();
            tokio::time::sleep(gap).await;
            let t0 = std::time::Instant::now();
            s.write_all(last).await.unwrap();
            let mut b = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut b)).await.expect("answered in time").unwrap();
            took.push(t0.elapsed());
        }
        took.sort();
        took[2]
    }
    let mut rest = pph[3..].to_vec();
    rest.extend_from_slice(&hello);
    for gap in [50, 150, 400] {
        let gap = Duration::from_millis(gap);
        let h = answered(tls, &hello[..100], &hello[100..], gap).await;
        assert!(h < Duration::from_millis(30), "a hello split {gap:?} apart answered {h:?} after its last part");
        // Cut inside "PROXY": before a reader can tell v1 from v2, where it peeks.
        let h = answered(pp, &pph[..3], &rest, gap).await;
        assert!(h < Duration::from_millis(30), "a PROXY header split {gap:?} apart answered {h:?} after its last part");
    }
    drop(p);
}
