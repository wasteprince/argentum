//! A bench of a TLS reverse proxy (Argentum, Caddy or nginx: bench/run.sh runs all three) in
//! front of an Xray-like upstream.
//!
//!   bench sink --port 18080                  an h2c upstream: GET /dl/<bytes> sends that many bytes,
//!                                            POST echoes nothing back but counts
//!   bench streams --to 127.0.0.1:9443 --sni a.test --conns 50 --streams 20 --bytes 20000000
//!                                            downloads through the proxy: many streams on h2
//!   bench handshakes --to 127.0.0.1:9443 --sni a.test --secs 10 --par 64
//!                                            new TLS connections and a request each, as fast as it goes

use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response};
use http_body::Frame;
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::{TcpListener, TcpStream};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn arg(name: &str, def: &str) -> String {
    let a: Vec<String> = std::env::args().collect();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1).cloned()).unwrap_or_else(|| def.to_string())
}

struct Zeros(u64);

impl http_body::Body for Zeros {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        static CHUNK: [u8; 16384] = [0; 16384];
        if self.0 == 0 {
            return std::task::Poll::Ready(None);
        }
        let n = self.0.min(CHUNK.len() as u64);
        self.0 -= n;
        std::task::Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&CHUNK[..n as usize])))))
    }
}

async fn sink(port: u16) {
    let l = TcpListener::bind(("0.0.0.0", port)).await.unwrap();
    loop {
        let (s, _) = l.accept().await.unwrap();
        s.set_nodelay(true).ok();
        tokio::spawn(async move {
            let svc = service_fn(|req: Request<Incoming>| async move {
                let n: u64 = req.uri().path().rsplit_once("/dl/").and_then(|(_, x)| x.parse().ok()).unwrap_or(0);
                let mut b = req.into_body();
                if n == 0 {
                    while let Some(Ok(_)) = b.frame().await {}
                }
                Ok::<_, Infallible>(Response::new(Zeros(n)))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).max_concurrent_streams(1000).initial_connection_window_size(16 << 20).initial_stream_window_size(4 << 20).serve_connection(TokioIo::new(s), svc).await;
        });
    }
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

fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    c.alpn_protocols = vec![b"h2".to_vec()];
    // Every connection a full handshake: no resumption.
    c.resumption = rustls::client::Resumption::disabled();
    Arc::new(c)
}

type B = http_body_util::combinators::BoxBody<Bytes, BoxError>;

async fn h2(to: &str, sni: &str, cfg: Arc<rustls::ClientConfig>) -> Result<hyper::client::conn::http2::SendRequest<B>, BoxError> {
    let s = TcpStream::connect(to).await?;
    s.set_nodelay(true)?;
    let t = tokio_rustls::TlsConnector::from(cfg).connect(rustls_pki_types::ServerName::try_from(sni.to_string())?, s).await?;
    let (send, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new()).adaptive_window(true).handshake(TokioIo::new(t)).await?;
    tokio::spawn(conn);
    Ok(send)
}

fn req(sni: &str, path: &str) -> Request<B> {
    Request::get(format!("https://{sni}{path}")).body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed()).unwrap()
}

async fn streams(to: String, sni: String, conns: usize, per: usize, bytes: u64) {
    let cfg = tls_config();
    let total = Arc::new(AtomicU64::new(0));
    let t0 = Instant::now();
    let mut tasks = Vec::new();
    let stuck: usize = arg("--stuck", "0").parse().unwrap();
    let mut held = Vec::new();
    for _ in 0..conns {
        let send = h2(&to, &sni, cfg.clone()).await.expect("connect");
        // Clients that stop reading (a phone that lost signal): their answers are never read.
        for _ in 0..stuck {
            let r = send.clone().send_request(req(&sni, "/api/video/dl/1000000000")).await.expect("request");
            held.push(r);
        }
        for _ in 0..per {
            let (mut send, total, sni) = (send.clone(), total.clone(), sni.clone());
            tasks.push(tokio::spawn(async move {
                let r = send.send_request(req(&sni, &format!("/api/video/dl/{bytes}"))).await.expect("request");
                let mut b = r.into_body();
                while let Some(Ok(f)) = b.frame().await {
                    if let Ok(d) = f.into_data() {
                        total.fetch_add(d.len() as u64, Ordering::Relaxed);
                    }
                }
            }));
        }
    }
    for t in tasks {
        t.await.unwrap();
    }
    let s = t0.elapsed().as_secs_f64();
    drop(held);
    let got = total.load(Ordering::Relaxed);
    println!("streams: {} streams, {:.0} MB in {:.2} s: {:.0} Mbit/s", conns * per, got as f64 / 1e6, s, got as f64 * 8.0 / s / 1e6);
}

async fn handshakes(to: String, sni: String, secs: u64, par: usize) {
    let cfg = tls_config();
    let done = Arc::new(AtomicU64::new(0));
    let fail = Arc::new(AtomicU64::new(0));
    let end = Instant::now() + Duration::from_secs(secs);
    let mut tasks = Vec::new();
    for _ in 0..par {
        let (to, sni, cfg, done, fail) = (to.clone(), sni.clone(), cfg.clone(), done.clone(), fail.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let ok = async {
                    let mut s = h2(&to, &sni, cfg.clone()).await?;
                    let r = s.send_request(req(&sni, "/")).await?;
                    r.into_body().collect().await?;
                    Ok::<_, BoxError>(())
                }
                .await;
                if ok.is_ok() {
                    done.fetch_add(1, Ordering::Relaxed);
                } else {
                    fail.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    println!("handshakes: {:.0} connections/s ({} failed)", done.load(Ordering::Relaxed) as f64 / secs as f64, fail.load(Ordering::Relaxed));
}

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(arg("--threads", "2").parse().unwrap()).build().unwrap();
    let cmd = std::env::args().nth(1).unwrap_or_default();
    rt.block_on(async {
        match cmd.as_str() {
            "sink" => sink(arg("--port", "18080").parse().unwrap()).await,
            "streams" => streams(arg("--to", "127.0.0.1:9443"), arg("--sni", "a.test"), arg("--conns", "50").parse().unwrap(), arg("--streams", "20").parse().unwrap(), arg("--bytes", "20000000").parse().unwrap()).await,
            "handshakes" => handshakes(arg("--to", "127.0.0.1:9443"), arg("--sni", "a.test"), arg("--secs", "10").parse().unwrap(), arg("--par", "64").parse().unwrap()).await,
            _ => eprintln!("sink | streams | handshakes"),
        }
    });
}
