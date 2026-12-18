//! FastCGI, SCGI and uwsgi: nginx's fastcgi_pass, scgi_pass and uwsgi_pass (PHP-FPM, Python's
//! uWSGI and the like). The request goes with its variables (the `*_param` lines and the client's
//! headers as HTTP_*), its body read first, as nginx buffers it; the answer streams back.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{HeaderName, HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::body::{Body, BoxError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    FastCgi,
    Scgi,
    Uwsgi,
}

#[derive(Debug, Clone)]
pub struct Gateway {
    pub kind: Kind,
    /// `host:port`, or `unix:/path`; several are tried in turn.
    pub to: Vec<String>,
    /// NAME, value with `$vars`, sent only when not empty (`if_not_empty`).
    pub params: Vec<(String, String, bool)>,
    /// fastcgi_index: a URI ending in `/` gets this for its script.
    pub index: Option<String>,
    /// fastcgi_split_path_info: two captures, the script and the path info.
    pub split: Option<regex::Regex>,
    /// The client's headers as HTTP_* (on by default).
    pub pass_headers: bool,
    /// How long to wait for the answer to start (fastcgi_read_timeout, 60 s).
    pub read_timeout: Duration,
}

impl Gateway {
    pub fn new(kind: Kind) -> Gateway {
        Gateway { kind, to: Vec::new(), params: Vec::new(), index: None, split: None, pass_headers: true, read_timeout: Duration::from_secs(60) }
    }

    /// $fastcgi_script_name and $fastcgi_path_info for this URI.
    pub fn script(&self, uri: &str) -> (String, String) {
        let (mut script, info) = match self.split.as_ref().and_then(|r| r.captures(uri)) {
            Some(c) => (c.get(1).map_or(uri, |m| m.as_str()).to_string(), c.get(2).map_or("", |m| m.as_str()).to_string()),
            None => (uri.to_string(), String::new()),
        };
        if script.ends_with('/') {
            if let Some(i) = &self.index {
                script.push_str(i);
            }
        }
        (script, info)
    }
}

trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

async fn dial(to: &str) -> std::io::Result<Box<dyn Io>> {
    let conn = async {
        if let Some(p) = to.strip_prefix("unix:") {
            Ok(Box::new(crate::upstream::connect_unix(p).await?) as Box<dyn Io>)
        } else {
            let t = tokio::net::TcpStream::connect(to).await?;
            t.set_nodelay(true).ok();
            Ok(Box::new(t) as Box<dyn Io>)
        }
    };
    tokio::time::timeout(Duration::from_secs(60), conn).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
}

/// The request's variables: `params` already rendered, the client's headers added.
pub fn vars(g: &Gateway, mut params: Vec<(String, String)>, headers: &http::HeaderMap, body_len: usize) -> Vec<(String, String)> {
    // The length the server reads is the body's as sent here.
    params.retain(|(k, _)| k != "CONTENT_LENGTH");
    params.insert(0, ("CONTENT_LENGTH".into(), body_len.to_string()));
    if g.pass_headers {
        for (k, v) in headers {
            // A name with `_` would read as one with `-` (X_Real_IP as X-Real-IP): a client
            // could put its own value in front of the one the proxy sets. nginx drops them too.
            if k.as_str().contains('_') {
                continue;
            }
            let name = format!("HTTP_{}", k.as_str().to_ascii_uppercase().replace('-', "_"));
            // Content-Type and -Length go as their own; a param named already wins.
            if matches!(name.as_str(), "HTTP_CONTENT_TYPE" | "HTTP_CONTENT_LENGTH" | "HTTP_PROXY") || params.iter().any(|(n, _)| *n == name) {
                continue;
            }
            let v = String::from_utf8_lossy(v.as_bytes()).into_owned();
            match params.iter_mut().find(|(n, _)| *n == name) {
                Some(p) => {
                    p.1.push_str(", ");
                    p.1.push_str(&v);
                }
                None => params.push((name, v)),
            }
        }
    }
    params
}

/// What a gateway's request body may be with no max-body: it is held in memory whole.
pub const DEFAULT_MAX_BODY: u64 = 16 << 20;

/// The most a FastCGI answer's head may be (as SCGI's and uwsgi's).
const MAX_HEAD: usize = 1 << 20;

/// The request to its server, its answer back.
pub async fn call(g: &Gateway, params: Vec<(String, String)>, headers: &http::HeaderMap, body: Body, max_body: u64) -> Result<Response<Body>, String> {
    let mut b = body;
    let mut got = BytesMut::new();
    while let Some(f) = b.frame().await {
        let f = f.map_err(|e| format!("the request's body: {e}"))?;
        if let Ok(d) = f.into_data() {
            got.extend_from_slice(&d);
            if max_body > 0 && got.len() as u64 > max_body {
                return Ok(status(StatusCode::PAYLOAD_TOO_LARGE));
            }
        }
    }
    let body = got.freeze();
    let vars = vars(g, params, headers, body.len());
    let mut last = String::from("no server");
    for to in &g.to {
        let io = match dial(to).await {
            Ok(io) => io,
            Err(e) => {
                last = format!("{to}: {e}");
                continue;
            }
        };
        let r = match g.kind {
            Kind::FastCgi => fastcgi(io, &vars, &body, g.read_timeout).await,
            Kind::Scgi => stream_kind(io, scgi_head(&vars), &body, g.read_timeout).await,
            Kind::Uwsgi => stream_kind(io, uwsgi_head(&vars)?, &body, g.read_timeout).await,
        };
        return r.map_err(|e| format!("{to}: {e}"));
    }
    Err(last)
}

fn status(s: StatusCode) -> Response<Body> {
    let mut r = Response::new(http_body_util::Empty::new().map_err(|e| match e {}).boxed());
    *r.status_mut() = s;
    r
}

/// A body fed from a channel.
struct Chan(mpsc::Receiver<Result<Bytes, BoxError>>);

impl hyper::body::Body for Chan {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        self.0.poll_recv(cx).map(|o| o.map(|r| r.map(http_body::Frame::data)))
    }
}

/// The CGI header block (`Status: 404`, `Location:`, the rest as they are), or a whole HTTP
/// status line as uWSGI sends.
fn head(block: &[u8]) -> Result<Response<Body>, String> {
    let text = String::from_utf8_lossy(block);
    let mut lines = text.split('\n').map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty()).peekable();
    let mut code = None;
    if let Some(first) = lines.peek() {
        if first.starts_with("HTTP/") {
            code = first.split_whitespace().nth(1).and_then(|c| c.parse::<u16>().ok());
            lines.next();
        }
    }
    let mut r = status(StatusCode::OK);
    let mut location = false;
    for l in lines {
        let Some((k, v)) = l.split_once(':') else { return Err(format!("a bad header line: {l}")) };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("status") {
            code = v.split_whitespace().next().and_then(|c| c.parse::<u16>().ok());
            continue;
        }
        if k.eq_ignore_ascii_case("location") {
            location = true;
        }
        let (Ok(n), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) else { continue };
        r.headers_mut().append(n, v);
    }
    let code = code.unwrap_or(if location { 302 } else { 200 });
    *r.status_mut() = StatusCode::from_u16(code).map_err(|_| format!("a bad status: {code}"))?;
    crate::proxy::strip_hop(r.headers_mut(), false);
    Ok(r)
}

/// Where the header block ends: after `\r\n\r\n` or `\n\n`.
fn head_end(b: &[u8]) -> Option<(usize, usize)> {
    let crlf = b.windows(4).position(|w| w == b"\r\n\r\n").map(|i| (i, i + 4));
    let lf = b.windows(2).position(|w| w == b"\n\n").map(|i| (i, i + 2));
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

// --- FastCGI -----------------------------------------------------------------------------------

const BEGIN: u8 = 1;
const END: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;

fn record(out: &mut Vec<u8>, kind: u8, content: &[u8]) {
    for chunk in content.chunks(65535).chain(if content.is_empty() { Some(&[][..]) } else { None }) {
        let pad = (8 - chunk.len() % 8) % 8;
        out.extend_from_slice(&[1, kind, 0, 1, (chunk.len() >> 8) as u8, chunk.len() as u8, pad as u8, 0]);
        out.extend_from_slice(chunk);
        out.extend(std::iter::repeat_n(0u8, pad));
    }
}

fn nv_len(out: &mut Vec<u8>, n: usize) {
    if n < 128 {
        out.push(n as u8);
    } else {
        out.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
    }
}

async fn fastcgi(mut io: Box<dyn Io>, vars: &[(String, String)], body: &Bytes, wait: Duration) -> Result<Response<Body>, String> {
    let mut out = Vec::with_capacity(1024 + body.len());
    // Request 1, a responder, the connection closed after.
    record(&mut out, BEGIN, &[0, 1, 0, 0, 0, 0, 0, 0]);
    let mut p = Vec::new();
    for (k, v) in vars {
        nv_len(&mut p, k.len());
        nv_len(&mut p, v.len());
        p.extend_from_slice(k.as_bytes());
        p.extend_from_slice(v.as_bytes());
    }
    if !p.is_empty() {
        record(&mut out, PARAMS, &p);
    }
    record(&mut out, PARAMS, &[]);
    if !body.is_empty() {
        record(&mut out, STDIN, body);
    }
    record(&mut out, STDIN, &[]);
    io.write_all(&out).await.map_err(|e| e.to_string())?;
    io.flush().await.map_err(|e| e.to_string())?;

    // Records until the header block is whole; the rest of the answer streams on.
    async fn next(io: &mut Box<dyn Io>) -> std::io::Result<(u8, Vec<u8>)> {
        let mut h = [0u8; 8];
        io.read_exact(&mut h).await?;
        let len = u16::from_be_bytes([h[4], h[5]]) as usize;
        let mut c = vec![0u8; len + h[6] as usize];
        io.read_exact(&mut c).await?;
        c.truncate(len);
        Ok((h[1], c))
    }
    let mut buf = Vec::new();
    let started = async {
        loop {
            let (kind, c) = next(&mut io).await.map_err(|e| e.to_string())?;
            match kind {
                STDOUT => {
                    buf.extend_from_slice(&c);
                    if let Some(at) = head_end(&buf) {
                        return Ok::<_, String>(Some(at));
                    }
                    if buf.len() > MAX_HEAD {
                        return Err("the answer's head is too big".to_string());
                    }
                }
                STDERR => crate::log::error("fastcgi", String::from_utf8_lossy(&c).trim()),
                END => return Ok(None),
                _ => {}
            }
        }
    };
    let at = tokio::time::timeout(wait, started).await.map_err(|_| "the answer timed out".to_string())??;
    let Some((end, rest)) = at else {
        return if buf.is_empty() { Err("ended with no answer".into()) } else { head(&buf) };
    };
    let mut r = head(&buf[..end])?;
    let first = Bytes::copy_from_slice(&buf[rest..]);
    let (tx, rx) = mpsc::channel::<Result<Bytes, BoxError>>(16);
    tokio::spawn(async move {
        if !first.is_empty() && tx.send(Ok(first)).await.is_err() {
            return;
        }
        loop {
            match next(&mut io).await {
                Ok((STDOUT, c)) if !c.is_empty() => {
                    if tx.send(Ok(Bytes::from(c))).await.is_err() {
                        return;
                    }
                }
                Ok((STDERR, c)) => crate::log::error("fastcgi", String::from_utf8_lossy(&c).trim()),
                Ok((END, _)) => return,
                Ok(_) => {}
                Err(e) => {
                    let _ = tx.send(Err(e.into())).await;
                    return;
                }
            }
        }
    });
    *r.body_mut() = Chan(rx).boxed();
    Ok(r)
}

// --- SCGI and uwsgi ----------------------------------------------------------------------------

/// SCGI: a netstring of NUL-ended names and values, CONTENT_LENGTH first, SCGI 1 in it.
fn scgi_head(vars: &[(String, String)]) -> Vec<u8> {
    let mut h = Vec::new();
    for (k, v) in vars.iter().filter(|(k, _)| k == "CONTENT_LENGTH").chain(std::iter::once(&("SCGI".to_string(), "1".to_string()))).chain(vars.iter().filter(|(k, _)| k != "CONTENT_LENGTH" && k != "SCGI")) {
        h.extend_from_slice(k.as_bytes());
        h.push(0);
        h.extend_from_slice(v.as_bytes());
        h.push(0);
    }
    let mut out = format!("{}:", h.len()).into_bytes();
    out.extend_from_slice(&h);
    out.push(b',');
    out
}

/// uwsgi: a 4-byte header (0, size, 0), then each name and value with its 16-bit length.
fn uwsgi_head(vars: &[(String, String)]) -> Result<Vec<u8>, String> {
    let mut h = Vec::new();
    for (k, v) in vars {
        if k.len() > 65535 || v.len() > 65535 {
            return Err(format!("{k}: too long for uwsgi"));
        }
        h.extend_from_slice(&(k.len() as u16).to_le_bytes());
        h.extend_from_slice(k.as_bytes());
        h.extend_from_slice(&(v.len() as u16).to_le_bytes());
        h.extend_from_slice(v.as_bytes());
    }
    if h.len() > 65535 {
        return Err("the variables are too long for uwsgi".into());
    }
    let mut out = vec![0u8];
    out.extend_from_slice(&(h.len() as u16).to_le_bytes());
    out.push(0);
    out.extend_from_slice(&h);
    Ok(out)
}

/// SCGI and uwsgi answer as a stream: the header block, then the body to the end.
async fn stream_kind(mut io: Box<dyn Io>, head_bytes: Vec<u8>, body: &Bytes, wait: Duration) -> Result<Response<Body>, String> {
    io.write_all(&head_bytes).await.map_err(|e| e.to_string())?;
    io.write_all(body).await.map_err(|e| e.to_string())?;
    io.flush().await.map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let started = async {
        let mut chunk = vec![0u8; 16384];
        loop {
            let n = io.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok::<_, String>(None);
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(at) = head_end(&buf) {
                return Ok(Some(at));
            }
            if buf.len() > 1 << 20 {
                return Err("the header block is too big".into());
            }
        }
    };
    let at = tokio::time::timeout(wait, started).await.map_err(|_| "the answer timed out".to_string())??;
    let Some((end, rest)) = at else {
        return if buf.is_empty() { Err("closed with no answer".into()) } else { head(&buf) };
    };
    let mut r = head(&buf[..end])?;
    let first = Bytes::copy_from_slice(&buf[rest..]);
    let (tx, rx) = mpsc::channel::<Result<Bytes, BoxError>>(16);
    tokio::spawn(async move {
        if !first.is_empty() && tx.send(Ok(first)).await.is_err() {
            return;
        }
        let mut chunk = vec![0u8; 65536];
        loop {
            match io.read(&mut chunk).await {
                Ok(0) => return,
                Ok(n) => {
                    if tx.send(Ok(Bytes::copy_from_slice(&chunk[..n]))).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e.into())).await;
                    return;
                }
            }
        }
    });
    *r.body_mut() = Chan(rx).boxed();
    Ok(r)
}

/// The params files nginx ships, for a config that includes them where they are not.
pub fn builtin_params(name: &str) -> Option<&'static str> {
    Some(match name {
        "fastcgi_params" => FASTCGI_PARAMS,
        "fastcgi.conf" => FASTCGI_CONF,
        "fastcgi-php.conf" => FASTCGI_PHP,
        "scgi_params" => SCGI_PARAMS,
        "uwsgi_params" => UWSGI_PARAMS,
        _ => return None,
    })
}

static FASTCGI_PARAMS: &str = "
fastcgi_param QUERY_STRING $query_string; fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type; fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_NAME $fastcgi_script_name; fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri; fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol; fastcgi_param REQUEST_SCHEME $scheme;
fastcgi_param HTTPS $https if_not_empty; fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param SERVER_SOFTWARE argentum; fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param REMOTE_PORT $remote_port; fastcgi_param SERVER_ADDR $server_addr;
fastcgi_param SERVER_PORT $server_port; fastcgi_param SERVER_NAME $server_name;
fastcgi_param REDIRECT_STATUS 200;
";

static FASTCGI_CONF: &str = "
fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
fastcgi_param QUERY_STRING $query_string; fastcgi_param REQUEST_METHOD $request_method;
fastcgi_param CONTENT_TYPE $content_type; fastcgi_param CONTENT_LENGTH $content_length;
fastcgi_param SCRIPT_NAME $fastcgi_script_name; fastcgi_param REQUEST_URI $request_uri;
fastcgi_param DOCUMENT_URI $document_uri; fastcgi_param DOCUMENT_ROOT $document_root;
fastcgi_param SERVER_PROTOCOL $server_protocol; fastcgi_param REQUEST_SCHEME $scheme;
fastcgi_param HTTPS $https if_not_empty; fastcgi_param GATEWAY_INTERFACE CGI/1.1;
fastcgi_param SERVER_SOFTWARE argentum; fastcgi_param REMOTE_ADDR $remote_addr;
fastcgi_param REMOTE_PORT $remote_port; fastcgi_param SERVER_ADDR $server_addr;
fastcgi_param SERVER_PORT $server_port; fastcgi_param SERVER_NAME $server_name;
fastcgi_param REDIRECT_STATUS 200;
";

/// Debian's snippets/fastcgi-php.conf.
static FASTCGI_PHP: &str = "
fastcgi_split_path_info ^(.+?\\.php)(/.*)$;
try_files $fastcgi_script_name =404;
set $path_info $fastcgi_path_info;
fastcgi_param PATH_INFO $path_info;
fastcgi_index index.php;
include fastcgi.conf;
";

static SCGI_PARAMS: &str = "
scgi_param REQUEST_METHOD $request_method; scgi_param REQUEST_URI $request_uri;
scgi_param QUERY_STRING $query_string; scgi_param CONTENT_TYPE $content_type;
scgi_param DOCUMENT_URI $document_uri; scgi_param DOCUMENT_ROOT $document_root;
scgi_param SCGI 1; scgi_param SERVER_PROTOCOL $server_protocol;
scgi_param REQUEST_SCHEME $scheme; scgi_param HTTPS $https if_not_empty;
scgi_param REMOTE_ADDR $remote_addr; scgi_param REMOTE_PORT $remote_port;
scgi_param SERVER_PORT $server_port; scgi_param SERVER_NAME $server_name;
";

static UWSGI_PARAMS: &str = "
uwsgi_param QUERY_STRING $query_string; uwsgi_param REQUEST_METHOD $request_method;
uwsgi_param CONTENT_TYPE $content_type; uwsgi_param CONTENT_LENGTH $content_length;
uwsgi_param REQUEST_URI $request_uri; uwsgi_param PATH_INFO $document_uri;
uwsgi_param DOCUMENT_ROOT $document_root; uwsgi_param SERVER_PROTOCOL $server_protocol;
uwsgi_param REQUEST_SCHEME $scheme; uwsgi_param HTTPS $https if_not_empty;
uwsgi_param REMOTE_ADDR $remote_addr; uwsgi_param REMOTE_PORT $remote_port;
uwsgi_param SERVER_PORT $server_port; uwsgi_param SERVER_NAME $server_name;
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_and_path_info() {
        let mut g = Gateway::new(Kind::FastCgi);
        g.split = Some(regex::Regex::new(r"^(.+?\.php)(/.*)$").unwrap());
        g.index = Some("index.php".into());
        assert_eq!(g.script("/a/b.php/x/y"), ("/a/b.php".into(), "/x/y".into()));
        assert_eq!(g.script("/dir/"), ("/dir/index.php".into(), String::new()));
    }

    #[test]
    fn heads() {
        let r = head(b"Status: 404 Not Found\r\nContent-Type: text/plain\r\nX-A: 1").unwrap();
        assert_eq!((r.status().as_u16(), r.headers()["x-a"].to_str().unwrap()), (404, "1"));
        assert_eq!(head(b"Location: /x").unwrap().status(), 302);
        assert_eq!(head(b"HTTP/1.1 201 Created\r\nA: b").unwrap().status(), 201);
        assert_eq!(head_end(b"A: b\n\nbody"), Some((4, 6)));
        let s = scgi_head(&[("CONTENT_LENGTH".into(), "0".into())]);
        assert_eq!(s, b"24:CONTENT_LENGTH\x000\x00SCGI\x001\x00,");
    }
}
