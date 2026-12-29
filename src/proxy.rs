//! A request's way: the site by its host, the route by its path and headers, then the upstream.
//! Headers go as Caddy sends them, so Xray (and anything that reads Xray's log) sees the
//! same as behind Caddy: the client's address in X-Forwarded-For, the original Host.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response, StatusCode, Uri, Version};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;

use crate::body::{empty, Body, BoxError};
use crate::config::{canon, Config, Encoding, Flavor, Proxy, Routes, Site, UpstreamKind};

/// The config made ready to route by.
pub struct Compiled {
    pub cfg: Config,
    hosts: HashMap<String, usize>,
}

impl Compiled {
    pub fn new(mut cfg: Config) -> Compiled {
        // Each proxy's group: named by the config, or by its site and place; made or brought up
        // to date (a group named again keeps its servers' state).
        let mut names = std::collections::HashSet::new();
        let tuning = crate::tuning::get();
        for site in &mut cfg.sites {
            let mode = site.hosts.iter().find(|h| !h.is_empty()).map(|h| tuning.mode_of(h)).unwrap_or(tuning.mode[0]);
            each_proxy(&mut site.routes, &mut |p| for_mode(mode, p));
            let base = site.hosts.first().map(|h| if h.is_empty() { "_".to_string() } else { h.clone() }).unwrap_or_else(|| "_".into());
            let mut n = 0usize;
            each_proxy(&mut site.routes, &mut |p| {
                if p.upstreams.is_empty() {
                    return;
                }
                if p.lb.name.is_empty() {
                    p.lb.name = if n == 0 { base.clone() } else { format!("{base}#{n}") };
                    n += 1;
                }
                p.group = Some(crate::balance::attach(&p.lb, &p.upstreams));
                names.insert(p.lb.name.clone());
            });
        }
        for site in &mut cfg.http_sites {
            let base = format!("http:{}", site.hosts.first().map(|h| if h.is_empty() { "_" } else { h.as_str() }).unwrap_or("_"));
            let mut n = 0usize;
            each_proxy(&mut site.routes, &mut |p| {
                if p.upstreams.is_empty() {
                    return;
                }
                if p.lb.name.is_empty() {
                    p.lb.name = if n == 0 { base.clone() } else { format!("{base}#{n}") };
                    n += 1;
                }
                p.group = Some(crate::balance::attach(&p.lb, &p.upstreams));
                names.insert(p.lb.name.clone());
            });
        }
        for site in cfg.sites.iter_mut().chain(cfg.http_sites.iter_mut()) {
            for (_, p) in &mut site.named {
                if !p.upstreams.is_empty() && p.group.is_none() {
                    if p.lb.name.is_empty() {
                        p.lb.name = format!("@{}", names.len());
                    }
                    p.group = Some(crate::balance::attach(&p.lb, &p.upstreams));
                    names.insert(p.lb.name.clone());
                }
            }
        }
        crate::files::set_types(&cfg.types);
        crate::cache::set_zones(&cfg.caches);
        crate::balance::retain(&names);
        cfg.counts.iter().for_each(crate::counts::Limits::hold);
        let mut hosts = HashMap::new();
        for (i, s) in cfg.sites.iter().enumerate() {
            for h in &s.hosts {
                hosts.insert(h.clone(), i);
            }
        }
        set_look(cfg.flavor);
        Compiled { cfg, hosts }
    }

    pub fn site(&self, host: &str) -> Option<&Site> {
        if let Some(i) = self.hosts.get(host).or_else(|| host.split_once('.').and_then(|(_, p)| self.hosts.get(&format!("*.{p}")))) {
            return self.cfg.sites.get(*i);
        }
        if let Some(s) = self.cfg.sites.iter().find(|s| s.re_hosts.iter().any(|r| r.is_match(host))) {
            return Some(s);
        }
        self.cfg.sites.get(*self.hosts.get("")?)
    }

    /// The plain HTTP site of a host on a port.
    pub fn http_site(&self, host: &str, port: u16) -> Option<&Site> {
        let on: Vec<&Site> = self.cfg.http_sites.iter().filter(|s| s.http_ports.contains(&port)).collect();
        let wild = host.split_once('.').map(|(_, p)| format!("*.{p}"));
        on.iter().find(|s| s.hosts.iter().any(|h| h == host))
            .or_else(|| on.iter().find(|s| wild.as_ref().is_some_and(|w| s.hosts.contains(w))))
            .or_else(|| on.iter().find(|s| s.re_hosts.iter().any(|r| r.is_match(host))))
            .or_else(|| on.iter().find(|s| s.hosts.iter().any(String::is_empty)))
            .or_else(|| on.first())
            .copied()
    }
}

/// An upstream on this machine: a Unix socket, loopback.
fn local(addr: &str) -> bool {
    if addr.starts_with("unix:") {
        return true;
    }
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr).trim_start_matches('[').trim_end_matches(']');
    // host.docker.internal: the Docker host, which is this machine for a proxy in the host's
    // network (a node's configs reach Xray by that name).
    host == "localhost" || host == "host.docker.internal" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// What a site's mode does with its proxies, where the config leaves a choice.
fn for_mode(mode: crate::tuning::Mode, p: &mut Proxy) {
    use crate::tuning::Mode;
    if p.upstreams.is_empty() {
        return;
    }
    let many = p.upstreams.len() > 1;
    match mode {
        Mode::Node => {
            // Xray on this machine: TLS to it is checked by no one (the client's TLS ended
            // here; a second check of a certificate for localhost only costs a handshake's CPU),
            // a request is never sent twice (a tunnel's bytes cannot be), and a restart of Xray
            // does not take it out of service for fail_timeout: it is the only one there is.
            if p.upstreams.iter().all(|u| local(&u.addr)) {
                for u in &mut p.upstreams {
                    u.insecure = true;
                    u.opts.max_fails = 0;
                }
                p.lb.tries = 1;
                p.lb.retry_status.clear();
            }
        }
        Mode::Site | Mode::Stream => {
            // A server that fails is passed over for 10s (nginx's way), if there is another.
            if many {
                for u in p.upstreams.iter_mut().filter(|u| u.opts.max_fails == 0) {
                    u.opts.max_fails = 1;
                    u.opts.fail_timeout = std::time::Duration::from_secs(10);
                }
            }
        }
        Mode::Balancer => {
            if many {
                for u in p.upstreams.iter_mut().filter(|u| u.opts.max_fails == 0) {
                    u.opts.max_fails = 1;
                    u.opts.fail_timeout = std::time::Duration::from_secs(10);
                }
                // Every server is tried before the client gets an error; a 502/503/504 to a
                // request with no body is tried on the next one.
                if p.lb.tries == 1 {
                    p.lb.tries = 0;
                }
                if p.lb.retry_status.is_empty() {
                    p.lb.retry_status = vec![502, 503, 504];
                }
                // A server that is down is found before a client meets it: a connection every
                // 5s, out after 2 failures, back after 1 success.
                if p.lb.health.is_none() {
                    p.lb.health = Some(crate::config::Health { tcp_only: true, interval: std::time::Duration::from_secs(5), timeout: std::time::Duration::from_secs(2), fails: 2, passes: 1, ..Default::default() });
                }
            }
        }
    }
}

fn each_proxy(r: &mut Routes, f: &mut impl FnMut(&mut Proxy)) {
    for h in &mut r.handles {
        each_proxy(&mut h.routes, f);
    }
    for p in &mut r.proxies {
        f(p);
    }
}

/// A connection's facts.
pub struct Conn {
    /// The client: the peer, or who the PROXY header named.
    pub peer: SocketAddr,
    /// The address the connection came to.
    pub local: SocketAddr,
    /// The peer the trust checks go by (config::trust_peer) is a proxy whose headers name the
    /// client (`trust`).
    pub trusted: bool,
    /// The connection is this machine's own (config::is_local): a local hop, believed for
    /// `client-ip-from`.
    pub local_peer: bool,
    pub sni: Option<String>,
    /// The client's certificate, on a site that asks for one.
    pub client_cert: Option<Arc<crate::tls::ClientCert>>,
}

const HOP: [&str; 8] = ["connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding"];

pub(crate) fn strip_hop(h: &mut HeaderMap, upgrade: bool) {
    let named: Vec<HeaderName> = h
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok())
        .filter(|n| !(upgrade && n == header::UPGRADE))
        .collect();
    for n in named {
        h.remove(n);
    }
    let te_trailers = h.get(header::TE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|x| x.trim().eq_ignore_ascii_case("trailers")));
    for n in HOP {
        h.remove(n);
    }
    if te_trailers {
        h.insert(header::TE, HeaderValue::from_static("trailers"));
    }
    if !upgrade {
        h.remove(header::UPGRADE);
    }
}

fn is_upgrade<B>(req: &Request<B>) -> bool {
    req.version() == Version::HTTP_11
        && req.headers().contains_key(header::UPGRADE)
        && req.headers().get_all(header::CONNECTION).iter().any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|x| x.trim().eq_ignore_ascii_case("upgrade"))))
}

/// The host the request is for, lower case, without its port.
fn host_of<B>(req: &Request<B>, c: &Conn) -> String {
    let raw = req.uri().authority().map(|a| a.as_str().to_string()).or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string));
    let mut h = raw.unwrap_or_else(|| c.sni.clone().unwrap_or_default());
    if let Some(i) = h.rfind(':') {
        if !h.ends_with(']') {
            h.truncate(i);
        }
    }
    h.make_ascii_lowercase();
    h
}

/// The client's address: a header a trusted proxy in front sets, else the connection's.
fn client_ip<B>(req: &Request<B>, c: &Conn, cfg: &Config) -> IpAddr {
    if c.trusted {
        for name in &cfg.front.client_ip_headers {
            if let Some(v) = req.headers().get(name.as_str()).and_then(|v| v.to_str().ok()) {
                if let Some(ip) = crate::config::real_ip(v, &cfg.front.trusted) {
                    return ip;
                }
            }
        }
    }
    canon(c.peer.ip())
}

/// Whose look the proxy has from outside (settings.conf's `look`, or the config's format).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Look {
    Caddy = 0,
    Nginx = 1,
    Haproxy = 2,
    None = 3,
    Argentum = 4,
}

static LOOK: AtomicU8 = AtomicU8::new(0);

pub fn look() -> Look {
    match LOOK.load(Ordering::Relaxed) {
        1 => Look::Nginx,
        2 => Look::Haproxy,
        3 => Look::None,
        4 => Look::Argentum,
        _ => Look::Caddy,
    }
}

pub fn nginx() -> bool {
    look() == Look::Nginx
}

/// The look for a config: settings.conf's, else the config format's.
pub fn set_look(flavor: Flavor) {
    use crate::tuning::Look as T;
    let l = match (crate::tuning::get().look, flavor) {
        (T::Argentum, _) => Look::Argentum,
        (T::Caddy, _) => Look::Caddy,
        (T::Nginx, _) => Look::Nginx,
        (T::Haproxy, _) => Look::Haproxy,
        (T::None, _) => Look::None,
        (T::Auto, Flavor::Argentum) => Look::Argentum,
        (T::Auto, Flavor::Caddy) => Look::Caddy,
        (T::Auto, Flavor::Nginx) => Look::Nginx,
        (T::Auto, Flavor::Haproxy) => Look::Haproxy,
        (T::Auto, Flavor::None) => Look::None,
    };
    LOOK.store(l as u8, Ordering::Relaxed);
}

/// The proxy's name in its own answers: none for HAProxy's look and none.
fn server_name_header() -> Option<HeaderValue> {
    match look() {
        Look::Caddy => Some(HeaderValue::from_static("Caddy")),
        Look::Nginx => Some(HeaderValue::from_static("nginx")),
        Look::Argentum => Some(HeaderValue::from_static("Argentum")),
        Look::Haproxy | Look::None => None,
    }
}

/// HAProxy's page for a status, as it writes it.
fn haproxy_page(status: StatusCode) -> String {
    let why = match status.as_u16() {
        400 => "Your browser sent an invalid request.",
        403 => "Request forbidden by administrative rules.",
        404 => "The resource could not be found.",
        502 => "The server returned an invalid or incomplete response.",
        503 => "No server is available to handle this request.",
        504 => "The server didn't respond in time.",
        _ => "",
    };
    format!("<html><body><h1>{} {}</h1>\n{why}\n</body></html>\n", status.as_u16(), status.canonical_reason().unwrap_or(""))
}

/// nginx's page for a status, as it writes it.
fn nginx_page(status: StatusCode) -> String {
    let line = format!("{} {}", status.as_u16(), status.canonical_reason().unwrap_or(""));
    format!("<html>\r\n<head><title>{line}</title></head>\r\n<body>\r\n<center><h1>{line}</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n")
}

/// The proxy's own answers carry its name: an empty 200 where no route matches (Caddy) or
/// nginx's page, 502, the redirect.
pub fn own(status: StatusCode) -> Response<Body> {
    let errorish = (status.is_client_error() || status.is_server_error() || status.is_redirection()) && status != StatusCode::NOT_MODIFIED;
    let page = match look() {
        Look::Nginx if errorish => Some(nginx_page(status)),
        Look::Haproxy if status.is_client_error() || status.is_server_error() => Some(haproxy_page(status)),
        _ => None,
    };
    if let Some(page) = page {
        let mut r = Response::new(crate::body::full(bytes::Bytes::from(page.clone())));
        *r.status_mut() = status;
        if let Some(v) = server_name_header() {
            r.headers_mut().insert(header::SERVER, v);
        }
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(page.len()));
        if look() == Look::Haproxy {
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        }
        return r;
    }
    let mut r = Response::new(empty());
    *r.status_mut() = status;
    if let Some(v) = server_name_header() {
        r.headers_mut().insert(header::SERVER, v);
    }
    r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    r
}

/// What a site's routes pick for a request: the proxy and the encodings in force.
fn route<'a>(r: &'a Routes, outer: Option<&'a Vec<Encoding>>, m: &http::Method, p: &str, h: &HeaderMap) -> (Option<&'a Proxy>, Option<&'a Vec<Encoding>>) {
    let enc = r.encode.as_ref().or(outer);
    for hd in &r.handles {
        if hd.matcher.as_ref().is_none_or(|ms| ms.matches(m, p, h)) {
            let (px, e) = route(&hd.routes, enc, m, p, h);
            if px.is_some() {
                return (px, e);
            }
            break; // handle blocks are exclusive: what follows them still runs
        }
    }
    for px in &r.proxies {
        if px.matcher.as_ref().is_none_or(|ms| ms.matches(m, p, h)) {
            return (Some(px), enc);
        }
    }
    (None, enc)
}

/// A request's values by nginx's names, for `$vars` in headers and answers.
struct Vars<'a> {
    headers: &'a HeaderMap,
    client: SocketAddr,
    host: &'a str,
    http_host: &'a str,
    server_name: &'a str,
    request_uri: &'a str,
    method: &'a str,
    local: SocketAddr,
    proxy_host: String,
    sni: Option<&'a str>,
    https: bool,
    version: Version,
    cc: Option<&'a crate::tls::ClientCert>,
}

impl crate::script::Builtin for Vars<'_> {
    fn builtin(&self, name: &str) -> String {
        self.get(name)
    }
}

impl Vars<'_> {
    fn get(&self, name: &str) -> String {
        let (path, query) = match self.request_uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (self.request_uri, None),
        };
        match name {
            "remote_addr" | "realip_remote_addr" | "proxy_protocol_addr" | "binary_remote_addr" => self.client.ip().to_string(),
            "remote_port" | "proxy_protocol_port" => self.client.port().to_string(),
            "host" => self.host.to_string(),
            "http_host" => self.http_host.to_string(),
            "server_name" | "hostname" => self.server_name.to_string(),
            "scheme" => if self.https { "https".into() } else { "http".into() },
            "https" => if self.https { "on".into() } else { String::new() },
            "content_type" => self.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string(),
            "content_length" => self.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).unwrap_or("").to_string(),
            "request" => format!("{} {} {}", self.method, self.request_uri, proto(self.version)),
            "time_iso8601" | "time_local" => crate::files::http_date(std::time::SystemTime::now()),
            "pid" => std::process::id().to_string(),
            "nginx_version" => "1.27.4".into(),
            "server_software" => "Argentum".into(),
            "request_id" => format!("{:032x}", rand_u128()),
            "http2" => if self.version == Version::HTTP_2 { if self.https { "h2".into() } else { "h2c".into() } } else { String::new() },
            "remote_user" => self.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic ")).and_then(|b| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()
            }).and_then(|d| String::from_utf8(d).ok()).and_then(|d| d.split_once(':').map(|(u, _)| u.to_string())).unwrap_or_default(),
            "request_uri" => self.request_uri.to_string(),
            "uri" | "document_uri" => path.to_string(),
            "args" | "query_string" => query.unwrap_or("").to_string(),
            "is_args" => if query.is_some() { "?".into() } else { String::new() },
            // A Unix socket has no port and no address: nginx's answers for one.
            "server_port" => if self.local.port() == 0 { String::new() } else { self.local.port().to_string() },
            "server_addr" => if self.local.port() == 0 { "unix:".into() } else { canon(self.local.ip()).to_string() },
            "proxy_host" => self.proxy_host.clone(),
            "proxy_port" => self.proxy_host.rsplit_once(':').map(|(_, p)| p.to_string()).unwrap_or_else(|| "80".into()),
            // nginx's: the client's own X-Forwarded-For, whoever sent it, and its address.
            "proxy_add_x_forwarded_for" => match self.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).filter(|v| !v.is_empty()) {
                Some(prev) => format!("{prev}, {}", self.client.ip()),
                None => self.client.ip().to_string(),
            },
            "connection_upgrade" => if self.headers.contains_key(header::UPGRADE) { "upgrade".into() } else { "close".into() },
            "ssl_server_name" => self.sni.unwrap_or("").to_string(),
            "ssl_client_verify" => self.cc.map(|c| c.verify.clone()).unwrap_or_else(|| "NONE".into()),
            "ssl_client_s_dn" => self.cc.map(|c| c.s_dn.clone()).unwrap_or_default(),
            "ssl_client_i_dn" => self.cc.map(|c| c.i_dn.clone()).unwrap_or_default(),
            "ssl_client_serial" => self.cc.map(|c| c.serial.clone()).unwrap_or_default(),
            "ssl_client_fingerprint" => self.cc.map(|c| c.fingerprint.clone()).unwrap_or_default(),
            "ssl_client_raw_cert" => self.cc.map(|c| c.pem.clone()).unwrap_or_default(),
            // nginx's (deprecated) form: each line after the first begins with a tab.
            "ssl_client_cert" => self.cc.map(|c| c.pem.trim_end().replace('\n', "\n\t")).unwrap_or_default(),
            "ssl_client_escaped_cert" => self.cc.map(|c| c.pem.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()).unwrap_or_default(),
            "request_method" => self.method.to_string(),
            "server_protocol" => proto(self.version).into(),
            "ssl_protocol" => "TLSv1.3".into(),
            "msec" => {
                let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                format!("{}.{:03}", t.as_secs(), t.subsec_millis())
            }
            n => {
                if let Some(h) = n.strip_prefix("http_") {
                    return self.headers.get(h.replace('_', "-").as_str()).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                }
                if let Some(a) = n.strip_prefix("arg_") {
                    return query.unwrap_or("").split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == a).map(|(_, v)| v.to_string())).unwrap_or_default();
                }
                if let Some(c) = n.strip_prefix("cookie_") {
                    return self.headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(';')).find_map(|kv| kv.trim().split_once('=').filter(|(k, _)| *k == c).map(|(_, v)| v.to_string())).unwrap_or_default();
                }
                String::new()
            }
        }
    }

    /// A value with its `$vars` filled in.
    fn render(&self, t: &str) -> String {
        if !t.contains('$') {
            return t.to_string();
        }
        let b = t.as_bytes();
        let mut out = String::with_capacity(t.len() + 32);
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'$' {
                let (s, e, skip) = if b.get(i + 1) == Some(&b'{') {
                    let e = t[i + 2..].find('}').map(|x| i + 2 + x).unwrap_or(b.len());
                    (i + 2, e, 1)
                } else {
                    let mut e = i + 1;
                    while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
                        e += 1;
                    }
                    (i + 1, e, 0)
                };
                if e > s {
                    out.push_str(&self.get(&t[s..e]));
                    i = e + skip;
                    continue;
                }
            }
            let ch = t[i..].chars().next().unwrap_or('$');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}

fn proto(v: Version) -> &'static str {
    match v {
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        Version::HTTP_10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    }
}

fn rand_u128() -> u128 {
    use std::hash::{BuildHasher, Hasher};
    let a = std::collections::hash_map::RandomState::new().build_hasher().finish() as u128;
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(a);
    a << 64 | h.finish() as u128
}

/// nginx's $proxy_host: the upstream's host, with its port unless it is the scheme's own.
fn proxy_host(up: &crate::config::Upstream) -> String {
    let tls = matches!(up.kind, UpstreamKind::H1Tls | UpstreamKind::H2Tls);
    match up.addr.rsplit_once(':') {
        Some((h, "443")) if tls => h.to_string(),
        Some((h, "80")) if !tls => h.to_string(),
        _ => up.addr.clone(),
    }
}

/// An answer of the config's own (nginx's `return`).
fn respond(r: &crate::config::Respond, v: &Vars) -> Result<Response<Body>, BoxError> {
    if r.code == 444 {
        return Err("444: the connection is closed".into()); // nginx's way to say nothing
    }
    let status = StatusCode::from_u16(r.code).unwrap_or(StatusCode::OK);
    if (300..400).contains(&r.code) && !r.text.is_empty() {
        let mut resp = own(status);
        if let Ok(l) = HeaderValue::from_str(&v.render(&r.text)) {
            resp.headers_mut().insert(header::LOCATION, l);
        }
        return Ok(resp);
    }
    if r.text.is_empty() {
        return Ok(own(status));
    }
    let text = v.render(&r.text);
    let mut resp = Response::new(crate::body::full(bytes::Bytes::from(text.clone())));
    *resp.status_mut() = status;
    let h = resp.headers_mut();
    if let Some(v) = server_name_header() {
        h.insert(header::SERVER, v);
    }
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(if nginx() { "application/octet-stream" } else { "text/plain; charset=utf-8" }));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    Ok(resp)
}


/// Requests, for the status API: all of them, and those being served now.
pub static REQUESTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub static CURRENT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A request's place in CURRENT: held until its answer's body ends, or its tunnel closes.
struct Current;

impl Current {
    fn new() -> Current {
        CURRENT.fetch_add(1, Ordering::Relaxed);
        Current
    }
    /// The answer holds the place while it has a body to send.
    fn until_sent(self, r: Response<Body>) -> Response<Body> {
        if hyper::body::Body::is_end_stream(r.body()) {
            return r;
        }
        r.map(|b| crate::body::hold(b, self))
    }
}

impl Drop for Current {
    fn drop(&mut self) {
        CURRENT.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A request body from any connection: HTTP/1.1 and HTTP/2's, or HTTP/3's.
pub trait InBody: hyper::body::Body<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + Unpin + 'static {}
impl<T: hyper::body::Body<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + Unpin + 'static> InBody for T {}

pub async fn handle<B: InBody>(state: Arc<arc_swap::ArcSwap<Compiled>>, c: Arc<Conn>, req: Request<B>) -> Result<Response<Body>, BoxError> {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    let current = Current::new();
    let compiled = state.load_full();
    if let Some(r) = two_hosts(&req, &c) {
        return Ok(r);
    }
    let host = host_of(&req, &c);
    let Some(site) = compiled.site(&host) else {
        return Ok(own(if nginx() { StatusCode::NOT_FOUND } else { StatusCode::OK }));
    };
    serve(&compiled, site, &c, req, true, host).await.map(|r| current.until_sent(r))
}

/// The bytes of a path for the file lookup. Bytes of the request that are not UTF-8 are U+FFFD
/// in the text the rules and the script see; where the path starts with the request's own
/// (`$uri`, `$uri/`, a directory's index), they are put back, so a file is opened by its own name,
/// as nginx does, and `/x%ff` and `/x%fe` are two names, not one. A path a rewrite made anew
/// stays its text.
fn on_disk<'a>(path: &'a str, norm0: &str, norm_bytes: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
    if norm_bytes == norm0.as_bytes() {
        return path.as_bytes().into();
    }
    // `/` is the same byte in both; the bytes that are not UTF-8 are never one.
    let text = norm0.trim_end_matches('/');
    let bytes = &norm_bytes[..norm_bytes.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1)];
    match path.strip_prefix(text) {
        Some(rest) => [bytes, rest.as_bytes()].concat().into(),
        None => path.as_bytes().into(),
    }
}

/// A directory asked for without its slash: nginx's 301 to it. The path's bytes escaped (the
/// request's own where they are not UTF-8, as on disk), so a name that is not ASCII has its
/// Location too; the arguments kept, any byte a header may not carry escaped.
fn slash(uri: &str, args: Option<&str>, norm0: &str, norm_bytes: &[u8]) -> Response<Body> {
    let mut to = crate::uri::encode(&on_disk(uri, norm0, norm_bytes));
    to.push('/');
    if let Some(a) = args.filter(|a| !a.is_empty()) {
        to.push('?');
        for &c in a.as_bytes() {
            if c.is_ascii_graphic() {
                to.push(c as char);
            } else {
                to.push_str(&format!("%{c:02X}"));
            }
        }
    }
    let mut r = own(StatusCode::MOVED_PERMANENTLY);
    if let Ok(l) = HeaderValue::from_str(&to) {
        r.headers_mut().insert(header::LOCATION, l);
    }
    r
}

/// Two Host headers: which one names the site is anybody's guess between hops (RFC 9112: 400),
/// on any port.
fn two_hosts<B>(req: &Request<B>, c: &Conn) -> Option<Response<Body>> {
    req.headers().get_all(header::HOST).iter().nth(1)?;
    crate::log::error("request", &format!("{}: client sent duplicate host header", c.peer.ip()));
    Some(own(StatusCode::BAD_REQUEST))
}

/// What the request comes to once nginx's part (scripts, locations, files, error pages) is done.
enum Act<'a> {
    Answer(Response<Body>),
    Close,
    File(std::path::PathBuf, &'a Proxy, Option<u16>, Option<&'a Vec<Encoding>>),
    Listing(std::path::PathBuf, String),
    Upstream(&'a Proxy, Option<&'a Vec<Encoding>>),
}

/// A location's own answer for an error status: nginx's page, its headers.
fn error_answer(code: u16, adds: &[(String, String)]) -> Response<Body> {
    let mut r = own(StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    add_plain(&mut r, adds);
    r
}

/// A request's answer; the places it holds in conn-limit zones are held until its body ends.
async fn serve<B: InBody>(compiled: &Compiled, site: &Site, c: &Conn, req: Request<B>, https: bool, host: String) -> Result<Response<Body>, BoxError> {
    let mut slots = Vec::new();
    let r = serve_in(compiled, site, c, req, https, host, &mut slots).await;
    if slots.is_empty() {
        return r;
    }
    r.map(|resp| resp.map(|b| crate::body::hold(b, slots)))
}

/// nginx's preaccess phase: limit_conn, then limit_req, once a request; an empty key is not
/// limited. Err: the status the request is refused with.
async fn limit(px: &Proxy, env: &mut crate::script::Env<'_>, ip: IpAddr, slots: &mut Vec<crate::limits::ConnSlot>) -> Result<(), u16> {
    for l in &px.limit_conn {
        let k = env.render(&l.key);
        if k.is_empty() {
            continue;
        }
        let z = crate::limits::conn_zone(&l.zone);
        match z.take(&k, l.max) {
            Some(slot) => {
                crate::limits::count(&z.counts, &crate::limits::Verdict::Pass, false);
                slots.push(slot);
            }
            None => {
                crate::limits::count(&z.counts, &crate::limits::Verdict::Reject, l.dry_run);
                if !l.dry_run {
                    crate::log::error("limit_conn", &format!("limiting connections by zone \"{}\", client: {ip}", l.zone));
                    return Err(l.status);
                }
            }
        }
    }
    for l in &px.limit_req {
        let k = env.render(&l.key);
        if k.is_empty() {
            continue;
        }
        let z = crate::limits::req_zone(&l.zone);
        let v = z.check(&k, l.rate, l.burst, l.delay);
        crate::limits::count(&z.counts, &v, l.dry_run);
        match v {
            crate::limits::Verdict::Reject if !l.dry_run => {
                crate::log::error("limit_req", &format!("limiting requests by zone \"{}\", client: {ip}", l.zone));
                return Err(l.status);
            }
            crate::limits::Verdict::Delay(d) if !l.dry_run => tokio::time::sleep(d).await,
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn serve_in<B: InBody>(compiled: &Compiled, site: &Site, c: &Conn, mut req: Request<B>, https: bool, host: String, slots: &mut Vec<crate::limits::ConnSlot>) -> Result<Response<Body>, BoxError> {
    // A site that asks for client certificates answers only on a connection whose handshake was
    // its own (its name in SNI): else a client could shake hands as another site of the port,
    // where no certificate is asked, and name this one in Host (or :authority, or over HTTP/3 or
    // plain HTTP, where none is asked either). 421, as nginx and Caddy: the client reconnects.
    if site.client_auth.is_some() {
        let m = crate::tls::MTLS.load();
        let same = match (m.get(Some(&host)), m.get(c.sni.as_deref())) {
            (Some(a), Some(b)) => Arc::ptr_eq(&a, &b),
            _ => false,
        };
        if !same || c.client_cert.is_none() {
            crate::log::error("client certificate", &format!("{}: host \"{host}\" asked on a connection for \"{}\"", c.peer.ip(), c.sni.as_deref().unwrap_or("")));
            return Ok(own(StatusCode::MISDIRECTED_REQUEST));
        }
    }
    // ssl_verify_client on: no certificate, or one that failed its check: nginx's 400.
    if let Some(cc) = c.client_cert.as_deref().filter(|cc| cc.mode == Some(crate::config::ClientMode::Required) && cc.verify != "SUCCESS") {
        let what = if cc.verify == "NONE" { "No required SSL certificate was sent" } else { "The SSL certificate error" };
        crate::log::error("client certificate", &format!("{}: {}", c.peer.ip(), cc.verify));
        let mut r = Response::new(crate::body::full(format!("<html>\r\n<head><title>400 {what}</title></head>\r\n<body>\r\n<center><h1>400 Bad Request</h1></center>\r\n<center>{what}</center>\r\n</body>\r\n</html>\r\n")));
        *r.status_mut() = StatusCode::BAD_REQUEST;
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        return Ok(r);
    }
    let mut client = SocketAddr::new(client_ip(&req, c, &compiled.cfg), c.peer.port());
    // client-ip-from: believed from a trusted peer only (`trust`, or this machine, and not a
    // client a local hop's PROXY header names), else anyone could name any address and step
    // around allow/deny, geo and the limits.
    if let Some(h) = site.client_from.as_ref().filter(|_| c.trusted || c.local_peer) {
        if let Some(ip) = req.headers().get(h.as_str()).and_then(|v| v.to_str().ok()).and_then(|v| crate::config::real_ip(v, &compiled.cfg.front.trusted)) {
            client = SocketAddr::new(canon(ip), client.port());
        }
    }
    let orig_host = req.uri().authority().map(|a| a.as_str().to_string()).or_else(|| req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string)).unwrap_or_else(|| host.clone());
    // X-Forwarded-For: the chain a trusted proxy sent with its own address, else the client alone.
    let xff = match (c.trusted, req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok())) {
        (true, Some(prev)) => format!("{prev}, {}", canon(c.peer.ip())),
        _ => client.ip().to_string(),
    };
    let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    let path0 = req.uri().path().to_string();
    let args0 = req.uri().query().map(str::to_string);
    // The path nginx would match locations with (%XX decoded, `//`, `.`, `..` resolved): routes,
    // $uri, files and access rules see this one, so they cannot be stepped around. Its bytes go
    // to the backend where a location's prefix is swapped.
    let Some(norm_bytes) = crate::uri::normalized(&path0) else {
        crate::log::error("uri", &format!("client sent invalid request path: \"{path0}\""));
        return Ok(own(StatusCode::BAD_REQUEST));
    };
    let norm0 = crate::uri::text(&norm_bytes);
    let server_name = site.hosts.first().map(String::as_str).unwrap_or("");

    // nginx's part: the server's script, the location, its script, access, files, error pages.
    let mut key = None;
    let mut set = Vec::new();
    let mut adds_vars = Vec::new();
    let mut subs: Vec<(String, String)> = Vec::new();
    let mut gw_params: Vec<(String, String)> = Vec::new();
    // proxy_cache: the rule, the key, bypassed, not to be kept.
    let mut cache_req: Option<(Arc<crate::cache::Rule>, crate::cache::Key, bool, bool)> = None;
    type Mirror<'p> = (&'p Proxy, String, Vec<(String, String)>);
    let mut mirror_reqs: Vec<Mirror> = Vec::new();
    let mut up_pq = pq.clone();
    let act = {
        let v = Vars { headers: req.headers(), client, host: &host, http_host: &orig_host, server_name, request_uri: &pq, method: req.method().as_str(), local: c.local, proxy_host: String::new(), sni: c.sni.as_deref(), https, version: req.version(), cc: c.client_cert.as_deref() };
        let defs = compiled.cfg.defs.clone();
        let method = req.method().clone();
        let headers = req.headers();
        let mut env = crate::script::Env::new(&defs, &v, norm0.clone(), args0.clone());
        if let Some(re) = site.re_hosts.iter().find(|r| r.is_match(&host)) {
            if let Some(cap) = re.captures(&host) {
                env.captures(re, &cap);
            }
        }
        let mut answer: Option<crate::config::Respond> = match env.run(&site.script) {
            crate::script::Outcome::Answer(r) => Some(r),
            _ => None,
        };
        let mut named: Option<String> = None;
        let mut internal = false;
        let mut error_used = false;
        let mut status_as: Option<u16> = None;
        let mut limited = false;
        let mut steps = 0;
        let mut found: Option<(&Proxy, Option<&Vec<Encoding>>)> = None;
        let act: Act = 'look: loop {
            steps += 1;
            if steps > 10 {
                crate::log::error("rewrite", &format!("rewrite or internal redirection cycle while processing \"{}\"", env.uri));
                break Act::Answer(own(StatusCode::INTERNAL_SERVER_ERROR));
            }
            // The location: by its name, else by the URI.
            let (px, enc) = match named.take() {
                Some(n) => (site.named.iter().find(|(x, _)| *x == n).map(|(_, p)| p), site.routes.encode.as_ref()),
                None => route(&site.routes, None, &method, &env.uri, headers),
            };
            let Some(px) = px else {
                break Act::Answer(own(if nginx() { StatusCode::NOT_FOUND } else { StatusCode::OK }));
            };
            found = Some((px, enc));
            // What went wrong, and the error page it may go to.
            let mut err: Option<u16> = None;
            if px.internal && !internal {
                err = Some(404);
            }
            if err.is_none() {
                if let Some(re) = &px.loc_re {
                    let u = env.uri.clone();
                    if let Some(cap) = re.captures(&u) {
                        env.captures(re, &cap);
                    }
                }
                if let Some(g) = &px.gateway {
                    let (sn, pi) = g.script(&env.uri);
                    env.user.insert("fastcgi_script_name".into(), sn);
                    env.user.insert("fastcgi_path_info".into(), pi);
                }
                if answer.is_none() {
                    match env.run(&px.script) {
                        crate::script::Outcome::Again => {
                            internal = false;
                            continue 'look;
                        }
                        crate::script::Outcome::Answer(r) => answer = Some(r),
                        _ => {}
                    }
                }
            }
            // The limits (preaccess): after the rewrites, before access and the content; not for an
            // answer of a script (nginx's return is the rewrite phase's), nor for 444.
            if err.is_none() && answer.is_none() && !limited && (!px.limit_conn.is_empty() || !px.limit_req.is_empty()) && !px.respond.as_ref().is_some_and(|r| r.code == 444) {
                limited = true;
                match limit(px, &mut env, client.ip(), slots).await {
                    Ok(()) => {}
                    Err(444) => break Act::Close,
                    Err(code) => err = Some(code),
                }
            }
            let ip = client.ip();
            let denied = |rules: &[(bool, Option<crate::config::Net>)]| rules.iter().find(|(_, n)| n.is_none_or(|n| n.contains(ip))).is_some_and(|(allow, _)| !allow);
            if err.is_none() {
                if let Some((methods, rules)) = &px.limit_except {
                    if !methods.iter().any(|m| m == method.as_str()) && denied(rules) {
                        err = Some(403);
                    }
                }
            }
            if err.is_none() && denied(&px.access) {
                crate::log::error("access", &format!("access forbidden by rule, client: {ip}"));
                err = Some(403);
            }
            if err.is_none() {
                if let Some(a) = &px.auth {
                    let v = a.check(headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()), ip).await;
                    if v == crate::auth::Verdict::Throttled {
                        crate::log::error("auth", &format!("too many failed logins, client: {ip}"));
                        break Act::Answer(own(StatusCode::TOO_MANY_REQUESTS));
                    }
                    if v == crate::auth::Verdict::Busy {
                        crate::log::error("auth", &format!("too many logins waiting, client: {ip}"));
                        break Act::Answer(own(StatusCode::SERVICE_UNAVAILABLE));
                    }
                    if v != crate::auth::Verdict::Good {
                        let mut r = own(StatusCode::UNAUTHORIZED);
                        if let Ok(h) = HeaderValue::from_str(&format!("Basic realm=\"{}\"", a.realm)) {
                            r.headers_mut().insert(header::WWW_AUTHENTICATE, h);
                        }
                        break Act::Answer(r);
                    }
                }
            }
            if let Some(max) = px.max_body.filter(|m| err.is_none() && *m > 0) {
                let len = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                if len > max {
                    crate::log::error("body", &format!("client intended to send too large body: {len} bytes"));
                    err = Some(413);
                }
            }
            // The content: an answer, files, an upstream.
            let rs = answer.take().or_else(|| px.respond.clone());
            if err.is_none() {
                if let Some(r) = rs {
                    if r.code == 444 {
                        break Act::Close;
                    }
                    if r.code >= 400 && r.text.is_empty() {
                        err = Some(r.code);
                    } else {
                        let text = env.render(&r.text);
                        let rendered = crate::config::Respond { code: status_as.unwrap_or(r.code), text };
                        let mut resp = respond(&rendered, &v)?;
                        let adds: Vec<(String, String)> = px.add_headers.iter().map(|(k, t)| (k.clone(), env.render(t))).collect();
                        add_plain(&mut resp, &adds);
                        break Act::Answer(resp);
                    }
                }
            }
            if err.is_none() {
                if let Some(f) = &px.files {
                    // root and alias with variables (captures of a regex location).
                    let mut f = f.clone();
                    f.root = f.root.map(|r| env.render(&r));
                    f.alias = f.alias.map(|a| env.render(&a));
                    env.user.insert("document_root".into(), f.root.clone().unwrap_or_default());
                    env.user.insert("realpath_root".into(), f.root.clone().unwrap_or_default());
                    env.user.insert("\u{0}root".into(), f.root.clone().or(f.alias.clone()).unwrap_or_default());
                    if let Some(g) = &px.gateway {
                        let (sn, pi) = g.script(&env.uri);
                        env.user.insert("fastcgi_script_name".into(), sn);
                        env.user.insert("fastcgi_path_info".into(), pi);
                    }
                    if !f.try_files.is_empty() {
                        let (last, tries) = f.try_files.split_last().unwrap_or((&f.try_files[0], &[]));
                        let mut hit = None;
                        for t in tries {
                            let t = env.render(t);
                            let dir = t.ends_with('/');
                            let found = f.locate(on_disk(t.trim_end_matches('/'), &norm0, &norm_bytes));
                            if let Some(path) = found {
                                let ok = std::fs::metadata(&path).is_ok_and(|m| if dir { m.is_dir() } else { m.is_file() });
                                if ok {
                                    hit = Some((t, path, dir));
                                    break;
                                }
                            }
                        }
                        match hit {
                            Some((t, path, false)) => {
                                env.uri = t;
                                if px.gateway.is_some() {
                                    break Act::Upstream(px, enc);
                                }
                                break Act::File(path, px, status_as, enc);
                            }
                            Some(_) if px.gateway.is_some() => break Act::Upstream(px, enc),
                            Some((t, _, true)) => {
                                // A directory: asked for without its slash, nginx sends there.
                                if !env.uri.ends_with('/') {
                                    break Act::Answer(slash(&env.uri, env.args.as_deref(), &norm0, &norm_bytes));
                                }
                                // Its index: nginx's index module goes there anew (its location may differ).
                                env.uri = t;
                                match f.find(on_disk(&env.uri, &norm0, &norm_bytes)) {
                                    crate::files::Found::File(p) => {
                                        if let Some(n) = p.file_name().map(|n| n.to_string_lossy().into_owned()) {
                                            env.uri = format!("{}{n}", env.uri);
                                            internal = true;
                                            continue 'look;
                                        }
                                        break Act::File(p, px, status_as, enc);
                                    }
                                    crate::files::Found::Dir(d) if f.autoindex => break Act::Listing(d, env.uri.clone()),
                                    _ => err = Some(403),
                                }
                            }
                            None => {
                                let last = env.render(last);
                                if let Some(code) = last.strip_prefix('=') {
                                    err = Some(code.parse().unwrap_or(404));
                                } else if last.starts_with('@') {
                                    named = Some(last);
                                    internal = true;
                                    continue 'look;
                                } else {
                                    let (u, a) = match last.split_once('?') {
                                        Some((u, a)) => (u.to_string(), Some(a.to_string())),
                                        None => (last, env.args.clone()),
                                    };
                                    env.uri = u;
                                    env.args = a;
                                    internal = true;
                                    continue 'look;
                                }
                            }
                        }
                    } else if px.upstreams.is_empty() && px.gateway.is_none() {
                        match f.find(on_disk(&env.uri, &norm0, &norm_bytes)) {
                            // A directory's index: nginx's index module goes there anew.
                            crate::files::Found::File(p) if env.uri.ends_with('/') && p.file_name().is_some() => {
                                env.uri = format!("{}{}", env.uri, p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
                                internal = true;
                                continue 'look;
                            }
                            crate::files::Found::File(p) => break Act::File(p, px, status_as, enc),
                            crate::files::Found::Dir(d) if f.autoindex => break Act::Listing(d, env.uri.clone()),
                            crate::files::Found::Dir(_) => err = Some(403),
                            crate::files::Found::Slash => break Act::Answer(slash(&env.uri, env.args.as_deref(), &norm0, &norm_bytes)),
                            crate::files::Found::Missing => {
                                if nginx() {
                                    crate::log::error("open", &format!("\"{}\" failed (2: No such file or directory)", f.locate(on_disk(&env.uri, &norm0, &norm_bytes)).map(|p| p.display().to_string()).unwrap_or_default()));
                                }
                                err = Some(404);
                            }
                        }
                    }
                }
            }
            if let Some(code) = err {
                // error_page: once, to another URI or a named location (=code: that status).
                if !error_used {
                    if let Some((_, to_code, target)) = px.error_pages.iter().find(|(codes, _, _)| codes.contains(&code)) {
                        error_used = true;
                        internal = true;
                        status_as = match to_code {
                            Some(0) => None,
                            Some(c) => Some(*c),
                            None => Some(code),
                        };
                        let target = env.render(target);
                        if target.starts_with('@') {
                            named = Some(target);
                        } else if target.starts_with("http://") || target.starts_with("https://") {
                            let mut r = own(StatusCode::FOUND);
                            if let Ok(l) = HeaderValue::from_str(&target) {
                                r.headers_mut().insert(header::LOCATION, l);
                            }
                            break Act::Answer(r);
                        } else {
                            let (u, a) = match target.split_once('?') {
                                Some((u, a)) => (u.to_string(), Some(a.to_string())),
                                None => (target, None),
                            };
                            env.uri = u;
                            env.args = a;
                        }
                        continue 'look;
                    }
                }
                let adds: Vec<(String, String)> = px.add_headers.iter().map(|(k, t)| (k.clone(), env.render(t))).collect();
                break Act::Answer(error_answer(code, &adds));
            }
            if px.upstreams.is_empty() && px.gateway.is_none() {
                break Act::Answer(own(if nginx() { StatusCode::NOT_FOUND } else { StatusCode::OK }));
            }
            break Act::Upstream(px, enc);
        };
        // auth_request: a subrequest decides before the content (files or a server).
        let act = match (&act, found) {
            (Act::Upstream(..) | Act::File(..) | Act::Listing(..), Some((px, _))) if px.auth_request.is_some() => {
                let au = px.auth_request.clone().unwrap_or_default();
                let au = env.render(&au);
                let ap: Option<&Proxy> = route(&site.routes, None, &method, &au, headers).0.filter(|p| !p.upstreams.is_empty());
                match ap {
                    None => {
                        crate::log::error("auth_request", &format!("{au}: no location with a server"));
                        Act::Answer(own(StatusCode::INTERNAL_SERVER_ERROR))
                    }
                    Some(ap) => {
                        let set: Vec<(String, String)> = ap.set_headers.iter().map(|(k, t)| (k.to_ascii_lowercase(), env.render(t))).collect();
                        let got = sub_request(ap, &method, headers, &au, &set, client, c.local).await;
                        match got {
                            Ok(r) if r.status().is_success() => {
                                // auth_request_set: $upstream_http_NAME from the answer, then the rest.
                                for (var, t) in &px.auth_request_set {
                                    let mut t = t.clone();
                                    for (k, v) in r.headers() {
                                        let n = format!("$upstream_http_{}", k.as_str().replace('-', "_"));
                                        t = t.replace(&n, v.to_str().unwrap_or(""));
                                    }
                                    t = t.replace("$upstream_status", r.status().as_str());
                                    let val = env.render(&t);
                                    env.user.insert(var.clone(), val);
                                }
                                act
                            }
                            Ok(r) if matches!(r.status().as_u16(), 401 | 403) => {
                                let mut out = own(r.status());
                                if let Some(w) = r.headers().get(header::WWW_AUTHENTICATE) {
                                    out.headers_mut().insert(header::WWW_AUTHENTICATE, w.clone());
                                }
                                Act::Answer(out)
                            }
                            Ok(r) => {
                                crate::log::error("auth_request", &format!("auth request unexpected status: {}", r.status().as_u16()));
                                Act::Answer(own(StatusCode::INTERNAL_SERVER_ERROR))
                            }
                            Err(e) => {
                                crate::log::error("auth_request", &e);
                                Act::Answer(own(StatusCode::INTERNAL_SERVER_ERROR))
                            }
                        }
                    }
                }
            }
            _ => act,
        };
        // mirror: copies to send once the request goes on.
        if let (Act::Upstream(..) | Act::File(..) | Act::Listing(..), Some((px, _))) = (&act, found) {
            for m in &px.mirrors {
                let m = env.render(m);
                if let Some(mp) = route(&site.routes, None, &method, &m, headers).0.filter(|p| !p.upstreams.is_empty()) {
                    let set = mp.set_headers.iter().map(|(k, t)| (k.to_ascii_lowercase(), env.render(t))).collect();
                    let args = env.args.as_deref().filter(|a| !a.is_empty()).map(|a| format!("?{a}")).unwrap_or_default();
                    mirror_reqs.push((mp, format!("{m}{args}"), set));
                }
            }
            subs = px.sub_filters.iter().map(|(a, b)| (a.clone(), env.render(b))).collect();
        }
        // A gateway's variables, from the URI as it is now.
        if let Act::Upstream(proxy, _) = &act {
            if let Some(g) = &proxy.gateway {
                let (sn, pi) = g.script(&env.uri);
                env.user.insert("fastcgi_script_name".into(), sn);
                env.user.insert("fastcgi_path_info".into(), pi);
                if !env.user.contains_key("document_root") {
                    let root = proxy.files.as_ref().and_then(|f| f.root.clone()).map(|r| env.render(&r)).unwrap_or_default();
                    env.user.insert("document_root".into(), root.clone());
                    env.user.insert("realpath_root".into(), root);
                }
                let (u, a) = (env.uri.clone(), env.args.clone());
                env.user.insert("document_uri".into(), u.clone());
                env.user.insert("uri".into(), u);
                env.user.insert("query_string".into(), a.clone().unwrap_or_default());
                env.user.insert("args".into(), a.unwrap_or_default());
                gw_params = g.params.iter().filter_map(|(k, t, if_set)| {
                    let v = env.render(t);
                    (!(*if_set && v.is_empty())).then(|| (k.clone(), v))
                }).collect();
            }
        }
        // The proxy's values, rendered while the request's headers are whole.
        if let Act::Upstream(proxy, _) = &act {
            let lb = &proxy.lb;
            let ph = lb.proxy_host.clone().or_else(|| proxy.upstreams.first().map(proxy_host)).unwrap_or_default();
            let pport = ph.rsplit_once(':').map(|(_, p)| p.to_string()).unwrap_or_else(|| "80".into());
            let with_ph = |t: &str| t.replace("${proxy_host}", &ph).replace("$proxy_host", &ph).replace("${proxy_port}", &pport).replace("$proxy_port", &pport);
            if let crate::config::Method::Hash { key: k, .. } = &lb.method {
                key = Some(env.render(k));
            }
            // $upstream_cache_status: known once the cache is looked in.
            env.user.insert("upstream_cache_status".into(), UCS.into());
            if let Some(rule) = proxy.cache.as_ref().filter(|r| r.methods.iter().any(|m| m == method.as_str())) {
                let k = env.render(&with_ph(&rule.key));
                let mut bypass = false;
                for t in &rule.bypass {
                    let v = env.render(t);
                    bypass |= !v.is_empty() && v != "0";
                }
                // A request with a login gets an answer for that login: kept for nobody else
                // (RFC 9111 3.5).
                let mut no_cache = headers.contains_key(header::AUTHORIZATION);
                for t in &rule.no_cache {
                    let v = env.render(t);
                    no_cache |= !v.is_empty() && v != "0";
                }
                cache_req = Some((rule.clone(), crate::cache::Key::new(k, headers), bypass, no_cache));
            }
            set = proxy.set_headers.iter().map(|(k, t)| (k.to_ascii_lowercase(), env.render(&with_ph(t)))).collect();
            adds_vars = proxy.add_headers.iter().map(|(k, t)| (k.clone(), env.render(t))).collect();
            // The URI: a rewritten one goes whole; else the location's prefix swapped.
            let changed = env.uri != norm0 || env.args != args0;
            let args = env.args.as_deref().filter(|a| !a.is_empty()).map(|a| format!("?{a}")).unwrap_or_default();
            up_pq = match &proxy.rewrite {
                Some((from, to)) if from.is_empty() && !changed => format!("{to}{args}"),
                // A location's prefix swapped: on the normalized path, as nginx does, its bytes
                // as they came (env.uri is norm_bytes as text here).
                Some((from, to)) if !changed => match norm_bytes.strip_prefix(from.as_bytes()) {
                    Some(rest) => format!("{to}{}{args}", crate::uri::encode(rest)),
                    None => pq.clone(),
                },
                _ if changed => format!("{}{args}", crate::uri::encode(env.uri.as_bytes())),
                _ => pq.clone(),
            };
        } else if let (Act::File(..) | Act::Listing(..), Some((px, _))) = (&act, found) {
            adds_vars = px.add_headers.iter().map(|(k, t)| (k.clone(), env.render(t))).collect();
        }
        act
    };
    let (proxy, enc) = match act {
        Act::Answer(r) => return Ok(r),
        Act::Close => return Err("444: the connection is closed".into()),
        Act::Listing(dir, uri) => {
            let mut r = crate::files::listing(&dir, &uri, req.method()).await;
            add_plain(&mut r, &adds_vars);
            return Ok(r);
        }
        Act::File(path, px, status_as, fenc) => {
            let f = px.files.clone().unwrap_or_default();
            let mut r = crate::files::serve(&path, req.method(), req.headers(), &f).await;
            if let Some(code) = status_as.and_then(|c| StatusCode::from_u16(c).ok()) {
                *r.status_mut() = code;
            }
            if let Some(v) = server_name_header() {
                r.headers_mut().insert(header::SERVER, v);
            }
            let enc_ok = r.status() == StatusCode::OK;
            add_plain(&mut r, &adds_vars);
            let enc = fenc.and_then(|e| crate::encode::pick(req.headers(), e)).filter(|_| enc_ok && req.method() != http::Method::HEAD);
            if let Some(e) = enc {
                if crate::encode::wanted(&r) {
                    r = crate::encode::apply(r, e).await;
                }
            }
            return Ok(r);
        }
        Act::Upstream(p, e) => (p, e),
    };
    // The mirrors: a request without a body copied (one with a body is not mirrored).
    if hyper::body::Body::is_end_stream(req.body()) {
        for (mp, uri, set) in mirror_reqs {
            let (mp, method, headers) = (mp.clone(), req.method().clone(), req.headers().clone());
            let local = c.local;
            tokio::spawn(async move {
                if let Err(e) = sub_request(&mp, &method, &headers, &uri, &set, client, local).await {
                    crate::log::error("mirror", &e);
                }
            });
        }
    }
    if let Some(g) = proxy.gateway.clone() {
        cache_status(&mut adds_vars, "");
        let headers = req.headers().clone();
        let body = req.into_body().map_err(Into::into).boxed();
        // Held in memory whole: never more than max-body, or 16 MB with none set (`max-body 0`
        // is no limit, as said).
        let cap = proxy.max_body.unwrap_or(crate::cgi::DEFAULT_MAX_BODY);
        let mut r = match crate::cgi::call(&g, std::mem::take(&mut gw_params), &headers, body, cap).await {
            Ok(r) => r,
            Err(e) => {
                crate::log::error("gateway", &e);
                return Ok(own(StatusCode::BAD_GATEWAY));
            }
        };
        for h in &proxy.hide_headers {
            r.headers_mut().remove(h.as_str());
        }
        if !subs.is_empty() {
            r = sub_filter(r, std::mem::take(&mut subs), proxy.sub_filter_once, proxy.sub_filter_types.clone()).await;
        }
        if let Some(v) = server_name_header() {
            r.headers_mut().insert(header::SERVER, v);
        }
        if let Some(e) = enc.and_then(|e| crate::encode::pick(&headers, e)) {
            if crate::encode::wanted(&r) {
                r = crate::encode::apply(r, e).await;
            }
        }
        add_plain(&mut r, &adds_vars);
        return Ok(r);
    }
    // The cache: a fresh answer goes back from it; a stale one is kept for when the server fails.
    let mut stale = None;
    let mut ucs = "";
    if let Some((rule, k, bypass, _)) = &cache_req {
        if *bypass {
            ucs = "BYPASS";
        } else {
            match crate::cache::look(rule, k).await {
                crate::cache::Look::Fresh(r) => {
                    cache_status(&mut adds_vars, "HIT");
                    return Ok(cached(r, proxy, &mut subs, enc.and_then(|e| crate::encode::pick(req.headers(), e)), &adds_vars).await);
                }
                crate::cache::Look::Stale(r) => {
                    ucs = "EXPIRED";
                    stale = Some(r);
                }
                crate::cache::Look::Miss => ucs = "MISS",
            }
        }
    }
    let stale_adds = {
        let mut a = adds_vars.clone();
        cache_status(&mut a, "STALE");
        a
    };
    cache_status(&mut adds_vars, ucs);
    let stale_enc = enc.and_then(|e| crate::encode::pick(req.headers(), e));
    let lb = &proxy.lb;
    let pq = up_pq;
    let Some(group) = proxy.group.clone().filter(|_| !proxy.upstreams.is_empty()) else {
        return Ok(own(StatusCode::OK));
    };

    let sticky = lb.sticky.as_ref().and_then(|s| crate::balance::cookie(req.headers(), &s.cookie)).map(str::to_string);
    let enc = enc.and_then(|e| crate::encode::pick(req.headers(), e)).filter(|_| req.method() != http::Method::HEAD);
    let kinds_h1 = proxy.upstreams.iter().all(|u| matches!(u.kind, UpstreamKind::H1 | UpstreamKind::H1Tls));
    let upgrade = is_upgrade(&req) && kinds_h1;
    let client_side = if upgrade { Some(hyper::upgrade::on(&mut req)) } else { None };

    let (mut parts, body) = req.into_parts();
    // max-body for every framing (chunked, HTTP/2, HTTP/3), not only a Content-Length: a body
    // that goes past it ends the request, and the client gets 413.
    let too_big = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let body = crate::body::limit(body.map_err(Into::into).boxed(), proxy.max_body.unwrap_or(0), too_big.clone());
    // A request with no body can be sent again as it is (to the next server after a bad answer).
    let resend = if hyper::body::Body::is_end_stream(&body) { Some((parts.method.clone(), parts.headers.clone())) } else { None };
    strip_hop(&mut parts.headers, upgrade);
    // sub_filter needs the body as text: no compression from the server.
    if !subs.is_empty() {
        parts.headers.remove(header::ACCEPT_ENCODING);
    }
    if upgrade {
        parts.headers.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    }
    // X-Forwarded-*: argentum.conf's `forwarded` (on unless it says off).
    if compiled.cfg.forwarded {
        if let Ok(v) = HeaderValue::from_str(&xff) {
            parts.headers.insert("x-forwarded-for", v);
        }
        parts.headers.insert("x-forwarded-proto", HeaderValue::from_static(if https { "https" } else { "http" }));
        if let Ok(v) = HeaderValue::from_str(&orig_host) {
            parts.headers.insert("x-forwarded-host", v);
        }
    }
    // The config's headers (nginx's proxy_set_header): an empty value takes the header away.
    let mut up_host = orig_host.clone();
    for (k, v) in &set {
        match k.as_str() {
            "connection" | "upgrade" => {}
            "host" => {
                if !v.is_empty() {
                    up_host = v.clone();
                }
            }
            "x-forwarded-for" if v.is_empty() => {}
            _ => {
                let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else { continue };
                match HeaderValue::from_str(v) {
                    Ok(val) if !v.is_empty() => {
                        parts.headers.insert(name, val);
                    }
                    _ => {
                        parts.headers.remove(name);
                    }
                }
            }
        }
    }
    let resend = resend.map(|(m, _)| (m, parts.headers.clone()));
    let body = crate::body::coalesce(body, crate::body::COALESCE);
    let mut out = Some(Request::from_parts(parts, body));

    let peers_n = group.peers.load().len() as u32;
    let tries = if lb.tries == 0 { peers_n.max(1) } else { lb.tries };
    let started = tokio::time::Instant::now();
    let queue_until = lb.queue.map(|(_, t)| started + t);
    let mut tried: Vec<u32> = Vec::new();
    let got: Result<Response<Body>, BoxError> = async { loop {
        let pick = group.pick(&crate::balance::PickCtx { client: client.ip(), key: key.as_deref(), sticky: sticky.as_deref(), tried: &tried });
        let lease = match pick {
            crate::balance::Pick::Got(l) => l,
            crate::balance::Pick::Busy => {
                let Some((size, _)) = lb.queue else {
                    return Ok(own(StatusCode::SERVICE_UNAVAILABLE));
                };
                if group.queued.load(Ordering::Relaxed) as usize >= size {
                    group.queue_overflows.fetch_add(1, Ordering::Relaxed);
                    return Ok(own(StatusCode::SERVICE_UNAVAILABLE));
                }
                group.queued.fetch_add(1, Ordering::Relaxed);
                let freed = group.wait_free(queue_until.unwrap_or(started)).await;
                group.queued.fetch_sub(1, Ordering::Relaxed);
                if !freed && tokio::time::Instant::now() >= queue_until.unwrap_or(started) {
                    group.queue_timeouts.fetch_add(1, Ordering::Relaxed);
                    return Ok(own(StatusCode::SERVICE_UNAVAILABLE));
                }
                continue;
            }
            crate::balance::Pick::None => {
                if tried.is_empty() {
                    crate::log::error("no live upstreams", &format!("no live upstreams while connecting to upstream \"{}\"", group.name));
                }
                return Ok(own(StatusCode::BAD_GATEWAY));
            }
        };
        tried.push(lease.peer.id);
        let up = &lease.peer.up;
        let Some(mut req) = out.take() else { return Ok(own(StatusCode::BAD_GATEWAY)) };
        shape(&mut req, up, &up_host, &pq);

        if let Some(client_side) = client_side {
            let mut r = tunnel(lease, std::mem::take(slots), req, client_side, client, c.local, c.sni.as_deref()).await;
            add_plain(&mut r, &adds_vars);
            return Ok(r);
        }
        let h2 = matches!(up.kind, UpstreamKind::H2c | UpstreamKind::H2Tls);
        let sent = if h2 { crate::upstream::send_h2(up, req, client, c.local).await } else { crate::upstream::send_h1(up, req, client, c.local).await };
        let more = (tried.len() as u32) < tries && (lb.try_timeout.is_zero() || started.elapsed() < lb.try_timeout);
        let mut resp = match sent {
            Ok(r) => r,
            Err(e) => {
                if too_big.load(Ordering::Relaxed) || crate::body::too_large(e.err.as_ref()) {
                    crate::log::error("body", &format!("client intended to send too large body: more than {} bytes", proxy.max_body.unwrap_or(0)));
                    return Ok(own(StatusCode::PAYLOAD_TOO_LARGE));
                }
                lease.failed();
                crate::log::error("upstream", &e.err.to_string());
                // Never sent (no connection): to the next server, body and all.
                match e.req {
                    Some(r) if more => {
                        out = Some(*r);
                        continue;
                    }
                    _ => return Ok(own(StatusCode::BAD_GATEWAY)),
                }
            }
        };
        let status = resp.status().as_u16();
        lease.answered(status);
        if lb.retry_status.contains(&status) {
            lease.failed();
            if let (true, Some((m, h))) = (more, &resend) {
                let mut r = Request::new(empty());
                *r.method_mut() = m.clone();
                *r.headers_mut() = h.clone();
                out = Some(r);
                continue;
            }
        }
        let ver = resp.version();
        strip_hop(resp.headers_mut(), false);
        passed_on(resp.headers_mut(), ver);
        if let Some((rule, k, _, false)) = &cache_req {
            if let Some(t) = crate::cache::ttl(rule, status, resp.headers()) {
                resp = crate::cache::store(rule, k, t, resp);
            }
        }
        for h in &proxy.hide_headers {
            resp.headers_mut().remove(h.as_str());
        }
        if !subs.is_empty() {
            resp = sub_filter(resp, std::mem::take(&mut subs), proxy.sub_filter_once, proxy.sub_filter_types.clone()).await;
        }
        if let (Some(s), false) = (&lb.sticky, lease.by_cookie) {
            if let Ok(v) = HeaderValue::from_str(&crate::balance::set_cookie(s, &lease.peer.route)) {
                resp.headers_mut().append(header::SET_COOKIE, v);
            }
        }
        if let Some(e) = enc {
            if crate::encode::wanted(&resp) {
                resp = crate::encode::apply(resp, e).await;
            }
        }
        add_plain(&mut resp, &adds_vars);
        // The server counts this request in flight until its answer is read through.
        return Ok(resp.map(|b| crate::body::hold(b, lease)));
    } }.await;
    // proxy_cache_use_stale: the stale answer when the server failed as the rule names.
    if let (Some(r), Some((rule, ..))) = (stale, &cache_req) {
        let code = got.as_ref().map(|r| r.status().as_u16()).unwrap_or(502);
        let failed = rule.use_stale.iter().any(|u| match u.as_str() {
            "error" => matches!(code, 502),
            "timeout" => matches!(code, 504),
            "updating" => false,
            h => h.strip_prefix("http_").and_then(|c| c.parse::<u16>().ok()) == Some(code),
        }) || got.is_err();
        if failed && !rule.use_stale.is_empty() {
            return Ok(cached(r, proxy, &mut subs, stale_enc, &stale_adds).await);
        }
    }
    got
}

/// The value $upstream_cache_status stands for in the headers to add (none: they go).
const UCS: &str = "\u{1}ucs\u{1}";

fn cache_status(adds: &mut Vec<(String, String)>, s: &str) {
    for a in adds.iter_mut() {
        if a.1.contains(UCS) {
            a.1 = a.1.replace(UCS, s);
        }
    }
    adds.retain(|a| !a.1.is_empty());
}

/// An answer from the cache, made as one from the server would be.
async fn cached(mut r: Response<Body>, proxy: &Proxy, subs: &mut Vec<(String, String)>, enc: Option<Encoding>, adds: &[(String, String)]) -> Response<Body> {
    for h in &proxy.hide_headers {
        r.headers_mut().remove(h.as_str());
    }
    if !subs.is_empty() {
        r = sub_filter(r, std::mem::take(subs), proxy.sub_filter_once, proxy.sub_filter_types.clone()).await;
    }
    if let Some(e) = enc {
        if crate::encode::wanted(&r) {
            r = crate::encode::apply(r, e).await;
        }
    }
    add_plain(&mut r, adds);
    r
}

/// A subrequest (auth_request, mirror): the client's headers without a body, to the first
/// server of a location that answers.
async fn sub_request(px: &Proxy, method: &http::Method, headers: &HeaderMap, uri: &str, set: &[(String, String)], client: SocketAddr, local: SocketAddr) -> Result<Response<Body>, String> {
    let pq = match &px.rewrite {
        Some((from, to)) if from.is_empty() => to.clone(),
        Some((from, to)) => match uri.strip_prefix(from.as_str()) {
            Some(rest) => format!("{to}{rest}"),
            None => uri.to_string(),
        },
        None => uri.to_string(),
    };
    let mut last = String::from("no server");
    let ups: Vec<&crate::config::Upstream> = px.upstreams.iter().filter(|u| !u.opts.down).collect();
    for up in ups {
        let mut h = headers.clone();
        strip_hop(&mut h, false);
        for n in [header::CONTENT_LENGTH, header::TRANSFER_ENCODING, header::CONTENT_TYPE] {
            h.remove(n);
        }
        let mut up_host = up.addr.clone();
        for (k, v) in set {
            if k == "host" {
                if !v.is_empty() {
                    up_host = v.clone();
                }
                continue;
            }
            let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else { continue };
            match HeaderValue::from_str(v) {
                Ok(val) if !v.is_empty() => {
                    h.insert(name, val);
                }
                _ => {
                    h.remove(name);
                }
            }
        }
        let mut req = Request::new(empty());
        *req.method_mut() = method.clone();
        *req.headers_mut() = h;
        shape(&mut req, up, &up_host, &pq);
        let h2 = matches!(up.kind, UpstreamKind::H2c | UpstreamKind::H2Tls);
        let sent = tokio::time::timeout(std::time::Duration::from_secs(60), async { if h2 { crate::upstream::send_h2(up, req, client, local).await } else { crate::upstream::send_h1(up, req, client, local).await } }).await;
        match sent {
            Ok(Ok(r)) => {
                // The answer is read through and dropped: the connection goes back to the pool.
                let (parts, body) = r.into_parts();
                let _ = body.collect().await;
                return Ok(Response::from_parts(parts, empty()));
            }
            Ok(Err(e)) => last = format!("{}: {}", up.addr, e.err),
            Err(_) => last = format!("{}: timed out", up.addr),
        }
    }
    Err(last)
}

/// nginx's sub_filter: the body of a text answer with its strings replaced.
fn sub_filter(resp: Response<Body>, subs: Vec<(String, String)>, once: bool, types: Vec<String>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Body>> + Send>> {
    Box::pin(sub_filter_owned(resp, subs, once, types))
}

async fn sub_filter_owned(resp: Response<Body>, subs: Vec<(String, String)>, once: bool, types: Vec<String>) -> Response<Body> {
    let ct = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let typed = types.iter().any(|t| t == "*" || t.eq_ignore_ascii_case(&ct));
    if !typed || resp.headers().contains_key(header::CONTENT_ENCODING) || resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    // Read whole, up to 32 MiB; a bigger page passes on as it is read.
    let mut body = body;
    let mut got = Vec::new();
    while let Some(f) = body.frame().await {
        let Ok(f) = f else { return Response::from_parts(parts, empty()) };
        if let Ok(d) = f.into_data() {
            got.extend_from_slice(&d);
            if got.len() > 32 << 20 {
                parts.headers.remove(header::CONTENT_LENGTH);
                return Response::from_parts(parts, Then { head: Some(bytes::Bytes::from(got)), rest: body }.boxed());
            }
        }
    }
    let mut text = String::from_utf8_lossy(&got).into_owned();
    for (a, b) in &subs {
        if a.is_empty() {
            continue;
        }
        // nginx compares case-insensitively.
        let lower = text.to_lowercase();
        let al = a.to_lowercase();
        if lower.len() != text.len() {
            text = if once { text.replacen(a.as_str(), b, 1) } else { text.replace(a.as_str(), b) };
            continue;
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        while let Some(i) = lower[at..].find(&al) {
            out.push_str(&text[at..at + i]);
            out.push_str(b);
            at += i + al.len();
            if once {
                break;
            }
        }
        out.push_str(&text[at..]);
        text = out;
    }
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::ETAG);
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    // A text page has no trailers worth keeping.
    Response::from_parts(parts, http_body_util::Full::new(bytes::Bytes::from(text)).map_err(|e| match e {}).boxed())
}

/// What was read already, then the rest of the body.
struct Then {
    head: Option<bytes::Bytes>,
    rest: Body,
}

impl hyper::body::Body for Then {
    type Data = bytes::Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, BoxError>>> {
        if let Some(h) = self.head.take() {
            return std::task::Poll::Ready(Some(Ok(http_body::Frame::data(h))));
        }
        std::pin::Pin::new(&mut self.rest).poll_frame(cx)
    }
}

/// A request made right for its server: HTTP/2 with an absolute URI and no Host, HTTP/1.1 with
/// the path and the Host.
fn shape(req: &mut Request<Body>, up: &crate::config::Upstream, up_host: &str, pq: &str) {
    if matches!(up.kind, UpstreamKind::H2c | UpstreamKind::H2Tls) {
        let scheme = if up.kind == UpstreamKind::H2Tls { "https" } else { "http" };
        *req.uri_mut() = Uri::try_from(format!("{scheme}://{up_host}{pq}")).unwrap_or_else(|_| Uri::from_static("/"));
        *req.version_mut() = Version::HTTP_2;
        req.headers_mut().remove(header::HOST);
    } else {
        *req.uri_mut() = Uri::try_from(pq).unwrap_or_else(|_| Uri::from_static("/"));
        *req.version_mut() = Version::HTTP_11;
        if let Ok(v) = HeaderValue::from_str(up_host) {
            req.headers_mut().insert(header::HOST, v);
        }
    }
}

fn add_plain(resp: &mut Response<Body>, adds: &[(String, String)]) {
    for (k, v) in adds {
        if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
            resp.headers_mut().append(k, v);
        }
    }
}

/// What a proxied answer carries of the proxy: Caddy's Via, or nginx's own Server.
fn passed_on(h: &mut HeaderMap, v: Version) {
    match look() {
        Look::Caddy => add_via(h, v),
        Look::Nginx => {
            h.insert(header::SERVER, HeaderValue::from_static("nginx"));
        }
        // HAProxy passes the answer as it is.
        Look::Haproxy | Look::None | Look::Argentum => {}
    }
}

/// Via, as Caddy adds it to what it passes on: "1.1 Caddy", "2.0 Caddy".
fn add_via(h: &mut HeaderMap, v: Version) {
    let me = match v {
        Version::HTTP_2 => "2.0 Caddy",
        Version::HTTP_10 => "1.0 Caddy",
        _ => "1.1 Caddy",
    };
    let val = match h.get(header::VIA).and_then(|x| x.to_str().ok()) {
        Some(prev) => format!("{prev}, {me}"),
        None => me.to_string(),
    };
    if let Ok(v) = HeaderValue::from_str(&val) {
        h.insert(header::VIA, v);
    }
}

/// An upgrade (WebSocket): the upstream answers 101, then both sides are joined as raw streams.
async fn tunnel(lease: crate::balance::Lease, slots: Vec<crate::limits::ConnSlot>, req: Request<Body>, client_side: hyper::upgrade::OnUpgrade, client: SocketAddr, local: SocketAddr, sni: Option<&str>) -> Response<Body> {
    let mut resp = match crate::upstream::send_upgrade(&lease.peer.up, req, client, local).await {
        Ok(r) => r,
        Err(e) => {
            lease.failed();
            crate::log::error("upstream", &e.to_string());
            return own(StatusCode::BAD_GATEWAY);
        }
    };
    lease.answered(resp.status().as_u16());
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let ver = resp.version();
        let mut r = resp.map(|b| crate::body::hold(b.map_err(|e| Box::new(e) as BoxError).boxed(), (lease, slots)));
        strip_hop(r.headers_mut(), false);
        passed_on(r.headers_mut(), ver);
        return r;
    }
    let up_side = hyper::upgrade::on(&mut resp);
    let tunnel_buffer = crate::tuning::for_host(sni).tunnel_buffer;
    let current = Current::new();
    tokio::spawn(async move {
        // The server counts the tunnel in flight while it is open, and so do the limits and the
        // status.
        let _lease = (lease, slots, current);
        let (Ok(a), Ok(b)) = (client_side.await, up_side.await) else { return };
        let mut a = TokioIo::new(a);
        let mut b = TokioIo::new(b);
        let _ = crate::body::pipe(&mut a, &mut b, tunnel_buffer, crate::body::LINGER).await;
    });
    // The 101: the upstream's headers, the proxy's own name, no Via.
    let mut r = resp.map(|_| empty());
    if let Some(v) = server_name_header() {
        r.headers_mut().insert(header::SERVER, v);
    }
    r
}

/// Port 80: everything to https, as Caddy does (308), or as the nginx.conf's `return` says.
/// A plain HTTP port: its sites (nginx's servers without ssl), else the redirect to https.
pub async fn plain<B: InBody>(state: Arc<arc_swap::ArcSwap<Compiled>>, c: Arc<Conn>, req: Request<B>) -> Result<Response<Body>, BoxError> {
    if let Some(r) = two_hosts(&req, &c) {
        return Ok(r);
    }
    // Let's Encrypt's HTTP-01 for a certificate Argentum is issuing: before everything else.
    if req.uri().path().starts_with(crate::acme::CHALLENGE_PATH) {
        if let Some(answer) = crate::acme::http_answer(req.uri().path()) {
            let mut r = Response::new(crate::body::full(answer));
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            return Ok(r);
        }
    }
    let compiled = state.load_full();
    if !compiled.cfg.http_sites.is_empty() {
        let host = host_of(&req, &c);
        if let Some(site) = compiled.http_site(&host, c.local.port()) {
            REQUESTS.fetch_add(1, Ordering::Relaxed);
            let current = Current::new();
            return serve(&compiled, site, &c, req, false, host).await.map(|r| current.until_sent(r));
        }
    }
    redirect(state, req).await
}

pub async fn redirect<B>(state: Arc<arc_swap::ArcSwap<Compiled>>, req: Request<B>) -> Result<Response<Body>, BoxError> {
    let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(|h| h.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(h).to_ascii_lowercase());
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let compiled = state.load();
    if let Some(r) = &compiled.cfg.redirect {
        let host = host.unwrap_or_default();
        let raw = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
        let local = SocketAddr::from(([0, 0, 0, 0], 80));
        let v = Vars { headers: req.headers(), client: local, host: &host, http_host: raw, server_name: &host, request_uri: &pq, method: req.method().as_str(), local, proxy_host: String::new(), sni: None, https: false, version: req.version(), cc: None };
        let mut resp = respond(r, &v)?;
        resp.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
        return Ok(resp);
    }
    let Some(host) = host.filter(|h| !h.is_empty()) else {
        return Ok(own(StatusCode::BAD_REQUEST));
    };
    let mut r = own(StatusCode::PERMANENT_REDIRECT);
    r.headers_mut().remove(header::CONTENT_LENGTH);
    if let Ok(v) = HeaderValue::from_str(&format!("https://{host}{pq}")) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    Ok(r)
}

#[cfg(test)]
mod mode_tests {
    use super::*;
    use crate::config::{Upstream, UpstreamKind};
    use crate::tuning::Mode;

    fn proxy(addrs: &[&str], tls: bool) -> Proxy {
        Proxy {
            upstreams: addrs.iter().map(|a| Upstream { kind: if tls { UpstreamKind::H2Tls } else { UpstreamKind::H2c }, addr: a.to_string(), sni: tls.then(|| "localhost".into()), insecure: false, proxy_protocol: 0, opts: Default::default() }).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn node_spares_local_xray_a_second_tls_check_and_retries() {
        let mut p = proxy(&["127.0.0.1:8443", "unix:/dev/shm/x.sock"], true);
        p.lb.tries = 4;
        p.lb.retry_status = vec![502];
        p.upstreams[0].opts.max_fails = 3;
        for_mode(Mode::Node, &mut p);
        assert!(p.upstreams.iter().all(|u| u.insecure && u.opts.max_fails == 0));
        assert_eq!(p.lb.tries, 1);
        assert!(p.lb.retry_status.is_empty());
        // A remote upstream is checked as the config says.
        let mut p = proxy(&["10.0.0.5:443"], true);
        for_mode(Mode::Node, &mut p);
        assert!(!p.upstreams[0].insecure);
        assert!(local("[::1]:80") && local("localhost:1") && local("host.docker.internal:8443") && !local("example.com:443"));
    }

    #[test]
    fn balancer_retries_and_checks_a_farm() {
        let mut p = proxy(&["10.0.0.1:80", "10.0.0.2:80"], false);
        for_mode(Mode::Balancer, &mut p);
        assert_eq!(p.lb.tries, 0);
        assert_eq!(p.lb.retry_status, vec![502, 503, 504]);
        assert!(p.lb.health.as_ref().unwrap().tcp_only);
        assert!(p.upstreams.iter().all(|u| u.opts.max_fails == 1));
        // The config's own check and retries are kept.
        let mut p = proxy(&["10.0.0.1:80", "10.0.0.2:80"], false);
        p.lb.tries = 2;
        p.lb.health = Some(crate::config::Health { uri: "/hc".into(), ..Default::default() });
        for_mode(Mode::Balancer, &mut p);
        assert_eq!(p.lb.tries, 2);
        assert_eq!(p.lb.health.unwrap().uri, "/hc");
        // One server: nothing to fail over to.
        let mut p = proxy(&["10.0.0.1:80"], false);
        for_mode(Mode::Balancer, &mut p);
        assert!(p.lb.health.is_none());
        assert_eq!(p.upstreams[0].opts.max_fails, 0);
    }

    #[test]
    fn site_passes_over_a_failed_server() {
        let mut p = proxy(&["10.0.0.1:80", "10.0.0.2:80"], false);
        for_mode(Mode::Site, &mut p);
        assert!(p.upstreams.iter().all(|u| u.opts.max_fails == 1 && u.opts.fail_timeout == std::time::Duration::from_secs(10)));
        assert!(p.lb.health.is_none());
    }
}
