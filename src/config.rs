//! Argentum's config as the proxy runs it: sites, routes, groups, sockets. argentum.conf
//! (src/argentum.rs) is read into it.

use std::time::Duration;
use std::fmt;

#[derive(Debug)]
pub struct Error {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line > 0 {
            write!(f, "line {}: {}", self.line, self.msg)
        } else {
            write!(f, "{}", self.msg)
        }
    }
}

impl std::error::Error for Error {}

// ---------------------------------------------------------------------------------------------
// The config.

#[derive(Debug, Clone, PartialEq)]
pub enum Encoding {
    Zstd,
    Gzip,
}

#[derive(Debug, Clone)]
pub enum Matcher {
    /// Any of the patterns (`*` anywhere: a glob).
    Path(Vec<String>),
    /// The header has a value that matches any of the patterns; no patterns: it is there.
    Header(String, Vec<String>),
    Method(Vec<String>),
    /// nginx's regex location (`~`, `~*`): its captures are $1... in what the location does.
    Regex(regex::Regex),
}

/// A named or inline matcher: all of its parts.
#[derive(Debug, Clone, Default)]
pub struct MatchSet {
    pub all: Vec<Matcher>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UpstreamKind {
    H1,
    H2c,
    H1Tls,
    H2Tls,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Upstream {
    pub kind: UpstreamKind,
    /// host:port
    pub addr: String,
    pub sni: Option<String>,
    pub insecure: bool,
    /// Send the PROXY protocol (1 or 2) before the request, naming the client.
    pub proxy_protocol: u8,
    /// How it takes part in its group: weight, failures, backup, limits.
    pub opts: PeerOpts,
}

impl Default for Upstream {
    fn default() -> Upstream {
        Upstream { kind: UpstreamKind::H1, addr: String::new(), sni: None, insecure: false, proxy_protocol: 0, opts: PeerOpts::default() }
    }
}

/// A server's place in its group (nginx's `server ... weight= max_fails= ...`, HAProxy's
/// `server ... weight maxconn backup slowstart`, Caddy's `max_fails`/`fail_duration`).
#[derive(Debug, Clone, PartialEq)]
pub struct PeerOpts {
    pub weight: u32,
    /// Failures within fail_timeout that make it unavailable for fail_timeout; 0: never.
    pub max_fails: u32,
    pub fail_timeout: Duration,
    /// Used only when no other is available.
    pub backup: bool,
    /// Marked down: never used.
    pub down: bool,
    /// Requests at once at most; 0: no limit.
    pub max_conns: u32,
    /// After it comes back, its weight grows from nothing to whole over this time.
    pub slow_start: Duration,
    /// Its name in sticky route cookies (nginx's `route=`); else made from its address.
    pub route: Option<String>,
}

impl Default for PeerOpts {
    fn default() -> PeerOpts {
        PeerOpts { weight: 1, max_fails: 0, fail_timeout: Duration::from_secs(10), backup: false, down: false, max_conns: 0, slow_start: Duration::ZERO, route: None }
    }
}

/// How a group picks a server.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Method {
    /// In turn, by weight (smooth weighted round robin, as nginx).
    #[default]
    RoundRobin,
    /// The fewest requests in flight for its weight.
    LeastConn,
    /// The fastest answers (average time to the response's headers) for the load.
    LeastTime,
    /// By the client's address (IPv4: its /24, as nginx).
    IpHash,
    /// By a key made of `$vars`; consistent: few keys move when servers come and go (ketama).
    Hash { key: String, consistent: bool },
    /// At random, by weight.
    Random,
    /// Two at random, the one with fewer requests in flight (nginx's `random two`).
    RandomTwo,
    /// The first available, in order (Caddy's `first`).
    First,
}

/// Sticky sessions: a cookie names the server a client was sent to, and it goes there again.
#[derive(Debug, Clone, PartialEq)]
pub struct Sticky {
    pub cookie: String,
    pub expires: Option<Duration>,
    pub path: String,
    pub domain: Option<String>,
    pub httponly: bool,
    pub secure: bool,
    pub samesite: Option<String>,
}

/// Active health checks: each server asked on its own, in the background.
#[derive(Debug, Clone, PartialEq)]
pub struct Health {
    pub uri: String,
    pub interval: Duration,
    pub timeout: Duration,
    /// Failed checks in a row that mark it unhealthy, passed ones that bring it back.
    pub fails: u32,
    pub passes: u32,
    /// Statuses that pass (inclusive ranges); empty: 200 to 399.
    pub status: Vec<(u16, u16)>,
    /// The body must contain this.
    pub body: Option<String>,
    /// Response headers that must be there (name, and a value it must contain; empty: any).
    pub headers: Vec<(String, String)>,
    /// Unhealthy until the first check passes (nginx's `mandatory`).
    pub mandatory: bool,
    /// The Host of the check; else the server's address.
    pub host: Option<String>,
    /// Checked on this port instead of the server's.
    pub port: Option<u16>,
    /// Only a connection, no HTTP (HAProxy's `check` with no option httpchk).
    pub tcp_only: bool,
}

impl Default for Health {
    fn default() -> Health {
        Health { uri: "/".into(), interval: Duration::from_secs(5), timeout: Duration::from_secs(5), fails: 1, passes: 1, status: Vec::new(), body: None, headers: Vec::new(), mandatory: false, host: None, port: None, tcp_only: false }
    }
}

/// A group's way of balancing, as one place for nginx's upstream block, Caddy's lb_* and health_*
/// and HAProxy's backend.
#[derive(Debug, Clone, PartialEq)]
pub struct Lb {
    /// The group's name in the status API (nginx's upstream name, HAProxy's backend); made up
    /// from the site and route when the config gives none.
    pub name: String,
    pub method: Method,
    pub sticky: Option<Sticky>,
    pub health: Option<Health>,
    /// When every server is at max_conns: wait in a queue of this many, this long at most.
    pub queue: Option<(usize, Duration)>,
    /// Servers tried for one request (the next after a failure to connect); 0: all of them.
    pub tries: u32,
    /// Give up trying others after this long; zero: no limit.
    pub try_timeout: Duration,
    /// $proxy_host: the group's name where the config names one (nginx's upstream block).
    pub proxy_host: Option<String>,
    /// Answers that count as a failure and send the request to the next server (nginx's
    /// proxy_next_upstream http_502 ...; Caddy's unhealthy_status), when it can be sent again.
    pub retry_status: Vec<u16>,
}

impl Default for Lb {
    fn default() -> Lb {
        Lb { name: String::new(), method: Method::RoundRobin, sticky: None, health: None, queue: None, tries: 1, try_timeout: Duration::ZERO, proxy_host: None, retry_status: Vec::new() }
    }
}

/// nginx's limit_req: a rate per key (leaky bucket) with a burst.
#[derive(Debug, Clone, PartialEq)]
pub struct LimitReq {
    pub zone: String,
    /// `$binary_remote_addr` and the like.
    pub key: String,
    /// Requests a second.
    pub rate: f64,
    pub burst: u32,
    /// The first this many of the burst pass at once (nginx's delay=); none: all (nodelay).
    pub delay: Option<u32>,
    pub status: u16,
    /// Count, but let everything through (nginx's limit_req_dry_run).
    pub dry_run: bool,
}

/// nginx's limit_conn: requests in flight per key.
#[derive(Debug, Clone, PartialEq)]
pub struct LimitConn {
    pub zone: String,
    pub key: String,
    pub max: u32,
    pub status: u16,
    pub dry_run: bool,
}

/// An answer of its own (nginx's `return`): a status and a text, or for 3xx where to.
#[derive(Debug, Clone)]
pub struct Respond {
    pub code: u16,
    /// The body, or the Location of a redirect; `$host` and the like filled in per request.
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct Proxy {
    pub matcher: Option<MatchSet>,
    pub upstreams: Vec<Upstream>,
    /// Answer this instead of proxying.
    pub respond: Option<Respond>,
    /// Request headers to set (nginx's proxy_set_header), values with `$vars`; empty: remove.
    pub set_headers: Vec<(String, String)>,
    /// Response headers to add (nginx's add_header).
    pub add_headers: Vec<(String, String)>,
    /// The path's prefix to swap (nginx's `proxy_pass http://b/new/` in `location /old/`).
    pub rewrite: Option<(String, String)>,
    /// How the upstreams are balanced, checked and kept.
    pub lb: Lb,
    pub limit_req: Vec<LimitReq>,
    pub limit_conn: Vec<LimitConn>,
    /// The group's live state, filled in when the config is put to work.
    pub group: Option<std::sync::Arc<crate::balance::Group>>,
    /// nginx's rewrite module in the location: set, if, rewrite, return, break, in order.
    pub script: Vec<crate::script::Op>,
    /// Files from disk (root/alias, index, try_files) when there is nothing to proxy to.
    pub files: Option<crate::files::Files>,
    /// allow/deny, in order: the first that matches the client decides; none: all may.
    pub access: Vec<(bool, Option<Net>)>,
    /// error_page: these statuses of its own answers go to another URI (or `=code` instead).
    pub error_pages: Vec<(Vec<u16>, Option<u16>, String)>,
    /// `internal`: only internal redirects (error_page, try_files, rewrite) reach it.
    pub internal: bool,
    /// Response headers to take away (proxy_hide_header, header -Name).
    pub hide_headers: Vec<String>,
    /// client_max_body_size: a bigger body is 413; 0: no limit. None, not set: no limit either,
    /// but a gateway's body, held in memory whole, stops at cgi::DEFAULT_MAX_BODY.
    pub max_body: Option<u64>,
    /// A regex location's regex: its captures are $1... in the location.
    pub loc_re: Option<regex::Regex>,
    /// limit_except: the methods let through, and allow/deny for the others.
    pub limit_except: Option<(Vec<String>, Access)>,
    /// HTTP Basic auth: the realm and the users (auth_basic, basic_auth).
    pub auth: Option<std::sync::Arc<crate::auth::Basic>>,
    /// nginx's auth_request: a subrequest to this URI decides (2xx goes on, 401/403 answer);
    /// auth_request_set: variables from its answer.
    pub auth_request: Option<String>,
    /// nginx's proxy_cache.
    pub cache: Option<std::sync::Arc<crate::cache::Rule>>,
    /// fastcgi_pass, uwsgi_pass, scgi_pass: the server and its variables.
    pub gateway: Option<std::sync::Arc<crate::cgi::Gateway>>,
    pub auth_request_set: Vec<(String, String)>,
    /// nginx's mirror: a copy of the request to these URIs, their answers dropped.
    pub mirrors: Vec<String>,
    /// nginx's sub_filter: text replaced in the answer's body (the types, once or all).
    pub sub_filters: Vec<(String, String)>,
    pub sub_filter_once: bool,
    pub sub_filter_types: Vec<String>,
}

/// Whose look the proxy has from outside: Caddy's headers and pages, or nginx's.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub enum Flavor {
    /// Argentum's own: `Server: Argentum`, no Via, empty pages of its own.
    #[default]
    Argentum,
    Caddy,
    Nginx,
    Haproxy,
    /// No Server, no Via, empty pages.
    None,
}

#[derive(Debug, Clone)]
pub struct Handle {
    pub matcher: Option<MatchSet>,
    pub routes: Routes,
}

/// What a site or a `handle` block does: `handle` blocks first (the first that matches runs),
/// then `reverse_proxy` (those with a matcher before the one without), else an empty 200.
#[derive(Debug, Clone, Default)]
pub struct Routes {
    pub encode: Option<Vec<Encoding>>,
    pub handles: Vec<Handle>,
    pub proxies: Vec<Proxy>,
}

#[derive(Debug, Clone, Default)]
pub struct Site {
    /// Host names, `*.example.com` for a wildcard, "" for any.
    pub hosts: Vec<String>,
    pub cert: Option<(String, String)>,
    pub routes: Routes,
    /// nginx's rewrite module in the server, run before a location is looked for.
    pub script: Vec<crate::script::Op>,
    /// Named locations (`location @name`): try_files and error_page go to them.
    pub named: Vec<(String, Proxy)>,
    /// server_name regexes (`~^(?<sub>.+)\.example\.com$`): their captures are variables.
    pub re_hosts: Vec<regex::Regex>,
    /// The plain HTTP ports it is served on (http_sites).
    pub http_ports: Vec<u16>,
    /// The client's address from this header's first address, whoever sent it (HAProxy's
    /// `http-request set-src req.hdr_ip(X-Forwarded-For,1)`).
    pub client_from: Option<String>,
    /// Client certificates (nginx's ssl_verify_client).
    pub client_auth: Option<ClientAuth>,
    /// A certificate Argentum issues and renews itself (`tls letsencrypt`, `tls cloudflare`):
    /// `cert` names its files.
    pub acme: Option<Acme>,
}

/// How a certificate of Argentum's own is proven to Let's Encrypt.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AcmeHow {
    /// HTTP-01: a file at http://NAME/.well-known/acme-challenge/ on port 80. No wildcards.
    Http,
    /// DNS-01: a TXT record made through Cloudflare's API (its token in the .env file).
    /// Wildcards too.
    Cloudflare,
}

/// A certificate Argentum issues: for these names, kept in this directory (fullchain.pem,
/// privkey.pem).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Acme {
    pub how: AcmeHow,
    pub names: Vec<String>,
    pub dir: String,
}

/// Client certificates: the CAs they are checked against, and whether one is needed.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientAuth {
    pub ca: Option<String>,
    pub mode: ClientMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMode {
    /// on: without a good certificate, 400.
    Required,
    /// optional: asked for, the request goes on; $ssl_client_verify says how it went.
    Optional,
    /// optional_no_ca: as optional, a certificate no CA signed taken too.
    OptionalNoCa,
}

/// allow and deny rules, in order: allow (true) or deny, a network (none: all).
pub type Access = Vec<(bool, Option<Net>)>;

/// A network: an address and a prefix length.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Net {
    pub addr: std::net::IpAddr,
    pub bits: u8,
}

impl Net {
    pub fn parse(s: &str) -> Option<Net> {
        let (a, b) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: std::net::IpAddr = a.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match b {
            Some(b) => b.parse().ok().filter(|b| *b <= max)?,
            None => max,
        };
        Some(Net { addr, bits })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        let ip = canon(ip);
        match (canon(self.addr), ip) {
            (std::net::IpAddr::V4(n), std::net::IpAddr::V4(a)) => {
                let m = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits) };
                u32::from(n) & m == u32::from(a) & m
            }
            (std::net::IpAddr::V6(n), std::net::IpAddr::V6(a)) => {
                let m = if self.bits == 0 { 0 } else { u128::MAX << (128 - self.bits) };
                u128::from(n) & m == u128::from(a) & m
            }
            _ => false,
        }
    }
}

/// An IPv4 address mapped into IPv6 is the IPv4 address.
pub fn canon(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// A CDN or balancer in front, as it is set up in front of a node: the PROXY protocol before every
/// connection (from the networks allowed), and the headers that name the client (from the
/// networks trusted).
#[derive(Debug, Clone, Default)]
pub struct Front {
    /// Take the PROXY protocol from these networks; none: from any (Caddy's default once on).
    pub proxy_protocol: Option<Vec<Net>>,
    /// Wait this long for the PROXY header, ms.
    pub proxy_timeout_ms: u64,
    pub trusted: Vec<Net>,
    pub client_ip_headers: Vec<String>,
}

/// A Unix socket the sites listen on (nginx's `listen unix:...`, Caddy's `bind unix//...`), TLS
/// as on the ports (src/unix.rs).
#[derive(Debug, Clone, PartialEq)]
pub struct UnixListen {
    /// The file, or `@name` / `@@name` for an abstract socket.
    pub path: String,
    /// The file's mode; none for an abstract one.
    pub mode: Option<u32>,
    /// `proxy-protocol`: a connection without the header is closed without a word. Without the
    /// mark, or with `proxy-protocol optional`, the header is taken if it is there.
    pub proxy_required: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub h1: bool,
    pub h2: bool,
    pub front: Front,
    pub sites: Vec<Site>,
    pub flavor: Flavor,
    /// X-Forwarded-For, -Proto and -Host to the upstreams (argentum.conf's `forwarded`).
    pub forwarded: bool,
    /// The ports the config names; the command line's win.
    pub https_port: Option<u16>,
    /// More TLS ports, the sites the same (nginx's servers on several `listen ... ssl`).
    pub https_more: Vec<u16>,
    /// TLS ports listened on 127.0.0.1 alone (nginx's `listen 127.0.0.1:5000 ssl`).
    pub https_local_ports: Vec<u16>,
    /// The ports that take a PROXY header (nginx's `listen ... proxy_protocol`); none: every port
    /// of the front's proxy_protocol, the header optional there.
    pub pp_ports: Vec<u16>,
    /// Those of pp_ports where a connection may come without the header (`proxy-protocol
    /// optional`); on the others it is closed without a word.
    pub pp_optional: Vec<u16>,
    /// HTTP/3 (QUIC) on these UDP ports, 127.0.0.1 alone if true (nginx's `listen ... quic`,
    /// Caddy's `protocols h3`).
    pub quic_ports: Vec<(u16, bool)>,
    /// 0: no plain HTTP port.
    pub http_port: Option<u16>,
    /// The plain HTTP port is on 127.0.0.1 alone (`listen 127.0.0.1:4000 http`).
    pub http_local: bool,
    /// What port 80 answers; none: Caddy's 308 to https.
    pub redirect: Option<Respond>,
    /// Unix sockets the sites listen on.
    pub unix_listens: Vec<UnixListen>,
    /// The sites listen on Unix sockets or QUIC ports only: 443 stays free on TCP (for Xray's
    /// REALITY in front, which falls back to the socket). A TLS port, where one is needed at all
    /// (`to self`), is the proxy's own, on 127.0.0.1.
    pub https_local: bool,
    /// Sockets passed on as they are that the config itself names (HAProxy's mode tcp).
    pub streams: Vec<crate::sockets::Socket>,
    /// Sites served on the plain HTTP port as they are (not only a redirect): nginx's servers
    /// with `listen 80` and locations of their own (the ACME challenge, a site over HTTP).
    pub http_sites: Vec<Site>,
    /// The http block's map and geo variables.
    pub defs: crate::script::Shared,
    /// Plain HTTP ports besides the main one, and whether each is on 127.0.0.1 only.
    pub http_listens: Vec<(u16, bool)>,
    /// nginx's `types`: a file's extension to its type.
    pub types: std::collections::HashMap<String, String>,
    /// nginx's proxy_cache_path zones.
    pub caches: Vec<crate::cache::ZoneConf>,
    /// The tables of `count`.
    pub counts: Vec<crate::counts::Limits>,
}

/// Several configs served at once (`format caddy nginx haproxy`): their sites, sockets and
/// settings put together. What cannot be shared is an error: one host in two configs, TLS on two
/// different ports, two different plain HTTP ports, one socket address taken twice.
pub fn merge(list: Vec<(String, Config)>) -> Result<Config, String> {
    let mut it = list.into_iter();
    let Some((first_name, mut out)) = it.next() else { return Err("no config".into()) };
    let mut owner: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for s in &out.sites {
        for h in &s.hosts {
            owner.insert(h.to_ascii_lowercase(), first_name.clone());
        }
    }
    let has_sites = |c: &Config| !c.sites.is_empty();
    let wants_80 = |c: &Config| c.http_port.is_none() && !c.sites.is_empty() && !c.https_local;
    let mut local = !has_sites(&out) || out.https_local;
    let mut any_sites = has_sites(&out);
    for (name, c) in it {
        local = local && (!has_sites(&c) || c.https_local);
        any_sites |= has_sites(&c);
        for s in &c.sites {
            for h in &s.hosts {
                let key = h.to_ascii_lowercase();
                if let Some(o) = owner.get(&key) {
                    let shown = if h.is_empty() { "any host (a site with no name)" } else { h.as_str() };
                    return Err(format!("{shown}: in both {o} and {name}"));
                }
                owner.insert(key, name.clone());
            }
        }
        // TLS ports: the first config's main one, the others served the same.
        match (out.https_port, c.https_port) {
            (Some(a), Some(b)) if a != b && !out.https_more.contains(&b) => out.https_more.push(b),
            (None, Some(b)) => out.https_port = Some(b),
            _ => {}
        }
        for p in c.https_local_ports.iter().copied() {
            if !out.https_local_ports.contains(&p) {
                out.https_local_ports.push(p);
            }
        }
        for p in c.https_more.iter().copied() {
            if Some(p) != out.https_port && !out.https_more.contains(&p) {
                out.https_more.push(p);
            }
        }
        for q in c.quic_ports.iter().copied() {
            if !out.quic_ports.iter().any(|x| x.0 == q.0) {
                out.quic_ports.push(q);
            }
        }
        for p in c.pp_ports.iter().copied() {
            if !out.pp_ports.contains(&p) {
                out.pp_ports.push(p);
            }
        }
        for p in c.pp_optional.iter().copied() {
            if !out.pp_optional.contains(&p) {
                out.pp_optional.push(p);
            }
        }
        // Plain ports of their own (nginx's servers without ssl, HAProxy's plain binds).
        for l in c.http_listens.iter().copied() {
            if out.http_listens.iter().any(|x| x.0 == l.0) {
                return Err(format!("plain HTTP port {} in two configs ({first_name}, {name})", l.0));
            }
            out.http_listens.push(l);
        }
        out.http_sites.extend(c.http_sites.iter().cloned());
        // nginx's map and geo, types: the configs' together.
        if !c.defs.maps.is_empty() || !c.defs.geos.is_empty() {
            let mut d = (*out.defs).clone();
            for (k, v) in c.defs.maps.iter() {
                d.maps.insert(k.clone(), v.clone());
            }
            for (k, v) in c.defs.geos.iter() {
                d.geos.insert(k.clone(), v.clone());
            }
            out.defs = std::sync::Arc::new(d);
        }
        for (k, v) in &c.types {
            out.types.entry(k.clone()).or_insert_with(|| v.clone());
        }
        for z in &c.caches {
            if !out.caches.iter().any(|x| x.name == z.name) {
                out.caches.push(z.clone());
            }
        }
        out.counts.extend(c.counts.iter().cloned());
        // Plain HTTP: 0 is none, unset is the default (80) for a config with sites on a port.
        if out.http_port.filter(|p| *p != 0).is_none() && c.http_port.filter(|p| *p != 0).is_some() {
            out.http_local = c.http_local;
        }
        out.http_port = match (out.http_port.filter(|p| *p != 0), c.http_port.filter(|p| *p != 0)) {
            (Some(x), Some(y)) if x != y => return Err(format!("plain HTTP on port {x} and {y}: Argentum serves one")),
            (Some(x), _) | (None, Some(x)) => Some(x),
            (None, None) if wants_80(&out) || wants_80(&c) => None,
            (None, None) => Some(0),
        };
        if out.redirect.is_none() {
            out.redirect = c.redirect;
        }
        out.h1 |= c.h1;
        out.forwarded |= c.forwarded;
        out.h2 |= c.h2;
        // PROXY protocol: from the networks any config takes it from; an empty list is "any".
        out.front.proxy_protocol = match (out.front.proxy_protocol.take(), c.front.proxy_protocol) {
            (None, None) => None,
            (Some(a), None) | (None, Some(a)) => Some(a),
            (Some(a), Some(b)) if a.is_empty() || b.is_empty() => Some(Vec::new()),
            (Some(mut a), Some(b)) => {
                a.extend(b);
                Some(a)
            }
        };
        out.front.proxy_timeout_ms = out.front.proxy_timeout_ms.max(c.front.proxy_timeout_ms);
        out.front.trusted.extend(c.front.trusted);
        for h in c.front.client_ip_headers {
            if !out.front.client_ip_headers.contains(&h) {
                out.front.client_ip_headers.push(h);
            }
        }
        for u in c.unix_listens {
            match out.unix_listens.iter().find(|x| x.path == u.path) {
                Some(x) if *x != u => return Err(format!("listen unix:{}: two different ones ({first_name}, {name})", u.path)),
                Some(_) => {}
                None => out.unix_listens.push(u),
            }
        }
        for st in c.streams {
            if out.streams.iter().any(|x| x.listen == st.listen) {
                return Err(format!("{:?}: taken in two configs", st.listen));
            }
            out.streams.push(st);
        }
        out.sites.extend(c.sites);
    }
    out.https_local = any_sites && local && out.https_port.is_none();
    Ok(out)
}

impl Config {
    /// Whether a connection to this port takes a PROXY header: none (`None`), one it may come
    /// without (`Some(false)`), or one it must have (`Some(true)`). `own`: the port the Unix
    /// sockets feed.
    pub fn proxy_protocol_at(&self, port: u16, own: u16) -> Option<bool> {
        self.front.proxy_protocol.as_ref()?;
        if self.pp_ports.is_empty() {
            return Some(false);
        }
        let at = |p: &u16| *p == port || (*p == 0 && port == own);
        self.pp_ports.iter().any(at).then(|| !self.pp_optional.iter().any(at))
    }
}

/// A Unix socket's address in any of the forms in use, as `unix:/path` or `unix:@name`:
/// `/dev/shm/x.socket,0666` (Xray's, with the mode it was made with), Caddy's `unix//path`,
/// nginx's `unix:/path` (or `unix:/path:` before a URI), `@name` and `@@name` (abstract, Xray).
pub fn unix_socket(s: &str) -> Option<String> {
    let p = s.strip_prefix("unix/").or_else(|| s.strip_prefix("unix:")).unwrap_or(s);
    if !(p.starts_with('/') || p.starts_with('@')) {
        return None;
    }
    let mut p = p.trim_end_matches(':');
    // Xray's ",0666": the mode it made the file with, nothing for a client to use.
    if let Some((path, mode)) = p.rsplit_once(',') {
        if (3..=4).contains(&mode.len()) && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            p = path;
        }
    }
    if p.len() < 2 {
        return None;
    }
    Some(format!("unix:{p}"))
}

// ---------------------------------------------------------------------------------------------
// Matching.

/// A glob of `*` (any run of characters) against s.
pub fn glob(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.as_bytes(), s.as_bytes());
    let (mut pi, mut si) = (0, 0);
    let (mut star, mut mark) = (usize::MAX, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// A path pattern as Caddy takes it: case-insensitive, `*` a glob.
pub fn path_match(pat: &str, path: &str) -> bool {
    if !pat.contains('*') {
        return pat.eq_ignore_ascii_case(path);
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        if !prefix.contains('*') {
            return path.len() >= prefix.len() && path.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes());
        }
    }
    glob(&pat.to_ascii_lowercase(), &path.to_ascii_lowercase())
}

impl MatchSet {
    pub fn matches(&self, method: &http::Method, path: &str, headers: &http::HeaderMap) -> bool {
        self.all.iter().all(|m| match m {
            Matcher::Path(pats) => pats.iter().any(|p| path_match(p, path)),
            Matcher::Method(ms) => ms.iter().any(|m| m == method.as_str()),
            Matcher::Regex(re) => re.is_match(path),
            Matcher::Header(name, pats) => {
                let mut vals = headers.get_all(name.as_str()).iter().peekable();
                if pats.is_empty() {
                    return vals.peek().is_some();
                }
                vals.any(|v| v.to_str().is_ok_and(|v| pats.iter().any(|p| glob(p, v))))
            }
        })
    }
}


/// Whether a peer may speak for its clients (X-Forwarded-For, client-ip-header): one of
/// `trust`'s networks.
pub fn trusts(nets: &[Net], ip: std::net::IpAddr) -> bool {
    let ip = canon(ip);
    nets.iter().any(|n| n.contains(ip))
}

/// Whether a PROXY header's sender vouches for the client it names: it is in `proxy-protocol`'s
/// networks, or it is this machine (a loopback peer: Xray, a site's Unix socket and a stream
/// relay reach the TLS port that way). On a port that takes the header from anyone (no networks)
/// whoever reaches it could name any address.
pub fn vouches(allow: &[Net], sender: std::net::IpAddr) -> bool {
    let sender = canon(sender);
    sender.is_loopback() || allow.iter().any(|n| n.contains(sender))
}

/// The address `trust` is matched against: a PROXY header's client when its sender vouches for
/// it (a CDN's address a balancer names is trusted), else the connection's own peer.
pub fn trust_peer(allow: &[Net], peer: std::net::IpAddr, named: Option<std::net::IpAddr>) -> std::net::IpAddr {
    match named {
        Some(c) if vouches(allow, peer) => canon(c),
        _ => canon(peer),
    }
}

/// Whether a connection is this machine's own, for `client-ip-from`: no PROXY header named a
/// client (none, LOCAL or UNKNOWN) and the peer is loopback. A client a header names is never
/// local, whatever address it is given: a local hop names clients from outside.
pub fn is_local(peer: std::net::IpAddr, named: Option<std::net::IpAddr>) -> bool {
    named.is_none() && canon(peer).is_loopback()
}

/// The client's address in a chain of them (X-Forwarded-For): from the right, the first that is
/// not a trusted proxy — the left ones are whatever the client wrote (nginx's real_ip_recursive).
pub fn real_ip(chain: &str, nets: &[Net]) -> Option<std::net::IpAddr> {
    let ips: Vec<std::net::IpAddr> = chain.split(',').filter_map(|s| s.trim().parse::<std::net::IpAddr>().ok()).map(canon).collect();
    ips.iter().rev().find(|ip| !ip.is_loopback() && !trusts(nets, **ip)).or(ips.first()).copied()
}

/// What a config allows that is likely not meant: said by `validate` and at start, not refused.
pub fn warnings(cfg: &Config) -> Vec<String> {
    let mut w = Vec::new();
    // A port on 127.0.0.1 alone (behind Xray, a local hop) is reached from this machine only.
    let local = |p: &u16| cfg.https_local_ports.contains(p) || (cfg.http_local && cfg.http_port == Some(*p));
    let open_pp = cfg.pp_ports.is_empty() || !cfg.pp_ports.iter().all(local);
    if open_pp && cfg.front.proxy_protocol.as_ref().is_some_and(|n| n.is_empty()) {
        w.push("proxy-protocol без списка сетей: заголовку PROXY верят от любого адреса, кто достучится до порта, тот назовёт любой адрес клиента (proxy-protocol 10.0.0.0/8)".to_string());
    }
    if cfg.front.trusted.is_empty() && (!cfg.front.client_ip_headers.is_empty()) {
        w.push("client-ip-header без trust: заголовок не читается ни от кого (trust <сети балансировщика>)".to_string());
    }
    for s in &cfg.sites {
        if s.client_from.is_some() && cfg.front.trusted.is_empty() {
            w.push(format!("{}: client-ip-from верит заголовку только от сетей trust и с loopback без PROXY-заголовка", s.hosts.first().map(String::as_str).unwrap_or("_")));
        }
    }
    w
}

#[cfg(test)]
mod trust_tests {
    use super::*;

    #[test]
    fn the_client_is_the_first_untrusted_from_the_right() {
        let nets = vec![Net::parse("10.0.0.0/8").unwrap()];
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        // What the client wrote on the left is not believed.
        assert_eq!(real_ip("10.6.6.6, 203.0.113.7", &nets), Some(ip("203.0.113.7")));
        assert_eq!(real_ip("1.1.1.1, 203.0.113.7, 10.0.0.2", &nets), Some(ip("203.0.113.7")));
        assert_eq!(real_ip("203.0.113.7", &nets), Some(ip("203.0.113.7")));
        assert_eq!(real_ip("10.0.0.3, 127.0.0.1", &nets), Some(ip("10.0.0.3")));
        assert_eq!(real_ip("junk", &nets), None);
        assert!(!trusts(&nets, ip("127.0.0.1")) && trusts(&nets, ip("10.1.2.3")) && !trusts(&nets, ip("8.8.8.8")));
    }

    #[test]
    fn trust_goes_by_the_peer_a_proxy_header_vouches_for() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let balancers = vec![Net::parse("10.0.0.0/8").unwrap()];
        // The audit's attack: a header from anyone on a port without networks names an address
        // of `trust`; the peer it came from is who counts.
        assert_eq!(trust_peer(&[], ip("198.51.100.9"), Some(ip("10.1.1.1"))), ip("198.51.100.9"));
        // A balancer of the networks: the CDN or client it names.
        assert_eq!(trust_peer(&balancers, ip("10.0.0.5"), Some(ip("203.0.113.7"))), ip("203.0.113.7"));
        assert_eq!(trust_peer(&balancers, ip("198.51.100.9"), Some(ip("10.1.1.1"))), ip("198.51.100.9"));
        // A local hop (Xray, a Unix socket): the client it names is no longer this machine.
        assert_eq!(trust_peer(&[], ip("127.0.0.1"), Some(ip("203.0.113.5"))), ip("203.0.113.5"));
        assert_eq!(trust_peer(&[], ip("::ffff:127.0.0.1"), Some(ip("::ffff:203.0.113.5"))), ip("203.0.113.5"));
        // No header (or LOCAL): the peer.
        assert_eq!(trust_peer(&balancers, ip("127.0.0.1"), None), ip("127.0.0.1"));
        // Local: only a loopback peer that no header named a client for. A header's loopback
        // address, from a balancer or a local hop, is not.
        assert!(is_local(ip("127.0.0.1"), None) && is_local(ip("::1"), None));
        assert!(!is_local(ip("10.0.0.5"), Some(ip("127.0.0.1"))));
        assert!(!is_local(ip("127.0.0.1"), Some(ip("127.0.0.1"))));
        assert!(!is_local(ip("127.0.0.1"), Some(ip("::ffff:127.0.0.1"))));
        assert!(!is_local(ip("198.51.100.9"), None));
    }
}
