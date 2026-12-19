//! `/etc/argentum/unix-sockets` (or `--sockets FILE`): sockets Argentum makes and passes
//! on as they are, byte for byte, as HAProxy's `mode tcp`. One socket a line; read again on
//! reload: sockets added open, sockets gone close (their connections run to their end).
//!
//!   # listen <where>                       to <where>...           [options]
//!   listen /dev/shm/upstream_v1.socket,0666  to 127.0.0.1:2001
//!   listen @@xray-in                        to unix:/run/xray.sock
//!   listen :2222                            to 10.0.0.2:22 10.0.0.3:22   proxy_protocol v2
//!   listen 127.0.0.1:9000                   to /dev/shm/app.sock         accept_proxy
//!
//! <where>: a TCP address (`:port`, `host:port`, `[::]:port`), a Unix socket (`/path`, with
//! `,0666` the mode to make it with, `unix:/path`, `unix//path`), or an abstract one (`@name`,
//! `@@name` padded as Xray makes it). Several `to`: taken in turn.
//! `to self`: into Argentum's own TLS port, as a site's `listen unix:` (nginx) or
//! `bind unix//` (Caddy) does. Those the main config names are written here on their own, in a
//! block Argentum keeps (between its BEGIN and END lines), and made with the rest.
//! Options: `proxy_protocol v1|v2` sends the client's address first; `accept_proxy` takes it
//! from a balancer in front (TCP only), believed from the config's `proxy-protocol from` and
//! this machine (ACCEPT_FROM); `mode 0660` for a Unix socket's file.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::task::JoinHandle;

use crate::config::unix_socket;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Addr {
    Tcp(String),
    /// A path, or `@name` / `@@name` for an abstract socket.
    Unix(String),
    /// Argentum's own TLS port.
    Own,
}

/// The port `self` is: Argentum's TLS port, set once it listens.
pub static OWN_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(443);

/// Whom `accept_proxy` believes a PROXY header from (config::vouches): the networks of the
/// config's `proxy-protocol from`, and this machine. From anyone else the header is read and
/// the connection's own address goes on: a relay to a port that trusts it (Argentum's own TLS
/// port trusts this machine) must not pass on an address it did not check.
pub static ACCEPT_FROM: std::sync::LazyLock<arc_swap::ArcSwap<Vec<crate::config::Net>>> = std::sync::LazyLock::new(Default::default);

/// Connections passed on now (the stop waits for them, up to stop_grace).
pub static OPEN: AtomicUsize = AtomicUsize::new(0);

struct Open;

impl Drop for Open {
    fn drop(&mut self) {
        OPEN.fetch_sub(1, Ordering::Relaxed);
    }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Addr::Tcp(a) => write!(f, "{a}"),
            Addr::Unix(p) => write!(f, "unix:{p}"),
            Addr::Own => write!(f, "self"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Socket {
    pub listen: Addr,
    /// The mode of a Unix socket's file.
    pub mode: Option<u32>,
    pub to: Vec<Addr>,
    pub proxy_protocol: u8,
    pub accept_proxy: bool,
    /// By the name the client's TLS hello asks for (HAProxy's `use_backend ... if { req.ssl_sni
    /// ... }`): read from the hello, not decrypted; the first route that matches wins, else `to`.
    pub sni: Vec<SniRoute>,
    /// The same client to the same target (HAProxy's `balance source`); else in turn.
    pub by_source: bool,
    /// Datagrams (nginx's `listen ... udp`): each client gets its own socket to the target,
    /// dropped after `udp_idle` seconds without a datagram either way.
    pub udp: bool,
}

/// How long a UDP client's flow lives with nothing passing (nginx's proxy_timeout, 10 min).
const UDP_IDLE: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SniRoute {
    /// Lower-case names; `*` a glob (`*.example.com`).
    pub names: Vec<String>,
    pub to: Vec<Addr>,
    pub proxy_protocol: u8,
}

/// A mode from `,0666` at the end of a path.
fn mode_of(s: &str) -> Option<u32> {
    let (_, m) = s.rsplit_once(',')?;
    if (3..=4).contains(&m.len()) && m.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        u32::from_str_radix(m, 8).ok()
    } else {
        None
    }
}

fn addr(s: &str) -> Result<Addr, String> {
    if s == "self" {
        return Ok(Addr::Own);
    }
    if let Some(u) = unix_socket(s) {
        return Ok(Addr::Unix(u.trim_start_matches("unix:").to_string()));
    }
    let t = if s.starts_with(':') { format!("0.0.0.0{s}") } else { s.to_string() };
    let ok = t.rsplit_once(':').is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    if !ok {
        return Err(format!("{s}: not a host:port or a socket path"));
    }
    Ok(Addr::Tcp(t))
}

/// Reads the file. Lines: `listen <where> to <where>... [options]`.
pub fn parse(text: &str) -> Result<Vec<Socket>, String> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bad = |m: &str| format!("unix-sockets:{}: {m}", n + 1);
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.first() != Some(&"listen") || w.len() < 4 {
            return Err(bad("listen <where> to <where>... [options]"));
        }
        let listen = addr(w[1]).map_err(|e| bad(&e))?;
        if listen == Addr::Own {
            return Err(bad("self is a place to pass to, not to listen on"));
        }
        let mut mode = mode_of(w[1]);
        if w[2] != "to" {
            return Err(bad("`to` after the listen address"));
        }
        let mut to = Vec::new();
        let mut i = 3;
        while i < w.len() && !matches!(w[i], "proxy_protocol" | "accept_proxy" | "mode") {
            to.push(addr(w[i]).map_err(|e| bad(&e))?);
            i += 1;
        }
        if to.is_empty() {
            return Err(bad("no address to pass to"));
        }
        let (mut proxy_protocol, mut accept_proxy) = (0, false);
        while i < w.len() {
            match w[i] {
                "proxy_protocol" => {
                    proxy_protocol = match w.get(i + 1) {
                        Some(&"v1") => 1,
                        Some(&"v2") => 2,
                        _ => return Err(bad("proxy_protocol v1 or v2")),
                    };
                    i += 2;
                }
                "accept_proxy" => {
                    accept_proxy = true;
                    i += 1;
                }
                "mode" => {
                    mode = Some(w.get(i + 1).and_then(|m| u32::from_str_radix(m, 8).ok()).ok_or_else(|| bad("mode 0666"))?);
                    i += 2;
                }
                other => return Err(bad(&format!("unknown option {other}"))),
            }
        }
        if accept_proxy && matches!(listen, Addr::Unix(_)) {
            return Err(bad("accept_proxy is for TCP sockets"));
        }
        if mode.is_some() && !matches!(&listen, Addr::Unix(p) if !p.starts_with('@')) {
            return Err(bad("a mode is for a Unix socket's file"));
        }
        if out.iter().any(|s: &Socket| s.listen == listen) {
            return Err(bad(&format!("{listen} is listened on twice")));
        }
        out.push(Socket { listen, mode, to, proxy_protocol, accept_proxy, sni: Vec::new(), by_source: false, udp: false });
    }
    Ok(out)
}

pub fn load(path: &str) -> Result<Vec<Socket>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

const BEGIN: &str = "# BEGIN Argentum: the Unix sockets the main config listens on (kept by Argentum)";
const END: &str = "# END Argentum";

/// The file's text with the block of the main config's sockets made anew: one `listen ... to
/// self` for each the file does not have by hand. None: the block is as it should be.
pub fn with_found(text: &str, found: &[crate::config::UnixListen]) -> Option<String> {
    let mut own = Vec::new();
    let mut inside = false;
    for l in text.lines() {
        if l.trim() == BEGIN {
            inside = true;
            continue;
        }
        if inside {
            if l.trim() == END {
                inside = false;
            }
            continue;
        }
        own.push(l);
    }
    let by_hand = parse(&own.join("\n")).unwrap_or_default();
    let mut block = Vec::new();
    for u in found {
        if by_hand.iter().any(|s| s.listen == Addr::Unix(u.path.clone())) {
            continue;
        }
        let mode = match u.mode {
            Some(m) if !u.path.starts_with('@') => format!(",{m:04o}"),
            _ => String::new(),
        };
        block.push(format!("listen {}{mode} to self", u.path));
    }
    while own.last().is_some_and(|l| l.trim().is_empty()) {
        own.pop();
    }
    let mut out = own.join("\n");
    if !block.is_empty() {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        out.push_str(BEGIN);
        out.push('\n');
        out.push_str(&block.join("\n"));
        out.push('\n');
        out.push_str(END);
    }
    if !out.is_empty() {
        out.push('\n');
    }
    if out == text {
        None
    } else {
        Some(out)
    }
}

/// The sockets to run: the file's, with the main config's own written into it (and taken
/// anyway if the file cannot be written, a read-only mount).
pub fn desired(path: &str, found: &[crate::config::UnixListen]) -> Result<Vec<Socket>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{path}: {e}")),
    };
    let text = match with_found(&text, found) {
        Some(new) => {
            let p = std::path::Path::new(path);
            if let Some(dir) = p.parent() {
                std::fs::create_dir_all(dir).ok();
            }
            if let Err(e) = std::fs::write(p, &new) {
                crate::log::error("sockets file", &format!("{path}: {e}: its sockets are made all the same"));
            } else {
                crate::log::info(&format!("{path}: the main config's Unix sockets written"));
            }
            new
        }
        None => text,
    };
    parse(&text)
}

// ---------------------------------------------------------------------------------------------
// Running them.

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// The sockets that run: each with its accept loop, closed when it leaves the file.
#[derive(Default)]
pub struct Running {
    live: HashMap<Socket, JoinHandle<()>>,
}

impl Running {
    /// Makes the running sockets the file's: opens the new, closes the gone. Errors (a port
    /// taken) are per socket: the others run.
    pub fn apply(&mut self, want: Vec<Socket>, rt: &tokio::runtime::Handle) -> Vec<String> {
        let mut errors = Vec::new();
        let keep: Vec<Socket> = want.clone();
        self.live.retain(|s, h| {
            let stays = keep.contains(s);
            if !stays {
                h.abort();
                if let Addr::Unix(p) = &s.listen {
                    if !p.starts_with('@') {
                        std::fs::remove_file(p).ok();
                    }
                }
            }
            stays
        });
        for s in want {
            if self.live.contains_key(&s) {
                continue;
            }
            let _g = rt.enter();
            if s.udp {
                match bind_udp(&s) {
                    Ok(u) => {
                        crate::log::info(&format!("socket udp {} to {}", s.listen, s.to.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")));
                        let s2 = s.clone();
                        self.live.insert(s, rt.spawn(serve_udp(u, Arc::new(s2))));
                    }
                    Err(e) => errors.push(format!("socket udp {}: {e}", s.listen)),
                }
                continue;
            }
            match bind(&s) {
                Ok(l) => {
                    crate::log::info(&format!("socket {} to {}", s.listen, s.to.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(" ")));
                    let s2 = s.clone();
                    self.live.insert(s, rt.spawn(serve(l, Arc::new(s2))));
                }
                Err(e) => errors.push(format!("socket {}: {e}", s.listen)),
            }
        }
        errors
    }

    pub fn close_all(&mut self, rt: &tokio::runtime::Handle) {
        self.apply(Vec::new(), rt);
    }
}

fn bind_udp(s: &Socket) -> std::io::Result<tokio::net::UdpSocket> {
    let Addr::Tcp(a) = &s.listen else { return Err(std::io::Error::other("UDP listens on an address and a port")) };
    let addr: SocketAddr = a.parse().or_else(|_| std::net::ToSocketAddrs::to_socket_addrs(a.as_str()).and_then(|mut i| i.next().ok_or_else(|| std::io::Error::other("no address"))))?;
    let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(sock.into())
}

/// UDP: a socket to the target per client; its answers go back from the listening socket.
async fn serve_udp(l: tokio::net::UdpSocket, s: Arc<Socket>) {
    let l = Arc::new(l);
    let flows: Arc<parking_lot::Mutex<HashMap<SocketAddr, Arc<tokio::net::UdpSocket>>>> = Default::default();
    let next = AtomicUsize::new(0);
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, peer) = match l.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(_) => continue,
        };
        let have = flows.lock().get(&peer).cloned();
        let up = match have {
            Some(u) => u,
            None => {
                let targets: Vec<SocketAddr> = s.to.iter().filter_map(|t| match t {
                    Addr::Tcp(a) => a.parse().ok().or_else(|| std::net::ToSocketAddrs::to_socket_addrs(a.as_str()).ok()?.next()),
                    _ => None,
                }).collect();
                if targets.is_empty() {
                    continue;
                }
                let i = if s.by_source {
                    use std::hash::{Hash, Hasher};
                    let mut h = std::collections::hash_map::DefaultHasher::new();
                    peer.ip().hash(&mut h);
                    h.finish() as usize
                } else {
                    next.fetch_add(1, Ordering::Relaxed)
                };
                let to = targets[i % targets.len()];
                let bind_to: SocketAddr = if to.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
                let Ok(u) = tokio::net::UdpSocket::bind(bind_to).await else { continue };
                if u.connect(to).await.is_err() {
                    continue;
                }
                let u = Arc::new(u);
                flows.lock().insert(peer, u.clone());
                // Answers back to the client until the flow goes quiet.
                let (l2, u2, flows2) = (l.clone(), u.clone(), flows.clone());
                tokio::spawn(async move {
                    let mut b = vec![0u8; 65536];
                    while let Ok(Ok(n)) = tokio::time::timeout(UDP_IDLE, u2.recv(&mut b)).await {
                        let _ = l2.send_to(&b[..n], peer).await;
                    }
                    flows2.lock().remove(&peer);
                });
                u
            }
        };
        let _ = up.send(&buf[..n]).await;
    }
}

enum Listener {
    Tcp(TcpListener),
    Unix(UnixListener),
}

fn bind(s: &Socket) -> std::io::Result<Listener> {
    match &s.listen {
        Addr::Own => Err(std::io::Error::other("self is not a place to listen on")),
        Addr::Tcp(a) => {
            let addr: SocketAddr = a.parse().or_else(|_| std::net::ToSocketAddrs::to_socket_addrs(a.as_str()).and_then(|mut i| i.next().ok_or_else(|| std::io::Error::other("no address"))))?;
            let sock = socket2::Socket::new(socket2::Domain::for_address(addr), socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
            sock.set_reuse_address(true)?;
            sock.set_nodelay(true)?;
            sock.bind(&addr.into())?;
            sock.listen(crate::tuning::get().listen_backlog)?;
            sock.set_nonblocking(true)?;
            Ok(Listener::Tcp(TcpListener::from_std(sock.into())?))
        }
        Addr::Unix(p) => {
            if let Some(name) = p.strip_prefix('@') {
                #[cfg(target_os = "linux")]
                {
                    use std::os::linux::net::SocketAddrExt;
                    let bytes = match name.strip_prefix('@') {
                        Some(n) => {
                            let mut b = n.as_bytes().to_vec();
                            b.resize(107, 0);
                            b
                        }
                        None => name.as_bytes().to_vec(),
                    };
                    let a = std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?;
                    let l = std::os::unix::net::UnixListener::bind_addr(&a)?;
                    l.set_nonblocking(true)?;
                    return Ok(Listener::Unix(UnixListener::from_std(l)?));
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = name;
                    return Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "abstract sockets are Linux's"));
                }
            }
            // A file left by a run before: a socket nobody answers on is taken over.
            if std::path::Path::new(p).exists() {
                if std::os::unix::net::UnixStream::connect(p).is_ok() {
                    return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "another program listens on it"));
                }
                std::fs::remove_file(p)?;
            }
            if let Some(dir) = std::path::Path::new(p).parent() {
                std::fs::create_dir_all(dir).ok();
            }
            let l = UnixListener::bind(p)?;
            if let Some(m) = s.mode {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m))?;
            }
            Ok(Listener::Unix(l))
        }
    }
}

/// A connection taken: its stream (or the raw TCP one, its PROXY header still to read), the
/// client (none for a Unix socket's: it has no address), the address it came to.
type Accepted = (Box<dyn Io>, Option<SocketAddr>, SocketAddr, Option<TcpStream>);

async fn serve(l: Listener, s: Arc<Socket>) {
    let next = Arc::new(AtomicUsize::new(0));
    loop {
        let accepted: std::io::Result<Accepted> = match &l {
            Listener::Tcp(t) => t.accept().await.map(|(c, peer)| {
                c.set_nodelay(true).ok();
                let local = c.local_addr().unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
                if s.accept_proxy || !s.sni.is_empty() {
                    (Box::new(tokio::io::empty()) as Box<dyn Io>, Some(peer), local, Some(c))
                } else {
                    (Box::new(c) as Box<dyn Io>, Some(peer), local, None)
                }
            }),
            Listener::Unix(u) => u.accept().await.map(|(c, _)| (Box::new(c) as Box<dyn Io>, None, SocketAddr::from(([0, 0, 0, 0], 0)), None)),
        };
        let (client, mut peer, local, raw) = match accepted {
            Ok(x) => x,
            Err(e) => {
                crate::log::error("socket accept", &format!("{}: {e}", s.listen));
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let s = s.clone();
        let i = next.fetch_add(1, Ordering::Relaxed);
        OPEN.fetch_add(1, Ordering::Relaxed);
        let open = Open;
        tokio::spawn(async move {
            let _open = open;
            let mut targets = &s.to;
            let mut pp = s.proxy_protocol;
            let client: Box<dyn Io> = match raw {
                Some(mut t) => {
                    crate::server::low_latency(&t, &crate::tuning::for_streams());
                    if s.accept_proxy {
                        // HAProxy's accept-proxy: a connection without the header is closed.
                        match crate::proxyproto::read_header(&mut t, crate::tuning::for_streams().proxy_protocol_timeout).await {
                            Ok(crate::proxyproto::Header::Client(a)) if peer.is_some_and(|p| crate::config::vouches(&ACCEPT_FROM.load(), p.ip())) => peer = Some(a),
                            Ok(crate::proxyproto::Header::Client(_)) => {}
                            Ok(crate::proxyproto::Header::Local) => {}
                            Ok(crate::proxyproto::Header::Missing) | Err(_) => return,
                        }
                    }
                    if !s.sni.is_empty() {
                        if let Ok(crate::sni::Hello::Name(Some(name), _)) = crate::sni::peek(&t, crate::tuning::for_streams().sni_peek_timeout).await {
                            if let Some(r) = s.sni.iter().find(|r| r.names.iter().any(|p| crate::config::glob(p, &name))) {
                                targets = &r.to;
                                pp = r.proxy_protocol;
                            }
                        }
                    }
                    Box::new(t)
                }
                None => client,
            };
            if targets.is_empty() {
                return; // no route and no default: closed, as HAProxy does
            }
            // The first target that answers, starting from this connection's turn (or, by
            // source, the client's own).
            let n = targets.len();
            let start = if s.by_source {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                peer.map(|p| p.ip()).hash(&mut h);
                h.finish() as usize
            } else {
                i
            };
            let mut up = None;
            for k in 0..n {
                let to = &targets[(start + k) % n];
                match connect(to).await {
                    Ok(u) => {
                        up = Some(u);
                        break;
                    }
                    Err(e) => crate::log::error("socket upstream", &format!("{to}: {e}")),
                }
            }
            let Some(mut up) = up else { return };
            if pp > 0 {
                // A Unix socket's client has no address: LOCAL (UNKNOWN in v1), which names
                // nobody, as nginx sends; the TLS port then takes the connection as this machine's.
                let head = match peer {
                    Some(c) => crate::proxyproto::header(pp, c, local),
                    None => crate::proxyproto::local(pp),
                };
                if up.write_all(&head).await.is_err() {
                    return;
                }
            }
            let mut client = client;
            let buf = crate::tuning::for_streams().tunnel_buffer;
            let _ = tokio::io::copy_bidirectional_with_sizes(&mut client, &mut up, buf, buf).await;
        });
    }
}

async fn connect(to: &Addr) -> std::io::Result<Box<dyn Io>> {
    let dial = async {
        match to {
            Addr::Tcp(a) => {
                let t = TcpStream::connect(a.as_str()).await?;
                t.set_nodelay(true).ok();
                Ok(Box::new(t) as Box<dyn Io>)
            }
            Addr::Unix(p) => Ok(Box::new(crate::upstream::connect_unix(p).await?) as Box<dyn Io>),
            Addr::Own => {
                let t = TcpStream::connect(("127.0.0.1", OWN_PORT.load(Ordering::Relaxed))).await?;
                t.set_nodelay(true).ok();
                Ok(Box::new(t) as Box<dyn Io>)
            }
        }
    };
    tokio::time::timeout(crate::tuning::for_streams().upstream_connect_timeout, dial).await.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    #[test]
    fn reads_the_file() {
        let s = parse(
            "# sockets\n\
             listen /dev/shm/upstream_v1.socket,0666 to 127.0.0.1:2001\n\
             listen @@xray to unix:/run/x.sock\n\
             listen :2222 to 10.0.0.2:22 10.0.0.3:22 proxy_protocol v2\n\
             listen 127.0.0.1:9000 to /dev/shm/app.sock accept_proxy\n",
        )
        .unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(s[0].listen, Addr::Unix("/dev/shm/upstream_v1.socket".into()));
        assert_eq!(s[0].mode, Some(0o666));
        assert_eq!(s[0].to, vec![Addr::Tcp("127.0.0.1:2001".into())]);
        assert_eq!(s[1].listen, Addr::Unix("@@xray".into()));
        assert_eq!(s[2].listen, Addr::Tcp("0.0.0.0:2222".into()));
        assert_eq!(s[2].to.len(), 2);
        assert_eq!(s[2].proxy_protocol, 2);
        assert!(s[3].accept_proxy);
        for bad in ["listen :1 to", "listen nowhere to :2", "listen /a.sock to :2 accept_proxy", "listen :1 to :2 mode 0666", "listen :1 to :2\nlisten :1 to :3", "bind :1 to :2"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn keeps_the_config_s_sockets_in_its_block() {
        use crate::config::UnixListen;
        let found = vec![UnixListen { path: "/dev/shm/nginx.sock".into(), mode: Some(0o666) }, UnixListen { path: "/dev/shm/by-hand.sock".into(), mode: None }];
        let mine = "# mine\nlisten /dev/shm/by-hand.sock to 127.0.0.1:1\n";
        let t = with_found(mine, &found).unwrap();
        assert!(t.starts_with(mine), "{t}");
        assert!(t.contains("listen /dev/shm/nginx.sock,0666 to self"), "{t}");
        assert!(!t.contains("by-hand.sock to self"), "{t}");
        // Made again from the same: nothing to write.
        assert!(with_found(&t, &found).is_none());
        // Gone from the config: the block goes, the hand-written lines stay.
        assert_eq!(with_found(&t, &[]).unwrap(), mine);
        let all = parse(&t).unwrap();
        assert_eq!(all[1].to, vec![Addr::Own]);
        assert!(parse("listen self to :1").is_err());
    }

    #[tokio::test]
    async fn passes_bytes_through_a_unix_socket() {
        use tokio::io::AsyncReadExt;
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = c.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        let dir = std::env::temp_dir().join(format!("argentum-sock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("in.sock");
        let file = format!("listen {},0660 to {echo_addr}\n", path.display());
        let mut run = Running::default();
        let errs = run.apply(parse(&file).unwrap(), &tokio::runtime::Handle::current());
        assert!(errs.is_empty(), "{errs:?}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o660);
        let mut c = UnixStream::connect(&path).await.unwrap();
        c.write_all(b"hello via argentum").await.unwrap();
        let mut buf = [0u8; 18];
        c.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello via argentum");
        // Gone from the file: closed, its file removed.
        run.apply(Vec::new(), &tokio::runtime::Handle::current());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }
}
