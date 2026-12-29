//! `/etc/argentum/settings.conf`: how Argentum itself runs — its mode (the server's job:
//! a VPN node, websites, a load balancer, TCP forwarding), the format of its configs, paths,
//! ports, threads, limits, timeouts, TCP, HTTP/2 both ways, pools, TLS, compression, tunnels,
//! logs, the API. Every mode has its own values for every setting; a setting written in the file
//! wins over them. The file may be empty or absent. `argentum defaults` prints it whole, with
//! every setting explained; `argentum settings` the values in force. Read at start; `reload`
//! reads it again (ports, workers and open files take a restart).

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;

pub const DEFAULT_PATH: &str = "/etc/argentum/settings.conf";

/// The format of a config file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Format {
    /// argentum.conf: the one format Argentum reads.
    Argentum,
}

/// The server's job: each mode has its own values for the settings and its own ways with
/// upstreams, tuned for that job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mode {
    /// A VPN node (Remnawave node, Xray behind): long tunnels with many streams, local
    /// upstreams, nothing that would set it apart from Caddy.
    Node,
    /// Websites and APIs: compression, failover, many short requests.
    Site,
    /// A load balancer in front of a farm: retries, health checks, big pools, statistics.
    Balancer,
    /// TCP forwarding (unix-sockets, HAProxy's mode tcp): bytes as they are, throughput.
    Stream,
}

impl Mode {
    pub const ALL: [Mode; 4] = [Mode::Node, Mode::Site, Mode::Balancer, Mode::Stream];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Node => "node",
            Mode::Site => "site",
            Mode::Balancer => "balancer",
            Mode::Stream => "stream",
        }
    }

    fn from(w: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.name() == w)
    }
}

/// Whose look the proxy shows: Caddy's headers and pages, nginx's, HAProxy's, or none.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Look {
    /// The config's `look` (argentum.conf; Argentum's own unless it says).
    Auto,
    Argentum,
    Caddy,
    Nginx,
    Haproxy,
    /// No Server, no Via, empty pages.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LogLevel {
    Off,
    Error,
    Info,
}

#[derive(Debug, Clone)]
pub struct Tuning {
    // The mode and the files.
    /// The server's job; several at once (`mode node site`): the first is for every site not
    /// named in a `<mode>_hosts` line.
    pub mode: Vec<Mode>,
    /// The sites (names, `*.name`) each further mode is for.
    pub hosts: Vec<(Mode, Vec<String>)>,
    /// The values of the other modes in the list (each mode's own, with the file's settings).
    pub others: Vec<(Mode, Arc<Tuning>)>,
    /// `format argentum`: the only one.
    pub format: Vec<Format>,
    /// `config` lines: several argentum.conf files served together, in place of argentum_config.
    pub configs: Vec<String>,
    pub argentum_config: String,
    /// Certificates Argentum issues itself: the account's e-mail (none: without one), the CA
    /// (letsencrypt, staging or a directory URL), where the account and the certificates are
    /// kept, how many days before expiry they are renewed, and the .env file with the
    /// Cloudflare token.
    pub acme_email: Option<String>,
    pub acme_ca: String,
    /// The CA's own root (PEM), for a private ACME CA's HTTPS (step-ca, Pebble).
    pub acme_ca_root: Option<String>,
    pub acme_dir: String,
    pub acme_renew_days: u32,
    pub env_file: String,
    pub sockets: String,
    pub look: Look,
    // Ports.
    pub https_port: Option<u16>,
    pub http_port: Option<u16>,
    pub listen_backlog: i32,
    // Threads.
    pub workers: usize,
    pub socket_workers: usize,
    // Limits (0: none).
    pub max_connections: usize,
    pub open_files: u64,
    pub max_header_size: usize,
    // Timeouts (None: never).
    pub tls_handshake_timeout: Duration,
    pub header_read_timeout: Duration,
    /// A client connection with no request open this long is told to go and closed (HTTP/1.1's
    /// keep-alive, HTTP/2's and HTTP/3's connections); one with a request open never is.
    pub idle_timeout: Duration,
    pub proxy_protocol_timeout: Duration,
    pub upstream_connect_timeout: Duration,
    pub upstream_idle_timeout: Duration,
    pub sni_peek_timeout: Duration,
    // TCP.
    pub tcp_nodelay: bool,
    pub tcp_notsent_lowat: usize,
    pub tcp_keepalive: Option<Duration>,
    // HTTP/2 with clients.
    pub h2_max_streams: u32,
    pub h2_stream_window: u32,
    pub h2_connection_window: u32,
    pub h2_max_frame: u32,
    pub h2_send_buffer: usize,
    pub h2_keepalive: Option<Duration>,
    // Upstreams.
    pub upstream_h2_streams: usize,
    pub upstream_h2_stream_window: u32,
    pub upstream_h2_connection_window: u32,
    pub upstream_h2_keepalive: Option<Duration>,
    pub upstream_h1_idle: usize,
    // TLS.
    pub tls_session_cache: usize,
    pub tls_tickets: bool,
    pub tls_min_version: u8,
    pub tls_unknown_name: UnknownName,
    /// The key exchange groups, in the server's order (a group the client sent a share of comes
    /// before one that needs another round trip).
    pub tls_groups: Vec<Group>,
    // Compression.
    pub compress: bool,
    pub zstd_level: i32,
    pub gzip_level: u32,
    pub compress_min: usize,
    pub compress_max: usize,
    // Tunnels (WebSocket, sockets).
    pub tunnel_buffer: usize,
    // Logs.
    pub log_level: LogLevel,
    pub log_same_error_every: Duration,
    // The status API.
    /// Where it listens (`host:port`, `unix:/path`); none: off.
    pub api_listen: Option<String>,
    /// Changes through it (servers added, weighed, drained, taken away).
    pub api_write: bool,
    /// A file with the token every request to the API must carry (`Authorization: Bearer ...`);
    /// needed for an API on a TCP address other than loopback.
    pub api_token_file: Option<String>,
    /// nginx's stub_status (for collectors that read it), and the counts of `count` at `/waf`:
    /// `unix:/path` or `host:port`; none: off.
    pub status_listen: Option<String>,
    // Stopping.
    /// On SIGTERM: no new connections, the open ones have this long to end; zero: at once.
    pub stop_grace: Duration,
}

/// A key exchange group of `tls_groups`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    X25519Mlkem768,
    X25519,
    Secp256r1,
    Secp384r1,
}

impl Group {
    pub const DEFAULT: [Group; 4] = [Group::X25519Mlkem768, Group::X25519, Group::Secp256r1, Group::Secp384r1];

    pub fn name(self) -> &'static str {
        match self {
            Group::X25519Mlkem768 => "x25519mlkem768",
            Group::X25519 => "x25519",
            Group::Secp256r1 => "secp256r1",
            Group::Secp384r1 => "secp384r1",
        }
    }

    fn from(w: &str) -> Option<Group> {
        Some(match w.to_ascii_lowercase().as_str() {
            "x25519mlkem768" => Group::X25519Mlkem768,
            "x25519" => Group::X25519,
            "secp256r1" | "p-256" | "p256" | "prime256v1" => Group::Secp256r1,
            "secp384r1" | "p-384" | "p384" => Group::Secp384r1,
            _ => return None,
        })
    }

    /// The group as rustls has it.
    pub fn kx(self) -> &'static dyn rustls::crypto::SupportedKxGroup {
        use rustls::crypto::aws_lc_rs::kx_group;
        match self {
            Group::X25519Mlkem768 => kx_group::X25519MLKEM768,
            Group::X25519 => kx_group::X25519,
            Group::Secp256r1 => kx_group::SECP256R1,
            Group::Secp384r1 => kx_group::SECP384R1,
        }
    }
}

/// What a TLS hello for a name no site has gets.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum UnknownName {
    /// Go's (Caddy's) alert, no handshake.
    Refuse,
    /// The first site's certificate, as nginx's default server.
    FirstSite,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            mode: vec![Mode::Node],
            hosts: Vec::new(),
            others: Vec::new(),
            format: vec![Format::Argentum],
            configs: Vec::new(),
            argentum_config: "/etc/argentum/argentum.conf".into(),
            acme_email: None,
            acme_ca: "letsencrypt".into(),
            acme_ca_root: None,
            acme_dir: "/data/acme".into(),
            acme_renew_days: 30,
            env_file: "/etc/argentum/.env".into(),
            sockets: "/etc/argentum/unix-sockets".into(),
            look: Look::Auto,
            https_port: None,
            http_port: None,
            listen_backlog: 65535,
            workers: 0,
            socket_workers: 0,
            max_connections: 0,
            open_files: u64::MAX,
            max_header_size: 1 << 20,
            tls_handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_secs(65),
            proxy_protocol_timeout: Duration::from_secs(5),
            upstream_connect_timeout: Duration::from_secs(10),
            upstream_idle_timeout: Duration::from_secs(60),
            sni_peek_timeout: Duration::from_secs(10),
            tcp_nodelay: true,
            tcp_notsent_lowat: 128 << 10,
            tcp_keepalive: None,
            h2_max_streams: 250,
            h2_stream_window: 4 << 20,
            h2_connection_window: 16 << 20,
            h2_max_frame: 1 << 20,
            h2_send_buffer: 1 << 20,
            h2_keepalive: None,
            upstream_h2_streams: 64,
            upstream_h2_stream_window: 4 << 20,
            upstream_h2_connection_window: 1 << 30,
            upstream_h2_keepalive: Some(Duration::from_secs(30)),
            upstream_h1_idle: 4096,
            tls_session_cache: 1 << 18,
            tls_tickets: true,
            tls_min_version: 12,
            tls_unknown_name: UnknownName::Refuse,
            tls_groups: Group::DEFAULT.to_vec(),
            compress: true,
            zstd_level: 3,
            gzip_level: 5,
            compress_min: 512,
            compress_max: 8 << 20,
            tunnel_buffer: 64 << 10,
            log_level: LogLevel::Error,
            log_same_error_every: Duration::from_secs(1),
            api_listen: None,
            api_write: false,
            api_token_file: None,
            status_listen: None,
            stop_grace: Duration::ZERO,
        }
    }
}

/// A size: 512, 64k, 4m, 1g (powers of 1024).
pub fn size(v: &str) -> Option<usize> {
    let v = v.trim().to_ascii_lowercase();
    let (num, mul) = match v.chars().last()? {
        'k' => (&v[..v.len() - 1], 1usize << 10),
        'm' => (&v[..v.len() - 1], 1 << 20),
        'g' => (&v[..v.len() - 1], 1 << 30),
        _ => (v.as_str(), 1),
    };
    num.parse::<usize>().ok()?.checked_mul(mul)
}

/// A time: 500ms, 10s, 5m, 1h, 1d; as nginx writes them too (web_header_timeout and its like
/// hold nginx's): a bare number of seconds (30), several at once from the largest (1m30s,
/// 1h 30m), w, M (30 days) and y (365 days). `off`, `never` and 0 for never.
pub fn duration(v: &str) -> Option<Option<Duration>> {
    let v = v.trim();
    if v == "0" || v.eq_ignore_ascii_case("off") || v.eq_ignore_ascii_case("never") {
        return Some(None);
    }
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Some(Duration::from_secs(v.parse().ok()?)));
    }
    let mut total = Duration::ZERO;
    let mut rest = v;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let split = rest.find(|c: char| !c.is_ascii_digit())?;
        if split == 0 {
            return None;
        }
        let n: u64 = rest[..split].parse().ok()?;
        rest = &rest[split..];
        let unit = if rest.starts_with("ms") { "ms" } else { rest.get(..1)? };
        let secs = |k: u64| n.checked_mul(k).map(Duration::from_secs);
        total = total.checked_add(match unit {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => secs(60)?,
            "h" => secs(3600)?,
            "d" => secs(86_400)?,
            "w" => secs(604_800)?,
            "M" => secs(2_592_000)?,
            "y" => secs(31_536_000)?,
            _ => return None,
        })?;
        rest = rest[unit.len()..].trim_start();
    }
    Some(Some(total))
}

/// A time as nginx, HAProxy and Caddy write it: `10s`, `500ms`, `1m`, `1h`, `1d`, or a bare
/// number of seconds (nginx) — `ms_bare` for HAProxy's bare milliseconds.
pub fn time(v: &str, ms_bare: bool) -> Option<Duration> {
    let v = v.trim();
    if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
        let n: u64 = v.parse().ok()?;
        return Some(if ms_bare { Duration::from_millis(n) } else { Duration::from_secs(n) });
    }
    match duration(v)? {
        Some(d) => Some(d),
        None => Some(Duration::ZERO),
    }
}

fn on_off(v: &str) -> Option<bool> {
    match v {
        "on" | "yes" | "true" => Some(true),
        "off" | "no" | "false" => Some(false),
        _ => None,
    }
}

/// A count: a number, `auto` (0: the code decides) or `max`/`unlimited`.
fn count(v: &str) -> Option<usize> {
    match v {
        "auto" | "unlimited" | "none" => Some(0),
        _ => v.parse().ok(),
    }
}

/// A mode's own values: what each setting is when the file does not say.
pub fn preset(m: Mode) -> Tuning {
    let mut t = Tuning::default();
    match m {
        Mode::Node => {
            // Probes and slow clients are cut early; a tunnel that is up may idle for long.
            t.header_read_timeout = Duration::from_secs(10);
            // Xray is on this machine: it answers at once or not at all.
            t.upstream_connect_timeout = Duration::from_secs(3);
            t.upstream_idle_timeout = Duration::from_secs(90);
            // A phone that left without a word holds a tunnel: found within ~3 minutes.
            t.tcp_keepalive = Some(Duration::from_secs(60));
            // Little unsent data in the kernel: a tunnel's interactive packets (a call, a game,
            // ssh) are not stuck behind a download on the same connection.
            t.tcp_notsent_lowat = 16 << 10;
            // xhttp opens a stream per upload chunk and gRPC many at once: room for them. A
            // window is memory a client may fill when Xray reads slower than it sends (8/64 MB windows
            // held ~320 MB after the uploads of 8 tunnels); 2 MB a stream is an
            // upload of 160 Mbit/s at 100 ms, twice Caddy's.
            t.h2_max_streams = 1000;
            t.h2_stream_window = 2 << 20;
            t.h2_connection_window = 16 << 20;
            // No pings: Caddy sends none, and a ping is one more thing that sets a server apart.
            t.h2_keepalive = None;
            // Xray reads each connection on one goroutine: more connections, more of its cores.
            t.upstream_h2_streams = 32;
            // Xray is on this machine: 1 MB a stream keeps its line full, and a client that reads
            // slower than Xray sends holds no more than that.
            t.upstream_h2_stream_window = 1 << 20;
            // Phones reconnect all the time: resumed sessions spare them a full handshake.
            t.tls_session_cache = 1 << 20;
            // A name no site has: Caddy's alert, as a real Caddy would.
            t.tls_unknown_name = UnknownName::Refuse;
        }
        Mode::Site => {
            t.header_read_timeout = Duration::from_secs(30);
            t.upstream_connect_timeout = Duration::from_secs(10);
            t.tcp_keepalive = Some(Duration::from_secs(120));
            // A page's many small files share a connection fairly.
            t.h2_max_streams = 250;
            t.h2_stream_window = 1 << 20;
            t.h2_connection_window = 16 << 20;
            t.upstream_h2_streams = 100;
            // A client with no name (by IP, an old one) gets the first site, as from nginx.
            t.tls_unknown_name = UnknownName::FirstSite;
        }
        Mode::Balancer => {
            t.header_read_timeout = Duration::from_secs(15);
            // Another server is there to take a request: no long waits for a dead one.
            t.upstream_connect_timeout = Duration::from_secs(3);
            t.tcp_keepalive = Some(Duration::from_secs(60));
            t.h2_max_streams = 512;
            t.h2_stream_window = 2 << 20;
            t.h2_connection_window = 32 << 20;
            t.upstream_h2_streams = 100;
            t.upstream_h1_idle = 16384;
            t.tls_unknown_name = UnknownName::FirstSite;
            // The backends compress; the balancer's cores go to moving bytes.
            t.compress = false;
            // Statistics on a local socket (read only).
            t.api_listen = Some("unix:/run/argentum/api.sock".into());
        }
        Mode::Stream => {
            // Bytes as they are, as many as the line takes: big buffers, the kernel's queue full.
            t.tunnel_buffer = 256 << 10;
            t.tcp_notsent_lowat = 0;
            t.tcp_keepalive = Some(Duration::from_secs(60));
            t.sni_peek_timeout = Duration::from_secs(5);
            t.proxy_protocol_timeout = Duration::from_secs(3);
            t.upstream_connect_timeout = Duration::from_secs(5);
            t.compress = false;
        }
    }
    t
}

/// The file: the first mode's values with the file's settings, and the same for each further
/// mode in `mode`.
pub fn parse(text: &str) -> Result<Tuning, String> {
    // The modes first: their values are what the other lines change.
    let mut modes = vec![Mode::Node];
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if let Some(v) = line.strip_prefix("mode").filter(|v| v.starts_with(char::is_whitespace)) {
            let mut ms = Vec::new();
            for w in v.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()) {
                let Some(m) = Mode::from(w) else {
                    let hint = if matches!(w, "auto" | "caddy" | "nginx" | "haproxy") { format!(" (the config's format is `format {w}`)") } else { String::new() };
                    return Err(format!("settings.conf:{}: mode {w}: node, site, balancer or stream{hint}", n + 1));
                };
                if ms.contains(&m) {
                    return Err(format!("settings.conf:{}: mode {w} twice", n + 1));
                }
                ms.push(m);
            }
            if ms.is_empty() {
                return Err(format!("settings.conf:{}: mode: node, site, balancer or stream", n + 1));
            }
            modes = ms;
        }
    }
    let mut main = apply(text, preset(modes[0]))?;
    main.mode = modes.clone();
    for m in &modes[1..] {
        let mut o = apply(text, preset(*m))?;
        o.mode = modes.clone();
        main.others.push((*m, Arc::new(o)));
    }
    for (m, _) in &main.hosts {
        if !modes.contains(m) {
            return Err(format!("settings.conf: {}_hosts: the mode {} is not in `mode`", m.name(), m.name()));
        }
        if *m == modes[0] {
            return Err(format!("settings.conf: {}_hosts: {} is the first mode, every other site is in it already", m.name(), m.name()));
        }
    }
    Ok(main)
}

/// The file's settings over a mode's values.
fn apply(text: &str, mut t: Tuning) -> Result<Tuning, String> {
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let bad = |m: String| format!("settings.conf:{}: {m}", n + 1);
        let (k, v) = line.split_once(char::is_whitespace).map(|(k, v)| (k, v.trim())).ok_or_else(|| bad(format!("{line}: a setting and its value")))?;
        fn need<T>(o: Option<T>, bad: &dyn Fn(String) -> String, k: &str, v: &str, what: &str) -> Result<T, String> {
            o.ok_or_else(|| bad(format!("{k} {v}: {what}")))
        }
        let dur = |what: &str| -> Result<Duration, String> { need(duration(v).flatten(), &bad, k, v, what) };
        let opt_dur = || need(duration(v), &bad, k, v, "a time (10s, 500ms, 5m) or off");
        let sz = || need(size(v), &bad, k, v, "a size (512, 64k, 4m, 1g)");
        let flag = || need(on_off(v), &bad, k, v, "on or off");
        match k {
            // Read before the rest (it chooses the values the rest changes).
            "mode" => {}
            "node_hosts" | "site_hosts" | "balancer_hosts" | "stream_hosts" => {
                let m = Mode::from(k.trim_end_matches("_hosts")).expect("mode");
                if m == Mode::Stream {
                    return Err(bad("stream_hosts: stream is for TCP forwarding, not for sites".into()));
                }
                let names: Vec<String> = v.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()).map(|w| w.to_ascii_lowercase()).collect();
                for w in &names {
                    if t.hosts.iter().any(|(_, l)| l.contains(w)) {
                        return Err(bad(format!("{w}: in two *_hosts lines")));
                    }
                }
                match t.hosts.iter_mut().find(|(x, _)| *x == m) {
                    Some((_, l)) => l.extend(names),
                    None => t.hosts.push((m, names)),
                }
            }
            "format" => {
                let mut ms = Vec::new();
                for w in v.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty()) {
                    let m = match w {
                        "argentum" | "auto" => Format::Argentum,
                        "caddy" | "nginx" | "haproxy" => return Err(bad(format!("format {w}: Argentum reads argentum.conf alone (format argentum)"))),
                        _ => return Err(bad(format!("format {w}: argentum"))),
                    };
                    if ms.contains(&m) {
                        return Err(bad(format!("format {w} twice")));
                    }
                    ms.push(m);
                }
                t.format = ms;
            }
            // Several lines: several files.
            "config" => t.configs.push(v.to_string()),
            "argentum_config" => t.argentum_config = v.to_string(),
            "acme_email" => t.acme_email = (v != "off" && !v.is_empty()).then(|| v.trim_start_matches("mailto:").to_string()),
            "acme_ca" => {
                if !matches!(v, "letsencrypt" | "staging") && !v.starts_with("https://") {
                    return Err(bad(format!("acme_ca {v}: letsencrypt, staging или https://… (каталог ACME)")));
                }
                t.acme_ca = v.to_string();
            }
            "acme_ca_root" => t.acme_ca_root = (v != "off").then(|| v.to_string()),
            "acme_dir" => t.acme_dir = v.trim_end_matches('/').to_string(),
            "acme_renew_days" => t.acme_renew_days = need(v.parse().ok().filter(|d| (1..=80).contains(d)), &bad, k, v, "days, 1 to 80")?,
            "env_file" => t.env_file = v.to_string(),
            "sockets" => t.sockets = v.to_string(),
            "look" => {
                t.look = match v {
                    "auto" => Look::Auto,
                    "argentum" => Look::Argentum,
                    "caddy" => Look::Caddy,
                    "nginx" => Look::Nginx,
                    "haproxy" => Look::Haproxy,
                    "none" => Look::None,
                    _ => return Err(bad(format!("look {v}: auto, argentum, caddy, nginx, haproxy or none"))),
                }
            }
            "https_port" => t.https_port = if v == "auto" { None } else { Some(need(v.parse().ok(), &bad, k, v, "a port or auto")?) },
            "http_port" => t.http_port = if v == "auto" { None } else { Some(need(v.parse().ok(), &bad, k, v, "a port, 0 (none) or auto")?) },
            "listen_backlog" => t.listen_backlog = need(v.parse().ok().filter(|x: &i32| *x > 0), &bad, k, v, "a number")?,
            "workers" => t.workers = need(count(v), &bad, k, v, "a number or auto")?,
            "socket_workers" => t.socket_workers = need(count(v), &bad, k, v, "a number or auto")?,
            "max_connections" => t.max_connections = need(count(v), &bad, k, v, "a number or unlimited")?,
            "open_files" => t.open_files = if matches!(v, "max" | "unlimited") { u64::MAX } else { need(v.parse().ok(), &bad, k, v, "a number or max")? },
            "max_header_size" => t.max_header_size = sz()?,
            "tls_handshake_timeout" => t.tls_handshake_timeout = dur("a time (10s)")?,
            "header_read_timeout" => t.header_read_timeout = dur("a time (30s)")?,
            // 0: nginx's keep-alive off, closed once no request is open.
            "idle_timeout" => t.idle_timeout = opt_dur()?.unwrap_or(Duration::ZERO),
            "proxy_protocol_timeout" => t.proxy_protocol_timeout = dur("a time (5s)")?,
            "upstream_connect_timeout" => t.upstream_connect_timeout = dur("a time (10s)")?,
            "upstream_idle_timeout" => t.upstream_idle_timeout = dur("a time (60s)")?,
            "sni_peek_timeout" => t.sni_peek_timeout = dur("a time (10s)")?,
            "tcp_nodelay" => t.tcp_nodelay = flag()?,
            "tcp_notsent_lowat" => t.tcp_notsent_lowat = if v == "off" { 0 } else { sz()? },
            "tcp_keepalive" => t.tcp_keepalive = opt_dur()?,
            "h2_max_streams" => t.h2_max_streams = need(v.parse().ok().filter(|x: &u32| *x > 0), &bad, k, v, "a number")?,
            "h2_stream_window" => t.h2_stream_window = window(sz()?).ok_or_else(|| bad(format!("{k}: 64k to 2g")))?,
            "h2_connection_window" => t.h2_connection_window = window(sz()?).ok_or_else(|| bad(format!("{k}: 64k to 2g")))?,
            "h2_max_frame" => t.h2_max_frame = need(Some(sz()?).filter(|x| (16384..=16_777_215).contains(x)).map(|x| x as u32), &bad, k, v, "16k to 16m")?,
            "h2_send_buffer" => t.h2_send_buffer = sz()?,
            "h2_keepalive" => t.h2_keepalive = opt_dur()?,
            "upstream_h2_streams" => t.upstream_h2_streams = need(v.parse().ok().filter(|x: &usize| *x > 0), &bad, k, v, "a number")?,
            "upstream_h2_stream_window" => t.upstream_h2_stream_window = window(sz()?).ok_or_else(|| bad(format!("{k}: 64k to 2g")))?,
            "upstream_h2_connection_window" => t.upstream_h2_connection_window = window(sz()?).ok_or_else(|| bad(format!("{k}: 64k to 2g")))?,
            "upstream_h2_keepalive" => t.upstream_h2_keepalive = opt_dur()?,
            "upstream_h1_idle" => t.upstream_h1_idle = need(v.parse().ok(), &bad, k, v, "a number")?,
            "tls_session_cache" => t.tls_session_cache = need(v.parse().ok(), &bad, k, v, "a number")?,
            "tls_tickets" => t.tls_tickets = flag()?,
            "tls_min_version" => {
                t.tls_min_version = match v {
                    "1.2" => 12,
                    "1.3" => 13,
                    _ => return Err(bad(format!("{k} {v}: 1.2 or 1.3"))),
                }
            }
            "tls_unknown_name" => {
                t.tls_unknown_name = match v {
                    "refuse" => UnknownName::Refuse,
                    "first_site" => UnknownName::FirstSite,
                    _ => return Err(bad(format!("{k} {v}: refuse or first_site"))),
                }
            }
            "tls_groups" => {
                let mut gs = Vec::new();
                for w in v.split(|c: char| c.is_whitespace() || c == ',' || c == ':').filter(|w| !w.is_empty()) {
                    let g = Group::from(w).ok_or_else(|| bad(format!("{k} {w}: x25519mlkem768, x25519, secp256r1 or secp384r1")))?;
                    if gs.contains(&g) {
                        return Err(bad(format!("{k}: {w} twice")));
                    }
                    gs.push(g);
                }
                if gs.is_empty() {
                    return Err(bad(format!("{k}: a group at least")));
                }
                t.tls_groups = gs;
            }
            "compress" => t.compress = flag()?,
            "zstd_level" => t.zstd_level = need(v.parse().ok().filter(|x: &i32| (1..=22).contains(x)), &bad, k, v, "1 to 22")?,
            "gzip_level" => t.gzip_level = need(v.parse().ok().filter(|x: &u32| (1..=9).contains(x)), &bad, k, v, "1 to 9")?,
            "compress_min" => t.compress_min = sz()?,
            "compress_max" => t.compress_max = sz()?,
            "tunnel_buffer" => t.tunnel_buffer = need(Some(sz()?).filter(|x| *x >= 1024), &bad, k, v, "1k or more")?,
            "log_level" => {
                t.log_level = match v {
                    "off" => LogLevel::Off,
                    "error" => LogLevel::Error,
                    "info" => LogLevel::Info,
                    _ => return Err(bad(format!("{k} {v}: off, error or info"))),
                }
            }
            "api_listen" => t.api_listen = if v == "off" { None } else { Some(v.to_string()) },
            "api_write" => t.api_write = flag()?,
            "api_token_file" => t.api_token_file = if v == "off" { None } else { Some(v.to_string()) },
            "status_listen" => t.status_listen = if v == "off" { None } else { Some(v.to_string()) },
            "stop_grace" => t.stop_grace = opt_dur()?.unwrap_or(Duration::ZERO),
            "log_same_error_every" => t.log_same_error_every = opt_dur()?.unwrap_or(Duration::ZERO),
            _ => return Err(bad(format!("unknown setting {k}"))),
        }
    }
    Ok(t)
}

/// An HTTP/2 window: 64k at least, at most 2^31-1 (2g is taken as that).
fn window(v: usize) -> Option<u32> {
    (v >= 65535).then(|| v.min((1 << 31) - 1) as u32)
}

/// The file, or the defaults if there is none.
pub fn load(path: &str) -> Result<Tuning, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Tuning::default()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

static CURRENT: OnceLock<ArcSwap<Tuning>> = OnceLock::new();

/// The settings in force.
pub fn get() -> Arc<Tuning> {
    CURRENT.get_or_init(|| ArcSwap::from_pointee(Tuning::default())).load_full()
}

pub fn set(t: Tuning) {
    CURRENT.get_or_init(|| ArcSwap::from_pointee(Tuning::default())).store(Arc::new(t));
}

impl Tuning {
    /// The mode a site is in: the `<mode>_hosts` line that names it (exactly, or `*.parent`),
    /// else the first mode.
    pub fn mode_of(&self, host: &str) -> Mode {
        let host = host.to_ascii_lowercase();
        for (m, names) in &self.hosts {
            for n in names {
                let hit = match n.strip_prefix("*.") {
                    Some(parent) => host.strip_suffix(parent).is_some_and(|l| l.ends_with('.') && !l[..l.len() - 1].contains('.')),
                    None => *n == host,
                };
                if hit {
                    return *m;
                }
            }
        }
        self.mode[0]
    }

    /// A mode's values (the first mode's: these).
    pub fn of(self: &Arc<Self>, m: Mode) -> Arc<Tuning> {
        self.others.iter().find(|(x, _)| *x == m).map(|(_, t)| t.clone()).unwrap_or_else(|| self.clone())
    }
}

/// The values for a connection to this name (its site's mode).
pub fn for_host(name: Option<&str>) -> Arc<Tuning> {
    let t = get();
    match name {
        Some(n) if !t.hosts.is_empty() => {
            let m = t.mode_of(n);
            t.of(m)
        }
        _ => t,
    }
}

/// The values for TCP forwarding: stream's, if it is one of the modes.
pub fn for_streams() -> Arc<Tuning> {
    let t = get();
    t.of(Mode::Stream)
}

fn show_size(v: usize) -> String {
    match v {
        0 => "0".into(),
        v if v % (1 << 30) == 0 => format!("{}g", v >> 30),
        v if v % (1 << 20) == 0 => format!("{}m", v >> 20),
        v if v % (1 << 10) == 0 => format!("{}k", v >> 10),
        v => v.to_string(),
    }
}

fn show_time(d: Option<Duration>) -> String {
    let Some(d) = d.filter(|d| !d.is_zero()) else { return "off".into() };
    let ms = d.as_millis();
    match ms {
        ms if ms % 86_400_000 == 0 => format!("{}d", ms / 86_400_000),
        ms if ms % 3_600_000 == 0 => format!("{}h", ms / 3_600_000),
        ms if ms % 60_000 == 0 => format!("{}m", ms / 60_000),
        ms if ms % 1000 == 0 => format!("{}s", ms / 1000),
        ms => format!("{ms}ms"),
    }
}

fn on(b: bool) -> String {
    if b { "on" } else { "off" }.into()
}

/// Every tunable setting with its value, as the file writes it: `argentum settings`, and the
/// per-mode values in the reference file.
pub fn values(t: &Tuning) -> Vec<(&'static str, String)> {
    let auto = |v: usize| if v == 0 { "auto".to_string() } else { v.to_string() };
    vec![
        ("listen_backlog", t.listen_backlog.to_string()),
        ("workers", auto(t.workers)),
        ("socket_workers", auto(t.socket_workers)),
        ("max_connections", if t.max_connections == 0 { "unlimited".into() } else { t.max_connections.to_string() }),
        ("open_files", if t.open_files == u64::MAX { "max".into() } else { t.open_files.to_string() }),
        ("max_header_size", show_size(t.max_header_size)),
        ("tls_handshake_timeout", show_time(Some(t.tls_handshake_timeout))),
        ("header_read_timeout", show_time(Some(t.header_read_timeout))),
        ("idle_timeout", if t.idle_timeout.is_zero() { "0".into() } else { show_time(Some(t.idle_timeout)) }),
        ("proxy_protocol_timeout", show_time(Some(t.proxy_protocol_timeout))),
        ("upstream_connect_timeout", show_time(Some(t.upstream_connect_timeout))),
        ("upstream_idle_timeout", show_time(Some(t.upstream_idle_timeout))),
        ("sni_peek_timeout", show_time(Some(t.sni_peek_timeout))),
        ("tcp_nodelay", on(t.tcp_nodelay)),
        ("tcp_notsent_lowat", if t.tcp_notsent_lowat == 0 { "off".into() } else { show_size(t.tcp_notsent_lowat) }),
        ("tcp_keepalive", show_time(t.tcp_keepalive)),
        ("h2_max_streams", t.h2_max_streams.to_string()),
        ("h2_stream_window", show_size(t.h2_stream_window as usize)),
        ("h2_connection_window", show_size(t.h2_connection_window as usize)),
        ("h2_max_frame", show_size(t.h2_max_frame as usize)),
        ("h2_send_buffer", show_size(t.h2_send_buffer)),
        ("h2_keepalive", show_time(t.h2_keepalive)),
        ("upstream_h2_streams", t.upstream_h2_streams.to_string()),
        ("upstream_h2_stream_window", show_size(t.upstream_h2_stream_window as usize)),
        ("upstream_h2_connection_window", if t.upstream_h2_connection_window == (1 << 30) - 1 { "1g".into() } else { show_size(t.upstream_h2_connection_window as usize) }),
        ("upstream_h2_keepalive", show_time(t.upstream_h2_keepalive)),
        ("upstream_h1_idle", t.upstream_h1_idle.to_string()),
        ("tls_session_cache", t.tls_session_cache.to_string()),
        ("tls_tickets", on(t.tls_tickets)),
        ("tls_min_version", if t.tls_min_version == 13 { "1.3" } else { "1.2" }.into()),
        ("tls_unknown_name", match t.tls_unknown_name { UnknownName::Refuse => "refuse", UnknownName::FirstSite => "first_site" }.into()),
        ("tls_groups", t.tls_groups.iter().map(|g| g.name()).collect::<Vec<_>>().join(" ")),
        ("compress", on(t.compress)),
        ("zstd_level", t.zstd_level.to_string()),
        ("gzip_level", t.gzip_level.to_string()),
        ("compress_min", show_size(t.compress_min)),
        ("compress_max", show_size(t.compress_max)),
        ("tunnel_buffer", show_size(t.tunnel_buffer)),
        ("log_level", match t.log_level { LogLevel::Off => "off", LogLevel::Error => "error", LogLevel::Info => "info" }.into()),
        ("log_same_error_every", show_time(Some(t.log_same_error_every))),
        ("api_listen", t.api_listen.clone().unwrap_or_else(|| "off".into())),
        ("api_write", on(t.api_write)),
        ("api_token_file", t.api_token_file.clone().unwrap_or_else(|| "off".into())),
        ("status_listen", t.status_listen.clone().unwrap_or_else(|| "off".into())),
        ("stop_grace", if t.stop_grace.is_zero() { "0".into() } else { show_time(Some(t.stop_grace)) }),
    ]
}

/// The line the reference file has above each setting: its value in each mode.
#[cfg(test)]
pub fn per_mode_line(key: &str) -> String {
    let parts: Vec<String> = Mode::ALL
        .iter()
        .map(|m| {
            let v = values(&preset(*m)).into_iter().find(|(k, _)| *k == key).map(|(_, v)| v).unwrap_or_default();
            format!("{} {v}", m.name())
        })
        .collect();
    format!("#   по режимам: {}", parts.join(" · "))
}

/// The file with every setting at its default, each explained: `argentum defaults`.
pub const REFERENCE: &str = include_str!("../settings.conf");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reference_file_is_each_modes_values() {
        // Every setting in the file is commented out: a mode written there gets its own values.
        for m in Mode::ALL {
            let text = REFERENCE.replace("\nmode node\n", &format!("\nmode {}\n", m.name()));
            let t = parse(&text).unwrap();
            assert_eq!(format!("{:?}", values(&t)), format!("{:?}", values(&preset(m))), "{}", m.name());
        }
        assert!(REFERENCE.contains("\nmode node\n"));
        // Each setting is in the file, commented, with the line of its per-mode values above it.
        for (k, _) in values(&Tuning::default()) {
            let want = format!("{}\n#{k} ", per_mode_line(k));
            assert!(REFERENCE.contains(&want), "settings.conf: {k}: wants\n{want}");
        }
        // And the values written there are what the file says is the default (node's).
        for (k, v) in values(&preset(Mode::Node)) {
            assert!(REFERENCE.contains(&format!("\n#{k} {v}\n")), "settings.conf: #{k} {v}");
        }
    }

    #[test]
    fn modes_and_their_sites() {
        let t = parse("mode node, site balancer\nsite_hosts blog.a.com *.shop.com\nbalancer_hosts api.a.com\nh2_max_streams 300\n").unwrap();
        assert_eq!(t.mode, vec![Mode::Node, Mode::Site, Mode::Balancer]);
        let t = Arc::new(t);
        assert_eq!(t.mode_of("vpn.a.com"), Mode::Node);
        assert_eq!(t.mode_of("BLOG.a.com"), Mode::Site);
        assert_eq!(t.mode_of("x.shop.com"), Mode::Site);
        assert_eq!(t.mode_of("x.y.shop.com"), Mode::Node);
        assert_eq!(t.mode_of("api.a.com"), Mode::Balancer);
        // Each mode its own values; the file's line goes to all of them.
        assert_eq!((t.h2_stream_window, t.of(Mode::Site).h2_stream_window), (2 << 20, 1 << 20));
        assert!(!t.of(Mode::Balancer).compress);
        assert_eq!(t.h2_max_streams, 300);
        assert_eq!(t.of(Mode::Site).h2_max_streams, 300);
        assert_eq!(t.of(Mode::Stream).tunnel_buffer, t.tunnel_buffer);
        for bad in ["mode caddy", "mode node node", "mode node\nsite_hosts a.com", "mode node site\nnode_hosts a.com", "mode node site\nsite_hosts a.com\nsite_hosts a.com", "mode node stream\nstream_hosts a.com"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_argentum() {
        let t = parse("format argentum\nargentum_config /x/a.conf\n").unwrap();
        assert_eq!(t.format, vec![Format::Argentum]);
        assert_eq!(t.argentum_config, "/x/a.conf");
        for bad in ["format caddy", "format nginx", "format haproxy", "nginx_config /x"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn reads_times_as_nginx_writes_them() {
        let t = parse("header_read_timeout 30\ntls_handshake_timeout 1m30s\nupstream_idle_timeout 1h 30m\ntcp_keepalive 2M\nsni_peek_timeout 500ms\n").unwrap();
        assert_eq!(t.header_read_timeout, Duration::from_secs(30));
        assert_eq!(t.tls_handshake_timeout, Duration::from_secs(90));
        assert_eq!(t.upstream_idle_timeout, Duration::from_secs(5400));
        assert_eq!(t.tcp_keepalive, Some(Duration::from_secs(60 * 86_400)));
        assert_eq!(t.sni_peek_timeout, Duration::from_millis(500));
        assert_eq!(duration("5m"), Some(Some(Duration::from_secs(300))));
        assert_eq!(duration("0"), Some(None));
        assert_eq!(time("1m30s", false), Some(Duration::from_secs(90)));
        for bad in ["5x", "s", "1.5s", "m30", "30 s s", ""] {
            assert_eq!(duration(bad), None, "{bad}");
        }
    }

    #[test]
    fn reads_values() {
        let t = parse("format argentum\nworkers 4\nh2_stream_window 8m\nupstream_idle_timeout 2m\ntcp_keepalive off\nlog_level info\nhttps_port 8443\n").unwrap();
        assert_eq!(t.format, vec![Format::Argentum]);
        assert_eq!(t.workers, 4);
        assert_eq!(t.h2_stream_window, 8 << 20);
        assert_eq!(t.upstream_idle_timeout, Duration::from_secs(120));
        assert_eq!(t.tcp_keepalive, None);
        assert_eq!(t.log_level, LogLevel::Info);
        assert_eq!(t.https_port, Some(8443));
        let t = parse("tls_groups x25519 secp256r1 secp384r1 x25519mlkem768\nstop_grace 10s\nstatus_listen unix:/run/argentum/status.sock\n").unwrap();
        assert_eq!(t.tls_groups, vec![Group::X25519, Group::Secp256r1, Group::Secp384r1, Group::X25519Mlkem768]);
        assert_eq!(t.stop_grace, Duration::from_secs(10));
        assert_eq!(t.status_listen.as_deref(), Some("unix:/run/argentum/status.sock"));
        assert_eq!(Tuning::default().tls_groups, Group::DEFAULT.to_vec());
        assert!(Tuning::default().stop_grace.is_zero());
        for bad in ["format squid", "mode squid", "workers many", "h2_max_frame 1k", "zstd_level 30", "nope 1", "workers", "tls_groups x448", "tls_groups x25519 x25519", "stop_grace soon"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
