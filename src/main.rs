//! Argentum: a TLS reverse proxy for VPN nodes and websites, with a config format of its own
//! (argentum.conf, src/argentum.rs) and certificates of its own (src/acme.rs).
//!
//!   argentum run      [--config /etc/argentum/argentum.conf] [--https-port 443] [--http-port 80|0] [--workers N]
//!   argentum validate [--config ...]
//!   argentum reload   [--config ...]   (checks it, then the running one reads it)
//!   argentum adapt    [--config ...]   (the sites' hosts as JSON)
//!
//! Only argentum.conf is read: no Caddyfile, nginx.conf or haproxy.cfg.

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod acme;
mod api;
mod argentum;
mod auth;
mod cache;
mod cgi;
mod balance;
mod body;
mod config;
mod counts;
mod encode;
mod files;
mod h3;
mod h3cc;
mod busy;
mod h3io;
mod limits;
mod log;
mod proxy;
mod proxyproto;
mod script;
mod server;
mod sni;
mod sock;
mod sockets;
mod tuning;
mod tls;
mod unix;
mod upstream;
mod uri;

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;

const DEFAULT_SOCKETS: &str = "/etc/argentum/unix-sockets";
const PIDFILES: [&str; 2] = ["/run/argentum.pid", "/tmp/argentum.pid"];

struct Args {
    cmd: String,
    /// The argentum.conf files to serve: one, or several at once.
    configs: Vec<String>,
    https_port: Option<u16>,
    http_port: Option<u16>,
    workers: usize,
    /// The file of sockets passed on as they are (unix-sockets).
    sockets: String,
    /// settings.conf: the mode and every setting.
    conf: String,
    /// What the command line set itself (the rest comes from settings.conf).
    config_given: bool,
    sockets_given: bool,
}

fn args() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    let mut it = argv.into_iter().skip(1);
    let mut a = Args { cmd: it.next().unwrap_or_else(|| "run".into()), configs: Vec::new(), https_port: None, http_port: None, workers: 0, sockets: DEFAULT_SOCKETS.into(), conf: tuning::DEFAULT_PATH.into(), config_given: false, sockets_given: false };
    while let Some(k) = it.next() {
        let mut v = || it.next().unwrap_or_default();
        match k.as_str() {
            // Several --config: several configs at once.
            "--config" | "-c" => {
                a.configs.push(v());
                a.config_given = true;
            }
            "--settings" => a.conf = v(),
            "--https-port" => a.https_port = v().parse().ok(),
            "--http-port" => a.http_port = v().parse().ok(),
            "--workers" => a.workers = v().parse().unwrap_or(0),
            "--sockets" => {
                a.sockets = v();
                a.sockets_given = true;
            }
            other => {
                eprintln!("unknown flag {other}");
                std::process::exit(2);
            }
        }
    }
    a
}

/// argentum.conf read in.
fn read_config(path: &str) -> Result<config::Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    argentum::parse(&text, std::path::Path::new(path)).map_err(|e| match e.msg.split_once(": ") {
        // The message starts with its own file (an included one, maybe): file:line: what.
        Some((file, rest)) if e.line > 0 => format!("{file}:{}: {rest}", e.line),
        _ => format!("{path}: {}", e.msg),
    })
}

/// settings.conf read in: the settings in force, and the config files where the command line
/// names none.
fn settle(a: &mut Args) -> Result<(), String> {
    let t = tuning::load(&a.conf)?;
    if !a.config_given {
        a.configs = if t.configs.is_empty() { vec![t.argentum_config.clone()] } else { t.configs.clone() };
    }
    if !a.sockets_given {
        a.sockets = t.sockets.clone();
    }
    a.https_port = a.https_port.or(t.https_port);
    a.http_port = a.http_port.or(t.http_port);
    if a.workers == 0 {
        a.workers = t.workers;
    }
    tuning::set(t);
    Ok(())
}

/// The configs read and put together.
fn read_all(a: &Args) -> Result<config::Config, String> {
    let mut list = Vec::new();
    for p in &a.configs {
        list.push((p.clone(), read_config(p)?));
    }
    config::merge(list)
}

/// The config files, for messages.
fn names(a: &Args) -> String {
    a.configs.join(", ")
}

fn load(a: &Args) -> Result<(config::Config, tls::Certs), String> {
    let mut cfg = read_all(a)?;
    let socks = sockets::load(&a.sockets)?;
    unix_checked(&cfg, &socks)?;
    // Sockets into the proxy carry the PROXY header of who is in front (Xray's xver): taken
    // from 127.0.0.1, where they come from, if the config takes it from nowhere yet.
    if socks.iter().any(|s| s.to.contains(&sockets::Addr::Own)) && cfg.front.proxy_protocol.is_none() {
        cfg.front.proxy_protocol = Some(vec![config::Net::parse("127.0.0.1/32").expect("net"), config::Net::parse("::1/128").expect("net")]);
    }
    let certs = tls::Certs::load(&cfg)?;
    Ok((cfg, certs))
}

/// The sites' Unix sockets: there are sites to serve on them, and nothing else takes their paths.
fn unix_checked(cfg: &config::Config, socks: &[sockets::Socket]) -> Result<(), String> {
    let t = tuning::get();
    for u in &cfg.unix_listens {
        let path = &u.path;
        let is = |a: &sockets::Addr| matches!(a, sockets::Addr::Unix(p) if p == path);
        if cfg.sites.is_empty() {
            return Err(format!("listen unix:{path}: no site with TLS to serve there"));
        }
        if socks.iter().any(|s| is(&s.listen)) {
            return Err(format!("unix:{path}: a site listens on it, and the file of sockets has it too: take it out of there"));
        }
        if cfg.streams.iter().any(|s| is(&s.listen)) {
            return Err(format!("unix:{path}: a `listen` and a `stream` on one socket"));
        }
        for (what, at) in [("status_listen", &t.status_listen), ("api_listen", &t.api_listen)] {
            if at.as_deref().and_then(|a| a.strip_prefix("unix:")) == Some(path) {
                return Err(format!("unix:{path}: a site listens on it, and settings.conf's {what} too"));
            }
        }
    }
    Ok(())
}

/// The sockets passed on as they are: unix-sockets' and the config's.
/// Their accept_proxy believes the config's `proxy-protocol from` (and this machine).
fn wanted_sockets(a: &Args, cfg: &config::Config) -> Vec<sockets::Socket> {
    sockets::ACCEPT_FROM.store(Arc::new(cfg.front.proxy_protocol.clone().unwrap_or_default()));
    match sockets::load(&a.sockets) {
        Ok(mut list) => {
            // HAProxy's mode tcp frontends: the config's own sockets, after the file's.
            for s in &cfg.streams {
                if !list.iter().any(|x| x.listen == s.listen) {
                    list.push(s.clone());
                }
            }
            list
        }
        Err(e) => {
            log::info(&format!("Error: {e}"));
            Vec::new()
        }
    }
}

fn main() {
    rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    let mut a = args();
    if a.cmd == "defaults" {
        print!("{}", tuning::REFERENCE);
        return;
    }
    if let Err(e) = settle(&mut a) {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
    match a.cmd.as_str() {
        "run" => run(a),
        "settings" => print!("{}", settings()),
        "modes" => print!("{}", modes()),
        "validate" => match load(&a) {
            Ok((cfg, _)) => {
                for w in config::warnings(&cfg) {
                    eprintln!("Warning: {w}");
                }
                println!("Valid configuration: {} sites, {} passed-on sockets ({})", cfg.sites.len(), cfg.streams.len(), names(&a))
            }
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        "reopen" => {}
        "reload" => {
            if let Err(e) = load(&a) {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
            let pid = PIDFILES.iter().find_map(|p| std::fs::read_to_string(p).ok()).and_then(|s| s.trim().parse::<i32>().ok());
            match pid {
                Some(pid) if unsafe { libc::kill(pid, libc::SIGHUP) } == 0 => {}
                _ => {
                    eprintln!("Error: Argentum does not run (no pid file)");
                    std::process::exit(1);
                }
            }
        }
        "certs" => match read_all(&a) {
            Ok(cfg) => print!("{}", acme::report(&cfg)),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        "adapt" => match read_all(&a) {
            Ok(cfg) => println!("{}", adapt(&cfg)),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(1);
            }
        },
        "version" => println!("Argentum {}", env!("CARGO_PKG_VERSION")),
        "stop" => {
            if let Some(pid) = PIDFILES.iter().find_map(|p| std::fs::read_to_string(p).ok()).and_then(|s| s.trim().parse::<i32>().ok()) {
                unsafe { libc::kill(pid, libc::SIGTERM) };
            }
        }
        other => {
            eprintln!("unknown command {other}: run, validate, reload, stop, certs, settings, modes, defaults, adapt, version");
            std::process::exit(2);
        }
    }
}

/// `argentum settings`: the modes in force, which sites each has, and every setting's value
/// in each (the mode's own, or the file's).
fn settings() -> String {
    let t = tuning::get();
    let names: Vec<&str> = t.mode.iter().map(|m| m.name()).collect();
    let mut out = format!("mode {}\n", names.join(" "));
    for (m, hosts) in &t.hosts {
        out += &format!("{}_hosts {}\n", m.name(), hosts.join(" "));
    }
    out += &format!("# {} — every site not named in a *_hosts line\n", t.mode[0].name());
    let cols: Vec<(tuning::Mode, Vec<(&str, String)>)> = t.mode.iter().map(|m| (*m, tuning::values(&t.of(*m)))).collect();
    out + &table(&cols)
}

/// `argentum modes`: every mode's own values, side by side (what the file does not set).
fn modes() -> String {
    let cols: Vec<(tuning::Mode, Vec<(&str, String)>)> = tuning::Mode::ALL.iter().map(|m| (*m, tuning::values(&tuning::preset(*m)))).collect();
    table(&cols)
}

fn table(cols: &[(tuning::Mode, Vec<(&str, String)>)]) -> String {
    let mut out = String::new();
    let wide = cols[0].1.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    out += &format!("\n{:wide$}", "");
    for (m, _) in cols {
        out += &format!("  {:>14}", m.name());
    }
    out += "\n";
    for (i, (k, _)) in cols[0].1.iter().enumerate() {
        out += &format!("{k:wide$}");
        for (_, v) in cols {
            out += &format!("  {:>14}", v[i].1);
        }
        out += "\n";
    }
    out
}

/// The sites' hosts as JSON, in the shape of `caddy adapt`'s.
fn adapt(cfg: &config::Config) -> String {
    let mut routes = Vec::new();
    for s in &cfg.sites {
        let hosts: Vec<String> = s.hosts.iter().filter(|h| !h.is_empty()).map(|h| format!("\"{}\"", h.replace('"', ""))).collect();
        routes.push(format!("{{\"match\":[{{\"host\":[{}]}}],\"terminal\":true}}", hosts.join(",")));
    }
    format!("{{\"apps\":{{\"http\":{{\"servers\":{{\"srv0\":{{\"listen\":[\":443\"],\"routes\":[{}]}}}}}}}}}}", routes.join(","))
}

/// Open files up to the hard limit, as Go does for Caddy: a connection is one, its upstream
/// another, and Docker's soft limit (1024) is reached at a few hundred clients.
fn raise_nofile(want: u64) {
    unsafe {
        let mut l = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 {
            let to = (want as libc::rlim_t).min(l.rlim_max);
            if to != l.rlim_cur {
                l.rlim_cur = to;
                libc::setrlimit(libc::RLIMIT_NOFILE, &l);
            }
        }
    }
}

/// No transparent huge pages for the process: where the system gives them to all
/// (transparent_hugepage/enabled: always), a few KB used in each 2 MB keep the whole of it.
fn no_huge_pages() {
    // Linux only (prctl); elsewhere there is nothing to turn off.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong);
    }
}

type Ports = Vec<std::net::TcpListener>;

/// Each worker's sockets on the ports, TLS and plain; a TLS port 0 becomes the one the system gave.
fn open_ports(workers: usize, https: &mut [(u16, bool)], http: &[(u16, bool)]) -> Result<Vec<(Ports, Ports)>, String> {
    let open = |port: u16, local: bool| server::listener(port, local).map_err(|e| format!("port {port}: {e}"));
    let mut all = Vec::new();
    for _ in 0..workers {
        let mut tls = Vec::new();
        for (port, local) in https.iter_mut() {
            let l = open(*port, *local)?;
            if *port == 0 {
                *port = l.local_addr().map(|x| x.port()).unwrap_or(0);
            }
            tls.push(l);
        }
        all.push((tls, http.iter().map(|(p, l)| open(*p, *l)).collect::<Result<_, _>>()?));
    }
    Ok(all)
}

/// The start fails: the Unix sockets made so far take their files with them.
fn give_up(unix: &mut unix::Listeners, running: &mut sockets::Running, rt: &tokio::runtime::Handle, errors: &[String]) -> ! {
    for e in errors {
        log::info(&format!("Error: {e}"));
    }
    unix.close_all();
    running.close_all(rt);
    std::process::exit(1)
}

fn run(a: Args) {
    // A reload asked for while starting (the ports open before the signal loop runs) would end
    // the process by default: the config is being read fresh anyway, so it is ignored till then.
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
        libc::signal(libc::SIGUSR1, libc::SIG_IGN);
    }
    no_huge_pages();
    raise_nofile(tuning::get().open_files);
    let (cfg, certs) = match load(&a) {
        Ok(x) => x,
        Err(e) => {
            log::info(&format!("Error: {e}"));
            std::process::exit(1);
        }
    };
    // The command line's ports, else the config's, else 443 and 80; a config without a TLS
    // port for its sites (Unix sockets, quic-only) leaves 443 free.
    let local = cfg.https_local;
    let mut https_port = a.https_port.or(cfg.https_port).unwrap_or(if local { 0 } else { 443 });
    let http_port = a.http_port.or(cfg.http_port).unwrap_or(80);
    // `listen 127.0.0.1:4000 http`: the main plain port on loopback alone, unless the command
    // line moved it.
    let http_local = cfg.http_local && Some(http_port) == cfg.http_port;
    sockets::tidy(&a.sockets);
    let first_sockets = wanted_sockets(&a, &cfg);
    let first_unix = cfg.unix_listens.clone();
    // No sites (HAProxy's mode tcp alone): no TLS port, the ports are the sockets'.
    let has_sites = !cfg.sites.is_empty();
    // Sites on Unix sockets alone need no TLS port either, unless something is passed to `self`
    // or the port is named.
    let serve_https = has_sites && !(local && !first_unix.is_empty() && a.https_port.is_none() && !first_sockets.iter().any(sockets::Socket::to_self));
    let http_port = if has_sites || cfg.redirect.is_some() || !cfg.http_sites.is_empty() { http_port } else { 0 };
    let http_more = cfg.http_listens.clone();
    let https_more = cfg.https_more.clone();
    let https_local_ports = cfg.https_local_ports.clone();
    let quic_ports = cfg.quic_ports.clone();
    let resolver = Arc::new(tls::Resolver { certs: ArcSwap::from_pointee(tls::CertsHolder(certs)) });
    if let Err(e) = tls::set_mtls(&cfg, resolver.clone()) {
        log::info(&format!("Error: client certificates: {e}"));
        std::process::exit(1);
    }
    let shared = Arc::new(server::Shared {
        resolver: resolver.clone(),
        tls: ArcSwap::new(tls::server_config(resolver.clone(), cfg.h1, cfg.h2)),
        routes: Arc::new(ArcSwap::from_pointee(proxy::Compiled::new(cfg))),
    });
    let workers = if a.workers > 0 { a.workers } else { std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2) };
    // The sockets of unix-sockets and HTTP/3: a runtime of their own, on every core.
    let socket_workers = match tuning::get().socket_workers {
        0 => workers,
        n => n,
    };
    let socket_rt = tokio::runtime::Builder::new_multi_thread().worker_threads(socket_workers).thread_name("sockets").enable_all().build().expect("runtime");
    let sockets_handle = socket_rt.handle().clone();
    let mut running = sockets::Running::default();
    // The sites' Unix sockets before any port: two processes share a port (SO_REUSEPORT), so one
    // that opened its ports and then found a socket taken would have got some of the other's
    // connections, and dropped them. Those who come before the workers run wait for them.
    let (mut unix, lines) = unix::Listeners::new(workers);
    let errors = unix.apply(&first_unix, &sockets_handle);
    if !errors.is_empty() {
        give_up(&mut unix, &mut running, &sockets_handle, &errors);
    }
    // Then every worker's sockets on the ports: a port taken fails the start, not a worker later.
    let mut https: Vec<(u16, bool)> = Vec::new();
    if serve_https {
        https.push((https_port, local || https_local_ports.contains(&https_port)));
        https.extend(https_more.iter().map(|p| (*p, local || https_local_ports.contains(p))));
    }
    let http: Vec<(u16, bool)> = std::iter::once((http_port, http_local)).filter(|(p, _)| *p > 0).chain(http_more).collect();
    let socks = match open_ports(workers, &mut https, &http) {
        Ok(s) => s,
        Err(e) => give_up(&mut unix, &mut running, &sockets_handle, &[e]),
    };
    if let Some((p, _)) = https.first() {
        https_port = *p;
    }
    for (i, ((https, http), line)) in socks.into_iter().zip(lines).enumerate() {
        let shared = shared.clone();
        std::thread::Builder::new()
            .name(format!("worker-{i}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
                rt.block_on(server::worker(shared, https, http, line));
            })
            .expect("thread");
    }
    // The sockets of unix-sockets.
    sockets::OWN_PORT.store(if serve_https { https_port } else { 0 }, std::sync::atomic::Ordering::Relaxed);
    for e in running.apply(first_sockets, &sockets_handle) {
        log::info(&format!("Error: {e}"));
    }
    // HTTP/3 on the config's UDP ports: on the sockets' runtime, every core.
    for (port, local) in &quic_ports {
        let _in = socket_rt.enter();
        match h3::start(*port, *local, resolver.clone(), shared.routes.clone()) {
            Ok(()) => log::info(&format!("HTTP/3 on UDP {port}")),
            Err(e) => give_up(&mut unix, &mut running, &sockets_handle, &[e]),
        }
    }
    // Certificates Argentum issues itself (tls letsencrypt, tls cloudflare): issued and renewed.
    acme::start(&sockets_handle, shared.routes.clone());
    api::loaded();
    if let Some(at) = tuning::get().api_listen.clone() {
        match api::start(&sockets_handle, &at) {
            Ok(()) => log::info(&format!("API on {at}{}", if tuning::get().api_write { ", writes on" } else { "" })),
            Err(e) => log::info(&format!("Error: {e}")),
        }
    }
    if let Some(at) = tuning::get().status_listen.clone() {
        match api::start_status(&sockets_handle, &at) {
            Ok(()) => log::info(&format!("stub_status on {at}")),
            Err(e) => log::info(&format!("Error: {e}")),
        }
    }
    let pid = std::process::id().to_string();
    let pidfile = PIDFILES.iter().find(|p| std::fs::write(p, &pid).is_ok());
    let mut nofile = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut nofile) };
    let mut on: Vec<String> = first_unix.iter().map(|u| format!("unix:{}", u.path)).collect();
    if serve_https || on.is_empty() {
        on.insert(0, format!("{}:{https_port}", if local { "127.0.0.1" } else { "" }));
    }
    log::info(&format!("Argentum {} on {} and :{}, {workers} workers, {} open files", env!("CARGO_PKG_VERSION"), on.join(", "), http_port, nofile.rlim_cur));

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("runtime");
    rt.block_on(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut hup = signal(SignalKind::hangup()).expect("signal");
        let mut usr1 = signal(SignalKind::user_defined1()).expect("signal");
        let mut term = signal(SignalKind::terminate()).expect("signal");
        let mut int = signal(SignalKind::interrupt()).expect("signal");
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            let reload = tokio::select! {
                _ = hup.recv() => true,
                _ = usr1.recv() => true,
                _ = tick.tick() => false,
                _ = term.recv() => break,
                _ = int.recv() => break,
            };
            if reload {
                match tuning::load(&a.conf) {
                    Ok(t) => tuning::set(t),
                    Err(e) => log::info(&format!("settings.conf: {e}: the old settings stay")),
                }
                match load(&a) {
                    Ok((cfg, certs)) => {
                        resolver.certs.store(Arc::new(tls::CertsHolder(certs)));
                        shared.tls.store(tls::server_config(resolver.clone(), cfg.h1, cfg.h2));
                        if let Err(e) = tls::set_mtls(&cfg, resolver.clone()) {
                            log::info(&format!("Error: client certificates: {e}: the old ones stay"));
                        }
                        let passed = wanted_sockets(&a, &cfg);
                        // A path may go from a site to a `stream` (and back: what is passed on no
                        // more closes before the sites' new sockets are made).
                        for s in &passed {
                            if let sockets::Addr::Unix(p) = &s.listen {
                                unix.give_way(p);
                            }
                        }
                        for e in running.apply(passed, &sockets_handle) {
                            log::info(&format!("Error: {e}"));
                        }
                        let n = cfg.sites.len();
                        let sites_unix = cfg.unix_listens.clone();
                        shared.routes.store(Arc::new(proxy::Compiled::new(cfg)));
                        for e in unix.apply(&sites_unix, &sockets_handle) {
                            log::info(&format!("Error: {e}"));
                        }
                        api::GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        api::loaded();
                        log::detail(&format!("reloaded: {n} sites"));
                        log::info("config reloaded");
                        acme::wake();
                    }
                    Err(e) => log::info(&format!("reload failed, the old config stays: {e}")),
                }
            } else if resolver.certs.load().0.changed() {
                // A certificate renewed in place.
                match load(&a) {
                    Ok((_, certs)) => {
                        resolver.certs.store(Arc::new(tls::CertsHolder(certs)));
                        log::info("certificates reloaded");
                    }
                    Err(e) => log::error("certificates", &e),
                }
            }
        }
        running.close_all(&sockets_handle);
        unix.close_all();
        // stop_grace: no new connections (the listeners close, HTTP/3 takes none), the open ones
        // told to finish and given this long; a second signal ends it at once.
        let grace = tuning::get().stop_grace;
        if !grace.is_zero() {
            server::stop();
            let open = || server::OPEN.load(std::sync::atomic::Ordering::Relaxed) + server::H3_OPEN.load(std::sync::atomic::Ordering::Relaxed) + sockets::OPEN.load(std::sync::atomic::Ordering::Relaxed);
            log::info(&format!("stopping: {} connections, {}s at most", open(), grace.as_secs()));
            let end = tokio::time::Instant::now() + grace;
            while open() > 0 && tokio::time::Instant::now() < end {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    _ = term.recv() => break,
                    _ = int.recv() => break,
                }
            }
        }
    });
    if let Some(p) = pidfile {
        std::fs::remove_file(p).ok();
    }
    log::info("stopped");
    std::process::exit(0);
}
