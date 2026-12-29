//! The status and control API, on the paths of NGINX Plus's (version 9), and the same numbers for
//! Prometheus at /metrics. Off unless settings.conf's `api_listen` names where; changes
//! (servers added, weighed, drained, taken away; counters reset) only with `api_write on`.
//!
//!   GET    /api/                                       the versions: [1..9]
//!   GET    /api/9/nginx                                version, pid, reloads, times
//!   GET    /api/9/connections                          accepted, dropped, active, idle
//!   GET    /api/9/ssl                                  handshakes, failed, session reuses
//!   GET    /api/9/http/requests                        total, current
//!   GET    /api/9/http/upstreams[/{name}]              groups, their servers and counters
//!   DELETE /api/9/http/upstreams/{name}                its counters back to zero
//!   GET    /api/9/http/upstreams/{name}/servers[/{id}] servers as configured
//!   POST   /api/9/http/upstreams/{name}/servers        a server added: {"server": "host:port", ...}
//!   PATCH  /api/9/http/upstreams/{name}/servers/{id}   weight, max_conns, max_fails, fail_timeout,
//!                                                      slow_start, down, drain, route
//!   DELETE /api/9/http/upstreams/{name}/servers/{id}   a server taken away
//!   GET    /api/9/http/limit_reqs[/{zone}]             passed, delayed, rejected
//!   GET    /api/9/http/limit_conns[/{zone}]            passed, rejected
//!   GET    /metrics                                    all of it for Prometheus

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde_json::{json, Map, Value};

use crate::balance::{now_ms, Group, Peer};
use crate::config::{PeerOpts, Upstream};

pub const VERSION: u32 = 9;
/// Reloads done; when the config was last loaded (Unix ms).
pub static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
pub static LOADED_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn loaded() {
    LOADED_AT.store(unix_ms(), Relaxed);
}

fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// A Unix time in ms as ISO 8601 (UTC), as NGINX Plus writes times.
pub fn iso(ms: u64) -> String {
    let secs = ms / 1000;
    let (d, s) = ((secs / 86400) as i64, secs % 86400);
    // Civil from days (Howard Hinnant's).
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z", s / 3600, s % 3600 / 60, s % 60, ms % 1000)
}

/// A monotonic time of balance.rs's clock as a Unix time.
fn wall(mono_ms: u64) -> u64 {
    unix_ms().saturating_sub(now_ms().saturating_sub(mono_ms))
}

type Resp = Response<Full<Bytes>>;

fn reply(status: StatusCode, v: &Value) -> Resp {
    let mut r = Response::new(Full::new(Bytes::from(serde_json::to_vec_pretty(v).unwrap_or_default())));
    *r.status_mut() = status;
    r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("application/json"));
    r
}

fn error(status: StatusCode, code: &str, text: &str) -> Resp {
    reply(status, &json!({ "error": { "status": status.as_u16(), "text": text, "code": code }, "request_id": format!("{:016x}", crate::balance::hash64(&unix_ms().to_le_bytes())) }))
}

pub fn peer_json(p: &Peer, now: u64, single: bool, checked: bool) -> Value {
    let r: Vec<u64> = p.responses.iter().map(|x| x.load(Relaxed)).collect();
    let mut v = json!({
        "id": p.id,
        "server": p.up.addr,
        "name": p.up.addr,
        "backup": p.backup.load(Relaxed),
        "weight": p.weight.load(Relaxed),
        "state": p.state(now, single, checked),
        "active": p.active.load(Relaxed),
        "requests": p.requests.load(Relaxed),
        "header_time": p.header_time_us.load(Relaxed) / 1000,
        "responses": { "1xx": r[0], "2xx": r[1], "3xx": r[2], "4xx": r[3], "5xx": r[4], "total": r.iter().sum::<u64>() },
        "fails": p.fails_total.load(Relaxed),
        "unavail": p.unavail.load(Relaxed),
        "health_checks": {
            "checks": p.hc_checks.load(Relaxed),
            "fails": p.hc_fails.load(Relaxed),
            "unhealthy": p.hc_unhealthy.load(Relaxed),
            "last_passed": p.hc_last_passed.load(Relaxed),
        },
        "downtime": p.downtime_ms.load(Relaxed),
        "route": p.route,
    });
    let m = p.max_conns.load(Relaxed);
    if m > 0 {
        v["max_conns"] = json!(m);
    }
    let sel = p.selected_ms.load(Relaxed);
    if sel > 0 {
        v["selected"] = json!(iso(wall(sel)));
    }
    v
}

fn server_json(p: &Peer) -> Value {
    json!({
        "id": p.id,
        "server": p.up.addr,
        "weight": p.weight.load(Relaxed),
        "max_conns": p.max_conns.load(Relaxed),
        "max_fails": p.max_fails.load(Relaxed),
        "fail_timeout": format!("{}s", p.fail_timeout_ms.load(Relaxed) / 1000),
        "slow_start": format!("{}s", p.slow_start_ms.load(Relaxed) / 1000),
        "route": p.route,
        "backup": p.backup.load(Relaxed),
        "down": p.down.load(Relaxed),
        "drain": p.drain.load(Relaxed),
    })
}

pub fn group_json(g: &Group) -> Value {
    let peers = g.peers.load();
    let lb = g.lb.load();
    let now = now_ms();
    let single = peers.len() == 1;
    let checked = lb.health.is_some();
    let mut v = json!({
        "peers": peers.iter().map(|p| peer_json(p, now, single, checked)).collect::<Vec<_>>(),
        "keepalive": 0,
        "zombies": g.zombies.load(Relaxed),
        "zone": g.name,
    });
    if let Some((size, _)) = lb.queue {
        v["queue"] = json!({ "size": g.queued.load(Relaxed), "max_size": size, "overflows": g.queue_overflows.load(Relaxed) + g.queue_timeouts.load(Relaxed) });
    }
    v
}

/// Reads a JSON body (at most 64 KB).
async fn body_json(req: Request<Incoming>) -> Result<Map<String, Value>, Resp> {
    let b = http_body_util::Limited::new(req.into_body(), 64 << 10).collect().await.map_err(|_| error(StatusCode::BAD_REQUEST, "BodyReadError", "the body could not be read"))?.to_bytes();
    match serde_json::from_slice::<Value>(&b) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(error(StatusCode::BAD_REQUEST, "JsonError", "the body is not a JSON object")),
    }
}

fn time_field(m: &Map<String, Value>, k: &str) -> Result<Option<Duration>, Resp> {
    match m.get(k) {
        None => Ok(None),
        Some(Value::Number(n)) => Ok(Some(Duration::from_secs(n.as_u64().unwrap_or(0)))),
        Some(Value::String(s)) => crate::tuning::time(s, false).map(Some).ok_or_else(|| error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", &format!("{k}: not a time"))),
        _ => Err(error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", &format!("{k}: not a time"))),
    }
}

fn u32_field(m: &Map<String, Value>, k: &str) -> Result<Option<u32>, Resp> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => v.as_u64().map(|x| Some(x as u32)).ok_or_else(|| error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", &format!("{k}: not a number"))),
    }
}

fn bool_field(m: &Map<String, Value>, k: &str) -> Result<Option<bool>, Resp> {
    match m.get(k) {
        None => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or_else(|| error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", &format!("{k}: not true or false"))),
    }
}

const FIELDS: [&str; 10] = ["server", "weight", "max_conns", "max_fails", "fail_timeout", "slow_start", "route", "backup", "down", "drain"];

fn check_fields(m: &Map<String, Value>) -> Result<(), Resp> {
    if let Some(k) = m.keys().find(|k| !FIELDS.contains(&k.as_str()) && k.as_str() != "id" && k.as_str() != "service") {
        return Err(error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", &format!("unknown parameter \"{k}\"")));
    }
    Ok(())
}

/// Applies a PATCH (or a POST's options) to a server.
fn patch(p: &Peer, m: &Map<String, Value>) -> Result<(), Resp> {
    if let Some(w) = u32_field(m, "weight")? {
        p.weight.store(w.max(1), Relaxed);
    }
    if let Some(x) = u32_field(m, "max_conns")? {
        p.max_conns.store(x, Relaxed);
    }
    if let Some(x) = u32_field(m, "max_fails")? {
        p.max_fails.store(x, Relaxed);
    }
    if let Some(d) = time_field(m, "fail_timeout")? {
        p.fail_timeout_ms.store(d.as_millis() as u64, Relaxed);
    }
    if let Some(d) = time_field(m, "slow_start")? {
        p.slow_start_ms.store(d.as_millis() as u64, Relaxed);
    }
    if let Some(d) = bool_field(m, "down")? {
        p.set_down(d);
    }
    if let Some(d) = bool_field(m, "drain")? {
        p.drain.store(d, Relaxed);
    }
    Ok(())
}

fn add_server(g: &Group, m: &Map<String, Value>) -> Result<Arc<Peer>, Resp> {
    let Some(addr) = m.get("server").and_then(Value::as_str) else {
        return Err(error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", "\"server\" is needed"));
    };
    let addr = crate::config::unix_socket(addr).unwrap_or_else(|| addr.to_string());
    if g.peers.load().iter().any(|p| p.up.addr == addr) {
        return Err(error(StatusCode::CONFLICT, "UpstreamServerAlreadyExists", &format!("{addr} is in the group already")));
    }
    // As the group's servers are: their kind, TLS and PROXY settings.
    let like = g.peers.load().first().map(|p| p.up.clone()).unwrap_or_default();
    let tls = matches!(like.kind, crate::config::UpstreamKind::H1Tls | crate::config::UpstreamKind::H2Tls);
    let host = addr.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']']).to_string()).unwrap_or_default();
    let mut opts = PeerOpts { route: m.get("route").and_then(Value::as_str).map(str::to_string), backup: bool_field(m, "backup")?.unwrap_or(false), ..like.opts.clone() };
    opts.down = false;
    let up = Upstream { kind: like.kind.clone(), sni: if tls { Some(like.sni.clone().unwrap_or(host)) } else { None }, insecure: like.insecure, proxy_protocol: like.proxy_protocol, addr, opts };
    let id = g.add_server(up);
    let p = g.server(id).ok_or_else(|| error(StatusCode::INTERNAL_SERVER_ERROR, "Internal", "added and gone"))?;
    if let Err(e) = patch(&p, m) {
        g.remove_server(id);
        return Err(e);
    }
    g.reweighed();
    Ok(p)
}

fn reset(g: &Group) {
    for p in g.peers.load().iter() {
        p.requests.store(0, Relaxed);
        for r in &p.responses {
            r.store(0, Relaxed);
        }
        p.fails_total.store(0, Relaxed);
        p.unavail.store(0, Relaxed);
        p.hc_checks.store(0, Relaxed);
        p.hc_fails.store(0, Relaxed);
        p.hc_unhealthy.store(0, Relaxed);
        p.downtime_ms.store(0, Relaxed);
    }
    g.queue_overflows.store(0, Relaxed);
    g.queue_timeouts.store(0, Relaxed);
}

fn zone_counts(c: &crate::limits::Counts, conn: bool) -> Value {
    if conn {
        json!({ "passed": c.passed.load(Relaxed), "rejected": c.rejected.load(Relaxed), "rejected_dry_run": c.rejected_dry_run.load(Relaxed) })
    } else {
        json!({ "passed": c.passed.load(Relaxed), "delayed": c.delayed.load(Relaxed), "rejected": c.rejected.load(Relaxed), "delayed_dry_run": c.delayed_dry_run.load(Relaxed), "rejected_dry_run": c.rejected_dry_run.load(Relaxed) })
    }
}

/// One API request.
pub async fn serve(req: Request<Incoming>) -> Result<Resp, std::convert::Infallible> {
    if let Some(Some(t)) = TOKEN.get() {
        let got = req.headers().get(http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        if !got.is_some_and(|g| crate::auth::eq_ct(g.trim().as_bytes(), t.as_bytes())) {
            let mut r = error(StatusCode::UNAUTHORIZED, "Unauthorized", "a token is needed (Authorization: Bearer)");
            r.headers_mut().insert(http::header::WWW_AUTHENTICATE, http::HeaderValue::from_static("Bearer"));
            return Ok(r);
        }
    }
    Ok(route(req).await.unwrap_or_else(|e| e))
}

/// The token the API asks for (api_token_file), read once at start; None inside: none asked.
static TOKEN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

/// Whether a write may go: not from a page in a browser (it would send Origin, or a form's body
/// type), so that a site the admin has open cannot change the servers through a local API.
fn write_allowed(req: &Request<Incoming>) -> Result<(), Resp> {
    if req.headers().contains_key(http::header::ORIGIN) || req.headers().contains_key("sec-fetch-site") {
        return Err(error(StatusCode::FORBIDDEN, "Forbidden", "writes are not taken from browsers"));
    }
    let json = req.headers().get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim_start().to_ascii_lowercase().starts_with("application/json"));
    if matches!(*req.method(), Method::POST | Method::PATCH) && !json {
        return Err(error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "UnsupportedMediaType", "the body must be application/json"));
    }
    Ok(())
}

async fn route(req: Request<Incoming>) -> Result<Resp, Resp> {
    let path = req.uri().path().trim_end_matches('/').to_string();
    let m = req.method().clone();
    let write = crate::tuning::get().api_write;
    if path == "/metrics" && m == Method::GET {
        let mut r = Response::new(Full::new(Bytes::from(metrics())));
        r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static("text/plain; version=0.0.4"));
        return Ok(r);
    }
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.first() != Some(&"api") {
        return Err(error(StatusCode::NOT_FOUND, "PathNotFound", "path not found"));
    }
    if parts.len() == 1 {
        return Ok(reply(StatusCode::OK, &json!((1..=VERSION).collect::<Vec<_>>())));
    }
    let ver: u32 = parts[1].parse().unwrap_or(0);
    if ver == 0 || ver > VERSION {
        return Err(error(StatusCode::NOT_FOUND, "UnknownVersion", "unknown version"));
    }
    let rest = &parts[2..];
    if m != Method::GET && m != Method::HEAD && !write {
        return Err(error(StatusCode::METHOD_NOT_ALLOWED, "MethodDisabled", "write access is off (settings.conf: api_write on)"));
    }
    if m != Method::GET && m != Method::HEAD {
        write_allowed(&req)?;
    }
    match (m.clone(), rest) {
        (_, []) => Ok(reply(StatusCode::OK, &json!(["nginx", "connections", "ssl", "http"]))),
        (Method::GET, ["nginx"]) => Ok(reply(
            StatusCode::OK,
            &json!({
                "version": "1.27.4",
                "build": format!("argentum {}", env!("CARGO_PKG_VERSION")),
                "generation": GENERATION.load(Relaxed),
                "load_timestamp": iso(LOADED_AT.load(Relaxed)),
                "timestamp": iso(unix_ms()),
                "pid": std::process::id(),
                "ppid": unsafe { libc::getppid() },
            }),
        )),
        (Method::GET, ["connections"]) => {
            let active = crate::server::OPEN.load(Relaxed) as u64;
            Ok(reply(StatusCode::OK, &json!({ "accepted": crate::server::ACCEPTED.load(Relaxed), "dropped": crate::server::DROPPED.load(Relaxed), "active": active, "idle": 0 })))
        }
        (Method::GET, ["ssl"]) => Ok(reply(StatusCode::OK, &json!({ "handshakes": crate::server::HANDSHAKES.load(Relaxed), "handshakes_failed": crate::server::HANDSHAKES_FAILED.load(Relaxed), "session_reuses": crate::server::SESSION_REUSES.load(Relaxed) }))),
        (Method::GET, ["http"]) => Ok(reply(StatusCode::OK, &json!(["requests", "upstreams", "limit_reqs", "limit_conns"]))),
        (Method::GET, ["http", "requests"]) => Ok(reply(StatusCode::OK, &json!({ "total": crate::proxy::REQUESTS.load(Relaxed), "current": crate::proxy::CURRENT.load(Relaxed) }))),
        (Method::GET, ["http", "upstreams"]) => {
            let mut o = Map::new();
            for g in crate::balance::groups() {
                o.insert(g.name.clone(), group_json(&g));
            }
            Ok(reply(StatusCode::OK, &Value::Object(o)))
        }
        (_, ["http", "upstreams", name, tail @ ..]) => {
            let name = percent_decode(name);
            let g = crate::balance::group(&name).ok_or_else(|| error(StatusCode::NOT_FOUND, "UpstreamNotFound", &format!("upstream not found: \"{name}\"")))?;
            upstream(req, m, &g, tail).await
        }
        (Method::GET, ["http", "limit_reqs"]) => Ok(reply(StatusCode::OK, &Value::Object(crate::limits::all_req_zones().iter().map(|z| (z.name.clone(), zone_counts(&z.counts, false))).collect()))),
        (Method::GET, ["http", "limit_reqs", z]) => crate::limits::all_req_zones().iter().find(|x| x.name == *z).map(|x| reply(StatusCode::OK, &zone_counts(&x.counts, false))).ok_or_else(|| error(StatusCode::NOT_FOUND, "LimitReqNotFound", "limit_req not found")),
        (Method::GET, ["http", "limit_conns"]) => Ok(reply(StatusCode::OK, &Value::Object(crate::limits::all_conn_zones().iter().map(|z| (z.name.clone(), zone_counts(&z.counts, true))).collect()))),
        (Method::GET, ["http", "limit_conns", z]) => crate::limits::all_conn_zones().iter().find(|x| x.name == *z).map(|x| reply(StatusCode::OK, &zone_counts(&x.counts, true))).ok_or_else(|| error(StatusCode::NOT_FOUND, "LimitConnNotFound", "limit_conn not found")),
        (Method::GET, _) => Err(error(StatusCode::NOT_FOUND, "PathNotFound", "path not found")),
        _ => Err(error(StatusCode::METHOD_NOT_ALLOWED, "MethodNotSupported", "method not supported")),
    }
}

async fn upstream(req: Request<Incoming>, m: Method, g: &Arc<Group>, tail: &[&str]) -> Result<Resp, Resp> {
    let id_of = |s: &str| s.parse::<u32>().ok().and_then(|id| g.server(id)).ok_or_else(|| error(StatusCode::NOT_FOUND, "UpstreamServerNotFound", &format!("server not found: {s}")));
    match (m, tail) {
        (Method::GET, []) => Ok(reply(StatusCode::OK, &group_json(g))),
        (Method::DELETE, []) => {
            reset(g);
            Ok(Response::builder().status(StatusCode::NO_CONTENT).body(Full::new(Bytes::new())).expect("response"))
        }
        (Method::GET, ["servers"]) => Ok(reply(StatusCode::OK, &json!(g.peers.load().iter().map(|p| server_json(p)).collect::<Vec<_>>()))),
        (Method::POST, ["servers"]) => {
            let b = body_json(req).await?;
            check_fields(&b)?;
            let p = add_server(g, &b)?;
            crate::log::info(&format!("upstream {}: {} added through the API", g.name, p.up.addr));
            Ok(reply(StatusCode::CREATED, &server_json(&p)))
        }
        (Method::GET, ["servers", id]) => Ok(reply(StatusCode::OK, &server_json(id_of(id)?.as_ref()))),
        (Method::PATCH, ["servers", id]) => {
            let p = id_of(id)?;
            let b = body_json(req).await?;
            check_fields(&b)?;
            if b.contains_key("server") && b.get("server").and_then(Value::as_str) != Some(p.up.addr.as_str()) {
                return Err(error(StatusCode::BAD_REQUEST, "UpstreamConfFormatError", "\"server\" cannot be changed: take it away and add another"));
            }
            patch(&p, &b)?;
            g.reweighed();
            Ok(reply(StatusCode::OK, &server_json(&p)))
        }
        (Method::DELETE, ["servers", id]) => {
            let p = id_of(id)?;
            g.remove_server(p.id);
            crate::log::info(&format!("upstream {}: {} taken away through the API", g.name, p.up.addr));
            Ok(reply(StatusCode::OK, &json!(g.peers.load().iter().map(|p| server_json(p)).collect::<Vec<_>>())))
        }
        (Method::GET, _) => Err(error(StatusCode::NOT_FOUND, "PathNotFound", "path not found")),
        _ => Err(error(StatusCode::METHOD_NOT_ALLOWED, "MethodNotSupported", "method not supported")),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Prometheus's text format, named as nginx-prometheus-exporter names NGINX Plus's numbers.
pub fn metrics() -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
    let mut gauge = |name: &str, help: &str, kind: &str, rows: Vec<(String, u64)>| {
        let _ = writeln!(o, "# HELP {name} {help}\n# TYPE {name} {kind}");
        for (labels, v) in rows {
            if labels.is_empty() {
                let _ = writeln!(o, "{name} {v}");
            } else {
                let _ = writeln!(o, "{name}{{{labels}}} {v}");
            }
        }
    };
    gauge("nginxplus_up", "Status of the last metric scrape", "gauge", vec![(String::new(), 1)]);
    gauge("nginxplus_connections_accepted", "Accepted client connections", "counter", vec![(String::new(), crate::server::ACCEPTED.load(Relaxed))]);
    gauge("nginxplus_connections_dropped", "Dropped client connections", "counter", vec![(String::new(), crate::server::DROPPED.load(Relaxed))]);
    gauge("nginxplus_connections_active", "Active client connections", "gauge", vec![(String::new(), crate::server::OPEN.load(Relaxed) as u64)]);
    gauge("nginxplus_http_requests_total", "Total http requests", "counter", vec![(String::new(), crate::proxy::REQUESTS.load(Relaxed))]);
    gauge("nginxplus_http_requests_current", "Current http requests", "gauge", vec![(String::new(), crate::proxy::CURRENT.load(Relaxed))]);
    gauge("nginxplus_ssl_handshakes", "Successful SSL handshakes", "counter", vec![(String::new(), crate::server::HANDSHAKES.load(Relaxed))]);
    gauge("nginxplus_ssl_handshakes_failed", "Failed SSL handshakes", "counter", vec![(String::new(), crate::server::HANDSHAKES_FAILED.load(Relaxed))]);
    gauge("nginxplus_ssl_session_reuses", "Session reuses during SSL handshake", "counter", vec![(String::new(), crate::server::SESSION_REUSES.load(Relaxed))]);
    let groups = crate::balance::groups();
    let now = now_ms();
    let mut state = Vec::new();
    let mut active = Vec::new();
    let mut requests = Vec::new();
    let mut responses = Vec::new();
    let mut fails = Vec::new();
    let mut unavail = Vec::new();
    let mut hc_checks = Vec::new();
    let mut hc_fails = Vec::new();
    let mut hc_unhealthy = Vec::new();
    let mut header_time = Vec::new();
    let mut downtime = Vec::new();
    for g in &groups {
        let peers = g.peers.load();
        let single = peers.len() == 1;
        let checked = g.lb.load().health.is_some();
        for p in peers.iter() {
            let l = format!("upstream=\"{}\",server=\"{}\"", esc(&g.name), esc(&p.up.addr));
            // nginx-prometheus-exporter's numbers: up 1, draining 2, down 3, unavail 4, checking 5, unhealthy 6.
            let st = match p.state(now, single, checked) {
                "up" => 1,
                "draining" => 2,
                "down" => 3,
                "unavail" => 4,
                "checking" => 5,
                _ => 6,
            };
            state.push((l.clone(), st));
            active.push((l.clone(), p.active.load(Relaxed) as u64));
            requests.push((l.clone(), p.requests.load(Relaxed)));
            for (i, code) in ["1xx", "2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
                responses.push((format!("{l},code=\"{code}\""), p.responses[i].load(Relaxed)));
            }
            fails.push((l.clone(), p.fails_total.load(Relaxed)));
            unavail.push((l.clone(), p.unavail.load(Relaxed)));
            hc_checks.push((l.clone(), p.hc_checks.load(Relaxed)));
            hc_fails.push((l.clone(), p.hc_fails.load(Relaxed)));
            hc_unhealthy.push((l.clone(), p.hc_unhealthy.load(Relaxed)));
            header_time.push((l.clone(), p.header_time_us.load(Relaxed) / 1000));
            downtime.push((l, p.downtime_ms.load(Relaxed)));
        }
    }
    gauge("nginxplus_upstream_server_state", "Current state (1 up, 2 draining, 3 down, 4 unavail, 5 checking, 6 unhealthy)", "gauge", state);
    gauge("nginxplus_upstream_server_active", "Active connections", "gauge", active);
    gauge("nginxplus_upstream_server_requests", "Total client requests", "counter", requests);
    gauge("nginxplus_upstream_server_responses", "Total responses sent to clients", "counter", responses);
    gauge("nginxplus_upstream_server_fails", "Number of unsuccessful attempts to communicate with the server", "counter", fails);
    gauge("nginxplus_upstream_server_unavail", "How many times the server became unavailable for client requests", "counter", unavail);
    gauge("nginxplus_upstream_server_health_checks_checks", "Total health check requests", "counter", hc_checks);
    gauge("nginxplus_upstream_server_health_checks_fails", "Failed health checks", "counter", hc_fails);
    gauge("nginxplus_upstream_server_health_checks_unhealthy", "How many times the server became unhealthy", "counter", hc_unhealthy);
    gauge("nginxplus_upstream_server_header_time", "Average time to get the response header from the server (ms)", "gauge", header_time);
    gauge("nginxplus_upstream_server_downtime", "Total time the server was in unusable states (ms)", "counter", downtime);
    let mut q = Vec::new();
    let mut qo = Vec::new();
    for g in &groups {
        if g.lb.load().queue.is_some() {
            let l = format!("upstream=\"{}\"", esc(&g.name));
            q.push((l.clone(), g.queued.load(Relaxed) as u64));
            qo.push((l, g.queue_overflows.load(Relaxed) + g.queue_timeouts.load(Relaxed)));
        }
    }
    gauge("nginxplus_upstream_queue_size", "Requests in the queue", "gauge", q);
    gauge("nginxplus_upstream_queue_overflows", "Requests rejected from a full queue or one that timed out", "counter", qo);
    let mut lr = Vec::new();
    for z in crate::limits::all_req_zones() {
        for (k, n) in [("passed", &z.counts.passed), ("delayed", &z.counts.delayed), ("rejected", &z.counts.rejected), ("delayed_dry_run", &z.counts.delayed_dry_run), ("rejected_dry_run", &z.counts.rejected_dry_run)] {
            lr.push((format!("zone=\"{}\",result=\"{k}\"", esc(&z.name)), n.load(Relaxed)));
        }
    }
    gauge("nginxplus_limit_requests", "Requests by limit_req zone and result", "counter", lr);
    let mut lc = Vec::new();
    for z in crate::limits::all_conn_zones() {
        for (k, n) in [("passed", &z.counts.passed), ("rejected", &z.counts.rejected), ("rejected_dry_run", &z.counts.rejected_dry_run)] {
            lc.push((format!("zone=\"{}\",result=\"{k}\"", esc(&z.name)), n.load(Relaxed)));
        }
    }
    gauge("nginxplus_limit_connections", "Connections by limit_conn zone and result", "counter", lc);
    o
}

/// Runs the API where settings.conf's api_listen says: `host:port` or `unix:/path`.
pub fn start(rt: &tokio::runtime::Handle, at: &str) -> Result<(), String> {
    let t = crate::tuning::get();
    let token = match &t.api_token_file {
        Some(path) => Some(read_token(path)?),
        None => None,
    };
    // On TCP: anyone who reaches the port. A token, unless it is loopback and read only.
    if !at.starts_with("unix:") && token.is_none() {
        let addr: std::net::SocketAddr = at.parse().map_err(|_| format!("api_listen {at}: host:port or unix:/path"))?;
        if !addr.ip().is_loopback() {
            return Err(format!("api_listen {at}: an address others reach needs a token (settings.conf: api_token_file)"));
        }
        if t.api_write {
            crate::log::info(&format!("Warning: api_listen {at}: writes without a token: any process on this machine may change the servers (settings.conf: api_token_file)"));
        }
    }
    let _ = TOKEN.set(token);
    // The socket: root's only.
    listen(rt, "api_listen", at, Some(0o600), serve)
}

/// The token in a file: one line, at least 16 characters, readable by its owner only.
fn read_token(path: &str) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("api_token_file {path}: {e}"))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("api_token_file {path}: others may read it (chmod 600)"));
    }
    let t = std::fs::read_to_string(path).map_err(|e| format!("api_token_file {path}: {e}"))?.trim().to_string();
    if t.len() < 16 || t.contains(char::is_whitespace) {
        return Err(format!("api_token_file {path}: one token of 16 characters or more"));
    }
    Ok(t)
}

/// nginx's stub_status, word for word:
/// the client connections open now (HTTP/3's too), those accepted and handled, the requests so
/// far; Writing: requests being answered (a tunnel is one till it closes), Waiting: connections between requests.
pub fn stub_status() -> String {
    let open = crate::server::OPEN.load(Relaxed) as u64 + crate::server::H3_OPEN.load(Relaxed) as u64;
    let accepted = crate::server::ACCEPTED.load(Relaxed) + crate::server::H3_ACCEPTED.load(Relaxed);
    let handled = accepted.saturating_sub(crate::server::DROPPED.load(Relaxed));
    let current = crate::proxy::CURRENT.load(Relaxed);
    format!("Active connections: {open} \nserver accepts handled requests\n {accepted} {handled} {} \nReading: 0 Writing: {current} Waiting: {} \n", crate::proxy::REQUESTS.load(Relaxed), open.saturating_sub(current))
}

/// stub_status where settings.conf's status_listen says, for any path but `/waf`, which has the
/// counts of `count` as JSON: a Unix socket anyone may open (0666), one left by a process that did
/// not stop cleanly taken away first.
pub fn start_status(rt: &tokio::runtime::Handle, at: &str) -> Result<(), String> {
    listen(rt, "status_listen", at, Some(0o666), |req| async move {
        let (text, kind) = match req.uri().path() {
            // One at a time, on a thread that serves no one: there may be many thousands of values.
            "/waf" => {
                static ONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
                let _one = ONE.lock().await;
                (tokio::task::spawn_blocking(crate::counts::json).await.unwrap_or_default(), "application/json")
            }
            _ => (stub_status(), "text/plain"),
        };
        let mut r = Response::new(Full::new(Bytes::from(text)));
        r.headers_mut().insert(http::header::CONTENT_TYPE, http::HeaderValue::from_static(kind));
        Ok::<_, std::convert::Infallible>(r)
    })
}

/// HTTP/1.1 on `host:port` or `unix:/path` (a Unix socket of this mode), on the runtime given.
fn listen<F, Fut>(rt: &tokio::runtime::Handle, what: &str, at: &str, mode: Option<u32>, svc: F) -> Result<(), String>
where
    F: Fn(Request<Incoming>) -> Fut + Copy + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<Resp, std::convert::Infallible>> + Send + 'static,
{
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    let at = at.to_string();
    if let Some(path) = at.strip_prefix("unix:") {
        if let Some(dir) = std::path::Path::new(path).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::remove_file(path);
        let l = std::os::unix::net::UnixListener::bind(path).map_err(|e| format!("{what} {at}: {e}"))?;
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).map_err(|e| format!("{what} {at}: {e}"))?;
        }
        l.set_nonblocking(true).map_err(|e| e.to_string())?;
        rt.spawn(async move {
            let Ok(l) = tokio::net::UnixListener::from_std(l) else { return };
            loop {
                let Ok((s, _)) = l.accept().await else { continue };
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(svc)).await;
                });
            }
        });
        return Ok(());
    }
    let addr: std::net::SocketAddr = at.parse().map_err(|_| format!("{what} {at}: host:port or unix:/path"))?;
    let l = std::net::TcpListener::bind(addr).map_err(|e| format!("{what} {at}: {e}"))?;
    l.set_nonblocking(true).map_err(|e| e.to_string())?;
    rt.spawn(async move {
        let Ok(l) = tokio::net::TcpListener::from_std(l) else { return };
        loop {
            let Ok((s, _)) = l.accept().await else { continue };
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(svc)).await;
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stub_status_as_nginx_writes_it() {
        // What a collector of nginx's counters looks for.
        let re = regex::Regex::new(r"(?s)Active connections:\s*(\d+).*?\n\s*(\d+)\s+(\d+)\s+(\d+)\s*\nReading:\s*(\d+)\s+Writing:\s*(\d+)\s+Waiting:\s*(\d+)").unwrap();
        let text = stub_status();
        let g = re.captures(&text).unwrap_or_else(|| panic!("{text:?}"));
        assert_eq!(g.len(), 8);
        assert!(text.starts_with("Active connections: ") && text.contains("\nserver accepts handled requests\n "), "{text:?}");
    }

    #[test]
    fn iso_times() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        assert_eq!(iso(951_782_400_000), "2000-02-29T00:00:00.000Z");
    }
}
