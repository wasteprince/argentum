//! nginx's proxy_cache: answers of servers kept on disk (proxy_cache_path), served again while
//! fresh, and while stale when the server fails (proxy_cache_use_stale).
//!
//! A file per key, named by the key's SHA-1: "RWC1", the time it goes stale, the status, the
//! headers, the body. What the cache holds is known in memory; a key not known there is looked
//! for on disk (a restart keeps the cache).

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Response, StatusCode};
use http_body_util::BodyExt;
use parking_lot::{Mutex, RwLock};

use crate::body::{Body, BoxError};

/// proxy_cache_path: where, how much, how long unused.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneConf {
    pub name: String,
    pub path: String,
    pub max_size: u64,
    pub inactive: u64,
}

/// A location's proxy_cache and its rules.
#[derive(Debug, Clone, Default)]
pub struct Rule {
    pub zone: String,
    pub key: String,
    /// proxy_cache_valid: statuses (empty: 200 301 302; 0: any) and seconds.
    pub valid: Vec<(Vec<u16>, u64)>,
    pub methods: Vec<String>,
    pub bypass: Vec<String>,
    pub no_cache: Vec<String>,
    /// proxy_cache_use_stale: error, timeout, http_500...; updating.
    pub use_stale: Vec<String>,
    /// proxy_ignore_headers: Cache-Control, Expires, Set-Cookie, X-Accel-Expires, Vary.
    pub ignore: Vec<String>,
    /// The longest body kept.
    pub max_body: u64,
}

struct Meta {
    used: u64,
    size: u64,
}

struct Zone {
    conf: ZoneConf,
    index: Mutex<HashMap<[u8; 20], Meta>>,
    size: AtomicU64,
}

static ZONES: LazyLock<RwLock<HashMap<String, Arc<Zone>>>> = LazyLock::new(Default::default);

/// The zones a config names; those already open keep what they hold.
pub fn set_zones(confs: &[ZoneConf]) {
    let mut z = ZONES.write();
    z.retain(|n, zone| confs.iter().any(|c| c.name == *n && *c == zone.conf));
    for c in confs {
        if z.contains_key(&c.name) {
            continue;
        }
        if let Err(e) = std::fs::create_dir_all(&c.path) {
            crate::log::error("proxy_cache_path", &format!("{}: {e}", c.path));
        }
        z.insert(c.name.clone(), Arc::new(Zone { conf: c.clone(), index: Mutex::new(HashMap::new()), size: AtomicU64::new(0) }));
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hash(key: &str) -> [u8; 20] {
    use sha1::Digest;
    sha1::Sha1::digest(key.as_bytes()).into()
}

fn file_of(zone: &Zone, h: &[u8; 20]) -> PathBuf {
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    PathBuf::from(&zone.conf.path).join(hex)
}

/// A request's place in the cache: its key, and the encodings it accepts, by which an answer
/// with `Vary: Accept-Encoding` is kept (a gzip one does not go to a client that cannot read it).
pub struct Key {
    pub key: String,
    pub accept_encoding: String,
}

impl Key {
    pub fn new(key: String, request: &HeaderMap) -> Key {
        let ae: Vec<&str> = request.get_all(http::header::ACCEPT_ENCODING).iter().filter_map(|v| v.to_str().ok()).map(str::trim).collect();
        Key { key, accept_encoding: ae.join(", ") }
    }

    /// The file of the answer for this request's encodings.
    fn variant(&self) -> [u8; 20] {
        hash(&format!("{}\naccept-encoding: {}", self.key, self.accept_encoding))
    }
}

/// The file under the key itself when its answers vary by encoding: it says to look for the
/// request's variant (nginx keeps such a mark too).
const VARIES: &[u8] = b"RWV1";

/// What the cache has for a key.
pub enum Look {
    Fresh(Response<Body>),
    Stale(Response<Body>),
    Miss,
}

fn decode(data: &[u8]) -> Option<(u64, Response<Body>)> {
    if data.len() < 18 || &data[..4] != b"RWC1" {
        return None;
    }
    let stale_at = u64::from_le_bytes(data[4..12].try_into().ok()?);
    let status = u16::from_le_bytes(data[12..14].try_into().ok()?);
    let hlen = u32::from_le_bytes(data[14..18].try_into().ok()?) as usize;
    let head = std::str::from_utf8(data.get(18..18 + hlen)?).ok()?;
    let body = Bytes::copy_from_slice(&data[18 + hlen..]);
    let mut r = Response::new(http_body_util::Full::new(body).map_err(|e| match e {}).boxed());
    *r.status_mut() = StatusCode::from_u16(status).ok()?;
    for line in head.lines() {
        if let Some((k, v)) = line.split_once(": ") {
            if let (Ok(k), Ok(v)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(v)) {
                r.headers_mut().append(k, v);
            }
        }
    }
    Some((stale_at, r))
}

pub async fn look(rule: &Rule, key: &Key) -> Look {
    let Some(zone) = ZONES.read().get(&rule.zone).cloned() else { return Look::Miss };
    let Some(mut data) = read(&zone, hash(&key.key)).await else { return Look::Miss };
    if data == VARIES {
        let Some(v) = read(&zone, key.variant()).await else { return Look::Miss };
        data = v;
    }
    let Some((stale_at, r)) = decode(&data) else { return Look::Miss };
    let t = now();
    if t < stale_at {
        Look::Fresh(r)
    } else {
        Look::Stale(r)
    }
}

/// A file of the cache, marked used; None (and forgotten) if it is gone.
async fn read(zone: &Zone, h: [u8; 20]) -> Option<Vec<u8>> {
    let Ok(data) = tokio::fs::read(file_of(zone, &h)).await else {
        if let Some(m) = zone.index.lock().remove(&h) {
            zone.size.fetch_sub(m.size, Ordering::Relaxed);
        }
        return None;
    };
    let t = now();
    let mut idx = zone.index.lock();
    let m = idx.entry(h).or_insert_with(|| {
        zone.size.fetch_add(data.len() as u64, Ordering::Relaxed);
        Meta { used: t, size: data.len() as u64 }
    });
    m.used = t;
    drop(idx);
    Some(data)
}

/// The request headers an answer varies by (Vary), lower case; none where proxy_ignore_headers
/// has Vary.
fn vary(rule: &Rule, h: &HeaderMap) -> Vec<String> {
    if rule.ignore.iter().any(|i| i.eq_ignore_ascii_case("Vary")) {
        return Vec::new();
    }
    h.get_all(http::header::VARY).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()).collect()
}

/// How long an answer may be kept, or None: not to be kept.
pub fn ttl(rule: &Rule, status: u16, h: &HeaderMap) -> Option<u64> {
    let ignored = |n: &str| rule.ignore.iter().any(|i| i.eq_ignore_ascii_case(n));
    if !ignored("Set-Cookie") && h.contains_key(http::header::SET_COOKIE) {
        return None;
    }
    // An answer that varies by a request header is one of several under one key: kept, it would
    // go to clients it was not made for (another's Cookie, Authorization, language). One that
    // varies by encoding alone (a gzip backend) is kept by the request's Accept-Encoding.
    if vary(rule, h).iter().any(|n| n != "accept-encoding") {
        return None;
    }
    if !ignored("X-Accel-Expires") {
        if let Some(v) = h.get("x-accel-expires").and_then(|v| v.to_str().ok()) {
            let v = v.trim();
            if let Some(at) = v.strip_prefix('@') {
                return at.parse::<u64>().ok().map(|a| a.saturating_sub(now())).filter(|s| *s > 0);
            }
            return v.parse::<u64>().ok().filter(|s| *s > 0);
        }
    }
    if !ignored("Cache-Control") {
        if let Some(cc) = h.get(http::header::CACHE_CONTROL).and_then(|v| v.to_str().ok()) {
            let cc = cc.to_ascii_lowercase();
            if cc.split(',').any(|d| matches!(d.trim(), "no-store" | "no-cache" | "private")) {
                return None;
            }
            let age = |name: &str| cc.split(',').find_map(|d| d.trim().strip_prefix(name).and_then(|v| v.strip_prefix('=')).and_then(|v| v.trim_matches('"').parse::<u64>().ok()));
            if let Some(a) = age("s-maxage").or_else(|| age("max-age")) {
                return (a > 0).then_some(a);
            }
        }
    }
    if !ignored("Expires") {
        if let Some(e) = h.get(http::header::EXPIRES).and_then(|v| v.to_str().ok()) {
            return httpdate(e).map(|at| at.saturating_sub(now())).filter(|s| *s > 0);
        }
    }
    rule.valid.iter().find(|(codes, _)| if codes.is_empty() { matches!(status, 200 | 301 | 302) } else { codes.contains(&0) || codes.contains(&status) }).map(|(_, s)| *s).filter(|s| *s > 0)
}

/// An HTTP date (IMF-fixdate) as seconds since 1970.
fn httpdate(s: &str) -> Option<u64> {
    // "Sun, 06 Nov 1994 08:49:37 GMT"
    let p: Vec<&str> = s.split_whitespace().collect();
    if p.len() != 6 {
        return None;
    }
    let day: u64 = p[1].parse().ok()?;
    let mon = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == p[2])? as u64 + 1;
    let year: u64 = p[3].parse().ok()?;
    let t: Vec<u64> = p[4].split(':').filter_map(|x| x.parse().ok()).collect();
    if t.len() != 3 || year < 1970 {
        return None;
    }
    // Days from civil (Howard Hinnant's).
    let (y, m) = if mon <= 2 { (year - 1, mon + 9) } else { (year, mon - 3) };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + t[0] * 3600 + t[1] * 60 + t[2])
}

/// The answer passed on, and kept once read through whole: under the key, or, if it varies by
/// encoding, under the request's variant, the key's own file a mark to look there.
pub fn store(rule: &Rule, key: &Key, ttl: u64, resp: Response<Body>) -> Response<Body> {
    let Some(zone) = ZONES.read().get(&rule.zone).cloned() else { return resp };
    let h = if vary(rule, resp.headers()).is_empty() {
        hash(&key.key)
    } else {
        let (zone, main) = (zone.clone(), hash(&key.key));
        tokio::task::spawn_blocking(move || write(&zone, main, VARIES.to_vec()));
        key.variant()
    };
    let (parts, body) = resp.into_parts();
    let mut head = String::new();
    for (k, v) in &parts.headers {
        if let Ok(v) = v.to_str() {
            head.push_str(k.as_str());
            head.push_str(": ");
            head.push_str(v);
            head.push('\n');
        }
    }
    let tee = Tee { body, zone, h, stale_at: now() + ttl, status: parts.status.as_u16(), head, got: Vec::new(), max: rule.max_body.max(1), over: false };
    Response::from_parts(parts, tee.boxed())
}

struct Tee {
    body: Body,
    zone: Arc<Zone>,
    h: [u8; 20],
    stale_at: u64,
    status: u16,
    head: String,
    got: Vec<u8>,
    max: u64,
    over: bool,
}

impl hyper::body::Body for Tee {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        let r = Pin::new(&mut this.body).poll_frame(cx);
        match &r {
            Poll::Ready(Some(Ok(f))) => {
                if let Some(d) = f.data_ref() {
                    if !this.over {
                        this.got.extend_from_slice(d);
                        if this.got.len() as u64 > this.max {
                            this.over = true;
                            this.got = Vec::new();
                        }
                    }
                }
            }
            Poll::Ready(Some(Err(_))) => this.over = true,
            Poll::Ready(None) if !this.over => {
                this.over = true;
                let mut data = Vec::with_capacity(18 + this.head.len() + this.got.len());
                data.extend_from_slice(b"RWC1");
                data.extend_from_slice(&this.stale_at.to_le_bytes());
                data.extend_from_slice(&this.status.to_le_bytes());
                data.extend_from_slice(&(this.head.len() as u32).to_le_bytes());
                data.extend_from_slice(this.head.as_bytes());
                data.extend_from_slice(&std::mem::take(&mut this.got));
                let (zone, h) = (this.zone.clone(), this.h);
                tokio::task::spawn_blocking(move || write(&zone, h, data));
            }
            _ => {}
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream() && self.over
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

fn write(zone: &Zone, h: [u8; 20], data: Vec<u8>) {
    let path = file_of(zone, &h);
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    if std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &path)).is_err() {
        std::fs::remove_file(&tmp).ok();
        return;
    }
    let size = data.len() as u64;
    let t = now();
    if let Some(old) = zone.index.lock().insert(h, Meta { used: t, size }) {
        zone.size.fetch_sub(old.size, Ordering::Relaxed);
    }
    zone.size.fetch_add(size, Ordering::Relaxed);
    trim(zone);
}

/// Unused past `inactive`, and the least used while over max_size: gone.
fn trim(zone: &Zone) {
    let t = now();
    let mut idx = zone.index.lock();
    let mut gone = Vec::new();
    idx.retain(|h, m| {
        let keep = t.saturating_sub(m.used) < zone.conf.inactive;
        if !keep {
            gone.push((*h, m.size));
        }
        keep
    });
    if zone.conf.max_size > 0 && zone.size.load(Ordering::Relaxed) > zone.conf.max_size {
        let mut by_use: Vec<([u8; 20], u64, u64)> = idx.iter().map(|(h, m)| (*h, m.used, m.size)).collect();
        by_use.sort_by_key(|x| x.1);
        let mut size = zone.size.load(Ordering::Relaxed);
        for (h, _, s) in by_use {
            if size <= zone.conf.max_size {
                break;
            }
            idx.remove(&h);
            gone.push((h, s));
            size = size.saturating_sub(s);
        }
    }
    drop(idx);
    for (h, s) in gone {
        zone.size.fetch_sub(s, Ordering::Relaxed);
        std::fs::remove_file(file_of(zone, &h)).ok();
    }
}

/// A size as nginx writes it: `10m`, `1g`, `512k`.
pub fn size(v: &str) -> Option<u64> {
    let v = v.trim().to_ascii_lowercase();
    let (n, mul) = match v.chars().last()? {
        'k' => (&v[..v.len() - 1], 1u64 << 10),
        'm' => (&v[..v.len() - 1], 1 << 20),
        'g' => (&v[..v.len() - 1], 1 << 30),
        _ => (&v[..], 1),
    };
    n.parse::<u64>().ok().map(|n| n * mul)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttls() {
        let rule = Rule { valid: vec![(vec![200], 60), (vec![0], 5)], ..Default::default() };
        let mut h = HeaderMap::new();
        assert_eq!(ttl(&rule, 200, &h), Some(60));
        assert_eq!(ttl(&rule, 404, &h), Some(5));
        h.insert("cache-control", "public, max-age=30".parse().unwrap());
        assert_eq!(ttl(&rule, 200, &h), Some(30));
        h.insert("cache-control", "private".parse().unwrap());
        assert_eq!(ttl(&rule, 200, &h), None);
        let mut h = HeaderMap::new();
        h.insert("set-cookie", "a=1".parse().unwrap());
        assert_eq!(ttl(&rule, 200, &h), None);
        // Vary: by encoding alone, kept (by the request's Accept-Encoding); by anything else, not.
        for (v, kept) in [("Accept-Encoding", true), ("accept-encoding, ", true), ("Cookie", false), ("Accept-Encoding, Accept-Language", false), ("*", false)] {
            let mut h = HeaderMap::new();
            h.insert("vary", v.parse().unwrap());
            h.insert("content-encoding", "gzip".parse().unwrap());
            assert_eq!(ttl(&rule, 200, &h).is_some(), kept, "Vary: {v}");
        }
        let a = Key::new("k".into(), &[(http::header::ACCEPT_ENCODING, "gzip".parse().unwrap())].into_iter().collect());
        let b = Key::new("k".into(), &HeaderMap::new());
        assert!(a.variant() != b.variant() && a.variant() != hash("k"));
        assert_eq!(httpdate("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784111777));
        assert_eq!(size("10m"), Some(10 << 20));
    }
}
