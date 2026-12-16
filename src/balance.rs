//! Upstream groups at work, as NGINX Plus runs them: servers picked by weight and method,
//! counted, taken out after failures (passive checks) or by background checks (active), sticky
//! sessions, a queue when all are busy, and the state the status API shows and changes.
//!
//! A group lives across reloads by its name: its servers keep their counters and health when
//! the config names them again. Servers added through the API last until the next reload (as in
//! NGINX Plus without a state file).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use arc_swap::ArcSwap;
use parking_lot::{Mutex, RwLock};

use crate::config::{Health, Lb, Method, PeerOpts, Upstream};

/// Milliseconds since the process began (never 0).
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

/// 64-bit FNV-1a, then mixed (splitmix64's end) so near keys land far apart.
pub fn hash64(b: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn rand64() -> u64 {
    thread_local! {
        static S: std::cell::Cell<u64> = std::cell::Cell::new(hash64(format!("{:?}{}", std::thread::current().id(), now_ms()).as_bytes()) | 1);
    }
    S.with(|s| {
        let mut x = s.get();
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        s.set(x);
        x
    })
}

/// One server of a group and all that is known of it.
pub struct Peer {
    pub id: u32,
    pub up: Upstream,
    /// Its name in the sticky cookie.
    pub route: String,
    pub weight: AtomicU32,
    pub max_conns: AtomicU32,
    pub backup: AtomicBool,
    pub down: AtomicBool,
    /// Takes no new clients, only those its sticky cookie names (NGINX Plus's drain).
    pub drain: AtomicBool,
    pub max_fails: AtomicU32,
    pub fail_timeout_ms: AtomicU64,
    pub slow_start_ms: AtomicU64,

    pub active: AtomicU32,
    pub requests: AtomicU64,
    /// 1xx to 5xx.
    pub responses: [AtomicU64; 5],
    /// Attempts that failed (no answer, or an answer that counts as one).
    pub fails_total: AtomicU64,
    /// Times it was taken out for failing.
    pub unavail: AtomicU64,
    fails: AtomicU32,
    fail_start: AtomicU64,
    unavail_until: AtomicU64,

    pub healthy: AtomicBool,
    pub hc_checks: AtomicU64,
    pub hc_fails: AtomicU64,
    pub hc_unhealthy: AtomicU64,
    pub hc_last_passed: AtomicBool,
    hc_ok_streak: AtomicU32,
    hc_bad_streak: AtomicU32,

    /// When it last came back (slow start counts from here); 0: always was.
    back_since: AtomicU64,
    /// When it went out of use; 0: in use.
    down_since: AtomicU64,
    pub downtime_ms: AtomicU64,
    pub selected_ms: AtomicU64,
    /// Average time to the response's headers, microseconds (moving average).
    pub header_time_us: AtomicU64,
    /// Smooth weighted round robin's current weight.
    cw: AtomicI64,
}

impl Peer {
    pub fn new(id: u32, up: Upstream, mandatory: bool) -> Peer {
        let route = up.opts.route.clone().unwrap_or_else(|| format!("{:016x}", hash64(up.addr.as_bytes())));
        let p = Peer {
            id,
            route,
            weight: AtomicU32::new(up.opts.weight.max(1)),
            max_conns: AtomicU32::new(up.opts.max_conns),
            backup: AtomicBool::new(up.opts.backup),
            down: AtomicBool::new(up.opts.down),
            drain: AtomicBool::new(false),
            max_fails: AtomicU32::new(up.opts.max_fails),
            fail_timeout_ms: AtomicU64::new(up.opts.fail_timeout.as_millis() as u64),
            slow_start_ms: AtomicU64::new(up.opts.slow_start.as_millis() as u64),
            active: AtomicU32::new(0),
            requests: AtomicU64::new(0),
            responses: Default::default(),
            fails_total: AtomicU64::new(0),
            unavail: AtomicU64::new(0),
            fails: AtomicU32::new(0),
            fail_start: AtomicU64::new(0),
            unavail_until: AtomicU64::new(0),
            healthy: AtomicBool::new(!mandatory),
            hc_checks: AtomicU64::new(0),
            hc_fails: AtomicU64::new(0),
            hc_unhealthy: AtomicU64::new(0),
            hc_last_passed: AtomicBool::new(false),
            hc_ok_streak: AtomicU32::new(0),
            hc_bad_streak: AtomicU32::new(0),
            back_since: AtomicU64::new(0),
            down_since: AtomicU64::new(if mandatory { now_ms() } else { 0 }),
            downtime_ms: AtomicU64::new(0),
            selected_ms: AtomicU64::new(0),
            header_time_us: AtomicU64::new(0),
            cw: AtomicI64::new(0),
            up,
        };
        if p.down.load(Relaxed) {
            p.down_since.store(now_ms(), Relaxed);
        }
        p
    }

    /// The options again (a reload naming it with other weight, limits...).
    fn set_opts(&self, o: &PeerOpts) {
        self.weight.store(o.weight.max(1), Relaxed);
        self.max_conns.store(o.max_conns, Relaxed);
        self.backup.store(o.backup, Relaxed);
        self.set_down(o.down);
        self.max_fails.store(o.max_fails, Relaxed);
        self.fail_timeout_ms.store(o.fail_timeout.as_millis() as u64, Relaxed);
        self.slow_start_ms.store(o.slow_start.as_millis() as u64, Relaxed);
    }

    pub fn set_down(&self, down: bool) {
        if self.down.swap(down, Relaxed) != down {
            if down {
                self.went_out(now_ms());
            } else {
                self.came_back(now_ms());
            }
        }
    }

    fn went_out(&self, now: u64) {
        let _ = self.down_since.compare_exchange(0, now, Relaxed, Relaxed);
    }

    fn came_back(&self, now: u64) {
        let since = self.down_since.swap(0, Relaxed);
        if since > 0 {
            self.downtime_ms.fetch_add(now.saturating_sub(since), Relaxed);
            self.back_since.store(now, Relaxed);
            self.cw.store(0, Relaxed);
        }
    }

    /// Whether it may take requests: not down, not out for failing (a group's only server never
    /// is, as in nginx), healthy if checked.
    pub fn usable(&self, now: u64, single: bool, checked: bool) -> bool {
        if self.down.load(Relaxed) {
            return false;
        }
        if checked && !self.healthy.load(Relaxed) {
            return false;
        }
        if !single && self.unavail_until.load(Relaxed) > now {
            return false;
        }
        if self.down_since.load(Relaxed) != 0 {
            self.came_back(now);
        }
        true
    }

    pub fn full(&self) -> bool {
        let m = self.max_conns.load(Relaxed);
        m > 0 && self.active.load(Relaxed) >= m
    }

    /// Its weight now: during slow start, growing from 1 to whole.
    pub fn eff_weight(&self, now: u64) -> u64 {
        let w = self.weight.load(Relaxed).max(1) as u64;
        let ss = self.slow_start_ms.load(Relaxed);
        let back = self.back_since.load(Relaxed);
        if ss > 0 && back > 0 && now < back + ss {
            return (w * (now - back) / ss).max(1);
        }
        w
    }

    /// What the status API calls its state.
    pub fn state(&self, now: u64, single: bool, checked: bool) -> &'static str {
        if self.down.load(Relaxed) {
            "down"
        } else if checked && !self.healthy.load(Relaxed) {
            if self.hc_checks.load(Relaxed) == 0 {
                "checking"
            } else {
                "unhealthy"
            }
        } else if !single && self.unavail_until.load(Relaxed) > now {
            "unavail"
        } else if self.drain.load(Relaxed) {
            "draining"
        } else {
            "up"
        }
    }

    /// A failed attempt: counted, and past max_fails within fail_timeout, out for fail_timeout.
    fn failed(&self, single: bool, group: &str) {
        self.fails_total.fetch_add(1, Relaxed);
        let max = self.max_fails.load(Relaxed);
        if max == 0 || single {
            return;
        }
        let now = now_ms();
        let window = self.fail_timeout_ms.load(Relaxed);
        if now.saturating_sub(self.fail_start.load(Relaxed)) > window {
            self.fail_start.store(now, Relaxed);
            self.fails.store(0, Relaxed);
        }
        if self.fails.fetch_add(1, Relaxed) + 1 >= max && self.unavail_until.load(Relaxed) <= now {
            self.unavail_until.store(now + window, Relaxed);
            self.fails.store(0, Relaxed);
            self.unavail.fetch_add(1, Relaxed);
            self.went_out(now);
            crate::log::error("upstream unavail", &format!("upstream {group}: {} is out for {}s after {max} failures", self.up.addr, window / 1000));
        }
    }
}

/// A group of servers by its name.
pub struct Group {
    pub name: String,
    pub lb: ArcSwap<Lb>,
    pub peers: ArcSwap<Vec<Arc<Peer>>>,
    next_id: AtomicU32,
    rr: AtomicU64,
    swrr: Mutex<()>,
    /// Consistent hashing's points: (point, index in peers).
    ring: ArcSwap<Vec<(u64, usize)>>,
    pub queued: AtomicU32,
    pub queue_overflows: AtomicU64,
    pub queue_timeouts: AtomicU64,
    freed: tokio::sync::Notify,
    health_gen: AtomicU64,
    /// Servers taken away by a reload or the API while requests to them run.
    pub zombies: AtomicU32,
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Group({})", self.name)
    }
}

/// What a pick came to.
pub enum Pick {
    Got(Lease),
    /// All that could take it are at max_conns.
    Busy,
    /// None can take it.
    None,
}

/// What a pick goes by.
pub struct PickCtx<'a> {
    pub client: IpAddr,
    /// The hash method's key, rendered.
    pub key: Option<&'a str>,
    /// The server the sticky cookie names.
    pub sticky: Option<&'a str>,
    /// Servers already tried for this request.
    pub tried: &'a [u32],
}

/// A request's hold on a server: counted in flight until dropped.
pub struct Lease {
    pub group: Arc<Group>,
    pub peer: Arc<Peer>,
    start: Instant,
    /// The pick went by a sticky cookie that named this server.
    pub by_cookie: bool,
}

impl Lease {
    /// The response's headers came: its time counted, its status too.
    pub fn answered(&self, status: u16) {
        let us = self.start.elapsed().as_micros() as u64;
        let old = self.peer.header_time_us.load(Relaxed);
        self.peer.header_time_us.store(if old == 0 { us } else { (old * 7 + us) / 8 }, Relaxed);
        let i = (status / 100).clamp(1, 5) as usize - 1;
        self.peer.responses[i].fetch_add(1, Relaxed);
    }

    /// The attempt failed: no answer, or one that counts as a failure.
    pub fn failed(&self) {
        let single = self.group.peers.load().len() == 1;
        self.peer.failed(single, &self.group.name);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.peer.active.fetch_sub(1, Relaxed);
        self.group.freed.notify_one();
    }
}

impl Group {
    fn new(name: &str, lb: Lb) -> Group {
        Group {
            name: name.to_string(),
            lb: ArcSwap::from_pointee(lb),
            peers: ArcSwap::from_pointee(Vec::new()),
            next_id: AtomicU32::new(0),
            rr: AtomicU64::new(0),
            swrr: Mutex::new(()),
            ring: ArcSwap::from_pointee(Vec::new()),
            queued: AtomicU32::new(0),
            queue_overflows: AtomicU64::new(0),
            queue_timeouts: AtomicU64::new(0),
            freed: tokio::sync::Notify::new(),
            health_gen: AtomicU64::new(0),
            zombies: AtomicU32::new(0),
        }
    }

    /// The servers as the config names them: those it named before keep their state.
    fn set_servers(&self, ups: &[Upstream], mandatory: bool) {
        let old = self.peers.load_full();
        let mut out = Vec::with_capacity(ups.len());
        for u in ups {
            let same = old.iter().find(|p| {
                let mut a = p.up.clone();
                a.opts = u.opts.clone();
                &a == u
            });
            match same {
                Some(p) if !out.iter().any(|x: &Arc<Peer>| Arc::ptr_eq(x, p)) => {
                    p.set_opts(&u.opts);
                    out.push(p.clone());
                }
                _ => out.push(Arc::new(Peer::new(self.next_id.fetch_add(1, Relaxed), u.clone(), mandatory))),
            }
        }
        self.publish(out);
    }

    /// New servers in place: the consistent hash's ring made again.
    fn publish(&self, peers: Vec<Arc<Peer>>) {
        let old = self.peers.load_full();
        let gone = old.iter().filter(|p| !peers.iter().any(|q| Arc::ptr_eq(p, q)) && p.active.load(Relaxed) > 0).count() as u32;
        self.zombies.store(gone, Relaxed);
        let mut ring = Vec::new();
        for (i, p) in peers.iter().enumerate() {
            // 160 points a unit of weight, as ketama.
            let n = 160 * p.weight.load(Relaxed).clamp(1, 100);
            for k in 0..n {
                ring.push((hash64(format!("{}-{k}", p.up.addr).as_bytes()), i));
            }
        }
        ring.sort_unstable();
        self.ring.store(Arc::new(ring));
        self.peers.store(Arc::new(peers));
    }

    pub fn add_server(&self, up: Upstream) -> u32 {
        let mandatory = self.lb.load().health.as_ref().is_some_and(|h| h.mandatory);
        let id = self.next_id.fetch_add(1, Relaxed);
        let mut v: Vec<Arc<Peer>> = self.peers.load().iter().cloned().collect();
        v.push(Arc::new(Peer::new(id, up, mandatory)));
        self.publish(v);
        id
    }

    pub fn remove_server(&self, id: u32) -> bool {
        let v: Vec<Arc<Peer>> = self.peers.load().iter().filter(|p| p.id != id).cloned().collect();
        let found = v.len() != self.peers.load().len();
        if found {
            self.publish(v);
        }
        found
    }

    pub fn server(&self, id: u32) -> Option<Arc<Peer>> {
        self.peers.load().iter().find(|p| p.id == id).cloned()
    }

    /// Weights changed (API): the ring follows.
    pub fn reweighed(&self) {
        let v: Vec<Arc<Peer>> = self.peers.load().iter().cloned().collect();
        self.publish(v);
    }

    /// Picks a server for a request.
    pub fn pick(self: &Arc<Self>, ctx: &PickCtx) -> Pick {
        let peers = self.peers.load();
        let lb = self.lb.load();
        let now = now_ms();
        let single = peers.len() == 1;
        let checked = lb.health.is_some();
        let ok = |p: &Peer| !ctx.tried.contains(&p.id) && p.usable(now, single, checked);

        // Sticky: the server the cookie names, if it can take it (draining ones too).
        if let Some(id) = ctx.sticky {
            if let Some(p) = peers.iter().find(|p| p.route == id) {
                if ok(p) && !p.full() {
                    return Pick::Got(self.lease(p.clone(), now, true));
                }
            }
        }
        let mut cand: Vec<usize> = (0..peers.len()).filter(|&i| !peers[i].backup.load(Relaxed) && !peers[i].drain.load(Relaxed) && ok(&peers[i])).collect();
        if cand.is_empty() {
            cand = (0..peers.len()).filter(|&i| peers[i].backup.load(Relaxed) && !peers[i].drain.load(Relaxed) && ok(&peers[i])).collect();
        }
        if cand.is_empty() {
            return Pick::None;
        }
        let free: Vec<usize> = cand.iter().copied().filter(|&i| !peers[i].full()).collect();
        if free.is_empty() {
            return Pick::Busy;
        }
        let i = match &lb.method {
            Method::First => free[0],
            Method::RoundRobin => self.round_robin(&peers, &free, now),
            Method::LeastConn => self.least(&peers, &free, now, |p| p.active.load(Relaxed) as u64 + 1),
            Method::LeastTime => self.least(&peers, &free, now, |p| (p.header_time_us.load(Relaxed) + 1) * (p.active.load(Relaxed) as u64 + 1)),
            Method::IpHash => {
                let key = match ctx.client {
                    IpAddr::V4(a) => a.octets()[..3].to_vec(),
                    IpAddr::V6(a) => a.octets().to_vec(),
                };
                self.by_hash(&peers, &free, &key, now)
            }
            Method::Hash { consistent: false, .. } => self.by_hash(&peers, &free, ctx.key.unwrap_or("").as_bytes(), now),
            Method::Hash { consistent: true, .. } => {
                let h = hash64(ctx.key.unwrap_or("").as_bytes());
                let ring = self.ring.load();
                let start = ring.partition_point(|(p, _)| *p < h);
                (0..ring.len()).map(|k| ring[(start + k) % ring.len()].1).find(|i| free.contains(i)).unwrap_or_else(|| self.round_robin(&peers, &free, now))
            }
            Method::Random => weighted_random(&peers, &free, now),
            Method::RandomTwo => {
                let a = weighted_random(&peers, &free, now);
                let b = weighted_random(&peers, &free, now);
                let load = |i: usize| (peers[i].active.load(Relaxed) as u64 + 1) * 1000 / peers[i].eff_weight(now);
                if load(b) < load(a) {
                    b
                } else {
                    a
                }
            }
        };
        Pick::Got(self.lease(peers[i].clone(), now, false))
    }

    fn lease(self: &Arc<Self>, p: Arc<Peer>, now: u64, by_cookie: bool) -> Lease {
        p.active.fetch_add(1, Relaxed);
        p.requests.fetch_add(1, Relaxed);
        p.selected_ms.store(now, Relaxed);
        Lease { group: self.clone(), peer: p, start: Instant::now(), by_cookie }
    }

    fn round_robin(&self, peers: &[Arc<Peer>], free: &[usize], now: u64) -> usize {
        let w0 = peers[free[0]].eff_weight(now);
        if free.iter().all(|&i| peers[i].eff_weight(now) == w0) {
            return free[(self.rr.fetch_add(1, Relaxed) % free.len() as u64) as usize];
        }
        // Smooth weighted round robin (nginx's): each gains its weight, the highest goes and
        // gives back the total.
        let _g = self.swrr.lock();
        let mut total = 0i64;
        let mut best = free[0];
        let mut best_cw = i64::MIN;
        for &i in free {
            let w = peers[i].eff_weight(now) as i64;
            total += w;
            let cw = peers[i].cw.fetch_add(w, Relaxed) + w;
            if cw > best_cw {
                best_cw = cw;
                best = i;
            }
        }
        peers[best].cw.fetch_sub(total, Relaxed);
        best
    }

    /// The lowest score for its weight; ties in turn.
    fn least(&self, peers: &[Arc<Peer>], free: &[usize], now: u64, score: impl Fn(&Peer) -> u64) -> usize {
        let off = (self.rr.fetch_add(1, Relaxed) % free.len() as u64) as usize;
        let mut best = free[off];
        let mut best_s = u128::MAX;
        for k in 0..free.len() {
            let i = free[(off + k) % free.len()];
            let s = score(&peers[i]) as u128 * 1_000_000 / peers[i].eff_weight(now) as u128;
            if s < best_s {
                best_s = s;
                best = i;
            }
        }
        best
    }

    /// By a key over all the servers (so a key keeps its server while the set stays), the next
    /// hash when that one cannot take it, in turn after 20 (as nginx).
    fn by_hash(&self, peers: &[Arc<Peer>], free: &[usize], key: &[u8], now: u64) -> usize {
        let total: u64 = peers.iter().map(|p| p.weight.load(Relaxed).max(1) as u64).sum();
        let mut h = hash64(key);
        for t in 0..20u64 {
            let mut at = h % total.max(1);
            for (i, p) in peers.iter().enumerate() {
                let w = p.weight.load(Relaxed).max(1) as u64;
                if at < w {
                    if free.contains(&i) {
                        return i;
                    }
                    break;
                }
                at -= w;
            }
            h = hash64(&[&h.to_le_bytes()[..], &t.to_le_bytes()[..]].concat());
        }
        self.round_robin(peers, free, now)
    }

    /// Waits for a server to free up (a queue's place), at most until `until`.
    pub async fn wait_free(&self, until: tokio::time::Instant) -> bool {
        tokio::time::timeout_at(until, self.freed.notified()).await.is_ok()
    }
}

fn weighted_random(peers: &[Arc<Peer>], free: &[usize], now: u64) -> usize {
    let total: u64 = free.iter().map(|&i| peers[i].eff_weight(now)).sum();
    let mut at = rand64() % total.max(1);
    for &i in free {
        let w = peers[i].eff_weight(now);
        if at < w {
            return i;
        }
        at -= w;
    }
    free[0]
}

// ---------------------------------------------------------------------------------------------
// The groups by name, kept across reloads.

fn registry() -> &'static RwLock<HashMap<String, Arc<Group>>> {
    static R: OnceLock<RwLock<HashMap<String, Arc<Group>>>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// The group a proxy's servers make: made, or brought up to date.
pub fn attach(lb: &Lb, ups: &[Upstream]) -> Arc<Group> {
    let mut reg = registry().write();
    let g = reg.entry(lb.name.clone()).or_insert_with(|| Arc::new(Group::new(&lb.name, lb.clone()))).clone();
    drop(reg);
    let old = g.lb.load_full();
    let mandatory = lb.health.as_ref().is_some_and(|h| h.mandatory);
    g.set_servers(ups, mandatory);
    g.lb.store(Arc::new(lb.clone()));
    let fresh = g.health_gen.load(Relaxed) == 0;
    if lb.health.is_some() && (fresh || old.health != lb.health) {
        start_health(&g);
    } else if lb.health.is_none() {
        g.health_gen.fetch_add(1, Relaxed);
        for p in g.peers.load().iter() {
            p.healthy.store(true, Relaxed);
        }
    }
    g
}

/// After a reload: groups the config no longer names are let go (their checks stop).
pub fn retain(names: &HashSet<String>) {
    let mut reg = registry().write();
    reg.retain(|n, g| {
        let keep = names.contains(n);
        if !keep {
            g.health_gen.fetch_add(1, Relaxed);
        }
        keep
    });
}

pub fn groups() -> Vec<Arc<Group>> {
    let mut v: Vec<Arc<Group>> = registry().read().values().cloned().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

pub fn group(name: &str) -> Option<Arc<Group>> {
    registry().read().get(name).cloned()
}

// ---------------------------------------------------------------------------------------------
// Active health checks.

/// A group's checks: a thread of their own with its own runtime, the servers checked at once
/// each round, until the group's checks change or it goes away.
fn start_health(g: &Arc<Group>) {
    let gen = g.health_gen.fetch_add(1, Relaxed) + 1;
    let g = g.clone();
    let name = g.name.clone();
    let spawned = std::thread::Builder::new().name(format!("health {name}")).spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else { return };
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            loop {
                if g.health_gen.load(Relaxed) != gen {
                    return;
                }
                let Some(h) = g.lb.load().health.clone() else { return };
                let peers = g.peers.load_full();
                let mut jobs = Vec::with_capacity(peers.len());
                for p in peers.iter() {
                    let (p, h) = (p.clone(), h.clone());
                    jobs.push(tokio::task::spawn_local(async move {
                        let res = check(&p.up, &h).await;
                        (p, res)
                    }));
                }
                for j in jobs {
                    if let Ok((p, res)) = j.await {
                        record(&p, &h, res, &g.name);
                    }
                }
                tokio::time::sleep(h.interval).await;
            }
        });
    });
    if let Err(e) = spawned {
        crate::log::error("health check", &format!("upstream {name}: {e}"));
    }
}

fn record(p: &Peer, h: &Health, res: Result<(), String>, group: &str) {
    p.hc_checks.fetch_add(1, Relaxed);
    p.hc_last_passed.store(res.is_ok(), Relaxed);
    match res {
        Ok(()) => {
            p.hc_bad_streak.store(0, Relaxed);
            let n = p.hc_ok_streak.fetch_add(1, Relaxed) + 1;
            if !p.healthy.load(Relaxed) && n >= h.passes.max(1) {
                p.healthy.store(true, Relaxed);
                if !p.down.load(Relaxed) {
                    p.came_back(now_ms());
                }
                crate::log::detail(&format!("upstream {group}: {} is healthy", p.up.addr));
            }
        }
        Err(e) => {
            p.hc_fails.fetch_add(1, Relaxed);
            p.hc_ok_streak.store(0, Relaxed);
            let n = p.hc_bad_streak.fetch_add(1, Relaxed) + 1;
            if p.healthy.load(Relaxed) && n >= h.fails.max(1) {
                p.healthy.store(false, Relaxed);
                p.hc_unhealthy.fetch_add(1, Relaxed);
                p.went_out(now_ms());
                crate::log::error("health check", &format!("upstream {group}: {} is unhealthy: {e}", p.up.addr));
            }
        }
    }
}

/// One check: a GET of the URI, its status, headers and body as the check wants them.
pub async fn check(up: &Upstream, h: &Health) -> Result<(), String> {
    match tokio::time::timeout(h.timeout, probe(up.clone(), h.clone())).await {
        Ok(r) => r,
        Err(_) => Err("timed out".into()),
    }
}

async fn probe(mut up: Upstream, h: Health) -> Result<(), String> {
    use crate::config::UpstreamKind;
    use http_body_util::BodyExt;
    if let Some(port) = h.port {
        if !up.addr.starts_with("unix:") {
            let host = up.addr.rsplit_once(':').map(|(a, _)| a.to_string()).unwrap_or_default();
            up.addr = format!("{host}:{port}");
        }
    }
    let me: std::net::SocketAddr = "127.0.0.1:0".parse().expect("addr");
    if h.tcp_only {
        return match crate::upstream::dial(&up, me, me, b"http/1.1").await {
            Ok(_) => Ok(()),
            Err(e) => Err(e.to_string()),
        };
    }
    let host = h.host.clone().unwrap_or_else(|| if up.addr.starts_with("unix:") { "localhost".into() } else { up.addr.clone() });
    let h2 = matches!(up.kind, UpstreamKind::H2c | UpstreamKind::H2Tls);
    let uri = if h2 { format!("{}://{host}{}", if up.kind == UpstreamKind::H2Tls { "https" } else { "http" }, h.uri) } else { h.uri.clone() };
    let mut b = http::Request::get(uri).header(http::header::USER_AGENT, "argentum health check");
    if !h2 {
        b = b.header(http::header::HOST, host.as_str());
    }
    let req = match b.body(crate::body::empty()) {
        Ok(r) => r,
        Err(e) => return Err(e.to_string()),
    };
    let sent = if h2 { crate::upstream::send_h2(&up, req, me, me).await } else { crate::upstream::send_h1(&up, req, me, me).await };
    let resp = match sent {
        Ok(r) => r,
        Err(e) => return Err(e.err.to_string()),
    };
    let st = resp.status().as_u16();
    let pass = if h.status.is_empty() { (200..400).contains(&st) } else { h.status.iter().any(|(a, b)| (*a..=*b).contains(&st)) };
    if !pass {
        return Err(format!("status {st}"));
    }
    for (k, v) in &h.headers {
        match resp.headers().get(k.as_str()).and_then(|x| x.to_str().ok()) {
            Some(x) if v.is_empty() || x.contains(v.as_str()) => {}
            _ => return Err(format!("header {k}")),
        }
    }
    if let Some(want) = &h.body {
        let body = match http_body_util::Limited::new(resp.into_body(), 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => return Err(e.to_string()),
        };
        if !String::from_utf8_lossy(&body).contains(want.as_str()) {
            return Err(format!("the body has no {want:?}"));
        }
    }
    Ok(())
}

/// The sticky cookie's value in a Cookie header.
pub fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    for v in headers.get_all(http::header::COOKIE) {
        let Ok(v) = v.to_str() else { continue };
        for part in v.split(';') {
            if let Some((k, val)) = part.trim().split_once('=') {
                if k == name {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// The Set-Cookie that makes a client sticky to a server.
pub fn set_cookie(s: &crate::config::Sticky, route: &str) -> String {
    let mut c = format!("{}={route}; Path={}", s.cookie, s.path);
    if let Some(e) = s.expires {
        c.push_str(&format!("; Max-Age={}", e.as_secs()));
    }
    if let Some(d) = &s.domain {
        c.push_str(&format!("; Domain={d}"));
    }
    if s.httponly {
        c.push_str("; HttpOnly");
    }
    if s.secure {
        c.push_str("; Secure");
    }
    if let Some(ss) = &s.samesite {
        c.push_str(&format!("; SameSite={ss}"));
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::UpstreamKind;
    use std::time::Duration;

    fn up(addr: &str, w: u32) -> Upstream {
        Upstream { kind: UpstreamKind::H1, addr: addr.into(), opts: PeerOpts { weight: w, max_fails: 1, ..Default::default() }, ..Default::default() }
    }

    fn lb(name: &str, m: Method) -> Lb {
        Lb { name: name.into(), method: m, ..Default::default() }
    }

    fn ctx<'a>(tried: &'a [u32]) -> PickCtx<'a> {
        PickCtx { client: "10.1.2.3".parse().unwrap(), key: None, sticky: None, tried }
    }

    fn got(g: &Arc<Group>, c: &PickCtx) -> Lease {
        match g.pick(c) {
            Pick::Got(l) => l,
            _ => panic!("no pick"),
        }
    }

    #[test]
    fn weights_round_robin_smoothly() {
        let g = attach(&lb("t-rr", Method::RoundRobin), &[up("a:1", 5), up("b:1", 1), up("c:1", 1)]);
        let seq: Vec<String> = (0..7).map(|_| got(&g, &ctx(&[])).peer.up.addr.clone()).collect();
        assert_eq!(seq.iter().filter(|a| *a == "a:1").count(), 5);
        // Smooth: a is never sent three times in a row... the order nginx's paper gives.
        assert_eq!(seq, ["a:1", "a:1", "b:1", "a:1", "c:1", "a:1", "a:1"]);
    }

    #[test]
    fn failures_take_a_server_out_and_backup_takes_over() {
        let mut b = up("b:1", 1);
        b.opts.backup = true;
        let g = attach(&lb("t-fail", Method::RoundRobin), &[up("a:1", 1), b]);
        let l = got(&g, &ctx(&[]));
        assert_eq!(l.peer.up.addr, "a:1");
        l.failed();
        drop(l);
        // a out for fail_timeout: the backup answers.
        assert_eq!(got(&g, &ctx(&[])).peer.up.addr, "b:1");
        assert_eq!(g.server(0).unwrap().state(now_ms(), false, false), "unavail");
    }

    #[test]
    fn the_only_server_is_never_taken_out() {
        let g = attach(&lb("t-single", Method::RoundRobin), &[up("a:1", 1)]);
        for _ in 0..5 {
            got(&g, &ctx(&[])).failed();
        }
        assert_eq!(got(&g, &ctx(&[])).peer.up.addr, "a:1");
    }

    #[test]
    fn max_conns_and_least_conn() {
        let mut a = up("a:1", 1);
        a.opts.max_conns = 1;
        let g = attach(&lb("t-lc", Method::LeastConn), &[a, up("b:1", 1)]);
        let l1 = got(&g, &ctx(&[]));
        let l2 = got(&g, &ctx(&[]));
        assert_ne!(l1.peer.id, l2.peer.id);
        // a full (max_conns 1), b has one: b again.
        let l3 = got(&g, &ctx(&[]));
        assert_eq!(l3.peer.up.addr, "b:1");
        let mut only = up("c:1", 1);
        only.opts.max_conns = 1;
        let g = attach(&lb("t-busy", Method::RoundRobin), &[only]);
        let _l = got(&g, &ctx(&[]));
        assert!(matches!(g.pick(&ctx(&[])), Pick::Busy));
    }

    #[test]
    fn hashes_keep_a_key_on_its_server() {
        let g = attach(&lb("t-ip", Method::IpHash), &[up("a:1", 1), up("b:1", 1), up("c:1", 1)]);
        let first = got(&g, &ctx(&[])).peer.id;
        for _ in 0..10 {
            assert_eq!(got(&g, &ctx(&[])).peer.id, first);
        }
        // The same /24: the same server.
        let c = PickCtx { client: "10.1.2.200".parse().unwrap(), key: None, sticky: None, tried: &[] };
        assert_eq!(got(&g, &c).peer.id, first);
        let g = attach(&lb("t-ch", Method::Hash { key: "$request_uri".into(), consistent: true }), &[up("a:1", 1), up("b:1", 1), up("c:1", 1)]);
        let at = |k: &str| got(&g, &PickCtx { client: "1.1.1.1".parse().unwrap(), key: Some(k), sticky: None, tried: &[] }).peer.up.addr.clone();
        let before: Vec<String> = (0..200).map(|i| at(&format!("/k{i}"))).collect();
        // One server more: most keys stay where they were.
        attach(&lb("t-ch", Method::Hash { key: "$request_uri".into(), consistent: true }), &[up("a:1", 1), up("b:1", 1), up("c:1", 1), up("d:1", 1)]);
        let moved = (0..200).filter(|i| at(&format!("/k{i}")) != before[*i]).count();
        assert!(moved < 90, "{moved} of 200 moved");
    }

    #[test]
    fn sticky_and_drain() {
        let g = attach(&lb("t-sticky", Method::RoundRobin), &[up("a:1", 1), up("b:1", 1)]);
        let b = g.peers.load()[1].clone();
        let c = PickCtx { client: "1.1.1.1".parse().unwrap(), key: None, sticky: Some(&b.route), tried: &[] };
        for _ in 0..4 {
            assert_eq!(got(&g, &c).peer.id, b.id);
        }
        b.drain.store(true, Relaxed);
        // Draining: its own clients still, no new ones.
        assert_eq!(got(&g, &c).peer.id, b.id);
        for _ in 0..4 {
            assert_ne!(got(&g, &ctx(&[])).peer.id, b.id);
        }
    }

    #[test]
    fn a_reload_keeps_the_state() {
        let g = attach(&lb("t-keep", Method::RoundRobin), &[up("a:1", 1)]);
        drop(got(&g, &ctx(&[])));
        let g2 = attach(&lb("t-keep", Method::RoundRobin), &[up("a:1", 3), up("b:1", 1)]);
        assert!(Arc::ptr_eq(&g, &g2));
        let a = g2.peers.load()[0].clone();
        assert_eq!(a.requests.load(Relaxed), 1);
        assert_eq!(a.weight.load(Relaxed), 3);
    }

    #[test]
    fn slow_start_grows_the_weight() {
        let mut a = up("a:1", 10);
        a.opts.slow_start = Duration::from_secs(100);
        let p = Peer::new(0, a, false);
        let now = now_ms();
        p.back_since.store(now, Relaxed);
        assert_eq!(p.eff_weight(now), 1);
        assert_eq!(p.eff_weight(now + 50_000), 5);
        assert_eq!(p.eff_weight(now + 200_000), 10);
    }
}
