//! nginx's limit_req and limit_conn: a rate per key (leaky bucket, with a burst that waits or
//! passes at once) and requests in flight per key. Zones are named and shared by every place that
//! names them; their counts show in the status API.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};

use crate::balance::{hash64, now_ms};

const SHARDS: usize = 64;
/// Keys idle this long are forgotten.
const IDLE_MS: u64 = 60_000;

#[derive(Default)]
pub struct Counts {
    pub passed: AtomicU64,
    pub delayed: AtomicU64,
    pub rejected: AtomicU64,
    pub delayed_dry_run: AtomicU64,
    pub rejected_dry_run: AtomicU64,
}

/// A limit_req zone: per key, the excess (in thousandths of a request) and when it was counted.
pub struct ReqZone {
    pub name: String,
    shards: Vec<Mutex<HashMap<u64, (u64, u64)>>>,
    pub counts: Counts,
}

/// A limit_conn zone: per key, the requests in flight.
pub struct ConnZone {
    pub name: String,
    shards: Vec<Mutex<HashMap<u64, u32>>>,
    pub counts: Counts,
}

fn req_zones() -> &'static RwLock<HashMap<String, Arc<ReqZone>>> {
    static Z: OnceLock<RwLock<HashMap<String, Arc<ReqZone>>>> = OnceLock::new();
    Z.get_or_init(Default::default)
}

fn conn_zones() -> &'static RwLock<HashMap<String, Arc<ConnZone>>> {
    static Z: OnceLock<RwLock<HashMap<String, Arc<ConnZone>>>> = OnceLock::new();
    Z.get_or_init(Default::default)
}

// Zones are made once and never taken away: each worker keeps those it has used, so a request
// finds its zone without the lock the workers share.
thread_local! {
    static REQ_SEEN: std::cell::RefCell<HashMap<String, Arc<ReqZone>>> = Default::default();
    static CONN_SEEN: std::cell::RefCell<HashMap<String, Arc<ConnZone>>> = Default::default();
}

pub fn req_zone(name: &str) -> Arc<ReqZone> {
    if let Some(z) = REQ_SEEN.with_borrow(|m| m.get(name).cloned()) {
        return z;
    }
    let z = req_zones().write().entry(name.to_string()).or_insert_with(|| Arc::new(ReqZone { name: name.to_string(), shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(), counts: Counts::default() })).clone();
    REQ_SEEN.with_borrow_mut(|m| m.insert(name.to_string(), z.clone()));
    z
}

pub fn conn_zone(name: &str) -> Arc<ConnZone> {
    if let Some(z) = CONN_SEEN.with_borrow(|m| m.get(name).cloned()) {
        return z;
    }
    let z = conn_zones().write().entry(name.to_string()).or_insert_with(|| Arc::new(ConnZone { name: name.to_string(), shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(), counts: Counts::default() })).clone();
    CONN_SEEN.with_borrow_mut(|m| m.insert(name.to_string(), z.clone()));
    z
}

pub fn all_req_zones() -> Vec<Arc<ReqZone>> {
    let mut v: Vec<_> = req_zones().read().values().cloned().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

pub fn all_conn_zones() -> Vec<Arc<ConnZone>> {
    let mut v: Vec<_> = conn_zones().read().values().cloned().collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// What a rate limit says of a request.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    Pass,
    /// Within the burst, spread out: wait this long first.
    Delay(Duration),
    Reject,
}

impl ReqZone {
    /// nginx's leaky bucket, in thousandths of a request: the excess drains at `rate` a second
    /// and each request adds one; past `burst` it is refused; past `delay` it waits its turn
    /// (`None`: nodelay, the whole burst at once).
    pub fn check(&self, key: &str, rate: f64, burst: u32, delay: Option<u32>) -> Verdict {
        let h = hash64(key.as_bytes());
        let now = now_ms();
        let mut shard = self.shards[(h as usize) % SHARDS].lock();
        if shard.len() > 4096 {
            shard.retain(|_, (_, at)| now.saturating_sub(*at) < IDLE_MS);
        }
        let e = match shard.get(&h) {
            None => 0,
            Some(&(ex, at)) => (ex as f64 - now.saturating_sub(at) as f64 * rate + 1000.0).max(0.0) as u64,
        };
        if e > burst as u64 * 1000 {
            return Verdict::Reject;
        }
        shard.insert(h, (e, now));
        let free = delay.map(|d| d as u64 * 1000).unwrap_or(u64::MAX);
        if e <= free {
            Verdict::Pass
        } else {
            Verdict::Delay(Duration::from_millis(((e - free) as f64 / rate) as u64))
        }
    }
}

/// A place held in a limit_conn zone until dropped.
pub struct ConnSlot {
    zone: Arc<ConnZone>,
    h: u64,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut shard = self.zone.shards[(self.h as usize) % SHARDS].lock();
        if let Some(n) = shard.get_mut(&self.h) {
            *n -= 1;
            if *n == 0 {
                shard.remove(&self.h);
            }
        }
    }
}

impl ConnZone {
    pub fn take(self: &Arc<Self>, key: &str, max: u32) -> Option<ConnSlot> {
        let h = hash64(key.as_bytes());
        let mut shard = self.shards[(h as usize) % SHARDS].lock();
        let n = shard.entry(h).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(ConnSlot { zone: self.clone(), h })
    }
}

/// Counts a verdict in a zone's numbers.
pub fn count(c: &Counts, v: &Verdict, dry: bool) {
    let n = match (v, dry) {
        (Verdict::Pass, _) => &c.passed,
        (Verdict::Delay(_), false) => &c.delayed,
        (Verdict::Delay(_), true) => &c.delayed_dry_run,
        (Verdict::Reject, false) => &c.rejected,
        (Verdict::Reject, true) => &c.rejected_dry_run,
    };
    n.fetch_add(1, Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rate_with_a_burst() {
        let z = req_zone("t-rate");
        // 1 r/s, burst 2, nodelay: three at once pass, the fourth is refused.
        let v: Vec<Verdict> = (0..4).map(|_| z.check("1.2.3.4", 1.0, 2, None)).collect();
        assert_eq!(v[..3], [Verdict::Pass, Verdict::Pass, Verdict::Pass]);
        assert_eq!(v[3], Verdict::Reject);
        // Another key has its own bucket.
        assert_eq!(z.check("5.6.7.8", 1.0, 2, None), Verdict::Pass);
        // Without nodelay the burst waits its turn.
        let z = req_zone("t-delay");
        assert_eq!(z.check("k", 1.0, 5, Some(0)), Verdict::Pass);
        assert!(matches!(z.check("k", 1.0, 5, Some(0)), Verdict::Delay(d) if d >= Duration::from_millis(900)));
    }

    #[test]
    fn connections_per_key() {
        let z = conn_zone("t-conn");
        let a = z.take("k", 2).unwrap();
        let _b = z.take("k", 2).unwrap();
        assert!(z.take("k", 2).is_none());
        drop(a);
        assert!(z.take("k", 2).is_some());
    }
}
