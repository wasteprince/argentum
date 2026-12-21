//! `count VALUE [max N] [idle TIME]`: how many requests came to each value, for `/waf` of
//! status_listen. A `count` has a table, known by the text of its VALUE: the same text in two
//! places is one table, and a reload that has it still goes on with it. A table goes with the last
//! config that names it.
//!
//! A value may come from a client (its network, a header), so a table has at most `max` of them,
//! none longer than MAX_LEN, about 100 bytes and the value itself each. A new one that finds the
//! table full takes the place of the one not counted the longest among SAMPLE others: looking
//! through all of them for the very longest would hold the request up.
//!
//! A value that is there is found and counted without a lock. A new one takes the table's lock and
//! makes anew the shard it falls into (about 64 values of 65536), never the whole table.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Weak};
use std::time::Duration;

use arc_swap::ArcSwap;
use parking_lot::Mutex;

pub const DEFAULT_MAX: usize = 1024;
/// The most `max` may be.
pub const MAX_MAX: usize = 1 << 20;
const MAX_LEN: usize = 256;
const SHARD_BITS: u32 = 10;
const SAMPLE: usize = 64;
/// In a value's count: it left the table, and what is added to it is lost.
const GONE: u64 = 1 << 63;

struct Value {
    text: Box<str>,
    n: AtomicU64,
    /// When it was last counted.
    at: AtomicU64,
}

impl Value {
    fn idle(&self, now: u64, idle: u64) -> bool {
        now.saturating_sub(self.at.load(Relaxed)) >= idle
    }
}

/// A part of the values, by the first bits of their hashes, in the order of the hashes.
type Shard = Vec<(u64, Arc<Value>)>;

fn find<'a>(s: &'a Shard, hash: u64, text: &str) -> Option<&'a Arc<Value>> {
    let from = s.partition_point(|(h, _)| *h < hash);
    s[from..].iter().take_while(|(h, _)| *h == hash).map(|(_, v)| v).find(|v| &*v.text == text)
}

/// The counts of a `count`.
pub struct Table {
    name: String,
    hasher: RandomState,
    shards: Box<[ArcSwap<Shard>]>,
    /// Held by whoever changes a shard.
    changing: Mutex<()>,
    len: AtomicUsize,
    max: AtomicUsize,
    /// Milliseconds; u64::MAX: a value stays however long it is not counted.
    idle: AtomicU64,
    /// Said in the log: the table was full; a value was too long.
    told: [AtomicBool; 2],
}

impl std::fmt::Debug for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "count {}", self.name)
    }
}

/// What a config says of a table: holds once the config is taken (proxy::Compiled), so that one
/// with a mistake changes nothing.
#[derive(Debug, Clone)]
pub struct Limits {
    pub table: Arc<Table>,
    pub max: usize,
    pub idle: Option<Duration>,
}

static TABLES: LazyLock<Mutex<HashMap<String, Weak<Table>>>> = LazyLock::new(Default::default);

/// The table of `count NAME`: the one there is, if a config has it.
pub fn table(name: &str) -> Arc<Table> {
    let mut all = TABLES.lock();
    if let Some(t) = all.get(name).and_then(Weak::upgrade) {
        return t;
    }
    let t = Arc::new(Table::new(name));
    all.retain(|_, t| t.strong_count() > 0);
    all.insert(name.to_string(), Arc::downgrade(&t));
    t
}

/// The counts of every table as `{"waf": {"value": count, ...}}`, the values in order; a value two
/// tables have is their sum. A big table takes tens of milliseconds: not for a thread that serves.
pub fn json() -> String {
    let all: Vec<Arc<Table>> = TABLES.lock().values().filter_map(Weak::upgrade).collect();
    write_json(&all, crate::balance::now_ms())
}

fn write_json(tables: &[Arc<Table>], now: u64) -> String {
    let mut all = Vec::new();
    for t in tables {
        t.values(now, &mut all);
    }
    all.sort_unstable_by(|(a, _), (b, _)| a.text.cmp(&b.text));
    let mut out = String::from("{\"waf\":{");
    let mut sep = "";
    for same in all.chunk_by(|(a, _), (b, _)| a.text == b.text) {
        let n: u64 = same.iter().map(|(_, n)| n).sum();
        out.push_str(sep);
        out.push_str(&serde_json::Value::from(&*same[0].0.text).to_string());
        out.push(':');
        out.push_str(&n.to_string());
        sep = ",";
    }
    out.push_str("}}");
    out
}

impl Limits {
    /// The config that says it is taken.
    pub fn hold(&self) {
        let t = &self.table;
        t.idle.store(self.idle.map_or(u64::MAX, |d| d.as_millis() as u64), Relaxed);
        t.max.store(self.max, Relaxed);
        t.shrink(self.max);
    }
}

impl Table {
    fn new(name: &str) -> Table {
        let none = Arc::new(Shard::new());
        Table {
            name: name.to_string(),
            hasher: RandomState::new(),
            shards: (0..1 << SHARD_BITS).map(|_| ArcSwap::new(none.clone())).collect(),
            changing: Mutex::new(()),
            len: AtomicUsize::new(0),
            max: AtomicUsize::new(DEFAULT_MAX),
            idle: AtomicU64::new(u64::MAX),
            told: Default::default(),
        }
    }

    /// One more request with this value; an empty one counts nothing.
    pub fn add(&self, value: &str) {
        if !value.is_empty() {
            self.add_at(value, crate::balance::now_ms());
        }
    }

    fn add_at(&self, value: &str, now: u64) {
        let hash = self.hasher.hash_one(value);
        let shard = (hash >> (64 - SHARD_BITS)) as usize;
        if let Some(v) = find(&self.shards[shard].load(), hash, value) {
            // One that left the table meanwhile, or should have, begins anew below. What a busy
            // value's workers pass between them is touched as little as can be.
            let idle = self.idle.load(Relaxed);
            if (idle == u64::MAX || !v.idle(now, idle)) && v.n.fetch_add(1, Relaxed) & GONE == 0 {
                if v.at.load(Relaxed) != now {
                    v.at.store(now, Relaxed);
                }
                return;
            }
        }
        if value.len() > MAX_LEN {
            return self.tell(1, || format!("a value longer than {MAX_LEN} bytes is not counted"));
        }
        let _one = self.changing.lock();
        let idle = self.idle.load(Relaxed);
        if let Some(v) = find(&self.shards[shard].load(), hash, value) {
            // Another worker added it since, or it was not counted for too long.
            if v.idle(now, idle) {
                v.n.store(1, Relaxed);
            } else {
                v.n.fetch_add(1, Relaxed);
            }
            v.at.store(now, Relaxed);
            return;
        }
        self.keep(shard, |v| !v.idle(now, idle));
        let max = self.max.load(Relaxed);
        while self.len.load(Relaxed) >= max {
            self.make_room(shard);
            self.tell(0, || format!("there are {max} values: a new one takes the place of one not counted for long"));
        }
        let old = self.shards[shard].load();
        let at = old.partition_point(|(h, _)| *h < hash);
        let mut new = Shard::with_capacity(old.len() + 1);
        new.extend_from_slice(&old[..at]);
        new.push((hash, Arc::new(Value { text: value.into(), n: AtomicU64::new(1), at: AtomicU64::new(now) })));
        new.extend_from_slice(&old[at..]);
        self.shards[shard].store(Arc::new(new));
        self.len.fetch_add(1, Relaxed);
    }

    /// Takes the values of a shard that are not to be kept out of it (under `changing`).
    fn keep(&self, shard: usize, mut keep: impl FnMut(&Value) -> bool) {
        let old = self.shards[shard].load();
        let mut new = Shard::with_capacity(old.len());
        for (h, v) in old.iter() {
            if keep(v) {
                new.push((*h, v.clone()));
            } else {
                v.n.fetch_or(GONE, Relaxed);
            }
        }
        let gone = old.len() - new.len();
        if gone > 0 {
            self.shards[shard].store(Arc::new(new));
            self.len.fetch_sub(gone, Relaxed);
        }
    }

    /// Takes out the value not counted the longest among SAMPLE or more, from this shard on.
    fn make_room(&self, from: usize) {
        let mut seen = 0;
        let mut oldest: Option<(u64, usize, Arc<Value>)> = None;
        for i in 0..self.shards.len() {
            let i = (from + i) % self.shards.len();
            let s = self.shards[i].load();
            for (_, v) in s.iter() {
                let at = v.at.load(Relaxed);
                if oldest.as_ref().is_none_or(|(o, ..)| at < *o) {
                    oldest = Some((at, i, v.clone()));
                }
            }
            seen += s.len();
            if seen >= SAMPLE {
                break;
            }
        }
        if let Some((_, i, out)) = oldest {
            self.keep(i, |v| !std::ptr::eq(v, &*out));
        }
    }

    /// A lower `max`: the values not counted the longest leave.
    fn shrink(&self, max: usize) {
        let _one = self.changing.lock();
        let mut out = self.len.load(Relaxed).saturating_sub(max);
        if out == 0 {
            return;
        }
        let mut at: Vec<u64> = self.shards.iter().flat_map(|s| s.load().iter().map(|(_, v)| v.at.load(Relaxed)).collect::<Vec<_>>()).collect();
        let last = *at.select_nth_unstable(out - 1).1;
        for i in 0..self.shards.len() {
            self.keep(i, |v| {
                let stays = out == 0 || v.at.load(Relaxed) > last;
                out -= !stays as usize;
                stays
            });
        }
    }

    /// The values and their counts, the ones not counted for too long taken out first.
    fn values(&self, now: u64, all: &mut Vec<(Arc<Value>, u64)>) {
        let idle = self.idle.load(Relaxed);
        for i in 0..self.shards.len() {
            if self.shards[i].load().iter().any(|(_, v)| v.idle(now, idle)) {
                let _one = self.changing.lock();
                self.keep(i, |v| !v.idle(now, idle));
            }
            all.extend(self.shards[i].load().iter().map(|(_, v)| (v.clone(), v.n.load(Relaxed))).filter(|(_, n)| n & GONE == 0));
        }
    }

    fn tell(&self, what: usize, msg: impl Fn() -> String) {
        if !self.told[what].load(Relaxed) && !self.told[what].swap(true, Relaxed) {
            crate::log::error("count", &format!("{}: {}", self.name, msg()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(max: usize, idle_ms: Option<u64>) -> Arc<Table> {
        let table = Arc::new(Table::new("$test"));
        Limits { table: table.clone(), max, idle: idle_ms.map(Duration::from_millis) }.hold();
        table
    }

    fn of(t: &Arc<Table>, now: u64) -> HashMap<String, u64> {
        let all: HashMap<String, HashMap<String, u64>> = serde_json::from_str(&write_json(std::slice::from_ref(t), now)).unwrap();
        assert_eq!(all["waf"].len(), t.len.load(Relaxed), "as many as are held");
        all["waf"].clone()
    }

    #[test]
    fn counts_by_value() {
        let t = made(DEFAULT_MAX, None);
        assert_eq!(write_json(&[t.clone()], 1), r#"{"waf":{}}"#);
        for v in ["drop b", "", "pass a", "drop b", "a \"quoted\"\n"] {
            t.add(v);
        }
        t.add(&"x".repeat(MAX_LEN + 1));
        assert_eq!(write_json(&[t.clone()], 1), r#"{"waf":{"a \"quoted\"\n":1,"drop b":2,"pass a":1}}"#);
        // Another table's go into the same object, a value both have once.
        let u = made(1, None);
        u.add("drop b");
        assert_eq!(write_json(&[t, u], 1), r#"{"waf":{"a \"quoted\"\n":1,"drop b":3,"pass a":1}}"#);
    }

    #[test]
    fn an_idle_value_leaves_and_begins_anew() {
        let t = made(10, Some(1000));
        t.add_at("stays", 100);
        t.add_at("goes", 100);
        t.add_at("comes back", 100);
        t.add_at("stays", 1000);
        assert_eq!(of(&t, 1099).len(), 3, "not yet");
        // Back before anyone looked: from zero all the same.
        t.add_at("comes back", 1100);
        assert_eq!(of(&t, 1100), HashMap::from([("stays".into(), 2), ("comes back".into(), 1)]));
        t.add_at("goes", 1500);
        t.add_at("stays", 1999);
        assert_eq!(of(&t, 2000), HashMap::from([("stays".into(), 3), ("comes back".into(), 1), ("goes".into(), 1)]));
        assert_eq!(of(&t, 9000), HashMap::new());
        // Without idle nothing leaves.
        let t = made(10, None);
        t.add_at("x", 1);
        assert_eq!(of(&t, u64::MAX - 1).len(), 1);
    }

    #[test]
    fn a_full_table_drops_the_ones_idle_longest() {
        // A small one: the very longest.
        let t = made(3, None);
        for (i, v) in ["a", "b", "c", "a", "d"].iter().enumerate() {
            t.add_at(v, i as u64 + 1);
        }
        assert_eq!(of(&t, 9), HashMap::from([("a".into(), 2), ("c".into(), 1), ("d".into(), 1)]));
        // A big one under a flood of new values: never more than max, and what goes on being
        // counted keeps its place and its count.
        let t = made(4096, None);
        for i in 0..40_000u64 {
            t.add_at(&format!("v{i}"), i + 1);
            if i % 100 == 0 {
                t.add_at("rule", i + 1);
            }
            assert!(t.len.load(Relaxed) <= 4096);
        }
        let v = of(&t, 50_000);
        assert_eq!((v.len(), v["rule"]), (4096, 400));
        // The rest are recent ones: nearly none is older than three tables' worth.
        let old = v.keys().filter_map(|k| k.strip_prefix('v')?.parse::<u64>().ok()).filter(|i| *i < 40_000 - 3 * 4096).count();
        assert!(old < 41, "{old} old ones");
    }

    #[test]
    fn a_lower_max_holds_at_once() {
        let t = made(1000, None);
        for i in 0..1000 {
            t.add_at(&format!("v{i}"), 1 + i / 2);
        }
        Limits { table: t.clone(), max: 11, idle: None }.hold();
        let v = of(&t, 1000);
        assert_eq!(v.len(), 11);
        assert!((990..1000).all(|i| v.contains_key(&format!("v{i}"))), "the latest stay: {v:?}");
    }

    #[test]
    fn a_table_lives_as_long_as_a_config_names_it() {
        let t = table("$lives");
        t.add("x");
        let next = table("$lives");
        assert!(Arc::ptr_eq(&t, &next));
        drop(t);
        assert!(json().contains(r#""x":1"#));
        drop(next);
        assert!(of(&table("$lives"), 1).is_empty());
    }

    #[test]
    fn a_big_answer_is_whole_while_requests_count() {
        let t = made(65_536, Some(3_600_000));
        let name = |i: usize| format!("drop rule 10.{}.{}.0/24", i >> 8, i & 255);
        (0..65_536).for_each(|i| t.add_at(&name(i), 1));
        std::thread::scope(|s| {
            let adds: Vec<_> = (0..4).map(|w| {
                let t = &t;
                s.spawn(move || (0..200_000).for_each(|i| t.add_at(&name((i * 7 + w) % 65_536), 2)))
            }).collect();
            for _ in 0..3 {
                assert_eq!(of(&t, 2).len(), 65_536);
            }
            adds.into_iter().for_each(|a| a.join().unwrap());
        });
        let v = of(&t, 2);
        assert!((0..65_536).all(|i| v.contains_key(&name(i))));
        assert_eq!(v.values().sum::<u64>(), 65_536 + 800_000);
    }

    #[test]
    fn no_count_is_lost_between_threads() {
        let t = made(DEFAULT_MAX, None);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..20_000).for_each(|i| t.add_at(&format!("v{}", i % 200), 1)));
            }
        });
        let v = of(&t, 1);
        assert_eq!(v.len(), 200);
        assert!(v.values().all(|n| *n == 800), "{v:?}");
        // With values coming and going too: at most max, and none counted more than it came.
        let t = made(50, Some(5));
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| (0..20_000u64).for_each(|i| t.add_at(&format!("v{}", i % 200), i / 100)));
            }
        });
        let v = of(&t, 200);
        assert!(v.len() <= 50 && v.values().all(|n| *n <= 800), "{v:?}");
    }
}
