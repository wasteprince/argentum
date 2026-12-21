//! `count VALUE`: how many requests came to each value, for `/waf` of status_listen. The counts
//! are the process's, not the config's: a reload keeps them, a restart begins them anew.
//!
//! A value may come from a client (a header), so there are at most MAX_VALUES of them, none longer
//! than MAX_LEN: about 400 KB at the most. Past that a new value is not counted, the ones there are
//! go on. A value that is there is found and counted without a lock; only a new one takes one, to
//! make the table anew with it, so that happens MAX_VALUES times in the process's life at the most.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, LazyLock};

use arc_swap::ArcSwap;
use parking_lot::Mutex;

const MAX_VALUES: usize = 1024;
const MAX_LEN: usize = 256;

type Values = HashMap<Arc<str>, Arc<AtomicU64>>;

#[derive(Default)]
pub struct Counts {
    values: ArcSwap<Values>,
    adding: Mutex<()>,
    /// Said in the log that a value found no room: once is enough.
    told: AtomicBool,
}

/// The counts of every `count`.
pub static COUNTS: LazyLock<Counts> = LazyLock::new(Counts::default);

impl Counts {
    /// One more request with this value; an empty one counts nothing.
    pub fn add(&self, value: &str) {
        if value.is_empty() {
            return;
        }
        let known = self.values.load();
        if let Some(n) = known.get(value) {
            n.fetch_add(1, Relaxed);
            return;
        }
        if value.len() > MAX_LEN || known.len() >= MAX_VALUES {
            return self.no_room();
        }
        drop(known);
        let _one = self.adding.lock();
        // Another worker may have added it, or the last place gone, since.
        let known = self.values.load_full();
        if let Some(n) = known.get(value) {
            n.fetch_add(1, Relaxed);
            return;
        }
        if known.len() >= MAX_VALUES {
            return self.no_room();
        }
        let mut more = Values::clone(&known);
        more.insert(value.into(), Arc::new(AtomicU64::new(1)));
        self.values.store(Arc::new(more));
    }

    fn no_room(&self) {
        if !self.told.load(Relaxed) && !self.told.swap(true, Relaxed) {
            crate::log::error("count", &format!("a value is not counted: there are {MAX_VALUES} at the most, of {MAX_LEN} bytes at the most"));
        }
    }

    /// The counts as `{"waf": {"value": count, ...}}`, the values in order.
    pub fn json(&self) -> String {
        let all: serde_json::Map<String, serde_json::Value> = self.values.load().iter().map(|(v, n)| (v.to_string(), n.load(Relaxed).into())).collect();
        serde_json::json!({ "waf": all }).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_by_value() {
        let c = Counts::default();
        assert_eq!(c.json(), r#"{"waf":{}}"#);
        for v in ["drop b", "", "pass a", "drop b", "a \"quoted\"\n"] {
            c.add(v);
        }
        assert_eq!(c.json(), r#"{"waf":{"a \"quoted\"\n":1,"drop b":2,"pass a":1}}"#);
    }

    #[test]
    fn a_flood_of_values_takes_bounded_memory() {
        let c = Counts::default();
        c.add(&"x".repeat(MAX_LEN + 1));
        assert_eq!(c.values.load().len(), 0, "a value too long is not kept");
        c.add("first");
        for i in 0..MAX_VALUES * 3 {
            c.add(&format!("v{i}"));
        }
        assert_eq!(c.values.load().len(), MAX_VALUES);
        // The ones that are there still count.
        c.add("first");
        assert_eq!(c.values.load()["first"].load(Relaxed), 2);
    }

    #[test]
    fn no_count_is_lost_between_threads() {
        let c = Counts::default();
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    for i in 0..20_000 {
                        c.add(&format!("v{}", i % 200));
                    }
                });
            }
        });
        let v = c.values.load();
        assert_eq!(v.len(), 200);
        assert!(v.values().all(|n| n.load(Relaxed) == 800), "{}", c.json());
    }
}
