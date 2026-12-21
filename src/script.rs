//! nginx's rewrite module and its variables: `set`, `if`, `rewrite`, `return`, `break` (and
//! `count`, Argentum's own) run in order (in the server, then in the location found), and `map`
//! and `geo` make variables of other variables, worked out when a request first asks for them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use regex::Regex;

use crate::config::{Net, Respond};

/// A step of a script.
#[derive(Debug, Clone)]
pub enum Op {
    /// `set $name value`
    Set(String, String),
    /// `if (cond) { ... }`
    If(Cond, Vec<Op>),
    /// `rewrite regex replacement [flag]`
    Rewrite { re: Regex, to: String, flag: Flag },
    /// `return ...`
    Return(Respond),
    /// `break`: the rest of the script is skipped, the location stays.
    Break,
    /// `count value`: the request is counted under the value, in this table (counts.rs).
    Count(String, Arc<crate::counts::Table>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Flag {
    /// The URI is changed and the script goes on (no flag).
    None,
    /// The location is looked for again with the new URI.
    Last,
    /// The script stops, the location stays.
    Break,
    /// A 302 (`redirect`) or 301 (`permanent`) to the replacement.
    Redirect(u16),
}

#[derive(Debug, Clone)]
pub enum Cond {
    /// `($var)`: true unless "" or "0".
    True(String),
    Eq(String, String, bool),
    /// `~`, `~*`, `!~`, `!~*`: the value against a regex (its captures become $1...).
    Re(String, Regex, bool),
    /// `-f`, `-d`, `-e`, `-x` and their `!`: a file's kind.
    File(String, char, bool),
}

/// What a script came to.
#[derive(Debug)]
pub enum Outcome {
    /// Went through: the location stays (or is looked for, in the server).
    Next,
    /// `rewrite ... last`: look for the location again.
    Again,
    /// `break`, `rewrite ... break`: stop here, keep the location.
    Stop,
    /// An answer.
    Answer(Respond),
}

/// A `map`: a variable from another value.
#[derive(Debug, Clone)]
pub struct Map {
    pub source: String,
    pub default: String,
    pub hostnames: bool,
    pub exact: HashMap<String, String>,
    /// Wildcards (hostnames): `*.example.com`, `.example.com`, `www.example.*`.
    pub wild: Vec<(String, String)>,
    pub res: Vec<(Regex, String)>,
}

/// A `geo`: a variable from an address.
#[derive(Debug, Clone)]
pub struct Geo {
    /// The address's variable; empty: `$remote_addr`.
    pub source: String,
    pub default: String,
    /// The longest matching network wins.
    pub nets: Vec<(Net, String)>,
    /// `ranges`: from, to (inclusive).
    pub ranges: Vec<(IpAddr, IpAddr, String)>,
    /// `list FILE VALUE`: files of networks, each with its value.
    pub lists: Vec<(PathBuf, String)>,
    /// `delete NET`: taken out of the networks and the lists.
    pub deleted: Vec<Net>,
    /// The networks and the lists' made one table, swapped whole when a list changes: a lookup
    /// reads it without a lock or a copy.
    pub live: Arc<Live>,
}

/// An address as a number, and whether it is IPv4.
fn num(ip: IpAddr) -> (bool, u128) {
    match crate::config::canon(ip) {
        IpAddr::V4(a) => (true, u32::from(a) as u128),
        IpAddr::V6(a) => (false, u128::from(a)),
    }
}

fn masked(v: u128, v4: bool, bits: u8) -> u128 {
    let width = if v4 { 32 } else { 128 };
    if bits == 0 {
        0
    } else {
        v >> (width - bits as u32) << (width - bits as u32)
    }
}

/// A network as a key: its family, length and first address.
fn key(n: &Net) -> (bool, u8, u128) {
    let (v4, a) = num(n.addr);
    let bits = n.bits.min(if v4 { 32 } else { 128 });
    (v4, bits, masked(a, v4, bits))
}

/// A geo's networks as sorted ranges of addresses that do not overlap, each with its value: a
/// lookup is a binary search, whatever the number of networks and their lengths.
#[derive(Debug, Default)]
pub struct Table {
    v4: Vec<(u128, u128, u32)>,
    v6: Vec<(u128, u128, u32)>,
    values: Vec<String>,
}

impl Table {
    /// The table of networks; of the same network written twice, the later.
    fn build(nets: &[(Net, &str)]) -> Table {
        let mut t = Table::default();
        let mut idx: HashMap<&str, u32> = HashMap::new();
        let mut by: HashMap<(bool, u8, u128), u32> = HashMap::new();
        for (n, v) in nets {
            let vi = *idx.entry(v).or_insert_with(|| {
                t.values.push(v.to_string());
                t.values.len() as u32 - 1
            });
            by.insert(key(n), vi);
        }
        let mut all: Vec<(bool, u128, u128, u8, u32)> = by
            .into_iter()
            .map(|((v4, bits, a), vi)| {
                let width: u32 = if v4 { 32 } else { 128 };
                let span = if bits as u32 >= width { 0 } else { u128::MAX >> (128 - width + bits as u32) };
                (v4, a, a + span, bits, vi)
            })
            .collect();
        // Outer networks before the inner ones they hold.
        all.sort_unstable_by_key(|x| (x.0, x.1, x.3));
        flatten(all.iter().filter(|x| x.0).map(|x| (x.1, x.2, x.4)), &mut t.v4);
        flatten(all.iter().filter(|x| !x.0).map(|x| (x.1, x.2, x.4)), &mut t.v6);
        t.v4.shrink_to_fit();
        t.v6.shrink_to_fit();
        t
    }

    fn get(&self, ip: IpAddr) -> Option<&str> {
        let (v4, a) = num(ip);
        let segs = if v4 { &self.v4 } else { &self.v6 };
        let i = segs.partition_point(|s| s.1 < a);
        segs.get(i).filter(|s| s.0 <= a).map(|s| self.values[s.2 as usize].as_str())
    }

    /// Its ranges.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

/// Nested networks (sorted by start, outer first) as ranges that do not overlap: an inner one
/// cuts its outer one in two.
fn flatten(nets: impl Iterator<Item = (u128, u128, u32)>, out: &mut Vec<(u128, u128, u32)>) {
    fn push(out: &mut Vec<(u128, u128, u32)>, s: u128, e: u128, v: u32) {
        if let Some(last) = out.last_mut() {
            if last.2 == v && last.1.checked_add(1) == Some(s) {
                last.1 = e;
                return;
            }
        }
        out.push((s, e, v));
    }
    // The networks open, innermost last (their end, their value); the first address not yet out
    // (none: past the last address there is).
    fn close(open: &mut Vec<(u128, u32)>, cur: &mut Option<u128>, out: &mut Vec<(u128, u128, u32)>, before: Option<u128>) {
        while let Some(&(e, v)) = open.last() {
            if before.is_some_and(|s| e >= s) {
                break;
            }
            if let Some(c) = *cur {
                if c <= e {
                    push(out, c, e, v);
                }
            }
            *cur = e.checked_add(1);
            open.pop();
        }
    }
    let mut open: Vec<(u128, u32)> = Vec::new();
    let mut cur: Option<u128> = Some(0);
    for (s, e, v) in nets {
        close(&mut open, &mut cur, out, Some(s));
        if let (Some(&(_, ov)), Some(c)) = (open.last(), cur) {
            if c < s {
                push(out, c, s - 1, ov);
            }
        }
        cur = Some(s);
        open.push((e, v));
    }
    close(&mut open, &mut cur, out, None);
}

/// A geo's table and what it is made of, kept up to date with its lists.
#[derive(Debug, Default)]
pub struct Live {
    table: ArcSwap<Table>,
    nets: Vec<(Net, String)>,
    lists: Vec<(PathBuf, String)>,
    deleted: Vec<Net>,
    seen: Mutex<Seen>,
}

#[derive(Debug, Default)]
struct Seen {
    /// The files as they were when read.
    read: Vec<Option<Stamp>>,
    /// As they were at the poll before: a change is read once it has held still for a poll.
    last: Vec<Option<Stamp>>,
}

/// A file as it is now (none: not there).
type Stamp = (std::time::SystemTime, u64, u64);

fn stamp(p: &Path) -> Option<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

/// A list file's networks: an address or a network a line, `#` to the end of a line a comment.
/// A missing file is an empty list; a line that is neither is left out (and said once).
pub fn read_list(p: &Path) -> Vec<Net> {
    let text = match std::fs::read_to_string(p) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(e) => {
            crate::log::error("geo list", &format!("{}: {e}", p.display()));
            return Vec::new();
        }
    };
    let mut bad = 0usize;
    let mut out = Vec::new();
    for l in text.lines() {
        let l = l.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        match Net::parse(l) {
            Some(n) => out.push(n),
            None => bad += 1,
        }
    }
    if bad > 0 {
        crate::log::error("geo list", &format!("{}: {bad} lines are not addresses or networks: left out", p.display()));
    }
    out
}

impl Live {
    fn new(nets: Vec<(Net, String)>, lists: Vec<(PathBuf, String)>, deleted: Vec<Net>) -> Arc<Live> {
        let live = Live { table: ArcSwap::default(), nets, lists, deleted, seen: Mutex::default() };
        let stamps: Vec<Option<Stamp>> = live.lists.iter().map(|(p, _)| stamp(p)).collect();
        live.table.store(Arc::new(live.make()));
        *live.seen.lock() = Seen { read: stamps.clone(), last: stamps };
        let live = Arc::new(live);
        if !live.lists.is_empty() {
            watch(&live);
        }
        live
    }

    /// The table of the block's own networks over the lists as they are now.
    fn make(&self) -> Table {
        let lists: Vec<(Vec<Net>, &str)> = self.lists.iter().map(|(p, v)| (read_list(p), v.as_str())).collect();
        let mut all: Vec<(Net, &str)> = Vec::with_capacity(lists.iter().map(|l| l.0.len()).sum::<usize>() + self.nets.len());
        for (nets, v) in &lists {
            all.extend(nets.iter().map(|n| (*n, *v)));
        }
        all.extend(self.nets.iter().map(|(n, v)| (*n, v.as_str())));
        if !self.deleted.is_empty() {
            let gone: std::collections::HashSet<(bool, u8, u128)> = self.deleted.iter().map(key).collect();
            all.retain(|(n, _)| !gone.contains(&key(n)));
        }
        Table::build(&all)
    }

    /// Reads the lists again if a file changed and has held still since the poll before.
    fn poll(&self) {
        let now: Vec<Option<Stamp>> = self.lists.iter().map(|(p, _)| stamp(p)).collect();
        let mut seen = self.seen.lock();
        let still = now == seen.last;
        seen.last = now.clone();
        if now == seen.read || !still {
            return;
        }
        let t = self.make();
        let names: Vec<String> = self.lists.iter().map(|(p, _)| p.display().to_string()).collect();
        crate::log::detail(&format!("geo: {} read again: {} ranges", names.join(", "), t.len()));
        self.table.store(Arc::new(t));
        seen.read = now;
    }
}

/// How often the lists are looked at: a change is read within two of these.
pub const POLL: std::time::Duration = std::time::Duration::from_millis(700);

/// The geos with lists, looked at by a thread of their own (started by the first list).
fn watch(live: &Arc<Live>) {
    static W: OnceLock<Mutex<Vec<Weak<Live>>>> = OnceLock::new();
    let mut first = false;
    let w = W.get_or_init(|| {
        first = true;
        Mutex::new(Vec::new())
    });
    w.lock().push(Arc::downgrade(live));
    if first {
        let spawned = std::thread::Builder::new().name("geo-lists".into()).spawn(move || loop {
            std::thread::sleep(POLL);
            let alive: Vec<Arc<Live>> = {
                let mut g = w.lock();
                g.retain(|l| l.strong_count() > 0);
                g.iter().filter_map(Weak::upgrade).collect()
            };
            for l in alive {
                l.poll();
            }
        });
        if let Err(e) = spawned {
            crate::log::error("geo list", &format!("no thread to watch the lists: {e}"));
        }
    }
}

impl Geo {
    /// A geo with nothing in it yet.
    pub fn new(source: String) -> Geo {
        Geo { source, default: String::new(), nets: Vec::new(), ranges: Vec::new(), lists: Vec::new(), deleted: Vec::new(), live: Arc::default() }
    }

    /// Makes its table, the lists read now, and has the lists watched.
    pub fn finish(&mut self) {
        self.live = Live::new(self.nets.clone(), self.lists.clone(), self.deleted.clone());
    }
}

/// nginx's MurmurHash2 (split_clients).
pub fn murmur2(data: &[u8]) -> u32 {
    const M: u32 = 0x5bd1_e995;
    let mut h: u32 = data.len() as u32;
    let (chunks, r) = data.as_chunks::<4>();
    for c in chunks {
        let mut k = u32::from_le_bytes(*c);
        k = k.wrapping_mul(M);
        k ^= k >> 24;
        k = k.wrapping_mul(M);
        h = h.wrapping_mul(M) ^ k;
    }
    if r.len() >= 3 {
        h ^= (r[2] as u32) << 16;
    }
    if r.len() >= 2 {
        h ^= (r[1] as u32) << 8;
    }
    if !r.is_empty() {
        h ^= r[0] as u32;
        h = h.wrapping_mul(M);
    }
    h ^= h >> 13;
    h = h.wrapping_mul(M);
    h ^= h >> 15;
    h
}

/// The variables the http block defines: maps and geos, by their names (no `$`).
#[derive(Debug, Clone, Default)]
pub struct Defs {
    pub maps: HashMap<String, Map>,
    pub geos: HashMap<String, Geo>,
}

/// Where a script reads and writes: the request's own variables (`set`, captures) on top of the
/// built-in ones it asks the caller for.
/// Where the variables a request has come from.
pub trait Builtin: Sync {
    fn builtin(&self, name: &str) -> String;
}

impl<F: Fn(&str) -> String + Sync> Builtin for F {
    fn builtin(&self, name: &str) -> String {
        self(name)
    }
}

pub struct Env<'a> {
    pub user: HashMap<String, String>,
    pub defs: &'a Defs,
    pub builtin: &'a dyn Builtin,
    /// The URI (path) the script works on; its arguments.
    pub uri: String,
    pub args: Option<String>,
    depth: usize,
    /// The tables (their addresses) that have the request: a `count` run again leaves it.
    counted: Vec<usize>,
}

impl<'a> Env<'a> {
    pub fn new(defs: &'a Defs, builtin: &'a dyn Builtin, uri: String, args: Option<String>) -> Env<'a> {
        Env { user: HashMap::new(), defs, builtin, uri, args, depth: 0, counted: Vec::new() }
    }

    /// A variable's value.
    pub fn get(&mut self, name: &str) -> String {
        if let Some(v) = self.user.get(name) {
            return v.clone();
        }
        match name {
            "uri" | "document_uri" => return self.uri.clone(),
            "args" | "query_string" => return self.args.clone().unwrap_or_default(),
            "is_args" => return if self.args.as_deref().is_some_and(|a| !a.is_empty()) { "?".into() } else { String::new() },
            "request_filename" => return self.user.get("\u{0}root").cloned().unwrap_or_default() + &self.uri,
            _ => {}
        }
        if let Some(a) = name.strip_prefix("arg_") {
            return self.args.as_deref().unwrap_or("").split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == a).map(|(_, v)| v.to_string())).unwrap_or_default();
        }
        if self.depth < 16 {
            // The config's maps and geos are borrowed, never copied: they may hold big lists.
            let defs: &'a Defs = self.defs;
            if let Some(m) = defs.maps.get(name) {
                self.depth += 1;
                let v = self.map(m);
                self.depth -= 1;
                self.user.insert(name.to_string(), v.clone());
                return v;
            }
            if let Some(g) = defs.geos.get(name) {
                self.depth += 1;
                let src = if g.source.is_empty() { self.builtin.builtin("remote_addr") } else { self.render(&g.source) };
                self.depth -= 1;
                let v = geo(g, &src);
                self.user.insert(name.to_string(), v.clone());
                return v;
            }
        }
        self.builtin.builtin(name)
    }

    fn map(&mut self, m: &Map) -> String {
        if let Some(src) = m.source.strip_prefix("\u{1}split:") {
            // split_clients: the source's hash as a share of 100, the first bucket it falls in.
            let v = self.render(src);
            let at = murmur2(v.as_bytes()) as f64 / 4_294_967_296.0 * 100.0;
            let mut buckets: Vec<(f64, &String)> = m.exact.iter().filter_map(|(k, v)| k.parse::<f64>().ok().map(|k| (k, v))).collect();
            buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
            return buckets.iter().find(|(k, _)| at < *k).map(|(_, v)| self.render(v)).unwrap_or_default();
        }
        let src = self.render(&m.source);
        let key = if m.hostnames { src.trim_end_matches('.').to_ascii_lowercase() } else { src.clone() };
        if let Some(v) = m.exact.get(&key) {
            return self.render(v);
        }
        if m.hostnames {
            let mut best: Option<(&str, usize)> = None;
            for (p, v) in &m.wild {
                let hit = if let Some(s) = p.strip_prefix("*.") {
                    key.ends_with(&format!(".{s}"))
                } else if let Some(s) = p.strip_prefix('.') {
                    key == s || key.ends_with(&format!(".{s}"))
                } else if let Some(s) = p.strip_suffix(".*") {
                    key.starts_with(&format!("{s}."))
                } else {
                    false
                };
                if hit && best.is_none_or(|(_, l)| p.len() > l) {
                    best = Some((v, p.len()));
                }
            }
            if let Some((v, _)) = best {
                return self.render(v);
            }
        }
        for (re, v) in &m.res {
            if let Some(c) = re.captures(&src) {
                self.captures(re, &c);
                return self.render(v);
            }
        }
        self.render(&m.default)
    }

    /// A regex's captures as $1... and by their names.
    pub fn captures(&mut self, re: &Regex, c: &regex::Captures) {
        for i in 1..c.len().min(10) {
            self.user.insert(i.to_string(), c.get(i).map(|m| m.as_str().to_string()).unwrap_or_default());
        }
        for name in re.capture_names().flatten() {
            self.user.insert(name.to_string(), c.name(name).map(|m| m.as_str().to_string()).unwrap_or_default());
        }
    }

    /// A value with its `$vars` filled in.
    pub fn render(&mut self, t: &str) -> String {
        if !t.contains('$') {
            return t.to_string();
        }
        let b = t.as_bytes();
        let mut out = String::with_capacity(t.len() + 32);
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'$' {
                let (s, e, skip) = if b.get(i + 1) == Some(&b'{') {
                    let e = t[i + 2..].find('}').map(|x| i + 2 + x).unwrap_or(b.len());
                    (i + 2, e, 1)
                } else if b.get(i + 1).is_some_and(|c| c.is_ascii_digit()) {
                    (i + 1, i + 2, 0)
                } else {
                    let mut e = i + 1;
                    while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
                        e += 1;
                    }
                    (i + 1, e, 0)
                };
                if e > s {
                    let v = self.get(&t[s..e]);
                    out.push_str(&v);
                    i = e + skip;
                    continue;
                }
            }
            let ch = t[i..].chars().next().unwrap_or('$');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn test(&mut self, c: &Cond) -> bool {
        match c {
            Cond::True(v) => {
                let v = self.render(v);
                !(v.is_empty() || v == "0")
            }
            Cond::Eq(a, b, eq) => (self.render(a) == self.render(b)) == *eq,
            Cond::Re(v, re, want) => {
                let v = self.render(v);
                match re.captures(&v) {
                    Some(cap) => {
                        self.captures(re, &cap);
                        *want
                    }
                    None => !*want,
                }
            }
            Cond::File(p, kind, want) => {
                let p = self.render(p);
                let m = std::fs::metadata(&p);
                let r = match kind {
                    'f' => m.is_ok_and(|m| m.is_file()),
                    'd' => m.is_ok_and(|m| m.is_dir()),
                    'x' => {
                        use std::os::unix::fs::PermissionsExt;
                        m.is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    }
                    _ => m.is_ok(),
                };
                r == *want
            }
        }
    }

    /// Run a script.
    pub fn run(&mut self, ops: &[Op]) -> Outcome {
        for op in ops {
            match op {
                Op::Set(n, v) => {
                    let v = self.render(v);
                    self.user.insert(n.clone(), v);
                }
                Op::If(c, body) => {
                    if self.test(c) {
                        match self.run(body) {
                            Outcome::Next => {}
                            o => return o,
                        }
                    }
                }
                Op::Break => return Outcome::Stop,
                Op::Count(v, table) => {
                    let id = Arc::as_ptr(table) as usize;
                    if !self.counted.contains(&id) {
                        let v = self.render(v);
                        if !v.is_empty() {
                            self.counted.push(id);
                            table.add(&v);
                        }
                    }
                }
                Op::Return(r) => return Outcome::Answer(Respond { code: r.code, text: self.render(&r.text) }),
                Op::Rewrite { re, to, flag } => {
                    let uri = self.uri.clone();
                    let Some(c) = re.captures(&uri) else { continue };
                    self.captures(re, &c);
                    let mut to = self.render(to);
                    // A trailing ? drops the request's arguments; else they follow.
                    let keep_args = !to.ends_with('?');
                    if !keep_args {
                        to.pop();
                    }
                    let absolute = to.starts_with("http://") || to.starts_with("https://");
                    if absolute || matches!(flag, Flag::Redirect(_)) {
                        let code = if let Flag::Redirect(c) = flag { *c } else { 302 };
                        if keep_args {
                            if let Some(a) = self.args.as_deref().filter(|a| !a.is_empty()) {
                                to.push(if to.contains('?') { '&' } else { '?' });
                                to.push_str(a);
                            }
                        }
                        return Outcome::Answer(Respond { code, text: to });
                    }
                    match to.split_once('?') {
                        Some((p, a)) => {
                            let a = match (keep_args, self.args.as_deref().filter(|x| !x.is_empty())) {
                                (true, Some(old)) => format!("{a}&{old}"),
                                _ => a.to_string(),
                            };
                            self.uri = p.to_string();
                            self.args = Some(a);
                        }
                        None => {
                            self.uri = to;
                            if !keep_args {
                                self.args = None;
                            }
                        }
                    }
                    match flag {
                        Flag::Last => return Outcome::Again,
                        Flag::Break => return Outcome::Stop,
                        _ => {}
                    }
                }
            }
        }
        Outcome::Next
    }
}

/// A geo's value for an address.
pub fn geo(g: &Geo, addr: &str) -> String {
    let Ok(ip) = addr.trim().parse::<IpAddr>() else { return g.default.clone() };
    let ip = crate::config::canon(ip);
    if let Some(v) = g.live.table.load().get(ip) {
        return v.to_string();
    }
    for (a, b, v) in &g.ranges {
        if ip >= *a && ip <= *b {
            return v.clone();
        }
    }
    g.default.clone()
}

/// nginx's regexes are PCRE: `(?<name>...)` is Rust's too; `~*` makes it case-blind.
pub fn regex(pat: &str, ci: bool) -> Result<Regex, String> {
    let p = if ci { format!("(?i){pat}") } else { pat.to_string() };
    Regex::new(&p).map_err(|e| format!("{pat}: {}", e.to_string().lines().last().unwrap_or("not a regex")))
}

pub type Shared = Arc<Defs>;

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin(n: &str) -> String {
        match n {
            "remote_addr" => "10.1.2.3".into(),
            "http_x_forwarded_for" => "1.2.3.4, 10.0.0.1".into(),
            "server_port" => "443".into(),
            "host" => "Api.Example.com".into(),
            _ => String::new(),
        }
    }

    #[test]
    fn maps_and_geos_as_nginx() {
        let mut d = Defs::default();
        d.maps.insert("rn_xff_first".into(), Map { source: "$http_x_forwarded_for".into(), default: "$remote_addr".into(), hostnames: false, exact: HashMap::new(), wild: vec![], res: vec![(regex(r"^(?<ip>[^,\s]+)", false).unwrap(), "$ip".into())] });
        let mut exact = HashMap::new();
        exact.insert("443".to_string(), "$rn_xff_first".to_string());
        d.maps.insert("rn_client_ip".into(), Map { source: "$server_port".into(), default: "$remote_addr".into(), hostnames: false, exact, wild: vec![], res: vec![] });
        let mut g = Geo::new("$rn_client_ip".into());
        g.default = "0".into();
        g.nets = vec![(Net::parse("1.2.0.0/16").unwrap(), "1".into()), (Net::parse("1.2.3.0/24").unwrap(), "2".into())];
        g.finish();
        assert_eq!((geo(&g, "1.2.3.4"), geo(&g, "1.2.9.9"), geo(&g, "9.9.9.9")), ("2".into(), "1".into(), "0".into()));
        d.geos.insert("in".into(), g);
        d.maps.insert("site".into(), Map { source: "$host".into(), default: "none".into(), hostnames: true, exact: HashMap::new(), wild: vec![(".example.com".into(), "ex".into())], res: vec![] });
        let b = builtin;
        let mut e = Env::new(&d, &b, "/".into(), None);
        assert_eq!(e.get("rn_client_ip"), "1.2.3.4");
        assert_eq!(e.get("in"), "2");
        assert_eq!(e.get("site"), "ex");
        assert_eq!(e.render("${in}x$in"), "2x2");
    }

    #[test]
    fn rewrites_ifs_and_returns() {
        let d = Defs::default();
        let b = builtin;
        let mut e = Env::new(&d, &b, "/api/v3/video_stream.mp4/abc".into(), Some("a=1".into()));
        let ops = vec![
            Op::Set("x".into(), "1".into()),
            Op::Rewrite { re: regex(r"^/api/v3/video_stream[.]mp4(?:/(.*))?$", false).unwrap(), to: "/api/v3/$1".into(), flag: Flag::Break },
        ];
        assert!(matches!(e.run(&ops), Outcome::Stop));
        assert_eq!(e.uri, "/api/v3/abc");
        assert_eq!(e.args.as_deref(), Some("a=1"));
        let ops = vec![Op::If(Cond::True("$x".into()), vec![Op::Return(Respond { code: 444, text: String::new() })])];
        assert!(matches!(e.run(&ops), Outcome::Answer(r) if r.code == 444));
        let ops = vec![Op::Rewrite { re: regex("^/old/(.*)$", false).unwrap(), to: "https://new.example/$1?".into(), flag: Flag::Redirect(301) }];
        let mut e = Env::new(&d, &b, "/old/p".into(), Some("q=2".into()));
        assert!(matches!(e.run(&ops), Outcome::Answer(r) if r.code == 301 && r.text == "https://new.example/p"));
        let ops = vec![Op::If(Cond::Re("$host".into(), regex("^api\\.", true).unwrap(), true), vec![Op::Rewrite { re: regex("^(.*)$", false).unwrap(), to: "/a$1".into(), flag: Flag::Last }])];
        let mut e = Env::new(&d, &b, "/x".into(), None);
        assert!(matches!(e.run(&ops), Outcome::Again));
        assert_eq!(e.uri, "/a/x");
    }

    /// A tiny random source for the tests (xorshift).
    fn rng(seed: &mut u64) -> u64 {
        *seed ^= *seed << 13;
        *seed ^= *seed >> 7;
        *seed ^= *seed << 17;
        *seed
    }

    #[test]
    fn the_table_is_the_longest_match() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        for round in 0..40 {
            // Networks in a small space, so they nest and touch; the same network twice now and then.
            let mut nets: Vec<(Net, String)> = Vec::new();
            for i in 0..(5 + round * 3) {
                let a = (rng(&mut seed) % 4096) as u32 | 0x0a00_0000;
                let bits = 20 + (rng(&mut seed) % 13) as u8;
                let v = if round % 2 == 0 { format!("v{}", i % 3) } else { format!("v{i}") };
                nets.push((Net { addr: IpAddr::V4(a.into()), bits }, v));
            }
            if round % 5 == 0 {
                nets.push((Net::parse("0.0.0.0/0").unwrap(), "all".into()));
                nets.push((Net::parse("::/0").unwrap(), "all6".into()));
                nets.push((Net::parse("2001:db8::/32").unwrap(), "doc".into()));
                nets.push((Net::parse("2001:db8::1/128").unwrap(), "one".into()));
                nets.push((Net::parse("255.255.255.255/32").unwrap(), "last".into()));
            }
            let mut g = Geo::new(String::new());
            g.default = "none".into();
            g.nets = nets.clone();
            g.finish();
            let want = |ip: IpAddr| {
                // The longest network that holds it; of two the same, the later.
                let mut best: Option<(&str, u8)> = None;
                for (n, v) in &nets {
                    if n.contains(ip) && best.is_none_or(|(_, b)| n.bits >= b) {
                        best = Some((v, n.bits));
                    }
                }
                best.map(|b| b.0).unwrap_or("none").to_string()
            };
            let mut probes: Vec<IpAddr> = (0..600).map(|_| IpAddr::V4((((rng(&mut seed) % 8192) as u32) | 0x0a00_0000).into())).collect();
            probes.extend(["0.0.0.0", "255.255.255.255", "255.255.255.254", "2001:db8::1", "2001:db8::2", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::ffff:10.0.0.1"].iter().map(|s| s.parse::<IpAddr>().unwrap()));
            for ip in probes {
                assert_eq!(geo(&g, &ip.to_string()), want(crate::config::canon(ip)), "{ip} in round {round}");
            }
        }
    }

    #[test]
    fn lists_are_read_again_when_they_change() {
        let dir = std::env::temp_dir().join(format!("argentum-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.lst"), dir.join("missing.lst"));
        std::fs::write(&a, "# a list\n\n1.2.3.0/24\n5.6.7.8 # one address\nnot an address\n2001:db8::/32\n").unwrap();
        let _ = std::fs::remove_file(&b);
        let mut g = Geo::new(String::new());
        g.default = "0".into();
        g.lists = vec![(a.clone(), "a".into()), (b.clone(), "b".into())];
        // The block's own line is over the list's; delete takes a list's network out.
        g.nets = vec![(Net::parse("1.2.3.4/32").unwrap(), "own".into())];
        g.deleted = vec![Net::parse("2001:db8::/32").unwrap()];
        g.finish();
        let look = |g: &Geo| ["1.2.3.9", "1.2.3.4", "5.6.7.8", "2001:db8::1", "9.9.9.9"].map(|ip| geo(g, ip));
        assert_eq!(look(&g), ["a", "own", "a", "0", "0"]);
        // A change is read on the second poll that sees it the same.
        std::fs::write(&b, "9.9.9.0/24\n").unwrap();
        g.live.poll();
        assert_eq!(geo(&g, "9.9.9.9"), "0");
        g.live.poll();
        assert_eq!(geo(&g, "9.9.9.9"), "b");
        // A file taken away is an empty list.
        std::fs::remove_file(&a).unwrap();
        g.live.poll();
        g.live.poll();
        assert_eq!(look(&g), ["0", "own", "0", "0", "b"]);
        // The thread does it alone, within 2 s; a copy of the config shares the table.
        let copy = g.clone();
        std::fs::write(&a, "5.6.7.0/24\n").unwrap();
        let t = std::time::Instant::now();
        while geo(&copy, "5.6.7.8") != "a" {
            assert!(t.elapsed() < std::time::Duration::from_millis(2100), "not read again in 2 s");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_lookup_copies_no_map() {
        // A map and a geo of many entries: each lookup costs the same as with one.
        let mut d = Defs::default();
        let mut g = Geo::new("$remote_addr".into());
        g.default = "0".into();
        g.nets = (0..50_000u32).map(|i| (Net { addr: IpAddr::V4((0x0b00_0000 + (i << 8)).into()), bits: 24 }, "1".to_string())).collect();
        g.finish();
        d.geos.insert("big".into(), g);
        let mut exact = HashMap::new();
        for i in 0..50_000 {
            exact.insert(format!("k{i}"), "x".to_string());
        }
        d.maps.insert("m".into(), Map { source: "$big".into(), default: "$big".into(), hostnames: false, exact, wild: vec![], res: vec![] });
        let b = builtin;
        let t = std::time::Instant::now();
        for _ in 0..2000 {
            let mut e = Env::new(&d, &b, "/".into(), None);
            assert_eq!(e.get("m"), "0");
        }
        // A copy of the map and the geo each time took ~10 ms a lookup.
        assert!(t.elapsed() < std::time::Duration::from_millis(500), "{:?}", t.elapsed());
    }
}
