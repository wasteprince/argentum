//! nginx's rewrite module and its variables: `set`, `if`, `rewrite`, `return`, `break` run in
//! order (in the server, then in the location found), and `map` and `geo` make variables of other
//! variables, worked out when a request first asks for them.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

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
    /// The networks by prefix length, longest first: a lookup is a hash a length, not a scan of
    /// thousands of networks.
    pub index: Vec<(bool, u8, HashMap<u128, String>)>,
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

impl Geo {
    /// Make the index of its networks.
    pub fn finish(&mut self) {
        let mut by: HashMap<(bool, u8), HashMap<u128, String>> = HashMap::new();
        for (n, v) in &self.nets {
            let (v4, a) = num(n.addr);
            by.entry((v4, n.bits)).or_default().insert(masked(a, v4, n.bits), v.clone());
        }
        let mut index: Vec<(bool, u8, HashMap<u128, String>)> = by.into_iter().map(|((v4, b), m)| (v4, b, m)).collect();
        index.sort_by_key(|x| std::cmp::Reverse(x.1));
        self.index = index;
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
}

impl<'a> Env<'a> {
    pub fn new(defs: &'a Defs, builtin: &'a dyn Builtin, uri: String, args: Option<String>) -> Env<'a> {
        Env { user: HashMap::new(), defs, builtin, uri, args, depth: 0 }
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
            if let Some(m) = self.defs.maps.get(name) {
                let m = m.clone();
                self.depth += 1;
                let v = self.map(&m);
                self.depth -= 1;
                self.user.insert(name.to_string(), v.clone());
                return v;
            }
            if let Some(g) = self.defs.geos.get(name) {
                let g = g.clone();
                self.depth += 1;
                let src = if g.source.is_empty() { self.builtin.builtin("remote_addr") } else { self.render(&g.source) };
                self.depth -= 1;
                let v = geo(&g, &src);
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
    if !g.index.is_empty() {
        let (v4, a) = num(ip);
        for (iv4, bits, m) in &g.index {
            if *iv4 == v4 {
                if let Some(v) = m.get(&masked(a, v4, *bits)) {
                    return v.clone();
                }
            }
        }
        for (a, b, v) in &g.ranges {
            if ip >= *a && ip <= *b {
                return v.clone();
            }
        }
        return g.default.clone();
    }
    let mut best: Option<(&str, u8)> = None;
    for (n, v) in &g.nets {
        if n.contains(ip) && best.is_none_or(|(_, b)| n.bits > b) {
            best = Some((v, n.bits));
        }
    }
    if let Some((v, _)) = best {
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
        d.geos.insert("in".into(), Geo { source: "$rn_client_ip".into(), default: "0".into(), nets: vec![(Net::parse("1.2.0.0/16").unwrap(), "1".into()), (Net::parse("1.2.3.0/24").unwrap(), "2".into())], ranges: vec![], index: vec![] });
        let mut indexed = d.geos["in"].clone();
        indexed.finish();
        assert_eq!((geo(&indexed, "1.2.3.4"), geo(&indexed, "1.2.9.9"), geo(&indexed, "9.9.9.9")), ("2".into(), "1".into(), "0".into()));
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
}
