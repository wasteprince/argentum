//! HTTP Basic auth: nginx's `auth_basic` with an htpasswd file, Caddy's `basic_auth`.
//! The hashes htpasswd and Caddy write: bcrypt ($2y$, $2b$, $2a$), Apache's MD5 ($apr1$), MD5
//! crypt ($1$), SHA-256/512 crypt ($5$, $6$), {SHA}, {PLAIN}; Caddy's bcrypt may be in base64.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use base64::Engine;

/// A realm and its users.
#[derive(Debug, Default)]
pub struct Basic {
    pub realm: String,
    pub users: HashMap<String, String>,
    /// Logins already checked and good (a bcrypt check costs milliseconds), by a keyed hash of
    /// user and password: no password is kept in memory as it is.
    ok: Mutex<HashSet<(u64, u64)>>,
    /// One of the users' own hashes of each kind (scheme and cost) in the file, by kind. Every
    /// login is checked against one hash of each kind: its user's own for its kind, these for the
    /// others (the answers thrown away), and an unknown user's against these alone; so a login
    /// takes as long whoever it names, and the time does not tell which names exist, in a file of
    /// one kind or of several.
    stand_ins: Vec<(String, String)>,
    /// The kinds of the hashes checked, in the order checked: what the tests look at, not the
    /// clock.
    #[cfg(test)]
    hashed: std::sync::Arc<Mutex<Vec<String>>>,
}

/// What a check came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Good,
    Bad,
    /// Too many bad ones from this address just now, or too many of its logins waiting, or one
    /// waited too long: 429, no hash checked.
    Throttled,
    /// Too many logins waiting, of all addresses: 503, no hash checked.
    Busy,
}

/// Bad logins an address may have in a minute before it waits.
const FAILS_PER_MINUTE: u32 = 10;

/// Bad logins by address.
static FAILS: std::sync::LazyLock<Fails> = std::sync::LazyLock::new(Fails::new);

/// Logins of an address that may wait for a place among its logins being checked, beside the ten
/// that may be checked: a client's parallel logins after a restart, with nothing remembered yet.
const WAITING_PER_ADDRESS: u8 = 32;

/// Logins that may wait, of all addresses: two clients' parallel logins. Each keeps its
/// connection, some 35 KB: 64 cost about 2 MB, next to the 50 to 100 MB a flood of bad logins from
/// many addresses costs in the checks it queues anyway.
const WAITING_AT_ALL: usize = 64;

/// How long a login may wait for a place.
const WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// A waiting login looks again this often, woken or not (one woken for another address of its
/// bell, or for a place another took first, does not leave the rightful one asleep for long).
const LOOK_AGAIN: std::time::Duration = std::time::Duration::from_millis(250);

/// Logins waiting now, of all addresses.
static WAITING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Bells: a login's check that ends wakes one login waiting at its address's bell, not every
/// waiting one.
const BELLS: usize = 1024;
static BELLS_OF: std::sync::LazyLock<Box<[tokio::sync::Notify]>> = std::sync::LazyLock::new(|| (0..BELLS).map(|_| tokio::sync::Notify::new()).collect());

fn bell(ip: IpAddr) -> &'static tokio::sync::Notify {
    &BELLS_OF[FAILS.place(ip).1 % BELLS]
}

/// The hash checks running at once: as many as there are cores, so that a flood of bad passwords
/// waits its turn instead of taking every thread from the other sites and the tunnels. A check
/// holds its permit until its hash is done, even if its client has gone.
static CHECKS: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2))));

/// The keys of the cache's hash, new at each start.
static KEYS: std::sync::LazyLock<(RandomState, RandomState)> = std::sync::LazyLock::new(|| (RandomState::new(), RandomState::new()));

/// What a hash costs to check: its scheme and, where it has one, its cost or rounds (`$2$10`,
/// `$apr1`, `$6$rounds=5000`, `{SHA}`); Caddy's bcrypt in base64 as bcrypt.
fn kind(hash: &str) -> String {
    if let Some(end) = hash.strip_prefix('{').and_then(|h| h.find('}')) {
        return hash[..end + 2].to_string();
    }
    if hash.starts_with('$') {
        let f: Vec<&str> = hash.splitn(4, '$').collect();
        let scheme = f.get(1).copied().unwrap_or("");
        let second = f.get(2).copied().unwrap_or("");
        return match scheme {
            s if s.starts_with('2') => format!("$2${second}"),
            "5" | "6" if second.starts_with("rounds=") => format!("${scheme}${second}"),
            _ => format!("${scheme}"),
        };
    }
    match base64::engine::general_purpose::STANDARD.decode(hash).ok().and_then(|d| String::from_utf8(d).ok()) {
        Some(h) if h.starts_with("$2") => kind(&h),
        _ => String::new(),
    }
}

/// The stand-ins: a hash of each kind the users' are, the first such user's by name.
fn stand_ins(users: &HashMap<String, String>) -> Vec<(String, String)> {
    let mut by_kind: HashMap<String, (&str, &str)> = HashMap::new();
    for (u, h) in users {
        let e = by_kind.entry(kind(h)).or_insert((u.as_str(), h.as_str()));
        if u.as_str() < e.0 {
            *e = (u.as_str(), h.as_str());
        }
    }
    let mut out: Vec<(String, String)> = by_kind.into_iter().map(|(k, (_, h))| (k, h.to_string())).collect();
    out.sort();
    out
}

fn key(user: &str, pass: &str) -> (u64, u64) {
    let h = |s: &RandomState| {
        let mut x = s.build_hasher();
        user.hash(&mut x);
        0u8.hash(&mut x);
        pass.hash(&mut x);
        x.finish()
    };
    (h(&KEYS.0), h(&KEYS.1))
}

/// Bad logins by address, its logins whose hash is being checked and those waiting for that, in a
/// table of a fixed size: a slot is one word, an address's tag, its bad logins, its logins being
/// checked, its logins waiting and the second its minute began. A flood of new addresses (a malformed login costs no hash) takes no more
/// memory and costs two loads and a compare-and-swap each, with no lock and no scan; an IPv6
/// client counts by its /64, the least a host has to itself. Two slots an address may take: a new
/// one goes to a free or expired slot of the two, else over the one with fewer bad logins, so a
/// flood of addresses tried once does not push out one that tried ten times; never over one with
/// logins being checked or waiting.
struct Fails {
    slots: Box<[AtomicU64]>,
    /// The hash's keys, new at each start; none: fixed ones (the tests').
    keys: Option<RandomState>,
    epoch: Instant,
}

/// The table's slots: 512 KB, made at the first login checked.
const SLOTS: usize = 1 << 16;

/// A slot's word, from the top: the address's tag, its bad logins, its logins being checked, its
/// logins waiting, the second its minute began.
const TAG_BITS: u32 = 26;
const BAD_BITS: u32 = 4;
const CHECKING_BITS: u32 = 4;
const WAITING_BITS: u32 = 6;
const SINCE_BITS: u32 = 24;
const _: () = assert!(TAG_BITS + BAD_BITS + CHECKING_BITS + WAITING_BITS + SINCE_BITS == 64);

const TAG_MAX: u32 = (1 << TAG_BITS) - 1;
const BAD_MAX: u8 = (1 << BAD_BITS) - 1;
const CHECKING_MAX: u8 = (1 << CHECKING_BITS) - 1;
const WAITING_MAX: u8 = (1 << WAITING_BITS) - 1;
/// A second in the slot's 24 bits (194 days, then round again).
const SECS: u32 = (1 << SINCE_BITS) - 1;

// The limits fit their fields: no more bad logins are counted than the field holds (it stops at
// its top), no more are checked than the limit, no more wait than WAITING_PER_ADDRESS.
const _: () = assert!(FAILS_PER_MINUTE <= BAD_MAX as u32 && FAILS_PER_MINUTE <= CHECKING_MAX as u32);
const _: () = assert!(WAITING_PER_ADDRESS <= WAITING_MAX);

/// A slot: the address's tag (26 bits, never 0, an empty slot's; two addresses are taken for one
/// only if they share a slot too: 1 in 67 million), its bad logins, its logins being checked, its
/// logins waiting, the second its minute began.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Slot {
    tag: u32,
    bad: u8,
    checking: u8,
    waiting: u8,
    since: u32,
}

impl Slot {
    fn pack(self) -> u64 {
        let mut v = (self.tag & TAG_MAX) as u64;
        v = (v << BAD_BITS) | (self.bad & BAD_MAX) as u64;
        v = (v << CHECKING_BITS) | (self.checking & CHECKING_MAX) as u64;
        v = (v << WAITING_BITS) | (self.waiting & WAITING_MAX) as u64;
        (v << SINCE_BITS) | (self.since & SECS) as u64
    }

    fn unpack(v: u64) -> Slot {
        let since = v as u32 & SECS;
        let v = v >> SINCE_BITS;
        let waiting = v as u8 & WAITING_MAX;
        let v = v >> WAITING_BITS;
        let checking = v as u8 & CHECKING_MAX;
        let v = v >> CHECKING_BITS;
        let bad = v as u8 & BAD_MAX;
        Slot { tag: (v >> BAD_BITS) as u32 & TAG_MAX, bad, checking, waiting, since }
    }

    fn busy(self) -> bool {
        self.checking > 0 || self.waiting > 0
    }
}

/// Whether a login's hash may be checked now.
#[derive(Debug, PartialEq)]
enum Admit {
    Go,
    /// Its address's bad logins and those being checked make the limit: it waits (counted among
    /// its address's waiting) for one of them to be done.
    Wait,
    /// Its address has had as many bad logins as the limit this minute.
    Throttled,
    /// As many of its address's logins wait already.
    Full,
    /// Both its slots are taken by other addresses' logins being checked or waiting.
    Busy,
}

impl Fails {
    fn new() -> Fails {
        Fails { slots: (0..SLOTS).map(|_| AtomicU64::new(0)).collect(), keys: Some(RandomState::new()), epoch: Instant::now() }
    }

    fn now(&self) -> u32 {
        self.epoch.elapsed().as_secs() as u32 & SECS
    }

    /// The address's tag and its two slots.
    fn place(&self, ip: IpAddr) -> (u32, usize, usize) {
        let mut h = self.keys.as_ref().map_or_else(std::hash::DefaultHasher::new, |k| k.build_hasher());
        match crate::config::canon(ip) {
            IpAddr::V4(a) => (4u8, u32::from(a) as u64).hash(&mut h),
            IpAddr::V6(a) => (6u8, (u128::from(a) >> 64) as u64).hash(&mut h),
        }
        let h = h.finish();
        // The tag from the top bits, the slots from the bottom ones.
        (((h >> (64 - TAG_BITS)) as u32).max(1), h as usize % SLOTS, (h >> 16) as usize % SLOTS)
    }

    fn live(&self, since: u32, now: u32) -> bool {
        now.wrapping_sub(since) & SECS < 60
    }

    /// The address's slot of the two, if it has one, with its bad logins of a minute gone as 0;
    /// else the one it may take, as a fresh one; none where both have logins of others being
    /// checked. With the slot's value as it was, for the compare-and-swap.
    fn find(&self, ip: IpAddr, now: u32) -> Option<(usize, u64, Slot)> {
        let (tag, a, b) = self.place(ip);
        let (va, vb) = (self.slots[a].load(Ordering::Relaxed), self.slots[b].load(Ordering::Relaxed));
        let (ua, ub) = (Slot::unpack(va), Slot::unpack(vb));
        let mine = |u: Slot| u.tag == tag && (self.live(u.since, now) || u.busy());
        let fresh = Slot { tag, bad: 0, checking: 0, waiting: 0, since: now };
        let own = |i: usize, v: u64, u: Slot| Some((i, v, if self.live(u.since, now) { u } else { Slot { checking: u.checking, waiting: u.waiting, ..fresh } }));
        if mine(ua) {
            return own(a, va, ua);
        }
        if mine(ub) {
            return own(b, vb, ub);
        }
        let free = |u: Slot| u.tag == 0 || (!self.live(u.since, now) && !u.busy());
        match (free(ua) || !ua.busy(), free(ub) || !ub.busy()) {
            (false, false) => None,
            (true, false) => Some((a, va, fresh)),
            (false, true) => Some((b, vb, fresh)),
            (true, true) if free(ua) || (!free(ub) && ua.bad <= ub.bad) => Some((a, va, fresh)),
            (true, true) => Some((b, vb, fresh)),
        }
    }

    fn throttled(&self, ip: IpAddr) -> bool {
        let (tag, a, b) = self.place(ip);
        let now = self.now();
        [a, b].iter().any(|&i| {
            let u = Slot::unpack(self.slots[i].load(Ordering::Relaxed));
            u.tag == tag && u.bad as u32 >= FAILS_PER_MINUTE && self.live(u.since, now)
        })
    }

    /// One more bad login (one that cost no hash). Where both slots have logins of others being
    /// checked, it is not counted.
    fn failed(&self, ip: IpAddr) {
        loop {
            let Some((i, old, u)) = self.find(ip, self.now()) else { return };
            let new = Slot { bad: (u.bad + 1).min(BAD_MAX), ..u };
            if self.slots[i].compare_exchange(old, new.pack(), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                return;
            }
        }
    }

    /// A place for a login's check among its address's: while its bad logins and those being
    /// checked are fewer than the limit. So a burst of bad logins at once gets no more than the
    /// limit's hashes checked, and a login waits only for others to be done, never for nothing.
    /// One that has to wait is counted among its address's waiting (`waiting`: it is already),
    /// up to WAITING_PER_ADDRESS; one that goes from waiting leaves their count.
    fn admit(&self, ip: IpAddr, waiting: bool) -> Admit {
        loop {
            let Some((i, old, u)) = self.find(ip, self.now()) else { return Admit::Busy };
            if u.bad as u32 >= FAILS_PER_MINUTE {
                return Admit::Throttled;
            }
            let new = if (u.bad as u32 + u.checking as u32) < FAILS_PER_MINUTE {
                Slot { checking: u.checking + 1, waiting: u.waiting.saturating_sub(waiting as u8), ..u }
            } else if waiting {
                return Admit::Wait;
            } else if u.waiting >= WAITING_PER_ADDRESS {
                return Admit::Full;
            } else {
                Slot { waiting: u.waiting + 1, ..u }
            };
            if self.slots[i].compare_exchange(old, new.pack(), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                return if new.checking > u.checking { Admit::Go } else { Admit::Wait };
            }
        }
    }

    /// A login that waited and goes without a place: out of its address's waiting.
    fn unwait(&self, ip: IpAddr) {
        loop {
            let Some((i, old, u)) = self.find(ip, self.now()).filter(|(_, _, u)| u.waiting > 0) else { return };
            let new = Slot { waiting: u.waiting - 1, ..u };
            if self.slots[i].compare_exchange(old, new.pack(), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                return;
            }
        }
    }

    /// A check done: its place given back, and a bad login counted if the hash said so.
    fn settle(&self, ip: IpAddr, bad: bool) {
        loop {
            let now = self.now();
            let Some((i, old, u)) = self.find(ip, now).filter(|(_, _, u)| u.checking > 0) else { return };
            let new = Slot { checking: u.checking - 1, bad: (u.bad + bad as u8).min(BAD_MAX), ..u };
            if self.slots[i].compare_exchange(old, new.pack(), Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                return;
            }
        }
    }
}

/// A login whose hash is being checked: its place among its address's, given back when it goes,
/// as a bad login if the hash said so. It goes with the check, not with the request: a client that
/// leaves gives back the place of a login not yet checked, and one checked counts as it came out.
struct Checking {
    ip: IpAddr,
    bad: bool,
}

impl Drop for Checking {
    fn drop(&mut self) {
        FAILS.settle(self.ip, self.bad);
        // A place free (or one more bad login): one login waiting at the bell looks again.
        bell(self.ip).notify_one();
    }
}

/// A login waiting for a place: counted among its address's waiting (till it gets its place) and
/// among all, and out of both when it goes, with its place, its answer, or its client.
struct Waiting {
    ip: IpAddr,
    in_slot: bool,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        if self.in_slot {
            FAILS.unwait(self.ip);
        }
        WAITING.fetch_sub(1, Ordering::Relaxed);
    }
}

fn throttled(ip: IpAddr) -> bool {
    FAILS.throttled(ip)
}

fn failed(ip: IpAddr) {
    FAILS.failed(ip);
}

impl Basic {
    pub fn new(realm: String, users: HashMap<String, String>) -> Basic {
        let stand_ins = stand_ins(&users);
        Basic {
            realm,
            users,
            ok: Mutex::new(HashSet::new()),
            stand_ins,
            #[cfg(test)]
            hashed: Default::default(),
        }
    }

    /// An htpasswd file's users: `name:hash` lines, # comments.
    pub fn file(realm: String, path: &str) -> Result<Basic, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut users = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((u, h)) = line.split_once(':') else { return Err(format!("{path}: {line}: not name:hash")) };
            // Apache's files may have a comment after a second colon.
            let h = h.split(':').next().unwrap_or(h);
            users.insert(u.to_string(), h.to_string());
        }
        Ok(Basic::new(realm, users))
    }

    /// The hashes a login is checked against: one of each kind in the file, the user's own for
    /// its kind, and last; whether the user is one.
    fn hashes(&self, user: &str) -> (Vec<String>, bool) {
        let Some(own) = self.users.get(user) else { return (self.stand_ins.iter().map(|(_, h)| h.clone()).collect(), false) };
        let mine = kind(own);
        let mut out: Vec<String> = self.stand_ins.iter().filter(|(k, _)| *k != mine).map(|(_, h)| h.clone()).collect();
        out.push(own.clone());
        (out, true)
    }

    /// Whether an Authorization header's login is one of the users. The hash is checked off the
    /// async threads, a few at a time; an address with too many bad logins waits a minute.
    pub async fn check(&self, header: Option<&str>, ip: IpAddr) -> Verdict {
        let Some(v) = header.and_then(|h| h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic "))) else { return Verdict::Bad };
        if throttled(ip) {
            return Verdict::Throttled;
        }
        let login = base64::engine::general_purpose::STANDARD.decode(v.trim()).ok().and_then(|raw| String::from_utf8(raw).ok());
        let Some((user, pass)) = login.as_deref().and_then(|l| l.split_once(':')) else {
            failed(ip);
            return Verdict::Bad;
        };
        let k = key(user, pass);
        if self.ok.lock().is_ok_and(|m| m.contains(&k)) {
            return Verdict::Good;
        }
        let (hashes, known) = self.hashes(user);
        if hashes.is_empty() {
            failed(ip);
            return Verdict::Bad;
        }
        // A place among the address's logins being checked: while its bad ones this minute and
        // those being checked are fewer than the limit, else once one of those is done. A burst of
        // bad logins gets no more hashes checked than the limit; a good login is never refused
        // for others still being checked, only for bad ones, or for waiting too long or among too
        // many others waiting. A check that ends wakes one waiting login at its address's bell;
        // registered before it looks, none is missed.
        let bell = bell(ip);
        let until = tokio::time::Instant::now() + WAIT;
        let mut waiting: Option<Waiting> = None;
        let checking = loop {
            let woken = bell.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            match FAILS.admit(ip, waiting.is_some()) {
                Admit::Go => {
                    if let Some(w) = waiting.as_mut() {
                        w.in_slot = false;
                    }
                    break Checking { ip, bad: false };
                }
                Admit::Throttled => {
                    // Woken to learn it: the next one waiting learns it too.
                    if waiting.is_some() {
                        bell.notify_one();
                    }
                    return Verdict::Throttled;
                }
                Admit::Full => return Verdict::Throttled,
                Admit::Busy => return Verdict::Busy,
                Admit::Wait => {
                    if waiting.is_none() {
                        let before = WAITING.fetch_add(1, Ordering::Relaxed);
                        let w = Waiting { ip, in_slot: true };
                        if before >= WAITING_AT_ALL {
                            return Verdict::Busy;
                        }
                        waiting = Some(w);
                    }
                    let now = tokio::time::Instant::now();
                    if now >= until {
                        return Verdict::Throttled;
                    }
                    let _ = tokio::time::timeout_at(until.min(now + LOOK_AGAIN), woken).await;
                }
            }
        };
        drop(waiting);
        let Ok(permit) = CHECKS.clone().acquire_owned().await else { return Verdict::Bad };
        let pass = pass.to_string();
        #[cfg(test)]
        let hashed = self.hashed.clone();
        let good = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut checking = checking;
            // Every one checked, none skipped on the answer of another.
            let all: Vec<bool> = hashes.iter().map(|h| verify(&pass, h)).collect();
            #[cfg(test)]
            hashed.lock().unwrap().extend(hashes.iter().map(|h| kind(h)));
            let good = known && all.last() == Some(&true);
            checking.bad = !good;
            good
        })
        .await
        .unwrap_or(false);
        if good {
            if let Ok(mut m) = self.ok.lock() {
                if m.len() > 10_000 {
                    m.clear();
                }
                m.insert(k);
            }
            Verdict::Good
        } else {
            Verdict::Bad
        }
    }
}

/// A password against a stored hash.
pub fn verify(pass: &str, hash: &str) -> bool {
    if let Some(p) = hash.strip_prefix("{PLAIN}") {
        return eq(p.as_bytes(), pass.as_bytes());
    }
    if let Some(h) = hash.strip_prefix("{SHA}") {
        use sha1::Digest;
        let d = sha1::Sha1::digest(pass.as_bytes());
        return eq(base64::engine::general_purpose::STANDARD.encode(d).as_bytes(), h.as_bytes());
    }
    if hash.starts_with("$2") {
        return bcrypt::verify(pass, hash).unwrap_or(false);
    }
    if hash.starts_with("$apr1$") || hash.starts_with("$1$") {
        let magic = if hash.starts_with("$apr1$") { "$apr1$" } else { "$1$" };
        let salt = hash[magic.len()..].split('$').next().unwrap_or("");
        return eq(md5_crypt(pass.as_bytes(), salt.as_bytes(), magic).as_bytes(), hash.as_bytes());
    }
    if hash.starts_with("$5$") || hash.starts_with("$6$") {
        return sha_crypt::sha512_check(pass, hash).is_ok() || sha_crypt::sha256_check(pass, hash).is_ok();
    }
    // Caddy writes bcrypt in base64.
    if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(hash) {
        if let Ok(h) = String::from_utf8(d) {
            if h.starts_with("$2") {
                return bcrypt::verify(pass, &h).unwrap_or(false);
            }
        }
    }
    false
}

/// Equal in constant time (for tokens elsewhere too).
pub fn eq_ct(a: &[u8], b: &[u8]) -> bool {
    eq(a, b)
}

/// Equal in constant time.
fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// MD5 crypt (FreeBSD's `$1$`, Apache's `$apr1$`).
pub fn md5_crypt(pw: &[u8], salt: &[u8], magic: &str) -> String {
    use md5::{Digest, Md5};
    let salt = &salt[..salt.len().min(8)];
    let mut alt = Md5::new();
    alt.update(pw);
    alt.update(salt);
    alt.update(pw);
    let alt = alt.finalize();
    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(magic.as_bytes());
    ctx.update(salt);
    let mut n = pw.len();
    while n > 0 {
        ctx.update(&alt[..n.min(16)]);
        n = n.saturating_sub(16);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin = ctx.finalize();
    for r in 0..1000 {
        let mut c = Md5::new();
        if r & 1 == 1 {
            c.update(pw);
        } else {
            c.update(fin);
        }
        if r % 3 != 0 {
            c.update(salt);
        }
        if r % 7 != 0 {
            c.update(pw);
        }
        if r & 1 == 1 {
            c.update(fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize();
    }
    const ITOA: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::from(magic);
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    let mut put = |v: u32, n: usize| {
        let mut v = v;
        for _ in 0..n {
            out.push(ITOA[(v & 0x3f) as usize] as char);
            v >>= 6;
        }
    };
    let f = |i: usize| fin[i] as u32;
    put((f(0) << 16) | (f(6) << 8) | f(12), 4);
    put((f(1) << 16) | (f(7) << 8) | f(13), 4);
    put((f(2) << 16) | (f(8) << 8) | f(14), 4);
    put((f(3) << 16) | (f(9) << 8) | f(15), 4);
    put((f(4) << 16) | (f(10) << 8) | f(5), 4);
    put(f(11), 2);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The tests whose logins wait: one at a time, as they count the waiting of all addresses.
    static WAITERS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn htpasswd_hashes() {
        // `htpasswd -nbm u secret`, `openssl passwd -1 -salt abcdefgh secret`, `htpasswd -nbs u secret`.
        assert!(verify("secret", "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/"));
        assert_eq!(md5_crypt(b"password", b"saltsalt", "$1$"), "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/");
        assert!(verify("secret", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
        assert!(!verify("nope", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
        assert!(verify("secret", "{PLAIN}secret"));
        let b = bcrypt::hash("secret", 4).unwrap();
        assert!(verify("secret", &b) && !verify("x", &b));
        assert!(verify("secret", &base64::engine::general_purpose::STANDARD.encode(&b)));
    }

    #[tokio::test]
    async fn logins_and_too_many_bad_ones() {
        let b = bcrypt::hash("secret", 4).unwrap();
        let a = Basic::new("r".into(), [("u".to_string(), b)].into_iter().collect());
        let h = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:secret"));
        let me: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(a.check(Some(&h), me).await, Verdict::Good);
        assert_eq!(a.check(Some(&h), me).await, Verdict::Good); // from the cache
        assert_eq!(a.check(None, me).await, Verdict::Bad);
        // An unknown user is bad, though its password hashes the dummy.
        let nobody = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("x:secret"));
        assert_eq!(a.check(Some(&nobody), me).await, Verdict::Bad);
        // Ten bad ones from an address: it waits, even with the right password.
        let them: IpAddr = "192.0.2.2".parse().unwrap();
        let bad = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:nope"));
        for _ in 0..FAILS_PER_MINUTE {
            assert_eq!(a.check(Some(&bad), them).await, Verdict::Bad);
        }
        assert_eq!(a.check(Some(&h), them).await, Verdict::Throttled);
        assert_eq!(a.check(Some(&h), me).await, Verdict::Good);
    }

    /// A burst of bad logins sent at once, all of them past the first check before any hash is
    /// done: no more than the limit are checked, the rest wait, and the right password among them
    /// waits too (200 at once had 199 checked and the right one let in).
    #[tokio::test]
    async fn a_burst_does_not_outrun_the_limit() {
        let _one = WAITERS.lock().await;
        let a = std::sync::Arc::new(Basic::new("r".into(), [("u".to_string(), bcrypt::hash("secret", 4).unwrap())].into_iter().collect()));
        let ip: IpAddr = "198.51.100.77".parse().unwrap();
        let login = |p: &str| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("u:{p}")));
        let mut all = Vec::new();
        for i in 0..200 {
            let (a, h) = (a.clone(), login(if i == 189 { "secret" } else { "nope" }));
            all.push(tokio::spawn(async move { a.check(Some(&h), ip).await }));
        }
        let mut got = Vec::new();
        for t in all {
            got.push(t.await.unwrap());
        }
        let bad = got.iter().filter(|v| **v == Verdict::Bad).count();
        assert!(bad <= FAILS_PER_MINUTE as usize, "{bad} bad logins checked in a burst");
        assert_eq!(got[189], Verdict::Throttled, "the right password after the limit");
        assert_eq!(got.iter().filter(|v| **v == Verdict::Good).count(), 0);
        // A good login leaves no count: a site's own user, a typo or two, then in.
        let me: IpAddr = "198.51.100.78".parse().unwrap();
        for _ in 0..FAILS_PER_MINUTE - 1 {
            assert_eq!(a.check(Some(&login("nope")), me).await, Verdict::Bad);
        }
        for _ in 0..3 {
            assert_eq!(a.check(Some(&login("secret")), me).await, Verdict::Good);
        }
        assert_eq!(a.check(Some(&login("nope")), me).await, Verdict::Bad);
        assert_eq!(a.check(Some(&login("nope")), me).await, Verdict::Throttled);
    }

    /// A right password is refused only for ten bad logins from its address, never for others
    /// being checked or left unfinished: at once with other right ones (nothing cached yet, after
    /// a restart), early in a burst of bad ones, after logins whose client went away. And a bad
    /// login counts though its client goes away once its hash is being checked.
    #[tokio::test]
    async fn right_passwords_wait_only_for_bad_ones() {
        let _one = WAITERS.lock().await;
        let login = |p: &str| format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("u:{p}")));
        async fn burst(a: &std::sync::Arc<Basic>, ip: IpAddr, n: usize, right: &[usize]) -> Vec<Verdict> {
            let all: Vec<_> = (0..n)
                .map(|i| {
                    let p = if right.contains(&i) { "u:secret" } else { "u:nope" };
                    let (a, h) = (a.clone(), format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(p)));
                    tokio::spawn(async move { a.check(Some(&h), ip).await })
                })
                .collect();
            let mut got = Vec::new();
            for t in all {
                got.push(t.await.unwrap());
            }
            got
        }
        let fresh = || std::sync::Arc::new(Basic::new("r".into(), [("u".to_string(), bcrypt::hash("secret", 4).unwrap())].into_iter().collect()));
        // 30 right ones at once: all in (10 were, 20 refused).
        let got = burst(&fresh(), "198.51.100.81".parse().unwrap(), 30, &(0..30).collect::<Vec<_>>()).await;
        assert!(got.iter().all(|v| *v == Verdict::Good), "{got:?}");
        // A right one early in a burst of bad ones: in, and the bad ones checked no more than ten.
        let got = burst(&fresh(), "198.51.100.82".parse().unwrap(), 200, &[3]).await;
        assert_eq!(got[3], Verdict::Good);
        assert_eq!(got.iter().filter(|v| **v == Verdict::Bad).count(), FAILS_PER_MINUTE as usize);
        // Clients that go away while their logins are checked or wait: nothing left behind.
        let slow = Basic::new("r".into(), [("u".to_string(), bcrypt::hash("secret", 10).unwrap())].into_iter().collect());
        let gone = std::time::Duration::from_millis(5);
        let them: IpAddr = "198.51.100.83".parse().unwrap();
        for _ in 0..12 {
            let _ = tokio::time::timeout(gone, slow.check(Some(&login("secret")), them)).await;
        }
        assert_eq!(slow.check(Some(&login("secret")), them).await, Verdict::Good, "a right one after twelve gone");
        let them: IpAddr = "198.51.100.84".parse().unwrap();
        // As many as it takes for ten to have their hash checked (those gone while they waited
        // for a turn leave nothing), within a few seconds.
        let start = Instant::now();
        while !throttled(them) && start.elapsed() < std::time::Duration::from_secs(5) {
            let _ = tokio::time::timeout(gone, slow.check(Some(&login("nope")), them)).await;
        }
        assert_eq!(slow.check(Some(&login("secret")), them).await, Verdict::Throttled, "bad ones gone uncounted");
    }

    /// Waiting logins: a check that ends wakes one at once; no more than WAITING_PER_ADDRESS of an
    /// address (429 at once past that) and WAITING_AT_ALL of all (503); none longer than WAIT
    /// (429); and one whose client goes leaves no count.
    #[tokio::test]
    async fn waiting_has_caps_and_an_end() {
        let _one = WAITERS.lock().await;
        let a = std::sync::Arc::new(Basic::new("r".into(), [("u".to_string(), bcrypt::hash("secret", 4).unwrap())].into_iter().collect()));
        let right = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:secret"));
        // After the first, a wrong password: the right one is remembered and waits for nothing.
        let wrong = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:nope"));
        // The address's ten places taken, by checks that never end till the test says.
        let hold = |ip: IpAddr| {
            for _ in 0..FAILS_PER_MINUTE {
                assert_eq!(FAILS.admit(ip, false), Admit::Go);
            }
        };
        let free = |ip: IpAddr| (0..FAILS_PER_MINUTE).for_each(|_| drop(Checking { ip, bad: false }));
        let slot = |ip: IpAddr| [FAILS.place(ip).1, FAILS.place(ip).2].map(|i| Slot::unpack(FAILS.slots[i].load(Ordering::Relaxed))).into_iter().find(|u| u.tag == FAILS.place(ip).0);
        let wait = |ip: IpAddr, h: &String| {
            let (a, h) = (a.clone(), h.clone());
            tokio::spawn(async move { a.check(Some(&h), ip).await })
        };
        let ip: IpAddr = "198.51.100.91".parse().unwrap();
        hold(ip);
        // A place given back rings the address's bell: one waiting there is woken then, not left
        // to its next look (polled once, it is ready).
        {
            let woken = bell(ip).notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            drop(Checking { ip, bad: false });
            assert!(tokio::time::timeout(std::time::Duration::ZERO, woken).await.is_ok(), "not woken");
            assert_eq!(FAILS.admit(ip, false), Admit::Go);
        }
        // And the login waiting gets the place.
        let t = wait(ip, &right);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        drop(Checking { ip, bad: false });
        assert_eq!(t.await.unwrap(), Verdict::Good);
        free(ip);
        // Waiting no longer than WAIT.
        let ip: IpAddr = "198.51.100.92".parse().unwrap();
        hold(ip);
        let t0 = Instant::now();
        assert_eq!(a.check(Some(&wrong), ip).await, Verdict::Throttled);
        assert!(t0.elapsed() >= WAIT && t0.elapsed() < 2 * WAIT, "{:?}", t0.elapsed());
        assert_eq!(slot(ip).map(|u| u.waiting), Some(0));
        // No more than WAITING_PER_ADDRESS of an address; the next is answered at once.
        let all: Vec<_> = (0..WAITING_PER_ADDRESS).map(|_| wait(ip, &wrong)).collect();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(slot(ip).map(|u| u.waiting), Some(WAITING_PER_ADDRESS));
        let t0 = Instant::now();
        assert_eq!(a.check(Some(&wrong), ip).await, Verdict::Throttled);
        assert!(t0.elapsed() < WAIT / 2, "{:?}", t0.elapsed());
        // Their clients gone: their counts with them.
        for t in all {
            t.abort();
            let _ = t.await;
        }
        assert_eq!(slot(ip).map(|u| u.waiting), Some(0));
        assert_eq!(WAITING.load(Ordering::Relaxed), 0);
        free(ip);
        // No more than WAITING_AT_ALL of all addresses: the rest 503 at once.
        let n = WAITING_AT_ALL / WAITING_PER_ADDRESS as usize + 1;
        let ips: Vec<IpAddr> = (0..n).map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0x77, i as u16, 0, 0, 0, 1))).collect();
        let mut all = Vec::new();
        for &ip in &ips {
            hold(ip);
            all.extend((0..WAITING_PER_ADDRESS).map(|_| wait(ip, &wrong)));
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(WAITING.load(Ordering::Relaxed), WAITING_AT_ALL);
        let mut busy = 0;
        for t in all {
            if t.is_finished() {
                assert_eq!(t.await.unwrap(), Verdict::Busy);
                busy += 1;
            } else {
                t.abort();
                let _ = t.await;
            }
        }
        assert_eq!(busy, n * WAITING_PER_ADDRESS as usize - WAITING_AT_ALL);
        assert_eq!(WAITING.load(Ordering::Relaxed), 0);
        ips.iter().for_each(|&ip| free(ip));
    }

    /// Every login is checked against one hash of each kind in the file, its user's own for its
    /// kind: as long whoever it names, whatever the file's schemes and costs.
    #[test]
    fn an_unknown_user_costs_what_a_known_one_does() {
        let users = |hs: &[&str]| hs.iter().enumerate().map(|(i, h)| (format!("u{i}"), h.to_string())).collect::<HashMap<_, _>>();
        let apr = "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/";
        let b5 = bcrypt::hash("secret", 5).unwrap();
        let b6 = bcrypt::hash("secret", 6).unwrap();
        assert_eq!(kind(apr), "$apr1");
        assert_eq!(kind(&b5), "$2$05");
        assert_eq!(kind(&base64::engine::general_purpose::STANDARD.encode(&b5)), "$2$05");
        assert_eq!(kind("$6$rounds=9000$salt$x"), "$6$rounds=9000");
        assert_eq!(kind("{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="), "{SHA}");
        let kinds = |a: &Basic, u: &str| {
            let (hs, known) = a.hashes(u);
            let mut k: Vec<String> = hs.iter().map(|h| kind(h)).collect();
            k.sort();
            (k, known)
        };
        let one = Basic::new("r".into(), users(&[apr]));
        assert_eq!(one.hashes("u0"), (vec![apr.to_string()], true));
        assert_eq!(one.hashes("nobody"), (vec![apr.to_string()], false));
        let mixed = Basic::new("r".into(), users(&[&b5, apr, &b5, &b6]));
        let all = vec!["$2$05".to_string(), "$2$06".to_string(), "$apr1".to_string()];
        for u in ["u0", "u1", "u2", "u3"] {
            assert_eq!(kinds(&mixed, u), (all.clone(), true), "{u}");
            assert_eq!(mixed.hashes(u).0.last(), mixed.users.get(u), "{u}: its own hash");
        }
        assert_eq!(kinds(&mixed, "nobody"), (all, false));
        assert_eq!(stand_ins(&users(&[&b5, apr, &b5])).iter().find(|(k, _)| k == "$2$05").map(|(_, h)| h.as_str()), Some(b5.as_str()), "the first user's by name");
        assert!(Basic::new("r".into(), HashMap::new()).hashes("u").0.is_empty());
    }

    /// What a login costs, by what is hashed, not by the clock: every login, a known user's of any
    /// kind or an unknown one's, checks one hash of each kind in the file, in a file of one kind
    /// (an unknown user of an apr1 file costs an apr1, not a bcrypt) and of several (before, an
    /// unknown one checked the most common kind, a known user its own).
    #[tokio::test]
    async fn every_name_hashes_the_same_kinds() {
        let apr = "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/".to_string();
        let sha = "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=".to_string();
        let files: [Vec<(&str, String)>; 2] = [
            vec![("a1", apr.clone()), ("a2", apr.clone())],
            vec![("a1", apr.clone()), ("a2", apr), ("b1", bcrypt::hash("secret", 4).unwrap()), ("b2", bcrypt::hash("secret", 5).unwrap()), ("s1", sha)],
        ];
        let mut n = 0u8;
        for users in files {
            let a = Basic::new("r".into(), users.iter().map(|(u, h)| (u.to_string(), h.clone())).collect());
            let mut kinds: Vec<String> = users.iter().map(|(_, h)| kind(h)).collect::<HashSet<_>>().into_iter().collect();
            kinds.sort();
            for user in users.iter().map(|(u, _)| *u).chain(["nobody"]) {
                a.hashed.lock().unwrap().clear();
                n += 1;
                let h = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:wrong")));
                assert_eq!(a.check(Some(&h), IpAddr::from([198, 51, 100, 100 + n])).await, Verdict::Bad);
                let mut got = a.hashed.lock().unwrap().clone();
                got.sort();
                assert_eq!(got, kinds, "{user}");
            }
        }
    }

    /// A table with fixed keys: the same slots and tags at every run.
    fn fixed() -> Fails {
        let mut t = Fails::new();
        t.keys = None;
        t
    }

    fn net(i: u32) -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, (i >> 16) as u16, i as u16, 0, 0, 0, 1))
    }

    /// Every field of a slot comes back as it went, at its top, alone and all at once; the bad
    /// logins counted stop at their field's top.
    #[test]
    fn a_slot_keeps_every_field_at_its_top() {
        let top = Slot { tag: TAG_MAX, bad: BAD_MAX, checking: CHECKING_MAX, waiting: WAITING_MAX, since: SECS };
        assert_eq!(top.pack(), u64::MAX);
        assert_eq!(Slot::unpack(top.pack()), top);
        let zero = Slot { tag: 0, bad: 0, checking: 0, waiting: 0, since: 0 };
        for one in [Slot { tag: TAG_MAX, ..zero }, Slot { bad: BAD_MAX, ..zero }, Slot { checking: CHECKING_MAX, ..zero }, Slot { waiting: WAITING_MAX, ..zero }, Slot { since: SECS, ..zero }] {
            assert_eq!(Slot::unpack(one.pack()), one);
        }
        let t = fixed();
        let ip = net(7);
        for _ in 0..3 * BAD_MAX {
            t.failed(ip);
        }
        let (tag, a, b) = t.place(ip);
        let mine = [a, b].map(|i| Slot::unpack(t.slots[i].load(Ordering::Relaxed))).into_iter().find(|u| u.tag == tag).unwrap();
        assert_eq!((mine.bad, mine.checking, mine.waiting), (BAD_MAX, 0, 0));
        assert!(t.throttled(ip));
    }

    /// An address that shares a slot with a locked one is not taken for it: with the table full of
    /// locked addresses, a million fresh ones are none of them throttled (with a 16-bit tag some
    /// 18 would be expected, with this one 0.02).
    #[test]
    fn a_locked_address_locks_no_other() {
        let t = fixed();
        let locked = 40_000;
        for i in 0..locked {
            for _ in 0..FAILS_PER_MINUTE {
                t.failed(net(i));
            }
        }
        let full = t.slots.iter().filter(|v| Slot::unpack(v.load(Ordering::Relaxed)).bad as u32 >= FAILS_PER_MINUTE).count();
        let fresh = 1_000_000;
        let wrong = (locked..locked + fresh).filter(|&i| t.throttled(net(i))).count();
        // Each fresh address looks at two slots, `full` of them locked, each a tag of TAG_BITS.
        let expected = fresh as f64 * 2.0 * full as f64 / SLOTS as f64 / (1u64 << TAG_BITS) as f64;
        assert!(expected < 0.1, "{expected}");
        assert_eq!(wrong, 0, "{wrong} of {fresh} fresh addresses throttled, {expected:.3} expected");
    }

    /// Bad logins from ever new addresses (a malformed login costs no hash): the table stays its
    /// size and each costs the same, however many came before; one that tried ten times stays
    /// throttled through the flood; an IPv6 /64 counts as one.
    #[test]
    fn a_flood_of_addresses_costs_little() {
        let t = Fails::new();
        let brute: IpAddr = "198.51.100.200".parse().unwrap();
        for _ in 0..FAILS_PER_MINUTE {
            t.failed(brute);
        }
        let start = Instant::now();
        for i in 0..300_000u32 {
            t.failed(IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, (i >> 16) as u16, i as u16, 0, 0, 0, 1)));
            assert!(start.elapsed() < std::time::Duration::from_secs(3), "{i} addresses in {:?}", start.elapsed());
        }
        assert_eq!(t.slots.len(), SLOTS);
        assert!(t.throttled(brute), "pushed out by addresses tried once");
        let net = |last: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0xffff, 0, 0, 0, last));
        for i in 0..FAILS_PER_MINUTE {
            assert!(!t.throttled(net(9)));
            t.failed(net(i as u16));
        }
        assert!(t.throttled(net(9)), "another address of the same /64");
        assert!(!t.throttled("198.51.100.201".parse().unwrap()));
    }
}
