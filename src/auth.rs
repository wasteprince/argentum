//! HTTP Basic auth: nginx's `auth_basic` with an htpasswd file, Caddy's `basic_auth`.
//! The hashes htpasswd and Caddy write: bcrypt ($2y$, $2b$, $2a$), Apache's MD5 ($apr1$), MD5
//! crypt ($1$), SHA-256/512 crypt ($5$, $6$), {SHA}, {PLAIN}; Caddy's bcrypt may be in base64.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;

/// A realm and its users.
#[derive(Debug, Default)]
pub struct Basic {
    pub realm: String,
    pub users: HashMap<String, String>,
    /// Logins already checked and good (a bcrypt check costs milliseconds), by a keyed hash of
    /// user and password: no password is kept in memory as it is.
    ok: Mutex<HashSet<(u64, u64)>>,
}

/// What a check came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Good,
    Bad,
    /// Too many bad ones from this address just now: 429, no hash checked.
    Throttled,
}

/// Bad logins an address may have in a minute before it waits.
const FAILS_PER_MINUTE: u32 = 10;

/// Bad logins by address: how many, since when.
static FAILS: std::sync::LazyLock<Mutex<HashMap<IpAddr, (u32, Instant)>>> = std::sync::LazyLock::new(Default::default);

/// The hash checks running at once: as many as there are cores, so that a flood of bad passwords
/// waits its turn instead of taking every thread from the other sites and the tunnels.
static CHECKS: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2)));

/// The keys of the cache's hash, new at each start.
static KEYS: std::sync::LazyLock<(RandomState, RandomState)> = std::sync::LazyLock::new(|| (RandomState::new(), RandomState::new()));

/// A bcrypt hash of nothing anyone knows: an unknown user costs what a known one does.
const DUMMY: &str = "$2y$10$ACyL6WhouauLoxp1AwZHW..UOxvbLKxBrSEFInf.R.aroSxRrlf4y";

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

fn throttled(ip: IpAddr) -> bool {
    let Ok(m) = FAILS.lock() else { return false };
    m.get(&ip).is_some_and(|(n, since)| *n >= FAILS_PER_MINUTE && since.elapsed() < Duration::from_secs(60))
}

fn failed(ip: IpAddr) {
    let Ok(mut m) = FAILS.lock() else { return };
    if m.len() > 100_000 {
        m.retain(|_, (_, since)| since.elapsed() < Duration::from_secs(60));
    }
    let e = m.entry(ip).or_insert((0, Instant::now()));
    if e.1.elapsed() >= Duration::from_secs(60) {
        *e = (0, Instant::now());
    }
    e.0 += 1;
}

impl Basic {
    pub fn new(realm: String, users: HashMap<String, String>) -> Basic {
        Basic { realm, users, ok: Mutex::new(HashSet::new()) }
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
        let known = self.users.get(user);
        let hash = known.cloned().unwrap_or_else(|| DUMMY.to_string());
        let pass = pass.to_string();
        let good = match CHECKS.acquire().await {
            Ok(_permit) => tokio::task::spawn_blocking(move || verify(&pass, &hash)).await.unwrap_or(false),
            Err(_) => false,
        } && known.is_some();
        if good {
            if let Ok(mut m) = self.ok.lock() {
                if m.len() > 10_000 {
                    m.clear();
                }
                m.insert(k);
            }
            Verdict::Good
        } else {
            failed(ip);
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
        assert!(!verify("secret", DUMMY) && bcrypt::verify("secret", DUMMY).is_ok(), "DUMMY must be a real bcrypt hash");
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
}
